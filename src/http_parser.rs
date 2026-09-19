use httparse;
use serde::Serialize;
use std::collections::HashMap;

const MAX_READ_CHUNK: usize = 256 * 1024;

/// 单个 chunk 的最大长度。chunk 长度由对端控制，必须设上限：
/// 否则 `env_end + 2 + chunk_len + 2` 会回绕绕过长度检查，导致 slice 越界 panic。
const MAX_CHUNK_LEN: usize = 64 * 1024 * 1024;

/// header 段（尚未解析完成前）的缓冲上限。对端可以一直不发结尾空行，
/// 若不设上限，坏数据会留在 buf 里反复失败并无界增长（R-H4）。
/// body 阶段不设限：body 会被逐 chunk drain，chunked 路径由 Task 1 的校验保护。
const MAX_HEADER_BUF: usize = 64 * 1024;

pub enum ParserMode {
    Request,
    Response,
}

pub struct HttpParser {
    mode: ParserMode,
    pub buf: Vec<u8>,
    headers_parsed: bool,
    is_chunked: bool,
    expected_body_len: Option<usize>,
    body_received: usize,
}

impl HttpParser {
    pub fn new(mode: ParserMode) -> Self {
        Self {
            mode,
            buf: Vec::new(),
            headers_parsed: false,
            is_chunked: false,
            expected_body_len: None,
            body_received: 0,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Option<ParsedMessage>, String> {
        let has_new_data = !data.is_empty();
        let has_existing_data = !self.buf.is_empty();
        self.buf.extend_from_slice(data);
        if has_new_data || has_existing_data {
            log::debug!("HttpParser: feed called with {} bytes, total buf len: {}, headers_parsed: {}", data.len(), self.buf.len(), self.headers_parsed);
        }
        
        // headers 未解析完成前限制缓冲大小：对端只要一直不发结尾空行
        // 就能把内存撑爆，并让后续 feed 反复在坏数据上失败。
        if !self.headers_parsed && self.buf.len() > MAX_HEADER_BUF {
            return Err(format!(
                "Header section exceeds {}KB limit",
                MAX_HEADER_BUF / 1024
            ));
        }

        if !self.headers_parsed {
            match self.mode {
                ParserMode::Request => self.try_parse_request_headers(),
                ParserMode::Response => self.try_parse_response_headers(),
            }
        } else {
            self.try_parse_body()
        }
    }

    fn try_parse_request_headers(&mut self) -> Result<Option<ParsedMessage>, String> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        
        match req.parse(&self.buf) {
            Ok(httparse::Status::Complete(amt)) => {
                let mut parsed_headers = HashMap::new();
                for header in req.headers {
                    let name = header.name.to_lowercase();
                    let value = String::from_utf8_lossy(header.value).to_string();
                    parsed_headers.insert(name, value);
                }

                self.is_chunked = parsed_headers.get("transfer-encoding").map(|v| v.to_lowercase().contains("chunked")).unwrap_or(false);
                if !self.is_chunked {
                    self.expected_body_len = parsed_headers
                        .get("content-length")
                        .and_then(|v| v.parse::<usize>().ok());
                    // For requests, no content-length means no body
                    if self.expected_body_len.is_none() {
                        self.expected_body_len = Some(0);
                    }
                }

                self.headers_parsed = true;
                let method = req.method.ok_or("Missing method")?.to_string();
                let path = req.path.ok_or("Missing path")?.to_string();
                let version = req.version.ok_or("Missing version")?;
                let is_connect = method.to_uppercase() == "CONNECT";
                
                let message = ParsedMessage {
                    method: Some(method),
                    path: Some(path),
                    status: None,
                    version: version as i32,
                    headers: Some(parsed_headers),
                    trailers: None,
                    body: Vec::new(),
                    complete: false,
                    is_headers: true,
                    is_connect,
                };
                
                self.buf.drain(0..amt);
                
                // Body data remains in self.buf.
                // The next feed() call (e.g. from JS while loop) will pick it up.
                
                // If expected body is 0 and not chunked, it's complete
                let mut final_msg = message;
                if self.expected_body_len == Some(0) && !self.is_chunked {
                    final_msg.complete = true;
                    self.reset();
                }

                Ok(Some(final_msg))
            }
            Ok(httparse::Status::Partial) => Ok(None),
            Err(e) => Err(format!("Parse error: {}", e)),
        }
    }

    fn try_parse_response_headers(&mut self) -> Result<Option<ParsedMessage>, String> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut res = httparse::Response::new(&mut headers);
        
        match res.parse(&self.buf) {
            Ok(httparse::Status::Complete(amt)) => {
                let mut parsed_headers = HashMap::new();
                for header in res.headers {
                    let name = header.name.to_lowercase();
                    let value = String::from_utf8_lossy(header.value).to_string();
                    parsed_headers.insert(name, value);
                }

                let status = res.code.ok_or("Missing status code")?;
                let version = res.version.ok_or("Missing version")?;
                
                let is_info = status >= 100 && status < 200 && status != 101;

                if !is_info {
                    self.is_chunked = parsed_headers.get("transfer-encoding").map(|v| v.to_lowercase().contains("chunked")).unwrap_or(false);
                    if !self.is_chunked {
                        self.expected_body_len = parsed_headers
                            .get("content-length")
                            .and_then(|v| v.parse::<usize>().ok());
                        // For responses, no content-length means read until connection close (indefinite)
                        // so we keep expected_body_len as None
                    }
                    self.headers_parsed = true;
                }

                let message = ParsedMessage {
                    method: None,
                    path: None,
                    status: Some(status),
                    version: version as i32,
                    headers: Some(parsed_headers),
                    trailers: None,
                    body: Vec::new(),
                    complete: false,
                    is_headers: true,
                    is_connect: false,
                };
                
                self.buf.drain(0..amt);

                let mut final_msg = message;
                if is_info {
                    log::debug!("HttpParser: 1xx info response (status={})", status);
                    final_msg.complete = true;
                    self.reset();
                } else if self.expected_body_len == Some(0) && !self.is_chunked {
                    final_msg.complete = true;
                    self.reset();
                }

                Ok(Some(final_msg))
            }
            Ok(httparse::Status::Partial) => Ok(None),
            Err(e) => Err(format!("Parse error: {}", e)),
        }
    }

    fn try_parse_body(&mut self) -> Result<Option<ParsedMessage>, String> {
        if self.is_chunked {
            self.try_parse_chunked_incremental()
        } else {
            let max_chunk_size = MAX_READ_CHUNK;
            let to_read = if let Some(expected) = self.expected_body_len {
                std::cmp::min(self.buf.len(), expected.saturating_sub(self.body_received))
            } else {
                self.buf.len()
            };
            let to_read = std::cmp::min(to_read, max_chunk_size);
            
            if to_read == 0 && self.buf.is_empty() {
                return Ok(None);
            }

            let body = self.buf.drain(0..to_read).collect::<Vec<u8>>();
            self.body_received += body.len();
            
            let complete = if let Some(expected) = self.expected_body_len {
                self.body_received >= expected
            } else {
                false // Indefinite response, only complete on EOF (which we don't know here yet)
            };
            let msg = ParsedMessage {
                method: None,
                path: None,
                status: None,
                version: 0,
                headers: None,
                trailers: None,
                body,
                complete,
                is_headers: false,
                is_connect: false,
            };
            
            if complete {
                self.reset();
            }
            
            Ok(Some(msg))
        }
    }

    fn try_parse_chunked_incremental(&mut self) -> Result<Option<ParsedMessage>, String> {
        let mut body = Vec::new();
        let mut trailers = None;
        let mut complete = false;

        loop {
            // Find CRLF for chunk length
            let mut line_end = None;
            if self.buf.len() < 3 { break; } // Need at least "0\r\n"
            for i in 0..self.buf.len().saturating_sub(1) {
                if self.buf[i] == b'\r' && self.buf[i+1] == b'\n' {
                    line_end = Some(i);
                    break;
                }
            }
            
            let env_end = match line_end {
                Some(e) => e,
                None => break,
            };

            let len_str = std::str::from_utf8(&self.buf[0..env_end]).map_err(|e| e.to_string())?;
            // 去掉 chunk extension（"a;foo=bar" → "a"）
            let len_part = len_str.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(len_part, 16).map_err(|e| e.to_string())?;
            // 对端可控的长度必须限幅，否则后续算术会回绕
            if chunk_len > MAX_CHUNK_LEN {
                return Err(format!("Chunk length {} exceeds limit {}", chunk_len, MAX_CHUNK_LEN));
            }
            
            if chunk_len == 0 {
                // End of chunks. Wait for optional Trailers + final \r\n
                let mut trailers_span = [httparse::EMPTY_HEADER; 16];
                // env_end is the index of \r in "0\r\n". 
                // Trailers follow after "\r\n", so at env_end + 2.
                if self.buf.len() < env_end + 2 { break; }
                let parse_res = httparse::parse_headers(&self.buf[env_end+2..], &mut trailers_span);
                
                match parse_res {
                    Ok(httparse::Status::Complete(n)) => {
                        let offset = n.0;
                        let mut trailers_map = HashMap::new();
                        for h in trailers_span.iter().take_while(|h| !h.name.is_empty()) {
                            trailers_map.insert(
                                h.name.to_lowercase(),
                                String::from_utf8_lossy(h.value).to_string(),
                            );
                        }
                        trailers = Some(trailers_map);
                        self.buf.drain(0..env_end + 2 + offset);
                        complete = true;
                        break;
                    }
                    Ok(httparse::Status::Partial) => {
                        break; // Need more data
                    }
                    Err(_) => {
                        // Fallback: just expect \r\n
                        if self.buf.len() >= env_end + 4 {
                            self.buf.drain(0..env_end + 4);
                            complete = true;
                        }
                        break;
                    }
                }
            }
            
            // 用 checked_add 计算边界：即便上限校验被绕过也不会静默回绕
            let data_start = env_end + 2;
            let data_end = match data_start.checked_add(chunk_len) {
                Some(v) => v,
                None => return Err("Chunk length overflow".to_string()),
            };
            let needed = match data_end.checked_add(2) {
                Some(v) => v,
                None => return Err("Chunk length overflow".to_string()),
            };
            if self.buf.len() < needed {
                break; // Partial chunk
            }
            // chunk 数据后必须是 CRLF
            if self.buf[data_end] != b'\r' || self.buf[data_end + 1] != b'\n' {
                return Err("Missing CRLF after chunk data".to_string());
            }

            body.extend_from_slice(&self.buf[data_start..data_end]);
            self.buf.drain(0..needed);
            
            if body.len() >= MAX_READ_CHUNK {
                break;
            }
        }

        if body.is_empty() && !complete {
            return Ok(None);
        }

        log::debug!("HttpParser: emitting chunked body (len={}, complete={})", body.len(), complete);
        let msg = ParsedMessage {
            method: None,
            path: None,
            status: None,
            version: 0,
            headers: None,
            trailers,
            body,
            complete,
            is_headers: false,
            is_connect: false,
        };

        if complete {
            self.reset();
        }

        Ok(Some(msg))
    }

    fn reset(&mut self) {
        self.headers_parsed = false;
        self.is_chunked = false;
        self.expected_body_len = None;
        self.body_received = 0;
    }
}

#[derive(Serialize)]
pub struct ParsedMessage {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub version: i32,
    pub headers: Option<HashMap<String, String>>,
    pub trailers: Option<HashMap<String, String>>,
    #[serde(skip)]
    pub body: Vec<u8>,
    pub complete: bool,
    pub is_headers: bool,
    pub is_connect: bool,
}

pub struct HttpParserState {
    pub parser: HttpParser,
    /// Queue of parsed messages (JSON metadata, Body bytes) waiting to be returned
    pub pending_messages: Vec<(String, Vec<u8>)>,
    /// Last body removed from the queue, temporarily held for C++ retrieval
    pub last_body: Option<Vec<u8>>,
}

impl HttpParserState {
    pub fn new(mode: ParserMode) -> Self {
        Self {
            parser: HttpParser::new(mode),
            pending_messages: Vec::new(),
            last_body: None,
        }
    }
}
