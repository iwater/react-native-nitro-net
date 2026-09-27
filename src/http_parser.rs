use httparse;
use serde::Serialize;
use serde_json::Value;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::collections::VecDeque;

const MAX_READ_CHUNK: usize = 256 * 1024;

/// 单个 chunk 的最大长度。chunk 长度由对端控制，必须设上限：
/// 否则 `env_end + 2 + chunk_len + 2` 会回绕绕过长度检查，导致 slice 越界 panic。
const MAX_CHUNK_LEN: usize = 64 * 1024 * 1024;

/// head 段（尚未解析完成前）的大小上限，对齐 node 的 `http.maxHeaderSize`。
///
/// ⚠️ **计的是整个 head**（请求行 + 全部 header + 结尾空行），不是单个 header，
/// 也不是 header 的**个数**。node v22.12.0 实测：
///   · 单行 header 取值 16370B（head 16377B）→ 200；16380B（head 16387B）→ 拒
///   · 17 个 header 共 16203B → 200；18 个共 17214B → 拒
///   · **2002 个**极小 header（共 16035B）→ **200** ⇒ node 没有个数上限，
///     「上限是 2000 个」那个印象是错的（2000 是 `server.maxHeadersCount` 那个
///     user-land 的截断阈值，不是解析器的拒绝阈值）
///   · 超长 path（请求行 16427B）→ 拒 ⇒ **请求行也算在 head 里**
///
/// ⚠️ 判定必须用 **head 长度**而不是 `buf.len()`：同一个 read chunk 里可能同时含
/// head 与 body，用 `buf.len()` 会把大 body 的 POST 误判成 header 超限。
/// 实测：200KB body 单次 write 能通过旧的 64KB 检查，只是因为读取分片恰好没超过
/// 64KB —— 把阈值换成 16384 就会误伤。
const MAX_HEADER_SIZE: usize = 16 * 1024;

/// head 的结束标记。第一个出现的位置就是 head 的末尾（body 不可能排在它前面）。
const HEAD_TERMINATOR: &[u8] = b"\r\n\r\n";

pub enum ParserMode {
    Request,
    Response,
}

/// 插入一个 header，保留同名重复项。
///
/// 以前这里是 `HashMap::insert`，同名 header 后者覆盖前者 —— 多个 `Set-Cookie`
/// 只剩最后一个（R-M8）。规则对齐 Node 的 `IncomingMessage.headers` 语义：
///
/// - `set-cookie` 重复时存成数组（每个值一项，顺序保留）；
/// - 其余 header 按 RFC 7230 用 `", "` 拼接成单个字符串（这类字段本身就是逗号分隔列表）。
///
/// 已知边界（既有行为，本次不扩大范围）：重复的 `content-length` 拼接后解析不出数字，
/// 请求侧因而被当成"无 body"；修复前是"后者覆盖前者"。两者都不足以防住 CL 走私，
/// 真要收紧需要在解析层显式拒绝重复的 content-length。
fn insert_header(map: &mut HashMap<String, Value>, name: String, value: String) {
    match map.entry(name) {
        Entry::Vacant(e) => {
            e.insert(Value::String(value));
        }
        Entry::Occupied(mut e) => {
            let is_cookie = e.key() == "set-cookie";
            let existing = e.get_mut();
            if is_cookie {
                match existing {
                    Value::Array(arr) => arr.push(Value::String(value)),
                    Value::String(s) => {
                        let first = std::mem::take(s);
                        *existing = Value::Array(vec![Value::String(first), Value::String(value)]);
                    }
                    _ => {}
                }
            } else if let Value::String(s) = existing {
                s.push_str(", ");
                s.push_str(&value);
            }
        }
    }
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

    /// 当前缓冲里**属于 head 的字节数**：找到 `\r\n\r\n` 就截止到它（含），
    /// 否则整段缓冲都还算 head（结尾空行尚未到达）。
    ///
    /// 用这个而不是 `buf.len()`，是为了在「head 与 body 同处一个 chunk」时
    /// 不把 body 算进 head 大小（见 `MAX_HEADER_SIZE` 的注释）。
    /// 第一个 `\r\n\r\n` 一定就是 head 的末尾 —— body 排在它之后。
    fn head_len(&self) -> usize {
        match self
            .buf
            .windows(HEAD_TERMINATOR.len())
            .position(|w| w == HEAD_TERMINATOR)
        {
            Some(i) => i + HEAD_TERMINATOR.len(),
            None => self.buf.len(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Option<ParsedMessage>, String> {
        let has_new_data = !data.is_empty();
        let has_existing_data = !self.buf.is_empty();
        self.buf.extend_from_slice(data);
        if has_new_data || has_existing_data {
            log::debug!("HttpParser: feed called with {} bytes, total buf len: {}, headers_parsed: {}", data.len(), self.buf.len(), self.headers_parsed);
        }
        
        // head 未解析完成前限制它的大小：对端只要一直不发结尾空行，坏数据就会留在
        // buf 里反复失败并无界增长（R-H4）；而发得太大时 node 也会按
        // `http.maxHeaderSize` 拒掉（`HPE_HEADER_OVERFLOW` ⇒ 431）。
        // body 阶段不设限：body 会被逐 chunk drain，chunked 路径由 Task 1 的校验保护。
        if !self.headers_parsed {
            let head_len = self.head_len();
            if head_len > MAX_HEADER_SIZE {
                // 错误码对齐 node 的 http_parser（`HPE_HEADER_OVERFLOW`）：上层据此回
                // **431** 而不是 400。冒号后是人类可读说明，上层只取码。
                return Err(format!(
                    "HPE_HEADER_OVERFLOW: head section is {} bytes, exceeds {} bytes",
                    head_len, MAX_HEADER_SIZE
                ));
            }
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
                    insert_header(&mut parsed_headers, name, value);
                }

                self.is_chunked = parsed_headers
                    .get("transfer-encoding")
                    .and_then(|v| v.as_str())
                    .map(|v| v.to_lowercase().contains("chunked"))
                    .unwrap_or(false);
                if !self.is_chunked {
                    self.expected_body_len = parsed_headers
                        .get("content-length")
                        .and_then(|v| v.as_str())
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
                // RFC 9110 §7.8 的升级请求：**同时**带 `Upgrade` 头和 `Connection: upgrade`。
                // Node v22.22.2 实测就是这个判定（缺任一个都走普通请求）：
                //   Upgrade + Connection: Upgrade          → 'upgrade' 事件，head=尾随字节
                //   Upgrade + Connection: keep-alive       → 普通请求
                //   只有 Upgrade 头 / 只有 Connection: Upgrade → 普通请求
                // 比上层 TS 的判定**更严**（TS 只看 `headers['upgrade']`）→ 缺
                // `Connection: upgrade` 的畸形请求 head 会是空的，但这样才不会误吃
                // 流水线里的下一条报文。
                let is_upgrade = parsed_headers.contains_key("upgrade")
                    && parsed_headers
                        .get("connection")
                        .and_then(|v| v.as_str())
                        .map(|v| v.to_lowercase().contains("upgrade"))
                        .unwrap_or(false);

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
                    // CONNECT 之后是**不透明隧道字节流**，不再是 HTTP 报文。切分点之后
                    // 未消费的字节必须交出去 —— 它在 Node 里就是 `'connect'` 事件的
                    // `head` 参数。不交的话会永远滞留在本 parser 的 `buf` 里：
                    // `feed()` 只 drain 掉请求头那 `amt` 字节，而 `reset()` 不清 buf，
                    // 于是这批字节既拿不到也**不报错**（静默丢失，R5/R7）。
                    //
                    // 这里借用既有的 `body` 通道把它带出去（C++/TS 已经在读
                    // `result.body`），于是不需要新增 FFI、不需要动 cbindgen / nitrogen。
                    // 对 CONNECT / 升级请求而言"body"与"head"本就是同一批字节。
                    //
                    // ⚠️ **只对这两种做**：普通「无 body」请求后面的字节很可能是
                    // 流水线里的下一条报文，抽干 buf 会把它吃掉。
                    if is_connect || is_upgrade {
                        final_msg.body = self.buf.drain(..).collect();
                    }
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
                    insert_header(&mut parsed_headers, name, value);
                }

                let status = res.code.ok_or("Missing status code")?;
                let version = res.version.ok_or("Missing version")?;
                
                let is_info = (100..200).contains(&status) && status != 101;
                // 204/304 按 RFC 9110 **不带 body**：304 的 Content-Length 描述的是被省略的
                // 表示、204 也可能带上它，若照字面去等 body，响应永远不会 complete（R-M8）。
                // HEAD 同样无 body，但解析器不知道请求方法 —— 那部分由 TS 客户端按方法判定。
                let no_body_status = status == 204 || status == 304;

                if !is_info {
                    if !no_body_status {
                        self.is_chunked = parsed_headers
                            .get("transfer-encoding")
                            .and_then(|v| v.as_str())
                            .map(|v| v.to_lowercase().contains("chunked"))
                            .unwrap_or(false);
                        if !self.is_chunked {
                            self.expected_body_len = parsed_headers
                                .get("content-length")
                                .and_then(|v| v.as_str())
                                .and_then(|v| v.parse::<usize>().ok());
                            // For responses, no content-length means read until connection close (indefinite)
                            // so we keep expected_body_len as None
                        }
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
                } else if no_body_status {
                    log::debug!("HttpParser: {} response carries no body, completing at headers", status);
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
                            insert_header(
                                &mut trailers_map,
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
    /// 单值 header 为 `Value::String`；重复的 `set-cookie` 为 `Value::Array`（其他按 RFC 7230 逗号拼接）。
    pub headers: Option<HashMap<String, Value>>,
    /// trailers 与 headers 走同一套重复处理规则（见 `insert_header`）。
    pub trailers: Option<HashMap<String, Value>>,
    #[serde(skip)]
    pub body: Vec<u8>,
    pub complete: bool,
    pub is_headers: bool,
    pub is_connect: bool,
}

pub struct HttpParserState {
    pub parser: HttpParser,
    /// Queue of parsed messages (JSON metadata, Body bytes) waiting to be returned
    ///
    /// FIFO：只从**头部**取（R-L9）。原来是 `Vec` + `remove(0)`，每次取都要把剩余元素
    /// 整体前移；换成 `VecDeque` 后取头部是 O(1)。
    /// ⚠️ 收益是**常数级**：这个队列的长度受"一次 feed 能解析出几条消息"限制（pipeline
    /// 场景最多几十条），`remove(0)` 的 memcpy 也就是几十个指针 —— 改成 VecDeque
    /// 是为了不再留一个明显写错数据结构的点，不是因为它能提速。
    pub pending_messages: VecDeque<(String, Vec<u8>)>,
    /// Last body removed from the queue, temporarily held for C++ retrieval
    pub last_body: Option<Vec<u8>>,
}

impl HttpParserState {
    pub fn new(mode: ParserMode) -> Self {
        Self {
            parser: HttpParser::new(mode),
            pending_messages: VecDeque::new(),
            last_body: None,
        }
    }
}
