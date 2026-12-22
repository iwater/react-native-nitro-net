use httparse;
use std::collections::VecDeque;
use std::fmt::Write as _;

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

/// httparse 的错误 → node `clientError` 的 `err.code` + `err.message`。
///
/// 返回值形如 `"<HPE 码>: <node 的 message 原文>"`；上层（TS）按**第一个冒号**切开，
/// 分别填进 `err.code` 与 `err.message`。node 的 message 文本逐字取自
/// `lib/_http_common.js` 的 `HPE_*` 表（v22.12.0 实测，见 parity 用例的对照表）。
///
/// ⚠️ **不可能逐案对齐**：httparse 只给 7 个**粗粒度**变体，而 node（llhttp）按
/// **状态机位置**报码 —— 同一个 `Token` 在方法位置是 `HPE_INVALID_METHOD`、
/// 在 header 名位置是 `HPE_INVALID_HEADER_TOKEN`。所以这里先用
/// 「解析到哪一步」反推位置：`method` / `path` / `version` 里**第一个还是 None 的**
/// 就是出错的那一格，三格都填上了才按变体分类（那必是 header 阶段）。
///
/// 已实测**对不上**的两格（parity 用例里按「允许差异」登记，不要当成 bug）：
///   · `GE T / HTTP/1.1`（方法里带空格）：httparse 当成 方法=`GE`、path=` T /`、
///     版本非法 ⇒ 本侧报 `HPE_INVALID_VERSION`，而 node 报 `HPE_INVALID_METHOD`；
///   · header 个数超过本侧 64 槽：node **没有**这个上限（实测它接受 2002 个，
///     只有 head **字节数**上限）⇒ `HPE_TOO_MANY_HEADERS` 是**本侧特有**的码，
///     node 永远不会给出它。
fn node_parse_error(
    e: httparse::Error,
    method: Option<&str>,
    path: Option<&str>,
    version: Option<u8>,
) -> String {
    // —— 请求行阶段：按「还没填上的第一格」定位（比 httparse 的变体准）
    if method.is_none() {
        return "HPE_INVALID_METHOD: Parse Error: Invalid method encountered".to_string();
    }
    if path.is_none() {
        return "HPE_INVALID_URL: Parse Error: Invalid char in url path".to_string();
    }
    if version.is_none() {
        return "HPE_INVALID_VERSION: Parse Error: Invalid HTTP version".to_string();
    }
    // —— header 阶段
    match e {
        httparse::Error::HeaderName => {
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Invalid header token".to_string()
        }
        httparse::Error::HeaderValue => {
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Invalid header value char".to_string()
        }
        // obs-fold（折行续接）在 node 上就是这条 —— 实测
        // `X: v\r\n\tfolded` → `Unexpected whitespace after header value`
        httparse::Error::NewLine => {
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Unexpected whitespace after header value"
                .to_string()
        }
        httparse::Error::Token => {
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Invalid header token".to_string()
        }
        httparse::Error::TooManyHeaders => {
            "HPE_TOO_MANY_HEADERS: Parse Error: Too many headers".to_string()
        }
        httparse::Error::Status => {
            "HPE_INVALID_STATUS: Parse Error: Invalid response status".to_string()
        }
        httparse::Error::Version => {
            "HPE_INVALID_VERSION: Parse Error: Invalid HTTP version".to_string()
        }
    }
}

/// 响应解析（客户端方向）的错误 → node 的错误码 + message。
///
/// 与 [`node_parse_error`] 同构，但响应行只有「版本 / 状态码」两格可用来定位。
fn node_response_parse_error(
    e: httparse::Error,
    version: Option<u8>,
    code: Option<u16>,
) -> String {
    if version.is_none() {
        return "HPE_INVALID_VERSION: Parse Error: Invalid HTTP version".to_string();
    }
    if code.is_none() {
        return "HPE_INVALID_STATUS: Parse Error: Invalid response status".to_string();
    }
    node_parse_error(e, Some(""), Some(""), Some(0))
}

pub enum ParserMode {
    Request,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderValue {
    Single(String),
    Multi(Vec<HeaderValue>),
}

impl HeaderValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            HeaderValue::Single(s) => Some(s.as_str()),
            HeaderValue::Multi(_) => None,
        }
    }

    pub fn is_string(&self) -> bool {
        matches!(self, HeaderValue::Single(_))
    }

    pub fn as_array(&self) -> Option<&[HeaderValue]> {
        match self {
            HeaderValue::Multi(arr) => Some(arr.as_slice()),
            HeaderValue::Single(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderMap(Vec<(String, HeaderValue)>);

impl HeaderMap {
    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub fn from_vec(v: Vec<(String, HeaderValue)>) -> Self {
        Self(v)
    }

    pub fn get(&self, name: &str) -> Option<&HeaderValue> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    pub fn contains_key(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (String, HeaderValue)> {
        self.0.iter()
    }

    /// 插入一个 header，保留同名重复项。
    ///
    /// - `set-cookie` 重复时存成数组（每个值一项，顺序保留）；
    /// - 其余 header 按 RFC 7230 用 `", "` 拼接成单个字符串。
    pub fn insert_header(&mut self, name: String, value: String) {
        if let Some((_, existing)) = self.0.iter_mut().find(|(k, _)| *k == name) {
            if name == "set-cookie" {
                match existing {
                    HeaderValue::Multi(arr) => arr.push(HeaderValue::Single(value)),
                    HeaderValue::Single(s) => {
                        let first = std::mem::take(s);
                        *existing = HeaderValue::Multi(vec![
                            HeaderValue::Single(first),
                            HeaderValue::Single(value),
                        ]);
                    }
                }
            } else if let HeaderValue::Single(s) = existing {
                s.push_str(", ");
                s.push_str(&value);
            }
        } else {
            self.0.push((name, HeaderValue::Single(value)));
        }
    }
}

fn find_header<'a>(map: &'a HeaderMap, name: &str) -> Option<&'a str> {
    map.get(name).and_then(|v| v.as_str())
}

fn has_header(map: &HeaderMap, name: &str) -> bool {
    map.contains_key(name)
}

fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn collect_headers(raw: &[httparse::Header<'_>]) -> (HeaderMap, Vec<String>) {
    let mut parsed_headers = HeaderMap::with_capacity(raw.len());
    let mut raw_headers = Vec::with_capacity(raw.len() * 2);
    for header in raw {
        let original_name = header.name.to_string();
        let name = if header.name.is_ascii() {
            header.name.to_ascii_lowercase()
        } else {
            header.name.to_lowercase()
        };
        let value = String::from_utf8_lossy(header.value).into_owned();
        raw_headers.push(original_name);
        raw_headers.push(value.clone());
        parsed_headers.insert_header(name, value);
    }
    (parsed_headers, raw_headers)
}

fn drain_consumed(buf: &mut Vec<u8>, consumed: usize) {
    if consumed >= buf.len() {
        buf.clear();
    } else if consumed > 0 {
        buf.drain(0..consumed);
    }
}

pub struct HttpParser {
    mode: ParserMode,
    pub buf: Vec<u8>,
    headers_parsed: bool,
    is_chunked: bool,
    expected_body_len: Option<usize>,
    body_received: usize,
    max_header_size: usize,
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
            max_header_size: MAX_HEADER_SIZE,
        }
    }

    pub fn set_max_header_size(&mut self, max_header_size: usize) {
        self.max_header_size = max_header_size;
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

    /// head 是否已经**收全**（结尾空行已到）。
    ///
    /// ⚠️ 目前**没有调用点**，而且这是刻意的：曾经想用它兜「head 收全了但 httparse 只说
    /// `Partial`」这种**假设的**组合，直接测 httparse 发现**这种组合不存在** ——
    /// 对 `\x00\x01\x02 not-a-request\r\n\r\n`、`HTTP/1.1 200 OK\r\n\r\n`、
    /// `GET /a\x00b HTTP/1.1…`（path 含 NUL）它**一律返回 `Err(Token)`**，从不 `Partial`。
    /// 留着这个方法是为了下次有人再想加那道兜底时能一眼看到「已经测过、不存在」。
    /// **别在没重新测的情况下把它接进 `feed()`。**
    #[allow(dead_code)]
    fn head_complete(&self) -> bool {
        self.buf
            .windows(HEAD_TERMINATOR.len())
            .any(|w| w == HEAD_TERMINATOR)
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
            if self.max_header_size > 0 && head_len > self.max_header_size {
                // 错误码对齐 node 的 http_parser（`HPE_HEADER_OVERFLOW`）：上层据此回
                // **431** 而不是 400。message 用 node 的**原文**（不带字节数 —— node 也不带），
                // 具体字节数只进日志：`err.message` 是要与 node 逐字比对的判据。
                log::debug!(
                    "HttpParser: head section is {} bytes, exceeds {}",
                    head_len,
                    self.max_header_size
                );
                return Err(
                    "HPE_HEADER_OVERFLOW: Parse Error: Header overflow".to_string()
                );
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
                let (parsed_headers, raw_headers) = collect_headers(req.headers);

                self.is_chunked = find_header(&parsed_headers, "transfer-encoding")
                    .map(|v| contains_ascii_ci(v, b"chunked"))
                    .unwrap_or(false);
                if !self.is_chunked {
                    self.expected_body_len = find_header(&parsed_headers, "content-length")
                        .and_then(|v| v.parse::<usize>().ok());
                    // For requests, no content-length means no body
                    if self.expected_body_len.is_none() {
                        self.expected_body_len = Some(0);
                    }
                }

                self.headers_parsed = true;
                let method = req.method.ok_or("Missing method")?.to_string();
                let path = req.path.ok_or("Missing path")?.to_string();
                // node `checkInvalidPathChars`：path 只允许 `\u0021-\u00ff`（空格与控制字符非法）。
                if path.bytes().any(|b| b < 0x21) {
                    return Err(
                        "HPE_INVALID_URL: Parse Error: Invalid char in url path".to_string()
                    );
                }
                let version = req.version.ok_or("Missing version")?;
                let is_connect = method.eq_ignore_ascii_case("CONNECT");
                let is_upgrade = has_header(&parsed_headers, "upgrade")
                    && find_header(&parsed_headers, "connection")
                        .map(|v| contains_ascii_ci(v, b"upgrade"))
                        .unwrap_or(false);

                let message = ParsedMessage {
                    method: Some(method),
                    path: Some(path),
                    status: None,
                    version: version as i32,
                    headers: Some(parsed_headers),
                    raw_headers: Some(raw_headers),
                    trailers: None,
                    raw_trailers: None,
                    body: Vec::new(),
                    complete: false,
                    is_headers: true,
                    is_connect,
                };
                
                drain_consumed(&mut self.buf, amt);
                
                // Body data remains in self.buf.
                // The next feed() call (e.g. from JS while loop) will pick it up.
                
                // If expected body is 0 and not chunked, it's complete
                let mut final_msg = message;
                if self.expected_body_len == Some(0) && !self.is_chunked {
                    final_msg.complete = true;
                    if is_connect || is_upgrade {
                        final_msg.body = std::mem::take(&mut self.buf);
                    }
                    self.reset();
                }

                Ok(Some(final_msg))
            }
            Ok(httparse::Status::Partial) => Ok(None),
            // 用「已经填到哪一格」反推错误位置（httparse 的变体太粗），见 `node_parse_error`
            Err(e) => Err(node_parse_error(e, req.method, req.path, req.version)),
        }
    }

    fn try_parse_response_headers(&mut self) -> Result<Option<ParsedMessage>, String> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut res = httparse::Response::new(&mut headers);
        
        match res.parse(&self.buf) {
            Ok(httparse::Status::Complete(amt)) => {
                let (parsed_headers, raw_headers) = collect_headers(res.headers);

                let status = res.code.ok_or("Missing status code")?;
                let version = res.version.ok_or("Missing version")?;
                
                let is_info = (100..200).contains(&status) && status != 101;
                // 204/304 按 RFC 9110 **不带 body**：304 的 Content-Length 描述的是被省略的
                // 表示、204 也可能带上它，若照字面去等 body，响应永远不会 complete（R-M8）。
                // HEAD 同样无 body，但解析器不知道请求方法 —— 那部分由 TS 客户端按方法判定。
                let no_body_status = status == 204 || status == 304;

                if !is_info {
                    if !no_body_status {
                        self.is_chunked = find_header(&parsed_headers, "transfer-encoding")
                            .map(|v| contains_ascii_ci(v, b"chunked"))
                            .unwrap_or(false);
                        if !self.is_chunked {
                            self.expected_body_len = find_header(&parsed_headers, "content-length")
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
                    raw_headers: Some(raw_headers),
                    trailers: None,
                    raw_trailers: None,
                    body: Vec::new(),
                    complete: false,
                    is_headers: true,
                    is_connect: false,
                };
                
                drain_consumed(&mut self.buf, amt);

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
            Err(e) => Err(node_response_parse_error(e, res.version, res.code)),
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

            let body = if to_read >= self.buf.len() {
                std::mem::take(&mut self.buf)
            } else {
                self.buf.drain(0..to_read).collect::<Vec<u8>>()
            };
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
                raw_headers: None,
                trailers: None,
                raw_trailers: None,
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
        let mut raw_trailers = None;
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
                        let used = trailers_span
                            .iter()
                            .take_while(|h| !h.name.is_empty())
                            .count();
                        let (trailers_map, raw) = collect_headers(&trailers_span[..used]);
                        raw_trailers = Some(raw);
                        trailers = Some(trailers_map);
                        drain_consumed(&mut self.buf, env_end + 2 + offset);
                        complete = true;
                        break;
                    }
                    Ok(httparse::Status::Partial) => {
                        break; // Need more data
                    }
                    Err(_) => {
                        // Fallback: just expect \r\n
                        if self.buf.len() >= env_end + 4 {
                            drain_consumed(&mut self.buf, env_end + 4);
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
            drain_consumed(&mut self.buf, needed);
            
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
            raw_headers: None,
            trailers,
            raw_trailers,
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

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\x08' => Some("\\b"),
            b'\x0c' => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0..=0x1f => None,
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        if let Some(e) = esc {
            out.push_str(e);
        } else {
            let _ = write!(out, "\\u{:04x}", b);
        }
        start = i + 1;
    }
    if start < s.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

fn write_json_headers(out: &mut String, headers: &HeaderMap) {
    out.push('{');
    for (i, (k, v)) in headers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        match v {
            HeaderValue::Single(s) => write_json_str(out, s),
            HeaderValue::Multi(arr) => {
                out.push('[');
                for (j, item) in arr.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    if let Some(s) = item.as_str() {
                        write_json_str(out, s);
                    }
                }
                out.push(']');
            }
        }
    }
    out.push('}');
}

fn write_json_str_array(out: &mut String, arr: &[String]) {
    out.push('[');
    for (i, s) in arr.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_json_str(out, s);
    }
    out.push(']');
}

pub struct ParsedMessage {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub version: i32,
    /// 单值 header 为 `HeaderValue::Single`；重复的 `set-cookie` 为 `HeaderValue::Multi`。
    pub headers: Option<HeaderMap>,
    /// Node 的 `rawHeaders`：原始大小写、原始顺序、重复项各占一项的扁平数组。
    /// 只在 headers 消息上为 `Some`，body/trailer 消息为 `None`。
    pub raw_headers: Option<Vec<String>>,
    /// trailers 与 headers 走同一套重复处理规则（见 `HeaderMap::insert_header`）。
    pub trailers: Option<HeaderMap>,
    /// Node 的 `rawTrailers`：原始大小写、原始顺序、重复项各占一项的扁平数组。
    pub raw_trailers: Option<Vec<String>>,
    pub body: Vec<u8>,
    pub complete: bool,
    pub is_headers: bool,
    pub is_connect: bool,
}

impl ParsedMessage {
    pub fn to_json_string(&self, has_more: bool) -> String {
        let cap = if self.is_headers { 384 } else { 96 };
        let mut out = String::with_capacity(cap);
        out.push('{');
        if let Some(method) = &self.method {
            out.push_str("\"method\":");
            write_json_str(&mut out, method);
            out.push(',');
        }
        if let Some(path) = &self.path {
            out.push_str("\"path\":");
            write_json_str(&mut out, path);
            out.push(',');
        }
        if let Some(status) = self.status {
            let _ = write!(out, "\"status\":{},", status);
        }
        let _ = write!(out, "\"version\":{}", self.version);
        if let Some(headers) = &self.headers {
            out.push_str(",\"headers\":");
            write_json_headers(&mut out, headers);
        }
        if let Some(raw_headers) = &self.raw_headers {
            out.push_str(",\"raw_headers\":");
            write_json_str_array(&mut out, raw_headers);
        }
        if let Some(trailers) = &self.trailers {
            out.push_str(",\"trailers\":");
            write_json_headers(&mut out, trailers);
        }
        if let Some(raw_trailers) = &self.raw_trailers {
            out.push_str(",\"raw_trailers\":");
            write_json_str_array(&mut out, raw_trailers);
        }
        let _ = write!(
            out,
            ",\"complete\":{},\"is_headers\":{},\"is_connect\":{},\"has_more\":{}}}",
            self.complete, self.is_headers, self.is_connect, has_more
        );
        out
    }
}

pub enum PendingParserItem {
    Message(ParsedMessage),
    Serialized(String, Vec<u8>),
    Error(String),
}

pub struct HttpParserState {
    pub parser: HttpParser,
    /// FIFO queue of parsed messages waiting to be popped across FFI
    pub pending_messages: VecDeque<PendingParserItem>,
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

#[cfg(test)]
mod node_error_mapping_tests {
    use super::*;

    fn req_err(e: httparse::Error, m: Option<&str>, p: Option<&str>, v: Option<u8>) -> String {
        node_parse_error(e, m, p, v)
    }

    /// 请求行阶段：按「还没填上的第一格」定位，与 httparse 的粗粒度变体无关。
    #[test]
    fn request_line_position_wins_over_variant() {
        // method 还没填上 ⇒ 一律 INVALID_METHOD（httparse 给的也是 Token）
        assert_eq!(
            req_err(httparse::Error::Token, None, None, None),
            "HPE_INVALID_METHOD: Parse Error: Invalid method encountered"
        );
        // method 有、path 没有 ⇒ INVALID_URL（实测 `GET /a\x00b …` 就是这一格，
        // 且 node 也报 HPE_INVALID_URL）
        assert_eq!(
            req_err(httparse::Error::Token, Some("GET"), None, None),
            "HPE_INVALID_URL: Parse Error: Invalid char in url path"
        );
        // 前两格都有、version 没有 ⇒ INVALID_VERSION
        assert_eq!(
            req_err(httparse::Error::Version, Some("GET"), Some("/"), None),
            "HPE_INVALID_VERSION: Parse Error: Invalid HTTP version"
        );
    }

    /// 三格都填上 ⇒ 必是 header 阶段，按变体分类（文本取自 node v22.12.0 实测）。
    #[test]
    fn header_phase_uses_variant() {
        let filled = (Some("GET"), Some("/"), Some(1));
        assert_eq!(
            req_err(httparse::Error::HeaderName, filled.0, filled.1, filled.2),
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Invalid header token"
        );
        assert_eq!(
            req_err(httparse::Error::HeaderValue, filled.0, filled.1, filled.2),
            "HPE_INVALID_HEADER_TOKEN: Parse Error: Invalid header value char"
        );
        // ⚠️ 本侧特有：node 没有 header 个数上限（实测它接受 2002 个），
        // 所以这个码 node 永远不会给出 —— 别拿它去比对 node。
        assert_eq!(
            req_err(httparse::Error::TooManyHeaders, filled.0, filled.1, filled.2),
            "HPE_TOO_MANY_HEADERS: Parse Error: Too many headers"
        );
    }

    /// 响应方向：只有版本/状态码两格可定位。
    #[test]
    fn response_phase_positions() {
        assert_eq!(
            node_response_parse_error(httparse::Error::Version, None, None),
            "HPE_INVALID_VERSION: Parse Error: Invalid HTTP version"
        );
        assert_eq!(
            node_response_parse_error(httparse::Error::Status, Some(1), None),
            "HPE_INVALID_STATUS: Parse Error: Invalid response status"
        );
    }

    /// 映射出来的串必须**恰好一个**「码: 文本」形状：上层按第一个冒号切，
    /// 文本里再出现冒号（node 的 message 本身就带，如 `Parse Error: …`）不能把码切坏。
    #[test]
    fn code_and_message_split_at_first_colon() {
        let s = req_err(httparse::Error::Token, None, None, None);
        let (code, rest) = s.split_once(':').expect("必须含冒号");
        assert_eq!(code, "HPE_INVALID_METHOD");
        assert_eq!(rest, " Parse Error: Invalid method encountered");
    }
}

#[cfg(test)]
mod serializer_and_has_more_tests {
    use super::*;
    use crate::ffi::{net_http_parser_create, net_http_parser_destroy, net_http_parser_feed};
    use std::ffi::CStr;

    fn feed_ffi(id: u32, input: &[u8]) -> Option<String> {
        let mut buf = vec![0u8; 8192];
        let rc = unsafe {
            net_http_parser_feed(
                id,
                input.as_ptr(),
                input.len(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if rc == 0 {
            return None;
        }
        assert!(rc > 0, "unexpected feed return code: {}", rc);
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) };
        Some(cstr.to_str().unwrap().to_string())
    }

    #[test]
    fn to_json_string_escapes_and_preserves_headers_and_cookies() {
        let mut p = HttpParser::new(ParserMode::Request);
        let raw = concat!(
            "POST /p?a=\"b\"&c=\\d HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "X-Dup: first\r\n",
            "X-Dup: second\r\n",
            "Set-Cookie: a=1\r\n",
            "Set-Cookie: b=\"2\"\r\n",
            "X-Esc: v\t\\q\"z\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        let msg = p.feed(raw.as_bytes()).unwrap().expect("expected parsed message");
        let json = msg.to_json_string(false);
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(v["method"], "POST");
        assert_eq!(v["path"], "/p?a=\"b\"&c=\\d");
        assert_eq!(v["version"], 1);
        assert_eq!(v["complete"], true);
        assert_eq!(v["is_headers"], true);
        assert_eq!(v["is_connect"], false);
        assert_eq!(v["has_more"], false);
        assert_eq!(v["headers"]["x-dup"], "first, second");
        assert_eq!(v["headers"]["set-cookie"], serde_json::json!(["a=1", "b=\"2\""]));
        assert_eq!(v["headers"]["x-esc"], "v\t\\q\"z");
        assert!(v["trailers"].is_null());
        assert!(v["status"].is_null());

        // 直接验证所有控制字符（\x07/\b/\f/\n/\r/\t）都能正确转义并无损往返
        let synthetic = ParsedMessage {
            method: Some("GET".to_string()),
            path: Some("/ctrl".to_string()),
            status: None,
            version: 1,
            headers: Some(HeaderMap::from_vec(vec![(
                "x-ctrl".to_string(),
                HeaderValue::Single("a\x07\x08\x0c\n\r\t\"\\b".to_string()),
            )])),
            raw_headers: None,
            trailers: None,
            raw_trailers: None,
            body: Vec::new(),
            complete: true,
            is_headers: true,
            is_connect: false,
        };
        let sv: serde_json::Value =
            serde_json::from_str(&synthetic.to_json_string(true)).expect("synthetic JSON");
        assert_eq!(sv["headers"]["x-ctrl"], "a\x07\x08\x0c\n\r\t\"\\b");
        assert_eq!(sv["has_more"], true);
    }

    #[test]
    fn to_json_string_serializes_response_and_chunked_trailers() {
        let mut p = HttpParser::new(ParserMode::Response);
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "5\r\nhello\r\n",
            "0\r\n",
            "X-Tr: a\\b\r\n",
            "\r\n"
        );
        let hdr = p.feed(raw.as_bytes()).unwrap().expect("headers");
        let hdr_v: serde_json::Value = serde_json::from_str(&hdr.to_json_string(true)).unwrap();
        assert_eq!(hdr_v["status"], 200);
        assert_eq!(hdr_v["version"], 1);
        assert_eq!(hdr_v["complete"], false);
        assert_eq!(hdr_v["is_headers"], true);
        assert_eq!(hdr_v["has_more"], true);

        let body_msg = p.feed(&[]).unwrap().expect("body+trailers");
        let body_v: serde_json::Value =
            serde_json::from_str(&body_msg.to_json_string(false)).unwrap();
        assert_eq!(body_v["complete"], true);
        assert_eq!(body_v["is_headers"], false);
        assert_eq!(body_v["has_more"], false);
        assert_eq!(body_v["trailers"]["x-tr"], "a\\b");
        assert_eq!(body_v["raw_trailers"], serde_json::json!(["X-Tr", "a\\b"]));
    }

    #[test]
    fn ffi_feed_sets_has_more_for_single_pipelined_and_partial_packets() {
        let id = net_http_parser_create(0);
        // 1) 单包单请求：has_more 应为 false
        let s1 = feed_ffi(id, b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let v1: serde_json::Value = serde_json::from_str(&s1).unwrap();
        assert_eq!(v1["path"], "/one");
        assert_eq!(v1["has_more"], false);

        // 2) 同包两条 pipelined 请求：第 1 条 has_more == true，第 2 条 has_more == false
        let pipe = b"GET /p1 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /p2 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let sp1 = feed_ffi(id, pipe).unwrap();
        let vp1: serde_json::Value = serde_json::from_str(&sp1).unwrap();
        assert_eq!(vp1["path"], "/p1");
        assert_eq!(vp1["has_more"], true);

        let sp2 = feed_ffi(id, &[]).unwrap();
        let vp2: serde_json::Value = serde_json::from_str(&sp2).unwrap();
        assert_eq!(vp2["path"], "/p2");
        assert_eq!(vp2["has_more"], false);

        // 3) 1 条完整 + 第 2 条半截：第 1 条 has_more == false；补齐后再产出第 2 条
        let mixed = b"GET /full HTTP/1.1\r\nHost: localhost\r\n\r\nGET /part";
        let sm1 = feed_ffi(id, mixed).unwrap();
        let vm1: serde_json::Value = serde_json::from_str(&sm1).unwrap();
        assert_eq!(vm1["path"], "/full");
        assert_eq!(vm1["has_more"], false);
        assert!(feed_ffi(id, &[]).is_none());

        let sm2 = feed_ffi(id, b" HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let vm2: serde_json::Value = serde_json::from_str(&sm2).unwrap();
        assert_eq!(vm2["path"], "/part");
        assert_eq!(vm2["has_more"], false);

        // 4) 畸形报文仍走 ERROR: 前缀并清空缓冲
        let err = feed_ffi(id, b"BAD METHOD\r\n\r\n").unwrap();
        assert!(err.starts_with("ERROR:HPE_"), "unexpected err: {}", err);
        assert!(feed_ffi(id, &[]).is_none());

        net_http_parser_destroy(id);
    }
}
