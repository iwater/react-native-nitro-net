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
            if head_len > MAX_HEADER_SIZE {
                // 错误码对齐 node 的 http_parser（`HPE_HEADER_OVERFLOW`）：上层据此回
                // **431** 而不是 400。message 用 node 的**原文**（不带字节数 —— node 也不带），
                // 具体字节数只进日志：`err.message` 是要与 node 逐字比对的判据。
                log::debug!(
                    "HttpParser: head section is {} bytes, exceeds {}",
                    head_len,
                    MAX_HEADER_SIZE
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
                let mut parsed_headers = HashMap::new();
                let mut raw_headers = Vec::with_capacity(req.headers.len() * 2);
                for header in req.headers {
                    let original_name = header.name.to_string();
                    let name = header.name.to_lowercase();
                    let value = String::from_utf8_lossy(header.value).to_string();
                    raw_headers.push(original_name);
                    raw_headers.push(value.clone());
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
                // node `checkInvalidPathChars`：path 只允许 `\u0021-\u00ff`（空格与控制字符非法）。
                //
                // ⚠️ **目前是兜底，正常路径上不会触发**：实测 httparse 对含控制字符的 path
                //    自己就返回 `Err(Token)`（`GET /a\x00b HTTP/1.1…` → `path=None`），
                //    于是上面那条 `node_parse_error` 已经给出 `HPE_INVALID_URL`。
                //    留着它是因为它与 `head_complete` 那道兜底**方向相反**：
                //    这道只会让本侧**更接近** node（多拒一个 node 也拒的输入），
                //    不会像「把 Partial 当错误」那样可能误伤合法请求 ⇒ 留着是净收益。
                //    字节 ≥ 0x80 合法（多字节 UTF-8 path 在 node 上也能过）。
                if path.bytes().any(|b| b < 0x21) {
                    return Err(
                        "HPE_INVALID_URL: Parse Error: Invalid char in url path".to_string()
                    );
                }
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
                    raw_headers: Some(raw_headers),
                    trailers: None,
                    raw_trailers: None,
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
            // 用「已经填到哪一格」反推错误位置（httparse 的变体太粗），见 `node_parse_error`
            Err(e) => Err(node_parse_error(e, req.method, req.path, req.version)),
        }
    }

    fn try_parse_response_headers(&mut self) -> Result<Option<ParsedMessage>, String> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut res = httparse::Response::new(&mut headers);
        
        match res.parse(&self.buf) {
            Ok(httparse::Status::Complete(amt)) => {
                let mut parsed_headers = HashMap::new();
                let mut raw_headers = Vec::with_capacity(res.headers.len() * 2);
                for header in res.headers {
                    let original_name = header.name.to_string();
                    let name = header.name.to_lowercase();
                    let value = String::from_utf8_lossy(header.value).to_string();
                    raw_headers.push(original_name);
                    raw_headers.push(value.clone());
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
                    raw_headers: Some(raw_headers),
                    trailers: None,
                    raw_trailers: None,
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
                        let mut trailers_map = HashMap::new();
                        let mut raw = Vec::new();
                        for h in trailers_span.iter().take_while(|h| !h.name.is_empty()) {
                            let value = String::from_utf8_lossy(h.value).to_string();
                            raw.push(h.name.to_string());
                            raw.push(value.clone());
                            insert_header(&mut trailers_map, h.name.to_lowercase(), value);
                        }
                        raw_trailers = Some(raw);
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

#[derive(Serialize)]
pub struct ParsedMessage {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub version: i32,
    /// 单值 header 为 `Value::String`；重复的 `set-cookie` 为 `Value::Array`（其他按 RFC 7230 逗号拼接）。
    pub headers: Option<HashMap<String, Value>>,
    /// Node 的 `rawHeaders`：原始大小写、原始顺序、重复项各占一项的扁平数组。
    /// 只在 headers 消息上为 `Some`，body/trailer 消息为 `None`。
    pub raw_headers: Option<Vec<String>>,
    /// trailers 与 headers 走同一套重复处理规则（见 `insert_header`）。
    pub trailers: Option<HashMap<String, Value>>,
    /// Node 的 `rawTrailers`：原始大小写、原始顺序、重复项各占一项的扁平数组。
    pub raw_trailers: Option<Vec<String>>,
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
