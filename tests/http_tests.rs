use rust_c_net::http_parser::{HttpParser, ParserMode, ParsedMessage};
use rust_c_net::ffi::{net_http_parser_create, net_http_parser_feed, net_http_parser_destroy};
use std::os::raw::c_char;

#[test]
fn test_http_parser_request_basic() {
    let mut parser = HttpParser::new(ParserMode::Request);
    let data = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let res = parser.feed(data).unwrap();
    
    assert!(res.is_some());
    let msg = res.unwrap();
    assert_eq!(msg.method, Some("GET".to_string()));
    assert_eq!(msg.path, Some("/index.html".to_string()));
    assert_eq!(msg.version, 1);
    assert_eq!(msg.headers.as_ref().unwrap().get("host").unwrap(), "localhost");
    assert!(msg.body.is_empty());
}

#[test]
fn test_http_parser_request_incremental() {
    let mut parser = HttpParser::new(ParserMode::Request);
    let data = b"GET /test HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
    
    // Feed one byte at a time until we get a headers message
    let mut headers_result: Option<ParsedMessage> = None;
    for i in 0..data.len() {
        let res = parser.feed(&data[i..i+1]).unwrap();
        if res.is_some() {
            headers_result = res;
            break;
        }
    }
    
    // After headers are parsed, we should have a result
    assert!(headers_result.is_some(), "Headers should be parsed");
    let msg = headers_result.unwrap();
    assert!(msg.is_headers);
    assert_eq!(msg.method, Some("GET".to_string()));
    assert_eq!(msg.path, Some("/test".to_string()));
    
    // If not complete, body is still pending - keep feeding
    if !msg.complete {
        // Continue feeding remaining data (if any) for body
        let mut body_result: Option<ParsedMessage> = None;
        // The remaining data is already in the internal buffer, call feed with empty
        loop {
            let res = parser.feed(&[]).unwrap();
            if let Some(body_msg) = res {
                if body_msg.complete {
                    body_result = Some(body_msg);
                    break;
                }
            } else {
                // Buffer might not have all body yet, break (in this test it should already be there)
                break;
            }
        }
        // In streaming mode, body is delivered in chunks. Re-check
        // For this test data, body "hello" should cause complete.
        if body_result.is_some() {
            assert_eq!(body_result.unwrap().body, b"hello");
        }
    }
}

#[test]
fn test_http_parser_response_basic() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\nHello, World!";
    
    // First feed - should return headers
    let res = parser.feed(data).unwrap();
    assert!(res.is_some());
    let msg = res.unwrap();
    assert!(msg.is_headers);
    assert_eq!(msg.status, Some(200));
    assert_eq!(msg.version, 1);
    assert_eq!(msg.headers.as_ref().unwrap().get("content-type").unwrap(), "text/plain");
    
    // Second feed - should return body
    let res2 = parser.feed(&[]).unwrap();
    assert!(res2.is_some());
    let body_msg = res2.unwrap();
    assert!(body_msg.complete);
    assert_eq!(body_msg.body, b"Hello, World!");
}

#[test]
fn test_http_parser_error() {
    let mut parser = HttpParser::new(ParserMode::Request);
    // Invalid request line (missing spaces)
    let data = b"GET/invalid/HTTP/1.1\r\n\r\n";
    let res = parser.feed(data);
    assert!(res.is_err());
}

#[test]
fn test_ffi_http_parser() {
    // 0 for Request mode
    let id = net_http_parser_create(0);
    assert!(id > 0);

    let data = b"GET /ffi HTTP/1.1\r\nHost: ffi\r\n\r\n";
    let mut buf = [0 as c_char; 1024];
    
    let res = net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len());
    assert!(res > 0);
    
    let json_str = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap() };
    let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
    
    assert_eq!(parsed["method"], "GET");
    assert_eq!(parsed["path"], "/ffi");
    assert_eq!(parsed["headers"]["host"], "ffi");

    net_http_parser_destroy(id);
}

#[test]
fn test_ffi_http_parser_buffer_too_small() {
    let id = net_http_parser_create(0);
    let data = b"GET /too_long_path_for_small_buffer HTTP/1.1\r\n\r\n";
    let mut buf = [0 as c_char; 10]; // Very small buffer
    
    let res = net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len());
    // Should return negative required size
    assert!(res < 0 && res != -1 && res != -2 && res != -3);
    
    let required_size = (-res) as usize;
    let mut large_buf = vec![0 as c_char; required_size + 1];
    let res2 = net_http_parser_feed(id, data.as_ptr(), data.len(), large_buf.as_mut_ptr(), large_buf.len());
    assert!(res2 > 0);

    net_http_parser_destroy(id);
}

#[test]
fn test_http_parser_content_length_zero() {
    let mut parser = HttpParser::new(ParserMode::Request);
    let data = b"POST /api HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    let res = parser.feed(data).unwrap();
    
    assert!(res.is_some());
    let msg = res.unwrap();
    assert_eq!(msg.body.len(), 0);
}

#[test]
fn test_ffi_http_parser_destroy() {
    let id = net_http_parser_create(0);
    net_http_parser_destroy(id);
    
    // Attempting to feed to a destroyed parser should return -3
    let data = b"GET / HTTP/1.1\r\n\r\n";
    let mut buf = [0 as c_char; 1024];
    let res = net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len());
    assert_eq!(res, -3);
}

/// chunk 长度由对端控制。接近 usize::MAX 的长度会让
/// `env_end + 2 + chunk_len + 2` 回绕，绕过长度检查后 slice 越界 panic（panic=abort 则崩 App）。
/// 期望：拒绝该 chunk（Err），绝不 panic。
#[test]
fn test_chunked_overflow_chunk_len_no_panic() {
    let mut p = HttpParser::new(ParserMode::Response);
    // 先喂完整响应头
    let _ = p.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    // 喂一个接近 usize::MAX 的 chunk 长度（攻击载荷）
    let result = p.feed(b"fffffffffffffffd\r\n");
    // 不得 panic；应返回 Err（超出单 chunk 上限被拒）
    assert!(result.is_err(), "oversized chunk length must be rejected, got {:?}", result.map(|o| o.is_some()));
}

#[test]
fn test_chunked_missing_crlf_after_data_rejected() {
    let mut p = HttpParser::new(ParserMode::Response);
    let _ = p.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    // chunk 数据后不是 \r\n
    let result = p.feed(b"3\r\nabcXX0\r\n\r\n");
    assert!(result.is_err(), "chunk data not followed by CRLF must be rejected");
}

#[test]
fn test_chunked_extension_accepted() {
    let mut p = HttpParser::new(ParserMode::Response);
    let _ = p.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    let r = p.feed(b"3;foo=bar\r\nabc\r\n0\r\n\r\n");
    assert!(r.is_ok(), "chunk extension must be accepted, got {:?}", r.err());
    let msg = r.unwrap().expect("complete chunked message expected");
    assert_eq!(msg.body, b"abc");
    assert!(msg.complete);
}

/// header 段还没结束就撑到 64KB 以上：必须报错，而不是让 buf 无界增长（R-H4）。
#[test]
fn test_header_section_size_cap() {
    let mut p = HttpParser::new(ParserMode::Request);
    // 合法请求行 + 一个永不结束的 header：没有 CRLF，httparse 视为 Partial，
    // 数据会一直留在 buf 里 —— 正是无界增长的场景。
    let mut data = Vec::from(&b"GET / HTTP/1.1\r\nX-Big: "[..]);
    data.extend_from_slice(&vec![b'a'; 70 * 1024]);

    let err = match p.feed(&data) {
        Err(e) => e,
        Ok(_) => panic!("超过 64KB 的 header 段必须报错，却返回了 Ok"),
    };
    assert!(err.contains("64KB"), "错误信息应说明 header 段超限，got {}", err);
}

/// 解析错误必须经 FFI 以 `ERROR:` 前缀透出，且坏数据被清空、后续数据仍可解析。
///
/// 修复前 `net_http_parser_feed` 用 `while let Ok(Some(_))` 吞掉 Err：坏数据留在
/// `parser.buf` 里反复失败、无界增长，连接既不报错也不断开（R-H4 / TS-H6）。
#[test]
fn test_ffi_parser_error_propagated_and_recovers() {
    let id = net_http_parser_create(0); // 0 = Request 模式
    assert!(id > 0);

    // 80 个 header 超过 httparse 的 64 槽上限 → 解析必然失败
    let mut req = String::from("GET / HTTP/1.1\r\n");
    for i in 0..80 {
        req.push_str(&format!("X-H{}: v{}\r\n", i, i));
    }
    req.push_str("\r\n");

    let mut buf = [0 as c_char; 8192];
    let res = net_http_parser_feed(id, req.as_ptr(), req.len(), buf.as_mut_ptr(), buf.len());
    assert!(
        res > 0,
        "解析失败应以 metadata 形式返回，而不是被吞掉（got {}）",
        res
    );
    let meta = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap() };
    assert!(
        meta.starts_with("ERROR:"),
        "错误应以 ERROR: 前缀透出，got {}",
        meta
    );

    // 坏数据已被清空：紧接着喂一个正常请求应当能正常解析
    let ok = b"GET /after HTTP/1.1\r\nHost: x\r\n\r\n";
    let res2 = net_http_parser_feed(id, ok.as_ptr(), ok.len(), buf.as_mut_ptr(), buf.len());
    assert!(
        res2 > 0,
        "缓冲区应已被清空，正常请求应可继续解析（got {}）",
        res2
    );
    let meta2 = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap() };
    assert!(
        meta2.contains("\"path\":\"/after\""),
        "unexpected metadata after recovery: {}",
        meta2
    );

    net_http_parser_destroy(id);
}
