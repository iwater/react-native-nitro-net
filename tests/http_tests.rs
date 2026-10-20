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
    assert_eq!(
        msg.headers.as_ref().unwrap().get("host").unwrap().as_str(),
        Some("localhost")
    );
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
    assert_eq!(
        msg.headers.as_ref().unwrap().get("content-type").unwrap().as_str(),
        Some("text/plain")
    );
    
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
    
    let res = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len()) };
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
    
    let res = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len()) };
    // Should return negative required size
    assert!(res < 0 && res != -1 && res != -2 && res != -3);
    
    let required_size = (-res) as usize;
    let mut large_buf = vec![0 as c_char; required_size + 1];
    let res2 = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), large_buf.as_mut_ptr(), large_buf.len()) };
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
    let res = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len()) };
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

/// head 段超过 `http.maxHeaderSize`（16384，对齐 node）必须报错，
/// 而不是让 buf 无界增长（R-H4）；错误要带 node 的错误码，上层据此回 431。
#[test]
fn test_header_section_size_cap() {
    let mut p = HttpParser::new(ParserMode::Request);
    // 合法请求行 + 一个永不结束的 header：没有 CRLF，httparse 视为 Partial，
    // 数据会一直留在 buf 里 —— 正是无界增长的场景。
    let mut data = Vec::from(&b"GET / HTTP/1.1\r\nX-Big: "[..]);
    data.extend_from_slice(&vec![b'a'; 70 * 1024]);

    let err = match p.feed(&data) {
        Err(e) => e,
        Ok(_) => panic!("超过 maxHeaderSize 的 head 段必须报错，却返回了 Ok"),
    };
    assert!(
        err.starts_with("HPE_HEADER_OVERFLOW"),
        "错误应带 node 的错误码（上层据此回 431 而不是 400），got {}",
        err
    );
}

/// 阈值两侧各测一次：**未**超限的 head 必须能正常解析（不能误杀）。
///
/// 两侧的构造长度由断言自证，避免手算阈值时算错方向。
#[test]
fn test_header_section_size_cap_boundary() {
    let build = |n: usize| {
        let mut req = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
        for i in 0..n {
            req.push_str(&format!("X-F{}: {}\r\n", i, "v".repeat(1000)));
        }
        req.push_str("\r\n");
        req
    };

    let under = build(15);
    assert!(under.len() < 16 * 1024, "under 应小于上限，实际 {}", under.len());
    let mut p = HttpParser::new(ParserMode::Request);
    let r = p.feed(under.as_bytes());
    assert!(r.is_ok(), "未超限的 head 不该报错，got {:?}", r.err());
    let msg = r.unwrap().expect("未超限的 head 应当解析完成");
    assert_eq!(msg.method.as_deref(), Some("GET"));

    let over = build(17);
    assert!(over.len() > 16 * 1024, "over 应大于上限，实际 {}", over.len());
    let mut p2 = HttpParser::new(ParserMode::Request);
    match p2.feed(over.as_bytes()) {
        Err(e) => assert!(e.starts_with("HPE_HEADER_OVERFLOW"), "got {}", e),
        Ok(_) => panic!("超限的 head 必须报错，却返回了 Ok"),
    }
}

/// head 与 body 在**同一个 feed** 里：head 很小、body 很大 ⇒ 不能误判成 head 超限。
///
/// 这是把阈值从 64KB 降到 16384 时最容易踩的坑：若按 `buf.len()` 判，一个
/// 「小 header + 大 body」的 POST 会直接撞上上限（实测 200KB body 单次 write
/// 在旧阈值下只是**恰好**没超，换成 16384 就会误伤）。
#[test]
fn test_large_body_does_not_trip_header_cap() {
    let head = b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n";
    let mut data = Vec::from(&head[..]);
    data.extend_from_slice(&vec![b'x'; 200_000]);
    assert!(data.len() > 16 * 1024, "构造的总长应当远超上限，实际 {}", data.len());

    let mut p = HttpParser::new(ParserMode::Request);
    let r = p.feed(&data);
    assert!(r.is_ok(), "大 body 不能被当成 head 超限，got {:?}", r.err());
    let msg = r.unwrap().expect("head 应当解析完成");
    assert_eq!(msg.method.as_deref(), Some("POST"));
    assert!(msg.is_headers, "返回的应当是 headers 段");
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
    let res = unsafe { net_http_parser_feed(id, req.as_ptr(), req.len(), buf.as_mut_ptr(), buf.len()) };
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
    let res2 = unsafe { net_http_parser_feed(id, ok.as_ptr(), ok.len(), buf.as_mut_ptr(), buf.len()) };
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

// ---------------------------------------------------------------------------
// R-M8：同名 header 不能互相覆盖
// ---------------------------------------------------------------------------

/// 响应里两个 `Set-Cookie` 以前只剩最后一个（`HashMap::insert` 覆盖）——
/// cookie 静默丢失，且丢的可能是认证/会话 cookie。
#[test]
fn test_duplicate_set_cookie_preserved_as_array() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 0\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("should emit headers message");
    let cookies = msg
        .headers
        .as_ref()
        .unwrap()
        .get("set-cookie")
        .expect("set-cookie missing");

    let arr = cookies.as_array().expect("重复的 set-cookie 应存成数组");
    assert_eq!(arr.len(), 2, "两个 Set-Cookie 都应保留");
    assert_eq!(arr[0].as_str().unwrap(), "a=1; Path=/");
    assert_eq!(arr[1].as_str().unwrap(), "b=2; Path=/", "顺序应保留");
}

/// 单个 `Set-Cookie` 仍是字符串（对齐 Node：单值不裹成数组）。
#[test]
fn test_single_set_cookie_stays_string() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Length: 0\r\n\r\n";

    let msg = parser.feed(data).unwrap().unwrap();
    assert_eq!(
        msg.headers
            .as_ref()
            .unwrap()
            .get("set-cookie")
            .unwrap()
            .as_str(),
        Some("a=1")
    );
}

/// 其余同名 header 按 RFC 7230 用 `", "` 拼接（而不是覆盖）。
#[test]
fn test_duplicate_non_cookie_header_comma_joined() {
    let mut parser = HttpParser::new(ParserMode::Request);
    let data = b"GET / HTTP/1.1\r\nAccept: text/html\r\nAccept: application/json\r\nX-Dup: a\r\nX-Dup: b\r\n\r\n";

    let msg = parser.feed(data).unwrap().unwrap();
    let headers = msg.headers.as_ref().unwrap();
    assert_eq!(
        headers.get("accept").unwrap().as_str(),
        Some("text/html, application/json")
    );
    assert_eq!(headers.get("x-dup").unwrap().as_str(), Some("a, b"));
    // 仍是单值（字符串），不是数组
    assert!(headers.get("accept").unwrap().is_string());
}

/// FFI/JSON 层同样保留重复 header —— TS 直接消费这段 JSON（`Record<string, string | string[]>`）。
#[test]
fn test_ffi_duplicate_set_cookie_json_array() {
    // mode != 0 → Response
    let id = net_http_parser_create(1);
    assert!(id > 0);

    let data = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n";
    let mut buf = [0 as c_char; 4096];

    let res = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len()) };
    assert!(res > 0, "feed should emit a message (got {})", res);

    let json_str = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap() };
    let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();

    let cookies = parsed["headers"]["set-cookie"]
        .as_array()
        .expect("set-cookie 应是 JSON 数组");
    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies[0], "a=1");
    assert_eq!(cookies[1], "b=2");

    net_http_parser_destroy(id);
}

// ---------------------------------------------------------------------------
// R-M8：无 body 语义（HEAD / 204 / 304）
// ---------------------------------------------------------------------------

/// 304 会带 `Content-Length`（描述的是被省略的表示），以前解析器照字面去等这么多字节的
/// body → 永远不 complete，客户端请求悬挂（R-M8）。
#[test]
fn test_304_completes_at_headers_despite_content_length() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\nETag: \"abc\"\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("should emit headers message");
    assert_eq!(msg.status, Some(304));
    assert!(
        msg.complete,
        "304 必须只凭响应头就 complete，不能等 1234 字节的 body"
    );
    assert!(msg.body.is_empty());
}

/// 204 通常**没有** `Content-Length`，此时解析器原本把"无长度"理解为"读到连接关闭"——
/// 同样会一直等下去。
#[test]
fn test_204_completes_at_headers_without_content_length() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 204 No Content\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("should emit headers message");
    assert_eq!(msg.status, Some(204));
    assert!(msg.complete, "204 必须只凭响应头就 complete");
}

/// 204/304 上出现 `Transfer-Encoding` 也不该被当成"还有 chunked body 要读"。
#[test]
fn test_204_with_transfer_encoding_completes_at_headers() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("should emit headers message");
    assert!(msg.complete, "204 即便带 chunked 也必须在响应头处结束");
}

/// 304 完成后解析器必须已复位：同一个连接上紧接着的下一个响应还能正常解析。
#[test]
fn test_parser_resets_after_no_body_response() {
    let mut parser = HttpParser::new(ParserMode::Response);

    let first = parser
        .feed(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n")
        .unwrap()
        .expect("304 headers");
    assert!(first.complete);

    // 紧接着的下一个响应（复用同一条连接）必须被当成**新的**响应头解析
    let second = parser
        .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        .unwrap()
        .expect("200 headers");
    assert_eq!(second.status, Some(200));
    assert!(second.is_headers);
    assert!(!second.complete, "200 有 2 字节 body，此刻还不能 complete");

    let body = parser.feed(&[]).unwrap().expect("200 body");
    assert!(body.complete);
    assert_eq!(body.body, b"hi", "304 之后的响应体不能被当成 304 的 body");
}

/// 回归守卫：普通的 `200` + `Content-Length` **不能**被顺手改成"响应头即完成"，
/// 否则会丢掉真正的 body。
#[test]
fn test_normal_200_with_content_length_still_waits_for_body() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

    let headers = parser.feed(data).unwrap().expect("headers");
    assert_eq!(headers.status, Some(200));
    assert!(
        !headers.complete,
        "200 + Content-Length 必须继续等 body，不能被无 body 语义误伤"
    );

    let body = parser.feed(&[]).unwrap().expect("body");
    assert!(body.complete);
    assert_eq!(body.body, b"hello");
}


// -----------------------------------------------------------------------------
// rawHeaders：原始大小写 / 顺序 / 重复项
// -----------------------------------------------------------------------------

#[test]
fn test_parser_request_raw_headers_preserve_case_order_and_duplicates() {
    let mut parser = HttpParser::new(ParserMode::Request);
    let data = b"GET /raw HTTP/1.1\r\nHost: Example.COM\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("request headers");
    assert_eq!(
        msg.raw_headers,
        Some(vec![
            "Host".to_string(),
            "Example.COM".to_string(),
            "X-Dup".to_string(),
            "1".to_string(),
            "X-Dup".to_string(),
            "2".to_string(),
        ])
    );
    assert_eq!(
        msg.headers
            .as_ref()
            .unwrap()
            .get("x-dup")
            .unwrap()
            .as_str(),
        Some("1, 2")
    );
}

#[test]
fn test_parser_response_raw_headers_preserve_case_order_and_duplicates() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nContent-Type: Text/Plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n";

    let msg = parser.feed(data).unwrap().expect("response headers");
    assert_eq!(
        msg.raw_headers,
        Some(vec![
            "Content-Type".to_string(),
            "Text/Plain".to_string(),
            "Set-Cookie".to_string(),
            "a=1".to_string(),
            "Set-Cookie".to_string(),
            "b=2".to_string(),
            "Content-Length".to_string(),
            "0".to_string(),
        ])
    );
}

#[test]
fn test_ffi_http_parser_serializes_raw_headers() {
    let id = net_http_parser_create(0);
    let data = b"GET /raw-ffi HTTP/1.1\r\nHost: Example.COM\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";
    let mut buf = [0 as c_char; 2048];

    let res = unsafe { net_http_parser_feed(id, data.as_ptr(), data.len(), buf.as_mut_ptr(), buf.len()) };
    assert!(res > 0);

    let json_str = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap() };
    let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
    assert_eq!(
        parsed["raw_headers"],
        serde_json::json!(["Host", "Example.COM", "X-Dup", "1", "X-Dup", "2"])
    );

    net_http_parser_destroy(id);
}

#[test]
fn test_parser_chunked_raw_trailers_preserve_case_order_and_duplicates() {
    let mut parser = HttpParser::new(ParserMode::Response);
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: Value\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";

    let _headers = parser.feed(data).unwrap().expect("headers");
    let mut complete = None;
    loop {
        match parser.feed(&[]).unwrap() {
            Some(msg) => {
                if msg.complete {
                    complete = Some(msg);
                    break;
                }
            }
            None => break,
        }
    }

    let msg = complete.expect("chunked response should complete");
    assert_eq!(
        msg.raw_trailers,
        Some(vec![
            "X-Trailer".to_string(),
            "Value".to_string(),
            "X-Dup".to_string(),
            "1".to_string(),
            "X-Dup".to_string(),
            "2".to_string(),
        ])
    );
    assert_eq!(
        msg.trailers
            .as_ref()
            .unwrap()
            .get("x-dup")
            .unwrap()
            .as_str(),
        Some("1, 2")
    );
}
