//! Server 相关测试
//!
//! 测试 Server 创建、监听、接受连接等功能

mod common;

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 测试服务器地址解析
#[test]
fn test_parse_server_address() {
    common::init_test_env();

    // 测试地址格式解析
    let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(addr.port(), 8080);
    assert!(addr.is_ipv4());

    let ipv6_addr: std::net::SocketAddr = "[::1]:9000".parse().unwrap();
    assert_eq!(ipv6_addr.port(), 9000);
    assert!(ipv6_addr.is_ipv6());
}

/// 测试本地回环连接
#[tokio::test]
async fn test_local_echo_connection() {
    common::init_test_env();

    let (port, _handle) = common::start_echo_server().await;

    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .expect("Should connect");

    let test_data = b"Hello, Server!";
    stream.write_all(test_data).await.expect("Write failed");

    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.expect("Read failed");

    assert_eq!(&buf[..n], test_data);
}

/// 测试多个客户端连接同一服务器
#[tokio::test]
async fn test_multiple_clients() {
    common::init_test_env();

    let (port, _handle) = common::start_echo_server().await;

    let mut clients = vec![];
    for i in 0..3 {
        let stream = TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .expect("Should connect");
        clients.push((i, stream));
    }

    // 每个客户端发送不同的数据
    for (i, stream) in clients.iter_mut() {
        let data = format!("Client {} data", i);
        stream.write_all(data.as_bytes()).await.expect("Write failed");
    }

    // 验证每个客户端收到正确的回显
    for (i, stream) in clients.iter_mut() {
        let expected = format!("Client {} data", i);
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.expect("Read failed");
        assert_eq!(String::from_utf8_lossy(&buf[..n]), expected);
    }
}

/// 测试服务器关闭后客户端收到 EOF
#[tokio::test]
async fn test_server_close_sends_eof() {
    common::init_test_env();

    let (port, handle) = common::start_drop_server().await;

    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .expect("Should connect");

    // Drop server 会立即关闭连接
    let mut buf = [0u8; 1];
    let n = stream.read(&mut buf).await.expect("Read failed");
    assert_eq!(n, 0, "Should receive EOF");

    handle.abort();
}

/// 测试连接超时 (使用不存在的端口)
#[tokio::test]
async fn test_connection_refused() {
    common::init_test_env();

    // 使用一个不太可能被占用的端口
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect("127.0.0.1:59999"),
    )
    .await;

    match result {
        Ok(Ok(_)) => panic!("Should not connect to non-existent server"),
        Ok(Err(e)) => {
            // 连接被拒绝是预期行为
            assert!(
                e.kind() == std::io::ErrorKind::ConnectionRefused
                    || e.kind() == std::io::ErrorKind::AddrNotAvailable,
                "Should get connection refused or addr not available"
            );
        }
        Err(_) => {
            // 超时也是可接受的
        }
    }
}

// -----------------------------------------------------------------------------
// Task 6：net_listen_handle 不得接管调用方的 fd（R-H6，double-close）
// -----------------------------------------------------------------------------

/// 调用方把自己的监听 fd 交给 `net_listen_handle`；服务器停止时**不能**把这个 fd 关掉。
///
/// 修复前 `TcpListener::from_raw_fd(fd)` 直接接管所有权，服务器停止 → listener 析构
/// → 关闭了调用方的 fd（而 C/JS 侧仍持有它 → 后续 close 变成 double-close，
/// 且可能误关已被复用的 fd）。
#[cfg(unix)]
#[tokio::test]
async fn test_listen_handle_does_not_take_ownership_of_caller_fd() {
    use std::os::unix::io::AsRawFd;

    let _guard = common::begin_event_test();
    unsafe { rust_c_net::net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    // 调用方自己的监听 fd（测试期间保持存活，由本测试负责关闭）
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind caller fd");
    let fd = listener.as_raw_fd();
    assert!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1,
        "前置条件：调用方 fd 应当有效"
    );

    let id = rust_c_net::net_create_server();
    rust_c_net::net_listen_handle(id, fd, 128);

    let ready = common::wait_for_event(id, common::EVENT_CONNECTION, 2000).await;
    assert!(ready.is_some(), "net_listen_handle 未进入监听状态");

    // 关闭服务器；handler 返回时其 listener 会被析构
    rust_c_net::net_server_close(id);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let still_open = unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
    assert!(
        still_open,
        "net_listen_handle 接管了调用方的 fd：服务器停止时把我们的 fd 关掉了（double-close 风险）"
    );

    rust_c_net::net_destroy_server(id);
    drop(listener);
}

// -----------------------------------------------------------------------------
// Task 12：max_connections 必须真正生效（R-H8）
// -----------------------------------------------------------------------------

use rust_c_net::{
    net_create_server, net_get_server_local_address, net_init, net_listen, net_resume,
    net_server_close, net_server_set_max_connections,
};
use std::ffi::CStr;

/// 服务端每 accept 一条连接会 emit EVENT_CONNECTION，data 是 client_id
///（监听就绪时同类型事件的 data 是 "success"）。
fn accepted_ids(server_id: u32) -> Vec<u32> {
    common::get_events()
        .into_iter()
        .filter(|e| e.id == server_id && e.event_type == common::EVENT_CONNECTION)
        .filter_map(|e| String::from_utf8(e.data).ok())
        .filter_map(|s| s.parse::<u32>().ok())
        .collect()
}

/// 修复前全库只有 `fetch_sub`、没有 `fetch_add`：计数器恒为 0（首条连接关闭后还会下溢到
/// `u32::MAX`），`current as i32 >= max_conn` 永远为 false —— max_connections 是死代码。
#[tokio::test]
async fn test_max_connections_enforced() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    let id = net_create_server();
    net_server_set_max_connections(id, 2);
    unsafe { net_listen(id, 0, std::ptr::null(), 128, false, false); }
    assert!(
        common::wait_for_event(id, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "服务端未进入监听"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    let c1 = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect #1");
    let _c2 = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect #2");

    // 等两条都被 accept，并把服务端侧 socket 置为 flowing：服务端接受的 socket 默认
    // is_paused=true，不 resume 的话它的 reader 根本不去读，也就察觉不到对端关闭、
    // 计数器不会回落（对应 TS 层的 socket.resume()）。
    let deadline = std::time::Instant::now() + Duration::from_millis(2000);
    let mut accepted = accepted_ids(id);
    while accepted.len() < 2 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
        accepted = accepted_ids(id);
    }
    assert_eq!(accepted.len(), 2, "服务端未接受前两条连接");
    for sid in &accepted {
        net_resume(*sid);
    }

    // 第 3 条超限：服务端应立即关闭它（客户端读到 EOF）
    let mut c3 = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect #3");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_millis(1500), c3.read(&mut buf))
        .await
        .expect("max_connections 未生效：第 3 条连接既没被关闭，也没收到数据")
        .expect("read 失败");
    assert_eq!(n, 0, "第 3 条连接应被服务端立刻关闭（EOF）");

    // 关掉第 1 条 → 服务端 reader 读到 EOF 并减计数 → 新连接可被接受（计数对称）
    drop(c1);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut c4 = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect #4");
    let read_result = tokio::time::timeout(Duration::from_millis(500), c4.read(&mut buf)).await;
    assert!(
        read_result.is_err(),
        "计数未回落：关掉 1 条后新连接仍被拒（读到了 EOF）"
    );

    drop(c4);
    net_server_close(id);
}

/// Task 13 的 C++ 修复依赖这个 Rust 侧前置条件：close 之后旧监听器会被释放、
/// 并由 CLOSE 事件告知上层（`server.rs` 里 `drop(listener)` + `SERVER_MAP.remove`
/// 之后才 emit CLOSE），因此用**新的 server id** 能在同一端口重新 listen。
///
/// 说明：这条在修复前后都会通过 —— 它是"重听"契约的守卫，不是 Task 13 缺陷的复现
/// （缺陷在 C++ driver 带着 `_id == 0` 去 listen 那一侧）。
#[tokio::test]
async fn test_relisten_same_port_after_close() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    // 第一个 server：拿到端口后关掉
    let a = net_create_server();
    unsafe { net_listen(a, 0, std::ptr::null(), 128, false, false); }
    assert!(
        common::wait_for_event(a, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "第一个 server 未进入监听"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(a, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    net_server_close(a);
    assert!(
        common::wait_for_event(a, common::EVENT_CLOSE, 2000)
            .await
            .is_some(),
        "close 后应收到 CLOSE 事件（上层据此复位状态）"
    );

    // 第二个 server：同一端口必须能重新监听
    let b = net_create_server();
    unsafe { net_listen(b, port as i32, std::ptr::null(), 128, false, false); }
    assert!(
        common::wait_for_event(b, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "同一端口无法重新监听：旧监听器没有释放"
    );

    net_server_close(b);
}
