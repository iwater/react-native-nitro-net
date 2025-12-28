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
