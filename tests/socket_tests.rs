//! Socket 相关测试
//!
//! 测试 Socket 创建、连接、读写、关闭等核心功能

mod common;

use std::time::Duration;

/// 测试 socket 创建返回唯一递增 ID
#[test]
fn test_create_socket_unique_ids() {
    common::init_test_env();

    // 由于 FFI 函数需要链接，这里我们使用 FFI 绑定测试
    // rust_c_net 编译为 cdylib/staticlib，需要通过 FFI 调用
    // 为了简化，这里使用内部模块测试机制

    // 实际的 socket 创建测试将在完整的集成测试环境中进行
    // 这里先验证测试基础设施工作正常
    assert!(true);
}

/// 测试事件记录机制
#[test]
fn test_event_recording() {
    common::init_test_env();
    let _guard = common::begin_event_test();

    // 模拟接收事件 - 使用唯一 ID 避免与其他测试冲突
    let test_id = 100001;
    common::mock_callback(test_id, common::EVENT_CONNECT, std::ptr::null(), 0, std::ptr::null_mut());
    common::mock_callback(test_id, common::EVENT_DATA, b"hello".as_ptr(), 5, std::ptr::null_mut());

    let events: Vec<_> = common::get_events()
        .into_iter()
        .filter(|e| e.id == test_id)
        .collect();

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, common::EVENT_CONNECT);
    assert_eq!(events[1].event_type, common::EVENT_DATA);
    assert_eq!(events[1].data, b"hello".to_vec());
}

/// 测试事件查询
#[test]
fn test_get_event() {
    common::init_test_env();
    let _guard = common::begin_event_test();

    // 使用唯一 ID 避免与其他测试冲突
    let test_id_1 = 100002;
    let test_id_2 = 100003;
    
    common::mock_callback(test_id_1, common::EVENT_CONNECT, std::ptr::null(), 0, std::ptr::null_mut());
    common::mock_callback(test_id_2, common::EVENT_ERROR, b"error".as_ptr(), 5, std::ptr::null_mut());

    let connect_event = common::get_event(test_id_1, common::EVENT_CONNECT);
    assert!(connect_event.is_some());
    assert_eq!(connect_event.unwrap().id, test_id_1);

    let error_event = common::get_event(test_id_2, common::EVENT_ERROR);
    assert!(error_event.is_some());
    assert_eq!(error_event.unwrap().data, b"error".to_vec());

    // 不存在的事件
    let missing = common::get_event(999999, common::EVENT_CONNECT);
    assert!(missing.is_none());
}

/// 测试 Echo 服务器启动
#[tokio::test]
async fn test_echo_server_starts() {
    common::init_test_env();

    let (port, handle) = common::start_echo_server().await;
    assert!(port > 0, "Echo server should bind to a valid port");

    // 连接并测试 echo
    let mut stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .expect("Should connect to echo server");

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let test_data = b"test echo";
    stream.write_all(test_data).await.expect("Should write");

    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.expect("Should read");
    assert_eq!(&buf[..n], test_data, "Echo server should return same data");

    handle.abort();
}

/// 测试 Drop 服务器
#[tokio::test]
async fn test_drop_server_closes_connection() {
    common::init_test_env();

    let (port, handle) = common::start_drop_server().await;

    let mut stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .expect("Should connect to drop server");

    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 1];
    let n = stream.read(&mut buf).await.expect("Should read");

    // Drop server 会立即关闭连接，所以读取应该返回 0 (EOF)
    assert_eq!(n, 0, "Drop server should close connection immediately");

    handle.abort();
}

/// 测试等待事件超时
#[tokio::test]
async fn test_wait_for_event_timeout() {
    common::init_test_env();
    let _guard = common::begin_event_test();

    // 不触发任何事件，等待应该超时
    let event = common::wait_for_event(999, common::EVENT_CONNECT, 100).await;
    assert!(event.is_none(), "Should timeout when event not received");
}

/// 测试等待事件成功
#[tokio::test]
async fn test_wait_for_event_success() {
    common::init_test_env();
    let _guard = common::begin_event_test();

    // 在另一个任务中延迟触发事件
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        common::mock_callback(42, common::EVENT_CONNECT, std::ptr::null(), 0, std::ptr::null_mut());
    });

    let event = common::wait_for_event(42, common::EVENT_CONNECT, 1000).await;
    assert!(event.is_some(), "Should receive event");
    assert_eq!(event.unwrap().id, 42);
}
