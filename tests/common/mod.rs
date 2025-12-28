//! 共享测试工具模块
//! 提供 Mock Callback、事件记录和 Echo Server 辅助函数

use std::ffi::c_void;
use std::os::raw::c_int;
use std::sync::{Mutex, Once};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use lazy_static::lazy_static;

/// 事件类型常量 (与 lib.rs 保持一致)
pub const EVENT_CONNECT: c_int = 1;
pub const EVENT_DATA: c_int = 2;
#[allow(dead_code)]
pub const EVENT_ERROR: c_int = 3;
#[allow(dead_code)]
pub const EVENT_CLOSE: c_int = 4;
pub const EVENT_DRAIN: c_int = 5;
pub const EVENT_CONNECTION: c_int = 6;
pub const EVENT_TIMEOUT: c_int = 7;
pub const EVENT_LOOKUP: c_int = 8;
pub const EVENT_SESSION: c_int = 9;
pub const EVENT_KEYLOG: c_int = 10;
pub const EVENT_OCSP: c_int = 11;

/// 接收到的事件记录
#[derive(Debug, Clone)]
pub struct ReceivedEvent {
    pub id: u32,
    pub event_type: c_int,
    pub data: Vec<u8>,
}

lazy_static! {
    /// 全局事件存储
    pub static ref RECEIVED_EVENTS: Mutex<Vec<ReceivedEvent>> = Mutex::new(Vec::new());
}

static INIT: Once = Once::new();

/// 初始化测试环境 (设置 logger 和 CryptoProvider)
pub fn init_test_env() {
    INIT.call_once(|| {
        let _ = env_logger::builder().is_test(true).try_init();
        // Install ring as the default crypto provider for rustls 0.23
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 清空事件记录
pub fn clear_events() {
    RECEIVED_EVENTS.lock().unwrap().clear();
}

/// 获取所有接收到的事件
pub fn get_events() -> Vec<ReceivedEvent> {
    RECEIVED_EVENTS.lock().unwrap().clone()
}

/// 获取指定 ID 和事件类型的最新事件
pub fn get_event(id: u32, event_type: c_int) -> Option<ReceivedEvent> {
    RECEIVED_EVENTS
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|e| e.id == id && e.event_type == event_type)
        .cloned()
}

/// 等待指定事件 (带超时)
pub async fn wait_for_event(id: u32, event_type: c_int, timeout_ms: u64) -> Option<ReceivedEvent> {
    let start = std::time::Instant::now();
    let timeout = Duration::from_millis(timeout_ms);

    loop {
        if let Some(event) = get_event(id, event_type) {
            return Some(event);
        }

        if start.elapsed() > timeout {
            return None;
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Mock 回调函数 - 记录事件到 RECEIVED_EVENTS
/// 
/// # Safety
/// 此函数被设计为 C FFI 回调，调用者需确保 data 指针有效
pub extern "C" fn mock_callback(
    id: u32,
    event_type: c_int,
    data: *const u8,
    len: usize,
    _context: *mut c_void,
) {
    let data_vec = if data.is_null() || len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data, len).to_vec() }
    };

    let event = ReceivedEvent {
        id,
        event_type,
        data: data_vec,
    };

    RECEIVED_EVENTS.lock().unwrap().push(event);
}

/// 启动本地 Echo 服务器
/// 
/// 返回 (port, JoinHandle), 服务器会 echo 所有接收到的数据
pub async fn start_echo_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind echo server");
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut socket, _addr)) => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        loop {
                            match socket.read(&mut buf).await {
                                Ok(0) => break, // Connection closed
                                Ok(n) => {
                                    if socket.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });

    (port, handle)
}

/// 启动本地 Drop 服务器 (立即关闭连接)
/// 
/// 用于测试连接被拒绝的情况
pub async fn start_drop_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind drop server");
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((socket, _addr)) => {
                    // 立即关闭连接
                    drop(socket);
                }
                Err(_) => break,
            }
        }
    });

    (port, handle)
}

/// 断言事件已被接收
#[macro_export]
macro_rules! assert_event_received {
    ($id:expr, $event_type:expr) => {
        assert!(
            common::get_event($id, $event_type).is_some(),
            "Expected event {} for id {} not received",
            $event_type,
            $id
        );
    };
}

/// 断言事件数据匹配
#[macro_export]
macro_rules! assert_event_data {
    ($id:expr, $event_type:expr, $expected_data:expr) => {
        if let Some(event) = common::get_event($id, $event_type) {
            assert_eq!(
                event.data, $expected_data,
                "Event data mismatch for event {} id {}",
                $event_type, $id
            );
        } else {
            panic!(
                "Expected event {} for id {} not received",
                $event_type, $id
            );
        }
    };
}
