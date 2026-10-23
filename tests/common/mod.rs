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
pub const EVENT_H2_READY: c_int = 20;
pub const EVENT_H2_HEADERS: c_int = 21;
pub const EVENT_H2_DATA: c_int = 22;
pub const EVENT_H2_TRAILERS: c_int = 23;
pub const EVENT_H2_END: c_int = 24;
pub const EVENT_H2_ERROR: c_int = 25;
pub const EVENT_H2_CLOSE: c_int = 26;
pub const EVENT_H2_GOAWAY: c_int = 27;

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

    /// 事件日志串行锁
    ///
    /// `RECEIVED_EVENTS` 是进程级全局状态，而同进程内的测试默认并行执行：
    /// 一个测试的 `clear_events()` 会抹掉另一个测试刚记录的事件
    /// （`socket_tests::test_event_recording` 曾因此随机失败）。
    /// 凡是读/清事件日志的测试，都必须整段持有这把锁。
    static ref EVENT_LOG_LOCK: Mutex<()> = Mutex::new(());
}

/// 读/清事件日志的测试的统一起手式：取独占锁并清空日志。
///
/// 返回值必须绑定到具名变量（`let _guard = ...`）并活到测试结束；
/// 写成 `let _ = ...` 会立刻释放锁，等于没加锁。
#[allow(dead_code)] // 只有部分测试目标会用到
pub fn begin_event_test() -> std::sync::MutexGuard<'static, ()> {
    // 忽略 poisoning：某个测试 panic 不应连带让同进程内的其他测试一起失败
    let guard = EVENT_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_events();
    guard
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

/// 证书 FFI（`net_get_peer_certificate_json` / H2 同名接口）从 2026-10-23 起返回
/// **JSON 数组**：leaf 在前，后面是对端下发的中继/根（为 `getPeerCertificate(true)`
/// 的 `issuerCertificate` 链服务）。这些用例只关心叶子证书，统一取第一个元素。
pub fn peer_cert_leaf(json: &str) -> serde_json::Value {
    let value: serde_json::Value = serde_json::from_str(json).expect("certificate json");
    match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .next()
            .expect("certificate chain must not be empty"),
        other => other,
    }
}

/// 当前进程打开的 fd 数（macOS 用 /dev/fd，Linux 用 /proc/self/fd）。
pub fn open_fd_count() -> usize {
    std::fs::read_dir("/dev/fd")
        .or_else(|_| std::fs::read_dir("/proc/self/fd"))
        .map(|d| d.count())
        .unwrap_or(0)
}

/// 等到 fd 数**降到阈值以下**（或超时），返回最后一次观测值。
///
/// 为什么要轮询：destroy 之后 reader 任务退出、fd 释放是**异步**的，采样一次容易
/// 撞上尚未回收的瞬间。真正的泄漏不会随时间降下来，所以「等到低于阈值」不会放过
/// 真问题。
///
/// 注意：`open_fd_count()` 读的是**进程级**资源，同进程内的并行用例会干扰计数。
/// fd 计数型用例统一放在 `tests/fd_ownership_tests.rs`（独立二进制 = 独立进程），
/// 不要再放回 `socket_tests` 这类多用例并行的文件里。
pub async fn wait_for_fd_count_below(limit: usize, timeout: std::time::Duration) -> usize {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut count = open_fd_count();
    while count >= limit && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        count = open_fd_count();
    }
    count
}
