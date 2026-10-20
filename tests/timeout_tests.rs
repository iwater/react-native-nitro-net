//! Timeout 相关测试
//!
//! 测试超时机制和计时器

mod common;

use std::time::{Duration, Instant};

/// 测试 Duration 计算
#[test]
fn test_duration_arithmetic() {
    common::init_test_env();

    let timeout_ms = 1000u64;
    let duration = Duration::from_millis(timeout_ms);

    assert_eq!(duration.as_millis(), 1000);
    assert_eq!(duration.as_secs(), 1);
}

/// 测试计时器精度
#[tokio::test]
async fn test_timer_accuracy() {
    common::init_test_env();

    let start = Instant::now();
    let target_duration = Duration::from_millis(100);

    tokio::time::sleep(target_duration).await;

    let elapsed = start.elapsed();
    // 允许一定的误差 (50ms)
    assert!(
        elapsed >= target_duration && elapsed < target_duration + Duration::from_millis(50),
        "Timer should be accurate within 50ms"
    );
}

/// 测试 tokio select 超时
#[tokio::test]
async fn test_tokio_select_timeout() {
    common::init_test_env();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);

    let start = Instant::now();
    let timeout = Duration::from_millis(100);

    tokio::select! {
        _ = rx.recv() => {
            panic!("Should not receive anything");
        }
        _ = tokio::time::sleep(timeout) => {
            // 超时是预期行为
        }
    }

    assert!(start.elapsed() >= timeout);
    drop(tx); // 避免警告
}

/// 测试活动重置超时逻辑
#[tokio::test]
async fn test_activity_resets_timeout() {
    common::init_test_env();

    let (activity_tx, mut activity_rx) = tokio::sync::mpsc::channel::<()>(1);
    let timeout_duration = Duration::from_millis(100);

    let start = Instant::now();

    // 模拟活动在 50ms 后发生
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = activity_tx.send(()).await;
    });

    // 等待活动或超时
    tokio::select! {
        Some(_) = activity_rx.recv() => {
            // 收到活动，这是预期的
            assert!(start.elapsed() < timeout_duration, "Activity should arrive before timeout");
        }
        _ = tokio::time::sleep(timeout_duration) => {
            panic!("Should receive activity before timeout");
        }
    }
}

/// 测试 0 超时表示禁用
#[tokio::test]
async fn test_zero_timeout_means_disabled() {
    common::init_test_env();

    let timeout_ms = 0u64;

    // 0 超时应该表示禁用，使用非常长的等待时间代替
    let effective_timeout = if timeout_ms > 0 {
        Duration::from_millis(timeout_ms)
    } else {
        Duration::from_secs(3600 * 24 * 365) // 1 年
    };

    // 验证逻辑
    assert!(effective_timeout > Duration::from_secs(1000000), "Zero timeout should result in very long wait");
}

// ---------------------------------------------------------------------------
// 真实 socket 的 timeout 语义（R-M7）
//
// 上面几条只测了 std/tokio 的 Duration 与 select，对 `net_set_timeout` 的实际行为一无所知。
// 下面几条用真实 socket + echo server 驱动 watcher 本身。
// ---------------------------------------------------------------------------

use common::{
    begin_event_test, mock_callback, start_echo_server, EVENT_CONNECT, EVENT_DATA, EVENT_ERROR,
    EVENT_TIMEOUT,
};
use rust_c_net::{
    net_connect, net_connect_tls, net_create_socket, net_destroy_socket, net_init, net_resume,
    net_set_timeout, net_write,
};
use std::ffi::CString;

fn timeout_count(id: u32) -> usize {
    common::get_events()
        .iter()
        .filter(|e| e.id == id && e.event_type == EVENT_TIMEOUT)
        .count()
}

/// 等到该 socket 的 TIMEOUT 事件累计到 `n` 条；返回是否达成。
async fn wait_for_timeout_count(id: u32, n: usize, timeout_ms: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if timeout_count(id) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// 连上一个本地 echo server、让它进入读循环并等 CONNECT 事件。
///
/// `net_create_socket` 建的 socket 初始是 **paused** 的（等上层 `resume()`），
/// 不 resume 的话 reader 停在 pause 分支，永远读不到数据。
async fn connect_echo(id: u32) -> tokio::task::JoinHandle<()> {
    let (port, handle) = start_echo_server().await;
    let host = CString::new("127.0.0.1").unwrap();
    unsafe { net_connect(id, host.as_ptr(), port as i32); }
    assert!(
        common::wait_for_event(id, EVENT_CONNECT, 2000).await.is_some(),
        "connect to echo server failed"
    );
    net_resume(id);
    handle
}

/// 一次空闲期只上报一次 TIMEOUT。
///
/// 修复前 watcher 每到周期就重发，上层会收到一串 'timeout'（R-M7）。Node 的实测语义是
/// "每次空闲期只报一次"（空闲 100ms 报一次 → 之后有数据 → 再空闲 100ms 才报第二次），
/// 正是下面的断言。
#[tokio::test]
async fn test_timeout_fires_once_per_idle_period() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    let id = net_create_socket();
    let srv = connect_echo(id).await;

    net_set_timeout(id, 200);
    assert!(
        wait_for_timeout_count(id, 1, 1500).await,
        "200ms 空闲后应上报一次 timeout"
    );

    // 继续空闲约 3 个周期：不应再上报
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        timeout_count(id),
        1,
        "一次空闲期只应上报一次 timeout（修复前会周期重发）"
    );

    net_destroy_socket(id);
    srv.abort();
}

/// 同值重设必须能重新武装。
///
/// `watch::Sender::send` 在"值没变"时**不通知**接收方，而 timeout 是一次性的 ——
/// 上层在收到 'timeout' 后用同样的毫秒数重新 arm 是最自然的写法，用 `send` 会静默失效。
/// 这条钉住 `net_set_timeout` 里的 `send_replace`。
#[tokio::test]
async fn test_set_timeout_same_value_rearms_after_firing() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    let id = net_create_socket();
    let srv = connect_echo(id).await;

    net_set_timeout(id, 200);
    assert!(wait_for_timeout_count(id, 1, 1500).await, "第一次 timeout 未出现");

    net_set_timeout(id, 200); // 同值重设
    assert!(
        wait_for_timeout_count(id, 2, 1500).await,
        "同值重新 net_set_timeout 后应能再次触发（需要 send_replace）"
    );

    net_destroy_socket(id);
    srv.abort();
}

/// 读写活动会重新武装计时器：上报过一次之后，新的活动应带来下一次上报。
#[tokio::test]
async fn test_activity_rearms_timeout_after_firing() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    let id = net_create_socket();
    let srv = connect_echo(id).await;

    net_set_timeout(id, 300);
    assert!(wait_for_timeout_count(id, 1, 1500).await, "第一次 timeout 未出现");

    // 写出去的数据会被 echo 回来 → DATA 事件即"活动"
    let payload = b"ping";
    unsafe { net_write(id, payload.as_ptr(), payload.len()); }
    assert!(
        common::wait_for_event(id, EVENT_DATA, 2000).await.is_some(),
        "应收到 echo 回来的数据（活动信号）"
    );

    assert!(
        wait_for_timeout_count(id, 2, 2000).await,
        "有活动之后应重新武装、再次上报 timeout"
    );
    // 第二次上报之后又一次静止：不应继续累积
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        timeout_count(id),
        2,
        "第二次上报之后同样只报一次，不应周期重发"
    );

    net_destroy_socket(id);
    srv.abort();
}

/// reader 结束（对端关闭）后 watcher 必须一起退出。
///
/// 修复前 watcher 只在 `ctx.timeout_tx` 被 drop —— 即 socket 从 SOCKET_MAP 移除 —— 时才因
/// `changed()` 返回 Err 而退出。**对端先关闭**这条路径上 ctx 还在 map 里（要不要销毁由
/// 上层决定），于是这条已经 EOF 的连接会一直挂着一个 timeout 任务（+ 一个 1 年 sleep）。
///
/// 抓手：把计时**在 reader 退出之前**就武装好 —— watcher 若还活着，就会在一个已经 EOF 的
/// socket 上报出 TIMEOUT（`emit_event` 只看全局回调，与 socket 在不在 map 里无关）。
/// 注意顺序：必须先等 CONNECT（否则 `ctx.timeout_tx` 还没建好，`net_set_timeout` 是空操作），
/// 再 arm，最后才 `net_resume` 让 reader 真正去读并撞上 EOF。
#[tokio::test]
async fn test_timeout_watcher_exits_when_peer_closes() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    // 只 accept 然后立刻关闭 → 客户端 reader 很快读到 EOF
    let (port, srv) = common::start_drop_server().await;

    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    unsafe { net_connect(id, host.as_ptr(), port as i32); }
    assert!(
        common::wait_for_event(id, EVENT_CONNECT, 2000).await.is_some(),
        "应能连上（TCP 层）"
    );

    // 先武装计时（此刻 socket 还在 paused 状态，reader 尚未去读）
    net_set_timeout(id, 200);
    // 再放 reader 去读 → 撞上对端已关闭 → EOF → CLOSE → reader 退出
    net_resume(id);
    assert!(
        common::wait_for_event(id, common::EVENT_CLOSE, 3000).await.is_some(),
        "对端关闭后应收到 CLOSE"
    );

    // 若 watcher 还活着，它会在 200ms 处为一个已 EOF 的 socket 报 timeout
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        timeout_count(id),
        0,
        "reader 已因 EOF 退出，watcher 却仍在为这条死连接上报 timeout —— timeout 任务泄漏（R-M7）"
    );

    net_destroy_socket(id);
    srv.abort();
}

/// TLS 握手超时（R-M9）。
///
/// **默认不跑**：超时常量是 10s，这条测试要占 10s 以上。
/// 需要时单独执行：`cargo test --test timeout_tests -- --ignored`
#[ignore]
#[tokio::test]
async fn test_tls_handshake_timeout_reports_error() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    // 一个"只 accept、绝不说 TLS"的服务端：只建 TCP 连接，永远不回 ServerHello
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent listener");
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match listener.accept().await {
                Ok((sock, _)) => held.push(sock), // 收下但永不握手
                Err(_) => break,
            }
        }
    });

    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("127.0.0.1").unwrap();
    unsafe { net_connect_tls(id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }

    let start = Instant::now();
    let event = common::wait_for_event(id, EVENT_ERROR, 15_000).await;
    let elapsed = start.elapsed();

    assert!(
        event.is_some(),
        "对只 TCP 连上却不握手的对端，必须报错而不是永久挂起（R-M9）"
    );
    let msg = String::from_utf8_lossy(&event.unwrap().data).to_string();
    assert!(msg.contains("timed out"), "错误信息应说明是超时，实际: {}", msg);
    assert!(
        elapsed >= Duration::from_secs(9),
        "应在超时时限附近才报错，实际 {:?} —— 过早报错说明走的不是超时路径",
        elapsed
    );

    net_destroy_socket(id);
    srv.abort();
}

/// connect **之前**设的 timeout 不能丢。
///
/// 上层就是这么用的：`Agent.createConnection` 要在 `socket.connect()` 之前把
/// `agent.timeout` 武装好（Node 的 socket 超时从**调用时刻**起算，覆盖 connect 阶段）。
/// 修复前 `net_set_timeout` 只在 `ctx.timeout_tx` 已存在时才发信号，而那个 sender 要到
/// `spawn_socket_tasks`（连上之后）才创建 ⇒ 这次设置被**静默丢弃**：JS 侧 `socket.timeout`
/// 记着值，`'timeout'` 事件却永远不来。
/// qjs-node 实测：connect 前 arm ⇒ fired=0；connect 后 arm ⇒ fired=1；node 参照两种都是 1。
#[tokio::test]
async fn test_set_timeout_before_connect_still_fires() {
    let _guard = begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(mock_callback), std::ptr::null_mut()); }

    let id = net_create_socket();
    net_set_timeout(id, 200); // ← 刻意早于 connect

    let (port, srv) = start_echo_server().await;
    let host = CString::new("127.0.0.1").unwrap();
    unsafe { net_connect(id, host.as_ptr(), port as i32) };
    assert!(
        common::wait_for_event(id, EVENT_CONNECT, 2000).await.is_some(),
        "connect to echo server failed"
    );
    net_resume(id);

    assert!(
        wait_for_timeout_count(id, 1, 1500).await,
        "connect 之前设置的 timeout 也必须在空闲到点后上报"
    );

    net_destroy_socket(id);
    srv.abort();
}

