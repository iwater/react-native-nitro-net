//! fd 所有权测试
//!
//! 这两条用例断言的是**进程级** fd 计数（读 /dev/fd 或 /proc/self/fd）。
//! 同一测试二进制内的兄弟用例并行执行时也会打开 listener / 连接，把计数顶上去 ——
//! 实测整套并行跑出现过假红（基线 27 → 63，单独跑 10/10 全绿）。
//! 因此把它们单独放进一个测试二进制：cargo 为每个 target 起独立进程，计数里
//! 只会有本用例自己的 fd；两条用例之间再用事件锁串行。

mod common;

use std::ffi::CString;
use std::time::Duration;

use rust_c_net::runtime::SOCKET_MAP;
use rust_c_net::{
    net_connect, net_create_socket, net_destroy_socket, net_init, net_resume,
    net_socket_reset_and_destroy,
};

// -----------------------------------------------------------------------------
// Task 10：destroy 后 reader 任务必须退出、fd 必须释放（R-H5）
// -----------------------------------------------------------------------------

/// `net_destroy_socket` 只唤醒 writer 是不够的：reader 会继续阻塞在 `read()` 上、
/// 持有 OwnedReadHalf（进而持有 fd）不释放（R-H5）。
///
/// 关键设计：服务端必须**一直攥住**连接不关闭 —— 否则它一关，客户端 reader 就会读到
/// EOF 自己退出，泄漏根本不显现（第一版测试就是这么写成假阴性的）。
///
/// 观测点：全部 destroy 之后、服务端仍持有连接时，数进程打开的 fd。修复后应只剩
/// 服务端侧的 N 个；reader 泄漏时会多出 N 个。
#[tokio::test]
async fn test_destroy_releases_reader_and_fd() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    const N: usize = 20;

    // 服务端：accept 后把连接攥在手里，直到收到 hold_tx 才释放
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let port = listener.local_addr().unwrap().port();
    let (hold_tx, mut hold_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((sock, _)) => held.push(sock),
                        Err(_) => break,
                    }
                }
                _ = &mut hold_rx => break,
            }
        }
        drop(held);
    });

    let host = CString::new("127.0.0.1").unwrap();
    let baseline = common::open_fd_count();

    let mut ids = Vec::new();
    for _ in 0..N {
        let id = net_create_socket();
        unsafe { net_connect(id, host.as_ptr(), port as i32); }
        assert!(
            common::wait_for_event(id, common::EVENT_CONNECT, 2000)
                .await
                .is_some(),
            "未能连上测试服务端"
        );
        net_resume(id); // 让 reader 真正走进 read()，否则它停在 pause 分支
        ids.push(id);
    }

    for id in ids {
        net_destroy_socket(id);
    }
    // 给 reader 任务退出、fd 释放留时间 —— 并且**轮询**（见 wait_for_fd_count_below）
    let after = common::wait_for_fd_count_below(
        baseline + N + N / 2,
        Duration::from_secs(3),
    )
    .await;
    assert!(
        after < baseline + N + N / 2,
        "destroy 后客户端 fd 未释放：baseline={}, after={}（服务端此刻仍持有 {} 条连接，\
         即客户端侧至少还留着 {} 个 fd）",
        baseline,
        after,
        N,
        after as i64 - baseline as i64 - N as i64
    );

    // 收尾：让服务端释放连接
    let _ = hold_tx.send(());
    let _ = server.await;
}

// -----------------------------------------------------------------------------
// Task 11：resetAndDestroy 必须摘除 ctx（TLS 上还要真正设上 linger(0)）
// -----------------------------------------------------------------------------

/// 修复前 `net_socket_reset_and_destroy` 只发命令、**不摘 SOCKET_MAP 条目**：
/// channel 与 TLS stream 的 Arc 永久残留，reader 也不会退出（R-M13）。
#[tokio::test]
async fn test_reset_and_destroy_removes_ctx_and_releases_fd() {

    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    const N: usize = 10;

    // 服务端 accept 后攥住连接不关闭 —— 否则对端一关，客户端 reader 自己就退出，
    // 泄漏不显现（Task 10 踩过的假阴性）
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let port = listener.local_addr().unwrap().port();
    let (hold_tx, mut hold_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((sock, _)) => held.push(sock),
                    Err(_) => break,
                },
                _ = &mut hold_rx => break,
            }
        }
        drop(held);
    });

    let host = CString::new("127.0.0.1").unwrap();
    let baseline = common::open_fd_count();

    let mut ids = Vec::new();
    for _ in 0..N {
        let id = net_create_socket();
        unsafe { net_connect(id, host.as_ptr(), port as i32); }
        assert!(
            common::wait_for_event(id, common::EVENT_CONNECT, 2000)
                .await
                .is_some(),
            "未能连上测试服务端"
        );
        net_resume(id);
        ids.push(id);
    }

    for &id in &ids {
        net_socket_reset_and_destroy(id);
        assert!(
            !SOCKET_MAP.contains_key(&id),
            "reset_and_destroy 必须立刻摘除 SOCKET_MAP 条目，否则 channel / TLS Arc 永久残留"
        );
    }

    // 给两个后台任务退出、fd 释放留时间 —— 并且**轮询**（见 wait_for_fd_count_below）
    let after = common::wait_for_fd_count_below(
        baseline + N + N / 2,
        Duration::from_secs(3),
    )
    .await;
    assert!(
        after < baseline + N + N / 2,
        "reset_and_destroy 后客户端 fd 未释放：baseline={}, after={}（服务端仍持有 {} 条连接）",
        baseline,
        after,
        N
    );

    let _ = hold_tx.send(());
    let _ = server.await;
}
