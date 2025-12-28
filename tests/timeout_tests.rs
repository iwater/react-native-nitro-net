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
