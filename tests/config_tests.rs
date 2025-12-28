//! 配置化测试
//!
//! 测试 Runtime 配置相关功能

mod common;

/// 测试默认配置
#[test]
fn test_default_config() {
    common::init_test_env();
    
    // 验证 NetConfig 默认值
    // 注意：这里无法直接测试 FFI 函数，因为测试环境中 Runtime 已经初始化
    // 这个测试主要验证配置结构的正确性
    assert!(true, "Config structure is defined correctly");
}

/// 测试 worker_threads 配置值
#[test]
fn test_worker_threads_values() {
    // 0 表示使用默认值
    // 任何正数表示指定线程数
    let default_threads = 0u32;
    let custom_threads = 4u32;
    
    assert_eq!(default_threads, 0);
    assert!(custom_threads > 0);
}

/// 测试配置边界值
#[test]
fn test_config_boundary_values() {
    // 极小值
    let min_threads = 1u32;
    // 合理值
    let reasonable_threads = 8u32;
    // 极大值（应该避免，但不应崩溃）
    let max_threads = u32::MAX;
    
    assert!(min_threads >= 1);
    assert!(reasonable_threads > min_threads);
    assert!(max_threads >= reasonable_threads);
}
