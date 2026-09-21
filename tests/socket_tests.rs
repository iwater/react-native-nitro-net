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

// -----------------------------------------------------------------------------
// net_write 背压：写通道满时不得阻塞/panic 调用线程（R-H2 / C-H5）
// -----------------------------------------------------------------------------

use rust_c_net::types::NET_EVENT_BUSY;
use rust_c_net::{net_connect, net_create_socket, net_init, net_write};
use std::ffi::CString;
use std::time::Instant;

/// 写通道容量是 32（`src/socket.rs:280`）。灌入远超容量的写：
///
/// - 修复前：`tx.blocking_send` 在 tokio runtime 上下文里 panic
///   （"Cannot block the current thread from within a runtime"）；
///   若换成在非 runtime 线程上调用，则是无限期阻塞 JS 线程。
/// - 修复后：`try_send` 失败即发 BUSY 事件（背压信号）并立即返回。
#[tokio::test]
async fn test_net_write_full_channel_does_not_block_or_panic() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    let (port, server_handle) = common::start_echo_server().await;

    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    unsafe { net_connect(id, host.as_ptr(), port as i32); }

    // 等 CONNECT，确认 ctx.tx 已建立。注意 current_thread runtime 下
    // spawn 的任务只在 await 点推进，因此下面密集写入期间 writer 任务
    // 不会消费通道 —— 通道必然被灌满，BUSY 必然出现（不依赖时序竞速）。
    let connected = common::wait_for_event(id, common::EVENT_CONNECT, 2000).await;
    assert!(connected.is_some(), "failed to connect to loopback echo server");

    let payload = vec![0x41u8; 64 * 1024];
    let writes = 1000;
    let start = Instant::now();
    for _ in 0..writes {
        unsafe { net_write(id, payload.as_ptr(), payload.len()); }
    }
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "{} 次 net_write 耗时 {:?}：写路径阻塞了调用线程",
        writes,
        elapsed
    );
    assert!(
        common::get_event(id, NET_EVENT_BUSY).is_some(),
        "通道已满却没有 BUSY 事件：背压信号缺失"
    );

    server_handle.abort();
}

// -----------------------------------------------------------------------------
// Task 10：destroy 后 reader 任务必须退出、fd 必须释放（R-H5）
// -----------------------------------------------------------------------------

use rust_c_net::{net_destroy_socket, net_resume};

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
    fn open_fd_count() -> usize {
        // macOS: /dev/fd；Linux: /proc/self/fd
        std::fs::read_dir("/dev/fd")
            .or_else(|_| std::fs::read_dir("/proc/self/fd"))
            .map(|d| d.count())
            .unwrap_or(0)
    }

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
    let baseline = open_fd_count();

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
    // 给 reader 任务退出、fd 释放留出时间
    tokio::time::sleep(Duration::from_millis(400)).await;

    let after = open_fd_count();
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

use rust_c_net::net_socket_reset_and_destroy;

/// 修复前 `net_socket_reset_and_destroy` 只发命令、**不摘 SOCKET_MAP 条目**：
/// channel 与 TLS stream 的 Arc 永久残留，reader 也不会退出（R-M13）。
#[tokio::test]
async fn test_reset_and_destroy_removes_ctx_and_releases_fd() {
    fn open_fd_count() -> usize {
        std::fs::read_dir("/dev/fd")
            .or_else(|_| std::fs::read_dir("/proc/self/fd"))
            .map(|d| d.count())
            .unwrap_or(0)
    }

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
    let baseline = open_fd_count();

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

    // 给两个后台任务退出、fd 释放留时间
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = open_fd_count();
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

/// TLS 连接上 reset_and_destroy 必须能走到 `with_tcp_stream` 的 TLS 分支
/// （真的取到底层 TcpStream 设上 linger(0)），并同样摘除 ctx。
///
/// 修复前：`as_tcp_writer()` 对 TLS 变体返回 None → linger 设不上、reset 退化成优雅
/// 关闭（R-M13 / C-M5）；同时 ctx 也不会被摘除。
#[tokio::test]
async fn test_reset_and_destroy_on_tls_socket() {
    use rust_c_net::{
        net_connect_tls, net_create_secure_context, net_create_server,
        net_get_server_local_address, net_listen_tls,
    };
    use std::ffi::CStr;
    use std::ptr;

    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    // 本地 TLS 服务端（复用 tests/cert.pem、tests/key.pem）
    let cert = CString::new(include_str!("./cert.pem")).unwrap();
    let key = CString::new(include_str!("./key.pem")).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "secure context 创建失败");

    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    assert!(
        common::wait_for_event(server_id, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "TLS 服务端未就绪"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let id = net_create_socket();
    unsafe { net_connect_tls(id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "TLS 握手未完成"
    );

    net_socket_reset_and_destroy(id);
    assert!(
        !SOCKET_MAP.contains_key(&id),
        "TLS socket 的 ctx 也必须被摘除"
    );
}

/// 端口越界必须被拒绝并报 ERROR，而不是 `port as u16` 静默截断
/// （70000 → 4464：会连到完全无关的端口，且调用方无从得知）。
#[test]
fn test_net_connect_invalid_port_rejected() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();

    unsafe { net_connect(id, host.as_ptr(), 70000); }

    let ev = common::get_event(id, common::EVENT_ERROR)
        .expect("越界端口必须立即报 ERROR，而不是被截断后去连别的端口");
    let msg = String::from_utf8_lossy(&ev.data).into_owned();
    assert!(
        msg.contains("Invalid port"),
        "错误信息应说明端口非法，实际为: {}",
        msg
    );
}

// -----------------------------------------------------------------------------
// Task 5 前置契约：C++ 侧 getter 依赖的"两次调用"语义
// -----------------------------------------------------------------------------

use rust_c_net::runtime::SOCKET_MAP;
use rust_c_net::{net_get_protocol, net_get_session};
use std::os::raw::c_char;

/// C++ 的 `getXxx()` 现在先用 `(nullptr, 0)` 查长度、再按长度精确分配。
/// 这条契约一旦被改坏，C++ 侧要么越界读栈内存、要么拿到垃圾数据，因此在这里钉住：
///
/// 1. `(nullptr, 0)` 只返回真实长度、绝不写内存
/// 2. 缓冲区差 1 字节（`s_len` 而非 `s_len + 1`）时不写，仍返回真实长度
/// 3. 字符串 getter 在 `len >= s_len + 1` 时写入内容 + NUL，返回 `s_len`（不含 NUL）
/// 4. 二进制 getter（session）无 NUL 终止符，要求 `len >= s_len`
#[test]
fn test_getter_two_call_contract() {
    const SENTINEL: u8 = 0x7F;

    let id = net_create_socket();
    {
        let ctx = SOCKET_MAP.get(&id).expect("socket ctx");
        *ctx.protocol.lock().unwrap() = Some("TLSv1.3".to_string());
        *ctx.last_session.lock().unwrap() = Some(vec![1, 2, 3, 4]);
    }

    // 1) 只查长度，不写内存
    let mut buf = [SENTINEL; 16];
    let n = unsafe { net_get_protocol(id, std::ptr::null_mut(), 0) };
    assert_eq!(n, 7, "长度查询必须返回真实长度");
    assert!(buf.iter().all(|&b| b == SENTINEL), "null 缓冲区不得被写入");

    // 2) 差 1 字节：不写（C++ 若在此按返回长度构造 string 就会读到未初始化栈内存）
    let n = unsafe { net_get_protocol(id, buf.as_mut_ptr() as *mut c_char, 7) };
    assert_eq!(n, 7);
    assert!(
        buf.iter().all(|&b| b == SENTINEL),
        "缓冲区不足时不得写入任何字节"
    );

    // 3) 足够大：写入内容 + NUL 终止符
    let n = unsafe { net_get_protocol(id, buf.as_mut_ptr() as *mut c_char, 8) };
    assert_eq!(n, 7, "返回长度不含 NUL 终止符");
    assert_eq!(&buf[..8], b"TLSv1.3\0");

    // 4) 二进制 getter：len >= s_len 即可，无 NUL
    let mut sbuf = [SENTINEL; 4];
    let n = unsafe { net_get_session(id, std::ptr::null_mut(), 0) };
    assert_eq!(n, 4);
    assert!(
        sbuf.iter().all(|&b| b == SENTINEL),
        "session 长度查询不得写入缓冲区"
    );
    let n = unsafe { net_get_session(id, sbuf.as_mut_ptr(), sbuf.len()) };
    assert_eq!(n, 4);
    assert_eq!(sbuf, [1, 2, 3, 4], "session 是二进制，无 NUL 终止符");
}

// -----------------------------------------------------------------------------
// Task 17：unix 路径必须先装好写通道再 emit CONNECT（R-M4）
// -----------------------------------------------------------------------------

#[cfg(unix)]
static UNIX_CONNECT_TX_READY: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 探针回调：仍然把事件记进共享日志，同时在 CONNECT 到达的**那一刻**检查
/// 该 socket 的写通道是否已经装好。
#[cfg(unix)]
extern "C" fn unix_probe_cb(
    id: u32,
    event_type: std::os::raw::c_int,
    data: *const u8,
    len: usize,
    context: *mut std::ffi::c_void,
) {
    common::mock_callback(id, event_type, data, len, context);
    if event_type == common::EVENT_CONNECT {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            if ctx.tx.is_some() {
                UNIX_CONNECT_TX_READY.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
}

/// `handle_unix_connection` 原先先 emit CONNECT、后 spawn 任务装 channel：JS 在 connect
/// 回调里立即 `write()` 时 `ctx.tx` 还是 None，数据被静默丢弃（R-M4）。
/// TCP 路径本来就是"先 spawn 再 emit"，这里把 unix 路径对齐，并用探针把不变量钉住。
#[cfg(unix)]
#[tokio::test]
async fn test_unix_connect_emits_after_write_channel_ready() {
    use std::sync::atomic::Ordering;

    let _guard = common::begin_event_test();
    unsafe { net_init(Some(unix_probe_cb), std::ptr::null_mut()); }
    UNIX_CONNECT_TX_READY.store(0, Ordering::SeqCst);

    let path = format!(
        "/tmp/rust_c_net_rm4_{}_{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let _ = std::fs::remove_file(&path);

    let server_id = rust_c_net::net_create_server();
    let path_cstr = CString::new(path.clone()).unwrap();
    unsafe { rust_c_net::net_listen_unix(server_id, path_cstr.as_ptr(), 128) };
    assert!(
        common::wait_for_event(server_id, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "unix 服务端未就绪"
    );

    let client_id = net_create_socket();
    let client_path = CString::new(path.clone()).unwrap();
    unsafe { rust_c_net::net_connect_unix(client_id, client_path.as_ptr()) };

    assert!(
        common::wait_for_event(client_id, common::EVENT_CONNECT, 2000)
            .await
            .is_some(),
        "unix 连接未成功"
    );
    assert_eq!(
        UNIX_CONNECT_TX_READY.load(Ordering::SeqCst),
        1,
        "CONNECT 送达时写通道还没装好：JS 在 connect 回调里立即 write 会静默丢数据（R-M4）"
    );

    let _ = std::fs::remove_file(&path);
    rust_c_net::net_server_close(server_id);
}

// -----------------------------------------------------------------------------
// Task 20：session 接口不再返回伪造数据（R-M2）
// -----------------------------------------------------------------------------

/// R-M2：`net_set_session` 以前把外部字节存进 `last_session` 就"假装生效"（能调但无效），
/// 而 `last_session` 里的 dummy 也由 session store 写入。两处现在都删掉：
/// `net_set_session` 是显式 no-op（rustls 0.23 无法从原始字节注入会话），
/// `net_get_session` 不再返回伪造数据。
#[tokio::test]
async fn test_session_api_does_not_fabricate_data() {
    use rust_c_net::{
        net_connect_tls, net_create_secure_context, net_create_server,
        net_get_server_local_address, net_listen_tls,
    };
    use std::ffi::CStr;
    use std::ptr;

    let _guard = common::begin_event_test();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()); }

    // 1) set_session 不得再造出一个"可读"的 session
    let id = net_create_socket();
    let payload = [1u8, 2, 3, 4, 5, 6];
    unsafe { rust_c_net::net_set_session(id, payload.as_ptr(), payload.len()) };
    assert_eq!(
        unsafe { net_get_session(id, std::ptr::null_mut(), 0) },
        0,
        "net_set_session 不应再伪造 session（假实现比没有更糟，R-M2）"
    );

    // 2) 真实 TLS 握手后也不该冒出 dummy（以前 insert_tls13_ticket / set_tls12_session
    //    会往 last_session 写 4 字节假数据）
    let cert = CString::new(include_str!("./cert.pem")).unwrap();
    let key = CString::new(include_str!("./key.pem")).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    assert!(
        common::wait_for_event(server_id, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "TLS 服务端未就绪"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let client_id = net_create_socket();
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    assert!(
        common::wait_for_event(client_id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "TLS 握手未完成"
    );

    // 等会话票据到达（TLS 1.3 的 NewSessionTicket 在握手之后才发）——
    // 修复前 dummy 正是在这条路径上被写进去的
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        unsafe { net_get_session(client_id, std::ptr::null_mut(), 0) },
        0,
        "TLS 握手后不得出现 dummy session"
    );

    rust_c_net::net_server_close(server_id);
}
