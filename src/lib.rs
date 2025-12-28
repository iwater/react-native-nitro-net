use std::ffi::CStr; // Removed CString
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use dashmap::DashMap;

use lazy_static::lazy_static;
use log::{error, info, debug};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};

// -----------------------------------------------------------------------------
// Typos / C Callback Definitions
// -----------------------------------------------------------------------------

type CallbackPtr = extern "C" fn(id: u32, event_type: c_int, data: *const u8, len: usize, context: *mut c_void);

// Event Types
const EVENT_CONNECT: c_int = 1;
const EVENT_DATA: c_int = 2;
const EVENT_ERROR: c_int = 3;
const EVENT_CLOSE: c_int = 4;
const EVENT_WRITTEN: c_int = 5; // Also known as DRAIN
const EVENT_CONNECTION: c_int = 6; // For servers (new connection)
const EVENT_TIMEOUT: c_int = 7;
const EVENT_LOOKUP: c_int = 8;
// const EVENT_DEBUG: c_int = 9; // Unused in stable

/// 线程安全的裸指针包装器
///
/// # Safety
/// 调用方必须保证：
/// 1. 指针在回调期间保持有效（直到 `net_init` 下次被调用或进程退出）
/// 2. 指向的内存是线程安全的（可以从任意线程安全访问）
/// 3. 回调函数本身是线程安全的
///
/// 这是 FFI 边界的固有限制，调用方负责维护指针生命周期。
#[repr(transparent)]
#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

// -----------------------------------------------------------------------------
// Global Runtime & State
// -----------------------------------------------------------------------------

use std::time::Duration; // Added for SetKeepAlive

enum SocketCommand {
    Data(Vec<u8>),
    SetNoDelay(bool),
    SetKeepAlive(bool, u64), // enable, delay_ms (0 = default/off?)
    ShutdownWrite,
    ResetAndDestroy,
}

struct SocketContext {
    // id: u32, // Unused
    tx: Option<mpsc::Sender<SocketCommand>>, // Channel to send data/commands to the writer task
    shutdown_tx: Option<mpsc::Sender<()>>, // Channel to signal shutdown
    pause_tx: Option<watch::Sender<bool>>, // Channel to signal pause (true = paused)
    timeout_tx: Option<watch::Sender<u64>>, // Channel to update timeout ms
    activity_tx: Option<mpsc::Sender<()>>, // Channel to signal activity
    local_addr: String,
    remote_addr: String,
    is_paused: bool, // Cache of pause state to handle race conditions (resume called before connect finishes)
}

struct ServerContext {
    // id: u32, // Unused
    shutdown_tx: Option<mpsc::Sender<()>>,
    local_addr: String,
    max_connections: i32,
    current_connections: Arc<AtomicU32>,
}

/// Runtime 配置结构
#[repr(C)]
pub struct NetConfig {
    /// 工作线程数，0 表示使用默认值 (CPU 核心数)
    pub worker_threads: u32,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            worker_threads: 0, // 0 = 使用默认值
        }
    }
}

use once_cell::sync::OnceCell;

/// 全局 Runtime 实例，支持延迟初始化和配置
static RUNTIME: OnceCell<Runtime> = OnceCell::new();

/// 获取或初始化 Runtime
fn get_runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        init_runtime_with_config(NetConfig::default())
    })
}

/// 使用配置初始化 Runtime
fn init_runtime_with_config(config: NetConfig) -> Runtime {
    let mut builder = Builder::new_multi_thread();
    
    // 配置工作线程数
    if config.worker_threads > 0 {
        builder.worker_threads(config.worker_threads as usize);
        info!("Runtime initialized with {} worker threads", config.worker_threads);
    } else {
        // 使用默认值（CPU 核心数）
        info!("Runtime initialized with default worker threads");
    }
    
    builder.enable_all().build().expect("Failed to create Tokio runtime")
}

lazy_static! {
    /// Socket 上下文映射 - 使用 DashMap 避免双重锁
    static ref SOCKET_MAP: DashMap<u32, SocketContext> = DashMap::new();
    /// Server 上下文映射 - 使用 DashMap 避免双重锁 
    static ref SERVER_MAP: DashMap<u32, ServerContext> = DashMap::new();
    
    static ref NEXT_ID: AtomicU32 = AtomicU32::new(1);
    
    // Global generic callback
    static ref GLOBAL_CALLBACK: Mutex<Option<(CallbackPtr, SendPtr)>> = Mutex::new(None);
}

// -----------------------------------------------------------------------------
// NetStream Abstraction
// -----------------------------------------------------------------------------

pub enum NetReadHalf {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
}

impl NetReadHalf {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            NetReadHalf::Tcp(r) => r.read(buf).await,
            #[cfg(unix)]
            NetReadHalf::Unix(r) => r.read(buf).await,
        }
    }
}

pub enum NetWriteHalf {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
}

impl NetWriteHalf {
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.write_all(buf).await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.flush().await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.flush().await,
        }
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.shutdown().await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.shutdown().await,
        }
    }
    
    fn as_tcp_writer(&self) -> Option<&tokio::net::tcp::OwnedWriteHalf> {
        match self {
            NetWriteHalf::Tcp(w) => Some(w),
            #[cfg(unix)]
            _ => None,
        }
    }
}

pub enum NetStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl NetStream {
    pub fn local_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            #[cfg(unix)]
            NetStream::Unix(s) => s.local_addr().map(|a| format!("{:?}", a)).unwrap_or_default(),
        }
    }

    pub fn peer_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
            #[cfg(unix)]
            NetStream::Unix(s) => s.peer_addr().map(|a| format!("{:?}", a)).unwrap_or_default(),
        }
    }

    pub fn into_split(self) -> (NetReadHalf, NetWriteHalf) {
        match self {
            NetStream::Tcp(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Tcp(r), NetWriteHalf::Tcp(w))
            }
            #[cfg(unix)]
            NetStream::Unix(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Unix(r), NetWriteHalf::Unix(w))
            }
        }
    }
}

fn emit_event(id: u32, event_type: c_int, data: &[u8]) {
    let cb_guard = GLOBAL_CALLBACK.lock().unwrap();
    if let Some((cb, context_ptr)) = *cb_guard {
        let data_ptr = if data.is_empty() { std::ptr::null() } else { data.as_ptr() };
        cb(id, event_type, data_ptr, data.len(), context_ptr.0);
    }
}

// -----------------------------------------------------------------------------
// Socket Logic
// -----------------------------------------------------------------------------

async fn handle_socket_connection(id: u32, host: String, port: u16) {
    debug!("Connecting to {}:{}", host, port);
    
    let addr_str = format!("{}:{}", host, port);
    match tokio::net::lookup_host(&addr_str).await {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            if addrs.is_empty() {
                emit_event(id, EVENT_ERROR, "DNS resolution returned no addresses".as_bytes());
                return;
            }
            
            // Emit lookup event for the first address
            let first_addr = &addrs[0];
            let ip = first_addr.ip().to_string();
            let family = if first_addr.is_ipv6() { 6 } else { 4 };
            let lookup_data = format!("{},{},{}", ip, family, host);
            emit_event(id, EVENT_LOOKUP, lookup_data.as_bytes());
            
            // Try all addresses until one succeeds
            let mut last_error: Option<std::io::Error> = None;
            for addr in addrs {
                debug!("Trying to connect to {}", addr);
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        debug!("Connected to {}", addr);
                        // Initialize tasks and context BEFORE emitting EVENT_CONNECT
                        spawn_socket_tasks(id, NetStream::Tcp(stream));
                        emit_event(id, EVENT_CONNECT, &[]);
                        return; // Success, exit early
                    }
                    Err(e) => {
                        debug!("Failed to connect to {}: {}", addr, e);
                        last_error = Some(e);
                        // Continue to next address
                    }
                }
            }
            
            // All addresses failed
            if let Some(e) = last_error {
                error!("Failed to connect to {}:{} - all addresses exhausted: {}", host, port, e);
                emit_event(id, EVENT_ERROR, e.to_string().as_bytes());
            }
        }
        Err(e) => {
             error!("DNS resolution failed for {}: {}", host, e);
             emit_event(id, EVENT_ERROR, e.to_string().as_bytes());
        }
    };
}

// -----------------------------------------------------------------------------
// Server Logic
// -----------------------------------------------------------------------------

async fn handle_server_listen(id: u32, port: u16, backlog: i32, ipv6_only: bool, _reuse_port: bool) {
    let addr = if ipv6_only {
        format!("[::]:{}", port)
    } else {
        format!("0.0.0.0:{}", port)
    };

    let result = if ipv6_only {
        // Use socket2 to set only_v6
        let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None);
        match socket {
            Ok(sock) => {
                if let Err(e) = sock.set_only_v6(true) {
                    debug!("Failed to set IPV6_V6ONLY: {}", e);
                }
                if let Err(e) = sock.set_reuse_address(true) {
                    debug!("Failed to set SO_REUSEADDR: {}", e);
                }
                #[cfg(unix)]
                {
                    // Always enable SO_REUSEPORT on Unix to ensure we can restart server quickly
                    // ignoring the reuse_port flag which defaults to false in TS
                    if let Err(e) = sock.set_reuse_port(true) {
                        debug!("Failed to set SO_REUSEPORT: {}", e);
                    }
                }
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                debug!("Server {} binding to {} (SO_REUSEADDR=true)", id, addr);
                match sock.bind(&addr.into()) {
                    Ok(_) => {
                        debug!("Server {} bind successful", id);
                        match sock.listen(backlog) {
                            Ok(_) => {
                                debug!("Server {} listen successful", id);
                                sock.set_nonblocking(true).ok();
                                let listener: std::net::TcpListener = sock.into();
                                TcpListener::from_std(listener)
                            }
                            Err(e) => {
                                error!("Server {} listen failed: {}", id, e);
                                Err(e)
                            }
                        }
                    }
                    Err(e) => {
                        // Quick retry for "address in use"
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                             debug!("Server {} bind failed (AddrInUse), retrying...", id);
                             std::thread::sleep(std::time::Duration::from_millis(100));
                             match sock.bind(&addr.into()) {
                                 Ok(_) => {
                                     debug!("Server {} bind retry successful", id);
                                     match sock.listen(backlog) {
                                        Ok(_) => {
                                            sock.set_nonblocking(true).ok();
                                            let listener: std::net::TcpListener = sock.into();
                                            TcpListener::from_std(listener)
                                        }
                                        Err(e) => Err(e)
                                     }
                                 }
                                 Err(e) => {
                                     error!("Server {} bind retry failed: {}", id, e);
                                     Err(e)
                                 }
                             }
                        } else {
                            error!("Server {} bind failed: {}", id, e);
                            Err(e)
                        }
                    }
                }
            }
            Err(e) => Err(e),
        }
    } else {
        // For IPv4 or dual stack, use socket2 as well to support backlog and reuse_port
        let socket = if ipv6_only {
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)
        } else {
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        };

        match socket {
            Ok(sock) => {
                if let Err(e) = sock.set_reuse_address(true) {
                    debug!("Failed to set SO_REUSEADDR: {}", e);
                }
                #[cfg(unix)]
                {
                    // Always enable SO_REUSEPORT on Unix
                    if let Err(e) = sock.set_reuse_port(true) {
                        debug!("Failed to set SO_REUSEPORT: {}", e);
                    }
                }
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                debug!("Server {} binding to {} (SO_REUSEADDR=true)", id, addr);
                match sock.bind(&addr.into()) {
                    Ok(_) => {
                        debug!("Server {} bind successful", id);
                        match sock.listen(backlog) {
                            Ok(_) => {
                                debug!("Server {} listen successful", id);
                                sock.set_nonblocking(true).ok();
                                let listener: std::net::TcpListener = sock.into();
                                TcpListener::from_std(listener)
                            }
                            Err(e) => {
                                error!("Server {} listen failed: {}", id, e);
                                Err(e)
                            }
                        }
                    }
                    Err(e) => {
                         // Quick retry for "address in use"
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                             debug!("Server {} bind failed (AddrInUse), retrying...", id);
                             std::thread::sleep(std::time::Duration::from_millis(100));
                             match sock.bind(&addr.into()) {
                                 Ok(_) => {
                                     debug!("Server {} bind retry successful", id);
                                     match sock.listen(backlog) {
                                        Ok(_) => {
                                            sock.set_nonblocking(true).ok();
                                            let listener: std::net::TcpListener = sock.into();
                                            TcpListener::from_std(listener)
                                        }
                                        Err(e) => Err(e)
                                     }
                                 }
                                 Err(e) => {
                                     error!("Server {} bind retry failed: {}", id, e);
                                     Err(e)
                                 }
                             }
                        } else {
                            error!("Server {} bind failed: {}", id, e);
                            Err(e)
                        }
                    }
                }
            }
            Err(e) => Err(e),
        }
    };

    match result {
        Ok(listener) => {
            let actual_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or(addr.clone());
            debug!("Server {} listening on {}", id, actual_addr);
            
            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.local_addr = actual_addr;
                }
            }

            emit_event(id, EVENT_CONNECTION, format!("success").as_bytes()); // Signal listening started

            let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
            let mut max_conn = 0;
            let current_conn_shared = Arc::new(AtomicU32::new(0));

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.shutdown_tx = Some(shutdown_tx);
                    max_conn = ctx.max_connections;
                    ctx.current_connections = current_conn_shared.clone();
                }
            }

            loop {
                tokio::select! {
                    accept_result = listener.accept() => {
                        match accept_result {
                            Ok((stream, remote_addr)) => {
                                // Check max connections
                                let current = current_conn_shared.load(Ordering::SeqCst);
                                // Reload max_conn from ctx to support dynamic updates
                                {
                                    if let Some(ctx) = SERVER_MAP.get(&id) {
                                        max_conn = ctx.max_connections;
                                    }
                                }

                                if max_conn > 0 && current as i32 >= max_conn {
                                    debug!("Server {} reached max connections ({}), dropping connection from {}", id, max_conn, remote_addr);
                                    // drop(stream) closes it
                                    continue;
                                }

                                info!("Server {} accepted connection from {}", id, remote_addr);
                                
                                // Create a new socket ID for this connection
                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                 debug!("Server {} assigned client_id={} for connection from {}", id, client_id, remote_addr);
                                 
                                 let local_addr_str = stream.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                 let remote_addr_str = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                                 
                                 let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                 let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                 let (pause_tx, pause_rx) = watch::channel(true);
                                 let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                 let (activity_tx, activity_rx) = mpsc::channel::<()>(32);
                                 
                                 let ctx = SocketContext {
                                     tx: Some(tx),
                                     shutdown_tx: Some(shutdown_tx),
                                     pause_tx: Some(pause_tx),
                                     timeout_tx: Some(timeout_tx),
                                     activity_tx: Some(activity_tx.clone()),
                                     local_addr: local_addr_str,
                                     remote_addr: remote_addr_str,
                                     is_paused: true,
                                 };
                                 SOCKET_MAP.insert(client_id, ctx);
                                 
                                 spawn_socket_tasks_with_channels(
                                     client_id, 
                                     NetStream::Tcp(stream), 
                                     Some(current_conn_shared.clone()),
                                     rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                 );

                                 let client_id_str = client_id.to_string();
                                 emit_event(id, EVENT_CONNECTION, client_id_str.as_bytes());
                            }
                            Err(e) => {
                                error!("Server {} accept error: {}", id, e);
                            }
                        }
                    }
                     _ = shutdown_rx.recv() => {
                        debug!("Server {} shutdown signal received", id);
                        break;
                    }
                }
            }
            // Explicitly drop the listener to release the port
            drop(listener);
            // Remove server context from map to allow port reuse
            SERVER_MAP.remove(&id);
            debug!("Server {} listener dropped and context removed, port released", id);
            emit_event(id, EVENT_CLOSE, &[]);
        }
        Err(e) => {
            error!("Failed to bind server {}: {}", id, e);
            let err_msg = e.to_string();
            emit_event(id, EVENT_ERROR, err_msg.as_bytes());
        }
    }
    debug!("Server {} handle_server_listen task finished", id);
}

fn spawn_socket_tasks(id: u32, stream: NetStream) {
    let local_addr_str = stream.local_addr();
    let peer_addr_str = stream.peer_addr();
    info!("Socket {} addresses: local={}, peer={}", id, local_addr_str, peer_addr_str);

    let (tx, rx) = mpsc::channel::<SocketCommand>(32);
    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
    
    let start_paused = {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            ctx.is_paused
        } else {
            true
        }
    };

    let (pause_tx, pause_rx) = watch::channel(start_paused);
    let (timeout_tx, timeout_rx) = watch::channel(0u64);
    let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

    {
        if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
            ctx.tx = Some(tx);
            ctx.shutdown_tx = Some(shutdown_tx);
            ctx.pause_tx = Some(pause_tx);
            ctx.timeout_tx = Some(timeout_tx);
            ctx.activity_tx = Some(activity_tx.clone());
            ctx.local_addr = local_addr_str;
            ctx.remote_addr = peer_addr_str;
        }
    }

    spawn_socket_tasks_with_channels(
        id, 
        stream, 
        None, 
        rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
    );
}

// Variant that accepts pre-created channels (for server-accepted sockets)
// This avoids the race condition where net_resume is called before channels are set up
// Change to SYNC function so entry setup (like emit_event) happens immediately
fn spawn_socket_tasks_with_channels(
    id: u32, 
    stream: NetStream, 
    counter: Option<Arc<AtomicU32>>,
    rx: mpsc::Receiver<SocketCommand>,
    shutdown_rx: mpsc::Receiver<()>,
    mut pause_rx: watch::Receiver<bool>,
    timeout_rx: watch::Receiver<u64>,
    activity_tx: mpsc::Sender<()>,
    activity_rx: mpsc::Receiver<()>,
) {
    debug!("Spawning socket tasks for id={}", id);
    let (mut reader, mut writer) = stream.into_split();

    // 1. Writer
    let activity_tx_w = activity_tx.clone();
    let writer_id = id;
    let mut writer_rx = rx;
    let mut writer_shutdown_rx = shutdown_rx;
    get_runtime().spawn(async move {
        debug!("Socket {} writer task started", writer_id);
        loop {
           tokio::select! {
               res = writer_rx.recv() => {
                    match res {
                        Some(cmd) => {
                            let _ = activity_tx_w.send(()).await;
                            match cmd {
                               SocketCommand::Data(data) => {
                                   match writer.write_all(&data).await {
                                        Ok(_) => {
                                            let _ = writer.flush().await;
                                            emit_event(writer_id, EVENT_WRITTEN, &[]);
                                        }
                                        Err(e) => {
                                            emit_event(writer_id, EVENT_ERROR, format!("Write failed: {}", e).as_bytes());
                                        }
                                   }
                               }
                               SocketCommand::SetNoDelay(enable) => {
                                   if let Some(tcp_writer) = writer.as_tcp_writer() {
                                       let _ = tcp_writer.as_ref().set_nodelay(enable);
                                   }
                               }
                               SocketCommand::SetKeepAlive(enable, delay) => {
                                   if let Some(tcp_writer) = writer.as_tcp_writer() {
                                       let sock_ref = socket2::SockRef::from(tcp_writer.as_ref());
                                       if enable {
                                           let ka = socket2::TcpKeepalive::new().with_time(Duration::from_millis(delay));
                                           let _ = sock_ref.set_tcp_keepalive(&ka);
                                           let _ = sock_ref.set_keepalive(true);
                                       } else {
                                           let _ = sock_ref.set_keepalive(false);
                                       }
                                   }
                               }
                               SocketCommand::ShutdownWrite => {
                                    let _ = writer.shutdown().await;
                                }
                                SocketCommand::ResetAndDestroy => {
                                    if let Some(tcp_writer) = writer.as_tcp_writer() {
                                        let sock_ref = socket2::SockRef::from(tcp_writer.as_ref());
                                        let _ = sock_ref.set_linger(Some(Duration::from_secs(0)));
                                    }
                                    let _ = writer.shutdown().await;
                                    break;
                                }
                            }
                        }
                        None => { break; }
                    }
               }
               _ = writer_shutdown_rx.recv() => {
                    break; 
               }
           }
        }
    });

    // 2. Reader
    let activity_tx_r = activity_tx.clone();
    let counter_r = counter.clone();
    let reader_id = id;
    get_runtime().spawn(async move {
        debug!("Socket {} reader task started", reader_id);
        pause_rx.mark_changed();
        let mut buf = [0u8; 65536];
        loop {
            let current_paused = *pause_rx.borrow();
            if current_paused {
                if pause_rx.changed().await.is_err() { break; }
                continue;
            }
            match reader.read(&mut buf).await {
                Ok(0) => {
                    emit_event(reader_id, EVENT_CLOSE, &[]);
                    if let Some(c) = &counter_r { c.fetch_sub(1, Ordering::SeqCst); }
                    break;
                }
                Ok(n) => {
                    let _ = activity_tx_r.send(()).await;
                    emit_event(reader_id, EVENT_DATA, &buf[..n]);
                }
                Err(e) => {
                    emit_event(reader_id, EVENT_ERROR, e.to_string().as_bytes());
                    if let Some(c) = &counter_r { c.fetch_sub(1, Ordering::SeqCst); }
                    break;
                }
            }
        }
    });

    // 3. Timeout Watcher
    let watcher_id = id;
    let mut watcher_timeout_rx = timeout_rx;
    let mut watcher_activity_rx = activity_rx;
    get_runtime().spawn(async move {
        debug!("Socket {} timeout task started", watcher_id);
        let mut current_timeout = 0u64;
        loop {
            let delay = if current_timeout > 0 { Duration::from_millis(current_timeout) } else { Duration::from_secs(3600 * 24 * 365) };
            tokio::select! {
                _ = tokio::time::sleep(delay) => { if current_timeout > 0 { emit_event(watcher_id, EVENT_TIMEOUT, &[]); } }
                _ = watcher_activity_rx.recv() => { }
                change = watcher_timeout_rx.changed() => {
                    if change.is_err() { break; }
                    current_timeout = *watcher_timeout_rx.borrow();
                }
            }
        }
    });
}

// -----------------------------------------------------------------------------
// FFI Exports
// -----------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn net_init(callback: CallbackPtr, context: *mut c_void) {
    let _ = env_logger::try_init(); 
    // 确保 Runtime 已初始化（使用默认配置）
    let _ = get_runtime();
    *GLOBAL_CALLBACK.lock().unwrap() = Some((callback, SendPtr(context)));
    info!("Net initialized");
}

/// 使用配置初始化网络库
/// 
/// # Safety
/// - `callback` 必须是有效的函数指针
/// - `context` 必须在回调期间保持有效
/// - `worker_threads`: 工作线程数，0 表示使用 CPU 核心数
/// 
/// 注意：此函数必须在任何其他 net_* 函数之前调用，否则配置将不生效
#[no_mangle]
pub extern "C" fn net_init_with_config(
    callback: CallbackPtr, 
    context: *mut c_void,
    worker_threads: u32,
) {
    let _ = env_logger::try_init();
    
    // 尝试使用指定配置初始化 Runtime
    // 注意：OnceCell 只允许初始化一次，后续调用会忽略配置
    let config = NetConfig { worker_threads };
    let was_initialized = RUNTIME.get().is_some();
    let _ = RUNTIME.get_or_init(|| init_runtime_with_config(config));
    
    if was_initialized {
        debug!("Runtime already initialized, config (worker_threads={}) was ignored", worker_threads);
    } else {
        info!("Net initialized with config: worker_threads={}", worker_threads);
    }
    
    *GLOBAL_CALLBACK.lock().unwrap() = Some((callback, SendPtr(context)));
}

#[no_mangle]
pub extern "C" fn net_create_socket() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let ctx = SocketContext {
        // id,
        tx: None,
        shutdown_tx: None,
        pause_tx: None,
        timeout_tx: None,
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true, // Created sockets start paused waiting for resume()
    };
    SOCKET_MAP.insert(id, ctx);
    debug!("Socket {} created", id);
    id
}

#[no_mangle]
pub extern "C" fn net_connect(id: u32, host: *const c_char, port: c_int) {
    if host.is_null() { return; }
    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().to_string() };
    
    get_runtime().spawn(async move {
        handle_socket_connection(id, host_str, port as u16).await;
    });
}

// REMOVED duplicate net_resume

#[no_mangle]
pub extern "C" fn net_write(id: u32, data: *const u8, len: usize) {
    // 输入验证：空指针配合非零长度是无效的
    if data.is_null() && len > 0 {
        error!("net_write: null data pointer with non-zero length for id={}", id);
        return;
    }

    let tx = {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            ctx.tx.clone()
        } else {
            None
        }
    };

    if let Some(tx) = tx {
        let data_vec = if len == 0 {
            Vec::new()
        } else {
            // SAFETY: 已验证 data 非空且 len > 0
            unsafe { std::slice::from_raw_parts(data, len).to_vec() }
        };
        let _ = tx.try_send(SocketCommand::Data(data_vec));
    }
}

#[no_mangle]
pub extern "C" fn net_close(id: u32) {
    debug!("net_close for id={}", id);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.shutdown_tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(()).await.is_err() {
                    debug!("net_close: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_close: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_destroy_socket(id: u32) {
    // Remove the context and get ownership of it
    if let Some((_, ctx)) = SOCKET_MAP.remove(&id) {
        // Send shutdown signal if available (protective measure)
        // This ensures tasks are properly terminated even if net_close wasn't called
        if let Some(tx) = ctx.shutdown_tx {
            // Use try_send to avoid async; if channel is full/closed, tasks will exit anyway
            let _ = tx.try_send(());
        }
        // Dropping ctx will also drop all senders, causing receivers to get None/closed
        debug!("Socket {} destroyed (with cleanup)", id);
    } else {
        debug!("Socket {} not found for destroy", id);
    }
}

#[no_mangle]
pub extern "C" fn net_socket_reset_and_destroy(id: u32) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::ResetAndDestroy).await;
            });
        }
    }
}

#[no_mangle]
pub extern "C" fn net_create_server() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    debug!("net_create_server: generated id={}", id);
    let ctx = ServerContext {
        // id,
        shutdown_tx: None,
        local_addr: String::new(),
        max_connections: 0,
        current_connections: Arc::new(AtomicU32::new(0)),
    };
    SERVER_MAP.insert(id, ctx);
    debug!("Server {} created", id);
    id
}

#[no_mangle]
pub extern "C" fn net_listen(id: u32, port: c_int, backlog: c_int, ipv6_only: bool, reuse_port: bool) {
    debug!("net_listen: id={}, port={}, ipv6_only={}", id, port, ipv6_only);
    get_runtime().spawn(async move {
        handle_server_listen(id, port as u16, backlog, ipv6_only, reuse_port).await;
    });
}

/// Listen on an existing file descriptor (handle)
/// 
/// # Safety
/// - `fd` must be a valid, already-bound TCP listener file descriptor
/// - The caller is responsible for ensuring the FD remains valid
#[cfg(unix)]
#[no_mangle]
pub extern "C" fn net_listen_handle(id: u32, fd: c_int, backlog: c_int) {
    use std::os::unix::io::FromRawFd;
    
    debug!("net_listen_handle: id={}, fd={}, backlog={}", id, fd, backlog);
    
    get_runtime().spawn(async move {
        // Convert raw FD to std::net::TcpListener
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        
        // Set non-blocking for tokio
        if let Err(e) = std_listener.set_nonblocking(true) {
            error!("Failed to set non-blocking on handle: {}", e);
            emit_event(id, EVENT_ERROR, e.to_string().as_bytes());
            return;
        }
        
        // Convert to tokio TcpListener
        match TcpListener::from_std(std_listener) {
            Ok(listener) => {
                let actual_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
                debug!("Server {} listening on handle fd={}, addr={}", id, fd, actual_addr);
                
                {
                    if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                        ctx.local_addr = actual_addr;
                    }
                }

                emit_event(id, EVENT_CONNECTION, "success".as_bytes());

                let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
                let mut max_conn = 0;
                let current_conn_shared = Arc::new(AtomicU32::new(0));

                {
                    if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                        ctx.shutdown_tx = Some(shutdown_tx);
                        max_conn = ctx.max_connections;
                        ctx.current_connections = current_conn_shared.clone();
                    }
                }

                loop {
                    tokio::select! {
                        accept_result = listener.accept() => {
                            match accept_result {
                                Ok((stream, remote_addr)) => {
                                    let current = current_conn_shared.load(Ordering::SeqCst);
                                    {
                                        if let Some(ctx) = SERVER_MAP.get(&id) {
                                            max_conn = ctx.max_connections;
                                        }
                                    }

                                    if max_conn > 0 && current as i32 >= max_conn {
                                        debug!("Server {} reached max connections ({}), dropping", id, max_conn);
                                        continue;
                                    }

                                    info!("Server {} (handle) accepted connection from {}", id, remote_addr);
                                    
                                    let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                     
                                    let local_addr_str = stream.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                    let remote_addr_str = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                                     
                                    let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                    let (pause_tx, pause_rx) = watch::channel(true);
                                    let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                    let (activity_tx, activity_rx) = mpsc::channel::<()>(32);
                                     
                                    let ctx = SocketContext {
                                        tx: Some(tx),
                                        shutdown_tx: Some(shutdown_tx),
                                        pause_tx: Some(pause_tx),
                                        timeout_tx: Some(timeout_tx),
                                        activity_tx: Some(activity_tx.clone()),
                                        local_addr: local_addr_str,
                                        remote_addr: remote_addr_str,
                                        is_paused: true,
                                    };
                                    SOCKET_MAP.insert(client_id, ctx);
                                     
                                    spawn_socket_tasks_with_channels(
                                        client_id, 
                                        NetStream::Tcp(stream), 
                                        Some(current_conn_shared.clone()),
                                        rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                    );

                                    let client_id_str = client_id.to_string();
                                    emit_event(id, EVENT_CONNECTION, client_id_str.as_bytes());
                                }
                                Err(e) => {
                                    error!("Server {} accept error: {}", id, e);
                                }
                            }
                        }
                        _ = shutdown_rx.recv() => {
                            debug!("Server {} (handle) shutdown signal received", id);
                            break;
                        }
                    }
                }
                drop(listener);
                SERVER_MAP.remove(&id);
                emit_event(id, EVENT_CLOSE, &[]);
            }
            Err(e) => {
                error!("Failed to create listener from handle fd={}: {}", fd, e);
                emit_event(id, EVENT_ERROR, e.to_string().as_bytes());
            }
        }
    });
}

#[cfg(not(unix))]
#[no_mangle]
pub extern "C" fn net_listen_handle(_id: u32, _fd: c_int, _backlog: c_int) {
    error!("net_listen_handle: not supported on this platform");
    emit_event(_id, EVENT_ERROR, b"listen(handle) not supported on this platform");
}

#[no_mangle]
pub extern "C" fn net_server_set_max_connections(id: u32, max_connections: c_int) {
    if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
        ctx.max_connections = max_connections;
        debug!("Server {} max_connections set to {}", id, max_connections);
    }
}

#[no_mangle]
pub extern "C" fn net_server_close(id: u32) {
    debug!("net_server_close: id={}", id);
    if let Some(ctx) = SERVER_MAP.get(&id) {
        if let Some(tx) = &ctx.shutdown_tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(()).await.is_err() {
                    debug!("net_server_close: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_server_close: server {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_destroy_server(id: u32) {
    // Remove the context and get ownership of it
    if let Some((_, ctx)) = SERVER_MAP.remove(&id) {
        // Send shutdown signal if available (protective measure)
        // This ensures the server task is properly terminated even if net_server_close wasn't called
        if let Some(tx) = ctx.shutdown_tx {
            // Use try_send to avoid async; if channel is full/closed, task will exit anyway
            let _ = tx.try_send(());
        }
        debug!("Server {} destroyed (with cleanup)", id);
    } else {
        debug!("Server {} not found for destroy", id);
    }
}

#[no_mangle]
pub extern "C" fn net_set_nodelay(id: u32, enable: bool) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::SetNoDelay(enable)).await;
            });
        }
    }
}

#[no_mangle]
pub extern "C" fn net_set_keepalive(id: u32, enable: bool, delay_ms: u64) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::SetKeepAlive(enable, delay_ms)).await;
            });
        }
    }
}

#[no_mangle]
pub extern "C" fn net_get_local_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let s = &ctx.local_addr;
        let s_len = s.len();
        // 需要 s_len + 1 字节空间存放字符串和 null terminator
        if !buf.is_null() && len >= s_len + 1 {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0; // null terminator
            }
        }
        return s_len;
    }
    0
}

#[no_mangle]
pub extern "C" fn net_get_remote_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let s = &ctx.remote_addr;
        let s_len = s.len();
        // 需要 s_len + 1 字节空间存放字符串和 null terminator
        if !buf.is_null() && len >= s_len + 1 {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0; // null terminator
            }
        }
        return s_len;
    }
    0
}

#[no_mangle]
pub extern "C" fn net_get_server_local_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SERVER_MAP.get(&id) {
        let s = &ctx.local_addr;
        let s_len = s.len();
        // 需要 s_len + 1 字节空间存放字符串和 null terminator
        if !buf.is_null() && len >= s_len + 1 {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0; // null terminator
            }
        }
        return s_len;
    }
    0
}

#[no_mangle]
pub extern "C" fn net_pause(id: u32) {
    debug!("net_pause for id={}", id);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        ctx.is_paused = true;
        if let Some(tx) = &ctx.pause_tx {
            if tx.send(true).is_err() {
                debug!("net_pause: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_pause: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_resume(id: u32) {
    debug!("net_resume for id={}", id);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        ctx.is_paused = false;
        if let Some(tx) = &ctx.pause_tx {
            if tx.send(false).is_err() {
                debug!("net_resume: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_resume: socket {} not found", id);
    }
}

// REMOVED duplicate net_resume

#[no_mangle]
pub extern "C" fn net_set_timeout(id: u32, timeout_ms: u64) {
    debug!("net_set_timeout for id={}, ms={}", id, timeout_ms);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.timeout_tx {
            if tx.send(timeout_ms).is_err() {
                debug!("net_set_timeout: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_set_timeout: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_shutdown(id: u32) {
    debug!("net_shutdown for id={}", id);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(SocketCommand::ShutdownWrite).await.is_err() {
                    debug!("net_shutdown: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_shutdown: socket {} not found", id);
    }
}


// -----------------------------------------------------------------------------
// Unix Domain Sockets
// -----------------------------------------------------------------------------

#[cfg(unix)]
async fn handle_unix_connection(id: u32, path: String) {
    debug!("Connecting to Unix socket: {}", path);
    match UnixStream::connect(&path).await {
        Ok(stream) => {
            debug!("Connected to Unix socket {}", path);
            emit_event(id, EVENT_CONNECT, &[]);
            spawn_socket_tasks(id, NetStream::Unix(stream));
        }
        Err(e) => {
            error!("Failed to connect to Unix socket {}: {}", path, e);
            let err_msg = e.to_string();
            emit_event(id, EVENT_ERROR, err_msg.as_bytes());
        }
    }
}

#[cfg(unix)]
async fn handle_server_listen_unix(id: u32, path: String, _backlog: i32) {
    // Remove old socket file if exists (to avoid "address already in use" error)
    let _ = std::fs::remove_file(&path);
    
    match UnixListener::bind(&path) {
        Ok(listener) => {
            debug!("Server {} listening on Unix socket {}", id, path);
            emit_event(id, EVENT_CONNECTION, "success".as_bytes());

            let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
            let mut max_conn = 0;
            let current_conn_shared = Arc::new(AtomicU32::new(0));

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.shutdown_tx = Some(shutdown_tx);
                    max_conn = ctx.max_connections;
                    ctx.current_connections = current_conn_shared.clone();
                }
            }

            loop {
                tokio::select! {
                    accept_result = listener.accept() => {
                        match accept_result {
                            Ok((stream, _remote_addr)) => {
                                // Check max connections
                                let current = current_conn_shared.load(Ordering::SeqCst);
                                {
                                    if let Some(ctx) = SERVER_MAP.get(&id) {
                                        max_conn = ctx.max_connections;
                                    }
                                }

                                if max_conn > 0 && current as i32 >= max_conn {
                                    debug!("Server {} reached max connections ({}) for Unix socket", id, max_conn);
                                    continue;
                                }

                                // Create a new socket ID for this connection
                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                
                                // Create channels SYNCHRONOUSLY
                                let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                let (pause_tx, pause_rx) = watch::channel(true); // Start paused
                                let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

                                let ctx = SocketContext {
                                    tx: Some(tx),
                                    shutdown_tx: Some(shutdown_tx),
                                    pause_tx: Some(pause_tx),
                                    timeout_tx: Some(timeout_tx),
                                    activity_tx: Some(activity_tx.clone()),
                                    local_addr: String::new(),
                                    remote_addr: String::new(),
                                    is_paused: true,
                                };
                                SOCKET_MAP.insert(client_id, ctx);
                                
                                 spawn_socket_tasks_with_channels(
                                    client_id, 
                                    NetStream::Unix(stream), 
                                    Some(current_conn_shared.clone()),
                                    rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                );

                                let client_id_str = client_id.to_string();
                                info!("[RUST] Emitting EVENT_CONNECTION for server_id={}, client_id={}", id, client_id);
                                emit_event(id, EVENT_CONNECTION, client_id_str.as_bytes());
                            }
                            Err(e) => {
                                error!("Server {} accept error: {}", id, e);
                            }
                        }
                    }
                     _ = shutdown_rx.recv() => {
                        debug!("Server {} shutdown signal received", id);
                        break;
                    }
                }
            }
            // Cleanup: drop listener and remove socket file
            drop(listener);
            if let Err(e) = std::fs::remove_file(&path) {
                debug!("Failed to remove Unix socket file {}: {}", path, e);
            } else {
                debug!("Unix socket file {} removed", path);
            }
            emit_event(id, EVENT_CLOSE, &[]);
        }
        Err(e) => {
             error!("Failed to bind server {}: {}", id, e);
             let err_msg = e.to_string();
             emit_event(id, EVENT_ERROR, err_msg.as_bytes());
        }
    }
}

#[no_mangle]
pub extern "C" fn net_connect_unix(id: u32, path: *const c_char) {
    // 输入验证
    if path.is_null() {
        error!("net_connect_unix: null path pointer for id={}", id);
        emit_event(id, EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };
    
    let ctx = SocketContext {
        tx: None,
        shutdown_tx: None,
        pause_tx: None,
        timeout_tx: None,
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true,
    };
    SOCKET_MAP.insert(id, ctx);
    
    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_unix_connection(id, path_str).await;
    });
    
    #[cfg(not(unix))]
    {
        error!("Unix sockets not supported on this platform");
    }
}

#[no_mangle]
pub extern "C" fn net_listen_unix(id: u32, path: *const c_char, backlog: c_int) {
    // 输入验证
    if path.is_null() {
        error!("net_listen_unix: null path pointer for id={}", id);
        emit_event(id, EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };
    
    // ServerContext for Unix
    let id_already_created = SERVER_MAP.contains_key(&id);

    if !id_already_created {
         let ctx = ServerContext {
            shutdown_tx: None,
            local_addr: path_str.clone(),
            max_connections: 0,
            current_connections: Arc::new(AtomicU32::new(0)),
        };
        SERVER_MAP.insert(id, ctx);
    }
    
    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_server_listen_unix(id, path_str, backlog).await;
    });
    
     #[cfg(not(unix))]
    {
        error!("Unix sockets not supported on this platform");
    }
}
