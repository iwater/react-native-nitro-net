//! Network stream abstraction types
//!
//! This module provides a unified interface for TCP, TLS, and Unix streams.
//! It includes SharedTlsStream for keeping TLS connections accessible for
//! export_keying_material and other post-handshake operations.

use std::sync::{Arc, Mutex};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

// -----------------------------------------------------------------------------
// Shared TLS Stream (for export_keying_material support)
// -----------------------------------------------------------------------------

/// A wrapper around TlsStream that allows shared access for both I/O and
/// connection operations like export_keying_material.
///
/// It implements AsyncRead/AsyncWrite by locking a synchronous Mutex
/// and polling the underlying stream. This prevents deadlocks where
/// one task holds an async lock while waiting for I/O.
pub struct SharedClientTlsStream<IO> {
    inner: Arc<Mutex<ClientTlsStream<IO>>>,
}

impl<IO> Clone for SharedClientTlsStream<IO> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SharedClientTlsStream<IO> {
    pub fn new(stream: ClientTlsStream<IO>) -> Self {
        Self { inner: Arc::new(Mutex::new(stream)) }
    }

    /// Export keying material from the TLS connection (RFC 5705).
    pub fn export_keying_material_sync(
        &self,
        length: usize,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, rustls::Error> {
        let guard = self.inner.lock().map_err(|_| rustls::Error::General("Poisoned mutex".to_string()))?;
        let (_, conn) = guard.get_ref();
        let mut output = vec![0u8; length];
        conn.export_keying_material(&mut output, label, context)?;
        Ok(output)
    }
}

impl SharedClientTlsStream<TcpStream> {
    pub fn local_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.local_addr().ok()).map(|a| a.to_string()).unwrap_or_default()
    }

    pub fn peer_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.peer_addr().ok()).map(|a| a.to_string()).unwrap_or_default()
    }

    /// 借出底层 TCP 流执行 socket 级操作（set_linger / set_nodelay / keepalive）。
    /// inner 是 Mutex，没法把引用交出去，所以用回调形式。
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.get_ref().0))
    }
}

/// 嵌套 TLS 的内层 IO：TLS#2 的底层是 TLS#1（`ClientTlsStream<TcpStream>`）。
pub type NestedTlsIo = ClientTlsStream<TcpStream>;
pub type SharedNestedTlsStream = SharedClientTlsStream<NestedTlsIo>;

/// `impersonate` 路径的 BoringSSL 客户端流。
#[cfg(feature = "impersonate")]
pub type BtlsClientStream = tokio_btls::SslStream<TcpStream>;

/// impersonate + https 代理：BoringSSL TLS#2 套在 rustls TLS#1 上。
#[cfg(feature = "impersonate")]
pub type BtlsNestedClientStream = tokio_btls::SslStream<ClientTlsStream<TcpStream>>;

/// btls（impersonate）客户端的共享包装，与 `SharedClientTlsStream` 同构。
///
/// 为什么不用 `tokio::io::split`：tokio 的 `WriteHalf` **没有 `get_ref()`**，
/// 而 `setNoDelay`/`setKeepAlive`/`set_linger` 必须作用在底层 `TcpStream` 上 ——
/// profile 连接上这三项此前一直静默失效（T1）。`tokio_btls::SslStream::get_ref()`
/// 能拿到 TCP，所以这里换成 `Arc<Mutex<SslStream>>`（读写串行化，与 rustls 的
/// Shared 变体同一套设计；btls 在 H1 上本来就是单写单读，锁竞争不是瓶颈）。
#[cfg(feature = "impersonate")]
pub struct SharedBtlsStream<IO> {
    inner: Arc<Mutex<tokio_btls::SslStream<IO>>>,
}

#[cfg(feature = "impersonate")]
impl<IO> Clone for SharedBtlsStream<IO> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

#[cfg(feature = "impersonate")]
impl<IO> SharedBtlsStream<IO> {
    pub fn new(stream: tokio_btls::SslStream<IO>) -> Self {
        Self { inner: Arc::new(Mutex::new(stream)) }
    }
}

#[cfg(feature = "impersonate")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for SharedBtlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

#[cfg(feature = "impersonate")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SharedBtlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

#[cfg(feature = "impersonate")]
impl SharedBtlsStream<TcpStream> {
    /// 直连的 impersonated 连接：`SslStream::get_ref()` 就是 TCP。
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.get_ref()))
    }
}

#[cfg(feature = "impersonate")]
impl SharedBtlsStream<ClientTlsStream<TcpStream>> {
    /// impersonate + https 代理：穿透两层（btls over rustls）拿到最初的 TCP。
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.get_ref().get_ref().0))
    }
}

#[cfg(feature = "impersonate")]
impl<IO> SharedBtlsStream<IO> {
    /// 在 Ssl 上执行一个同步操作（导出 keying material / 读 curve 等）。
    /// 锁只在同步调用期间持有；poll 里的锁同样只在非阻塞 poll 内。
    pub fn with_ssl<R>(&self, f: impl FnOnce(&btls::ssl::SslRef) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.ssl()))
    }
}

/// impersonated 流的共享句柄：H1 的 socket 任务、ctx 里的 EKM getter 与 H2 session
/// 共用同一个 `SslStream`。两种承载（直连 / https 代理）在这里归一。
#[cfg(feature = "impersonate")]
#[derive(Clone)]
pub enum SharedProfileTls {
    Direct(SharedBtlsStream<TcpStream>),
    OverRustls(SharedBtlsStream<ClientTlsStream<TcpStream>>),
}

#[cfg(feature = "impersonate")]
impl SharedProfileTls {
    pub fn with_ssl<R>(&self, f: impl FnOnce(&btls::ssl::SslRef) -> R) -> Option<R> {
        match self {
            Self::Direct(stream) => stream.with_ssl(f),
            Self::OverRustls(stream) => stream.with_ssl(f),
        }
    }

    /// RFC 5705 / TLS1.3 exporter。与 node 的 `tlssocket.exportKeyingMaterial()` 同义。
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &str,
        context: Option<&[u8]>,
    ) -> Result<(), String> {
        self.with_ssl(|ssl| ssl.export_keying_material(out, label, context))
            .ok_or_else(|| "TLS stream mutex poisoned".to_string())?
            .map_err(|error| format!("{error}"))
    }
}

#[cfg(feature = "impersonate")]
impl AsyncRead for SharedProfileTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::OverRustls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

#[cfg(feature = "impersonate")]
impl AsyncWrite for SharedProfileTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::OverRustls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_flush(cx),
            Self::OverRustls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::OverRustls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl SharedClientTlsStream<NestedTlsIo> {
    pub fn local_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard
            .and_then(|g| g.get_ref().0.get_ref().0.local_addr().ok())
            .map(|a| a.to_string())
            .unwrap_or_default()
    }

    pub fn peer_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard
            .and_then(|g| g.get_ref().0.get_ref().0.peer_addr().ok())
            .map(|a| a.to_string())
            .unwrap_or_default()
    }

    /// 穿透两层 TLS 拿到最初的 TCP 流（setNoDelay / keepalive / linger 用）。
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.get_ref().0.get_ref().0))
    }
}

#[cfg(unix)]
impl SharedClientTlsStream<UnixStream> {
    pub fn local_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.local_addr().ok()).map(|a| format!("{:?}", a)).unwrap_or_default()
    }

    pub fn peer_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.peer_addr().ok()).map(|a| format!("{:?}", a)).unwrap_or_default()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for SharedClientTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SharedClientTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

/// Same for server TLS streams
pub struct SharedServerTlsStream<IO> {
    inner: Arc<Mutex<ServerTlsStream<IO>>>,
}

impl<IO> Clone for SharedServerTlsStream<IO> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SharedServerTlsStream<IO> {
    pub fn new(stream: ServerTlsStream<IO>) -> Self {
        Self { inner: Arc::new(Mutex::new(stream)) }
    }

    pub fn export_keying_material_sync(
        &self,
        length: usize,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, rustls::Error> {
        let guard = self.inner.lock().map_err(|_| rustls::Error::General("Poisoned mutex".to_string()))?;
        let (_, conn) = guard.get_ref();
        let mut output = vec![0u8; length];
        conn.export_keying_material(&mut output, label, context)?;
        Ok(output)
    }
}

impl SharedServerTlsStream<TcpStream> {
    pub fn local_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.local_addr().ok()).map(|a| a.to_string()).unwrap_or_default()
    }

    pub fn peer_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.peer_addr().ok()).map(|a| a.to_string()).unwrap_or_default()
    }

    /// 借出底层 TCP 流执行 socket 级操作（见 SharedClientTlsStream::with_tcp_stream）
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        Some(f(guard.get_ref().0))
    }
}

#[cfg(unix)]
impl SharedServerTlsStream<UnixStream> {
    pub fn local_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.local_addr().ok()).map(|a| format!("{:?}", a)).unwrap_or_default()
    }

    pub fn peer_addr(&self) -> String {
        let guard = self.inner.lock().ok();
        guard.and_then(|g| g.get_ref().0.peer_addr().ok()).map(|a| format!("{:?}", a)).unwrap_or_default()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for SharedServerTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SharedServerTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.inner.lock().map_err(|_| std::io::Error::other("Poisoned mutex"))?;
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

// -----------------------------------------------------------------------------
// Read Half
// -----------------------------------------------------------------------------

pub enum NetReadHalf {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    SharedTlsClient(SharedClientTlsStream<TcpStream>),
    SharedTlsClientOverTls(SharedNestedTlsStream),
    SharedTlsServer(SharedServerTlsStream<TcpStream>),
    #[cfg(feature = "impersonate")]
    BtlsClient(SharedBtlsStream<TcpStream>),
    #[cfg(feature = "impersonate")]
    BtlsClientOverTls(SharedBtlsStream<ClientTlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
    #[cfg(unix)]
    #[cfg(unix)]
    #[cfg(unix)]
    SharedTlsClientUnix(SharedClientTlsStream<UnixStream>),
    #[cfg(unix)]
    SharedTlsServerUnix(SharedServerTlsStream<UnixStream>),
}

impl AsyncRead for NetReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            NetReadHalf::Tcp(r) => Pin::new(r).poll_read(cx, buf),
            NetReadHalf::SharedTlsClient(r) => Pin::new(r).poll_read(cx, buf),
            NetReadHalf::SharedTlsClientOverTls(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(feature = "impersonate")]
            NetReadHalf::BtlsClient(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(feature = "impersonate")]
            NetReadHalf::BtlsClientOverTls(r) => Pin::new(r).poll_read(cx, buf),
            NetReadHalf::SharedTlsServer(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(unix)]
            NetReadHalf::Unix(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetReadHalf::SharedTlsClientUnix(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(unix)]
            NetReadHalf::SharedTlsServerUnix(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

// -----------------------------------------------------------------------------
// Write Half
// -----------------------------------------------------------------------------

pub enum NetWriteHalf {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    SharedTlsClient(SharedClientTlsStream<TcpStream>),
    SharedTlsClientOverTls(SharedNestedTlsStream),
    SharedTlsServer(SharedServerTlsStream<TcpStream>),
    #[cfg(feature = "impersonate")]
    BtlsClient(SharedBtlsStream<TcpStream>),
    #[cfg(feature = "impersonate")]
    BtlsClientOverTls(SharedBtlsStream<ClientTlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
    #[cfg(unix)]
    #[cfg(unix)]
    #[cfg(unix)]
    SharedTlsClientUnix(SharedClientTlsStream<UnixStream>),
    #[cfg(unix)]
    SharedTlsServerUnix(SharedServerTlsStream<UnixStream>),
}

impl AsyncWrite for NetWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            NetWriteHalf::Tcp(w) => Pin::new(w).poll_write(cx, buf),
            NetWriteHalf::SharedTlsClient(w) => Pin::new(w).poll_write(cx, buf),
            NetWriteHalf::SharedTlsClientOverTls(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClient(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClientOverTls(w) => Pin::new(w).poll_write(cx, buf),
            NetWriteHalf::SharedTlsServer(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetWriteHalf::SharedTlsClientUnix(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(unix)]
            NetWriteHalf::SharedTlsServerUnix(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            NetWriteHalf::Tcp(w) => Pin::new(w).poll_flush(cx),
            NetWriteHalf::SharedTlsClient(w) => Pin::new(w).poll_flush(cx),
            NetWriteHalf::SharedTlsClientOverTls(w) => Pin::new(w).poll_flush(cx),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClient(w) => Pin::new(w).poll_flush(cx),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClientOverTls(w) => Pin::new(w).poll_flush(cx),
            NetWriteHalf::SharedTlsServer(w) => Pin::new(w).poll_flush(cx),
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => Pin::new(w).poll_flush(cx),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetWriteHalf::SharedTlsClientUnix(w) => Pin::new(w).poll_flush(cx),
            #[cfg(unix)]
            NetWriteHalf::SharedTlsServerUnix(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            NetWriteHalf::Tcp(w) => Pin::new(w).poll_shutdown(cx),
            NetWriteHalf::SharedTlsClient(w) => Pin::new(w).poll_shutdown(cx),
            NetWriteHalf::SharedTlsClientOverTls(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClient(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClientOverTls(w) => Pin::new(w).poll_shutdown(cx),
            NetWriteHalf::SharedTlsServer(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetWriteHalf::SharedTlsClientUnix(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(unix)]
            NetWriteHalf::SharedTlsServerUnix(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

impl NetWriteHalf {
    /// 把读半区与写半区拼回整条流 —— **就地 TLS 升级**（#82）用。
    ///
    /// 只有明文变体（Tcp / Unix）能重组：TLS 变体本来就是共享句柄，两半指向同一个流，
    /// 不需要也不应该重组。两半不是同一个 socket 时 tokio 的 `reunite` 会报错，这里按 `None`。
    pub fn reunite(self, read: NetReadHalf) -> Option<NetStream> {
        match (read, self) {
            (NetReadHalf::Tcp(r), NetWriteHalf::Tcp(w)) => r.reunite(w).ok().map(NetStream::Tcp),
            #[cfg(unix)]
            (NetReadHalf::Unix(r), NetWriteHalf::Unix(w)) => r.reunite(w).ok().map(NetStream::Unix),
            _ => None,
        }
    }
}

impl NetWriteHalf {
    /// 在底层 TCP 流上执行 socket 级操作（set_linger / set_nodelay / keepalive）。
    ///
    /// **TLS 变体也能取到底层 TCP 流** —— 原先这里的 `as_tcp_writer` 对 TLS 返回 None，
    /// 于是 TLS 连接上 linger(0) 设不上、reset 实际退化成优雅关闭（R-M13 / C-M5），
    /// setNoDelay/setKeepAlive 也静默失效。已用本方法取代它，避免再踩同一个坑。
    /// 非 TCP 变体（unix）返回 None。
    pub fn with_tcp_stream<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> Option<R> {
        match self {
            NetWriteHalf::Tcp(w) => Some(f(w.as_ref())),
            NetWriteHalf::SharedTlsClient(s) => s.with_tcp_stream(f),
            NetWriteHalf::SharedTlsClientOverTls(s) => s.with_tcp_stream(f),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClient(s) => s.with_tcp_stream(f),
            #[cfg(feature = "impersonate")]
            NetWriteHalf::BtlsClientOverTls(s) => s.with_tcp_stream(f),
            NetWriteHalf::SharedTlsServer(s) => s.with_tcp_stream(f),
            // 非 TCP 承载（unix domain）返回 None。这里**不留 `_` 兜底**：
            // 将来新增任何承载变体都必须在这里显式表态，别让「忘记接线」变成静默 no-op（T1）。
            #[cfg(unix)]
            NetWriteHalf::Unix(_) => None,
            #[cfg(unix)]
            NetWriteHalf::SharedTlsClientUnix(_) => None,
            #[cfg(unix)]
            NetWriteHalf::SharedTlsServerUnix(_) => None,
        }
    }
}

// -----------------------------------------------------------------------------
// Full Stream
// -----------------------------------------------------------------------------

pub enum NetStream {
    Tcp(TcpStream),
    SharedTlsClient(SharedClientTlsStream<TcpStream>),
    /// https 代理：TLS#2（源站）套在 TLS#1（代理）上
    SharedTlsClientOverTls(SharedNestedTlsStream),
    SharedTlsServer(SharedServerTlsStream<TcpStream>),
    /// impersonate：BoringSSL 客户端流（共享句柄：H1 任务与 EKM getter 共用）
    #[cfg(feature = "impersonate")]
    BtlsClient(SharedBtlsStream<TcpStream>),
    /// impersonate + https 代理：BoringSSL 套在 rustls 外层 TLS 上
    #[cfg(feature = "impersonate")]
    BtlsClientOverTls(SharedBtlsStream<ClientTlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(unix)]
    #[cfg(unix)]
    #[cfg(unix)]
    SharedTlsClientUnix(SharedClientTlsStream<UnixStream>),
    #[cfg(unix)]
    SharedTlsServerUnix(SharedServerTlsStream<UnixStream>),
}

impl NetStream {
    pub fn local_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            NetStream::SharedTlsClient(s) => s.local_addr(),
            NetStream::SharedTlsClientOverTls(s) => s.local_addr(),
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClient(s) => s
                .with_tcp_stream(|tcp| tcp.local_addr().map(|a| a.to_string()).unwrap_or_default())
                .unwrap_or_default(),
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClientOverTls(s) => s
                .with_tcp_stream(|tcp| tcp.local_addr().map(|a| a.to_string()).unwrap_or_default())
                .unwrap_or_default(),
            NetStream::SharedTlsServer(s) => s.local_addr(),
            #[cfg(unix)]
            NetStream::Unix(s) => s
                .local_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetStream::SharedTlsClientUnix(s) => s.local_addr(),
            #[cfg(unix)]
            NetStream::SharedTlsServerUnix(s) => s.local_addr(),
        }
    }

    pub fn peer_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
            NetStream::SharedTlsClient(s) => s.peer_addr(),
            NetStream::SharedTlsClientOverTls(s) => s.peer_addr(),
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClient(s) => s
                .with_tcp_stream(|tcp| tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default())
                .unwrap_or_default(),
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClientOverTls(s) => s
                .with_tcp_stream(|tcp| tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default())
                .unwrap_or_default(),
            NetStream::SharedTlsServer(s) => s.peer_addr(),
            #[cfg(unix)]
            NetStream::Unix(s) => s
                .peer_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetStream::SharedTlsClientUnix(s) => s.peer_addr(),
            #[cfg(unix)]
            NetStream::SharedTlsServerUnix(s) => s.peer_addr(),
        }
    }

    pub fn into_split(self) -> (NetReadHalf, NetWriteHalf) {
        match self {
            NetStream::Tcp(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Tcp(r), NetWriteHalf::Tcp(w))
            }
            NetStream::SharedTlsClient(s) => {
                (NetReadHalf::SharedTlsClient(s.clone()), NetWriteHalf::SharedTlsClient(s))
            }
            NetStream::SharedTlsClientOverTls(s) => (
                NetReadHalf::SharedTlsClientOverTls(s.clone()),
                NetWriteHalf::SharedTlsClientOverTls(s),
            ),
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClient(s) => {
                (NetReadHalf::BtlsClient(s.clone()), NetWriteHalf::BtlsClient(s))
            }
            #[cfg(feature = "impersonate")]
            NetStream::BtlsClientOverTls(s) => {
                (
                    NetReadHalf::BtlsClientOverTls(s.clone()),
                    NetWriteHalf::BtlsClientOverTls(s),
                )
            }
            NetStream::SharedTlsServer(s) => {
                (NetReadHalf::SharedTlsServer(s.clone()), NetWriteHalf::SharedTlsServer(s))
            }
            #[cfg(unix)]
            NetStream::Unix(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Unix(r), NetWriteHalf::Unix(w))
            }
            #[cfg(unix)]
            #[cfg(unix)]
            #[cfg(unix)]
            NetStream::SharedTlsClientUnix(s) => {
                (NetReadHalf::SharedTlsClientUnix(s.clone()), NetWriteHalf::SharedTlsClientUnix(s))
            }
            #[cfg(unix)]
            NetStream::SharedTlsServerUnix(s) => {
                (NetReadHalf::SharedTlsServerUnix(s.clone()), NetWriteHalf::SharedTlsServerUnix(s))
            }
        }
    }
}
