//! Network stream abstraction types
//!
//! This module provides a unified interface for TCP, TLS, and Unix streams.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

// -----------------------------------------------------------------------------
// Read Half
// -----------------------------------------------------------------------------

pub enum NetReadHalf {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    TlsClient(tokio::io::ReadHalf<ClientTlsStream<TcpStream>>),
    TlsServer(tokio::io::ReadHalf<ServerTlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
    #[cfg(unix)]
    TlsClientUnix(tokio::io::ReadHalf<ClientTlsStream<UnixStream>>),
    #[cfg(unix)]
    TlsServerUnix(tokio::io::ReadHalf<ServerTlsStream<UnixStream>>),
}

impl NetReadHalf {
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            NetReadHalf::Tcp(r) => r.read(buf).await,
            NetReadHalf::TlsClient(r) => r.read(buf).await,
            NetReadHalf::TlsServer(r) => r.read(buf).await,
            #[cfg(unix)]
            NetReadHalf::Unix(r) => r.read(buf).await,
            #[cfg(unix)]
            NetReadHalf::TlsClientUnix(r) => r.read(buf).await,
            #[cfg(unix)]
            NetReadHalf::TlsServerUnix(r) => r.read(buf).await,
        }
    }
}

// -----------------------------------------------------------------------------
// Write Half
// -----------------------------------------------------------------------------

pub enum NetWriteHalf {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    TlsClient(tokio::io::WriteHalf<ClientTlsStream<TcpStream>>),
    TlsServer(tokio::io::WriteHalf<ServerTlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
    #[cfg(unix)]
    TlsClientUnix(tokio::io::WriteHalf<ClientTlsStream<UnixStream>>),
    #[cfg(unix)]
    TlsServerUnix(tokio::io::WriteHalf<ServerTlsStream<UnixStream>>),
}

impl NetWriteHalf {
    pub async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.write_all(buf).await,
            NetWriteHalf::TlsClient(w) => w.write_all(buf).await,
            NetWriteHalf::TlsServer(w) => w.write_all(buf).await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.write_all(buf).await,
            #[cfg(unix)]
            NetWriteHalf::TlsClientUnix(w) => w.write_all(buf).await,
            #[cfg(unix)]
            NetWriteHalf::TlsServerUnix(w) => w.write_all(buf).await,
        }
    }

    pub async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.flush().await,
            NetWriteHalf::TlsClient(w) => w.flush().await,
            NetWriteHalf::TlsServer(w) => w.flush().await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.flush().await,
            #[cfg(unix)]
            NetWriteHalf::TlsClientUnix(w) => w.flush().await,
            #[cfg(unix)]
            NetWriteHalf::TlsServerUnix(w) => w.flush().await,
        }
    }

    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            NetWriteHalf::Tcp(w) => w.shutdown().await,
            NetWriteHalf::TlsClient(w) => w.shutdown().await,
            NetWriteHalf::TlsServer(w) => w.shutdown().await,
            #[cfg(unix)]
            NetWriteHalf::Unix(w) => w.shutdown().await,
            #[cfg(unix)]
            NetWriteHalf::TlsClientUnix(w) => w.shutdown().await,
            #[cfg(unix)]
            NetWriteHalf::TlsServerUnix(w) => w.shutdown().await,
        }
    }

    pub fn as_tcp_writer(&self) -> Option<&tokio::net::tcp::OwnedWriteHalf> {
        match self {
            NetWriteHalf::Tcp(w) => Some(w),
            _ => None,
        }
    }
}

// -----------------------------------------------------------------------------
// Full Stream
// -----------------------------------------------------------------------------

pub enum NetStream {
    Tcp(TcpStream),
    TlsClient(ClientTlsStream<TcpStream>),
    TlsServer(ServerTlsStream<TcpStream>),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(unix)]
    TlsClientUnix(ClientTlsStream<UnixStream>),
    #[cfg(unix)]
    TlsServerUnix(ServerTlsStream<UnixStream>),
}

impl NetStream {
    pub fn local_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            NetStream::TlsClient(s) => s
                .get_ref()
                .0
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            NetStream::TlsServer(s) => s
                .get_ref()
                .0
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::Unix(s) => s
                .local_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::TlsClientUnix(s) => s
                .get_ref()
                .0
                .local_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::TlsServerUnix(s) => s
                .get_ref()
                .0
                .local_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
        }
    }

    pub fn peer_addr(&self) -> String {
        match self {
            NetStream::Tcp(s) => s.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
            NetStream::TlsClient(s) => s
                .get_ref()
                .0
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            NetStream::TlsServer(s) => s
                .get_ref()
                .0
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::Unix(s) => s
                .peer_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::TlsClientUnix(s) => s
                .get_ref()
                .0
                .peer_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
            #[cfg(unix)]
            NetStream::TlsServerUnix(s) => s
                .get_ref()
                .0
                .peer_addr()
                .map(|a| format!("{:?}", a))
                .unwrap_or_default(),
        }
    }

    pub fn into_split(self) -> (NetReadHalf, NetWriteHalf) {
        match self {
            NetStream::Tcp(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Tcp(r), NetWriteHalf::Tcp(w))
            }
            NetStream::TlsClient(s) => {
                let (r, w) = tokio::io::split(s);
                (NetReadHalf::TlsClient(r), NetWriteHalf::TlsClient(w))
            }
            NetStream::TlsServer(s) => {
                let (r, w) = tokio::io::split(s);
                (NetReadHalf::TlsServer(r), NetWriteHalf::TlsServer(w))
            }
            #[cfg(unix)]
            NetStream::Unix(s) => {
                let (r, w) = s.into_split();
                (NetReadHalf::Unix(r), NetWriteHalf::Unix(w))
            }
            #[cfg(unix)]
            NetStream::TlsClientUnix(s) => {
                let (r, w) = tokio::io::split(s);
                (NetReadHalf::TlsClientUnix(r), NetWriteHalf::TlsClientUnix(w))
            }
            #[cfg(unix)]
            NetStream::TlsServerUnix(s) => {
                let (r, w) = tokio::io::split(s);
                (NetReadHalf::TlsServerUnix(r), NetWriteHalf::TlsServerUnix(w))
            }
        }
    }
}
