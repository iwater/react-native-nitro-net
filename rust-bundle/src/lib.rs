//! rust_c_net
//!
//! A C-compatible network library for React Native, built with Tokio and Rustls.

pub mod types;
pub mod stream;
pub mod tls;
pub mod verified_chain;
pub mod context;
pub mod runtime;
pub mod socket;
pub mod server;
pub mod http_parser;
pub mod ffi;
#[cfg(feature = "impersonate")]
pub mod impersonate;
#[cfg(feature = "impersonate")]
pub mod h2_session;
#[cfg(feature = "impersonate")]
pub mod h2_server;

// Re-export all FFI functions at the crate root for tests and legacy compatibility
pub use ffi::*;
