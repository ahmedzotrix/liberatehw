//! Unified asynchronous transport abstraction for real physical devices
//! (LAN UDP/TCP, Serial/UART, USB via pure-Rust `nusb`, Android ADB `btsnoop` puller)
//! and deterministic virtual devices.

pub mod adb_btsnoop;
pub mod lan;
pub mod live_sniffer;
pub mod serial;
#[cfg(feature = "usb")]
pub mod usb;

use std::time::Duration;

use async_trait::async_trait;
use liberatehw_capture::CapturedPacket;
use liberatehw_spec::TransportKind;
use thiserror::Error;

pub use adb_btsnoop::{AdbPullResult, pull_android_btsnoop};
pub use lan::{LanTcpAdapter, LanUdpAdapter};
pub use live_sniffer::{HostCaptureCapabilities, detect_capture_capabilities};
pub use serial::{SerialAdapter, list_serial_ports};
#[cfg(feature = "usb")]
pub use usb::{UsbAdapter, UsbDeviceSummary, list_usb_devices};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error on transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport timeout waiting for device response after {0:?}")]
    Timeout(Duration),
    #[error("transport device not found: {0}")]
    NotFound(String),
    #[error("external tool '{tool}' failed: {message}")]
    ExternalTool { tool: String, message: String },
    #[error("transport error: {0}")]
    Other(String),
}

/// Unified asynchronous interface for exchanging binary frames with any hardware transport.
#[async_trait]
pub trait TransportAdapter: Send + Sync {
    /// Physical or logical transport type.
    fn kind(&self) -> TransportKind;

    /// Human-readable adapter label.
    fn name(&self) -> &str;

    /// Sends a raw command frame to `endpoint` and returns an optional immediate reply.
    async fn send(
        &mut self,
        endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError>;

    /// Polls pending device-initiated telemetry notifications up to `timeout`.
    async fn poll_notifications(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError>;
}
