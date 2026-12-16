use std::time::Duration;

use async_trait::async_trait;
use liberatehw_capture::{CapturedPacket, Direction};
use liberatehw_spec::TransportKind;
use serial2::SerialPort;

use crate::{TransportAdapter, TransportError};

/// Lists available local Serial / UART port paths on the host OS.
pub fn list_serial_ports() -> Result<Vec<String>, TransportError> {
    let ports = SerialPort::available_ports()?;
    Ok(ports
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

/// Real Serial / UART hardware transport backed by `serial2`.
pub struct SerialAdapter {
    label: String,
    port: SerialPort,
    seq: usize,
}

impl SerialAdapter {
    pub fn open(path: &str, baud_rate: u32, timeout: Duration) -> Result<Self, TransportError> {
        let mut port = SerialPort::open(path, baud_rate)?;
        port.set_read_timeout(timeout)?;
        port.set_write_timeout(timeout)?;
        Ok(Self {
            label: format!("serial://{path}@{baud_rate}"),
            port,
            seq: 0,
        })
    }
}

#[async_trait]
impl TransportAdapter for SerialAdapter {
    fn kind(&self) -> TransportKind {
        TransportKind::SerialUart
    }

    fn name(&self) -> &str {
        &self.label
    }

    async fn send(
        &mut self,
        _endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.port.write_all(payload)?;
        let mut buf = vec![0u8; 1024];
        match self.port.read(&mut buf) {
            Ok(n) if n > 0 => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(None),
            Err(e) => Err(TransportError::Io(e)),
        }
    }

    async fn poll_notifications(
        &mut self,
        _timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        let mut buf = vec![0u8; 1024];
        match self.port.read(&mut buf) {
            Ok(n) if n > 0 => {
                buf.truncate(n);
                let seq = self.seq;
                self.seq += 1;
                Ok(vec![CapturedPacket {
                    seq,
                    timestamp_us: 0,
                    direction: Direction::DeviceToHost,
                    endpoint: self.label.clone(),
                    payload: buf,
                    action: None,
                }])
            }
            Ok(_) => Ok(Vec::new()),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(Vec::new()),
            Err(e) => Err(TransportError::Io(e)),
        }
    }
}
