use std::sync::Arc;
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

/// Real Serial / UART hardware transport backed by `serial2` with `spawn_blocking` isolation.
pub struct SerialAdapter {
    label: String,
    port: Arc<SerialPort>,
    seq: usize,
}

impl SerialAdapter {
    pub fn open(path: &str, baud_rate: u32, timeout: Duration) -> Result<Self, TransportError> {
        let mut port = SerialPort::open(path, baud_rate)?;
        port.set_read_timeout(timeout)?;
        port.set_write_timeout(timeout)?;
        Ok(Self {
            label: format!("serial://{path}@{baud_rate}"),
            port: Arc::new(port),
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
        let port = Arc::clone(&self.port);
        let data = payload.to_vec();
        tokio::task::spawn_blocking(move || {
            port.write_all(&data)?;
            let mut buf = vec![0u8; 1024];
            match port.read(&mut buf) {
                Ok(n) if n > 0 => {
                    buf.truncate(n);
                    Ok(Some(buf))
                }
                Ok(_) => Ok(None),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(None),
                Err(e) => Err(TransportError::Io(e)),
            }
        })
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?
    }

    async fn poll_notifications(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        let port = Arc::clone(&self.port);
        let label = self.label.clone();
        let next_seq = self.seq;
        let received = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; 1024];
                match port.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(None),
                    Err(e) => Err(TransportError::Io(e)),
                }
            }),
        )
        .await;

        match received {
            Ok(Ok(Ok(Some(buf)))) => {
                self.seq += 1;
                Ok(vec![CapturedPacket {
                    seq: next_seq,
                    timestamp_us: 0,
                    direction: Direction::DeviceToHost,
                    endpoint: label,
                    payload: buf,
                    action: None,
                }])
            }
            Ok(Ok(Ok(None))) | Err(_) => Ok(Vec::new()),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(e)) => Err(TransportError::Other(e.to_string())),
        }
    }
}
