use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use liberatehw_capture::{CapturedPacket, Direction};
use liberatehw_spec::TransportKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::{TransportAdapter, TransportError};

/// Local-network UDP transport adapter for LAN IoT devices and UDP virtual twins.
pub struct LanUdpAdapter {
    label: String,
    socket: UdpSocket,
    target: SocketAddr,
    rx_timeout: Duration,
    seq: usize,
}

impl LanUdpAdapter {
    /// Binds an ephemeral local UDP socket and targets `target`.
    pub async fn connect(target: SocketAddr, rx_timeout: Duration) -> Result<Self, TransportError> {
        let bind_addr: SocketAddr = if target.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(target).await?;
        Ok(Self {
            label: format!("udp://{target}"),
            socket,
            target,
            rx_timeout,
            seq: 0,
        })
    }

    #[must_use]
    pub fn target(&self) -> SocketAddr {
        self.target
    }
}

#[async_trait]
impl TransportAdapter for LanUdpAdapter {
    fn kind(&self) -> TransportKind {
        TransportKind::LanUdp
    }

    fn name(&self) -> &str {
        &self.label
    }

    async fn send(
        &mut self,
        _endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.socket.send(payload).await?;
        let mut buf = vec![0u8; 2048];
        match tokio::time::timeout(self.rx_timeout, self.socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Ok(Ok(_)) => Ok(None),
            Ok(Err(e)) => Err(TransportError::Io(e)),
            Err(_) => Ok(None),
        }
    }

    async fn poll_notifications(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 2048];
        if let Ok(Ok(n)) = tokio::time::timeout(timeout, self.socket.recv(&mut buf)).await
            && n > 0
        {
            buf.truncate(n);
            let seq = self.seq;
            self.seq += 1;
            out.push(CapturedPacket {
                seq,
                timestamp_us: 0,
                direction: Direction::DeviceToHost,
                endpoint: format!("udp:{}", self.target.port()),
                payload: buf,
                action: None,
            });
        }
        Ok(out)
    }
}

/// Local-network TCP transport adapter for stream-based LAN IoT devices.
pub struct LanTcpAdapter {
    label: String,
    stream: TcpStream,
    rx_timeout: Duration,
    seq: usize,
}

impl LanTcpAdapter {
    pub async fn connect(target: SocketAddr, rx_timeout: Duration) -> Result<Self, TransportError> {
        let stream = TcpStream::connect(target).await?;
        Ok(Self {
            label: format!("tcp://{target}"),
            stream,
            rx_timeout,
            seq: 0,
        })
    }
}

#[async_trait]
impl TransportAdapter for LanTcpAdapter {
    fn kind(&self) -> TransportKind {
        TransportKind::LanTcp
    }

    fn name(&self) -> &str {
        &self.label
    }

    async fn send(
        &mut self,
        _endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.stream.write_all(payload).await?;
        let mut buf = vec![0u8; 2048];
        match tokio::time::timeout(self.rx_timeout, self.stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Ok(Ok(_)) => Ok(None),
            Ok(Err(e)) => Err(TransportError::Io(e)),
            Err(_) => Ok(None),
        }
    }

    async fn poll_notifications(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 2048];
        if let Ok(Ok(n)) = tokio::time::timeout(timeout, self.stream.read(&mut buf)).await
            && n > 0
        {
            buf.truncate(n);
            let seq = self.seq;
            self.seq += 1;
            out.push(CapturedPacket {
                seq,
                timestamp_us: 0,
                direction: Direction::DeviceToHost,
                endpoint: self.label.clone(),
                payload: buf,
                action: None,
            });
        }
        Ok(out)
    }
}
