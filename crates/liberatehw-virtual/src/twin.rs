use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use liberatehw_capture::{CaptureSession, CapturedPacket, Direction};
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{FieldValue, HwSpec, TransportKind, decode_command, encode_telemetry};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, oneshot};

use crate::VirtualDevice;
use crate::chaos::{ChaosEngine, ChaosProfile};

/// Maximum artificial chaos latency in milliseconds (prevents socket shutdown hangs).
pub const MAX_CHAOS_LATENCY_MS: u64 = 10_000;

/// Live statistics tracked by a running [`SpecTwinRuntime`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinMetrics {
    pub rx_packets: u64,
    pub valid_commands: u64,
    pub rejected_packets: u64,
    pub dropped_by_chaos: u64,
    pub corrupted_by_chaos: u64,
    pub handshake_completed: bool,
}

/// Generic stateful Virtual Hardware Twin (`.hwtwin`) driven by ANY valid [`HwSpec`].
pub struct SpecTwinRuntime {
    spec: HwSpec,
    handshake_index: usize,
    state: BTreeMap<String, FieldValue>,
    chaos: ChaosEngine,
    metrics: TwinMetrics,
    telemetry_seq: usize,
}

impl SpecTwinRuntime {
    #[must_use]
    pub fn from_spec(spec: HwSpec, chaos: ChaosProfile) -> Self {
        let mut state = BTreeMap::new();
        for cmd in &spec.commands {
            for field in &cmd.fields {
                if let Some(def) = &field.default_value {
                    state.insert(field.name.clone(), def.clone());
                }
            }
        }
        let handshake_completed = spec.handshake.is_empty();
        Self {
            spec,
            handshake_index: 0,
            state,
            chaos: ChaosEngine::new(chaos),
            metrics: TwinMetrics {
                handshake_completed,
                ..Default::default()
            },
            telemetry_seq: 0,
        }
    }

    #[must_use]
    pub fn spec(&self) -> &HwSpec {
        &self.spec
    }

    #[must_use]
    pub fn metrics(&self) -> &TwinMetrics {
        &self.metrics
    }

    #[must_use]
    pub fn state(&self) -> &BTreeMap<String, FieldValue> {
        &self.state
    }

    pub fn set_state_value(&mut self, key: impl Into<String>, value: FieldValue) {
        self.state.insert(key.into(), value);
    }

    pub fn update_chaos(&mut self, mut profile: ChaosProfile) {
        profile.latency_ms = profile.latency_ms.min(MAX_CHAOS_LATENCY_MS);
        self.chaos = ChaosEngine::new(profile);
    }

    #[must_use]
    pub fn current_latency_ms(&self) -> u64 {
        self.chaos.profile().latency_ms.min(MAX_CHAOS_LATENCY_MS)
    }
}

impl VirtualDevice for SpecTwinRuntime {
    fn id(&self) -> &str {
        &self.spec.device.id
    }

    fn name(&self) -> &str {
        &self.spec.device.name
    }

    fn description(&self) -> &str {
        &self.spec.device.description
    }

    fn transport(&self) -> TransportKind {
        self.spec.device.transport
    }

    fn handle_tx(&mut self, _endpoint: &str, payload: &[u8]) -> Option<Vec<u8>> {
        self.metrics.rx_packets += 1;

        if self.chaos.should_drop() {
            self.metrics.dropped_by_chaos += 1;
            return None;
        }

        // Check expected handshake progression first.
        if self.handshake_index < self.spec.handshake.len() {
            let step = &self.spec.handshake[self.handshake_index];
            if decode_clean_hex(&step.tx_hex).is_some_and(|expected| expected == payload) {
                self.handshake_index += 1;
                if self.handshake_index >= self.spec.handshake.len() {
                    self.metrics.handshake_completed = true;
                }
                let mut reply = step
                    .expected_rx_prefix_hex
                    .as_deref()
                    .and_then(decode_clean_hex)
                    .unwrap_or_else(|| vec![0x00]);
                if self.chaos.maybe_corrupt_reply(&mut reply) {
                    self.metrics.corrupted_by_chaos += 1;
                }
                return Some(reply);
            }
            // Reject commands prior to completing mandatory handshake.
            self.metrics.rejected_packets += 1;
            return Some(vec![0xFF, 0x01]);
        }

        // Match against declared commands (checking frame length, constant mask, and checksum).
        for cmd in &self.spec.commands {
            if payload.len() != cmd.frame_len {
                continue;
            }
            if let Some(template) = decode_clean_hex(&cmd.template_hex) {
                let constants_ok = if cmd.constant_mask.len() == cmd.frame_len {
                    cmd.constant_mask
                        .iter()
                        .enumerate()
                        .all(|(i, &is_const)| !is_const || template.get(i) == payload.get(i))
                } else {
                    template.first() == payload.first()
                };
                if !constants_ok {
                    continue;
                }
            }

            if let Ok(decoded_fields) = decode_command(&self.spec, &cmd.id, payload) {
                for (k, v) in decoded_fields {
                    self.state.insert(k, v);
                }
                self.metrics.valid_commands += 1;
                let mut reply = cmd
                    .expected_ack_prefix_hex
                    .as_deref()
                    .and_then(decode_clean_hex)
                    .unwrap_or_else(|| vec![0x00]);
                if self.chaos.maybe_corrupt_reply(&mut reply) {
                    self.metrics.corrupted_by_chaos += 1;
                }
                return Some(reply);
            }
        }

        self.metrics.rejected_packets += 1;
        Some(vec![0xFF, 0x02])
    }

    fn emit_telemetry(&mut self) -> Vec<CapturedPacket> {
        let mut out = Vec::new();
        for tel in &self.spec.telemetry {
            let mut vals = BTreeMap::new();
            for field in &tel.fields {
                if let Some(v) = self.state.get(&field.name) {
                    vals.insert(field.name.clone(), v.clone());
                } else if let Some(def) = &field.default_value {
                    vals.insert(field.name.clone(), def.clone());
                } else {
                    let fallback = match &field.kind {
                        liberatehw_spec::FieldKind::UInt { .. }
                        | liberatehw_spec::FieldKind::SequenceCounter { .. }
                        | liberatehw_spec::FieldKind::LengthField { .. } => FieldValue::UInt(0),
                        liberatehw_spec::FieldKind::Int { .. } => FieldValue::Int(0),
                        liberatehw_spec::FieldKind::Bool { .. }
                        | liberatehw_spec::FieldKind::BitFlag { .. } => FieldValue::Bool(false),
                        liberatehw_spec::FieldKind::Enum { variants } => {
                            FieldValue::Enum(variants.keys().next().cloned().unwrap_or_default())
                        }
                        liberatehw_spec::FieldKind::ColorRgb => {
                            FieldValue::Rgb { r: 0, g: 0, b: 0 }
                        }
                        liberatehw_spec::FieldKind::Float32 { .. } => FieldValue::Float(0.0),
                        liberatehw_spec::FieldKind::AsciiString { .. } => {
                            FieldValue::Text(String::new())
                        }
                    };
                    vals.insert(field.name.clone(), fallback);
                }
            }
            if let Ok(frame) = encode_telemetry(&self.spec, &tel.id, &vals) {
                self.telemetry_seq += 1;
                out.push(CapturedPacket {
                    seq: self.telemetry_seq,
                    timestamp_us: self.telemetry_seq as u64 * 100_000,
                    direction: Direction::DeviceToHost,
                    endpoint: tel.endpoint.clone(),
                    payload: frame,
                    action: None,
                });
            }
        }
        out
    }

    fn state_snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "device_id": self.spec.device.id,
            "metrics": self.metrics,
            "state": self.state
        })
    }

    fn run_vendor_guided_capture(&mut self) -> CaptureSession {
        CaptureSession::new(
            format!("twin-{}", self.spec.device.id),
            self.spec.device.name.clone(),
            self.spec.device.transport,
        )
    }
}

/// Handle to a running localhost UDP Virtual Hardware Twin server.
pub struct TwinServerHandle {
    pub local_addr: SocketAddr,
    pub runtime: Arc<Mutex<SpecTwinRuntime>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl TwinServerHandle {
    #[must_use]
    pub fn from_parts(
        local_addr: SocketAddr,
        runtime: Arc<Mutex<SpecTwinRuntime>>,
        shutdown_tx: oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            local_addr,
            runtime,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl Drop for TwinServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Spawns a live UDP Virtual Hardware Twin server bound to `bind_addr` (use `127.0.0.1:0` for ephemeral port).
pub async fn spawn_udp_twin(
    bind_addr: SocketAddr,
    spec: HwSpec,
    mut chaos: ChaosProfile,
) -> Result<TwinServerHandle, std::io::Error> {
    chaos.latency_ms = chaos.latency_ms.min(MAX_CHAOS_LATENCY_MS);
    let socket = UdpSocket::bind(bind_addr).await?;
    let local_addr = socket.local_addr()?;
    let runtime = Arc::new(Mutex::new(SpecTwinRuntime::from_spec(spec, chaos)));
    let rt_clone = Arc::clone(&runtime);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                recv = socket.recv_from(&mut buf) => {
                    let Ok((n, peer)) = recv else { break; };
                    let (latency_ms, reply) = {
                        let mut guard = rt_clone.lock().await;
                        let lat = guard.current_latency_ms();
                        let rep = guard.handle_tx(&format!("udp:{}", local_addr.port()), &buf[..n]);
                        (lat, rep)
                    };
                    if latency_ms > 0 {
                        tokio::select! {
                            _ = &mut shutdown_rx => break,
                            () = tokio::time::sleep(Duration::from_millis(latency_ms)) => {}
                        }
                    }
                    if let Some(bytes) = reply {
                        let _ = socket.send_to(&bytes, peer).await;
                    }
                }
            }
        }
    });

    Ok(TwinServerHandle {
        local_addr,
        runtime,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Spawns a live TCP Virtual Hardware Twin server (for TCP IoT & Serial-over-TCP bridges).
pub async fn spawn_tcp_twin(
    bind_addr: SocketAddr,
    spec: HwSpec,
    mut chaos: ChaosProfile,
) -> Result<TwinServerHandle, std::io::Error> {
    chaos.latency_ms = chaos.latency_ms.min(MAX_CHAOS_LATENCY_MS);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let runtime = Arc::new(Mutex::new(SpecTwinRuntime::from_spec(spec, chaos)));
    let rt_clone = Arc::clone(&runtime);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else { break; };
                    let rt = Arc::clone(&rt_clone);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 2048];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let (latency_ms, reply) = {
                                let mut guard = rt.lock().await;
                                let lat = guard.current_latency_ms();
                                let rep = guard.handle_tx(&format!("tcp:{}", local_addr.port()), &buf[..n]);
                                (lat, rep)
                            };
                            if latency_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(latency_ms)).await;
                            }
                            if let Some(bytes) = reply
                                && stream.write_all(&bytes).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(TwinServerHandle {
        local_addr,
        runtime,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}
