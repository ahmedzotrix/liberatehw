use std::collections::BTreeMap;

use liberatehw_spec::TransportKind;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("capture file too short or invalid header: {0}")]
    InvalidHeader(String),
    #[error("unsupported linktype or datalink: {0}")]
    UnsupportedLinkType(u32),
    #[error("invalid JSON capture line {line}: {message}")]
    InvalidJsonLine { line: usize, message: String },
    #[error("invalid hex payload on line {line}: {message}")]
    InvalidHex { line: usize, message: String },
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Wire direction of a captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    HostToDevice,
    DeviceToHost,
}

/// Typed user-intent value captured during a Guided Capture Wizard step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ActionValue {
    Slider(f64),
    Toggle(bool),
    Enum(String),
    Rgb { r: u8, g: u8, b: u8 },
    Text(String),
    Init,
    Telemetry(BTreeMap<String, f64>),
}

/// Action annotation synchronizing a captured packet with a user control action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionLabel {
    pub action_id: String,
    pub value: ActionValue,
}

/// Single captured hardware frame with direction, endpoint, and optional action label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapturedPacket {
    pub seq: usize,
    pub timestamp_us: u64,
    pub direction: Direction,
    pub endpoint: String,
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionLabel>,
}

/// Complete portable `.hwcap` capture session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureSession {
    pub session_id: String,
    pub device_name: String,
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_hint: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub packets: Vec<CapturedPacket>,
}

impl CaptureSession {
    /// Creates an empty capture session.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        device_name: impl Into<String>,
        transport: TransportKind,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            device_name: device_name.into(),
            transport,
            device_hint: None,
            warnings: Vec::new(),
            packets: Vec::new(),
        }
    }

    /// Appends a packet with an auto-assigned sequence index.
    pub fn push_packet(
        &mut self,
        timestamp_us: u64,
        direction: Direction,
        endpoint: impl Into<String>,
        payload: Vec<u8>,
        action: Option<ActionLabel>,
    ) {
        let seq = self.packets.len();
        self.packets.push(CapturedPacket {
            seq,
            timestamp_us,
            direction,
            endpoint: endpoint.into(),
            payload,
            action,
        });
    }

    /// Serializes the session into `.hwcap` JSON.
    pub fn to_json_pretty(&self) -> Result<String, CaptureError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Deserializes a `.hwcap` JSON string.
    pub fn from_json(input: &str) -> Result<Self, CaptureError> {
        Ok(serde_json::from_str(input)?)
    }

    /// Returns all host-to-device packets.
    #[must_use]
    pub fn tx_packets(&self) -> Vec<&CapturedPacket> {
        self.packets
            .iter()
            .filter(|p| p.direction == Direction::HostToDevice)
            .collect()
    }

    /// Returns all device-to-host packets.
    #[must_use]
    pub fn rx_packets(&self) -> Vec<&CapturedPacket> {
        self.packets
            .iter()
            .filter(|p| p.direction == Direction::DeviceToHost)
            .collect()
    }
}
