use std::collections::BTreeMap;

use liberatehw_checksum::{ChecksumAlgorithm, ChecksumPlacement, Endianness};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current `.hwspec` schema version.
pub const HWSPEC_VERSION: &str = "1.0";

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("failed to parse YAML spec: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("failed to parse JSON spec: {0}")]
    Json(#[from] serde_json::Error),
    #[error("validation failed with {} error(s)", .0.len())]
    Validation(Vec<crate::validate::ValidationError>),
}

/// Physical or logical transport used by a hardware device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    UsbHid,
    UsbVendor,
    BleGatt,
    SerialUart,
    LanUdp,
    LanTcp,
    Virtual,
}

/// Device category used for automatic UI grouping and Home Assistant entity mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCategory {
    Lighting,
    Input,
    Sensor,
    Climate,
    Printer,
    Automotive,
    Audio,
    #[default]
    Generic,
}

/// Identifying hardware markers for registry auto-matching.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_vid: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_pid: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ble_service_uuids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ble_name_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baud_rate: Option<u32>,
}

/// Human and machine metadata for a liberated hardware device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMetadata {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub model: String,
    #[serde(default)]
    pub category: DeviceCategory,
    #[serde(default)]
    pub description: String,
    pub transport: TransportKind,
    #[serde(default)]
    pub fingerprint: DeviceFingerprint,
}

/// Single initialization step executed after connecting to the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeStep {
    pub name: String,
    pub endpoint: String,
    pub tx_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rx_prefix_hex: Option<String>,
    #[serde(default)]
    pub delay_ms: u64,
}

/// Binary encoding representation of a protocol field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldKind {
    UInt {
        bytes: usize,
        #[serde(default)]
        endian: Endianness,
    },
    Int {
        bytes: usize,
        #[serde(default)]
        endian: Endianness,
    },
    Bool {
        #[serde(default = "default_true_byte")]
        true_value: u8,
        #[serde(default)]
        false_value: u8,
    },
    BitFlag {
        bit: u8,
    },
    Enum {
        variants: BTreeMap<String, u8>,
    },
    ColorRgb,
    SequenceCounter {
        #[serde(default = "default_one_byte")]
        bytes: usize,
        #[serde(default)]
        endian: Endianness,
    },
    LengthField {
        #[serde(default = "default_one_byte")]
        bytes: usize,
        #[serde(default)]
        endian: Endianness,
        /// Offset added to `frame.len()` to obtain the encoded length value (e.g. `-3` for payload-only length).
        #[serde(default)]
        overhead_offset: i32,
    },
    Float32 {
        #[serde(default)]
        endian: Endianness,
    },
    AsciiString {
        len: usize,
    },
}

fn default_true_byte() -> u8 {
    1
}

fn default_one_byte() -> usize {
    1
}

impl FieldKind {
    /// Number of bytes occupied by this field in the wire frame.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        match self {
            Self::UInt { bytes, .. }
            | Self::Int { bytes, .. }
            | Self::SequenceCounter { bytes, .. }
            | Self::LengthField { bytes, .. } => *bytes,
            Self::Bool { .. } | Self::BitFlag { .. } | Self::Enum { .. } => 1,
            Self::ColorRgb => 3,
            Self::Float32 { .. } => 4,
            Self::AsciiString { len } => *len,
        }
    }

    /// True if this field is a single-bit flag (multiple bitflags may share one byte offset).
    #[must_use]
    pub fn is_bit_flag(&self) -> bool {
        matches!(self, Self::BitFlag { .. })
    }
}

/// Typed runtime value for a protocol field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FieldValue {
    UInt(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Enum(String),
    Rgb { r: u8, g: u8, b: u8 },
    Text(String),
}

/// Specification of a single field inside a command or telemetry frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub label: String,
    pub offset: usize,
    pub kind: FieldKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_max: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_offset: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<FieldValue>,
}

/// Checksum configuration embedded in a command or telemetry frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameChecksumSpec {
    pub algorithm: ChecksumAlgorithm,
    pub placement: ChecksumPlacement,
}

/// Host-to-device control command specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub frame_len: usize,
    pub template_hex: String,
    #[serde(default)]
    pub constant_mask: Vec<bool>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<FrameChecksumSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_ack_prefix_hex: Option<String>,
}

/// Device-to-host telemetry or notification frame specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySpec {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub min_len: usize,
    pub match_prefix_hex: String,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<FrameChecksumSpec>,
}

/// Safety parameters attached to the device spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyBounds {
    #[serde(default = "default_true")]
    pub allow_active_probe: bool,
    #[serde(default = "default_probe_interval")]
    pub min_probe_interval_ms: u64,
    #[serde(default)]
    pub forbidden_prefixes_hex: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_probe_interval() -> u64 {
    150
}

impl Default for SafetyBounds {
    fn default() -> Self {
        Self {
            allow_active_probe: true,
            min_probe_interval_ms: 150,
            forbidden_prefixes_hex: Vec::new(),
        }
    }
}

/// Root `.hwspec` v1 document describing a hardware device protocol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HwSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub device: DeviceMetadata,
    #[serde(default)]
    pub handshake: Vec<HandshakeStep>,
    #[serde(default)]
    pub commands: Vec<CommandSpec>,
    #[serde(default)]
    pub telemetry: Vec<TelemetrySpec>,
    #[serde(default)]
    pub safety: SafetyBounds,
}

fn default_schema_version() -> String {
    HWSPEC_VERSION.to_string()
}

impl HwSpec {
    /// Parses a `.hwspec` YAML document without running semantic validation.
    pub fn from_yaml(input: &str) -> Result<Self, SpecError> {
        Ok(serde_yaml::from_str(input)?)
    }

    /// Parses and strictly validates a `.hwspec` YAML document.
    pub fn from_yaml_validated(input: &str) -> Result<Self, SpecError> {
        let spec = Self::from_yaml(input)?;
        spec.validate().map_err(SpecError::Validation)?;
        Ok(spec)
    }

    /// Serializes the spec to clean canonical YAML.
    pub fn to_yaml(&self) -> Result<String, SpecError> {
        Ok(serde_yaml::to_string(self)?)
    }

    /// Parses a `.hwspec` JSON document.
    pub fn from_json(input: &str) -> Result<Self, SpecError> {
        Ok(serde_json::from_str(input)?)
    }

    /// Serializes the spec to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, SpecError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Validates all structural, byte-layout, and safety invariants.
    pub fn validate(&self) -> Result<(), Vec<crate::validate::ValidationError>> {
        crate::validate::validate_spec(self)
    }

    /// Looks up a command by ID.
    #[must_use]
    pub fn command(&self, id: &str) -> Option<&CommandSpec> {
        self.commands.iter().find(|c| c.id == id)
    }

    /// Looks up a telemetry definition by ID.
    #[must_use]
    pub fn telemetry_spec(&self, id: &str) -> Option<&TelemetrySpec> {
        self.telemetry.iter().find(|t| t.id == id)
    }
}
