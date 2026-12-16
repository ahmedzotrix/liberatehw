use std::collections::BTreeMap;

use liberatehw_checksum::verify;
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{CommandSpec, FieldKind, FieldValue, HandshakeStep, HwSpec};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 2-byte USB control/DFU prefixes checked strictly at frame start (avoids false positives in RGB/CRC bytes).
const FORBIDDEN_START_PREFIXES: &[(&str, &[u8])] = &[
    ("USB DFU class/detach (0xFE 0x01)", &[0xFE, 0x01]),
    ("USB DFU detach (0x21 0x00)", &[0x21, 0x00]),
    ("USB DFU download (0x21 0x01)", &[0x21, 0x01]),
];

/// 4-byte bootloader/flash erase sentinels checked anywhere in the frame.
const FORBIDDEN_SUBSTRINGS_EXACT: &[(&str, &[u8])] = &[
    ("Flash erase magic 0x55AA55AA", &[0x55, 0xAA, 0x55, 0xAA]),
    (
        "Flash wipe sentinel 0xDEADBEEF (BE)",
        &[0xDE, 0xAD, 0xBE, 0xEF],
    ),
    (
        "Flash wipe sentinel 0xDEADBEEF (LE)",
        &[0xEF, 0xBE, 0xAD, 0xDE],
    ),
];

/// Case-insensitive 4-byte ASCII bootloader markers checked anywhere in the frame.
const FORBIDDEN_ASCII_CI: &[(&str, &[u8])] = &[
    ("Bootloader magic ASCII 'BOOT'", b"BOOT"),
    ("Bootloader magic ASCII 'DFU!'", b"DFU!"),
];

/// Configurable Zero-Brick safety policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub allow_active_probe: bool,
    pub min_probe_interval_ms: u64,
    pub max_probe_frame_bytes: usize,
    pub extra_forbidden_prefixes: Vec<Vec<u8>>,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            allow_active_probe: true,
            min_probe_interval_ms: 150,
            max_probe_frame_bytes: 256,
            extra_forbidden_prefixes: Vec::new(),
        }
    }
}

impl SafetyPolicy {
    /// Builds a policy from `spec.safety`, failing closed on malformed forbidden hex entries.
    pub fn try_from_spec(spec: &HwSpec) -> Result<Self, SafetyViolation> {
        let mut extra_forbidden_prefixes = Vec::new();
        for raw in &spec.safety.forbidden_prefixes_hex {
            let Some(bytes) = decode_clean_hex(raw) else {
                return Err(SafetyViolation::MalformedSafetyConfig {
                    detail: format!("invalid forbidden_prefixes_hex entry '{raw}'"),
                });
            };
            if bytes.is_empty() {
                return Err(SafetyViolation::MalformedSafetyConfig {
                    detail: "empty forbidden_prefixes_hex entry".to_string(),
                });
            }
            extra_forbidden_prefixes.push(bytes);
        }
        Ok(Self {
            allow_active_probe: spec.safety.allow_active_probe,
            min_probe_interval_ms: spec.safety.min_probe_interval_ms,
            max_probe_frame_bytes: 256,
            extra_forbidden_prefixes,
        })
    }

    #[must_use]
    pub fn from_spec(spec: &HwSpec) -> Self {
        Self::try_from_spec(spec).unwrap_or_else(|_| Self {
            allow_active_probe: false,
            ..Self::default()
        })
    }
}

/// Specific safety invariant breached by a candidate active probe or handshake frame.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum SafetyViolation {
    #[error("active probing is disabled by safety policy")]
    ProbingDisabled,
    #[error("malformed safety configuration: {detail}")]
    MalformedSafetyConfig { detail: String },
    #[error("probe packet length {actual} exceeds safety ceiling {limit}")]
    OversizedFrame { actual: usize, limit: usize },
    #[error("probe matched forbidden bootloader/DFU signature: {signature}")]
    ForbiddenSignature { signature: String },
    #[error("command '{command}' failed closed: {reason}")]
    FailClosedTemplate { command: String, reason: String },
    #[error(
        "probe mutated constant opcode/header byte at offset {offset} (expected 0x{expected:02X}, got 0x{actual:02X})"
    )]
    ConstantByteMutated {
        offset: usize,
        expected: u8,
        actual: u8,
    },
    #[error(
        "probe value for field '{field}' ({value}) extrapolates outside observed safe bounds [{min}..={max}]"
    )]
    ExtrapolationBlocked {
        field: String,
        value: String,
        min: String,
        max: String,
    },
    #[error("probe field '{field}' received incompatible or non-finite value")]
    InvalidFieldValue { field: String },
    #[error(
        "probe enum variant '{variant}' for field '{field}' was never observed in vendor captures"
    )]
    UnobservedEnumVariant { field: String, variant: String },
    #[error("probe frame length {actual} != command template length {expected}")]
    FrameLengthMismatch { expected: usize, actual: usize },
    #[error("probe frame failed command checksum integrity verification")]
    InvalidChecksum,
}

/// Enforces all Zero-Brick invariants before any packet can reach a transport.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    policy: SafetyPolicy,
}

impl SafetyGuard {
    #[must_use]
    pub fn new(policy: SafetyPolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub fn policy(&self) -> &SafetyPolicy {
        &self.policy
    }

    /// Validates raw handshake bytes against policy ceiling and DFU/bootloader signatures.
    pub fn validate_handshake_step(
        &self,
        _step: &HandshakeStep,
        tx_bytes: &[u8],
    ) -> Result<(), SafetyViolation> {
        if !self.policy.allow_active_probe {
            return Err(SafetyViolation::ProbingDisabled);
        }
        self.check_frame_signatures_and_size(tx_bytes)
    }

    /// Validates both typed probe values AND encoded wire bytes against every Zero-Brick invariant.
    pub fn validate_probe(
        &self,
        cmd: &CommandSpec,
        values: &BTreeMap<String, FieldValue>,
        encoded_frame: &[u8],
    ) -> Result<(), SafetyViolation> {
        if !self.policy.allow_active_probe {
            return Err(SafetyViolation::ProbingDisabled);
        }

        self.check_frame_signatures_and_size(encoded_frame)?;

        if encoded_frame.len() != cmd.frame_len {
            return Err(SafetyViolation::FrameLengthMismatch {
                expected: cmd.frame_len,
                actual: encoded_frame.len(),
            });
        }

        // Fail closed if template_hex is invalid or constant_mask doesn't match frame_len.
        let Some(template) = decode_clean_hex(&cmd.template_hex) else {
            return Err(SafetyViolation::FailClosedTemplate {
                command: cmd.id.clone(),
                reason: "invalid template_hex".to_string(),
            });
        };
        if template.len() != cmd.frame_len {
            return Err(SafetyViolation::FailClosedTemplate {
                command: cmd.id.clone(),
                reason: "template_hex length mismatch".to_string(),
            });
        }
        if cmd.constant_mask.len() != cmd.frame_len {
            return Err(SafetyViolation::FailClosedTemplate {
                command: cmd.id.clone(),
                reason: "constant_mask must cover all frame bytes for active probing".to_string(),
            });
        }

        // 1. Constant-mask lock: NO constant header/opcode/trailer byte may EVER differ from template.
        for (idx, &is_const) in cmd.constant_mask.iter().enumerate() {
            if is_const && template[idx] != encoded_frame[idx] {
                return Err(SafetyViolation::ConstantByteMutated {
                    offset: idx,
                    expected: template[idx],
                    actual: encoded_frame[idx],
                });
            }
        }

        // 2. Checksum integrity invariant (#5): verify encoded_frame passes command checksum.
        if let Some(chk) = &cmd.checksum {
            let Some((data, field_slice)) = chk.placement.slice_packet(encoded_frame) else {
                return Err(SafetyViolation::InvalidChecksum);
            };
            if !verify(&chk.algorithm, data, chk.placement.endian, field_slice).unwrap_or(false) {
                return Err(SafetyViolation::InvalidChecksum);
            }
        }

        // 3. Strict bounds & type validation on effective values (including default_value).
        for field in &cmd.fields {
            if matches!(
                field.kind,
                FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. }
            ) {
                continue;
            }
            let Some(val) = values.get(&field.name).or(field.default_value.as_ref()) else {
                continue;
            };
            validate_field_value_bounds(field, val)?;
        }

        Ok(())
    }

    fn check_frame_signatures_and_size(&self, frame: &[u8]) -> Result<(), SafetyViolation> {
        if frame.is_empty() || frame.len() > self.policy.max_probe_frame_bytes {
            return Err(SafetyViolation::OversizedFrame {
                actual: frame.len(),
                limit: self.policy.max_probe_frame_bytes,
            });
        }

        for &(name, sig) in FORBIDDEN_START_PREFIXES {
            if frame.starts_with(sig) {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: name.to_string(),
                });
            }
        }

        for &(name, sig) in FORBIDDEN_SUBSTRINGS_EXACT {
            if frame.windows(sig.len()).any(|w| w == sig) {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: name.to_string(),
                });
            }
        }

        for &(name, sig) in FORBIDDEN_ASCII_CI {
            if frame
                .windows(sig.len())
                .any(|w| w.eq_ignore_ascii_case(sig))
            {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: name.to_string(),
                });
            }
        }

        for custom in &self.policy.extra_forbidden_prefixes {
            if !custom.is_empty()
                && (frame.starts_with(custom)
                    || frame.windows(custom.len()).any(|w| w == custom.as_slice()))
            {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: format!("spec forbidden sequence {}", hex::encode_upper(custom)),
                });
            }
        }

        Ok(())
    }
}

fn validate_field_value_bounds(
    field: &liberatehw_spec::FieldSpec,
    val: &FieldValue,
) -> Result<(), SafetyViolation> {
    match &field.kind {
        FieldKind::UInt { .. } | FieldKind::Int { .. } | FieldKind::Float32 { .. } => {
            let numeric = match val {
                FieldValue::Float(v) => {
                    if !v.is_finite() {
                        return Err(SafetyViolation::InvalidFieldValue {
                            field: field.name.clone(),
                        });
                    }
                    *v
                }
                FieldValue::UInt(v) => *v as f64,
                FieldValue::Int(v) => *v as f64,
                _ => {
                    return Err(SafetyViolation::InvalidFieldValue {
                        field: field.name.clone(),
                    });
                }
            };

            let has_ui_bounds = field.ui_min.is_some() || field.ui_max.is_some();
            if has_ui_bounds {
                if let Some(lo) = field.ui_min
                    && (!lo.is_finite() || numeric < lo - 1e-6)
                {
                    return Err(SafetyViolation::ExtrapolationBlocked {
                        field: field.name.clone(),
                        value: format!("{numeric}"),
                        min: format!("{lo}"),
                        max: field
                            .ui_max
                            .map_or_else(|| "inf".to_string(), |m| format!("{m}")),
                    });
                }
                if let Some(hi) = field.ui_max
                    && (!hi.is_finite() || numeric > hi + 1e-6)
                {
                    return Err(SafetyViolation::ExtrapolationBlocked {
                        field: field.name.clone(),
                        value: format!("{numeric}"),
                        min: field
                            .ui_min
                            .map_or_else(|| "-inf".to_string(), |m| format!("{m}")),
                        max: format!("{hi}"),
                    });
                }
            } else {
                if let Some(lo) = field.raw_min
                    && numeric < lo as f64 - 1e-6
                {
                    return Err(SafetyViolation::ExtrapolationBlocked {
                        field: field.name.clone(),
                        value: format!("{numeric}"),
                        min: format!("{lo}"),
                        max: field
                            .raw_max
                            .map_or_else(|| "inf".to_string(), |m| format!("{m}")),
                    });
                }
                if let Some(hi) = field.raw_max
                    && numeric > hi as f64 + 1e-6
                {
                    return Err(SafetyViolation::ExtrapolationBlocked {
                        field: field.name.clone(),
                        value: format!("{numeric}"),
                        min: field
                            .raw_min
                            .map_or_else(|| "-inf".to_string(), |m| format!("{m}")),
                        max: format!("{hi}"),
                    });
                }
            }
        }
        FieldKind::Bool { .. } | FieldKind::BitFlag { .. } => {
            if !matches!(val, FieldValue::Bool(_)) {
                return Err(SafetyViolation::InvalidFieldValue {
                    field: field.name.clone(),
                });
            }
        }
        FieldKind::Enum { variants } => match val {
            FieldValue::Enum(name) => {
                if !variants.contains_key(name) {
                    return Err(SafetyViolation::UnobservedEnumVariant {
                        field: field.name.clone(),
                        variant: name.clone(),
                    });
                }
            }
            _ => {
                return Err(SafetyViolation::InvalidFieldValue {
                    field: field.name.clone(),
                });
            }
        },
        FieldKind::ColorRgb => {
            if !matches!(val, FieldValue::Rgb { .. }) {
                return Err(SafetyViolation::InvalidFieldValue {
                    field: field.name.clone(),
                });
            }
        }
        FieldKind::AsciiString { len } => match val {
            FieldValue::Text(s) => {
                if s.len() > *len
                    || s.bytes()
                        .any(|b| !b.is_ascii() || (b < 0x20 && b != b'\t') || b == 0x7F)
                {
                    return Err(SafetyViolation::InvalidFieldValue {
                        field: field.name.clone(),
                    });
                }
            }
            _ => {
                return Err(SafetyViolation::InvalidFieldValue {
                    field: field.name.clone(),
                });
            }
        },
        FieldKind::SequenceCounter { .. } | FieldKind::LengthField { .. } => {}
    }
    Ok(())
}
