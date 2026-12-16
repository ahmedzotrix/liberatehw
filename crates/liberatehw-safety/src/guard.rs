use std::collections::BTreeMap;

use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{CommandSpec, FieldKind, FieldValue, HwSpec};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Built-in DFU / Bootloader / Flash-erase prefix patterns that are NEVER allowed in active probes.
const DEFAULT_FORBIDDEN_SIGNATURES: &[(&str, &[u8])] = &[
    ("USB DFU class/detach", &[0xFE, 0x01]),
    ("USB DFU download", &[0x21, 0x01]),
    ("Bootloader magic ASCII 'BOOT'", b"BOOT"),
    ("Bootloader magic ASCII 'DFU!'", b"DFU!"),
    ("Flash erase magic 0x55AA55AA", &[0x55, 0xAA, 0x55, 0xAA]),
    ("Flash wipe sentinel 0xDEADBEEF", &[0xDE, 0xAD, 0xBE, 0xEF]),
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
    #[must_use]
    pub fn from_spec(spec: &HwSpec) -> Self {
        let extra_forbidden_prefixes = spec
            .safety
            .forbidden_prefixes_hex
            .iter()
            .filter_map(|h| decode_clean_hex(h))
            .filter(|v| !v.is_empty())
            .collect();
        Self {
            allow_active_probe: spec.safety.allow_active_probe,
            min_probe_interval_ms: spec.safety.min_probe_interval_ms,
            max_probe_frame_bytes: 256,
            extra_forbidden_prefixes,
        }
    }
}

/// Specific safety invariant breached by a candidate active probe.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum SafetyViolation {
    #[error("active probing is disabled by safety policy")]
    ProbingDisabled,
    #[error("probe packet length {actual} exceeds safety ceiling {limit}")]
    OversizedFrame { actual: usize, limit: usize },
    #[error("probe matched forbidden bootloader/DFU signature: {signature}")]
    ForbiddenSignature { signature: String },
    #[error("probe mutated constant opcode/header byte at offset {offset} (expected 0x{expected:02X}, got 0x{actual:02X})")]
    ConstantByteMutated {
        offset: usize,
        expected: u8,
        actual: u8,
    },
    #[error("probe value for field '{field}' ({value}) extrapolates outside observed safe bounds [{min}..={max}]")]
    ExtrapolationBlocked {
        field: String,
        value: String,
        min: String,
        max: String,
    },
    #[error("probe enum variant '{variant}' for field '{field}' was never observed in vendor captures")]
    UnobservedEnumVariant { field: String, variant: String },
    #[error("probe frame length {actual} != command template length {expected}")]
    FrameLengthMismatch { expected: usize, actual: usize },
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

    /// Validates both the typed probe values AND the encoded wire bytes against
    /// every Zero-Brick invariant.
    pub fn validate_probe(
        &self,
        cmd: &CommandSpec,
        values: &BTreeMap<String, FieldValue>,
        encoded_frame: &[u8],
    ) -> Result<(), SafetyViolation> {
        if !self.policy.allow_active_probe {
            return Err(SafetyViolation::ProbingDisabled);
        }

        if encoded_frame.len() > self.policy.max_probe_frame_bytes {
            return Err(SafetyViolation::OversizedFrame {
                actual: encoded_frame.len(),
                limit: self.policy.max_probe_frame_bytes,
            });
        }

        if encoded_frame.len() != cmd.frame_len {
            return Err(SafetyViolation::FrameLengthMismatch {
                expected: cmd.frame_len,
                actual: encoded_frame.len(),
            });
        }

        // 1. Check built-in DFU / Bootloader / Flash signatures anywhere in prefix or body.
        for &(name, sig) in DEFAULT_FORBIDDEN_SIGNATURES {
            if encoded_frame.starts_with(sig)
                || encoded_frame.windows(sig.len()).any(|w| w == sig)
            {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: name.to_string(),
                });
            }
        }

        for custom in &self.policy.extra_forbidden_prefixes {
            if encoded_frame.starts_with(custom) {
                return Err(SafetyViolation::ForbiddenSignature {
                    signature: format!("spec forbidden prefix {}", hex::encode_upper(custom)),
                });
            }
        }

        // 2. Enforce constant-mask lock: NO constant header/opcode byte may EVER differ from template.
        if let Some(template) = decode_clean_hex(&cmd.template_hex) {
            for (idx, &is_const) in cmd.constant_mask.iter().enumerate() {
                if is_const
                    && let (Some(&expected), Some(&actual)) =
                        (template.get(idx), encoded_frame.get(idx))
                    && expected != actual
                {
                    return Err(SafetyViolation::ConstantByteMutated {
                        offset: idx,
                        expected,
                        actual,
                    });
                }
            }
        }

        // 3. Enforce strict interpolation bounds on every typed field value.
        for field in &cmd.fields {
            let Some(val) = values.get(&field.name) else {
                continue;
            };
            match (&field.kind, val) {
                (FieldKind::UInt { .. } | FieldKind::Int { .. }, FieldValue::Float(v)) => {
                    if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max)
                        && (*v < lo - 1e-6 || *v > hi + 1e-6)
                    {
                        return Err(SafetyViolation::ExtrapolationBlocked {
                            field: field.name.clone(),
                            value: format!("{v}"),
                            min: format!("{lo}"),
                            max: format!("{hi}"),
                        });
                    }
                    if field.ui_min.is_none()
                        && let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max)
                        && ((*v as i64) < lo || (*v as i64) > hi)
                    {
                        return Err(SafetyViolation::ExtrapolationBlocked {
                            field: field.name.clone(),
                            value: format!("{v}"),
                            min: format!("{lo}"),
                            max: format!("{hi}"),
                        });
                    }
                }
                (FieldKind::UInt { .. }, FieldValue::UInt(v)) => {
                    if let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max)
                        && ((*v as i64) < lo || (*v as i64) > hi)
                    {
                        return Err(SafetyViolation::ExtrapolationBlocked {
                            field: field.name.clone(),
                            value: format!("{v}"),
                            min: format!("{lo}"),
                            max: format!("{hi}"),
                        });
                    }
                }
                (FieldKind::Int { .. }, FieldValue::Int(v)) => {
                    if let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max)
                        && (*v < lo || *v > hi)
                    {
                        return Err(SafetyViolation::ExtrapolationBlocked {
                            field: field.name.clone(),
                            value: format!("{v}"),
                            min: format!("{lo}"),
                            max: format!("{hi}"),
                        });
                    }
                }
                (FieldKind::Enum { variants }, FieldValue::Enum(name))
                    if !variants.contains_key(name) =>
                {
                    return Err(SafetyViolation::UnobservedEnumVariant {
                        field: field.name.clone(),
                        variant: name.clone(),
                    });
                }
                _ => {}
            }
        }

        Ok(())
    }
}
