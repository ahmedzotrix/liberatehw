use std::collections::BTreeMap;

use liberatehw_checksum::{Endianness, compute};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::schema::{FieldKind, FieldSpec, FieldValue, FrameChecksumSpec, HwSpec};
use crate::validate::decode_clean_hex;

#[derive(Debug, Error, PartialEq)]
pub enum CodecError {
    #[error("unknown command id '{0}'")]
    UnknownCommand(String),
    #[error("unknown telemetry id '{0}'")]
    UnknownTelemetry(String),
    #[error("invalid hex template: '{0}'")]
    InvalidHex(String),
    #[error("missing required field '{0}'")]
    MissingField(String),
    #[error("field '{field}' received incompatible value type")]
    TypeMismatch { field: String },
    #[error("field '{field}' value {value} out of allowed raw range {min}..={max}")]
    OutOfRange {
        field: String,
        value: i64,
        min: i64,
        max: i64,
    },
    #[error("field '{field}' unknown enum variant '{variant}'")]
    UnknownEnumVariant { field: String, variant: String },
    #[error("frame length {actual} is shorter than required {required}")]
    FrameTooShort { required: usize, actual: usize },
    #[error("no telemetry definition matches frame prefix")]
    NoMatchingTelemetry,
    #[error("checksum verification failed: expected {expected}, got {actual}")]
    InvalidChecksum { expected: String, actual: String },
    #[error("field '{field}' received non-finite float value")]
    NonFiniteFloat { field: String },
    #[error("field '{field}' bit index {bit} out of range 0..=7")]
    InvalidBitIndex { field: String, bit: u8 },
    #[error("invalid checksum placement for frame length {0}")]
    InvalidChecksumPlacement(usize),
}

/// Detailed checksum verification diagnostic returned by [`decode_any_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumDiagnostic {
    pub algorithm: String,
    pub expected_hex: String,
    pub actual_hex: String,
    pub valid: bool,
}

/// Complete frame dissection result for arbitrary captured or pasted wire bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameDecodeReport {
    /// `"command"` or `"telemetry"`.
    pub matched_kind: String,
    pub matched_id: String,
    pub matched_name: String,
    pub frame_len: usize,
    pub fields: BTreeMap<String, FieldValue>,
    pub checksum: Option<ChecksumDiagnostic>,
}

/// Dissects any raw frame against all commands and telemetry definitions in `spec`.
///
/// Unlike strict [`decode_command`] / [`decode_telemetry`], this diagnostic dissector still
/// extracts fields when a checksum mismatches and reports `expected_hex` vs `actual_hex`.
#[must_use]
pub fn decode_any_frame(spec: &HwSpec, raw: &[u8]) -> Option<FrameDecodeReport> {
    // 1. Try command definitions matched by frame_len + constant_mask bytes.
    for cmd in &spec.commands {
        if raw.len() != cmd.frame_len {
            continue;
        }
        let Some(template) = decode_clean_hex(&cmd.template_hex) else {
            continue;
        };
        if template.len() != raw.len() {
            continue;
        }
        let mask_ok = if cmd.constant_mask.len() == raw.len() {
            cmd.constant_mask
                .iter()
                .enumerate()
                .all(|(i, &is_const)| !is_const || raw[i] == template[i])
        } else {
            raw.first() == template.first()
        };
        if !mask_ok {
            continue;
        }

        let checksum = cmd
            .checksum
            .as_ref()
            .and_then(|chk| diagnose_checksum(raw, chk));
        let mut fields = BTreeMap::new();
        let mut ok = true;
        for field in &cmd.fields {
            if let Ok(v) = read_field(raw, field) {
                fields.insert(field.name.clone(), v);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(FrameDecodeReport {
                matched_kind: "command".to_string(),
                matched_id: cmd.id.clone(),
                matched_name: cmd.name.clone(),
                frame_len: raw.len(),
                fields,
                checksum,
            });
        }
    }

    // 2. Try telemetry definitions matched by min_len + prefix.
    for tel in &spec.telemetry {
        if raw.len() < tel.min_len {
            continue;
        }
        let Some(prefix) = decode_clean_hex(&tel.match_prefix_hex) else {
            continue;
        };
        if !raw.starts_with(&prefix) {
            continue;
        }
        let checksum = tel
            .checksum
            .as_ref()
            .and_then(|chk| diagnose_checksum(raw, chk));
        let mut fields = BTreeMap::new();
        let mut ok = true;
        for field in &tel.fields {
            if let Ok(v) = read_field(raw, field) {
                fields.insert(field.name.clone(), v);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(FrameDecodeReport {
                matched_kind: "telemetry".to_string(),
                matched_id: tel.id.clone(),
                matched_name: tel.name.clone(),
                frame_len: raw.len(),
                fields,
                checksum,
            });
        }
    }

    None
}

fn diagnose_checksum(frame: &[u8], chk: &FrameChecksumSpec) -> Option<ChecksumDiagnostic> {
    let (data_slice, field_slice) = chk.placement.slice_packet(frame)?;
    let expected = compute(&chk.algorithm, data_slice, chk.placement.endian);
    let valid = expected.as_slice() == field_slice;
    Some(ChecksumDiagnostic {
        algorithm: chk.algorithm.display_name(),
        expected_hex: hex::encode_upper(&expected),
        actual_hex: hex::encode_upper(field_slice),
        valid,
    })
}

/// Decoded device-to-host telemetry payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedTelemetry {
    pub telemetry_id: String,
    pub name: String,
    pub fields: BTreeMap<String, FieldValue>,
    pub checksum_valid: Option<bool>,
}

/// Encodes a typed command invocation into exact wire bytes according to `spec`.
pub fn encode_command(
    spec: &HwSpec,
    command_id: &str,
    values: &BTreeMap<String, FieldValue>,
    seq: Option<u64>,
) -> Result<Vec<u8>, CodecError> {
    let cmd = spec
        .command(command_id)
        .ok_or_else(|| CodecError::UnknownCommand(command_id.to_string()))?;

    let mut frame = decode_clean_hex(&cmd.template_hex)
        .ok_or_else(|| CodecError::InvalidHex(cmd.template_hex.clone()))?;
    if cmd.frame_len == 0 || cmd.frame_len > crate::validate::MAX_FRAME_LEN {
        return Err(CodecError::FrameTooShort {
            required: 1,
            actual: cmd.frame_len,
        });
    }
    frame.resize(cmd.frame_len, 0);

    for field in &cmd.fields {
        match &field.kind {
            FieldKind::SequenceCounter { bytes, endian } => {
                let needed = field
                    .offset
                    .checked_add(*bytes)
                    .ok_or(CodecError::FrameTooShort {
                        required: usize::MAX,
                        actual: frame.len(),
                    })?;
                if frame.len() < needed {
                    return Err(CodecError::FrameTooShort {
                        required: needed,
                        actual: frame.len(),
                    });
                }
                let counter_val = match values.get(&field.name) {
                    Some(FieldValue::UInt(v)) => *v,
                    Some(FieldValue::Int(v)) => *v as u64,
                    _ => seq.unwrap_or(0),
                };
                write_uint(&mut frame, field.offset, *bytes, *endian, counter_val)?;
            }
            FieldKind::LengthField {
                bytes,
                endian,
                overhead_offset,
            } => {
                let needed = field
                    .offset
                    .checked_add(*bytes)
                    .ok_or(CodecError::FrameTooShort {
                        required: usize::MAX,
                        actual: frame.len(),
                    })?;
                if frame.len() < needed {
                    return Err(CodecError::FrameTooShort {
                        required: needed,
                        actual: frame.len(),
                    });
                }
                let computed = (frame.len() as i64 + i64::from(*overhead_offset)).max(0) as u64;
                write_uint(&mut frame, field.offset, *bytes, *endian, computed)?;
            }
            _ => {
                let value = values
                    .get(&field.name)
                    .or(field.default_value.as_ref())
                    .ok_or_else(|| CodecError::MissingField(field.name.clone()))?;
                write_field(&mut frame, field, value)?;
            }
        }
    }

    if let Some(chk) = &cmd.checksum {
        apply_checksum(&mut frame, chk)?;
    }

    Ok(frame)
}

/// Decodes raw host-to-device bytes against a named [`CommandSpec`] (verifying checksum if present).
pub fn decode_command(
    spec: &HwSpec,
    command_id: &str,
    raw: &[u8],
) -> Result<BTreeMap<String, FieldValue>, CodecError> {
    let cmd = spec
        .command(command_id)
        .ok_or_else(|| CodecError::UnknownCommand(command_id.to_string()))?;

    if raw.len() < cmd.frame_len {
        return Err(CodecError::FrameTooShort {
            required: cmd.frame_len,
            actual: raw.len(),
        });
    }

    if let Some(chk) = &cmd.checksum {
        verify_frame_checksum(raw, chk)?;
    }

    let mut out = BTreeMap::new();
    for field in &cmd.fields {
        let val = read_field(raw, field)?;
        out.insert(field.name.clone(), val);
    }
    Ok(out)
}

/// Matches and decodes a device-to-host telemetry packet against `spec.telemetry`.
pub fn decode_telemetry(spec: &HwSpec, raw: &[u8]) -> Result<DecodedTelemetry, CodecError> {
    let matched = spec
        .telemetry
        .iter()
        .find(|tel| {
            raw.len() >= tel.min_len
                && decode_clean_hex(&tel.match_prefix_hex)
                    .is_some_and(|prefix| raw.starts_with(&prefix))
        })
        .ok_or(CodecError::NoMatchingTelemetry)?;

    let checksum_valid = if let Some(chk) = &matched.checksum {
        verify_frame_checksum(raw, chk)?;
        Some(true)
    } else {
        None
    };

    let mut fields = BTreeMap::new();
    for field in &matched.fields {
        fields.insert(field.name.clone(), read_field(raw, field)?);
    }

    Ok(DecodedTelemetry {
        telemetry_id: matched.id.clone(),
        name: matched.name.clone(),
        fields,
        checksum_valid,
    })
}

/// Encodes a telemetry frame from typed values (used by `SpecTwinRuntime`).
pub fn encode_telemetry(
    spec: &HwSpec,
    telemetry_id: &str,
    values: &BTreeMap<String, FieldValue>,
) -> Result<Vec<u8>, CodecError> {
    let tel = spec
        .telemetry_spec(telemetry_id)
        .ok_or_else(|| CodecError::UnknownTelemetry(telemetry_id.to_string()))?;

    let prefix = decode_clean_hex(&tel.match_prefix_hex)
        .ok_or_else(|| CodecError::InvalidHex(tel.match_prefix_hex.clone()))?;
    let target_len = tel.min_len.max(prefix.len());
    if target_len == 0 || target_len > crate::validate::MAX_FRAME_LEN {
        return Err(CodecError::FrameTooShort {
            required: 1,
            actual: target_len,
        });
    }
    let mut frame = vec![0u8; target_len];
    frame[..prefix.len()].copy_from_slice(&prefix);

    for field in &tel.fields {
        let val = values
            .get(&field.name)
            .or(field.default_value.as_ref())
            .ok_or_else(|| CodecError::MissingField(field.name.clone()))?;
        write_field(&mut frame, field, val)?;
    }

    if let Some(chk) = &tel.checksum {
        apply_checksum(&mut frame, chk)?;
    }

    Ok(frame)
}

fn ui_to_raw(field: &FieldSpec, ui_val: f64) -> i64 {
    if let (Some(ui_min), Some(ui_max), Some(raw_min), Some(raw_max)) =
        (field.ui_min, field.ui_max, field.raw_min, field.raw_max)
        && (ui_max - ui_min).abs() > f64::EPSILON
    {
        let ratio = (ui_val - ui_min) / (ui_max - ui_min);
        let mapped = raw_min as f64 + ratio * (raw_max - raw_min) as f64;
        return mapped.round() as i64;
    }

    let offset = field.value_offset.unwrap_or(0.0);
    let scale = field.scale.unwrap_or(1.0);
    if scale.abs() > f64::EPSILON {
        ((ui_val - offset) / scale).round() as i64
    } else {
        ui_val.round() as i64
    }
}

fn raw_to_ui(field: &FieldSpec, raw_val: i64) -> f64 {
    if let (Some(ui_min), Some(ui_max), Some(raw_min), Some(raw_max)) =
        (field.ui_min, field.ui_max, field.raw_min, field.raw_max)
        && raw_max != raw_min
    {
        let ratio = (raw_val - raw_min) as f64 / (raw_max - raw_min) as f64;
        return ui_min + ratio * (ui_max - ui_min);
    }

    let scale = field.scale.unwrap_or(1.0);
    let offset = field.value_offset.unwrap_or(0.0);
    raw_val as f64 * scale + offset
}

fn check_raw_bounds(field: &FieldSpec, raw_val: i64) -> Result<(), CodecError> {
    if let (Some(min), Some(max)) = (field.raw_min, field.raw_max)
        && (raw_val < min || raw_val > max)
    {
        return Err(CodecError::OutOfRange {
            field: field.name.clone(),
            value: raw_val,
            min,
            max,
        });
    }
    Ok(())
}

fn write_field(frame: &mut [u8], field: &FieldSpec, value: &FieldValue) -> Result<(), CodecError> {
    let needed =
        field
            .offset
            .checked_add(field.kind.byte_len())
            .ok_or(CodecError::FrameTooShort {
                required: usize::MAX,
                actual: frame.len(),
            })?;
    if frame.len() < needed {
        return Err(CodecError::FrameTooShort {
            required: needed,
            actual: frame.len(),
        });
    }

    if let FieldValue::Float(v) = value
        && !v.is_finite()
    {
        return Err(CodecError::NonFiniteFloat {
            field: field.name.clone(),
        });
    }

    match &field.kind {
        FieldKind::UInt { bytes, endian } => {
            let raw = match value {
                FieldValue::UInt(v) => {
                    if field.ui_min.is_some()
                        || field.scale.is_some()
                        || field.value_offset.is_some()
                    {
                        ui_to_raw(field, *v as f64)
                    } else {
                        i64::try_from(*v).map_err(|_| CodecError::OutOfRange {
                            field: field.name.clone(),
                            value: i64::MAX,
                            min: 0,
                            max: i64::MAX,
                        })?
                    }
                }
                FieldValue::Int(v) => {
                    if field.ui_min.is_some()
                        || field.scale.is_some()
                        || field.value_offset.is_some()
                    {
                        ui_to_raw(field, *v as f64)
                    } else {
                        *v
                    }
                }
                FieldValue::Float(v) => ui_to_raw(field, *v),
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            check_raw_bounds(field, raw)?;
            let max_width_val: i64 = match *bytes {
                1 => i64::from(u8::MAX),
                2 => i64::from(u16::MAX),
                4 => i64::from(u32::MAX),
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            if raw < 0 || raw > max_width_val {
                return Err(CodecError::OutOfRange {
                    field: field.name.clone(),
                    value: raw,
                    min: 0,
                    max: max_width_val,
                });
            }
            write_uint(frame, field.offset, *bytes, *endian, raw as u64)?;
        }
        FieldKind::Int { bytes, endian } => {
            let raw = match value {
                FieldValue::Int(v) => {
                    if field.ui_min.is_some()
                        || field.scale.is_some()
                        || field.value_offset.is_some()
                    {
                        ui_to_raw(field, *v as f64)
                    } else {
                        *v
                    }
                }
                FieldValue::UInt(v) => ui_to_raw(field, *v as f64),
                FieldValue::Float(v) => ui_to_raw(field, *v),
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            check_raw_bounds(field, raw)?;
            let (min_w, max_w): (i64, i64) = match *bytes {
                1 => (i64::from(i8::MIN), i64::from(i8::MAX)),
                2 => (i64::from(i16::MIN), i64::from(i16::MAX)),
                4 => (i64::from(i32::MIN), i64::from(i32::MAX)),
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            if raw < min_w || raw > max_w {
                return Err(CodecError::OutOfRange {
                    field: field.name.clone(),
                    value: raw,
                    min: min_w,
                    max: max_w,
                });
            }
            write_int(frame, field.offset, *bytes, *endian, raw)?;
        }
        FieldKind::Bool {
            true_value,
            false_value,
        } => {
            let b = match value {
                FieldValue::Bool(v) => *v,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            frame[field.offset] = if b { *true_value } else { *false_value };
        }
        FieldKind::BitFlag { bit } => {
            if *bit > 7 {
                return Err(CodecError::InvalidBitIndex {
                    field: field.name.clone(),
                    bit: *bit,
                });
            }
            let b = match value {
                FieldValue::Bool(v) => *v,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            let mask = 1u8 << *bit;
            if b {
                frame[field.offset] |= mask;
            } else {
                frame[field.offset] &= !mask;
            }
        }
        FieldKind::Enum { variants } => {
            let variant_name = match value {
                FieldValue::Enum(s) => s,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            let raw_byte =
                variants
                    .get(variant_name)
                    .ok_or_else(|| CodecError::UnknownEnumVariant {
                        field: field.name.clone(),
                        variant: variant_name.clone(),
                    })?;
            frame[field.offset] = *raw_byte;
        }
        FieldKind::ColorRgb => {
            let (r, g, b) = match value {
                FieldValue::Rgb { r, g, b } => (*r, *g, *b),
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            frame[field.offset] = r;
            frame[field.offset + 1] = g;
            frame[field.offset + 2] = b;
        }
        FieldKind::SequenceCounter { bytes, endian }
        | FieldKind::LengthField { bytes, endian, .. } => {
            let v = match value {
                FieldValue::UInt(v) => *v,
                FieldValue::Int(v) => *v as u64,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            write_uint(frame, field.offset, *bytes, *endian, v)?;
        }
        FieldKind::Float32 { endian } => {
            let raw_f64 = match value {
                FieldValue::Float(v) => *v,
                FieldValue::Int(v) => *v as f64,
                FieldValue::UInt(v) => *v as f64,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            if !raw_f64.is_finite() {
                return Err(CodecError::NonFiniteFloat {
                    field: field.name.clone(),
                });
            }
            let f32_val = raw_f64 as f32;
            if !f32_val.is_finite() {
                return Err(CodecError::NonFiniteFloat {
                    field: field.name.clone(),
                });
            }
            let b = match endian {
                Endianness::Big => f32_val.to_be_bytes(),
                Endianness::Little => f32_val.to_le_bytes(),
            };
            frame[field.offset..field.offset + 4].copy_from_slice(&b);
        }
        FieldKind::AsciiString { len } => {
            let text = match value {
                FieldValue::Text(s) => s,
                FieldValue::Enum(s) => s,
                _ => {
                    return Err(CodecError::TypeMismatch {
                        field: field.name.clone(),
                    });
                }
            };
            let dst = &mut frame[field.offset..field.offset + *len];
            dst.fill(0);
            let bytes = text.as_bytes();
            let copy_n = bytes.len().min(*len);
            for i in 0..copy_n {
                let ch = bytes[i];
                dst[i] = if ch.is_ascii() { ch } else { b'?' };
            }
        }
    }

    Ok(())
}

fn read_field(frame: &[u8], field: &FieldSpec) -> Result<FieldValue, CodecError> {
    let needed =
        field
            .offset
            .checked_add(field.kind.byte_len())
            .ok_or(CodecError::FrameTooShort {
                required: usize::MAX,
                actual: frame.len(),
            })?;
    if frame.len() < needed {
        return Err(CodecError::FrameTooShort {
            required: needed,
            actual: frame.len(),
        });
    }

    let uses_float_transform =
        field.scale.is_some() || field.value_offset.is_some() || field.ui_min.is_some();

    match &field.kind {
        FieldKind::UInt { bytes, endian } => {
            let raw = read_uint(frame, field.offset, *bytes, *endian)?;
            if uses_float_transform {
                Ok(FieldValue::Float(raw_to_ui(field, raw as i64)))
            } else {
                Ok(FieldValue::UInt(raw))
            }
        }
        FieldKind::Int { bytes, endian } => {
            let raw = read_int(frame, field.offset, *bytes, *endian)?;
            if uses_float_transform {
                Ok(FieldValue::Float(raw_to_ui(field, raw)))
            } else {
                Ok(FieldValue::Int(raw))
            }
        }
        FieldKind::Bool { true_value, .. } => {
            Ok(FieldValue::Bool(frame[field.offset] == *true_value))
        }
        FieldKind::BitFlag { bit } => {
            if *bit > 7 {
                return Err(CodecError::InvalidBitIndex {
                    field: field.name.clone(),
                    bit: *bit,
                });
            }
            Ok(FieldValue::Bool((frame[field.offset] & (1u8 << *bit)) != 0))
        }
        FieldKind::Enum { variants } => {
            let byte = frame[field.offset];
            if let Some((name, _)) = variants.iter().find(|(_, v)| **v == byte) {
                Ok(FieldValue::Enum(name.clone()))
            } else {
                Ok(FieldValue::Enum(format!("0x{byte:02X}")))
            }
        }
        FieldKind::ColorRgb => Ok(FieldValue::Rgb {
            r: frame[field.offset],
            g: frame[field.offset + 1],
            b: frame[field.offset + 2],
        }),
        FieldKind::SequenceCounter { bytes, endian }
        | FieldKind::LengthField { bytes, endian, .. } => {
            let raw = read_uint(frame, field.offset, *bytes, *endian)?;
            Ok(FieldValue::UInt(raw))
        }
        FieldKind::Float32 { endian } => {
            let arr = [
                frame[field.offset],
                frame[field.offset + 1],
                frame[field.offset + 2],
                frame[field.offset + 3],
            ];
            let val = match endian {
                Endianness::Big => f32::from_be_bytes(arr),
                Endianness::Little => f32::from_le_bytes(arr),
            };
            if !val.is_finite() {
                return Err(CodecError::NonFiniteFloat {
                    field: field.name.clone(),
                });
            }
            Ok(FieldValue::Float(f64::from(val)))
        }
        FieldKind::AsciiString { len } => {
            let slice = &frame[field.offset..field.offset + *len];
            let trimmed = slice
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<u8>>();
            let text = String::from_utf8_lossy(&trimmed).trim_end().to_string();
            Ok(FieldValue::Text(text))
        }
    }
}

fn write_uint(
    frame: &mut [u8],
    offset: usize,
    bytes: usize,
    endian: Endianness,
    val: u64,
) -> Result<(), CodecError> {
    match bytes {
        1 => frame[offset] = (val & 0xFF) as u8,
        2 => {
            let b = match endian {
                Endianness::Big => (val as u16).to_be_bytes(),
                Endianness::Little => (val as u16).to_le_bytes(),
            };
            frame[offset..offset + 2].copy_from_slice(&b);
        }
        4 => {
            let b = match endian {
                Endianness::Big => (val as u32).to_be_bytes(),
                Endianness::Little => (val as u32).to_le_bytes(),
            };
            frame[offset..offset + 4].copy_from_slice(&b);
        }
        _ => {
            return Err(CodecError::TypeMismatch {
                field: format!("uint@{offset}"),
            });
        }
    }
    Ok(())
}

fn write_int(
    frame: &mut [u8],
    offset: usize,
    bytes: usize,
    endian: Endianness,
    val: i64,
) -> Result<(), CodecError> {
    match bytes {
        1 => frame[offset] = (val as i8) as u8,
        2 => {
            let b = match endian {
                Endianness::Big => (val as i16).to_be_bytes(),
                Endianness::Little => (val as i16).to_le_bytes(),
            };
            frame[offset..offset + 2].copy_from_slice(&b);
        }
        4 => {
            let b = match endian {
                Endianness::Big => (val as i32).to_be_bytes(),
                Endianness::Little => (val as i32).to_le_bytes(),
            };
            frame[offset..offset + 4].copy_from_slice(&b);
        }
        _ => {
            return Err(CodecError::TypeMismatch {
                field: format!("int@{offset}"),
            });
        }
    }
    Ok(())
}

fn read_uint(
    frame: &[u8],
    offset: usize,
    bytes: usize,
    endian: Endianness,
) -> Result<u64, CodecError> {
    match bytes {
        1 => Ok(u64::from(frame[offset])),
        2 => {
            let arr = [frame[offset], frame[offset + 1]];
            Ok(u64::from(match endian {
                Endianness::Big => u16::from_be_bytes(arr),
                Endianness::Little => u16::from_le_bytes(arr),
            }))
        }
        4 => {
            let arr = [
                frame[offset],
                frame[offset + 1],
                frame[offset + 2],
                frame[offset + 3],
            ];
            Ok(u64::from(match endian {
                Endianness::Big => u32::from_be_bytes(arr),
                Endianness::Little => u32::from_le_bytes(arr),
            }))
        }
        _ => Err(CodecError::TypeMismatch {
            field: format!("uint@{offset}"),
        }),
    }
}

fn read_int(
    frame: &[u8],
    offset: usize,
    bytes: usize,
    endian: Endianness,
) -> Result<i64, CodecError> {
    match bytes {
        1 => Ok(i64::from(frame[offset] as i8)),
        2 => {
            let arr = [frame[offset], frame[offset + 1]];
            Ok(i64::from(match endian {
                Endianness::Big => i16::from_be_bytes(arr),
                Endianness::Little => i16::from_le_bytes(arr),
            }))
        }
        4 => {
            let arr = [
                frame[offset],
                frame[offset + 1],
                frame[offset + 2],
                frame[offset + 3],
            ];
            Ok(i64::from(match endian {
                Endianness::Big => i32::from_be_bytes(arr),
                Endianness::Little => i32::from_le_bytes(arr),
            }))
        }
        _ => Err(CodecError::TypeMismatch {
            field: format!("int@{offset}"),
        }),
    }
}

fn apply_checksum(frame: &mut [u8], chk: &FrameChecksumSpec) -> Result<(), CodecError> {
    let len = frame.len();
    let suffix = chk
        .placement
        .field_len
        .checked_add(chk.placement.trailer_bytes)
        .ok_or(CodecError::InvalidChecksumPlacement(len))?;
    if len <= suffix {
        return Err(CodecError::InvalidChecksumPlacement(len));
    }
    let field_start = len - suffix;
    if chk.placement.range_start >= field_start {
        return Err(CodecError::InvalidChecksumPlacement(len));
    }

    let computed = compute(
        &chk.algorithm,
        &frame[chk.placement.range_start..field_start],
        chk.placement.endian,
    );
    if computed.len() != chk.placement.field_len {
        return Err(CodecError::InvalidChecksumPlacement(len));
    }
    frame[field_start..field_start + chk.placement.field_len].copy_from_slice(&computed);
    Ok(())
}

fn verify_frame_checksum(frame: &[u8], chk: &FrameChecksumSpec) -> Result<(), CodecError> {
    let (data_slice, field_slice) = chk
        .placement
        .slice_packet(frame)
        .ok_or(CodecError::InvalidChecksumPlacement(frame.len()))?;
    let expected = compute(&chk.algorithm, data_slice, chk.placement.endian);
    if expected.as_slice() != field_slice {
        return Err(CodecError::InvalidChecksum {
            expected: hex::encode_upper(expected),
            actual: hex::encode_upper(field_slice),
        });
    }
    Ok(())
}
