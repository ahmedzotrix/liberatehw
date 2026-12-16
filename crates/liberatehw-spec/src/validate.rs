use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::schema::{CommandSpec, FieldKind, FieldSpec, FrameChecksumSpec, HWSPEC_VERSION, HwSpec};

/// Maximum allowed frame length in bytes (prevents OOM allocations from untrusted specs).
pub const MAX_FRAME_LEN: usize = 65_536;
/// Hard ceiling on collected validation errors (prevents OOM amplification on crafted specs).
pub const MAX_VALIDATION_ERRORS: usize = 64;
/// Maximum allowed identifier length in `.hwspec` (device.id, command.id, field.name).
pub const MAX_IDENT_LEN: usize = 256;
/// Maximum allowed commands/telemetry entries per spec.
pub const MAX_ENTRIES_PER_SPEC: usize = 128;
/// Maximum allowed fields per command or telemetry frame.
pub const MAX_FIELDS_PER_FRAME: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("unsupported schema_version '{found}'; expected '{expected}'")]
    UnsupportedSchemaVersion { expected: String, found: String },
    #[error("field '{field}' must not be empty")]
    EmptyRequiredField { field: String },
    #[error("duplicate {kind} id '{id}'")]
    DuplicateId { kind: String, id: String },
    #[error("invalid hex string in {context}: '{value}'")]
    InvalidHex { context: String, value: String },
    #[error("{context}: frame length {frame_len} must be within 1..={MAX_FRAME_LEN}")]
    InvalidFrameLength { context: String, frame_len: usize },
    #[error("{context}: non-finite floating-point value in '{field}'")]
    NonFiniteFloat { context: String, field: String },
    #[error("command '{command}': template length {template_len} != frame_len {frame_len}")]
    TemplateLengthMismatch {
        command: String,
        template_len: usize,
        frame_len: usize,
    },
    #[error("command '{command}': constant_mask length {mask_len} != frame_len {frame_len}")]
    ConstantMaskLengthMismatch {
        command: String,
        mask_len: usize,
        frame_len: usize,
    },
    #[error("{context}: field '{field}' width {width} is unsupported for its type")]
    UnsupportedFieldWidth {
        context: String,
        field: String,
        width: usize,
    },
    #[error("{context}: field '{field}' bit index {bit} out of range 0..=7")]
    BitIndexOutOfRange {
        context: String,
        field: String,
        bit: u8,
    },
    #[error("{context}: field '{field}' span {start}..{end} exceeds frame length {frame_len}")]
    FieldOutOfBounds {
        context: String,
        field: String,
        start: usize,
        end: usize,
        frame_len: usize,
    },
    #[error("{context}: field '{field}' overlaps byte {byte} with '{other}'")]
    FieldOverlap {
        context: String,
        field: String,
        other: String,
        byte: usize,
    },
    #[error("{context}: bitflag '{field}' collides with '{other}' on byte {byte} bit {bit}")]
    BitFlagOverlap {
        context: String,
        field: String,
        other: String,
        byte: usize,
        bit: u8,
    },
    #[error("{context}: field '{field}' has invalid range min > max")]
    InvalidRange { context: String, field: String },
    #[error("{context}: checksum placement invalid for frame length {frame_len}")]
    InvalidChecksumPlacement { context: String, frame_len: usize },
    #[error("{context}: field '{field}' overlaps checksum byte {byte}")]
    FieldOverlapsChecksum {
        context: String,
        field: String,
        byte: usize,
    },
    #[error("{context}: exceeded safety limit ({limit})")]
    LimitExceeded { context: String, limit: usize },
}

/// Validates all structural, layout, hex, and range invariants of an [`HwSpec`].
pub fn validate_spec(spec: &HwSpec) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if spec.schema_version != HWSPEC_VERSION {
        errors.push(ValidationError::UnsupportedSchemaVersion {
            expected: HWSPEC_VERSION.to_string(),
            found: spec.schema_version.clone(),
        });
    }

    if spec.device.id.trim().is_empty() {
        errors.push(ValidationError::EmptyRequiredField {
            field: "device.id".to_string(),
        });
    } else if spec.device.id.len() > MAX_IDENT_LEN {
        errors.push(ValidationError::LimitExceeded {
            context: "device.id length".to_string(),
            limit: MAX_IDENT_LEN,
        });
    }
    if spec.device.name.trim().is_empty() {
        errors.push(ValidationError::EmptyRequiredField {
            field: "device.name".to_string(),
        });
    }
    if spec.commands.len() > MAX_ENTRIES_PER_SPEC {
        errors.push(ValidationError::LimitExceeded {
            context: "commands count".to_string(),
            limit: MAX_ENTRIES_PER_SPEC,
        });
    }
    if spec.telemetry.len() > MAX_ENTRIES_PER_SPEC {
        errors.push(ValidationError::LimitExceeded {
            context: "telemetry count".to_string(),
            limit: MAX_ENTRIES_PER_SPEC,
        });
    }

    for (idx, step) in spec.handshake.iter().enumerate() {
        let ctx = format!("handshake[{idx}]");
        match decode_clean_hex(&step.tx_hex) {
            Some(bytes) if !bytes.is_empty() && bytes.len() <= MAX_FRAME_LEN => {}
            _ => errors.push(ValidationError::InvalidHex {
                context: format!("{ctx}.tx_hex"),
                value: step.tx_hex.clone(),
            }),
        }
        if let Some(rx) = &step.expected_rx_prefix_hex
            && decode_clean_hex(rx).is_none()
        {
            errors.push(ValidationError::InvalidHex {
                context: format!("{ctx}.expected_rx_prefix_hex"),
                value: rx.clone(),
            });
        }
    }

    let mut cmd_ids = HashSet::new();
    for cmd in spec.commands.iter().take(MAX_ENTRIES_PER_SPEC) {
        if errors.len() >= MAX_VALIDATION_ERRORS {
            break;
        }
        if cmd.id.trim().is_empty() {
            errors.push(ValidationError::EmptyRequiredField {
                field: "command.id".to_string(),
            });
        } else if cmd.id.len() > MAX_IDENT_LEN {
            errors.push(ValidationError::LimitExceeded {
                context: "command.id length".to_string(),
                limit: MAX_IDENT_LEN,
            });
            continue;
        } else if !cmd_ids.insert(cmd.id.clone()) {
            errors.push(ValidationError::DuplicateId {
                kind: "command".to_string(),
                id: cmd.id.clone(),
            });
        }
        validate_command(cmd, &mut errors);
    }

    let mut tel_ids = HashSet::new();
    for tel in spec.telemetry.iter().take(MAX_ENTRIES_PER_SPEC) {
        if errors.len() >= MAX_VALIDATION_ERRORS {
            break;
        }
        if tel.id.trim().is_empty() {
            errors.push(ValidationError::EmptyRequiredField {
                field: "telemetry.id".to_string(),
            });
        } else if tel.id.len() > MAX_IDENT_LEN {
            errors.push(ValidationError::LimitExceeded {
                context: "telemetry.id length".to_string(),
                limit: MAX_IDENT_LEN,
            });
            continue;
        } else if !tel_ids.insert(tel.id.clone()) {
            errors.push(ValidationError::DuplicateId {
                kind: "telemetry".to_string(),
                id: tel.id.clone(),
            });
        }

        let ctx = format!("telemetry '{}'", tel.id);
        if tel.min_len == 0 || tel.min_len > MAX_FRAME_LEN {
            errors.push(ValidationError::InvalidFrameLength {
                context: ctx.clone(),
                frame_len: tel.min_len,
            });
        }
        if decode_clean_hex(&tel.match_prefix_hex).is_none() {
            errors.push(ValidationError::InvalidHex {
                context: format!("{ctx}.match_prefix_hex"),
                value: tel.match_prefix_hex.clone(),
            });
        }
        let checksum_span =
            validate_checksum(&ctx, tel.min_len, tel.checksum.as_ref(), &mut errors);
        validate_fields(&ctx, tel.min_len, &tel.fields, checksum_span, &mut errors);
    }

    for (idx, forbidden) in spec.safety.forbidden_prefixes_hex.iter().enumerate() {
        match decode_clean_hex(forbidden) {
            Some(b) if !b.is_empty() => {}
            _ => errors.push(ValidationError::InvalidHex {
                context: format!("safety.forbidden_prefixes_hex[{idx}]"),
                value: forbidden.clone(),
            }),
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_command(cmd: &CommandSpec, errors: &mut Vec<ValidationError>) {
    let ctx = format!("command '{}'", cmd.id);
    if cmd.frame_len == 0 || cmd.frame_len > MAX_FRAME_LEN {
        errors.push(ValidationError::InvalidFrameLength {
            context: ctx.clone(),
            frame_len: cmd.frame_len,
        });
    }
    match decode_clean_hex(&cmd.template_hex) {
        Some(bytes) => {
            if bytes.len() != cmd.frame_len {
                errors.push(ValidationError::TemplateLengthMismatch {
                    command: cmd.id.clone(),
                    template_len: bytes.len(),
                    frame_len: cmd.frame_len,
                });
            }
        }
        None => errors.push(ValidationError::InvalidHex {
            context: format!("{ctx}.template_hex"),
            value: cmd.template_hex.clone(),
        }),
    }

    if !cmd.constant_mask.is_empty() && cmd.constant_mask.len() != cmd.frame_len {
        errors.push(ValidationError::ConstantMaskLengthMismatch {
            command: cmd.id.clone(),
            mask_len: cmd.constant_mask.len(),
            frame_len: cmd.frame_len,
        });
    }

    if let Some(ack) = &cmd.expected_ack_prefix_hex
        && decode_clean_hex(ack).is_none()
    {
        errors.push(ValidationError::InvalidHex {
            context: format!("{ctx}.expected_ack_prefix_hex"),
            value: ack.clone(),
        });
    }

    let checksum_span = validate_checksum(&ctx, cmd.frame_len, cmd.checksum.as_ref(), errors);
    validate_fields(&ctx, cmd.frame_len, &cmd.fields, checksum_span, errors);
}

fn validate_checksum(
    context: &str,
    frame_len: usize,
    checksum: Option<&FrameChecksumSpec>,
    errors: &mut Vec<ValidationError>,
) -> Option<(usize, usize)> {
    let chk = checksum?;
    let expected_len = chk.algorithm.byte_len();
    if chk.placement.field_len != expected_len {
        errors.push(ValidationError::InvalidChecksumPlacement {
            context: context.to_string(),
            frame_len,
        });
        return None;
    }

    let Some(suffix) = chk
        .placement
        .field_len
        .checked_add(chk.placement.trailer_bytes)
    else {
        errors.push(ValidationError::InvalidChecksumPlacement {
            context: context.to_string(),
            frame_len,
        });
        return None;
    };

    if frame_len <= suffix {
        errors.push(ValidationError::InvalidChecksumPlacement {
            context: context.to_string(),
            frame_len,
        });
        return None;
    }

    let start = frame_len - suffix;
    if chk.placement.range_start >= start {
        errors.push(ValidationError::InvalidChecksumPlacement {
            context: context.to_string(),
            frame_len,
        });
        return None;
    }

    Some((start, start + chk.placement.field_len))
}

fn validate_fields(
    context: &str,
    frame_len: usize,
    fields: &[FieldSpec],
    checksum_span: Option<(usize, usize)>,
    errors: &mut Vec<ValidationError>,
) {
    let mut names = HashSet::new();
    let mut occupied_bytes: HashMap<usize, (String, bool)> = HashMap::new();
    let mut occupied_bits: HashMap<(usize, u8), String> = HashMap::new();

    if fields.len() > MAX_FIELDS_PER_FRAME {
        errors.push(ValidationError::LimitExceeded {
            context: format!("{context}.fields count"),
            limit: MAX_FIELDS_PER_FRAME,
        });
    }

    for field in fields.iter().take(MAX_FIELDS_PER_FRAME) {
        if errors.len() >= MAX_VALIDATION_ERRORS {
            break;
        }
        if field.name.trim().is_empty() {
            errors.push(ValidationError::EmptyRequiredField {
                field: format!("{context}.field.name"),
            });
        } else if field.name.len() > MAX_IDENT_LEN {
            errors.push(ValidationError::LimitExceeded {
                context: format!("{context}.field.name length"),
                limit: MAX_IDENT_LEN,
            });
            continue;
        } else if !names.insert(field.name.clone()) {
            errors.push(ValidationError::DuplicateId {
                kind: format!("{context} field"),
                id: field.name.clone(),
            });
        }

        match &field.kind {
            FieldKind::UInt { bytes, .. }
            | FieldKind::Int { bytes, .. }
            | FieldKind::SequenceCounter { bytes, .. } => {
                if !matches!(*bytes, 1 | 2 | 4) {
                    errors.push(ValidationError::UnsupportedFieldWidth {
                        context: context.to_string(),
                        field: field.name.clone(),
                        width: *bytes,
                    });
                }
            }
            FieldKind::LengthField { bytes, .. } => {
                if !matches!(*bytes, 1 | 2) {
                    errors.push(ValidationError::UnsupportedFieldWidth {
                        context: context.to_string(),
                        field: field.name.clone(),
                        width: *bytes,
                    });
                }
            }
            FieldKind::BitFlag { bit } => {
                if *bit > 7 {
                    errors.push(ValidationError::BitIndexOutOfRange {
                        context: context.to_string(),
                        field: field.name.clone(),
                        bit: *bit,
                    });
                }
            }
            FieldKind::Enum { variants } => {
                if variants.is_empty() {
                    errors.push(ValidationError::EmptyRequiredField {
                        field: format!("{context}.{}.variants", field.name),
                    });
                }
            }
            FieldKind::AsciiString { len } => {
                if *len == 0 || *len > 256 {
                    errors.push(ValidationError::UnsupportedFieldWidth {
                        context: context.to_string(),
                        field: field.name.clone(),
                        width: *len,
                    });
                }
            }
            FieldKind::Bool { .. } | FieldKind::ColorRgb | FieldKind::Float32 { .. } => {}
        }

        for (fname, fval) in [
            ("ui_min", field.ui_min),
            ("ui_max", field.ui_max),
            ("scale", field.scale),
            ("value_offset", field.value_offset),
        ] {
            if let Some(v) = fval
                && !v.is_finite()
            {
                errors.push(ValidationError::NonFiniteFloat {
                    context: context.to_string(),
                    field: format!("{}.{fname}", field.name),
                });
            }
        }
        if let Some(crate::schema::FieldValue::Float(v)) = field.default_value
            && !v.is_finite()
        {
            errors.push(ValidationError::NonFiniteFloat {
                context: context.to_string(),
                field: format!("{}.default_value", field.name),
            });
        }
        if let (Some(lo), Some(hi)) = (field.raw_min, field.raw_max)
            && lo > hi
        {
            errors.push(ValidationError::InvalidRange {
                context: context.to_string(),
                field: field.name.clone(),
            });
        }
        if let (Some(lo), Some(hi)) = (field.ui_min, field.ui_max)
            && (!lo.is_finite() || !hi.is_finite() || lo > hi)
        {
            errors.push(ValidationError::InvalidRange {
                context: context.to_string(),
                field: field.name.clone(),
            });
        }

        let width = field.kind.byte_len();
        let end = field.offset.saturating_add(width);
        if end > frame_len {
            errors.push(ValidationError::FieldOutOfBounds {
                context: context.to_string(),
                field: field.name.clone(),
                start: field.offset,
                end,
                frame_len,
            });
            continue;
        }

        for byte in field.offset..end {
            if errors.len() >= MAX_VALIDATION_ERRORS {
                break;
            }
            if let Some((chk_start, chk_end)) = checksum_span
                && byte >= chk_start
                && byte < chk_end
            {
                errors.push(ValidationError::FieldOverlapsChecksum {
                    context: context.to_string(),
                    field: field.name.clone(),
                    byte,
                });
                break;
            }

            if let FieldKind::BitFlag { bit } = field.kind {
                if let Some((existing, is_bitflag)) = occupied_bytes.get(&byte)
                    && !*is_bitflag
                {
                    errors.push(ValidationError::FieldOverlap {
                        context: context.to_string(),
                        field: field.name.clone(),
                        other: existing.clone(),
                        byte,
                    });
                    break;
                } else {
                    occupied_bytes.insert(byte, (field.name.clone(), true));
                }

                if let Some(existing_bit) = occupied_bits.insert((byte, bit), field.name.clone()) {
                    errors.push(ValidationError::BitFlagOverlap {
                        context: context.to_string(),
                        field: field.name.clone(),
                        other: existing_bit,
                        byte,
                        bit,
                    });
                    break;
                }
            } else if let Some((existing, _)) =
                occupied_bytes.insert(byte, (field.name.clone(), false))
            {
                errors.push(ValidationError::FieldOverlap {
                    context: context.to_string(),
                    field: field.name.clone(),
                    other: existing,
                    byte,
                });
                break;
            }
        }
    }
}

/// Decodes hex strings tolerating optional whitespace or `0x` prefixes.
#[must_use]
pub fn decode_clean_hex(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .split_whitespace()
        .map(|tok| {
            tok.strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok)
        })
        .collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    hex::decode(cleaned).ok()
}
