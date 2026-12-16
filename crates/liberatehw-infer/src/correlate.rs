use std::collections::{BTreeMap, HashMap, HashSet};

use liberatehw_capture::{ActionValue, CapturedPacket};
use liberatehw_checksum::{Confidence, Endianness};
use liberatehw_spec::{FieldKind, FieldSpec, FieldValue};

use crate::cluster::{slugify, title_case};

/// Inferred field hypothesis with statistical confidence and explanation.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct InferredField {
    pub spec: FieldSpec,
    pub confidence: Confidence,
    pub r_squared: Option<f64>,
    pub rationale: String,
}

/// Correlates labeled user actions in a packet cluster with variable byte columns.
#[must_use]
pub fn infer_cluster_fields(
    packets: &[&CapturedPacket],
    frame_len: usize,
    variable_cols: &[usize],
    excluded_cols: &HashSet<usize>,
) -> Vec<InferredField> {
    let mut by_action: BTreeMap<String, Vec<&CapturedPacket>> = BTreeMap::new();
    for pkt in packets {
        if let Some(label) = &pkt.action {
            by_action
                .entry(label.action_id.clone())
                .or_default()
                .push(pkt);
        }
    }

    let mut claimed_full_bytes: HashSet<usize> = excluded_cols.clone();
    let mut results: Vec<InferredField> = Vec::new();

    // Pass 1: RGB 3-byte tuples (highest structural constraint -> claim first).
    for (action_id, pkts) in &by_action {
        let rgb_samples: Vec<(u8, u8, u8, &[u8])> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Rgb { r, g, b }) => Some((*r, *g, *b, p.payload.as_slice())),
                _ => None,
            })
            .collect();
        if rgb_samples.len() < 2 {
            continue;
        }
        if let Some(field) = infer_rgb_field(
            action_id,
            &rgb_samples,
            frame_len,
            variable_cols,
            &claimed_full_bytes,
        ) {
            claimed_full_bytes.insert(field.spec.offset);
            claimed_full_bytes.insert(field.spec.offset + 1);
            claimed_full_bytes.insert(field.spec.offset + 2);
            results.push(field);
        }
    }

    // Pass 1.5: Fixed-width ASCII strings (for OLED labels, UART tags, AT parameters).
    for (action_id, pkts) in &by_action {
        let text_samples: Vec<(&str, &[u8])> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Text(s)) => Some((s.as_str(), p.payload.as_slice())),
                _ => None,
            })
            .collect();
        if text_samples.len() < 2 {
            continue;
        }
        if let Some(field) = infer_ascii_string_field(
            action_id,
            &text_samples,
            frame_len,
            variable_cols,
            &claimed_full_bytes,
        ) {
            for b in field.spec.offset..field.spec.offset + field.spec.kind.byte_len() {
                claimed_full_bytes.insert(b);
            }
            results.push(field);
        }
    }

    // Pass 2: Numeric Sliders (IEEE-754 f32, 2-byte BE/LE u16, and 1-byte u8).
    for (action_id, pkts) in &by_action {
        let slider_samples: Vec<(f64, &[u8])> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Slider(v)) => Some((*v, p.payload.as_slice())),
                _ => None,
            })
            .collect();
        if slider_samples.len() < 2 {
            continue;
        }
        if let Some(mut field) = infer_slider_field(
            action_id,
            &slider_samples,
            frame_len,
            variable_cols,
            &claimed_full_bytes,
        ) {
            // Seed default_value from the cluster's initial template packet so unified frames
            // reproduce pre-sweep baseline states accurately.
            if let Some(first_pkt) = packets.first() {
                field.spec.default_value =
                    Some(decode_initial_slider_value(&field.spec, &first_pkt.payload));
            }
            for b in field.spec.offset..field.spec.offset + field.spec.kind.byte_len() {
                claimed_full_bytes.insert(b);
            }
            results.push(field);
        }
    }

    // Pass 3: Enums (discrete named modes).
    for (action_id, pkts) in &by_action {
        let enum_samples: Vec<(&str, &[u8])> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Enum(v)) => Some((v.as_str(), p.payload.as_slice())),
                _ => None,
            })
            .collect();
        if enum_samples.len() < 2 {
            continue;
        }
        if let Some(mut field) =
            infer_enum_field(action_id, &enum_samples, variable_cols, &claimed_full_bytes)
        {
            if let Some(first_pkt) = packets.first()
                && let FieldKind::Enum { ref variants } = field.spec.kind
                && let Some(&b) = first_pkt.payload.get(field.spec.offset)
                && let Some((name, _)) = variants.iter().find(|(_, v)| **v == b)
            {
                field.spec.default_value = Some(FieldValue::Enum(name.clone()));
            }
            claimed_full_bytes.insert(field.spec.offset);
            results.push(field);
        }
    }

    // Pass 4: Toggles (detects both dedicated Bool bytes AND shared BitFlag bytes!).
    let mut toggle_candidates: Vec<(String, usize, u8, u8, u8)> = Vec::new();
    for (action_id, pkts) in &by_action {
        let toggle_samples: Vec<(bool, &[u8])> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Toggle(v)) => Some((*v, p.payload.as_slice())),
                _ => None,
            })
            .collect();
        if toggle_samples.len() < 2 {
            continue;
        }
        if let Some((col, false_val, true_val, xor_mask)) =
            find_toggle_column(&toggle_samples, variable_cols, &claimed_full_bytes)
        {
            toggle_candidates.push((action_id.clone(), col, false_val, true_val, xor_mask));
        }
    }

    // Count how many toggles share each byte column -> shared single-bit toggles become BitFlag!
    let mut toggles_per_col: HashMap<usize, usize> = HashMap::new();
    for (_, col, _, _, _) in &toggle_candidates {
        *toggles_per_col.entry(*col).or_insert(0) += 1;
    }

    let mut claimed_bits: HashSet<(usize, u8)> = HashSet::new();
    for (action_id, col, false_val, true_val, xor_mask) in toggle_candidates {
        let shared = toggles_per_col.get(&col).copied().unwrap_or(0) > 1;
        let name = slugify(&action_id);
        let label = title_case(&action_id);

        if shared && xor_mask.count_ones() == 1 {
            let bit = xor_mask.trailing_zeros() as u8;
            if claimed_full_bytes.contains(&col) || !claimed_bits.insert((col, bit)) {
                continue;
            }
            let default_bool = packets
                .first()
                .is_some_and(|p| (p.payload[col] & (1u8 << bit)) != 0);
            results.push(InferredField {
                spec: FieldSpec {
                    name,
                    label,
                    offset: col,
                    kind: FieldKind::BitFlag { bit },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Bool(default_bool)),
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!("Single-bit flag at byte[{col}] bit {bit} (shared flags byte)"),
            });
        } else if !claimed_full_bytes.contains(&col)
            && !claimed_bits.iter().any(|(bcol, _)| *bcol == col)
        {
            claimed_full_bytes.insert(col);
            let default_bool = packets.first().is_some_and(|p| p.payload[col] == true_val);
            results.push(InferredField {
                spec: FieldSpec {
                    name,
                    label,
                    offset: col,
                    kind: FieldKind::Bool {
                        true_value: true_val,
                        false_value: false_val,
                    },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Bool(default_bool)),
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!(
                    "Boolean toggle at byte[{col}] (false=0x{false_val:02X}, true=0x{true_val:02X})"
                ),
            });
        }
    }

    results.sort_by_key(|f| (f.spec.offset, f.spec.name.clone()));
    results
}

fn infer_rgb_field(
    action_id: &str,
    samples: &[(u8, u8, u8, &[u8])],
    frame_len: usize,
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
) -> Option<InferredField> {
    let var_set: HashSet<usize> = variable_cols.iter().copied().collect();

    for start in 0..frame_len.saturating_sub(2) {
        if claimed.contains(&start)
            || claimed.contains(&(start + 1))
            || claimed.contains(&(start + 2))
        {
            continue;
        }
        if !var_set.contains(&start)
            && !var_set.contains(&(start + 1))
            && !var_set.contains(&(start + 2))
        {
            continue;
        }
        let exact = samples
            .iter()
            .all(|(r, g, b, pkt)| pkt[start] == *r && pkt[start + 1] == *g && pkt[start + 2] == *b);
        if exact {
            let (dr, dg, db) = (samples[0].0, samples[0].1, samples[0].2);
            return Some(InferredField {
                spec: FieldSpec {
                    name: slugify(action_id),
                    label: title_case(action_id),
                    offset: start,
                    kind: FieldKind::ColorRgb,
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Rgb {
                        r: dr,
                        g: dg,
                        b: db,
                    }),
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!("Exact 3-byte RGB match at bytes[{start}..={}]", start + 2),
            });
        }
    }
    None
}

fn infer_ascii_string_field(
    action_id: &str,
    samples: &[(&str, &[u8])],
    frame_len: usize,
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
) -> Option<InferredField> {
    let var_set: HashSet<usize> = variable_cols.iter().copied().collect();
    let max_text_len = samples.iter().map(|(s, _)| s.len()).max().unwrap_or(0);
    if max_text_len == 0 || max_text_len > frame_len {
        return None;
    }

    // Try candidate widths starting from max_text_len up to max_text_len + 4 (for zero-padded buffers).
    let max_width = (max_text_len + 4).min(frame_len).min(64);
    for width in max_text_len..=max_width {
        for start in 0..=frame_len.saturating_sub(width) {
            if (start..start + width).any(|c| claimed.contains(&c)) {
                continue;
            }
            if !(start..start + width).any(|c| var_set.contains(&c)) {
                continue;
            }
            let exact = samples.iter().all(|(text, pkt)| {
                let slice = &pkt[start..start + width];
                let mut expected = vec![0u8; width];
                let b = text.as_bytes();
                let copy_n = b.len().min(width);
                expected[..copy_n].copy_from_slice(&b[..copy_n]);
                slice == expected.as_slice()
            });
            if exact {
                return Some(InferredField {
                    spec: FieldSpec {
                        name: slugify(action_id),
                        label: title_case(action_id),
                        offset: start,
                        kind: FieldKind::AsciiString { len: width },
                        raw_min: None,
                        raw_max: None,
                        ui_min: None,
                        ui_max: None,
                        unit: None,
                        scale: None,
                        value_offset: None,
                        default_value: Some(FieldValue::Text(samples[0].0.to_string())),
                    },
                    confidence: Confidence::High,
                    r_squared: Some(1.0),
                    rationale: format!(
                        "Exact {width}-byte ASCII string match at bytes[{start}..={}]",
                        start + width - 1
                    ),
                });
            }
        }
    }
    None
}

fn infer_slider_field(
    action_id: &str,
    samples: &[(f64, &[u8])],
    frame_len: usize,
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
) -> Option<InferredField> {
    let xs: Vec<f64> = samples.iter().map(|(v, _)| *v).collect();
    let ui_min = xs.iter().copied().fold(f64::INFINITY, f64::min);
    let ui_max = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if (ui_max - ui_min).abs() < f64::EPSILON {
        return None;
    }

    // Evaluate 4-byte IEEE-754 Float32 spans (Little & Big Endian) first for exact floating-point fields.
    let var_set: HashSet<usize> = variable_cols.iter().copied().collect();
    if frame_len >= 4 {
        for col in 0..=frame_len - 4 {
            if (col..col + 4).any(|c| claimed.contains(&c)) {
                continue;
            }
            if !(col..col + 4).any(|c| var_set.contains(&c)) {
                continue;
            }
            for endian in [Endianness::Little, Endianness::Big] {
                let exact_f32 = samples.iter().all(|(target, pkt)| {
                    let arr = [pkt[col], pkt[col + 1], pkt[col + 2], pkt[col + 3]];
                    let val = match endian {
                        Endianness::Little => f32::from_le_bytes(arr),
                        Endianness::Big => f32::from_be_bytes(arr),
                    };
                    if !val.is_finite() {
                        return false;
                    }
                    let tol = 1e-3 * target.abs().max(1.0);
                    (f64::from(val) - *target).abs() <= tol
                });
                if exact_f32 {
                    return Some(InferredField {
                        spec: FieldSpec {
                            name: slugify(action_id),
                            label: title_case(action_id),
                            offset: col,
                            kind: FieldKind::Float32 { endian },
                            raw_min: None,
                            raw_max: None,
                            ui_min: Some(ui_min),
                            ui_max: Some(ui_max),
                            unit: None,
                            scale: None,
                            value_offset: None,
                            default_value: Some(FieldValue::Float(xs[0])),
                        },
                        confidence: Confidence::High,
                        r_squared: Some(1.0),
                        rationale: format!(
                            "Exact IEEE-754 Float32 ({endian:?}) match at bytes[{col}..={}] ({ui_min}..={ui_max})",
                            col + 3
                        ),
                    });
                }
            }
        }
    }

    // Evaluate 1-byte variable columns.
    let mut best_u8: Option<(usize, f64, i64, i64, f64)> = None;
    for &col in variable_cols {
        if claimed.contains(&col) {
            continue;
        }
        let ys: Vec<f64> = samples.iter().map(|(_, p)| f64::from(p[col])).collect();
        if let Some((r2, slope, _)) = linear_fit(&xs, &ys)
            && slope > 0.0
            && r2 >= 0.985
        {
            let raw_min = ys.iter().copied().fold(f64::INFINITY, f64::min).round() as i64;
            let raw_max = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max).round() as i64;
            if best_u8.as_ref().is_none_or(|b| r2 > b.1) {
                best_u8 = Some((col, r2, raw_min, raw_max, slope));
            }
        }
    }

    // Evaluate 2-byte adjacent pairs (both Big-Endian and Little-Endian).
    let mut best_u16: Option<(usize, Endianness, f64, i64, i64, f64)> = None;
    for col in 0..frame_len.saturating_sub(1) {
        if claimed.contains(&col) || claimed.contains(&(col + 1)) {
            continue;
        }
        if !var_set.contains(&col) && !var_set.contains(&(col + 1)) {
            continue;
        }
        // Require BOTH bytes to be non-constant or high byte non-zero so we don't wrap a u8 with a neighboring 0x00 byte.
        let both_vary = var_set.contains(&col) && var_set.contains(&(col + 1));
        for endian in [Endianness::Big, Endianness::Little] {
            let ys: Vec<f64> = samples
                .iter()
                .map(|(_, p)| {
                    let v = match endian {
                        Endianness::Big => u16::from_be_bytes([p[col], p[col + 1]]),
                        Endianness::Little => u16::from_le_bytes([p[col], p[col + 1]]),
                    };
                    f64::from(v)
                })
                .collect();
            let raw_max = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max).round() as i64;
            let raw_min = ys.iter().copied().fold(f64::INFINITY, f64::min).round() as i64;
            if raw_max <= 255 && !both_vary {
                continue;
            }
            if let Some((r2, slope, _)) = linear_fit(&xs, &ys)
                && slope > 0.0
                && r2 >= 0.99
                && best_u16.as_ref().is_none_or(|b| r2 > b.2)
            {
                best_u16 = Some((col, endian, r2, raw_min, raw_max, slope));
            }
        }
    }

    // Prefer u16 only when it strictly outperforms u8 (or when u8 cannot represent the range).
    if let Some((col, endian, r2, raw_min, raw_max, _)) = best_u16 {
        let u8_sufficient = best_u8
            .as_ref()
            .is_some_and(|u8b| u8b.1 >= 0.995 && u8b.1 + 1e-4 >= r2 && ui_max <= 255.0);
        if !u8_sufficient {
            let needs_scaling =
                (ui_min - raw_min as f64).abs() > 0.5 || (ui_max - raw_max as f64).abs() > 0.5;
            return Some(InferredField {
                spec: FieldSpec {
                    name: slugify(action_id),
                    label: title_case(action_id),
                    offset: col,
                    kind: FieldKind::UInt { bytes: 2, endian },
                    raw_min: Some(raw_min),
                    raw_max: Some(raw_max),
                    ui_min: needs_scaling.then_some(ui_min),
                    ui_max: needs_scaling.then_some(ui_max),
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Float(xs[0])),
                },
                confidence: if samples.len() >= 3 && r2 >= 0.998 {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
                r_squared: Some(r2),
                rationale: format!(
                    "16-bit {:?} integer at bytes[{col}..={}] (raw {raw_min}..={raw_max}, R²={r2:.4})",
                    endian,
                    col + 1
                ),
            });
        }
    }

    let (col, r2, raw_min, raw_max, _) = best_u8?;
    let needs_scaling =
        (ui_min - raw_min as f64).abs() > 0.5 || (ui_max - raw_max as f64).abs() > 0.5;
    Some(InferredField {
        spec: FieldSpec {
            name: slugify(action_id),
            label: title_case(action_id),
            offset: col,
            kind: FieldKind::UInt {
                bytes: 1,
                endian: Endianness::Big,
            },
            raw_min: Some(raw_min),
            raw_max: Some(raw_max),
            ui_min: needs_scaling.then_some(ui_min),
            ui_max: needs_scaling.then_some(ui_max),
            unit: None,
            scale: None,
            value_offset: None,
            default_value: Some(FieldValue::Float(xs[0])),
        },
        confidence: if samples.len() >= 3 && r2 >= 0.995 {
            Confidence::High
        } else {
            Confidence::Medium
        },
        r_squared: Some(r2),
        rationale: format!(
            "8-bit numeric field at byte[{col}] (ui {ui_min}..={ui_max} -> raw {raw_min}..={raw_max}, R²={r2:.4})"
        ),
    })
}

fn infer_enum_field(
    action_id: &str,
    samples: &[(&str, &[u8])],
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
) -> Option<InferredField> {
    let distinct_labels: HashSet<&str> = samples.iter().map(|(l, _)| *l).collect();
    if distinct_labels.len() < 2 {
        return None;
    }

    for &col in variable_cols {
        if claimed.contains(&col) {
            continue;
        }
        let mut label_to_byte: BTreeMap<String, u8> = BTreeMap::new();
        let mut byte_to_label: HashMap<u8, &str> = HashMap::new();
        let mut consistent = true;

        for (label, pkt) in samples {
            let b = pkt[col];
            if let Some(&prev) = label_to_byte.get(*label) {
                if prev != b {
                    consistent = false;
                    break;
                }
            } else {
                label_to_byte.insert((*label).to_string(), b);
            }
            if let Some(&prev_lbl) = byte_to_label.get(&b) {
                if prev_lbl != *label {
                    consistent = false;
                    break;
                }
            } else {
                byte_to_label.insert(b, *label);
            }
        }

        if consistent && label_to_byte.len() == distinct_labels.len() {
            let default_variant = samples[0].0.to_string();
            return Some(InferredField {
                spec: FieldSpec {
                    name: slugify(action_id),
                    label: title_case(action_id),
                    offset: col,
                    kind: FieldKind::Enum {
                        variants: label_to_byte,
                    },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Enum(default_variant)),
                },
                confidence: Confidence::High,
                r_squared: Some(1.0),
                rationale: format!(
                    "1-to-1 discrete enum mapping at byte[{col}] ({} variants)",
                    distinct_labels.len()
                ),
            });
        }
    }
    None
}

fn find_toggle_column(
    samples: &[(bool, &[u8])],
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
) -> Option<(usize, u8, u8, u8)> {
    let false_pkts: Vec<&[u8]> = samples
        .iter()
        .filter(|(b, _)| !*b)
        .map(|(_, p)| *p)
        .collect();
    let true_pkts: Vec<&[u8]> = samples
        .iter()
        .filter(|(b, _)| *b)
        .map(|(_, p)| *p)
        .collect();
    if false_pkts.is_empty() || true_pkts.is_empty() {
        return None;
    }

    for &col in variable_cols {
        if claimed.contains(&col) {
            continue;
        }
        // Check if every false/true pair differs consistently at this byte.
        let false_vals: HashSet<u8> = false_pkts.iter().map(|p| p[col]).collect();
        let true_vals: HashSet<u8> = true_pkts.iter().map(|p| p[col]).collect();

        if false_vals.len() == 1 && true_vals.len() == 1 {
            let fv = *false_vals.iter().next()?;
            let tv = *true_vals.iter().next()?;
            if fv != tv {
                return Some((col, fv, tv, fv ^ tv));
            }
        }

        // Also handle shared bitfield bytes where OTHER bits changed across unrelated steps:
        // look for a bit `k` that is ALWAYS 0 in false_pkts and ALWAYS 1 in true_pkts.
        for bit in 0u8..8 {
            let mask = 1u8 << bit;
            let all_zero = false_pkts.iter().all(|p| (p[col] & mask) == 0);
            let all_one = true_pkts.iter().all(|p| (p[col] & mask) != 0);
            if all_zero && all_one {
                return Some((col, 0, mask, mask));
            }
        }
    }
    None
}

/// Computes ordinary least squares `y = slope * x + intercept` and returns `(R^2, slope, intercept)`.
#[must_use]
pub fn linear_fit(xs: &[f64], ys: &[f64]) -> Option<(f64, f64, f64)> {
    if xs.len() != ys.len() || xs.len() < 2 {
        return None;
    }
    let n = xs.len() as f64;
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = ys.iter().sum::<f64>() / n;

    let mut sxx = 0.0;
    let mut syy = 0.0;
    let mut sxy = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = x - mean_x;
        let dy = y - mean_y;
        sxx += dx * dx;
        syy += dy * dy;
        sxy += dx * dy;
    }

    if sxx.abs() < 1e-12 || syy.abs() < 1e-12 {
        return None;
    }

    let slope = sxy / sxx;
    let intercept = mean_y - slope * mean_x;
    let r = sxy / (sxx * syy).sqrt();
    let r2 = (r * r).clamp(0.0, 1.0);
    Some((r2, slope, intercept))
}

fn decode_initial_slider_value(spec: &FieldSpec, payload: &[u8]) -> FieldValue {
    if let FieldKind::Float32 { endian } = spec.kind {
        let arr = [
            payload.get(spec.offset).copied().unwrap_or(0),
            payload.get(spec.offset + 1).copied().unwrap_or(0),
            payload.get(spec.offset + 2).copied().unwrap_or(0),
            payload.get(spec.offset + 3).copied().unwrap_or(0),
        ];
        let v = match endian {
            Endianness::Little => f32::from_le_bytes(arr),
            Endianness::Big => f32::from_be_bytes(arr),
        };
        return FieldValue::Float(if v.is_finite() { f64::from(v) } else { 0.0 });
    }

    let raw = match spec.kind {
        FieldKind::UInt { bytes: 2, endian } => {
            let b0 = payload.get(spec.offset).copied().unwrap_or(0);
            let b1 = payload.get(spec.offset + 1).copied().unwrap_or(0);
            let v = match endian {
                Endianness::Big => u16::from_be_bytes([b0, b1]),
                Endianness::Little => u16::from_le_bytes([b0, b1]),
            };
            i64::from(v)
        }
        _ => i64::from(payload.get(spec.offset).copied().unwrap_or(0)),
    };

    if let (Some(ui_min), Some(ui_max), Some(raw_min), Some(raw_max)) =
        (spec.ui_min, spec.ui_max, spec.raw_min, spec.raw_max)
        && raw_max != raw_min
    {
        let ratio = (raw - raw_min) as f64 / (raw_max - raw_min) as f64;
        return FieldValue::Float(ui_min + ratio * (ui_max - ui_min));
    }

    FieldValue::Float(raw as f64)
}
