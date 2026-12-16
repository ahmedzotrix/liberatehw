use std::collections::{BTreeMap, HashSet};

use liberatehw_capture::{ActionValue, CapturedPacket};
use liberatehw_checksum::{Endianness, solve_checksum};
use liberatehw_spec::{FieldKind, FieldSpec, FrameChecksumSpec, TelemetrySpec};

use crate::cluster::{slugify, title_case};
use crate::correlate::linear_fit;
use crate::handshake::format_hex_spaced;

/// Infers device-to-host [`TelemetrySpec`] definitions from labeled RX notification packets.
#[must_use]
pub fn infer_telemetry_specs(rx_packets: &[&CapturedPacket]) -> Vec<TelemetrySpec> {
    let labeled_rx: Vec<&CapturedPacket> = rx_packets
        .iter()
        .copied()
        .filter(|p| {
            !p.payload.is_empty()
                && matches!(
                    p.action.as_ref().map(|a| &a.value),
                    Some(ActionValue::Telemetry(_))
                )
        })
        .collect();

    if labeled_rx.len() < 2 {
        return Vec::new();
    }

    let mut by_ep_len: BTreeMap<(String, usize), Vec<&CapturedPacket>> = BTreeMap::new();
    for pkt in labeled_rx {
        by_ep_len
            .entry((pkt.endpoint.clone(), pkt.payload.len()))
            .or_default()
            .push(pkt);
    }

    let mut specs = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    for (idx, ((endpoint, frame_len), pkts)) in by_ep_len.into_iter().enumerate() {
        let payloads: Vec<&[u8]> = pkts.iter().map(|p| p.payload.as_slice()).collect();
        let checksum_candidate = solve_checksum(&payloads).into_iter().next();

        let mut excluded = HashSet::new();
        let checksum = checksum_candidate.map(|c| {
            let chk_start = frame_len - (c.placement.field_len + c.placement.trailer_bytes);
            for b in chk_start..chk_start + c.placement.field_len {
                excluded.insert(b);
            }
            FrameChecksumSpec {
                algorithm: c.algorithm,
                placement: c.placement,
            }
        });

        // Compute constant prefix for telemetry matching.
        let mut prefix = Vec::new();
        for col in 0..frame_len.min(4) {
            if excluded.contains(&col) {
                break;
            }
            let first = pkts[0].payload[col];
            if pkts.iter().all(|p| p.payload[col] == first) {
                prefix.push(first);
                excluded.insert(col);
            } else {
                break;
            }
        }

        let variable_cols: Vec<usize> = (0..frame_len)
            .filter(|col| {
                !excluded.contains(col) && {
                    let uniq: HashSet<u8> = pkts.iter().map(|p| p.payload[*col]).collect();
                    uniq.len() > 1
                }
            })
            .collect();

        // Collect all telemetry metric keys across packets.
        let mut metric_keys: Vec<String> = pkts
            .iter()
            .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                Some(ActionValue::Telemetry(map)) => Some(map.keys().cloned().collect::<Vec<_>>()),
                _ => None,
            })
            .flatten()
            .collect();
        metric_keys.sort();
        metric_keys.dedup();

        let mut claimed = excluded;
        let mut claimed_bits: HashSet<(usize, u8)> = HashSet::new();
        let mut fields = Vec::new();

        for key in metric_keys {
            let samples: Vec<(f64, &[u8])> = pkts
                .iter()
                .filter_map(|p| match p.action.as_ref().map(|a| &a.value) {
                    Some(ActionValue::Telemetry(map)) => {
                        map.get(&key).map(|&v| (v, p.payload.as_slice()))
                    }
                    _ => None,
                })
                .collect();

            if samples.len() < 2 {
                continue;
            }

            if let Some(field) = infer_telemetry_metric(
                &key,
                &samples,
                frame_len,
                &variable_cols,
                &claimed,
                &claimed_bits,
            ) {
                match field.kind {
                    FieldKind::BitFlag { bit } => {
                        claimed_bits.insert((field.offset, bit));
                    }
                    _ => {
                        for b in field.offset..field.offset + field.kind.byte_len() {
                            claimed.insert(b);
                        }
                    }
                }
                fields.push(field);
            }
        }

        let base_id = pkts
            .first()
            .and_then(|p| p.action.as_ref().map(|a| slugify(&a.action_id)))
            .unwrap_or_else(|| format!("telemetry_{}", idx + 1));
        let id = if used_ids.insert(base_id.clone()) {
            base_id
        } else {
            let mut n = 2usize;
            loop {
                let cand = format!("{base_id}_{n}");
                if used_ids.insert(cand.clone()) {
                    break cand;
                }
                n += 1;
            }
        };

        specs.push(TelemetrySpec {
            id: id.clone(),
            name: title_case(&id),
            endpoint,
            min_len: frame_len,
            match_prefix_hex: format_hex_spaced(&prefix),
            fields,
            checksum,
        });
    }

    specs
}

fn infer_telemetry_metric(
    key: &str,
    samples: &[(f64, &[u8])],
    frame_len: usize,
    variable_cols: &[usize],
    claimed: &HashSet<usize>,
    claimed_bits: &HashSet<(usize, u8)>,
) -> Option<FieldSpec> {
    let ys: Vec<f64> = samples.iter().map(|(v, _)| *v).collect();
    let min_y = ys.iter().copied().fold(f64::INFINITY, f64::min);
    let max_y = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if (max_y - min_y).abs() < f64::EPSILON {
        return None;
    }

    // Check if binary 0.0 / 1.0 flag first (could be a BitFlag!).
    let is_binary = ys
        .iter()
        .all(|v| (*v - 0.0).abs() < 1e-6 || (*v - 1.0).abs() < 1e-6);
    if is_binary {
        for &col in variable_cols {
            if claimed.contains(&col) {
                continue;
            }
            for bit in 0u8..8 {
                if claimed_bits.contains(&(col, bit)) {
                    continue;
                }
                let mask = 1u8 << bit;
                let exact = samples.iter().all(|(v, pkt)| {
                    let set = (pkt[col] & mask) != 0;
                    set == (*v > 0.5)
                });
                if exact {
                    return Some(FieldSpec {
                        name: slugify(key),
                        label: title_case(key),
                        offset: col,
                        kind: FieldKind::BitFlag { bit },
                        raw_min: None,
                        raw_max: None,
                        ui_min: None,
                        ui_max: None,
                        unit: None,
                        scale: None,
                        value_offset: None,
                        default_value: None,
                    });
                }
            }
        }
    }

    let bit_bytes: HashSet<usize> = claimed_bits.iter().map(|(c, _)| *c).collect();
    let var_set: HashSet<usize> = variable_cols.iter().copied().collect();

    // Check 4-byte IEEE-754 Float32 spans (LE and BE) first for exact floating-point telemetry.
    if frame_len >= 4 {
        for col in 0..=frame_len - 4 {
            if (col..col + 4).any(|c| claimed.contains(&c) || bit_bytes.contains(&c)) {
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
                    val.is_finite()
                        && (f64::from(val) - *target).abs() <= 1e-3 * target.abs().max(1.0)
                });
                if exact_f32 {
                    return Some(FieldSpec {
                        name: slugify(key),
                        label: title_case(key),
                        offset: col,
                        kind: FieldKind::Float32 { endian },
                        raw_min: None,
                        raw_max: None,
                        ui_min: None,
                        ui_max: None,
                        unit: None,
                        scale: None,
                        value_offset: None,
                        default_value: None,
                    });
                }
            }
        }
    }

    // Check 1-byte unsigned linear match: ui = scale * raw + offset
    let mut best_u8: Option<(usize, f64, f64, f64)> = None;
    for &col in variable_cols {
        if claimed.contains(&col) || bit_bytes.contains(&col) {
            continue;
        }
        let xs: Vec<f64> = samples.iter().map(|(_, p)| f64::from(p[col])).collect();
        if let Some((r2, slope, intercept)) = linear_fit(&xs, &ys)
            && slope > 0.0
            && r2 >= 0.99
            && best_u8.as_ref().is_none_or(|b| r2 > b.1)
        {
            best_u8 = Some((col, r2, slope, intercept));
        }
    }

    // Check 2-byte adjacent pairs (LE and BE)
    let mut best_u16: Option<(usize, Endianness, f64, f64, f64)> = None;
    for col in 0..frame_len.saturating_sub(1) {
        if claimed.contains(&col)
            || claimed.contains(&(col + 1))
            || bit_bytes.contains(&col)
            || bit_bytes.contains(&(col + 1))
        {
            continue;
        }
        if !var_set.contains(&col) && !var_set.contains(&(col + 1)) {
            continue;
        }
        for endian in [Endianness::Little, Endianness::Big] {
            let xs: Vec<f64> = samples
                .iter()
                .map(|(_, p)| {
                    let v = match endian {
                        Endianness::Little => u16::from_le_bytes([p[col], p[col + 1]]),
                        Endianness::Big => u16::from_be_bytes([p[col], p[col + 1]]),
                    };
                    f64::from(v)
                })
                .collect();
            if let Some((r2, slope, intercept)) = linear_fit(&xs, &ys)
                && slope > 0.0
                && r2 >= 0.995
                && best_u16.as_ref().is_none_or(|b| r2 > b.2)
            {
                best_u16 = Some((col, endian, r2, slope, intercept));
            }
        }
    }

    if let Some((col, endian, r2, slope, intercept)) = best_u16 {
        let u8_equal_or_better = best_u8.as_ref().is_some_and(|b| b.1 >= r2);
        if !u8_equal_or_better {
            let clean_scale = round_clean_scale(slope);
            let clean_offset = if intercept.abs() < 1e-4 {
                None
            } else {
                Some((intercept * 1000.0).round() / 1000.0)
            };
            return Some(FieldSpec {
                name: slugify(key),
                label: title_case(key),
                offset: col,
                kind: FieldKind::UInt { bytes: 2, endian },
                raw_min: None,
                raw_max: None,
                ui_min: None,
                ui_max: None,
                unit: None,
                scale: Some(clean_scale),
                value_offset: clean_offset,
                default_value: None,
            });
        }
    }

    let (col, _, slope, intercept) = best_u8?;
    let clean_scale = round_clean_scale(slope);
    let clean_offset = if intercept.abs() < 1e-4 {
        None
    } else {
        Some((intercept * 1000.0).round() / 1000.0)
    };

    Some(FieldSpec {
        name: slugify(key),
        label: title_case(key),
        offset: col,
        kind: FieldKind::UInt {
            bytes: 1,
            endian: Endianness::Big,
        },
        raw_min: None,
        raw_max: None,
        ui_min: None,
        ui_max: None,
        unit: None,
        scale: if (clean_scale - 1.0).abs() < 1e-6 {
            None
        } else {
            Some(clean_scale)
        },
        value_offset: clean_offset,
        default_value: None,
    })
}

fn round_clean_scale(val: f64) -> f64 {
    for candidate in [0.001, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 10.0, 100.0] {
        if (val - candidate).abs() < 1e-4 {
            return candidate;
        }
    }
    (val * 10_000.0).round() / 10_000.0
}
