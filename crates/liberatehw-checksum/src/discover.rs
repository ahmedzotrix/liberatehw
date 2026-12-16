use std::collections::{HashMap, HashSet};

use crate::algorithms::{
    ChecksumAlgorithm, Crc8Params, Crc16Params, Endianness, compute, compute_crc8, compute_crc16,
};
use crate::solver::{ChecksumCandidate, ChecksumPlacement, Confidence, SolverOptions};

/// Maximum frame size eligible for brute-force GF(2) custom CRC discovery (anti-CPU-DoS).
const MAX_DISCOVER_PACKET_BYTES: usize = 512;
/// Hard byte-operation ceiling across the entire custom CRC discovery search.
const MAX_DISCOVER_BYTE_OPS: usize = 8_000_000;

/// Algebraic GF(2) discovery for non-catalog custom CRC-8 and CRC-16 polynomials.
///
/// Exploits CRC affinity over GF(2): for any two equal-length inputs `M0, M1`,
/// `CRC(M0) ^ CRC(M1) == CRC_linear(M0 ^ M1, init=0, xor_out=0)` regardless of
/// `init` or `xor_out`. Requires at least 4 distinct packets to eliminate false positives.
#[must_use]
pub fn discover_custom_crc(packets: &[&[u8]], options: &SolverOptions) -> Vec<ChecksumCandidate> {
    let distinct_set: HashSet<&[u8]> = packets.iter().copied().collect();
    let distinct_packets = distinct_set.len();
    if distinct_packets < 4 {
        return Vec::new();
    }

    let min_len = packets.iter().map(|p| p.len()).min().unwrap_or(0);
    let max_len = packets.iter().map(|p| p.len()).max().unwrap_or(0);
    if min_len < 4 || max_len > MAX_DISCOVER_PACKET_BYTES {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut byte_ops = 0usize;

    // Try 16-bit custom CRC first (exponentially lower collision probability than 8-bit).
    discover_crc16_candidates(
        packets,
        &distinct_set,
        distinct_packets,
        min_len,
        options,
        &mut byte_ops,
        &mut out,
    );
    if !out.is_empty() || byte_ops >= MAX_DISCOVER_BYTE_OPS {
        return out;
    }

    // Fallback to 8-bit custom CRC discovery.
    discover_crc8_candidates(
        packets,
        &distinct_set,
        distinct_packets,
        min_len,
        options,
        &mut byte_ops,
        &mut out,
    );
    out
}

fn strip_leading_zeros(slice: &[u8]) -> &[u8] {
    let first_nz = slice.iter().position(|&b| b != 0).unwrap_or(slice.len());
    &slice[first_nz..]
}

type SlicePair<'a> = (&'a [u8], &'a [u8]);

fn pick_equal_len_pair<'a>(slices: &'a [SlicePair<'a>]) -> Option<(SlicePair<'a>, SlicePair<'a>)> {
    let mut by_len: HashMap<usize, Vec<SlicePair<'a>>> = HashMap::new();
    for &(data, chk) in slices {
        by_len.entry(data.len()).or_default().push((data, chk));
    }
    let best_bucket = by_len.into_values().max_by_key(Vec::len)?;
    let first = *best_bucket.first()?;
    let second = best_bucket.iter().copied().find(|&(d, _)| d != first.0)?;
    Some((first, second))
}

fn trailing_constant(packets: &[&[u8]], trailer_bytes: usize) -> bool {
    if trailer_bytes == 0 {
        return true;
    }
    let Some(first) = packets.first() else {
        return false;
    };
    if first.len() < trailer_bytes {
        return false;
    }
    let expected = &first[first.len() - trailer_bytes..];
    packets
        .iter()
        .all(|p| p.len() >= trailer_bytes && &p[p.len() - trailer_bytes..] == expected)
}

fn discover_crc16_candidates(
    packets: &[&[u8]],
    distinct_set: &HashSet<&[u8]>,
    distinct_packets: usize,
    min_len: usize,
    options: &SolverOptions,
    byte_ops: &mut usize,
    out: &mut Vec<ChecksumCandidate>,
) {
    let field_len = 2usize;
    for trailer_bytes in 0..=options.max_trailer_bytes.min(4) {
        if *byte_ops >= MAX_DISCOVER_BYTE_OPS {
            return;
        }
        if !trailing_constant(packets, trailer_bytes) {
            continue;
        }
        let Some(suffix) = field_len.checked_add(trailer_bytes) else {
            continue;
        };
        let Some(min_req) = suffix.checked_add(1) else {
            continue;
        };
        if min_len <= min_req {
            continue;
        }
        let max_skip = options.max_header_skip.min(min_len - min_req);
        for range_start in 0..=max_skip {
            for endian in [Endianness::Little, Endianness::Big] {
                if *byte_ops >= MAX_DISCOVER_BYTE_OPS {
                    return;
                }
                let placement = ChecksumPlacement {
                    range_start,
                    trailer_bytes,
                    field_len,
                    endian,
                };
                let slices: Vec<(&[u8], &[u8])> = distinct_set
                    .iter()
                    .filter_map(|p| placement.slice_packet(p))
                    .collect();
                if slices.len() < 4 {
                    continue;
                }
                let distinct_chks: HashSet<&[u8]> = slices.iter().map(|(_, c)| *c).collect();
                if distinct_chks.len() < 2 {
                    continue;
                }

                let Some(((m0, c0_b), (m1, c1_b))) = pick_equal_len_pair(&slices) else {
                    continue;
                };
                let c0 = decode_u16(c0_b, endian);
                let c1 = decode_u16(c1_b, endian);
                let delta_chk = c0 ^ c1;
                let delta_full: Vec<u8> = m0.iter().zip(m1.iter()).map(|(a, b)| a ^ b).collect();
                let delta_msg = strip_leading_zeros(&delta_full);
                if delta_msg.is_empty() {
                    continue;
                }

                for reflected in [false, true] {
                    // All irreducible / valid CRC polynomials have LSB = 1 (odd).
                    for poly in (1u16..=u16::MAX).step_by(2) {
                        *byte_ops = byte_ops.saturating_add(delta_msg.len());
                        if *byte_ops >= MAX_DISCOVER_BYTE_OPS {
                            return;
                        }
                        let lin_params = Crc16Params {
                            name: String::new(),
                            poly,
                            init: 0,
                            ref_in: reflected,
                            ref_out: reflected,
                            xor_out: 0,
                        };
                        if compute_crc16(&lin_params, delta_msg) != delta_chk {
                            continue;
                        }

                        // Polynomial matches GF(2) differential! Solve init & xor_out algebraically.
                        for init in [0x0000_u16, 0xFFFF_u16, 0x1D0F_u16] {
                            let probe = Crc16Params {
                                name: String::new(),
                                poly,
                                init,
                                ref_in: reflected,
                                ref_out: reflected,
                                xor_out: 0,
                            };
                            let raw0 = compute_crc16(&probe, m0);
                            let xor_out = raw0 ^ c0;
                            let candidate_params = Crc16Params {
                                name: format!(
                                    "CRC-16/CUSTOM-0x{poly:04X}{}",
                                    if reflected { "-REF" } else { "" }
                                ),
                                poly,
                                init,
                                ref_in: reflected,
                                ref_out: reflected,
                                xor_out,
                            };
                            let algo = ChecksumAlgorithm::Crc16(candidate_params);

                            let mut matched = 0usize;
                            let mut total = 0usize;
                            let mut all_ok = true;
                            for &pkt in packets {
                                if let Some((d, f)) = placement.slice_packet(pkt) {
                                    total += 1;
                                    if compute(&algo, d, endian).as_slice() == f {
                                        matched += 1;
                                    } else {
                                        all_ok = false;
                                        break;
                                    }
                                }
                            }
                            if all_ok && total >= 4 {
                                out.push(ChecksumCandidate {
                                    algorithm: algo,
                                    placement: placement.clone(),
                                    matched_packets: matched,
                                    total_packets: total,
                                    distinct_packets,
                                    match_ratio: 1.0,
                                    confidence: Confidence::High,
                                });
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn discover_crc8_candidates(
    packets: &[&[u8]],
    distinct_set: &HashSet<&[u8]>,
    distinct_packets: usize,
    min_len: usize,
    options: &SolverOptions,
    byte_ops: &mut usize,
    out: &mut Vec<ChecksumCandidate>,
) {
    let field_len = 1usize;
    let endian = Endianness::Big;
    for trailer_bytes in 0..=options.max_trailer_bytes.min(4) {
        if *byte_ops >= MAX_DISCOVER_BYTE_OPS {
            return;
        }
        if !trailing_constant(packets, trailer_bytes) {
            continue;
        }
        let Some(suffix) = field_len.checked_add(trailer_bytes) else {
            continue;
        };
        let Some(min_req) = suffix.checked_add(1) else {
            continue;
        };
        if min_len <= min_req {
            continue;
        }
        let max_skip = options.max_header_skip.min(min_len - min_req);
        for range_start in 0..=max_skip {
            let placement = ChecksumPlacement {
                range_start,
                trailer_bytes,
                field_len,
                endian,
            };
            let slices: Vec<(&[u8], &[u8])> = distinct_set
                .iter()
                .filter_map(|p| placement.slice_packet(p))
                .collect();
            if slices.len() < 4 {
                continue;
            }
            let distinct_chks: HashSet<u8> = slices.iter().map(|(_, c)| c[0]).collect();
            if distinct_chks.len() < 3 {
                continue;
            }

            let Some(((m0, c0_b), (m1, c1_b))) = pick_equal_len_pair(&slices) else {
                continue;
            };
            let c0 = c0_b[0];
            let delta_chk = c0 ^ c1_b[0];
            let delta_full: Vec<u8> = m0.iter().zip(m1.iter()).map(|(a, b)| a ^ b).collect();
            let delta_msg = strip_leading_zeros(&delta_full);
            if delta_msg.is_empty() {
                continue;
            }

            for reflected in [false, true] {
                for poly in (1u8..=u8::MAX).step_by(2) {
                    *byte_ops = byte_ops.saturating_add(delta_msg.len());
                    if *byte_ops >= MAX_DISCOVER_BYTE_OPS {
                        return;
                    }
                    let lin_params = Crc8Params {
                        name: String::new(),
                        poly,
                        init: 0,
                        ref_in: reflected,
                        ref_out: reflected,
                        xor_out: 0,
                    };
                    if compute_crc8(&lin_params, delta_msg) != delta_chk {
                        continue;
                    }

                    for init in [0x00_u8, 0xFF_u8] {
                        let probe = Crc8Params {
                            name: String::new(),
                            poly,
                            init,
                            ref_in: reflected,
                            ref_out: reflected,
                            xor_out: 0,
                        };
                        let xor_out = compute_crc8(&probe, m0) ^ c0;
                        let candidate_params = Crc8Params {
                            name: format!(
                                "CRC-8/CUSTOM-0x{poly:02X}{}",
                                if reflected { "-REF" } else { "" }
                            ),
                            poly,
                            init,
                            ref_in: reflected,
                            ref_out: reflected,
                            xor_out,
                        };
                        let algo = ChecksumAlgorithm::Crc8(candidate_params);

                        let mut matched = 0usize;
                        let mut total = 0usize;
                        let mut all_ok = true;
                        for &pkt in packets {
                            if let Some((d, f)) = placement.slice_packet(pkt) {
                                total += 1;
                                if compute(&algo, d, endian).as_slice() == f {
                                    matched += 1;
                                } else {
                                    all_ok = false;
                                    break;
                                }
                            }
                        }
                        if all_ok && total >= 4 {
                            let confidence = if distinct_packets >= 5 {
                                Confidence::High
                            } else {
                                Confidence::Medium
                            };
                            out.push(ChecksumCandidate {
                                algorithm: algo,
                                placement: placement.clone(),
                                matched_packets: matched,
                                total_packets: total,
                                distinct_packets,
                                match_ratio: 1.0,
                                confidence,
                            });
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn decode_u16(slice: &[u8], endian: Endianness) -> u16 {
    let arr = [slice[0], slice[1]];
    match endian {
        Endianness::Big => u16::from_be_bytes(arr),
        Endianness::Little => u16::from_le_bytes(arr),
    }
}
