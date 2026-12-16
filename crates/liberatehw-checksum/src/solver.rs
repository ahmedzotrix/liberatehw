use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::algorithms::{ChecksumAlgorithm, Endianness, compute};
use crate::crc_catalog::all_standard_algorithms;

/// Confidence level assigned to an inferred checksum hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Exact position of a checksum field relative to a packet frame.
///
/// Supports both fixed-length and variable-length frames by measuring the
/// checksum field from the end of each packet (`trailer_bytes` after checksum).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChecksumPlacement {
    /// Start byte index (inclusive) of the data slice covered by the checksum.
    pub range_start: usize,
    /// Number of constant/delimiter trailer bytes AFTER the checksum field.
    pub trailer_bytes: usize,
    /// Width of the checksum field in bytes (1, 2, or 4).
    pub field_len: usize,
    /// Byte order for multi-byte checksums.
    pub endian: Endianness,
}

impl ChecksumPlacement {
    /// Resolves `(data_slice, checksum_slice)` for a concrete packet.
    #[must_use]
    pub fn slice_packet<'a>(&self, packet: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        let suffix = self.field_len.checked_add(self.trailer_bytes)?;
        if packet.len() <= suffix {
            return None;
        }
        let field_start = packet.len() - suffix;
        let field_end = field_start + self.field_len;
        if self.range_start >= field_start {
            return None;
        }
        Some((
            &packet[self.range_start..field_start],
            &packet[field_start..field_end],
        ))
    }
}

/// A verified checksum hypothesis discovered from captured packets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChecksumCandidate {
    pub algorithm: ChecksumAlgorithm,
    pub placement: ChecksumPlacement,
    pub matched_packets: usize,
    pub total_packets: usize,
    pub distinct_packets: usize,
    pub match_ratio: f64,
    pub confidence: Confidence,
}

/// Tuning parameters for the automatic checksum solver.
#[derive(Debug, Clone)]
pub struct SolverOptions {
    /// Maximum leading header bytes to try skipping when computing the checksum.
    pub max_header_skip: usize,
    /// Maximum trailing delimiter bytes after the checksum field to consider.
    pub max_trailer_bytes: usize,
    /// Minimum required match ratio across packets (default 1.0 = exact match).
    pub min_match_ratio: f64,
    /// Minimum distinct varying packets required for `Confidence::High`.
    pub min_distinct_for_high: usize,
}

impl Default for SolverOptions {
    fn default() -> Self {
        Self {
            max_header_skip: 4,
            max_trailer_bytes: 2,
            min_match_ratio: 1.0,
            min_distinct_for_high: 4,
        }
    }
}

/// Automatically infers candidate checksum algorithms and placements from a slice of packets.
#[must_use]
pub fn solve_checksum(packets: &[&[u8]]) -> Vec<ChecksumCandidate> {
    solve_checksum_with_options(packets, &SolverOptions::default())
}

/// Automatically infers candidate checksum algorithms with custom search options.
#[must_use]
pub fn solve_checksum_with_options(
    packets: &[&[u8]],
    options: &SolverOptions,
) -> Vec<ChecksumCandidate> {
    if packets.len() < 2 {
        return Vec::new();
    }

    let distinct_set: HashSet<&[u8]> = packets.iter().copied().collect();
    let distinct_packets = distinct_set.len();
    if distinct_packets < 2 {
        // All packets are byte-for-byte identical; impossible to distinguish
        // a real checksum from constant trailer bytes.
        return Vec::new();
    }

    let min_len = packets.iter().map(|p| p.len()).min().unwrap_or(0);
    if min_len < 3 {
        return Vec::new();
    }

    let algorithms = all_standard_algorithms();
    let mut candidates = Vec::new();

    for algo in &algorithms {
        let field_len = algo.byte_len();
        let endians: &[Endianness] = if field_len == 1 {
            &[Endianness::Big]
        } else {
            &[Endianness::Little, Endianness::Big]
        };

        for trailer_bytes in 0..=options.max_trailer_bytes {
            // If trailer_bytes > 0, verify the trailing delimiter bytes are actually constant
            // across packets; otherwise we'd falsely treat payload bytes as a "trailer".
            if trailer_bytes > 0 && !trailing_bytes_are_constant(packets, trailer_bytes) {
                continue;
            }

            let suffix = field_len + trailer_bytes;
            if min_len <= suffix + 1 {
                continue;
            }

            let max_skip = options.max_header_skip.min(min_len - suffix - 1);
            for range_start in 0..=max_skip {
                // Verify the target checksum field actually varies across distinct packets
                // (prevents matching a constant byte that happens to equal XOR/Sum of a zero-sum block).
                if !field_varies_across_packets(
                    &distinct_set,
                    range_start,
                    field_len,
                    trailer_bytes,
                ) {
                    continue;
                }

                for &endian in endians {
                    let placement = ChecksumPlacement {
                        range_start,
                        trailer_bytes,
                        field_len,
                        endian,
                    };

                    let mut matched = 0usize;
                    let mut valid_total = 0usize;
                    for &pkt in packets {
                        if let Some((data_slice, field_slice)) = placement.slice_packet(pkt) {
                            valid_total += 1;
                            if compute(algo, data_slice, endian).as_slice() == field_slice {
                                matched += 1;
                            }
                        }
                    }

                    if valid_total == 0 {
                        continue;
                    }

                    let ratio = matched as f64 / valid_total as f64;
                    if ratio + f64::EPSILON >= options.min_match_ratio {
                        let confidence = classify_confidence(
                            distinct_packets,
                            field_len,
                            ratio,
                            options.min_distinct_for_high,
                        );
                        candidates.push(ChecksumCandidate {
                            algorithm: algo.clone(),
                            placement,
                            matched_packets: matched,
                            total_packets: valid_total,
                            distinct_packets,
                            match_ratio: ratio,
                            confidence,
                        });
                    }
                }
            }
        }
    }

    // Fallback to algebraic GF(2) custom CRC-8/16 polynomial discovery if catalog found no exact match.
    if candidates.is_empty() && distinct_packets >= 4 {
        candidates = crate::discover::discover_custom_crc(packets, options);
    }

    // Deterministic ranking:
    // 1. Higher match ratio first
    // 2. Higher confidence first
    // 3. No fake trailer bytes preferred over trailer_bytes > 0
    // 4. Wider coverage (smaller range_start) preferred over narrower skip
    // 5. Larger field_len (16/32-bit CRC match is exponentially less likely by chance than 8-bit)
    // 6. Simpler canonical algorithm rank
    candidates.sort_by(|a, b| {
        b.match_ratio
            .total_cmp(&a.match_ratio)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.placement.trailer_bytes.cmp(&b.placement.trailer_bytes))
            .then_with(|| a.placement.range_start.cmp(&b.placement.range_start))
            .then_with(|| b.placement.field_len.cmp(&a.placement.field_len))
            .then_with(|| {
                a.algorithm
                    .simplicity_rank()
                    .cmp(&b.algorithm.simplicity_rank())
            })
            .then_with(|| a.algorithm.display_name().cmp(&b.algorithm.display_name()))
    });

    candidates
}

fn trailing_bytes_are_constant(packets: &[&[u8]], trailer_bytes: usize) -> bool {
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

fn field_varies_across_packets(
    distinct_packets: &HashSet<&[u8]>,
    range_start: usize,
    field_len: usize,
    trailer_bytes: usize,
) -> bool {
    let mut seen_fields: HashSet<&[u8]> = HashSet::new();
    let mut seen_inputs: HashSet<&[u8]> = HashSet::new();
    for &pkt in distinct_packets {
        let Some(suffix) = field_len.checked_add(trailer_bytes) else {
            return false;
        };
        if pkt.len() <= suffix {
            continue;
        }
        let field_start = pkt.len() - suffix;
        if range_start >= field_start {
            continue;
        }
        seen_inputs.insert(&pkt[range_start..field_start]);
        seen_fields.insert(&pkt[field_start..field_start + field_len]);
    }
    seen_inputs.len() >= 2 && seen_fields.len() >= 2
}

fn classify_confidence(
    distinct_packets: usize,
    field_len: usize,
    match_ratio: f64,
    min_distinct_for_high: usize,
) -> Confidence {
    if match_ratio < 0.999 {
        return Confidence::Low;
    }
    if distinct_packets < min_distinct_for_high {
        // Review Focus #2: guard against small-sample overfitting.
        return Confidence::Low;
    }
    if field_len >= 2 || distinct_packets > min_distinct_for_high {
        Confidence::High
    } else {
        Confidence::Medium
    }
}
