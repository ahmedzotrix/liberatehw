use std::collections::HashSet;

/// Inferred length-prefix byte metadata discovered across variable-length packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedLengthField {
    pub offset: usize,
    pub overhead_offset: i32,
}

/// Detects a leading 1-byte length-prefix field across variable-length frames on an endpoint.
///
/// Looks for a column `col` in `0..min(4, min_len)` and an integer `overhead_offset` in `-4..=0`
/// such that `pkt[col] == (pkt.len() as i32 + overhead_offset) as u8` holds for 100% of packets
/// across at least 2 distinct frame lengths.
#[must_use]
pub fn detect_length_field(payloads: &[&[u8]]) -> Option<DetectedLengthField> {
    if payloads.len() < 4 {
        return None;
    }

    let lengths: HashSet<usize> = payloads.iter().map(|p| p.len()).collect();
    if lengths.len() < 2 {
        // Need at least 2 distinct packet lengths to distinguish a length byte from a constant header.
        return None;
    }

    let min_len = payloads.iter().map(|p| p.len()).min().unwrap_or(0);
    let search_cols = min_len.min(4);

    for col in 0..search_cols {
        for overhead_offset in -4..=0_i32 {
            let all_match = payloads.iter().all(|pkt| {
                let expected = pkt.len() as i32 + overhead_offset;
                (0..=255).contains(&expected) && i32::from(pkt[col]) == expected
            });
            if all_match {
                return Some(DetectedLengthField {
                    offset: col,
                    overhead_offset,
                });
            }
        }
    }

    None
}
