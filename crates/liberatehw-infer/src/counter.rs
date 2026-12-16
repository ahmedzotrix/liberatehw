use std::collections::HashSet;

use liberatehw_capture::CapturedPacket;

/// Detects byte offsets acting as wrapping monotonic 8-bit sequence counters (`+1 mod 256`).
#[must_use]
pub fn detect_sequence_counters(
    packets: &[&CapturedPacket],
    frame_len: usize,
    excluded_cols: &HashSet<usize>,
) -> Vec<usize> {
    if packets.len() < 4 {
        return Vec::new();
    }

    let mut ordered: Vec<&CapturedPacket> = packets.to_vec();
    ordered.sort_by_key(|p| p.seq);

    let mut counters = Vec::new();
    for col in 0..frame_len {
        if excluded_cols.contains(&col) {
            continue;
        }

        // Verify the column is not constant and increments by +1 (mod 256) between consecutive packets.
        let mut step_matches = 0usize;
        let mut total_steps = 0usize;
        let mut unique = HashSet::new();

        for window in ordered.windows(2) {
            let a = window[0].payload[col];
            let b = window[1].payload[col];
            unique.insert(a);
            unique.insert(b);
            total_steps += 1;
            if b == a.wrapping_add(1) {
                step_matches += 1;
            }
        }

        if total_steps >= 3 && unique.len() >= 4 && step_matches * 10 >= total_steps * 9 {
            counters.push(col);
        }
    }

    counters
}
