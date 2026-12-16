use std::collections::{HashMap, HashSet};

use liberatehw_capture::{ActionValue, CapturedPacket};

/// Detects byte offsets acting as wrapping monotonic 8-bit sequence counters (`+1 mod 256`).
///
/// Guards against misclassifying sequential enum/slider payload bytes (e.g. modes `0, 1, 2, 3`):
/// when packets carry action labels, a byte column that maps 1-to-1 with a single Enum/Slider
/// action's variants is a payload field, NOT a sequence counter.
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

    let labeled_actions: HashSet<&str> = ordered
        .iter()
        .filter_map(|p| p.action.as_ref().map(|a| a.action_id.as_str()))
        .collect();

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

        if !(total_steps >= 3 && unique.len() >= 4 && step_matches * 10 >= total_steps * 9) {
            continue;
        }

        // If ALL packets belong to a single labeled Enum or Slider action and each byte value
        // maps 1-to-1 with a distinct action value (e.g. modes 0,1,2,3), treat it as payload!
        if labeled_actions.len() == 1 && is_bijective_with_single_action(&ordered, col) {
            continue;
        }

        counters.push(col);
    }

    counters
}

fn is_bijective_with_single_action(packets: &[&CapturedPacket], col: usize) -> bool {
    let mut val_to_byte: HashMap<String, u8> = HashMap::new();
    let mut byte_to_val: HashMap<u8, String> = HashMap::new();

    for pkt in packets {
        let Some(label) = &pkt.action else {
            return false;
        };
        let key = match &label.value {
            ActionValue::Enum(s) => format!("enum:{s}"),
            ActionValue::Slider(v) => format!("slider:{v:.4}"),
            _ => return false,
        };
        let b = pkt.payload[col];
        if let Some(&prev) = val_to_byte.get(&key)
            && prev != b
        {
            return false;
        }
        if let Some(prev_k) = byte_to_val.get(&b)
            && prev_k != &key
        {
            return false;
        }
        val_to_byte.insert(key.clone(), b);
        byte_to_val.insert(b, key);
    }

    val_to_byte.len() >= 2
}
