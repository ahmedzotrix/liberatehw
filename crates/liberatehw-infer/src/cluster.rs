use std::collections::{BTreeMap, HashSet};

use liberatehw_capture::{ActionValue, CapturedPacket};

/// A cluster of host-to-device packets belonging to the same logical command frame.
#[derive(Debug, Clone)]
pub struct PacketCluster<'a> {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub frame_len: usize,
    pub packets: Vec<&'a CapturedPacket>,
}

/// Partitions non-init TX packets into logical command clusters.
///
/// Automatically distinguishes between:
/// 1. Separate-opcode protocols (each action uses a distinct command byte / length), and
/// 2. Unified state-frame protocols (multiple actions share a single fixed header & frame).
#[must_use]
pub fn cluster_tx_packets<'a>(tx_packets: &[&'a CapturedPacket]) -> Vec<PacketCluster<'a>> {
    // Filter out init packets (handled by handshake extractor).
    let control_pkts: Vec<&'a CapturedPacket> = tx_packets
        .iter()
        .copied()
        .filter(|p| {
            !p.payload.is_empty()
                && !matches!(p.action.as_ref().map(|a| &a.value), Some(ActionValue::Init))
        })
        .collect();

    // Step 1: bucket by (endpoint, payload.len()).
    let mut buckets: BTreeMap<(String, usize), Vec<&'a CapturedPacket>> = BTreeMap::new();
    for pkt in control_pkts {
        buckets
            .entry((pkt.endpoint.clone(), pkt.payload.len()))
            .or_default()
            .push(pkt);
    }

    let mut clusters = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut auto_idx = 1usize;

    for ((endpoint, frame_len), pkts) in buckets {
        // Check whether labeled actions cleanly partition along a header discriminator byte.
        if let Some(disc_col) = find_opcode_discriminator_column(&pkts, frame_len) {
            let mut sub_groups: BTreeMap<u8, Vec<&'a CapturedPacket>> = BTreeMap::new();
            for pkt in pkts {
                sub_groups
                    .entry(pkt.payload[disc_col])
                    .or_default()
                    .push(pkt);
            }
            for (opcode, sub_pkts) in sub_groups {
                let (base_id, name) = derive_cluster_name(&sub_pkts, Some(opcode), auto_idx);
                let id = ensure_unique_id(base_id, &mut used_ids);
                auto_idx += 1;
                clusters.push(PacketCluster {
                    id,
                    name,
                    endpoint: endpoint.clone(),
                    frame_len,
                    packets: sub_pkts,
                });
            }
        } else {
            let (base_id, name) = derive_cluster_name(&pkts, None, auto_idx);
            let id = ensure_unique_id(base_id, &mut used_ids);
            auto_idx += 1;
            clusters.push(PacketCluster {
                id,
                name,
                endpoint,
                frame_len,
                packets: pkts,
            });
        }
    }

    clusters
}

fn ensure_unique_id(base: String, used: &mut HashSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

/// Finds a leading byte column `0..min(4, frame_len)` that is 100% constant within
/// every distinct `action_id` yet differs across distinct `action_id`s.
fn find_opcode_discriminator_column(pkts: &[&CapturedPacket], frame_len: usize) -> Option<usize> {
    let mut by_action: BTreeMap<&str, Vec<&CapturedPacket>> = BTreeMap::new();
    for pkt in pkts {
        if let Some(label) = &pkt.action {
            by_action
                .entry(label.action_id.as_str())
                .or_default()
                .push(pkt);
        }
    }

    if by_action.len() < 2 {
        return None;
    }

    let search_limit = frame_len.min(4);
    for col in 0..search_limit {
        let mut action_values: Vec<u8> = Vec::new();
        let mut all_actions_constant = true;

        for group in by_action.values() {
            let vals: HashSet<u8> = group.iter().map(|p| p.payload[col]).collect();
            if vals.len() != 1 {
                all_actions_constant = false;
                break;
            }
            if let Some(&only) = vals.iter().next() {
                action_values.push(only);
            }
        }

        if !all_actions_constant {
            continue;
        }

        let distinct_opcodes: HashSet<u8> = action_values.into_iter().collect();
        if distinct_opcodes.len() >= 2 {
            return Some(col);
        }
    }

    None
}

fn derive_cluster_name(
    pkts: &[&CapturedPacket],
    opcode: Option<u8>,
    index: usize,
) -> (String, String) {
    let mut actions: Vec<&str> = pkts
        .iter()
        .filter_map(|p| p.action.as_ref().map(|a| a.action_id.as_str()))
        .collect();
    actions.sort_unstable();
    actions.dedup();

    if actions.len() == 1 {
        let raw = actions[0];
        let slug = slugify(raw);
        let title = format!("Set {}", title_case(raw));
        return (format!("set_{slug}"), title);
    }

    if let Some(op) = opcode {
        return (format!("cmd_0x{op:02x}"), format!("Command 0x{op:02X}"));
    }

    if actions.len() > 1 {
        return (
            format!("set_state_{index}"),
            format!("Control State #{index}"),
        );
    }

    (format!("command_{index}"), format!("Command #{index}"))
}

#[must_use]
pub fn slugify(input: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "field".to_string()
    } else {
        trimmed
    }
}

#[must_use]
pub fn title_case(input: &str) -> String {
    input
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
