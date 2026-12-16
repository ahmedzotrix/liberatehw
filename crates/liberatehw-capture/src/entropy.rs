use serde::{Deserialize, Serialize};

use crate::session::CaptureSession;

/// Shannon entropy threshold (bits per byte) above which variable bytes look encrypted/compressed.
pub const ENCRYPTION_ENTROPY_THRESHOLD: f64 = 7.2;

/// Diagnostic report on capture payload randomness and potential transport encryption.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyReport {
    pub packet_count: usize,
    pub total_bytes: usize,
    pub shannon_bits_per_byte: f64,
    pub variable_byte_entropy: f64,
    pub variable_byte_ratio: f64,
    pub encryption_suspected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Computes Shannon entropy (0.0..=8.0 bits/byte) for a raw byte slice.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    entropy_from_counts(&counts, bytes.len())
}

fn entropy_from_counts(counts: &[u64; 256], total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let len = total as f64;
    let mut entropy = 0.0;
    for &count in counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Analyzes a [`CaptureSession`] in linear O(total_bytes) time to detect encrypted
/// or high-entropy obfuscated transports.
#[must_use]
pub fn analyze_entropy(session: &CaptureSession) -> EntropyReport {
    let payloads: Vec<&[u8]> = session
        .packets
        .iter()
        .filter(|p| !p.payload.is_empty())
        .map(|p| p.payload.as_slice())
        .collect();

    if payloads.is_empty() {
        return EntropyReport {
            packet_count: 0,
            total_bytes: 0,
            shannon_bits_per_byte: 0.0,
            variable_byte_entropy: 0.0,
            variable_byte_ratio: 0.0,
            encryption_suspected: false,
            diagnostic: None,
        };
    }

    // Pass 1 (O(total_bytes)): overall byte frequencies + per-column variation state.
    let mut overall_counts = [0u64; 256];
    let mut total_bytes = 0usize;
    let mut max_len = 0usize;
    // Column state: (count_seen, first_byte, has_varied)
    let mut col_state: Vec<(usize, u8, bool)> = Vec::new();

    for pkt in &payloads {
        total_bytes = total_bytes.saturating_add(pkt.len());
        if pkt.len() > max_len {
            max_len = pkt.len();
            col_state.resize(max_len, (0, 0, false));
        }
        for (col, &b) in pkt.iter().enumerate() {
            overall_counts[usize::from(b)] += 1;
            let state = &mut col_state[col];
            if state.0 == 0 {
                state.1 = b;
            } else if state.1 != b {
                state.2 = true;
            }
            state.0 += 1;
        }
    }

    // Pass 2 (O(total_bytes)): accumulate frequencies only across variable columns.
    let mut var_counts = [0u64; 256];
    let mut var_total = 0usize;
    for pkt in &payloads {
        for (col, &b) in pkt.iter().enumerate() {
            let state = col_state[col];
            if state.0 >= 2 && state.2 {
                var_counts[usize::from(b)] += 1;
                var_total += 1;
            }
        }
    }

    let variable_cols = col_state.iter().filter(|s| s.0 >= 2 && s.2).count();
    let overall_entropy = entropy_from_counts(&overall_counts, total_bytes);
    let variable_byte_entropy = entropy_from_counts(&var_counts, var_total);
    let variable_byte_ratio = if max_len > 0 {
        variable_cols as f64 / max_len as f64
    } else {
        0.0
    };
    let avg_len = total_bytes as f64 / payloads.len() as f64;

    let encryption_suspected = payloads.len() >= 4
        && avg_len >= 16.0
        && var_total >= 256
        && variable_byte_ratio >= 0.75
        && variable_byte_entropy >= ENCRYPTION_ENTROPY_THRESHOLD;

    let diagnostic = if encryption_suspected {
        Some(format!(
            "High payload entropy detected ({variable_byte_entropy:.2} bits/byte across {:.0}% variable columns). Transport traffic appears encrypted (e.g., TLS/AES-CCM). Passive wire inference is unsafe; capture plaintext before encryption or verify device pairing.",
            variable_byte_ratio * 100.0
        ))
    } else {
        None
    };

    EntropyReport {
        packet_count: payloads.len(),
        total_bytes,
        shannon_bits_per_byte: overall_entropy,
        variable_byte_entropy,
        variable_byte_ratio,
        encryption_suspected,
        diagnostic,
    }
}
