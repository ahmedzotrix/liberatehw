use std::collections::HashSet;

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
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Analyzes a [`CaptureSession`] to detect encrypted or high-entropy obfuscated transports.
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

    let all_bytes: Vec<u8> = payloads.iter().flat_map(|p| p.iter().copied()).collect();
    let overall_entropy = shannon_entropy(&all_bytes);

    let max_len = payloads.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut variable_cols = 0usize;
    let mut variable_bytes = Vec::new();

    for col in 0..max_len {
        let col_vals: Vec<u8> = payloads
            .iter()
            .filter_map(|p| p.get(col).copied())
            .collect();
        if col_vals.len() < 2 {
            continue;
        }
        let unique: HashSet<u8> = col_vals.iter().copied().collect();
        if unique.len() > 1 {
            variable_cols += 1;
            variable_bytes.extend_from_slice(&col_vals);
        }
    }

    let variable_byte_ratio = if max_len > 0 {
        variable_cols as f64 / max_len as f64
    } else {
        0.0
    };
    let variable_byte_entropy = shannon_entropy(&variable_bytes);
    let avg_len = all_bytes.len() as f64 / payloads.len() as f64;

    // Flag encryption when we have enough bytes to measure entropy reliably and
    // nearly every byte position changes with near-uniform byte distribution (> 7.2 bits/byte).
    let encryption_suspected = payloads.len() >= 4
        && avg_len >= 16.0
        && variable_bytes.len() >= 256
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
        total_bytes: all_bytes.len(),
        shannon_bits_per_byte: overall_entropy,
        variable_byte_entropy,
        variable_byte_ratio,
        encryption_suspected,
        diagnostic,
    }
}
