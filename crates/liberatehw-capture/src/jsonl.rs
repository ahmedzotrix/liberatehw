use liberatehw_spec::TransportKind;
use serde::Deserialize;

use crate::session::{ActionLabel, CaptureError, CaptureSession, Direction};

#[derive(Debug, Deserialize)]
struct JsonlRow {
    #[serde(default)]
    timestamp_us: u64,
    #[serde(alias = "dir")]
    direction: String,
    #[serde(alias = "ep", default = "default_ep")]
    endpoint: String,
    hex: String,
    #[serde(default)]
    action: Option<ActionLabel>,
}

fn default_ep() -> String {
    "default".to_string()
}

/// Parses an action-labeled JSONL capture stream into a [`CaptureSession`].
pub fn parse_jsonl(
    input: &str,
    device_name: impl Into<String>,
    transport: TransportKind,
) -> Result<CaptureSession, CaptureError> {
    let mut session = CaptureSession::new("jsonl-import", device_name, transport);

    for (idx, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let row: JsonlRow =
            serde_json::from_str(trimmed).map_err(|e| CaptureError::InvalidJsonLine {
                line: line_no,
                message: e.to_string(),
            })?;

        let direction = match row.direction.to_ascii_lowercase().as_str() {
            "tx" | "out" | "host_to_device" | "write" => Direction::HostToDevice,
            "rx" | "in" | "device_to_host" | "notify" | "read" => Direction::DeviceToHost,
            other => {
                return Err(CaptureError::InvalidJsonLine {
                    line: line_no,
                    message: format!("unknown direction '{other}'"),
                });
            }
        };

        let cleaned_hex: String = row
            .hex
            .split_whitespace()
            .map(|t| t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t))
            .collect();
        let payload = hex::decode(&cleaned_hex).map_err(|e| CaptureError::InvalidHex {
            line: line_no,
            message: e.to_string(),
        })?;

        session.push_packet(row.timestamp_us, direction, row.endpoint, payload, row.action);
    }

    Ok(session)
}
