use liberatehw_capture::{ActionValue, CaptureSession, Direction};
use liberatehw_spec::HandshakeStep;

/// Extracts initialization / handshake steps and their expected ACK prefixes
/// from an action-labeled [`CaptureSession`].
#[must_use]
pub fn extract_handshake(session: &CaptureSession) -> Vec<HandshakeStep> {
    let mut steps = Vec::new();
    let packets = &session.packets;

    for (idx, pkt) in packets.iter().enumerate() {
        if pkt.direction != Direction::HostToDevice || pkt.payload.is_empty() {
            continue;
        }
        let is_init = matches!(
            pkt.action.as_ref().map(|a| &a.value),
            Some(ActionValue::Init)
        );
        if !is_init {
            continue;
        }

        // Look ahead for the immediate RX reply before the next TX packet.
        let mut expected_rx_prefix_hex = None;
        for next in &packets[idx + 1..] {
            if next.direction == Direction::HostToDevice {
                break;
            }
            if !next.payload.is_empty() {
                let prefix_len = next.payload.len().min(4);
                expected_rx_prefix_hex = Some(format_hex_spaced(&next.payload[..prefix_len]));
                break;
            }
        }

        let step_name = pkt
            .action
            .as_ref()
            .map(|a| a.action_id.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("init_step_{}", steps.len() + 1));

        steps.push(HandshakeStep {
            name: step_name,
            endpoint: pkt.endpoint.clone(),
            tx_hex: format_hex_spaced(&pkt.payload),
            expected_rx_prefix_hex,
            delay_ms: 20,
        });
    }

    steps
}

#[must_use]
pub fn format_hex_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}
