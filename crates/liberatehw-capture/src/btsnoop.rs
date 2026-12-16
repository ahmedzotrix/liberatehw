use liberatehw_spec::TransportKind;

use crate::pcap_usb::{MAX_CAPTURE_PACKETS, MAX_PACKET_BYTES};
use crate::session::{CaptureError, CaptureSession, Direction};

const BTSNOOP_MAGIC: &[u8; 8] = b"btsnoop\0";
const BTSNOOP_EPOCH_DELTA_US: i64 = 0x00DC_DDB3_0F2F_8000;
const HCI_H4_ACL_DATA: u8 = 0x02;
const L2CAP_CID_ATT: u16 = 0x0004;

const ATT_WRITE_REQ: u8 = 0x12;
const ATT_WRITE_CMD: u8 = 0x52;
const ATT_HANDLE_VALUE_NTF: u8 = 0x1B;
const ATT_HANDLE_VALUE_IND: u8 = 0x1D;

/// Parses an RFC 1761 / Android `btsnoop_hci.log` capture and extracts BLE GATT
/// ATT Write Requests/Commands and Handle Value Notifications/Indications.
pub fn parse_btsnoop_hci(bytes: &[u8]) -> Result<CaptureSession, CaptureError> {
    if bytes.len() < 16 || &bytes[0..8] != BTSNOOP_MAGIC {
        return Err(CaptureError::InvalidHeader(
            "missing btsnoop magic header ('btsnoop\\0')".to_string(),
        ));
    }

    let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != 1 {
        return Err(CaptureError::InvalidHeader(format!(
            "unsupported btsnoop version {version}"
        )));
    }

    let datalink = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if datalink != 1002 && datalink != 1001 {
        return Err(CaptureError::UnsupportedLinkType(datalink));
    }

    let mut session =
        CaptureSession::new("btsnoop-import", "BLE GATT Device", TransportKind::BleGatt);
    let mut cursor = 16usize;

    while cursor < bytes.len() {
        if session.packets.len() >= MAX_CAPTURE_PACKETS {
            session.warnings.push(format!(
                "btsnoop truncated at {MAX_CAPTURE_PACKETS} packet safety ceiling"
            ));
            break;
        }

        let Some(hdr_end) = cursor.checked_add(24) else {
            break;
        };
        let Some(hdr) = bytes.get(cursor..hdr_end) else {
            session.warnings.push(format!(
                "truncated trailing btsnoop record header ({} bytes skipped)",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };

        let incl_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let ts_raw = i64::from_be_bytes([
            hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
        ]);
        cursor = hdr_end;

        let Some(rec_end) = cursor.checked_add(incl_len) else {
            session
                .warnings
                .push("invalid overflowing btsnoop record length skipped".to_string());
            break;
        };
        let Some(record) = bytes.get(cursor..rec_end) else {
            session.warnings.push(format!(
                "truncated trailing btsnoop record payload (expected {incl_len}, found {})",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };
        cursor = rec_end;

        // Saturating subtraction prevents i64 underflow panic on malformed negative timestamps.
        let timestamp_us = ts_raw.saturating_sub(BTSNOOP_EPOCH_DELTA_US).max(0) as u64;
        extract_att_payload(record, datalink, timestamp_us, &mut session);
    }

    Ok(session)
}

fn extract_att_payload(
    record: &[u8],
    datalink: u32,
    timestamp_us: u64,
    session: &mut CaptureSession,
) {
    let acl = if datalink == 1002 {
        if record.first().copied() != Some(HCI_H4_ACL_DATA) {
            return;
        }
        &record[1..]
    } else {
        record
    };

    if acl.len() < 11 {
        return;
    }

    let acl_data_len = usize::from(u16::from_le_bytes([acl[2], acl[3]]));
    let l2cap_end = 4usize.saturating_add(acl_data_len).min(acl.len());
    let Some(l2cap) = acl.get(4..l2cap_end) else {
        return;
    };
    if l2cap.len() < 7 {
        return;
    }

    let l2cap_len = usize::from(u16::from_le_bytes([l2cap[0], l2cap[1]]));
    let l2cap_cid = u16::from_le_bytes([l2cap[2], l2cap[3]]);
    if l2cap_cid != L2CAP_CID_ATT || l2cap_len < 4 || l2cap.len() < 4usize.saturating_add(l2cap_len)
    {
        return;
    }

    let Some(att) = l2cap.get(4..4 + l2cap_len) else {
        return;
    };

    let opcode = att[0];
    let handle = u16::from_le_bytes([att[1], att[2]]);
    let value = &att[3..];
    if value.is_empty() || value.len() > MAX_PACKET_BYTES {
        return;
    }

    let direction = match opcode {
        ATT_WRITE_REQ | ATT_WRITE_CMD => Direction::HostToDevice,
        ATT_HANDLE_VALUE_NTF | ATT_HANDLE_VALUE_IND => Direction::DeviceToHost,
        _ => return,
    };

    session.push_packet(
        timestamp_us,
        direction,
        format!("att:0x{handle:04x}"),
        value.to_vec(),
        None,
    );
}
