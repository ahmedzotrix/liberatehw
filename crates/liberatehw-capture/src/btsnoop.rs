use liberatehw_spec::TransportKind;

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

    let mut session = CaptureSession::new("btsnoop-import", "BLE GATT Device", TransportKind::BleGatt);
    let mut cursor = 16usize;

    while cursor < bytes.len() {
        if cursor + 24 > bytes.len() {
            session.warnings.push(format!(
                "truncated trailing btsnoop record header ({} bytes skipped)",
                bytes.len() - cursor
            ));
            break;
        }

        let incl_len = u32::from_be_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        let flags = u32::from_be_bytes([
            bytes[cursor + 8],
            bytes[cursor + 9],
            bytes[cursor + 10],
            bytes[cursor + 11],
        ]);
        let ts_raw = i64::from_be_bytes([
            bytes[cursor + 16],
            bytes[cursor + 17],
            bytes[cursor + 18],
            bytes[cursor + 19],
            bytes[cursor + 20],
            bytes[cursor + 21],
            bytes[cursor + 22],
            bytes[cursor + 23],
        ]);
        cursor += 24;

        if cursor + incl_len > bytes.len() {
            session.warnings.push(format!(
                "truncated trailing btsnoop record payload (expected {incl_len}, found {})",
                bytes.len() - cursor
            ));
            break;
        }

        let record = &bytes[cursor..cursor + incl_len];
        cursor += incl_len;

        let timestamp_us = (ts_raw - BTSNOOP_EPOCH_DELTA_US).max(0) as u64;
        // Bit 0 of flags: 0 = sent by host, 1 = received from controller.
        let hci_received = (flags & 0x01) != 0;

        extract_att_payload(record, datalink, hci_received, timestamp_us, &mut session);
    }

    Ok(session)
}

fn extract_att_payload(
    record: &[u8],
    datalink: u32,
    hci_received: bool,
    timestamp_us: u64,
    session: &mut CaptureSession,
) {
    let acl = if datalink == 1002 {
        // H4 packet has 1-byte indicator prefix (0x02 = ACL Data).
        if record.first().copied() != Some(HCI_H4_ACL_DATA) {
            return;
        }
        &record[1..]
    } else {
        record
    };

    // ACL header = 4 bytes, L2CAP header = 4 bytes, ATT opcode + 2-byte handle = 3 bytes -> min 11 bytes.
    if acl.len() < 11 {
        return;
    }

    let acl_data_len = usize::from(u16::from_le_bytes([acl[2], acl[3]]));
    let l2cap_end = (4 + acl_data_len).min(acl.len());
    if l2cap_end < 11 {
        return;
    }

    let l2cap = &acl[4..l2cap_end];
    let l2cap_len = usize::from(u16::from_le_bytes([l2cap[0], l2cap[1]]));
    let l2cap_cid = u16::from_le_bytes([l2cap[2], l2cap[3]]);
    if l2cap_cid != L2CAP_CID_ATT || l2cap.len() < 4 + l2cap_len.min(l2cap.len() - 4) {
        return;
    }

    let att = &l2cap[4..(4 + l2cap_len).min(l2cap.len())];
    if att.len() < 4 {
        return;
    }

    let opcode = att[0];
    let handle = u16::from_le_bytes([att[1], att[2]]);
    let value = &att[3..];
    if value.is_empty() {
        return;
    }

    let direction = match opcode {
        ATT_WRITE_REQ | ATT_WRITE_CMD if !hci_received => Direction::HostToDevice,
        ATT_HANDLE_VALUE_NTF | ATT_HANDLE_VALUE_IND if hci_received => Direction::DeviceToHost,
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
