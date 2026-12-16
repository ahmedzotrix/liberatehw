use liberatehw_spec::TransportKind;

use crate::session::{CaptureError, CaptureSession, Direction};

const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_USB_LINUX_MMAPPED: u32 = 220;
const LINKTYPE_USBPCAP: u32 = 249;

/// Parses a classic PCAP file (`USBPcap`, Linux `usbmon`, or Ethernet UDP/TCP LAN)
/// into a [`CaptureSession`], gracefully tolerating truncated trailing records.
pub fn parse_pcap(
    bytes: &[u8],
    filter_device: Option<u16>,
) -> Result<CaptureSession, CaptureError> {
    if bytes.len() < 24 {
        return Err(CaptureError::InvalidHeader(
            "file smaller than 24-byte PCAP global header".to_string(),
        ));
    }

    let magic = &bytes[0..4];
    let (little_endian, nanosecond) = match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] => (true, false),
        [0xA1, 0xB2, 0xC3, 0xD4] => (false, false),
        [0x4D, 0x3C, 0xB2, 0xA1] => (true, true),
        [0xA1, 0xB2, 0x3C, 0x4D] => (false, true),
        _ => {
            return Err(CaptureError::InvalidHeader(format!(
                "unrecognized PCAP magic bytes: {}",
                hex::encode_upper(magic)
            )));
        }
    };

    let linktype = read_u32(&bytes[20..24], little_endian);
    let transport = match linktype {
        LINKTYPE_USBPCAP | LINKTYPE_USB_LINUX_MMAPPED => TransportKind::UsbHid,
        LINKTYPE_ETHERNET => TransportKind::LanUdp,
        other => return Err(CaptureError::UnsupportedLinkType(other)),
    };

    let mut session = CaptureSession::new("pcap-import", "PCAP Device", transport);
    let mut cursor = 24usize;

    while cursor < bytes.len() {
        if cursor + 16 > bytes.len() {
            session.warnings.push(format!(
                "truncated trailing PCAP packet header ({} trailing bytes skipped)",
                bytes.len() - cursor
            ));
            break;
        }

        let ts_sec = u64::from(read_u32(&bytes[cursor..cursor + 4], little_endian));
        let ts_sub = u64::from(read_u32(&bytes[cursor + 4..cursor + 8], little_endian));
        let incl_len = read_u32(&bytes[cursor + 8..cursor + 12], little_endian) as usize;
        cursor += 16;

        if cursor + incl_len > bytes.len() {
            session.warnings.push(format!(
                "truncated trailing PCAP packet payload (expected {incl_len} bytes, only {} available)",
                bytes.len() - cursor
            ));
            break;
        }

        let pkt_data = &bytes[cursor..cursor + incl_len];
        cursor += incl_len;

        let timestamp_us = if nanosecond {
            ts_sec * 1_000_000 + ts_sub / 1_000
        } else {
            ts_sec * 1_000_000 + ts_sub
        };

        match linktype {
            LINKTYPE_USBPCAP => {
                parse_usbpcap_record(pkt_data, timestamp_us, filter_device, &mut session);
            }
            LINKTYPE_USB_LINUX_MMAPPED => {
                parse_usbmon_record(pkt_data, timestamp_us, filter_device, &mut session);
            }
            LINKTYPE_ETHERNET => {
                parse_ethernet_udp_record(pkt_data, timestamp_us, &mut session);
            }
            _ => {}
        }
    }

    Ok(session)
}

fn parse_usbpcap_record(
    pkt: &[u8],
    timestamp_us: u64,
    filter_device: Option<u16>,
    session: &mut CaptureSession,
) {
    // USBPcap header is at least 27 bytes.
    if pkt.len() < 27 {
        return;
    }
    let header_len = u16::from_le_bytes([pkt[0], pkt[1]]) as usize;
    if header_len < 27 || header_len > pkt.len() {
        return;
    }

    let info = pkt[16];
    let device = u16::from_le_bytes([pkt[19], pkt[20]]);
    let endpoint_byte = pkt[21];
    let data_len = u32::from_le_bytes([pkt[23], pkt[24], pkt[25], pkt[26]]) as usize;

    if let Some(target_dev) = filter_device
        && device != target_dev
    {
        return;
    }

    let payload_end = (header_len + data_len).min(pkt.len());
    let payload = &pkt[header_len..payload_end];
    if payload.is_empty() {
        return;
    }

    // Bit 0 of info == 1 means PDO -> FDO (device to host); bit 7 of endpoint == 1 is IN.
    let direction = if (info & 0x01) != 0 || (endpoint_byte & 0x80) != 0 {
        Direction::DeviceToHost
    } else {
        Direction::HostToDevice
    };

    let endpoint = format!("usb:dev{device}:ep0x{endpoint_byte:02x}");
    session.push_packet(timestamp_us, direction, endpoint, payload.to_vec(), None);
}

fn parse_usbmon_record(
    pkt: &[u8],
    timestamp_us: u64,
    filter_device: Option<u16>,
    session: &mut CaptureSession,
) {
    // Linux usbmon mmap header is 64 bytes.
    if pkt.len() < 64 {
        return;
    }
    let epnum = pkt[10];
    let devnum = u16::from(pkt[11]);
    let len_cap = u32::from_le_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as usize;

    if let Some(target_dev) = filter_device
        && devnum != target_dev
    {
        return;
    }

    let payload_end = (64 + len_cap).min(pkt.len());
    let payload = &pkt[64..payload_end];
    if payload.is_empty() {
        return;
    }

    let direction = if (epnum & 0x80) != 0 {
        Direction::DeviceToHost
    } else {
        Direction::HostToDevice
    };
    let endpoint = format!("usb:dev{devnum}:ep0x{epnum:02x}");
    session.push_packet(timestamp_us, direction, endpoint, payload.to_vec(), None);
}

fn parse_ethernet_udp_record(pkt: &[u8], timestamp_us: u64, session: &mut CaptureSession) {
    // Minimum Ethernet (14) + IPv4 (20) + UDP (8) = 42 bytes
    if pkt.len() < 42 {
        return;
    }
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype != 0x0800 {
        return;
    }
    let ihl = usize::from(pkt[14] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < 14 + ihl + 8 {
        return;
    }
    let protocol = pkt[23];
    if protocol != 17 {
        return;
    }
    let udp_start = 14 + ihl;
    let src_port = u16::from_be_bytes([pkt[udp_start], pkt[udp_start + 1]]);
    let dst_port = u16::from_be_bytes([pkt[udp_start + 2], pkt[udp_start + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([pkt[udp_start + 4], pkt[udp_start + 5]]));
    if udp_len <= 8 || udp_start + udp_len > pkt.len() {
        return;
    }
    let payload = &pkt[udp_start + 8..udp_start + udp_len];
    let direction = if dst_port < src_port {
        Direction::HostToDevice
    } else {
        Direction::DeviceToHost
    };
    let port = dst_port.min(src_port);
    session.push_packet(
        timestamp_us,
        direction,
        format!("udp:{port}"),
        payload.to_vec(),
        None,
    );
}

fn read_u32(slice: &[u8], little_endian: bool) -> u32 {
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    if little_endian {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}
