use liberatehw_spec::TransportKind;

use crate::session::{CaptureError, CaptureSession, Direction};

pub(crate) const LINKTYPE_ETHERNET: u32 = 1;
pub(crate) const LINKTYPE_USB_LINUX_MMAPPED: u32 = 220;
pub(crate) const LINKTYPE_USBPCAP: u32 = 249;

/// Maximum packets parsed from a single untrusted capture file (DoS ceiling).
pub const MAX_CAPTURE_PACKETS: usize = 50_000;
/// Maximum payload bytes retained per packet.
pub const MAX_PACKET_BYTES: usize = 65_536;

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
        if session.packets.len() >= MAX_CAPTURE_PACKETS {
            session.warnings.push(format!(
                "capture truncated at {MAX_CAPTURE_PACKETS} packet safety ceiling"
            ));
            break;
        }

        let Some(hdr_end) = cursor.checked_add(16) else {
            break;
        };
        let Some(hdr) = bytes.get(cursor..hdr_end) else {
            session.warnings.push(format!(
                "truncated trailing PCAP packet header ({} trailing bytes skipped)",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };

        let ts_sec = u64::from(read_u32(&hdr[0..4], little_endian));
        let ts_sub = u64::from(read_u32(&hdr[4..8], little_endian));
        let incl_len = read_u32(&hdr[8..12], little_endian) as usize;
        cursor = hdr_end;

        let Some(pkt_end) = cursor.checked_add(incl_len) else {
            session
                .warnings
                .push("invalid overflowing PCAP packet length skipped".to_string());
            break;
        };
        let Some(pkt_data) = bytes.get(cursor..pkt_end) else {
            session.warnings.push(format!(
                "truncated trailing PCAP packet payload (expected {incl_len} bytes, only {} available)",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };
        cursor = pkt_end;

        let timestamp_us = if nanosecond {
            ts_sec
                .saturating_mul(1_000_000)
                .saturating_add(ts_sub / 1_000)
        } else {
            ts_sec.saturating_mul(1_000_000).saturating_add(ts_sub)
        };

        match linktype {
            LINKTYPE_USBPCAP => {
                parse_usbpcap_record(pkt_data, timestamp_us, filter_device, &mut session);
            }
            LINKTYPE_USB_LINUX_MMAPPED => {
                parse_usbmon_record(pkt_data, timestamp_us, filter_device, &mut session);
            }
            LINKTYPE_ETHERNET => {
                parse_ethernet_ip_record(pkt_data, timestamp_us, &mut session);
            }
            _ => {}
        }
    }

    Ok(session)
}

pub(crate) fn parse_usbpcap_record(
    pkt: &[u8],
    timestamp_us: u64,
    filter_device: Option<u16>,
    session: &mut CaptureSession,
) {
    if pkt.len() < 27 {
        return;
    }
    let header_len = usize::from(u16::from_le_bytes([pkt[0], pkt[1]]));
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

    let capped_len = data_len.min(MAX_PACKET_BYTES);
    let payload_end = header_len.saturating_add(capped_len).min(pkt.len());
    let Some(payload) = pkt.get(header_len..payload_end) else {
        return;
    };
    if payload.is_empty() {
        return;
    }

    let direction = if (info & 0x01) != 0 || (endpoint_byte & 0x80) != 0 {
        Direction::DeviceToHost
    } else {
        Direction::HostToDevice
    };

    let endpoint = format!("usb:dev{device}:ep0x{endpoint_byte:02x}");
    session.push_packet(timestamp_us, direction, endpoint, payload.to_vec(), None);
}

pub(crate) fn parse_usbmon_record(
    pkt: &[u8],
    timestamp_us: u64,
    filter_device: Option<u16>,
    session: &mut CaptureSession,
) {
    // Linux LINKTYPE_USB_LINUX_MMAPPED (`struct usbmon_packet`, 64 bytes):
    //   [10] epnum, [11] devnum, [36..40] len_cap (u32 LE), [40..48] setup/iso_rec
    if pkt.len() < 64 {
        return;
    }
    let epnum = pkt[10];
    let devnum = u16::from(pkt[11]);
    let len_cap = u32::from_le_bytes([pkt[36], pkt[37], pkt[38], pkt[39]]) as usize;

    if let Some(target_dev) = filter_device
        && devnum != target_dev
    {
        return;
    }

    let capped_len = len_cap.min(MAX_PACKET_BYTES);
    let payload_end = 64usize.saturating_add(capped_len).min(pkt.len());
    let Some(payload) = pkt.get(64..payload_end) else {
        return;
    };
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

pub(crate) fn parse_ethernet_ip_record(
    pkt: &[u8],
    timestamp_us: u64,
    session: &mut CaptureSession,
) {
    if pkt.len() < 34 {
        return;
    }
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype != 0x0800 {
        return;
    }
    let ihl = usize::from(pkt[14] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < 14 + ihl {
        return;
    }
    let total_ip_len = usize::from(u16::from_be_bytes([pkt[16], pkt[17]]));
    let ip_end = 14usize.saturating_add(total_ip_len).min(pkt.len());
    let proto = pkt[23];
    let l4_start = 14 + ihl;

    if proto == 17 {
        // UDP
        if ip_end < l4_start + 8 {
            return;
        }
        let src_port = u16::from_be_bytes([pkt[l4_start], pkt[l4_start + 1]]);
        let dst_port = u16::from_be_bytes([pkt[l4_start + 2], pkt[l4_start + 3]]);
        let udp_len = usize::from(u16::from_be_bytes([pkt[l4_start + 4], pkt[l4_start + 5]]));
        let payload_start = l4_start.saturating_add(8);
        let payload_end = l4_start.saturating_add(udp_len).min(ip_end);
        let Some(payload) = pkt.get(payload_start..payload_end) else {
            return;
        };
        if payload.is_empty() || payload.len() > MAX_PACKET_BYTES {
            return;
        }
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
    } else if proto == 6 {
        // TCP (extract non-empty application payload segments)
        if ip_end < l4_start + 20 {
            return;
        }
        let src_port = u16::from_be_bytes([pkt[l4_start], pkt[l4_start + 1]]);
        let dst_port = u16::from_be_bytes([pkt[l4_start + 2], pkt[l4_start + 3]]);
        let data_offset = usize::from((pkt[l4_start + 12] >> 4) & 0x0F) * 4;
        if data_offset < 20 {
            return;
        }
        let payload_start = l4_start.saturating_add(data_offset);
        let Some(payload) = pkt.get(payload_start..ip_end) else {
            return;
        };
        if payload.is_empty() || payload.len() > MAX_PACKET_BYTES {
            return;
        }
        let direction = if dst_port < src_port {
            Direction::HostToDevice
        } else {
            Direction::DeviceToHost
        };
        let port = dst_port.min(src_port);
        if session.transport == TransportKind::LanUdp {
            session.transport = TransportKind::LanTcp;
        }
        session.push_packet(
            timestamp_us,
            direction,
            format!("tcp:{port}"),
            payload.to_vec(),
            None,
        );
    }
}

fn read_u32(slice: &[u8], little_endian: bool) -> u32 {
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    if little_endian {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}
