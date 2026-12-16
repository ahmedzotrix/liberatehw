use liberatehw_spec::TransportKind;

use crate::pcap_usb::{
    LINKTYPE_ETHERNET, LINKTYPE_USB_LINUX_MMAPPED, LINKTYPE_USBPCAP, MAX_CAPTURE_PACKETS,
    parse_ethernet_ip_record, parse_usbmon_record, parse_usbpcap_record,
};
use crate::session::{CaptureError, CaptureSession};

const BLOCK_TYPE_SHB: u32 = 0x0A0D_0D0A;
const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
const BLOCK_TYPE_SPB: u32 = 0x0000_0003;
const BLOCK_TYPE_EPB: u32 = 0x0000_0006;

/// Parses a Wireshark `.pcapng` capture file (`USBPcap`, Linux `usbmon`, or Ethernet UDP/TCP)
/// into a [`CaptureSession`], supporting multiple interfaces and tolerating truncated tails.
pub fn parse_pcapng(
    bytes: &[u8],
    filter_device: Option<u16>,
) -> Result<CaptureSession, CaptureError> {
    if bytes.len() < 28 {
        return Err(CaptureError::InvalidHeader(
            "file smaller than minimum 28-byte PCAPNG Section Header Block".to_string(),
        ));
    }

    let first_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if first_type != BLOCK_TYPE_SHB {
        return Err(CaptureError::InvalidHeader(format!(
            "unrecognized PCAPNG Section Header Block magic: 0x{first_type:08X}"
        )));
    }

    let mut little_endian = true;
    let mut interfaces: Vec<u32> = Vec::new();
    let mut session = CaptureSession::new("pcapng-import", "PCAPNG Device", TransportKind::UsbHid);
    let mut transport_set = false;
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        if session.packets.len() >= MAX_CAPTURE_PACKETS {
            session.warnings.push(format!(
                "capture truncated at {MAX_CAPTURE_PACKETS} packet safety ceiling"
            ));
            break;
        }

        let Some(hdr_end) = cursor.checked_add(8) else {
            break;
        };
        let Some(hdr) = bytes.get(cursor..hdr_end) else {
            session.warnings.push(format!(
                "truncated trailing PCAPNG block header ({} trailing bytes skipped)",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };

        let raw_type_le = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if raw_type_le == BLOCK_TYPE_SHB {
            // Section Header Block: byte-order magic sits at offset 8..12.
            let Some(bom) = bytes.get(cursor + 8..cursor + 12) else {
                break;
            };
            little_endian = match bom {
                [0x4D, 0x3C, 0x2B, 0x1A] => true,
                [0x1A, 0x2B, 0x3C, 0x4D] => false,
                _ => {
                    return Err(CaptureError::InvalidHeader(format!(
                        "invalid PCAPNG byte-order magic: {}",
                        hex::encode_upper(bom)
                    )));
                }
            };
            interfaces.clear();
        }

        let block_type = read_u32(&hdr[0..4], little_endian);
        let block_len = read_u32(&hdr[4..8], little_endian) as usize;
        if block_len < 12 || !block_len.is_multiple_of(4) {
            session.warnings.push(format!(
                "invalid PCAPNG block length {block_len} at offset {cursor}; stopping parse"
            ));
            break;
        }
        let Some(block_end) = cursor.checked_add(block_len) else {
            break;
        };
        let Some(block) = bytes.get(cursor..block_end) else {
            session.warnings.push(format!(
                "truncated trailing PCAPNG block (expected {block_len} bytes, only {} available)",
                bytes.len().saturating_sub(cursor)
            ));
            break;
        };
        cursor = block_end;

        let body = &block[8..block.len() - 4];
        match block_type {
            BLOCK_TYPE_SHB => {}
            BLOCK_TYPE_IDB => {
                if body.len() >= 8 {
                    let linktype = u32::from(read_u16(&body[0..2], little_endian));
                    interfaces.push(linktype);
                    if !transport_set {
                        match linktype {
                            LINKTYPE_USBPCAP | LINKTYPE_USB_LINUX_MMAPPED => {
                                session.transport = TransportKind::UsbHid;
                                transport_set = true;
                            }
                            LINKTYPE_ETHERNET => {
                                session.transport = TransportKind::LanUdp;
                                transport_set = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            BLOCK_TYPE_EPB => {
                if body.len() < 20 {
                    continue;
                }
                let iface_id = read_u32(&body[0..4], little_endian) as usize;
                let ts_high = u64::from(read_u32(&body[4..8], little_endian));
                let ts_low = u64::from(read_u32(&body[8..12], little_endian));
                let cap_len = read_u32(&body[12..16], little_endian) as usize;
                let timestamp_us = (ts_high << 32) | ts_low;

                let Some(pkt_data) = body.get(20..20usize.saturating_add(cap_len)) else {
                    continue;
                };
                if let Some(&linktype) = interfaces.get(iface_id) {
                    dispatch_pcapng_packet(
                        linktype,
                        pkt_data,
                        timestamp_us,
                        filter_device,
                        &mut session,
                    );
                }
            }
            BLOCK_TYPE_SPB => {
                if body.len() < 4 {
                    continue;
                }
                let orig_len = read_u32(&body[0..4], little_endian) as usize;
                let avail = body.len().saturating_sub(4).min(orig_len);
                let pkt_data = &body[4..4 + avail];
                if let Some(&linktype) = interfaces.first() {
                    dispatch_pcapng_packet(linktype, pkt_data, 0, filter_device, &mut session);
                }
            }
            _ => {}
        }
    }

    Ok(session)
}

fn dispatch_pcapng_packet(
    linktype: u32,
    pkt_data: &[u8],
    timestamp_us: u64,
    filter_device: Option<u16>,
    session: &mut CaptureSession,
) {
    match linktype {
        LINKTYPE_USBPCAP => parse_usbpcap_record(pkt_data, timestamp_us, filter_device, session),
        LINKTYPE_USB_LINUX_MMAPPED => {
            parse_usbmon_record(pkt_data, timestamp_us, filter_device, session)
        }
        LINKTYPE_ETHERNET => parse_ethernet_ip_record(pkt_data, timestamp_us, session),
        _ => {}
    }
}

fn read_u16(slice: &[u8], little_endian: bool) -> u16 {
    let arr = [slice[0], slice[1]];
    if little_endian {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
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
