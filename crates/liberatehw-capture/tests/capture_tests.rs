#![allow(clippy::unwrap_used, clippy::expect_used)]

use liberatehw_capture::{
    CaptureSession, Direction, analyze_entropy, parse_btsnoop_hci, parse_jsonl, parse_pcap,
};
use liberatehw_spec::TransportKind;

fn build_usbpcap_fixture(truncate_tail: bool) -> Vec<u8> {
    let mut out = Vec::new();
    // PCAP LE global header (24 bytes), linktype = 249 (USBPCAP)
    out.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]);
    out.extend_from_slice(&2u16.to_le_bytes()); // major
    out.extend_from_slice(&4u16.to_le_bytes()); // minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&249u32.to_le_bytes()); // LINKTYPE_USBPCAP

    let push_usbpcap = |buf: &mut Vec<u8>, device: u16, ep: u8, info: u8, payload: &[u8]| {
        let mut rec = vec![0u8; 27];
        rec[0..2].copy_from_slice(&27u16.to_le_bytes()); // headerLen
        rec[16] = info;
        rec[19..21].copy_from_slice(&device.to_le_bytes());
        rec[21] = ep;
        rec[23..27].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec.extend_from_slice(payload);

        buf.extend_from_slice(&1000u32.to_le_bytes()); // ts_sec
        buf.extend_from_slice(&500u32.to_le_bytes()); // ts_usec
        buf.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        buf.extend_from_slice(&rec);
    };

    // Unrelated USB hub noise on device 1
    push_usbpcap(&mut out, 1, 0x81, 0x01, &[0xDE, 0xAD]);
    // Target device 7 TX command + RX ack
    push_usbpcap(&mut out, 7, 0x02, 0x00, &[0xAA, 0x55, 0x01, 0xFF]);
    push_usbpcap(&mut out, 7, 0x82, 0x01, &[0xAA, 0x55, 0x81, 0x00]);

    if truncate_tail {
        // Append an incomplete packet header + truncated payload
        out.extend_from_slice(&1001u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&[0x1B, 0x00, 0x01, 0x02]); // cut off early
    }

    out
}

fn build_btsnoop_fixture(truncate_tail: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"btsnoop\0");
    out.extend_from_slice(&1u32.to_be_bytes()); // version
    out.extend_from_slice(&1002u32.to_be_bytes()); // H4 UART

    let push_att = |buf: &mut Vec<u8>, flags: u32, opcode: u8, handle: u16, value: &[u8]| {
        let mut att = Vec::new();
        att.push(opcode);
        att.extend_from_slice(&handle.to_le_bytes());
        att.extend_from_slice(value);

        let mut l2cap = Vec::new();
        l2cap.extend_from_slice(&(att.len() as u16).to_le_bytes());
        l2cap.extend_from_slice(&0x0004u16.to_le_bytes()); // ATT CID
        l2cap.extend_from_slice(&att);

        let mut h4 = vec![0x02u8]; // ACL data
        h4.extend_from_slice(&0x0040u16.to_le_bytes()); // connection handle
        h4.extend_from_slice(&(l2cap.len() as u16).to_le_bytes());
        h4.extend_from_slice(&l2cap);

        buf.extend_from_slice(&(h4.len() as u32).to_be_bytes());
        buf.extend_from_slice(&(h4.len() as u32).to_be_bytes());
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // drops
        buf.extend_from_slice(&0x00DC_DDB3_0F2F_9000i64.to_be_bytes());
        buf.extend_from_slice(&h4);
    };

    push_att(&mut out, 0x00, 0x52, 0x0025, &[0xAA, 0x55, 0x02, 0x80]);
    push_att(&mut out, 0x01, 0x1B, 0x0028, &[0x55, 0xAA, 0x4D, 0x1C]);

    if truncate_tail {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x30, 0x00, 0x00]); // corrupt tail
    }

    out
}

#[test]
fn test_parse_usbpcap_filters_noise_and_tolerates_truncated_tail() {
    let raw = build_usbpcap_fixture(true);
    let session = parse_pcap(&raw, Some(7)).unwrap();
    assert_eq!(session.packets.len(), 2);
    assert_eq!(session.packets[0].direction, Direction::HostToDevice);
    assert_eq!(session.packets[0].payload, vec![0xAA, 0x55, 0x01, 0xFF]);
    assert_eq!(session.packets[1].direction, Direction::DeviceToHost);
    assert_eq!(session.packets[1].payload, vec![0xAA, 0x55, 0x81, 0x00]);
    assert!(!session.warnings.is_empty());
}

#[test]
fn test_parse_btsnoop_extracts_ble_gatt_writes_and_notifications_with_corrupt_tail() {
    let raw = build_btsnoop_fixture(true);
    let session = parse_btsnoop_hci(&raw).unwrap();
    assert_eq!(session.packets.len(), 2);
    assert_eq!(session.packets[0].direction, Direction::HostToDevice);
    assert_eq!(session.packets[0].endpoint, "att:0x0025");
    assert_eq!(session.packets[0].payload, vec![0xAA, 0x55, 0x02, 0x80]);
    assert_eq!(session.packets[1].direction, Direction::DeviceToHost);
    assert_eq!(session.packets[1].endpoint, "att:0x0028");
    assert_eq!(session.packets[1].payload, vec![0x55, 0xAA, 0x4D, 0x1C]);
    assert!(!session.warnings.is_empty());
}

#[test]
fn test_parse_jsonl_roundtrip() {
    let input = r#"
# sample capture
{"dir":"tx","ep":"0x02","hex":"AA 55 02 64","action":{"action_id":"brightness","value":{"kind":"slider","value":50.0}}}
{"dir":"rx","ep":"0x82","hex":"AA 55 82 00"}
"#;
    let session = parse_jsonl(input, "Demo Lamp", TransportKind::UsbHid).unwrap();
    assert_eq!(session.packets.len(), 2);
    assert!(session.packets[0].action.is_some());
    let json = session.to_json_pretty().unwrap();
    let parsed = CaptureSession::from_json(&json).unwrap();
    assert_eq!(parsed, session);
}

#[test]
fn test_entropy_flags_aes_encrypted_traffic_and_passes_structured_frames() {
    // Deterministic high-entropy PRNG stream (xorshift64*) simulating AES-GCM ciphertext
    let mut encrypted = CaptureSession::new("enc", "Encrypted Lock", TransportKind::BleGatt);
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    for i in 0..16 {
        let mut pkt = Vec::with_capacity(32);
        for _ in 0..32 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            pkt.push((val >> 56) as u8);
        }
        encrypted.push_packet(i * 1000, Direction::HostToDevice, "att:0x0010", pkt, None);
    }

    let enc_report = analyze_entropy(&encrypted);
    assert!(
        enc_report.encryption_suspected,
        "expected encrypted traffic to be flagged, got {:?}",
        enc_report
    );
    assert!(enc_report.diagnostic.is_some());

    // Normal structured hardware control frames (headers + varying RGB/brightness)
    let mut normal = CaptureSession::new("ok", "RGB Lamp", TransportKind::BleGatt);
    for (i, b) in [0u8, 32, 64, 96, 128, 160, 192, 224, 255]
        .into_iter()
        .enumerate()
    {
        normal.push_packet(
            i as u64 * 1000,
            Direction::HostToDevice,
            "att:0x0025",
            vec![0xAA, 0x55, 0x02, b, 0x00, 0x00, 0x00, 0x00, b ^ 0x02],
            None,
        );
    }
    let normal_report = analyze_entropy(&normal);
    assert!(!normal_report.encryption_suspected);
}

#[test]
fn test_parse_linux_usbmon_reads_len_cap_at_offset_36() {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]);
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&220u32.to_le_bytes()); // LINKTYPE_USB_LINUX_MMAPPED

    let payload = [0xAA, 0x55, 0x02, 0x7F];
    let mut rec = vec![0u8; 64];
    rec[10] = 0x02; // epnum OUT
    rec[11] = 5; // devnum
    rec[36..40].copy_from_slice(&(payload.len() as u32).to_le_bytes()); // len_cap at 36..40!
    // Leave 40..48 as all zeros (setup[] for bulk/interrupt URB)
    rec.extend_from_slice(&payload);

    pcap.extend_from_slice(&1000u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&(rec.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(rec.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&rec);

    let session = parse_pcap(&pcap, Some(5)).unwrap();
    assert_eq!(session.packets.len(), 1);
    assert_eq!(session.packets[0].payload, payload);
}

#[test]
fn test_btsnoop_negative_timestamp_does_not_underflow() {
    let mut out = Vec::new();
    out.extend_from_slice(b"btsnoop\0");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1002u32.to_be_bytes());

    let att = [0x52u8, 0x25, 0x00, 0xAA, 0xBB];
    let mut l2cap = Vec::new();
    l2cap.extend_from_slice(&(att.len() as u16).to_le_bytes());
    l2cap.extend_from_slice(&0x0004u16.to_le_bytes());
    l2cap.extend_from_slice(&att);

    let mut h4 = vec![0x02u8];
    h4.extend_from_slice(&0x0040u16.to_le_bytes());
    h4.extend_from_slice(&(l2cap.len() as u16).to_le_bytes());
    h4.extend_from_slice(&l2cap);

    out.extend_from_slice(&(h4.len() as u32).to_be_bytes());
    out.extend_from_slice(&(h4.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&i64::MIN.to_be_bytes()); // adversarial negative timestamp!
    out.extend_from_slice(&h4);

    let session = parse_btsnoop_hci(&out).unwrap();
    assert_eq!(session.packets.len(), 1);
    assert_eq!(session.packets[0].timestamp_us, 0);
}

#[test]
fn test_parse_pcapng_ethernet_tcp_and_usbpcap_plus_logic_csv() {
    use liberatehw_capture::{parse_logic_csv, parse_pcapng};

    // Build a minimal valid PCAPNG with SHB + IDB (Ethernet=1) + EPB containing IPv4/TCP payload to port 5577
    let mut ng = Vec::new();
    // SHB (28 bytes): type=0x0A0D0D0A, len=28, BOM=0x1A2B3C4D (LE), major=1, minor=0, section_len=-1, trailing len=28
    ng.extend_from_slice(&0x0A0D_0D0A_u32.to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    ng.extend_from_slice(&0x1A2B_3C4D_u32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&(-1i64).to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());

    // IDB (20 bytes): type=1, len=20, linktype=1 (Ethernet), reserved=0, snaplen=65535, trailing len=20
    ng.extend_from_slice(&1u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&65535u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());

    // Ethernet (14) + IPv4 (20) + TCP (20) + MagicHome 4-byte payload (71 23 0F A3) = 58 bytes (padded to 60)
    let app_payload = [0x71_u8, 0x23, 0x0F, 0xA3];
    let mut eth = vec![0u8; 14];
    eth[12] = 0x08;
    eth[13] = 0x00; // IPv4
    let ip_total = (20 + 20 + app_payload.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45; // v4, IHL=5 (20 bytes)
    ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
    ip[9] = 6; // TCP
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&51234u16.to_be_bytes()); // src port
    tcp[2..4].copy_from_slice(&5577u16.to_be_bytes()); // dst port (MagicHome)
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    let mut frame = Vec::new();
    frame.extend_from_slice(&eth);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame.extend_from_slice(&app_payload);

    let pad_len = (4 - (frame.len() % 4)) % 4;
    let epb_len = (32 + frame.len() + pad_len) as u32;
    ng.extend_from_slice(&6u32.to_le_bytes()); // EPB
    ng.extend_from_slice(&epb_len.to_le_bytes());
    ng.extend_from_slice(&0u32.to_le_bytes()); // iface 0
    ng.extend_from_slice(&0u32.to_le_bytes()); // ts high
    ng.extend_from_slice(&12345u32.to_le_bytes()); // ts low
    ng.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // cap_len
    ng.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // orig_len
    ng.extend_from_slice(&frame);
    ng.resize(ng.len() + pad_len, 0);
    ng.extend_from_slice(&epb_len.to_le_bytes());

    let sess = parse_pcapng(&ng, None).expect("must parse PCAPNG Ethernet TCP");
    assert_eq!(sess.packets.len(), 1);
    assert_eq!(sess.packets[0].endpoint, "tcp:5577");
    assert_eq!(sess.packets[0].payload, app_payload);

    // Saleae Logic CSV byte-stream with inter-frame gap (>5ms)
    let csv = "\
Time [s],Channel,Value
0.0010,TX,0x7E
0.0012,TX,0x01
0.0014,TX,0xFF
0.0200,RX,0x7E
0.0202,RX,0x91
";
    let csv_sess = parse_logic_csv(csv).expect("must parse Saleae Logic CSV");
    assert_eq!(csv_sess.packets.len(), 2);
    assert_eq!(csv_sess.packets[0].payload, vec![0x7E, 0x01, 0xFF]);
    assert_eq!(csv_sess.packets[1].payload, vec![0x7E, 0x91]);
}
