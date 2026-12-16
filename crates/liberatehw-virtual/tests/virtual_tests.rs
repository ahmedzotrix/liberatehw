#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use liberatehw_checksum::{ChecksumAlgorithm, ChecksumPlacement, Endianness};
use liberatehw_spec::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FieldValue, FrameChecksumSpec, HWSPEC_VERSION, HwSpec, SafetyBounds, TransportKind,
    encode_command,
};
use liberatehw_transport::{LanUdpAdapter, TransportAdapter};
use liberatehw_virtual::{
    BreezeNetSmartAc, ChaosProfile, KryptonPadKeyboard, LuminaGlowLamp, NovaRingSmartSensor,
    SpecTwinRuntime, VirtualDevice, builtin_device_catalog, spawn_tcp_twin, spawn_udp_twin,
    spawn_usbip_twin,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn simple_ac_spec() -> HwSpec {
    HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "ac-twin".to_string(),
            name: "AC Twin".to_string(),
            vendor: "Test".to_string(),
            model: "AC1".to_string(),
            category: DeviceCategory::Climate,
            description: String::new(),
            transport: TransportKind::LanUdp,
            fingerprint: DeviceFingerprint::default(),
        },
        handshake: vec![],
        commands: vec![CommandSpec {
            id: "set_ac".to_string(),
            name: "Set AC".to_string(),
            endpoint: "udp:55443".to_string(),
            frame_len: 5,
            template_hex: "7E 01 00 00 00".to_string(),
            constant_mask: vec![true, true, false, false, false],
            fields: vec![FieldSpec {
                name: "temp".to_string(),
                label: "Temp".to_string(),
                offset: 2,
                kind: FieldKind::UInt {
                    bytes: 1,
                    endian: Endianness::Big,
                },
                raw_min: Some(0),
                raw_max: Some(14),
                ui_min: Some(16.0),
                ui_max: Some(30.0),
                unit: Some("C".to_string()),
                scale: None,
                value_offset: None,
                default_value: Some(FieldValue::Float(22.0)),
            }],
            checksum: Some(FrameChecksumSpec {
                algorithm: ChecksumAlgorithm::Fletcher16,
                placement: ChecksumPlacement {
                    range_start: 0,
                    trailer_bytes: 0,
                    field_len: 2,
                    endian: Endianness::Big,
                },
            }),
            expected_ack_prefix_hex: Some("7E 81 00".to_string()),
        }],
        telemetry: vec![],
        safety: SafetyBounds::default(),
    }
}

#[test]
fn test_builtin_catalog_and_guided_captures_non_empty() {
    assert_eq!(builtin_device_catalog().len(), 5);
    let mut lamp = LuminaGlowLamp::new();
    let cap_lamp = lamp.run_vendor_guided_capture();
    assert!(cap_lamp.packets.len() >= 15);

    let mut kbd = KryptonPadKeyboard::new();
    let cap_kbd = kbd.run_vendor_guided_capture();
    assert!(cap_kbd.packets.len() >= 10);

    let mut ac = BreezeNetSmartAc::new();
    let cap_ac = ac.run_vendor_guided_capture();
    assert!(cap_ac.packets.len() >= 15);

    let mut ring = NovaRingSmartSensor::new();
    let cap_ring = ring.run_vendor_guided_capture();
    assert!(cap_ring.packets.len() >= 15);
}

#[test]
fn test_generic_spec_twin_maintains_state_and_rejects_bad_checksum() {
    let spec = simple_ac_spec();
    let mut twin = SpecTwinRuntime::from_spec(spec.clone(), ChaosProfile::default());

    let mut vals = BTreeMap::new();
    vals.insert("temp".to_string(), FieldValue::Float(26.0));
    let frame = encode_command(&spec, "set_ac", &vals, None).unwrap();

    let ack = twin.handle_tx("udp:55443", &frame);
    assert_eq!(ack, Some(vec![0x7E, 0x81, 0x00]));
    assert_eq!(twin.metrics().valid_commands, 1);
    assert_eq!(twin.state().get("temp"), Some(&FieldValue::Float(26.0)));

    // Corrupt checksum -> must reject!
    let mut corrupt = frame;
    corrupt[4] ^= 0xFF;
    let nack = twin.handle_tx("udp:55443", &corrupt);
    assert_eq!(nack, Some(vec![0xFF, 0x02]));
    assert_eq!(twin.metrics().rejected_packets, 1);
}

#[test]
fn test_chaos_profile_injects_deterministic_seeded_packet_drops() {
    let spec = simple_ac_spec();
    let mut vals = BTreeMap::new();
    vals.insert("temp".to_string(), FieldValue::Float(20.0));
    let frame = encode_command(&spec, "set_ac", &vals, None).unwrap();

    let chaos = ChaosProfile {
        seed: 42,
        latency_ms: 0,
        drop_rate: 0.5,
        corrupt_checksum_rate: 0.0,
    };
    let mut twin_a = SpecTwinRuntime::from_spec(spec.clone(), chaos.clone());
    let mut twin_b = SpecTwinRuntime::from_spec(spec, chaos);

    let seq_a: Vec<bool> = (0..20)
        .map(|_| twin_a.handle_tx("udp", &frame).is_none())
        .collect();
    let seq_b: Vec<bool> = (0..20)
        .map(|_| twin_b.handle_tx("udp", &frame).is_none())
        .collect();

    assert_eq!(
        seq_a, seq_b,
        "seeded chaos drops must be 100% deterministic"
    );
    assert!(
        seq_a.iter().any(|&d| d),
        "50% drop rate must drop some packets"
    );
    assert!(
        seq_a.iter().any(|&d| !d),
        "50% drop rate must allow some packets"
    );
}

#[tokio::test]
async fn test_twin_udp_server_responds_to_external_client() {
    let spec = simple_ac_spec();
    let handle = spawn_udp_twin(
        "127.0.0.1:0".parse().unwrap(),
        spec.clone(),
        ChaosProfile::default(),
    )
    .await
    .unwrap();

    let mut client = LanUdpAdapter::connect(handle.local_addr, Duration::from_secs(1))
        .await
        .unwrap();
    let mut vals = BTreeMap::new();
    vals.insert("temp".to_string(), FieldValue::Float(28.0));
    let frame = encode_command(&spec, "set_ac", &vals, None).unwrap();

    let ack = client.send("udp", &frame).await.unwrap();
    assert_eq!(ack, Some(vec![0x7E, 0x81, 0x00]));

    let state = handle.runtime.lock().await.state().clone();
    assert_eq!(state.get("temp"), Some(&FieldValue::Float(28.0)));
    handle.stop();
}

#[tokio::test]
async fn test_twin_tcp_and_usbip_v1_1_1_protocol_roundtrip() {
    let spec = simple_ac_spec();
    let mut vals = BTreeMap::new();
    vals.insert("temp".to_string(), FieldValue::Float(29.0));
    let frame = encode_command(&spec, "set_ac", &vals, None).unwrap();

    // 1. TCP Twin round-trip
    let tcp_handle = spawn_tcp_twin(
        "127.0.0.1:0".parse().unwrap(),
        spec.clone(),
        ChaosProfile::default(),
    )
    .await
    .unwrap();
    let mut tcp = TcpStream::connect(tcp_handle.local_addr).await.unwrap();
    tcp.write_all(&frame).await.unwrap();
    let mut buf = [0u8; 32];
    let n = tcp.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], &[0x7E, 0x81, 0x00]);
    tcp_handle.stop();

    // 2. USB/IP v1.1.1 Twin: OP_REQ_DEVLIST -> OP_REQ_IMPORT -> OUT URB -> IN URB
    let usbip_handle = spawn_usbip_twin(
        "127.0.0.1:0".parse().unwrap(),
        spec,
        ChaosProfile::default(),
    )
    .await
    .unwrap();

    // DEVLIST check
    {
        let mut s = TcpStream::connect(usbip_handle.local_addr).await.unwrap();
        let mut req = Vec::new();
        req.extend_from_slice(&0x0111u16.to_be_bytes());
        req.extend_from_slice(&0x8005u16.to_be_bytes());
        req.extend_from_slice(&0u32.to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut hdr = [0u8; 12];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u16::from_be_bytes([hdr[0], hdr[1]]), 0x0111);
        assert_eq!(u16::from_be_bytes([hdr[2], hdr[3]]), 0x0005); // OP_REP_DEVLIST
        assert_eq!(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]), 1);
    }

    // IMPORT "1-1" + SUBMIT OUT URB + SUBMIT IN URB
    {
        let mut s = TcpStream::connect(usbip_handle.local_addr).await.unwrap();
        let mut imp = Vec::new();
        imp.extend_from_slice(&0x0111u16.to_be_bytes());
        imp.extend_from_slice(&0x8003u16.to_be_bytes());
        imp.extend_from_slice(&0u32.to_be_bytes());
        let mut busid = [0u8; 32];
        busid[..3].copy_from_slice(b"1-1");
        imp.extend_from_slice(&busid);
        s.write_all(&imp).await.unwrap();

        let mut imp_rep = [0u8; 320];
        s.read_exact(&mut imp_rep).await.unwrap();
        assert_eq!(u16::from_be_bytes([imp_rep[2], imp_rep[3]]), 0x0003); // OP_REP_IMPORT
        assert_eq!(
            u32::from_be_bytes([imp_rep[4], imp_rep[5], imp_rep[6], imp_rep[7]]),
            0
        );

        // OUT URB carrying `frame`
        let mut urb_out = vec![0u8; 48];
        urb_out[0..4].copy_from_slice(&1u32.to_be_bytes()); // USBIP_CMD_SUBMIT
        urb_out[4..8].copy_from_slice(&10u32.to_be_bytes()); // seqnum
        urb_out[12..16].copy_from_slice(&0u32.to_be_bytes()); // DIR_OUT
        urb_out[16..20].copy_from_slice(&1u32.to_be_bytes()); // ep 1
        urb_out[24..28].copy_from_slice(&(frame.len() as u32).to_be_bytes());
        urb_out.extend_from_slice(&frame);
        s.write_all(&urb_out).await.unwrap();

        let mut ret_out = [0u8; 48];
        s.read_exact(&mut ret_out).await.unwrap();
        assert_eq!(
            u32::from_be_bytes([ret_out[0], ret_out[1], ret_out[2], ret_out[3]]),
            3
        ); // RET_SUBMIT

        // IN URB reading ACK reply
        let mut urb_in = vec![0u8; 48];
        urb_in[0..4].copy_from_slice(&1u32.to_be_bytes());
        urb_in[4..8].copy_from_slice(&11u32.to_be_bytes());
        urb_in[12..16].copy_from_slice(&1u32.to_be_bytes()); // DIR_IN
        urb_in[16..20].copy_from_slice(&1u32.to_be_bytes()); // ep 1
        urb_in[24..28].copy_from_slice(&64u32.to_be_bytes());
        s.write_all(&urb_in).await.unwrap();

        let mut ret_in = [0u8; 48];
        s.read_exact(&mut ret_in).await.unwrap();
        let actual = u32::from_be_bytes([ret_in[24], ret_in[25], ret_in[26], ret_in[27]]) as usize;
        let mut ack = vec![0u8; actual];
        s.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, vec![0x7E, 0x81, 0x00]);
    }

    let state = usbip_handle.runtime.lock().await.state().clone();
    assert_eq!(state.get("temp"), Some(&FieldValue::Float(29.0)));
    usbip_handle.stop();
}
