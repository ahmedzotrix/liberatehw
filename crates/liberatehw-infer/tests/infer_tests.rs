#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use liberatehw_capture::{ActionLabel, ActionValue, CaptureSession, Direction};
use liberatehw_checksum::{ChecksumAlgorithm, Endianness, compute, crc16_catalog};
use liberatehw_infer::{InferError, infer_protocol};
use liberatehw_spec::{FieldKind, TransportKind};

#[test]
fn test_infers_rgb_lamp_with_handshake_u16_kelvin_and_crc16_modbus() {
    let modbus = ChecksumAlgorithm::Crc16(
        crc16_catalog()
            .into_iter()
            .find(|p| p.name == "CRC-16/MODBUS")
            .unwrap(),
    );

    let make_pkt = |opcode: u8, payload: &[u8]| -> Vec<u8> {
        let mut frame = vec![0xAA, 0x55, opcode];
        frame.extend_from_slice(payload);
        let crc = compute(&modbus, &frame[2..], Endianness::Little);
        frame.extend_from_slice(&crc);
        frame
    };

    let mut session = CaptureSession::new("lamp-1", "LuminaGlow Lamp", TransportKind::BleGatt);
    let ep = "att:0x0025";

    // Handshake init + ACK
    session.push_packet(
        100,
        Direction::HostToDevice,
        ep,
        vec![0xAA, 0x55, 0x00, 0x48, 0x49],
        Some(ActionLabel {
            action_id: "handshake_hello".to_string(),
            value: ActionValue::Init,
        }),
    );
    session.push_packet(
        120,
        Direction::DeviceToHost,
        ep,
        vec![0xAA, 0x55, 0x80, 0x01],
        None,
    );

    // Power toggle (opcode 0x01)
    for (i, on) in [false, true].into_iter().enumerate() {
        session.push_packet(
            200 + i as u64 * 100,
            Direction::HostToDevice,
            ep,
            make_pkt(0x01, &[u8::from(on)]),
            Some(ActionLabel {
                action_id: "power".to_string(),
                value: ActionValue::Toggle(on),
            }),
        );
        session.push_packet(
            220 + i as u64 * 100,
            Direction::DeviceToHost,
            ep,
            vec![0xAA, 0x55, 0x81, 0x00],
            None,
        );
    }

    // Brightness slider 0..100 -> 0..255 (opcode 0x02)
    for (i, pct) in [0.0_f64, 25.0, 50.0, 75.0, 100.0].into_iter().enumerate() {
        let raw = (pct * 255.0 / 100.0).round() as u8;
        session.push_packet(
            500 + i as u64 * 100,
            Direction::HostToDevice,
            ep,
            make_pkt(0x02, &[raw]),
            Some(ActionLabel {
                action_id: "brightness".to_string(),
                value: ActionValue::Slider(pct),
            }),
        );
    }

    // RGB Color (opcode 0x03)
    for (i, (r, g, b)) in [(255, 0, 0), (0, 255, 0), (0, 0, 255), (128, 64, 200)]
        .into_iter()
        .enumerate()
    {
        session.push_packet(
            1200 + i as u64 * 100,
            Direction::HostToDevice,
            ep,
            make_pkt(0x03, &[r, g, b]),
            Some(ActionLabel {
                action_id: "color".to_string(),
                value: ActionValue::Rgb { r, g, b },
            }),
        );
    }

    // Kelvin u16 Big-Endian (opcode 0x04)
    for (i, k) in [2700u16, 3500, 4800, 6500].into_iter().enumerate() {
        session.push_packet(
            2000 + i as u64 * 100,
            Direction::HostToDevice,
            ep,
            make_pkt(0x04, &k.to_be_bytes()),
            Some(ActionLabel {
                action_id: "kelvin".to_string(),
                value: ActionValue::Slider(f64::from(k)),
            }),
        );
    }

    let report = infer_protocol(&session).expect("lamp inference must succeed");
    assert_eq!(report.spec.handshake.len(), 1);
    assert_eq!(
        report.spec.handshake[0].expected_rx_prefix_hex.as_deref(),
        Some("AA 55 80 01")
    );
    assert_eq!(report.spec.commands.len(), 4);
    assert!(
        (report.overall_reencode_ratio - 1.0).abs() < 1e-6,
        "expected 100% reencode match, got {}",
        report.overall_reencode_ratio
    );

    let kelvin_cmd = report.spec.command("set_kelvin").unwrap();
    assert_eq!(
        kelvin_cmd.fields[0].kind,
        FieldKind::UInt {
            bytes: 2,
            endian: Endianness::Big
        }
    );
    assert_eq!(
        kelvin_cmd
            .checksum
            .as_ref()
            .unwrap()
            .algorithm
            .display_name(),
        "CRC-16/MODBUS"
    );
}

#[test]
fn test_infers_unified_keyboard_frame_with_bitflags_enum_counter_and_xor8() {
    let mut session = CaptureSession::new("kbd", "KryptonPad", TransportKind::UsbHid);
    let ep = "usb:ep0x02";

    let mut seq = 10u8;
    let mut flags: u8;
    let mut profile = 0u8;

    let emit =
        |s: &mut CaptureSession, seq: &mut u8, flags: u8, profile: u8, action: ActionLabel| {
            let mut frame = vec![0x5A, 0x10, *seq, flags, profile, 0x00, 0x00];
            let chk = compute(&ChecksumAlgorithm::Xor8, &frame, Endianness::Big);
            frame.extend_from_slice(&chk);
            *seq = seq.wrapping_add(1);
            s.push_packet(0, Direction::HostToDevice, ep, frame, Some(action));
        };

    // Toggle bit 0 (caps_lock)
    flags = 0b0000_0000;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "caps_lock".into(),
            value: ActionValue::Toggle(false),
        },
    );
    flags = 0b0000_0001;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "caps_lock".into(),
            value: ActionValue::Toggle(true),
        },
    );

    // Toggle bit 1 (game_mode)
    flags = 0b0000_0001;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "game_mode".into(),
            value: ActionValue::Toggle(false),
        },
    );
    flags = 0b0000_0011;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "game_mode".into(),
            value: ActionValue::Toggle(true),
        },
    );

    // Toggle bit 2 (backlight)
    flags = 0b0000_0011;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "backlight".into(),
            value: ActionValue::Toggle(false),
        },
    );
    flags = 0b0000_0111;
    emit(
        &mut session,
        &mut seq,
        flags,
        profile,
        ActionLabel {
            action_id: "backlight".into(),
            value: ActionValue::Toggle(true),
        },
    );

    // Switch profiles
    for (name, code) in [("work", 0u8), ("gaming", 1), ("studio", 2)] {
        profile = code;
        emit(
            &mut session,
            &mut seq,
            flags,
            profile,
            ActionLabel {
                action_id: "profile".into(),
                value: ActionValue::Enum(name.into()),
            },
        );
    }

    let report = infer_protocol(&session).expect("keyboard inference must succeed");
    assert_eq!(report.spec.commands.len(), 1);
    let cmd = &report.spec.commands[0];
    assert_eq!(
        cmd.checksum.as_ref().unwrap().algorithm,
        ChecksumAlgorithm::Xor8
    );
    assert!(
        cmd.fields
            .iter()
            .any(|f| f.name == "caps_lock" && f.kind == FieldKind::BitFlag { bit: 0 })
    );
    assert!(
        cmd.fields
            .iter()
            .any(|f| f.name == "game_mode" && f.kind == FieldKind::BitFlag { bit: 1 })
    );
    assert!(
        cmd.fields
            .iter()
            .any(|f| f.name == "backlight" && f.kind == FieldKind::BitFlag { bit: 2 })
    );
    assert!(
        cmd.fields
            .iter()
            .any(|f| matches!(f.kind, FieldKind::SequenceCounter { .. }) && f.offset == 2)
    );
    assert!(
        cmd.fields
            .iter()
            .any(|f| f.name == "profile" && matches!(f.kind, FieldKind::Enum { .. }))
    );
    assert!((report.overall_reencode_ratio - 1.0).abs() < 1e-6);
}

#[test]
fn test_infers_ble_scale_telemetry_le_u16_scale_and_sum8() {
    let mut session = CaptureSession::new("scale", "AuraScale", TransportKind::BleGatt);
    let readings: [(f64, f64, bool); 5] = [
        (42.50, 95.0, false),
        (60.15, 90.0, false),
        (72.45, 85.0, true),
        (88.90, 80.0, true),
        (101.20, 75.0, true),
    ];

    for (i, (kg, batt, stable)) in readings.into_iter().enumerate() {
        let raw_w = (kg * 100.0).round() as u16;
        let mut frame = vec![0x55, 0xAA];
        frame.extend_from_slice(&raw_w.to_le_bytes());
        frame.push(batt as u8);
        frame.push(u8::from(stable));
        let chk = compute(&ChecksumAlgorithm::Sum8, &frame, Endianness::Big);
        frame.extend_from_slice(&chk);

        let mut map = BTreeMap::new();
        map.insert("weight_kg".to_string(), kg);
        map.insert("battery_pct".to_string(), batt);
        map.insert("stable".to_string(), if stable { 1.0 } else { 0.0 });

        session.push_packet(
            i as u64 * 1000,
            Direction::DeviceToHost,
            "att:0x0028",
            frame,
            Some(ActionLabel {
                action_id: "weight_telemetry".to_string(),
                value: ActionValue::Telemetry(map),
            }),
        );
    }

    let report = infer_protocol(&session).unwrap();
    assert_eq!(report.spec.telemetry.len(), 1);
    let tel = &report.spec.telemetry[0];
    assert_eq!(
        tel.checksum.as_ref().unwrap().algorithm,
        ChecksumAlgorithm::Sum8
    );
    let weight = tel.fields.iter().find(|f| f.name == "weight_kg").unwrap();
    assert_eq!(
        weight.kind,
        FieldKind::UInt {
            bytes: 2,
            endian: Endianness::Little
        }
    );
    assert_eq!(weight.scale, Some(0.01));
}

#[test]
fn test_infer_aborts_cleanly_on_encrypted_session() {
    // Review Focus #1
    let mut encrypted = CaptureSession::new("enc", "Encrypted Device", TransportKind::BleGatt);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in 0..16 {
        let mut pkt = Vec::with_capacity(32);
        for _ in 0..32 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            pkt.push((state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        encrypted.push_packet(i * 1000, Direction::HostToDevice, "att:0x0010", pkt, None);
    }

    let err = infer_protocol(&encrypted).unwrap_err();
    assert!(matches!(err, InferError::EncryptionDetected(_)));
}
