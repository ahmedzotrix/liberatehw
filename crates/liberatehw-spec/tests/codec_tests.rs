#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use liberatehw_checksum::{ChecksumAlgorithm, ChecksumPlacement, Endianness, crc16_catalog};
use liberatehw_spec::{
    CodecError, CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind,
    FieldSpec, FieldValue, FrameChecksumSpec, HWSPEC_VERSION, HwSpec, SafetyBounds, TelemetrySpec,
    TransportKind, ValidationError, decode_command, decode_telemetry, encode_command,
    encode_telemetry,
};

fn sample_lamp_spec() -> HwSpec {
    let modbus = crc16_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-16/MODBUS")
        .unwrap();

    HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "luminaglow-rgb-1".to_string(),
            name: "LuminaGlow Smart Lamp".to_string(),
            vendor: "Lumina".to_string(),
            model: "LG-100".to_string(),
            category: DeviceCategory::Lighting,
            description: "BLE RGB + Brightness lamp".to_string(),
            transport: TransportKind::BleGatt,
            fingerprint: DeviceFingerprint {
                ble_service_uuids: vec!["0000ffe0-0000-1000-8000-00805f9b34fb".to_string()],
                ble_name_prefix: Some("LuminaGlow".to_string()),
                ..Default::default()
            },
        },
        handshake: vec![],
        commands: vec![CommandSpec {
            id: "set_light".to_string(),
            name: "Set Light".to_string(),
            endpoint: "0000ffe1-0000-1000-8000-00805f9b34fb".to_string(),
            frame_len: 10,
            template_hex: "AA 55 02 00 00 00 00 00 00 00".to_string(),
            constant_mask: vec![
                true, true, true, false, false, false, false, false, false, false,
            ],
            fields: vec![
                FieldSpec {
                    name: "brightness".to_string(),
                    label: "Brightness".to_string(),
                    offset: 3,
                    kind: FieldKind::UInt {
                        bytes: 1,
                        endian: Endianness::Big,
                    },
                    raw_min: Some(0),
                    raw_max: Some(255),
                    ui_min: Some(0.0),
                    ui_max: Some(100.0),
                    unit: Some("%".to_string()),
                    scale: None,
                    value_offset: None,
                    default_value: Some(FieldValue::Float(50.0)),
                },
                FieldSpec {
                    name: "color".to_string(),
                    label: "RGB Color".to_string(),
                    offset: 4,
                    kind: FieldKind::ColorRgb,
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
                FieldSpec {
                    name: "seq".to_string(),
                    label: "Sequence".to_string(),
                    offset: 7,
                    kind: FieldKind::SequenceCounter {
                        bytes: 1,
                        endian: Endianness::Big,
                    },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
            ],
            checksum: Some(FrameChecksumSpec {
                algorithm: ChecksumAlgorithm::Crc16(modbus),
                placement: ChecksumPlacement {
                    range_start: 2,
                    trailer_bytes: 0,
                    field_len: 2,
                    endian: Endianness::Little,
                },
            }),
            expected_ack_prefix_hex: Some("AA 55 82".to_string()),
        }],
        telemetry: vec![TelemetrySpec {
            id: "weight_reading".to_string(),
            name: "Weight Reading".to_string(),
            endpoint: "0000ffe2-0000-1000-8000-00805f9b34fb".to_string(),
            min_len: 6,
            match_prefix_hex: "55 AA".to_string(),
            fields: vec![
                FieldSpec {
                    name: "weight_kg".to_string(),
                    label: "Weight".to_string(),
                    offset: 2,
                    kind: FieldKind::UInt {
                        bytes: 2,
                        endian: Endianness::Little,
                    },
                    raw_min: Some(0),
                    raw_max: Some(20000),
                    ui_min: None,
                    ui_max: None,
                    unit: Some("kg".to_string()),
                    scale: Some(0.01),
                    value_offset: None,
                    default_value: None,
                },
                FieldSpec {
                    name: "stable".to_string(),
                    label: "Stable".to_string(),
                    offset: 4,
                    kind: FieldKind::BitFlag { bit: 0 },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
                FieldSpec {
                    name: "low_battery".to_string(),
                    label: "Low Battery".to_string(),
                    offset: 4,
                    kind: FieldKind::BitFlag { bit: 1 },
                    raw_min: None,
                    raw_max: None,
                    ui_min: None,
                    ui_max: None,
                    unit: None,
                    scale: None,
                    value_offset: None,
                    default_value: None,
                },
            ],
            checksum: Some(FrameChecksumSpec {
                algorithm: ChecksumAlgorithm::Sum8,
                placement: ChecksumPlacement {
                    range_start: 0,
                    trailer_bytes: 0,
                    field_len: 1,
                    endian: Endianness::Big,
                },
            }),
        }],
        safety: SafetyBounds::default(),
    }
}

#[test]
fn test_valid_rgb_lamp_hwspec_roundtrip_yaml() {
    let spec = sample_lamp_spec();
    spec.validate().expect("sample spec must be valid");
    let yaml = spec.to_yaml().unwrap();
    let parsed = HwSpec::from_yaml_validated(&yaml).unwrap();
    assert_eq!(parsed, spec);
}

#[test]
fn test_rejects_overlapping_mutable_fields_and_checksum() {
    let mut spec = sample_lamp_spec();
    // Push brightness into checksum offset 8
    spec.commands[0].fields[0].offset = 8;
    let errs = spec.validate().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::FieldOverlapsChecksum { byte: 8, .. }))
    );
}

#[test]
fn test_rejects_out_of_bounds_bit_offsets_and_invalid_ranges() {
    let mut spec = sample_lamp_spec();
    spec.telemetry[0].fields[1].kind = FieldKind::BitFlag { bit: 9 };
    spec.commands[0].fields[0].raw_min = Some(200);
    spec.commands[0].fields[0].raw_max = Some(100);
    let errs = spec.validate().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::BitIndexOutOfRange { bit: 9, .. }))
    );
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidRange { .. }))
    );
}

#[test]
fn test_encode_decode_rgb_color_and_scaled_brightness_with_crc16() {
    let spec = sample_lamp_spec();
    let mut values = BTreeMap::new();
    values.insert("brightness".to_string(), FieldValue::Float(100.0));
    values.insert(
        "color".to_string(),
        FieldValue::Rgb {
            r: 0x12,
            g: 0xAB,
            b: 0xF0,
        },
    );

    let frame = encode_command(&spec, "set_light", &values, Some(255)).unwrap();
    assert_eq!(frame.len(), 10);
    assert_eq!(&frame[..3], &[0xAA, 0x55, 0x02]);
    assert_eq!(frame[3], 0xFF);
    assert_eq!(&frame[4..7], &[0x12, 0xAB, 0xF0]);
    assert_eq!(frame[7], 0xFF);

    let decoded = decode_command(&spec, "set_light", &frame).unwrap();
    assert_eq!(
        decoded.get("color"),
        Some(&FieldValue::Rgb {
            r: 0x12,
            g: 0xAB,
            b: 0xF0
        })
    );
    assert_eq!(decoded.get("seq"), Some(&FieldValue::UInt(255)));

    // Sequence counter wraps cleanly at u8 boundary
    let frame_wrapped = encode_command(&spec, "set_light", &values, Some(256)).unwrap();
    assert_eq!(frame_wrapped[7], 0x00);
}

#[test]
fn test_encode_decode_bitpacked_flags_and_little_endian_u16_telemetry() {
    let spec = sample_lamp_spec();
    let mut values = BTreeMap::new();
    values.insert("weight_kg".to_string(), FieldValue::Float(72.45));
    values.insert("stable".to_string(), FieldValue::Bool(true));
    values.insert("low_battery".to_string(), FieldValue::Bool(false));

    let raw = encode_telemetry(&spec, "weight_reading", &values).unwrap();
    assert_eq!(&raw[0..2], &[0x55, 0xAA]);
    // 7245 = 0x1C4D -> LE [0x4D, 0x1C]
    assert_eq!(&raw[2..4], &[0x4D, 0x1C]);
    assert_eq!(raw[4], 0b0000_0001);

    let decoded = decode_telemetry(&spec, &raw).unwrap();
    assert_eq!(decoded.checksum_valid, Some(true));
    assert_eq!(decoded.fields.get("stable"), Some(&FieldValue::Bool(true)));
    assert_eq!(
        decoded.fields.get("low_battery"),
        Some(&FieldValue::Bool(false))
    );
    if let Some(FieldValue::Float(w)) = decoded.fields.get("weight_kg") {
        assert!((*w - 72.45).abs() < 0.001);
    } else {
        panic!("expected float weight_kg");
    }

    // Corrupt checksum byte -> must reject
    let mut corrupt = raw;
    corrupt[5] ^= 0xFF;
    let err = decode_telemetry(&spec, &corrupt).unwrap_err();
    assert!(matches!(err, CodecError::InvalidChecksum { .. }));
}

#[test]
fn test_exported_json_schema_is_valid_json() {
    let schema_text = include_str!("../../../docs/hwspec-v1.schema.json");
    let parsed: serde_json::Value = serde_json::from_str(schema_text).unwrap();
    assert_eq!(parsed["title"], "LiberateHW .hwspec v1");
}

#[test]
fn test_float32_ascii_decode_any_frame_and_spec_diff() {
    use liberatehw_spec::{decode_any_frame, diff_specs};

    let mut spec = sample_lamp_spec();
    spec.commands.push(CommandSpec {
        id: "set_calib".to_string(),
        name: "Set Calibration".to_string(),
        endpoint: "uart:115200".to_string(),
        frame_len: 12,
        template_hex: "AA 55 09 00 00 00 00 43 48 31 00 00".to_string(),
        constant_mask: vec![
            true, true, true, false, false, false, false, false, false, false, false, false,
        ],
        fields: vec![
            FieldSpec {
                name: "gain".to_string(),
                label: "Gain".to_string(),
                offset: 3,
                kind: FieldKind::Float32 {
                    endian: Endianness::Little,
                },
                raw_min: None,
                raw_max: None,
                ui_min: Some(0.1),
                ui_max: Some(10.0),
                unit: Some("x".to_string()),
                scale: None,
                value_offset: None,
                default_value: Some(FieldValue::Float(1.5)),
            },
            FieldSpec {
                name: "tag".to_string(),
                label: "Channel Tag".to_string(),
                offset: 7,
                kind: FieldKind::AsciiString { len: 4 },
                raw_min: None,
                raw_max: None,
                ui_min: None,
                ui_max: None,
                unit: None,
                scale: None,
                value_offset: None,
                default_value: Some(FieldValue::Text("CH1".to_string())),
            },
        ],
        checksum: Some(FrameChecksumSpec {
            algorithm: ChecksumAlgorithm::Xor8,
            placement: ChecksumPlacement {
                range_start: 0,
                trailer_bytes: 0,
                field_len: 1,
                endian: Endianness::Big,
            },
        }),
        expected_ack_prefix_hex: None,
    });
    spec.validate()
        .expect("spec with Float32 + AsciiString must be valid");

    let mut vals = BTreeMap::new();
    vals.insert("gain".to_string(), FieldValue::Float(2.25));
    vals.insert("tag".to_string(), FieldValue::Text("OUT2".to_string()));
    let mut frame = encode_command(&spec, "set_calib", &vals, None).unwrap();
    let decoded = decode_any_frame(&spec, &frame).expect("must dissect valid frame");
    assert_eq!(decoded.matched_id, "set_calib");
    assert_eq!(decoded.checksum.as_ref().map(|c| c.valid), Some(true));
    assert_eq!(
        decoded.fields.get("tag"),
        Some(&FieldValue::Text("OUT2".to_string()))
    );
    if let Some(FieldValue::Float(g)) = decoded.fields.get("gain") {
        assert!((*g - 2.25).abs() < 1e-5);
    } else {
        panic!("expected float gain");
    }

    // Corrupt checksum byte — decode_any_frame must still decode fields and flag checksum invalid!
    let last = frame.len() - 1;
    frame[last] ^= 0xFF;
    let bad = decode_any_frame(&spec, &frame).expect("must dissect frame with bad checksum");
    assert_eq!(bad.checksum.as_ref().map(|c| c.valid), Some(false));

    // Spec diff test
    let old = sample_lamp_spec();
    let d = diff_specs(&old, &spec);
    assert!(!d.is_empty());
    assert_eq!(d.added_commands, vec!["set_calib".to_string()]);
    assert!(d.format_summary().contains("+ command: set_calib"));
}
