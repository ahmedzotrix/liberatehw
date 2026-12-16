#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use liberatehw_checksum::Endianness;
use liberatehw_safety::{SafetyGuard, SafetyPolicy, SafetyViolation, generate_safe_probes};
use liberatehw_spec::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FieldValue, HWSPEC_VERSION, HwSpec, SafetyBounds, TransportKind,
};

fn test_spec() -> HwSpec {
    HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "lamp".to_string(),
            name: "Lamp".to_string(),
            vendor: "Test".to_string(),
            model: "T1".to_string(),
            category: DeviceCategory::Lighting,
            description: String::new(),
            transport: TransportKind::BleGatt,
            fingerprint: DeviceFingerprint::default(),
        },
        handshake: vec![],
        commands: vec![CommandSpec {
            id: "set_brightness".to_string(),
            name: "Set Brightness".to_string(),
            endpoint: "att:0x0025".to_string(),
            frame_len: 4,
            template_hex: "AA 55 02 80".to_string(),
            constant_mask: vec![true, true, true, false],
            fields: vec![FieldSpec {
                name: "brightness".to_string(),
                label: "Brightness".to_string(),
                offset: 3,
                kind: FieldKind::UInt {
                    bytes: 1,
                    endian: Endianness::Big,
                },
                raw_min: Some(10),
                raw_max: Some(200),
                ui_min: Some(10.0),
                ui_max: Some(80.0),
                unit: Some("%".to_string()),
                scale: None,
                value_offset: None,
                default_value: None,
            }],
            checksum: None,
            expected_ack_prefix_hex: None,
        }],
        telemetry: vec![],
        safety: SafetyBounds::default(),
    }
}

#[test]
fn test_blocks_usb_dfu_and_bootloader_signature_packets() {
    let spec = test_spec();
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    let cmd = &spec.commands[0];
    let vals = BTreeMap::new();

    // USB DFU prefix 0xFE 0x01
    let err = guard
        .validate_probe(cmd, &vals, &[0xFE, 0x01, 0x02, 0x50])
        .unwrap_err();
    assert!(matches!(err, SafetyViolation::ForbiddenSignature { .. }));

    // Bootloader ASCII 'BOOT'
    let err2 = guard.validate_probe(cmd, &vals, b"BOOT").unwrap_err();
    assert!(matches!(err2, SafetyViolation::ForbiddenSignature { .. }));
}

#[test]
fn test_blocks_mutation_of_constant_opcode_byte() {
    let spec = test_spec();
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    let cmd = &spec.commands[0];
    let vals = BTreeMap::new();

    // Mutate constant opcode byte 2 from 0x02 -> 0x99
    let err = guard
        .validate_probe(cmd, &vals, &[0xAA, 0x55, 0x99, 0x80])
        .unwrap_err();
    assert!(matches!(
        err,
        SafetyViolation::ConstantByteMutated {
            offset: 2,
            expected: 0x02,
            actual: 0x99
        }
    ));
}

#[test]
fn test_blocks_extrapolated_value_outside_observed_safe_bounds() {
    let spec = test_spec();
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    let cmd = &spec.commands[0];

    let mut vals = BTreeMap::new();
    vals.insert("brightness".to_string(), FieldValue::Float(95.0)); // > ui_max 80.0
    let err = guard
        .validate_probe(cmd, &vals, &[0xAA, 0x55, 0x02, 0xF0])
        .unwrap_err();
    assert!(matches!(err, SafetyViolation::ExtrapolationBlocked { .. }));
}

#[test]
fn test_safe_interpolation_probe_generator_produces_valid_probes() {
    let spec = test_spec();
    let probes = generate_safe_probes(&spec).unwrap();
    assert_eq!(probes.len(), 2);
    assert!(
        probes
            .iter()
            .all(|p| p.tx_bytes.starts_with(&[0xAA, 0x55, 0x02]))
    );
}

#[test]
fn test_blocks_nan_type_confusion_and_empty_constant_mask() {
    let mut spec = test_spec();
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    let cmd = &spec.commands[0];

    // NaN float must be rejected
    let mut nan_vals = BTreeMap::new();
    nan_vals.insert("brightness".to_string(), FieldValue::Float(f64::NAN));
    let err = guard
        .validate_probe(cmd, &nan_vals, &[0xAA, 0x55, 0x02, 0x50])
        .unwrap_err();
    assert!(matches!(err, SafetyViolation::InvalidFieldValue { .. }));

    // Int value out of ui_min..ui_max bounds on UInt field must be rejected
    let mut int_vals = BTreeMap::new();
    int_vals.insert("brightness".to_string(), FieldValue::Int(200));
    let err2 = guard
        .validate_probe(cmd, &int_vals, &[0xAA, 0x55, 0x02, 0x50])
        .unwrap_err();
    assert!(matches!(err2, SafetyViolation::ExtrapolationBlocked { .. }));

    // Empty constant_mask must fail closed
    spec.commands[0].constant_mask.clear();
    let err3 = guard
        .validate_probe(
            &spec.commands[0],
            &BTreeMap::new(),
            &[0xAA, 0x55, 0x02, 0x50],
        )
        .unwrap_err();
    assert!(matches!(err3, SafetyViolation::FailClosedTemplate { .. }));
}

#[test]
fn test_blocks_dfu_in_handshake_and_enforces_allow_active_probe_false() {
    let mut spec = test_spec();
    let hs = liberatehw_spec::HandshakeStep {
        name: "bad_dfu".to_string(),
        endpoint: "usb:0".to_string(),
        tx_hex: "FE 01 00 00".to_string(),
        expected_rx_prefix_hex: None,
        delay_ms: 0,
    };
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    let err = guard
        .validate_handshake_step(&hs, &[0xFE, 0x01, 0x00, 0x00])
        .unwrap_err();
    assert!(matches!(err, SafetyViolation::ForbiddenSignature { .. }));

    spec.safety.allow_active_probe = false;
    spec.commands.clear();
    let err2 = generate_safe_probes(&spec).unwrap_err();
    assert!(matches!(err2, SafetyViolation::ProbingDisabled));
}
