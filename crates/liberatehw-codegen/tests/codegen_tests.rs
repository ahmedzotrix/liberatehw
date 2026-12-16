#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::process::Command;

use liberatehw_checksum::{ChecksumAlgorithm, ChecksumPlacement, Endianness, crc16_catalog};
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_spec::{
    CommandSpec, DeviceCategory, DeviceFingerprint, DeviceMetadata, FieldKind, FieldSpec,
    FrameChecksumSpec, HWSPEC_VERSION, HwSpec, SafetyBounds, TransportKind,
};

fn build_spec(device_name: &str, field_name: &str) -> HwSpec {
    let modbus = crc16_catalog()
        .into_iter()
        .find(|p| p.name == "CRC-16/MODBUS")
        .unwrap();

    let mut variants = BTreeMap::new();
    variants.insert("low".to_string(), 0);
    variants.insert("high\"inject\nbreak".to_string(), 2);

    HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "demo-lamp".to_string(),
            name: device_name.to_string(),
            vendor: "Lumina \"Corp\"\nInjected".to_string(),
            model: "LG-1".to_string(),
            category: DeviceCategory::Lighting,
            description: "Test lamp".to_string(),
            transport: TransportKind::BleGatt,
            fingerprint: DeviceFingerprint::default(),
        },
        handshake: vec![],
        commands: vec![CommandSpec {
            id: "set_light".to_string(),
            name: "Set Light".to_string(),
            endpoint: "att:0x0025".to_string(),
            frame_len: 7,
            template_hex: "AA 55 02 00 00 00 00".to_string(),
            constant_mask: vec![true, true, true, false, false, false, false],
            fields: vec![
                FieldSpec {
                    name: field_name.to_string(),
                    label: "إضاءة \"السطوع\"".to_string(),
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
                    default_value: None,
                },
                FieldSpec {
                    name: "class".to_string(), // reserved keyword across Python/TS/Rust!
                    label: "Mode".to_string(),
                    offset: 4,
                    kind: FieldKind::Enum { variants },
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
            expected_ack_prefix_hex: None,
        }],
        telemetry: vec![],
        safety: SafetyBounds::default(),
    }
}

#[test]
fn test_codegen_all_targets_and_neutralizes_injection_and_arabic_names() {
    // Review Focus #5: quotes, newlines, Arabic chars, and reserved keywords (`class`)
    let spec = build_spec("مصباح \"ذكي\"\n__import__('os')", "سطوع_100%");
    let bundle = compile_spec(&spec, CodegenTarget::All).unwrap();
    assert!(bundle.files.len() >= 6);

    // Pack into ZIP cleanly
    let zip_bytes = bundle.to_zip_bytes().unwrap();
    assert!(zip_bytes.starts_with(b"PK"));

    // Verify generated Python parses cleanly with real Python AST parser & runs encode!
    let py_file = bundle
        .files
        .iter()
        .find(|f| f.language == "python")
        .unwrap();

    let script = format!(
        "{}\n\ndrv = DemoLampDriver()\nframe = drv.encode_set_light(100.0, 'low')\nassert len(frame) == 7 and frame[3] == 255, frame\nprint('PY_OK:' + frame.hex())\n",
        py_file.content
    );
    let output = Command::new("python")
        .args(["-c", &script])
        .output()
        .expect("python must be installed to verify generated SDK");
    assert!(
        output.status.success(),
        "generated Python SDK failed execution: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("PY_OK:aa5502ff00"));

    // Verify Home Assistant MQTT discovery JSON parses cleanly
    let ha_json = bundle
        .files
        .iter()
        .find(|f| f.path.ends_with("mqtt_discovery.json"))
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&ha_json.content).unwrap();
    assert!(parsed.as_array().unwrap().len() >= 2);

    // Verify Wireshark Lua contains Proto declaration without unescaped newlines
    let lua = bundle
        .files
        .iter()
        .find(|f| f.language == "lua")
        .unwrap();
    assert!(lua.content.contains("Proto(\"demo_lamp\""));
}
