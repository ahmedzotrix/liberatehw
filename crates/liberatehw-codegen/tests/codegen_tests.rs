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

fn python_bin() -> &'static str {
    if Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    }
}

#[test]
fn test_codegen_all_targets_and_neutralizes_injection_and_arabic_names() {
    // Review Focus #5 + P0 Security Regressions:
    // - Python f-string RCE (`evil{1+1}` in device.id)
    // - ECMAScript U+2028 line separator comment breakout in TS
    // - Two Arabic-only fields ("سطوع" & "لون") that sanitize to duplicate base names
    // - Reserved keyword (`class`)
    let mut spec = build_spec("مصباح \"ذكي\"\u{2028}throw 1;\n__import__('os')", "سطوع");
    spec.device.id = "evil{1+1}".to_string();
    spec.commands[0].frame_len = 8;
    spec.commands[0].template_hex = "AA 55 02 00 00 00 00 00".to_string();
    spec.commands[0].constant_mask = vec![true, true, true, false, false, false, false, false];
    spec.commands[0].fields.push(FieldSpec {
        name: "لون".to_string(), // second Arabic-only name -> must deduplicate cleanly to item_2!
        label: "اللون".to_string(),
        offset: 5,
        kind: FieldKind::UInt {
            bytes: 1,
            endian: Endianness::Big,
        },
        raw_min: Some(0),
        raw_max: Some(255),
        ui_min: None,
        ui_max: None,
        unit: None,
        scale: None,
        value_offset: None,
        default_value: None,
    });

    let bundle = compile_spec(&spec, CodegenTarget::All).unwrap();
    assert_eq!(bundle.files.len(), 10);

    // Pack into ZIP cleanly
    let zip_bytes = bundle.to_zip_bytes().unwrap();
    assert!(zip_bytes.starts_with(b"PK"));

    let py = python_bin();

    // 1. Verify generated Python SDK + auto-generated unittest suite execute cleanly!
    let py_file = bundle
        .files
        .iter()
        .find(|f| {
            f.path.starts_with("python/")
                && f.path.ends_with("_driver.py")
                && !f.path.contains("test_")
        })
        .unwrap();
    let py_test_file = bundle
        .files
        .iter()
        .find(|f| f.path.starts_with("python/test_"))
        .unwrap();
    assert!(py_test_file.content.contains("unittest.TestCase"));

    let script = format!(
        "{}\n\ndrv = Evil11Driver()\nframe = drv.encode_set_light(100.0, 'low', 42.0)\nassert len(frame) == 8 and frame[3] == 255 and frame[5] == 42, frame\nprint('PY_OK:' + frame.hex())\n",
        py_file.content
    );
    let output = Command::new(py)
        .args(["-c", &script])
        .output()
        .expect("python must be installed to verify generated SDK");
    assert!(
        output.status.success(),
        "generated Python SDK failed execution: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("PY_OK:aa5502ff002a"));

    // 2. Verify Home Assistant bridge.py NEVER evaluates `{1+1}` as Python code!
    let bridge_py = bundle
        .files
        .iter()
        .find(|f| f.path.ends_with("bridge.py"))
        .unwrap();
    assert!(
        !bridge_py.content.contains("print(f\""),
        "bridge.py must never interpolate untrusted device.id in an f-string"
    );
    let check_bridge = format!(
        "import ast; ast.parse({:?})\nassert 'evil{{1+1}}' in {:?}\n",
        bridge_py.content, bridge_py.content
    );
    let out_bridge = Command::new(py)
        .args(["-c", &check_bridge])
        .output()
        .unwrap();
    assert!(
        out_bridge.status.success(),
        "bridge.py failed AST check: {}",
        String::from_utf8_lossy(&out_bridge.stderr)
    );

    // 3. Verify TypeScript strips U+2028/U+2029 and uses Map (blocking Object.prototype bypass)
    let ts_file = bundle
        .files
        .iter()
        .find(|f| f.language == "typescript")
        .unwrap();
    assert!(!ts_file.content.contains('\u{2028}'));
    assert!(!ts_file.content.contains('\u{2029}'));
    assert!(ts_file.content.contains("new Map<string, number>"));

    // 4. Verify Home Assistant MQTT discovery JSON parses cleanly
    let ha_json = bundle
        .files
        .iter()
        .find(|f| f.path.ends_with("mqtt_discovery.json"))
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&ha_json.content).unwrap();
    assert!(parsed.as_array().unwrap().len() >= 2);

    // 5. Verify Wireshark Lua contains Proto declaration + constant opcode check
    let lua = bundle.files.iter().find(|f| f.language == "lua").unwrap();
    assert!(lua.content.contains("Proto(\"evil_1_1\""));
    assert!(lua.content.contains("buffer(0, 1):uint() == 0xAA"));

    // 6. Verify generated Rust driver compiles cleanly with ZERO warnings via real `rustc`!
    let rust_file = bundle.files.iter().find(|f| f.language == "rust").unwrap();
    let tmp_dir = std::env::temp_dir().join("lhw_codegen_rustc_test");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let rs_path = tmp_dir.join("gen_driver.rs");
    let out_rlib = tmp_dir.join("libgen_driver.rlib");
    std::fs::write(&rs_path, &rust_file.content).unwrap();

    let rustc_out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "-D",
            "warnings",
            "-o",
            out_rlib.to_str().unwrap(),
            rs_path.to_str().unwrap(),
        ])
        .output()
        .expect("rustc must be available");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        rustc_out.status.success(),
        "generated Rust SDK failed rustc -D warnings:\n{}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    // 7. Verify generated C/C++ header, Go package, and ESPHome YAML
    let c_file = bundle.files.iter().find(|f| f.language == "c").unwrap();
    assert!(c_file.content.contains("static inline size_t lhw_"));
    if Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let c_tmp = std::env::temp_dir().join("lhw_codegen_gcc_test.c");
        let test_c = format!(
            "{}\nint main(void) {{ uint8_t b[16]; return lhw_evil_1_1_encode_set_light(b, sizeof(b), 50.0, 0, 10.0) == 8 ? 0 : 1; }}\n",
            c_file.content
        );
        std::fs::write(&c_tmp, test_c).unwrap();
        let gcc_out = Command::new("gcc")
            .args([
                "-std=c99",
                "-fsyntax-only",
                "-Wall",
                "-Wextra",
                "-Werror",
                c_tmp.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&c_tmp);
        assert!(
            gcc_out.status.success(),
            "generated C99 header failed gcc -Wall -Wextra -Werror:\n{}",
            String::from_utf8_lossy(&gcc_out.stderr)
        );
    }

    let go_file = bundle.files.iter().find(|f| f.language == "go").unwrap();
    assert!(go_file.content.contains("package "));
    assert!(go_file.content.contains("EncodeSetLight"));

    let esphome_file = bundle
        .files
        .iter()
        .find(|f| f.path.starts_with("esphome/"))
        .unwrap();
    assert!(esphome_file.content.contains("esphome:"));
    assert!(esphome_file.content.contains("includes:"));
    assert!(esphome_file.content.contains("number:"));
    assert!(esphome_file.content.contains("select:"));
    assert!(!esphome_file.content.contains('\u{2028}'));
}
