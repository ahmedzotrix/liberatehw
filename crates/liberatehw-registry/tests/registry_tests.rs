#![allow(clippy::unwrap_used, clippy::expect_used)]

use liberatehw_registry::Registry;
use liberatehw_spec::{
    DeviceCategory, DeviceFingerprint, DeviceMetadata, HWSPEC_VERSION, HwSpec, SafetyBounds,
    TransportKind,
};

#[test]
fn test_registry_loads_validates_searches_and_matches_usb_ble_fingerprints() {
    let tmp = tempfile::tempdir().unwrap();

    let usb_spec = HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "elgato-mini".to_string(),
            name: "Stream Mini Keypad".to_string(),
            vendor: "Elgato".to_string(),
            model: "SM-1".to_string(),
            category: DeviceCategory::Input,
            description: "6-key USB HID macro deck".to_string(),
            transport: TransportKind::UsbHid,
            fingerprint: DeviceFingerprint {
                usb_vid: Some(0x0FD9),
                usb_pid: Some(0x0063),
                ..Default::default()
            },
        },
        handshake: vec![],
        commands: vec![],
        telemetry: vec![],
        safety: SafetyBounds::default(),
    };

    let ble_spec = HwSpec {
        schema_version: HWSPEC_VERSION.to_string(),
        device: DeviceMetadata {
            id: "lumina-rgb".to_string(),
            name: "LuminaGlow RGB Lamp".to_string(),
            vendor: "Lumina".to_string(),
            model: "LG-100".to_string(),
            category: DeviceCategory::Lighting,
            description: "BLE smart lighting".to_string(),
            transport: TransportKind::BleGatt,
            fingerprint: DeviceFingerprint {
                ble_service_uuids: vec!["0000FFE0-0000-1000-8000-00805F9B34FB".to_string()],
                ..Default::default()
            },
        },
        handshake: vec![],
        commands: vec![],
        telemetry: vec![],
        safety: SafetyBounds::default(),
    };

    std::fs::write(
        tmp.path().join("elgato.hwspec"),
        usb_spec.to_yaml().unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("lumina.hwspec"),
        ble_spec.to_yaml().unwrap(),
    )
    .unwrap();

    let reg = Registry::load_dir(tmp.path()).unwrap();
    assert_eq!(reg.entries().len(), 2);
    assert_eq!(reg.search("macro").len(), 1);
    assert_eq!(reg.match_usb(0x0FD9, 0x0063).len(), 1);
    assert_eq!(
        reg.match_ble_uuid("0000ffe0-0000-1000-8000-00805f9b34fb")
            .len(),
        1
    );

    let report = Registry::validate_dir(tmp.path());
    assert_eq!(report.total_files, 2);
    assert_eq!(report.valid_count, 2);
    assert!(report.errors.is_empty());
}
