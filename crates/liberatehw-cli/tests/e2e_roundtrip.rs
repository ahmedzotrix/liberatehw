#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-End Black-Box Round-Trip Verification Suite (Task 24).
//!
//! Treats all 4 proprietary simulated devices (`LuminaGlowLamp`, `KryptonPadKeyboard`,
//! `AuraScaleSensor`, `BreezeNetSmartAc`) as 100% black boxes:
//!   1. Run vendor Guided Capture
//!   2. Run deterministic `infer_protocol` -> assert 100.0% byte-for-byte re-encoding match
//!   3. Run Zero-Brick `ActiveVerifier` against a fresh black-box device -> assert VERIFIED
//!   4. Compile to Python SDK + execute the generated Python code via real `python` binary
//!      against a live localhost UDP `SpecTwinRuntime` and verify real round-trip control!
//!   5. Verify PCAP/USBPcap & Android `btsnoop_hci.log` -> `infer_protocol` end-to-end.

use std::collections::BTreeMap;

use liberatehw_capture::{ActionLabel, ActionValue, parse_btsnoop_hci, parse_pcap};
use liberatehw_checksum::{ChecksumAlgorithm, Endianness, compute};
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_infer::infer_protocol;
use liberatehw_safety::{ActiveVerifier, SafetyPolicy};
use liberatehw_spec::{FieldValue, decode_telemetry, encode_command};
use liberatehw_virtual::{
    BoxedVirtualAdapter, ChaosProfile, SpecTwinRuntime, VirtualDevice, builtin_device_catalog,
    create_builtin_device, spawn_udp_twin,
};
use tokio::process::Command;

#[tokio::test]
async fn test_e2e_all_four_blackbox_devices_capture_infer_verify_compile_and_twin() {
    for meta in builtin_device_catalog() {
        // 1. Capture from black-box simulator
        let mut dev = create_builtin_device(&meta.id).unwrap();
        let session = dev.run_vendor_guided_capture();
        assert!(
            !session.packets.is_empty(),
            "device '{}' produced empty capture",
            meta.id
        );

        // 2. Deterministic inference -> 100% re-encode fidelity
        let report = infer_protocol(&session)
            .unwrap_or_else(|e| panic!("inference failed for '{}': {e}", meta.id));
        assert!(
            (report.overall_reencode_ratio - 1.0).abs() < 1e-6,
            "device '{}' re-encode ratio was {}, expected 1.0",
            meta.id,
            report.overall_reencode_ratio
        );
        report.spec.validate().unwrap();

        // 3. Zero-Brick Active Verification against a FRESH simulator instance
        let fresh = create_builtin_device(&meta.id).unwrap();
        let mut adapter = BoxedVirtualAdapter::new(fresh);
        let verifier = ActiveVerifier::new(SafetyPolicy::from_spec(&report.spec)).without_delays();
        let verify_report = verifier.verify(&mut adapter, &report.spec).await.unwrap();
        assert!(
            verify_report.verified,
            "device '{}' failed active verification: {:?}",
            meta.id, verify_report
        );
        assert!(
            verify_report.total_count > 0,
            "device '{}' generated 0 verification probes",
            meta.id
        );

        // 4. Generic SpecTwinRuntime round-trip on the inferred .hwspec
        let mut twin = SpecTwinRuntime::from_spec(report.spec.clone(), ChaosProfile::default());
        for hs in &report.spec.handshake {
            let bytes = liberatehw_spec::validate::decode_clean_hex(&hs.tx_hex).unwrap();
            let rx = twin.handle_tx(&hs.endpoint, &bytes);
            assert!(rx.is_some());
        }
        assert!(twin.metrics().handshake_completed);

        // Send an encoded command to the generic twin and verify it decodes and mutates state!
        let cmd = &report.spec.commands[0];
        let mut vals = BTreeMap::new();
        for f in &cmd.fields {
            if let Some(def) = &f.default_value {
                vals.insert(f.name.clone(), def.clone());
            }
        }
        let frame = encode_command(&report.spec, &cmd.id, &vals, Some(7)).unwrap();
        let twin_ack = twin.handle_tx(&cmd.endpoint, &frame);
        assert!(twin_ack.is_some());
        assert_eq!(twin.metrics().valid_commands, 1);

        // Verify telemetry decoding on AuraScale and NovaRing TLV
        if meta.id == "aurascale-ble" {
            let mut scale = create_builtin_device("aurascale-ble").unwrap();
            let emitted = scale.emit_telemetry();
            assert!(!emitted.is_empty());
            let decoded = decode_telemetry(&report.spec, &emitted[0].payload).unwrap();
            assert_eq!(decoded.checksum_valid, Some(true));
            assert!(decoded.fields.contains_key("weight_kg"));
        }
        if meta.id == "novaring-tlv" {
            // Confirm automatic variable-length LengthField detection!
            assert!(
                report
                    .spec
                    .commands
                    .iter()
                    .all(|c| c.fields.iter().any(|f| matches!(
                        f.kind,
                        liberatehw_spec::FieldKind::LengthField {
                            overhead_offset: -3,
                            ..
                        }
                    ))),
                "NovaRing TLV must automatically detect length-prefix byte (overhead -3)"
            );
            let mut ring = create_builtin_device("novaring-tlv").unwrap();
            let emitted = ring.emit_telemetry();
            let decoded = decode_telemetry(&report.spec, &emitted[0].payload).unwrap();
            assert_eq!(decoded.checksum_valid, Some(true));
            assert!(decoded.fields.contains_key("heart_rate_bpm"));
        }

        // 5. Compile to ALL 5 codegen targets + verify ZIP export
        let bundle = compile_spec(&report.spec, CodegenTarget::All).unwrap();
        assert!(bundle.files.len() >= 6);
        assert!(bundle.to_zip_bytes().unwrap().starts_with(b"PK"));
    }
}

#[tokio::test]
async fn test_e2e_generated_python_sdk_controls_live_udp_virtual_twin() {
    // Black-box infer BreezeNet Smart AC -> spawn live UDP Virtual Twin -> execute generated Python SDK!
    let mut ac = create_builtin_device("breezenet-ac").unwrap();
    let session = ac.run_vendor_guided_capture();
    let report = infer_protocol(&session).unwrap();
    let bundle = compile_spec(&report.spec, CodegenTarget::Python).unwrap();
    let py_code = &bundle.files[0].content;

    let twin_handle = spawn_udp_twin(
        "127.0.0.1:0".parse().unwrap(),
        report.spec.clone(),
        ChaosProfile::default(),
    )
    .await
    .unwrap();
    let port = twin_handle.local_addr.port();

    let driver_script = format!(
        r#"{py_code}

drv = BreezenetLanSmartAcDriver()
frame = drv.encode_set_state_1(power=True, temperature_c=28.0, fan_speed="high", swing=True)
reply = drv.send_udp("127.0.0.1", {port}, frame, timeout=2.0)
assert reply is not None and reply.startswith(b"\x7e\x81"), f"Unexpected reply: {{reply!r}}"
print("E2E_PYTHON_UDP_OK:" + reply.hex())
"#
    );

    let py_bin = if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    };
    let output = Command::new(py_bin)
        .args(["-c", &driver_script])
        .output()
        .await
        .expect("python must be available");
    assert!(
        output.status.success(),
        "Python SDK live UDP execution failed:\nSTDOUT: {}\nSTDERR: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("E2E_PYTHON_UDP_OK:7e8100"));

    // Confirm the live Rust UDP Virtual Twin actually decoded & updated its internal state to 28.0 C + "high"!
    let state = twin_handle.runtime.lock().await.state().clone();
    assert_eq!(state.get("power"), Some(&FieldValue::Bool(true)));
    assert_eq!(state.get("temperature_c"), Some(&FieldValue::Float(28.0)));
    assert_eq!(
        state.get("fan_speed"),
        Some(&FieldValue::Enum("high".to_string()))
    );
    assert_eq!(state.get("swing"), Some(&FieldValue::Bool(true)));

    twin_handle.stop();
}

#[test]
fn test_e2e_usbpcap_and_btsnoop_binary_files_through_full_inference() {
    // Synthesize a valid USBPcap capture of a 5-step slider device with XOR-8
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]);
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&249u32.to_le_bytes());

    let levels = [0u8, 64, 128, 191, 255];
    for (i, lvl) in levels.into_iter().enumerate() {
        let mut payload = vec![0xA1, 0x05, lvl];
        let chk = compute(&ChecksumAlgorithm::Xor8, &payload, Endianness::Big);
        payload.extend_from_slice(&chk);

        let mut rec = vec![0u8; 27];
        rec[0..2].copy_from_slice(&27u16.to_le_bytes());
        rec[19..21].copy_from_slice(&3u16.to_le_bytes());
        rec[21] = 0x01;
        rec[23..27].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec.extend_from_slice(&payload);

        pcap.extend_from_slice(&(100 + i as u32).to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&rec);
    }

    let mut session = parse_pcap(&pcap, Some(3)).unwrap();
    assert_eq!(session.packets.len(), 5);
    for (pkt, pct) in session
        .packets
        .iter_mut()
        .zip([0.0, 25.0, 50.0, 75.0, 100.0])
    {
        pkt.action = Some(ActionLabel {
            action_id: "level".to_string(),
            value: ActionValue::Slider(pct),
        });
    }
    let report = infer_protocol(&session).unwrap();
    assert!((report.overall_reencode_ratio - 1.0).abs() < 1e-6);
    assert_eq!(
        report.spec.commands[0].checksum.as_ref().unwrap().algorithm,
        ChecksumAlgorithm::Xor8
    );

    // Synthesize a valid Android btsnoop_hci.log BLE GATT capture with Sum-8
    let mut bts = Vec::new();
    bts.extend_from_slice(b"btsnoop\0");
    bts.extend_from_slice(&1u32.to_be_bytes());
    bts.extend_from_slice(&1002u32.to_be_bytes());

    for val in [10u8, 20, 30, 40, 50] {
        let mut payload = vec![0xCC, 0x02, val];
        let chk = compute(&ChecksumAlgorithm::Sum8, &payload, Endianness::Big);
        payload.extend_from_slice(&chk);

        let mut att = vec![0x52u8]; // ATT Write Command
        att.extend_from_slice(&0x0015u16.to_le_bytes());
        att.extend_from_slice(&payload);

        let mut l2cap = Vec::new();
        l2cap.extend_from_slice(&(att.len() as u16).to_le_bytes());
        l2cap.extend_from_slice(&0x0004u16.to_le_bytes());
        l2cap.extend_from_slice(&att);

        let mut h4 = vec![0x02u8];
        h4.extend_from_slice(&0x0040u16.to_le_bytes());
        h4.extend_from_slice(&(l2cap.len() as u16).to_le_bytes());
        h4.extend_from_slice(&l2cap);

        bts.extend_from_slice(&(h4.len() as u32).to_be_bytes());
        bts.extend_from_slice(&(h4.len() as u32).to_be_bytes());
        bts.extend_from_slice(&0u32.to_be_bytes());
        bts.extend_from_slice(&0u32.to_be_bytes());
        bts.extend_from_slice(&0x00DC_DDB3_0F2F_9000i64.to_be_bytes());
        bts.extend_from_slice(&h4);
    }

    let mut ble_session = parse_btsnoop_hci(&bts).unwrap();
    assert_eq!(ble_session.packets.len(), 5);
    for (pkt, val) in ble_session
        .packets
        .iter_mut()
        .zip([10.0, 20.0, 30.0, 40.0, 50.0])
    {
        pkt.action = Some(ActionLabel {
            action_id: "speed".to_string(),
            value: ActionValue::Slider(val),
        });
    }
    let ble_report = infer_protocol(&ble_session).unwrap();
    assert!((ble_report.overall_reencode_ratio - 1.0).abs() < 1e-6);
    assert_eq!(
        ble_report.spec.commands[0]
            .checksum
            .as_ref()
            .unwrap()
            .algorithm,
        ChecksumAlgorithm::Sum8
    );
}
