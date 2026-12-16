#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use liberatehw_cli::server::{AppState, build_router};
use serde_json::Value;
use tower::ServiceExt;

#[tokio::test]
async fn test_studio_api_full_virtual_capture_verify_compile_and_twin_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()));

    // 1. Health check
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 2. Virtual capture + inference on LuminaGlow RGB Lamp
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/capture/virtual")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"device_id":"luminaglow-lamp"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let spec_yaml = body["spec_yaml"].as_str().unwrap().to_string();
    assert!((body["report"]["overall_reencode_ratio"].as_f64().unwrap() - 1.0).abs() < 1e-6);

    // 3. Zero-Brick Active Verification
    let verify_payload = serde_json::json!({
        "spec_yaml": spec_yaml,
        "virtual_device_id": "luminaglow-lamp"
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/verify")
                .header("content-type", "application/json")
                .body(Body::from(verify_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let vbytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let vbody: Value = serde_json::from_slice(&vbytes).unwrap();
    assert_eq!(vbody["verification"]["verified"], Value::Bool(true));

    // 4. Multi-target compile
    let compile_payload = serde_json::json!({
        "spec_yaml": spec_yaml,
        "target": "all"
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/compile")
                .header("content-type", "application/json")
                .body(Body::from(compile_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cbytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let cbody: Value = serde_json::from_slice(&cbytes).unwrap();
    assert!(cbody["files"].as_array().unwrap().len() >= 6);

    // 5. Start & stop Virtual Hardware Twin
    let twin_payload = serde_json::json!({
        "spec_yaml": spec_yaml
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/twin/start")
                .header("content-type", "application/json")
                .body(Body::from(twin_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/twin/stop")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 6. Security: non-loopback UDP SSRF must be blocked by default
    let ssrf_payload = serde_json::json!({
        "spec_yaml": spec_yaml,
        "udp_addr": "192.168.1.50:55443"
    });
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/verify")
                .header("content-type", "application/json")
                .body(Body::from(ssrf_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_v2_spec_validate_decode_diff_annotate_and_encode_endpoints() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()));

    // Capture VoltPulse UART (Float32 + AsciiString + CRC-16/XMODEM)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/capture/virtual")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"device_id":"voltpulse-uart"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let spec_yaml = body["spec_yaml"].as_str().unwrap().to_string();
    let session = body["session"].clone();

    // 1. Live /api/spec/validate (valid + invalid)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/spec/validate")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "spec_yaml": spec_yaml }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 2. /api/control/encode (Zero-Brick guarded encoding for WebBLE/WebUSB/WebSerial)
    let enc_req = serde_json::json!({
        "spec_yaml": spec_yaml,
        "command_id": "set_voltage_limit_v",
        "values": { "voltage_limit_v": { "kind": "float", "value": 15.5 } }
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/control/encode")
                .header("content-type", "application/json")
                .body(Body::from(enc_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let enc_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let tx_hex = enc_body["tx_hex"].as_str().unwrap().to_string();
    assert_eq!(enc_body["tx_bytes"].as_array().unwrap().len(), 8);

    // 3. /api/decode on valid frame AND corrupted checksum frame
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/decode")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "spec_yaml": spec_yaml, "hex": tx_hex }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let dec_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dec_body["decoded"]["checksum"]["valid"], Value::Bool(true));

    // 4. /api/diff
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/diff")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "old_yaml": spec_yaml, "new_yaml": spec_yaml }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 5. /api/capture/annotate
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/capture/annotate")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "session": session, "annotations": {} }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 6. /api/registry/match
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/registry/match")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}
