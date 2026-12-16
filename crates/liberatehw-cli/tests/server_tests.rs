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
