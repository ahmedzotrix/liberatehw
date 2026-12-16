use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use liberatehw_capture::{CaptureSession, analyze_entropy};
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_infer::{InferError, infer_protocol};
use liberatehw_registry::Registry;
use liberatehw_safety::{ActiveVerifier, SafetyGuard, SafetyPolicy};
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{FieldValue, HwSpec, decode_telemetry, encode_command};
use liberatehw_transport::{LanUdpAdapter, list_serial_ports, list_usb_devices};
use liberatehw_virtual::{
    BoxedVirtualAdapter, ChaosProfile, TwinServerHandle, VirtualDevice, builtin_device_catalog,
    create_builtin_device, spawn_udp_twin,
};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, broadcast};
use tower_http::cors::CorsLayer;

use crate::commands::load_capture_bytes_clean;

#[derive(Embed)]
#[folder = "../../ui/dist"]
struct StudioAssets;

/// Real-time WebSocket bus event streamed to connected Studio clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    pub kind: String,
    pub device_id: String,
    pub direction: String,
    pub hex: String,
    pub note: String,
}

pub struct AppState {
    pub registry_dir: PathBuf,
    pub virtual_instances: Mutex<HashMap<String, Box<dyn VirtualDevice>>>,
    pub active_twin: Mutex<Option<TwinServerHandle>>,
    pub events_tx: broadcast::Sender<StreamEvent>,
}

impl AppState {
    #[must_use]
    pub fn new(registry_dir: PathBuf) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            registry_dir,
            virtual_instances: Mutex::new(HashMap::new()),
            active_twin: Mutex::new(None),
            events_tx,
        })
    }

    fn emit_event(&self, kind: &str, device_id: &str, direction: &str, hex_str: &str, note: &str) {
        let _ = self.events_tx.send(StreamEvent {
            kind: kind.to_string(),
            device_id: device_id.to_string(),
            direction: direction.to_string(),
            hex: hex_str.to_string(),
            note: note.to_string(),
        });
    }
}

/// Builds the complete Axum router (REST API + WebSocket stream + embedded Studio SPA).
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/devices/virtual", get(api_virtual_devices))
        .route("/api/devices/host", get(api_host_devices))
        .route("/api/registry", get(api_registry))
        .route("/api/capture/virtual", post(api_capture_virtual))
        .route("/api/capture/import", post(api_capture_import))
        .route("/api/infer", post(api_infer))
        .route("/api/verify", post(api_verify))
        .route("/api/control/send", post(api_control_send))
        .route("/api/compile", post(api_compile))
        .route("/api/compile/zip", post(api_compile_zip))
        .route("/api/twin/start", post(api_twin_start))
        .route("/api/twin/probe", post(api_twin_probe))
        .route("/api/twin/chaos", post(api_twin_chaos))
        .route("/api/twin/stop", post(api_twin_stop))
        .route("/ws/stream", get(ws_handler))
        .fallback(serve_embedded_ui)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// Starts the embedded Studio HTTP + WebSocket server.
pub async fn serve(host: &str, port: u16, registry_dir: PathBuf) -> Result<()> {
    let state = AppState::new(registry_dir);
    let app = build_router(state);
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("LiberateHW Studio running at http://{addr}");
    println!("Press Ctrl+C to stop.");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn api_health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn api_virtual_devices() -> impl IntoResponse {
    Json(builtin_device_catalog())
}

async fn api_host_devices() -> impl IntoResponse {
    let usb = list_usb_devices().unwrap_or_default();
    let serial = list_serial_ports().unwrap_or_default();
    Json(json!({
        "usb": usb,
        "serial": serial
    }))
}

#[derive(Debug, Deserialize)]
struct RegistryQuery {
    q: Option<String>,
}

async fn api_registry(
    State(state): State<Arc<AppState>>,
    Query(params): Query<RegistryQuery>,
) -> impl IntoResponse {
    match Registry::load_dir(&state.registry_dir) {
        Ok(reg) => {
            let list: Vec<_> = match params.q {
                Some(ref q) if !q.trim().is_empty() => reg.search(q).into_iter().cloned().collect(),
                _ => reg.entries().to_vec(),
            };
            (StatusCode::OK, Json(json!({ "entries": list }))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct VirtualCaptureRequest {
    device_id: String,
}

async fn api_capture_virtual(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VirtualCaptureRequest>,
) -> impl IntoResponse {
    let Some(mut dev) = create_builtin_device(&req.device_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown virtual device '{}'", req.device_id) })),
        )
            .into_response();
    };

    let session = dev.run_vendor_guided_capture();
    let device_state = dev.state_snapshot();
    {
        let mut map = state.virtual_instances.lock().await;
        map.insert(req.device_id.clone(), dev);
    }

    for pkt in session.packets.iter().take(12) {
        state.emit_event(
            "capture",
            &req.device_id,
            &format!("{:?}", pkt.direction),
            &hex::encode_upper(&pkt.payload),
            &pkt.endpoint,
        );
    }

    match infer_protocol(&session) {
        Ok(report) => {
            let spec_yaml = report.spec.to_yaml().unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({
                    "session": session,
                    "report": report,
                    "spec_yaml": spec_yaml,
                    "device_state": device_state
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string(), "session": session })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ImportCaptureRequest {
    filename: String,
    #[serde(default = "default_auto")]
    format: String,
    content_base64: String,
    #[serde(default)]
    filter_device: Option<u16>,
}

fn default_auto() -> String {
    "auto".to_string()
}

async fn api_capture_import(Json(req): Json<ImportCaptureRequest>) -> impl IntoResponse {
    let bytes = match base64::engine::general_purpose::STANDARD.decode(&req.content_base64) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid base64 payload: {e}") })),
            )
                .into_response();
        }
    };

    let session = match load_capture_bytes_clean(&bytes, &req.format, &req.filename, req.filter_device)
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let entropy = analyze_entropy(&session);
    match infer_protocol(&session) {
        Ok(report) => {
            let spec_yaml = report.spec.to_yaml().unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({
                    "session": session,
                    "entropy": entropy,
                    "report": report,
                    "spec_yaml": spec_yaml
                })),
            )
                .into_response()
        }
        Err(InferError::EncryptionDetected(rep)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error_code": "encryption_detected",
                "error": rep.diagnostic.clone().unwrap_or_else(|| "Encrypted transport detected".to_string()),
                "entropy": rep,
                "session": session
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string(), "entropy": entropy, "session": session })),
        )
            .into_response(),
    }
}

async fn api_infer(Json(session): Json<CaptureSession>) -> impl IntoResponse {
    match infer_protocol(&session) {
        Ok(report) => {
            let spec_yaml = report.spec.to_yaml().unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({ "report": report, "spec_yaml": spec_yaml })),
            )
                .into_response()
        }
        Err(InferError::EncryptionDetected(rep)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error_code": "encryption_detected",
                "error": rep.diagnostic.clone().unwrap_or_else(|| "Encrypted transport detected".to_string()),
                "entropy": rep
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct VerifyRequest {
    spec_yaml: String,
    #[serde(default)]
    virtual_device_id: Option<String>,
    #[serde(default)]
    udp_addr: Option<String>,
}

async fn api_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> impl IntoResponse {
    let spec = match HwSpec::from_yaml_validated(&req.spec_yaml) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let verifier = ActiveVerifier::new(SafetyPolicy::from_spec(&spec)).without_delays();

    if let Some(vid) = req.virtual_device_id {
        let Some(dev) = create_builtin_device(&vid) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("unknown virtual device '{vid}'") })),
            )
                .into_response();
        };
        let mut adapter = BoxedVirtualAdapter::new(dev);
        match verifier.verify(&mut adapter, &spec).await {
            Ok(report) => {
                let device_state = adapter.device().state_snapshot();
                for p in &report.probes {
                    state.emit_event("verify", &vid, "HostToDevice", &p.tx_hex, &p.description);
                }
                (
                    StatusCode::OK,
                    Json(json!({ "verification": report, "device_state": device_state })),
                )
                    .into_response()
            }
            Err(e) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    } else if let Some(addr_str) = req.udp_addr {
        let Ok(addr) = addr_str.parse() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid UDP socket address" })),
            )
                .into_response();
        };
        match LanUdpAdapter::connect(addr, Duration::from_secs(1)).await {
            Ok(mut adapter) => match verifier.verify(&mut adapter, &spec).await {
                Ok(report) => (StatusCode::OK, Json(json!({ "verification": report }))).into_response(),
                Err(e) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response(),
            },
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "specify virtual_device_id or udp_addr" })),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
struct ControlSendRequest {
    spec_yaml: String,
    command_id: String,
    values: BTreeMap<String, FieldValue>,
    #[serde(default)]
    virtual_device_id: Option<String>,
    #[serde(default)]
    seq: Option<u64>,
}

async fn api_control_send(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ControlSendRequest>,
) -> impl IntoResponse {
    let spec = match HwSpec::from_yaml_validated(&req.spec_yaml) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let Some(cmd) = spec.command(&req.command_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown command '{}'", req.command_id) })),
        )
            .into_response();
    };

    let tx_bytes = match encode_command(&spec, &req.command_id, &req.values, req.seq) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    // Always validate through Zero-Brick SafetyGuard before sending!
    let guard = SafetyGuard::new(SafetyPolicy::from_spec(&spec));
    if let Err(violation) = guard.validate_probe(cmd, &req.values, &tx_bytes) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error_code": "safety_violation", "error": violation.to_string() })),
        )
            .into_response();
    }

    let tx_hex = hex::encode_upper(&tx_bytes);
    let mut rx_hex = None;
    let mut device_state = serde_json::Value::Null;
    let mut telemetry_decoded = Vec::new();

    if let Some(vid) = req.virtual_device_id {
        let mut map = state.virtual_instances.lock().await;
        if !map.contains_key(&vid)
            && let Some(mut fresh) = create_builtin_device(&vid)
        {
            // Auto-run spec handshake on freshly instantiated virtual device.
            for step in &spec.handshake {
                if let Some(hs_bytes) = decode_clean_hex(&step.tx_hex) {
                    let _ = fresh.handle_tx(&step.endpoint, &hs_bytes);
                }
            }
            map.insert(vid.clone(), fresh);
        }

        if let Some(dev) = map.get_mut(&vid) {
            let rx = dev.handle_tx(&cmd.endpoint, &tx_bytes);
            rx_hex = rx.map(hex::encode_upper);
            device_state = dev.state_snapshot();
            for t in dev.emit_telemetry() {
                if let Ok(decoded) = decode_telemetry(&spec, &t.payload) {
                    telemetry_decoded.push(decoded);
                }
            }
            state.emit_event("control", &vid, "HostToDevice", &tx_hex, &req.command_id);
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "tx_hex": tx_hex,
            "rx_hex": rx_hex,
            "device_state": device_state,
            "telemetry": telemetry_decoded
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CompileRequest {
    spec_yaml: String,
    #[serde(default = "default_target")]
    target: CodegenTarget,
}

fn default_target() -> CodegenTarget {
    CodegenTarget::All
}

async fn api_compile(Json(req): Json<CompileRequest>) -> impl IntoResponse {
    let spec = match HwSpec::from_yaml_validated(&req.spec_yaml) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    match compile_spec(&spec, req.target) {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_compile_zip(Json(req): Json<CompileRequest>) -> impl IntoResponse {
    let spec = match HwSpec::from_yaml_validated(&req.spec_yaml) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let bundle = match compile_spec(&spec, req.target) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    match bundle.to_zip_bytes() {
        Ok(bytes) => {
            let mut resp = Response::new(axum::body::Body::from(bytes));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            );
            let disp = format!(
                "attachment; filename=\"{}-liberatehw.zip\"",
                spec.device.id
            );
            if let Ok(val) = HeaderValue::from_str(&disp) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
            }
            resp
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct TwinStartRequest {
    spec_yaml: String,
    #[serde(default)]
    chaos: ChaosProfile,
}

async fn api_twin_start(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TwinStartRequest>,
) -> impl IntoResponse {
    let spec = match HwSpec::from_yaml_validated(&req.spec_yaml) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let bind: std::net::SocketAddr = ([127, 0, 0, 1], 0).into();
    let handle = match spawn_udp_twin(bind, spec.clone(), req.chaos).await {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let local_addr = handle.local_addr.to_string();
    let (metrics, twin_state) = {
        let guard = handle.runtime.lock().await;
        (guard.metrics().clone(), guard.state().clone())
    };

    {
        let mut slot = state.active_twin.lock().await;
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        *slot = Some(handle);
    }

    (
        StatusCode::OK,
        Json(json!({
            "running": true,
            "device_id": spec.device.id,
            "bind_addr": local_addr,
            "metrics": metrics,
            "state": twin_state
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct TwinProbeRequest {
    tx_hex: String,
}

async fn api_twin_probe(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TwinProbeRequest>,
) -> impl IntoResponse {
    let Some(tx_bytes) = decode_clean_hex(&req.tx_hex) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid hex payload" })),
        )
            .into_response();
    };

    let slot = state.active_twin.lock().await;
    let Some(handle) = slot.as_ref() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no virtual twin is currently running" })),
        )
            .into_response();
    };

    let (rx, metrics, twin_state, device_id) = {
        let mut rt = handle.runtime.lock().await;
        let rx = rt.handle_tx("udp", &tx_bytes);
        (
            rx,
            rt.metrics().clone(),
            rt.state().clone(),
            rt.spec().device.id.clone(),
        )
    };

    state.emit_event(
        "twin",
        &device_id,
        "HostToDevice",
        &hex::encode_upper(&tx_bytes),
        "Twin probe",
    );

    (
        StatusCode::OK,
        Json(json!({
            "tx_hex": hex::encode_upper(&tx_bytes),
            "rx_hex": rx.map(hex::encode_upper),
            "metrics": metrics,
            "state": twin_state
        })),
    )
        .into_response()
}

async fn api_twin_chaos(
    State(state): State<Arc<AppState>>,
    Json(profile): Json<ChaosProfile>,
) -> impl IntoResponse {
    let slot = state.active_twin.lock().await;
    let Some(handle) = slot.as_ref() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no virtual twin is currently running" })),
        )
            .into_response();
    };

    let mut rt = handle.runtime.lock().await;
    rt.update_chaos(profile.clone());
    (
        StatusCode::OK,
        Json(json!({ "updated": true, "chaos": profile })),
    )
        .into_response()
}

async fn api_twin_stop(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut slot = state.active_twin.lock().await;
    if let Some(prev) = slot.take() {
        prev.stop();
    }
    Json(json!({ "running": false }))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.events_tx.subscribe();
    while let Ok(evt) = rx.recv().await {
        if let Ok(text) = serde_json::to_string(&evt)
            && socket.send(Message::Text(text.into())).await.is_err()
        {
            break;
        }
    }
}

async fn serve_embedded_ui(uri: Uri) -> impl IntoResponse {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = StudioAssets::get(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        let mut resp = Response::new(axum::body::Body::from(asset.data.into_owned()));
        if let Ok(val) = HeaderValue::from_str(mime.as_ref()) {
            resp.headers_mut().insert(header::CONTENT_TYPE, val);
        }
        return resp;
    }

    // SPA client-side route fallback to index.html
    if let Some(index) = StudioAssets::get("index.html") {
        let mut resp = Response::new(axum::body::Body::from(index.data.into_owned()));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        return resp;
    }

    (StatusCode::NOT_FOUND, "Studio assets missing").into_response()
}
