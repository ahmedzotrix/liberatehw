use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use liberatehw_capture::{ActionLabel, CaptureSession, analyze_entropy};
use liberatehw_codegen::sanitize::to_snake_ident;
use liberatehw_codegen::{CodegenTarget, compile_spec};
use liberatehw_infer::{InferError, apply_packet_annotations, infer_protocol};
use liberatehw_registry::Registry;
use liberatehw_safety::{ActiveVerifier, SafetyGuard, SafetyPolicy};
use liberatehw_spec::validate::decode_clean_hex;
use liberatehw_spec::{
    FieldValue, HwSpec, decode_any_frame, decode_telemetry, diff_specs, encode_command,
};
use liberatehw_transport::{
    LanUdpAdapter, detect_capture_capabilities, list_serial_ports, list_usb_devices,
};
use liberatehw_virtual::{
    BoxedVirtualAdapter, ChaosProfile, TwinServerHandle, VirtualDevice, builtin_device_catalog,
    create_builtin_device, spawn_tcp_twin, spawn_udp_twin, spawn_usbip_twin,
};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, Semaphore, broadcast};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::commands::load_capture_bytes_clean;

#[derive(Embed)]
#[folder = "../../ui/dist"]
struct StudioAssets;

/// Maximum base64 capture upload payload (16 MiB).
const MAX_CAPTURE_IMPORT_BODY: usize = 16 * 1024 * 1024;
/// Maximum YAML/decode/diff API request body (256 KiB).
const MAX_YAML_API_BODY: usize = 256 * 1024;
/// Maximum concurrent WebSocket subscribers.
const MAX_WS_CLIENTS: usize = 32;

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
    pub allow_lan_verify: bool,
    pub virtual_instances: Mutex<HashMap<String, Box<dyn VirtualDevice>>>,
    pub active_twin: Mutex<Option<(String, TwinServerHandle)>>,
    pub events_tx: broadcast::Sender<StreamEvent>,
    pub ws_permits: Arc<Semaphore>,
}

impl AppState {
    #[must_use]
    pub fn new(registry_dir: PathBuf) -> Arc<Self> {
        Self::with_options(registry_dir, false)
    }

    #[must_use]
    pub fn with_options(registry_dir: PathBuf, allow_lan_verify: bool) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            registry_dir,
            allow_lan_verify,
            virtual_instances: Mutex::new(HashMap::new()),
            active_twin: Mutex::new(None),
            events_tx,
            ws_permits: Arc::new(Semaphore::new(MAX_WS_CLIENTS)),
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

fn is_allowed_origin(origin: &str) -> bool {
    origin.starts_with("http://127.0.0.1:")
        || origin.starts_with("http://localhost:")
        || origin.starts_with("http://[::1]:")
        || origin == "http://127.0.0.1"
        || origin == "http://localhost"
}

/// Builds the complete Axum router (strict loopback CORS + REST API + WS + embedded Studio SPA).
pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            origin.to_str().is_ok_and(is_allowed_origin)
        }))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE]);

    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/devices/virtual", get(api_virtual_devices))
        .route("/api/devices/host", get(api_host_devices))
        .route("/api/registry", get(api_registry))
        .route("/api/registry/match", get(api_registry_match))
        .route("/api/capture/virtual", post(api_capture_virtual))
        .route(
            "/api/capture/import",
            post(api_capture_import).layer(DefaultBodyLimit::max(MAX_CAPTURE_IMPORT_BODY)),
        )
        .route("/api/capture/annotate", post(api_capture_annotate))
        .route("/api/infer", post(api_infer))
        .route(
            "/api/spec/validate",
            post(api_spec_validate).layer(DefaultBodyLimit::max(MAX_YAML_API_BODY)),
        )
        .route(
            "/api/decode",
            post(api_decode).layer(DefaultBodyLimit::max(MAX_YAML_API_BODY)),
        )
        .route(
            "/api/diff",
            post(api_diff).layer(DefaultBodyLimit::max(MAX_YAML_API_BODY)),
        )
        .route("/api/verify", post(api_verify))
        .route("/api/control/send", post(api_control_send))
        .route(
            "/api/control/encode",
            post(api_control_encode).layer(DefaultBodyLimit::max(MAX_YAML_API_BODY)),
        )
        .route("/api/compile", post(api_compile))
        .route("/api/compile/zip", post(api_compile_zip))
        .route("/api/twin/status", get(api_twin_status))
        .route("/api/twin/start", post(api_twin_start))
        .route("/api/twin/probe", post(api_twin_probe))
        .route("/api/twin/chaos", post(api_twin_chaos))
        .route("/api/twin/stop", post(api_twin_stop))
        .route("/ws/stream", get(ws_handler))
        .fallback(serve_embedded_ui)
        .layer(cors)
        .with_state(state)
}

/// Starts the embedded Studio HTTP + WebSocket server.
pub async fn serve(
    host: &str,
    port: u16,
    registry_dir: PathBuf,
    allow_lan_verify: bool,
) -> Result<()> {
    let state = AppState::with_options(registry_dir, allow_lan_verify);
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
    let (usb, serial, capabilities) = tokio::task::spawn_blocking(|| {
        (
            list_usb_devices().unwrap_or_default(),
            list_serial_ports().unwrap_or_default(),
            detect_capture_capabilities(),
        )
    })
    .await
    .unwrap_or_else(|_| (Vec::new(), Vec::new(), detect_capture_capabilities()));
    Json(json!({
        "usb": usb,
        "serial": serial,
        "capabilities": capabilities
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
    let dir = state.registry_dir.clone();
    let query = params.q.unwrap_or_default();
    let loaded = tokio::task::spawn_blocking(move || Registry::load_dir(&dir)).await;

    match loaded {
        Ok(Ok(reg)) => {
            let list: Vec<_> = if query.trim().is_empty() {
                reg.entries().to_vec()
            } else {
                reg.search(&query).into_iter().cloned().collect()
            };
            // Omit local host absolute filesystem paths from API responses.
            let sanitized: Vec<_> = list
                .into_iter()
                .map(|mut e| {
                    e.source_path = None;
                    e
                })
                .collect();
            (StatusCode::OK, Json(json!({ "entries": sanitized }))).into_response()
        }
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to load device registry" })),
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

    let parsed = tokio::task::spawn_blocking(move || {
        let session =
            load_capture_bytes_clean(&bytes, &req.format, &req.filename, req.filter_device)?;
        let entropy = analyze_entropy(&session);
        let inferred = infer_protocol(&session);
        Ok::<_, anyhow::Error>((session, entropy, inferred))
    })
    .await;

    let (session, entropy, inferred) = match parsed {
        Ok(Ok(triple)) => triple,
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "capture worker failed" })),
            )
                .into_response();
        }
    };

    match inferred {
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

fn check_session_limits(session: &CaptureSession) -> Result<(), &'static str> {
    if session.packets.len() > liberatehw_capture::pcap_usb::MAX_CAPTURE_PACKETS {
        return Err("capture session exceeds maximum allowed packet count");
    }
    if session
        .packets
        .iter()
        .any(|p| p.payload.len() > liberatehw_capture::pcap_usb::MAX_PACKET_BYTES)
    {
        return Err("capture session contains packet exceeding maximum allowed size");
    }
    Ok(())
}

async fn api_infer(Json(session): Json<CaptureSession>) -> impl IntoResponse {
    if let Err(msg) = check_session_limits(&session) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }
    let result = tokio::task::spawn_blocking(move || infer_protocol(&session)).await;
    match result {
        Ok(Ok(report)) => {
            let spec_yaml = report.spec.to_yaml().unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({ "report": report, "spec_yaml": spec_yaml })),
            )
                .into_response()
        }
        Ok(Err(InferError::EncryptionDetected(rep))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error_code": "encryption_detected",
                "error": rep.diagnostic.clone().unwrap_or_else(|| "Encrypted transport detected".to_string()),
                "entropy": rep
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "inference worker failed" })),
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

    let policy = match SafetyPolicy::try_from_spec(&spec) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if let Some(vid) = req.virtual_device_id {
        let Some(dev) = create_builtin_device(&vid) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("unknown virtual device '{vid}'") })),
            )
                .into_response();
        };
        let mut adapter = BoxedVirtualAdapter::new(dev);
        // Delays skipped only for in-memory virtual simulators.
        let verifier = ActiveVerifier::new(policy).without_delays();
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
        let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid UDP socket address" })),
            )
                .into_response();
        };
        if !addr.ip().is_loopback() && !state.allow_lan_verify {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "non-loopback UDP verification is blocked by default; restart with --allow-lan-verify to probe LAN hardware"
                })),
            )
                .into_response();
        }
        // Real UDP targets strictly keep safety inter-probe rate-limiting delays.
        let verifier = ActiveVerifier::new(policy);
        match LanUdpAdapter::connect(addr, Duration::from_secs(1)).await {
            Ok(mut adapter) => match verifier.verify(&mut adapter, &spec).await {
                Ok(report) => {
                    (StatusCode::OK, Json(json!({ "verification": report }))).into_response()
                }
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

    let policy = match SafetyPolicy::try_from_spec(&spec) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error_code": "safety_violation", "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let guard = SafetyGuard::new(policy);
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
            for step in &spec.handshake {
                if let Some(hs_bytes) = decode_clean_hex(&step.tx_hex)
                    && guard.validate_handshake_step(step, &hs_bytes).is_ok()
                {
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
            let safe_id = to_snake_ident(&spec.device.id);
            let mut resp = Response::new(axum::body::Body::from(bytes));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            );
            resp.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            let disp = format!("attachment; filename=\"{safe_id}-liberatehw.zip\"");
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

async fn api_twin_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let slot = state.active_twin.lock().await;
    if let Some((proto, handle)) = slot.as_ref() {
        let rt = handle.runtime.lock().await;
        Json(json!({
            "running": true,
            "protocol": proto,
            "device_id": rt.spec().device.id,
            "bind_addr": handle.local_addr.to_string(),
            "metrics": rt.metrics(),
            "state": rt.state()
        }))
    } else {
        Json(json!({
            "running": false
        }))
    }
}

#[derive(Debug, Deserialize)]
struct TwinStartRequest {
    spec_yaml: String,
    #[serde(default = "default_twin_proto")]
    protocol: String,
    #[serde(default)]
    chaos: ChaosProfile,
}

fn default_twin_proto() -> String {
    "udp".to_string()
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
    let proto = match req.protocol.to_ascii_lowercase().as_str() {
        "tcp" => "tcp",
        "usbip" => "usbip",
        _ => "udp",
    };
    let handle_res = match proto {
        "tcp" => spawn_tcp_twin(bind, spec.clone(), req.chaos).await,
        "usbip" => spawn_usbip_twin(bind, spec.clone(), req.chaos).await,
        _ => spawn_udp_twin(bind, spec.clone(), req.chaos).await,
    };
    let handle = match handle_res {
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
        if let Some((_, prev)) = slot.take() {
            prev.stop();
        }
        *slot = Some((proto.to_string(), handle));
    }

    (
        StatusCode::OK,
        Json(json!({
            "running": true,
            "protocol": proto,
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
    let Some((_, handle)) = slot.as_ref() else {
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
    let Some((_, handle)) = slot.as_ref() else {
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
    if let Some((_, prev)) = slot.take() {
        prev.stop();
    }
    Json(json!({ "running": false }))
}

async fn ws_handler(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if let Some(origin) = headers.get(header::ORIGIN)
        && !origin.to_str().is_ok_and(is_allowed_origin)
    {
        return (StatusCode::FORBIDDEN, "WebSocket origin rejected").into_response();
    }
    let Ok(permit) = Arc::clone(&state.ws_permits).try_acquire_owned() else {
        return (StatusCode::TOO_MANY_REQUESTS, "too many WebSocket clients").into_response();
    };
    ws.on_upgrade(move |socket| handle_ws(socket, state, permit))
}

async fn handle_ws(
    mut socket: WebSocket,
    state: Arc<AppState>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut rx = state.events_tx.subscribe();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            evt = rx.recv() => {
                match evt {
                    Ok(ev) => {
                        if let Ok(text) = serde_json::to_string(&ev)
                            && socket.send(Message::Text(text.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

fn apply_security_headers(resp: &mut Response) {
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

async fn serve_embedded_ui(uri: Uri) -> impl IntoResponse {
    let raw_path = uri.path().trim_start_matches('/');
    if raw_path.contains("..") || raw_path.contains('\\') {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }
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
        apply_security_headers(&mut resp);
        return resp;
    }

    if let Some(index) = StudioAssets::get("index.html") {
        let mut resp = Response::new(axum::body::Body::from(index.data.into_owned()));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        apply_security_headers(&mut resp);
        return resp;
    }

    (StatusCode::NOT_FOUND, "Studio assets missing").into_response()
}

#[derive(Debug, Deserialize)]
struct SpecValidateRequest {
    spec_yaml: String,
}

async fn api_spec_validate(Json(req): Json<SpecValidateRequest>) -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(move || {
        let parsed = HwSpec::from_yaml_validated(&req.spec_yaml);
        (parsed, req.spec_yaml)
    })
    .await;

    let Ok((parsed, raw_yaml)) = res else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "valid": false, "error": "validation worker failed" })),
        )
            .into_response();
    };

    match parsed {
        Ok(spec) => {
            let canonical_yaml = spec.to_yaml().unwrap_or(raw_yaml);
            (
                StatusCode::OK,
                Json(json!({
                    "valid": true,
                    "spec": spec,
                    "spec_yaml": canonical_yaml
                })),
            )
                .into_response()
        }
        Err(liberatehw_spec::SpecError::Validation(errs)) => {
            let messages: Vec<String> = errs.iter().map(ToString::to_string).collect();
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "valid": false,
                    "error": messages.join("; "),
                    "errors": messages
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "valid": false,
                "error": e.to_string(),
                "errors": [e.to_string()]
            })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct DecodeFrameRequest {
    spec_yaml: String,
    hex: String,
}

async fn api_decode(Json(req): Json<DecodeFrameRequest>) -> impl IntoResponse {
    let Some(raw) = decode_clean_hex(&req.hex) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid hex payload" })),
        )
            .into_response();
    };
    if raw.is_empty() || raw.len() > liberatehw_spec::validate::MAX_FRAME_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "frame length out of allowed bounds" })),
        )
            .into_response();
    }

    let raw_len = raw.len();
    let res = tokio::task::spawn_blocking(move || {
        let spec = HwSpec::from_yaml_validated(&req.spec_yaml)?;
        let decoded = decode_any_frame(&spec, &raw);
        Ok::<_, liberatehw_spec::SpecError>((spec.device.id, decoded))
    })
    .await;

    match res {
        Ok(Ok((_, Some(decoded)))) => {
            (StatusCode::OK, Json(json!({ "decoded": decoded }))).into_response()
        }
        Ok(Ok((dev_id, None))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": format!(
                    "frame ({raw_len} B) did not match any command or telemetry pattern in '{dev_id}'"
                )
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "decode worker failed" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct DiffSpecRequest {
    old_yaml: String,
    new_yaml: String,
}

async fn api_diff(Json(req): Json<DiffSpecRequest>) -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(move || {
        let old = HwSpec::from_yaml_validated(&req.old_yaml)
            .map_err(|e| format!("old_yaml invalid: {e}"))?;
        let new = HwSpec::from_yaml_validated(&req.new_yaml)
            .map_err(|e| format!("new_yaml invalid: {e}"))?;
        let diff = diff_specs(&old, &new);
        let summary = diff.format_summary();
        Ok::<_, String>((diff, summary))
    })
    .await;

    match res {
        Ok(Ok((diff, summary))) => (
            StatusCode::OK,
            Json(json!({ "diff": diff, "summary": summary })),
        )
            .into_response(),
        Ok(Err(msg)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "diff worker failed" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct AnnotateCaptureRequest {
    session: CaptureSession,
    annotations: BTreeMap<usize, ActionLabel>,
}

async fn api_capture_annotate(Json(req): Json<AnnotateCaptureRequest>) -> impl IntoResponse {
    if let Err(msg) = check_session_limits(&req.session) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }
    let inferred = tokio::task::spawn_blocking(move || {
        let annotated = apply_packet_annotations(&req.session, &req.annotations);
        let result = infer_protocol(&annotated);
        (annotated, result)
    })
    .await;
    match inferred {
        Ok((annotated, Ok(report))) => {
            let spec_yaml = report.spec.to_yaml().unwrap_or_default();
            (
                StatusCode::OK,
                Json(json!({
                    "session": annotated,
                    "report": report,
                    "spec_yaml": spec_yaml
                })),
            )
                .into_response()
        }
        Ok((annotated, Err(e))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string(), "session": annotated })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "annotation inference worker failed" })),
        )
            .into_response(),
    }
}

async fn api_registry_match(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let dir = state.registry_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        let reg = Registry::load_dir(&dir)?;
        let usb = list_usb_devices().unwrap_or_default();
        let mut matches = Vec::new();
        for dev in usb {
            for entry in reg.match_usb(dev.vendor_id, dev.product_id) {
                let mut clean = entry.clone();
                clean.source_path = None;
                matches.push(json!({
                    "vendor_id": dev.vendor_id,
                    "product_id": dev.product_id,
                    "product": dev.product,
                    "entry": clean
                }));
            }
        }
        Ok::<_, anyhow::Error>(matches)
    })
    .await;

    match res {
        Ok(Ok(matches)) => (StatusCode::OK, Json(json!({ "matches": matches }))).into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to scan host devices against registry" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ControlEncodeRequest {
    spec_yaml: String,
    command_id: String,
    values: BTreeMap<String, FieldValue>,
    #[serde(default)]
    seq: Option<u64>,
}

async fn api_control_encode(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ControlEncodeRequest>,
) -> impl IntoResponse {
    let work = tokio::task::spawn_blocking(move || {
        let spec = HwSpec::from_yaml_validated(&req.spec_yaml)
            .map_err(|e| (StatusCode::BAD_REQUEST, None, e.to_string()))?;
        let Some(cmd) = spec.command(&req.command_id) else {
            return Err((
                StatusCode::NOT_FOUND,
                None,
                format!("unknown command '{}'", req.command_id),
            ));
        };
        let tx_bytes = encode_command(&spec, &req.command_id, &req.values, req.seq)
            .map_err(|e| (StatusCode::BAD_REQUEST, None, e.to_string()))?;
        let policy = SafetyPolicy::try_from_spec(&spec).map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                Some("safety_violation"),
                e.to_string(),
            )
        })?;
        let guard = SafetyGuard::new(policy);
        if let Err(violation) = guard.validate_probe(cmd, &req.values, &tx_bytes) {
            return Err((
                StatusCode::FORBIDDEN,
                Some("safety_violation"),
                violation.to_string(),
            ));
        }
        let endpoint = cmd.endpoint.clone();
        Ok((spec.device.id, endpoint, req.command_id, tx_bytes))
    })
    .await;

    let (device_id, endpoint, command_id, tx_bytes) = match work {
        Ok(Ok(tuple)) => tuple,
        Ok(Err((code, Some(err_code), msg))) => {
            return (code, Json(json!({ "error_code": err_code, "error": msg }))).into_response();
        }
        Ok(Err((code, None, msg))) => {
            return (code, Json(json!({ "error": msg }))).into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "control encode worker failed" })),
            )
                .into_response();
        }
    };

    let tx_hex = hex::encode_upper(&tx_bytes);
    state.emit_event("webhw", &device_id, "HostToDevice", &tx_hex, &command_id);
    (
        StatusCode::OK,
        Json(json!({
            "endpoint": endpoint,
            "tx_hex": tx_hex,
            "tx_bytes": tx_bytes
        })),
    )
        .into_response()
}
