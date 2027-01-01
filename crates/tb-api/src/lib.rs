use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tb_config::app_model::AppConfig;
use tb_config::KernelConfig;
use tb_outbound::OutboundManager;
use tb_procmap::ProcessInfo;
use tb_router::{RouteContext, Router};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower_http::cors::CorsLayer;

pub const TRAFFIC_BOX_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct ClashApiState {
    pub secret: String,
    pub outbounds: Arc<OutboundManager>,
    pub router: Option<Arc<Router>>,
}

pub struct ClashApiServer {
    pub listen_addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl ClashApiServer {
    pub async fn start(
        cfg: &KernelConfig,
        outbounds: Arc<OutboundManager>,
        router: Option<Arc<Router>>,
    ) -> Result<Option<Self>> {
        let Some(clash_cfg) = cfg
            .experimental
            .as_ref()
            .and_then(|e| e.clash_api.as_ref())
        else {
            return Ok(None);
        };
        let Some(addr_str) = clash_cfg
            .external_controller
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(None);
        };

        let secret = clash_cfg.secret.clone().unwrap_or_default();
        let state = ClashApiState {
            secret,
            outbounds,
            router,
        };

        let listener = TcpListener::bind(addr_str)
            .await
            .with_context(|| format!("bind Clash API external_controller on {addr_str}"))?;
        let listen_addr = listener.local_addr()?;
        tracing::info!("clash-api: restful controller listening at {listen_addr}");

        let app = build_clash_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Some(Self {
            listen_addr,
            handle,
        }))
    }

    pub fn shutdown(&mut self) {
        self.handle.abort();
    }
}

impl Drop for ClashApiServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn build_clash_router(state: ClashApiState) -> AxumRouter {
    AxumRouter::new()
        .route("/", get(clash_root))
        .route("/version", get(clash_version))
        .route("/proxies", get(clash_list_proxies))
        .route(
            "/proxies/:name",
            get(clash_get_proxy).put(clash_select_proxy),
        )
        .route("/proxies/:name/delay", get(clash_probe_delay))
        .route(
            "/connections",
            get(clash_get_connections).delete(clash_close_all_connections),
        )
        .route("/connections/:id", delete(clash_close_one_connection))
        .route("/simulate", post(clash_simulate_route))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            clash_auth_middleware,
        ))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn clash_auth_middleware(
    State(state): State<ClashApiState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    if state.secret.is_empty() {
        return next.run(req).await;
    }
    let expected = format!("Bearer {}", state.secret);
    let ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s == expected)
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"message": "Unauthorized"})),
        )
            .into_response();
    }
    next.run(req).await
}

async fn clash_root() -> Json<Value> {
    Json(json!({"hello": "traffic-box", "version": TRAFFIC_BOX_VERSION}))
}

async fn clash_version() -> Json<Value> {
    Json(json!({
        "version": format!("traffic-box {TRAFFIC_BOX_VERSION}"),
        "meta": true,
        "premium": true,
        "traffic_box": true
    }))
}

async fn clash_list_proxies(State(state): State<ClashApiState>) -> Json<Value> {
    let mut map = serde_json::Map::new();
    for tag in state.outbounds.ordered_tags() {
        if let Some(val) = serialize_proxy_item(&state.outbounds, tag) {
            map.insert(tag.clone(), val);
        }
    }
    Json(json!({ "proxies": map }))
}

async fn clash_get_proxy(
    State(state): State<ClashApiState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match serialize_proxy_item(&state.outbounds, &name) {
        Some(val) => Json(val).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"message": "Proxy not found"})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SelectProxyPayload {
    name: String,
}

async fn clash_select_proxy(
    State(state): State<ClashApiState>,
    AxumPath(group_name): AxumPath<String>,
    Json(body): Json<SelectProxyPayload>,
) -> Response {
    match state.outbounds.select_outbound(&group_name, &body.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct DelayQuery {
    #[serde(default)]
    #[allow(dead_code)]
    url: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    timeout: Option<u64>,
}

async fn clash_probe_delay(
    State(state): State<ClashApiState>,
    AxumPath(name): AxumPath<String>,
    Query(_q): Query<DelayQuery>,
) -> Response {
    match state.outbounds.probe_outbound_https_delay(&name).await {
        Ok(ms) => Json(json!({ "delay": ms })).into_response(),
        Err(e) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

async fn clash_get_connections(State(state): State<ClashApiState>) -> Json<Value> {
    let conns = state.outbounds.tracker.snapshot();
    let up = state.outbounds.tracker.total_upload.load(Ordering::Relaxed);
    let down = state
        .outbounds
        .tracker
        .total_download
        .load(Ordering::Relaxed);
    let rss = current_process_rss_bytes();
    Json(json!({
        "downloadTotal": down,
        "uploadTotal": up,
        "connections": conns,
        "memory": rss
    }))
}

async fn clash_close_all_connections(State(state): State<ClashApiState>) -> StatusCode {
    state.outbounds.tracker.close_all();
    StatusCode::NO_CONTENT
}

async fn clash_close_one_connection(
    State(state): State<ClashApiState>,
    AxumPath(id): AxumPath<String>,
) -> StatusCode {
    state.outbounds.tracker.close_one(&id);
    StatusCode::NO_CONTENT
}

#[derive(Debug, Deserialize)]
pub struct SimulateRequest {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_sim_port")]
    pub port: u16,
    #[serde(default = "default_sim_net")]
    pub network: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub inbound: String,
}

fn default_sim_port() -> u16 {
    443
}
fn default_sim_net() -> String {
    "tcp".to_string()
}

async fn clash_simulate_route(
    State(state): State<ClashApiState>,
    Json(req): Json<SimulateRequest>,
) -> Response {
    let Some(router) = &state.router else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "router not initialized"})),
        )
            .into_response();
    };
    let proc_info = if !req.process_name.is_empty() || !req.process_path.is_empty() {
        Some(ProcessInfo {
            pid: 0,
            process_name: if req.process_name.is_empty() {
                Path::new(&req.process_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                req.process_name
            },
            exec_path: req.process_path.clone(),
            app_bundle_path: String::new(),
        })
    } else {
        None
    };

    let ctx = RouteContext {
        inbound_tag: if req.inbound.is_empty() {
            "in-system".to_string()
        } else {
            req.inbound
        },
        auth_user: String::new(),
        network: req.network,
        source_ip: Some("127.0.0.1".parse().unwrap()),
        source_port: 50000,
        dest_host: req.host.clone(),
        dest_ip: req.host.parse().ok(),
        dest_port: req.port,
        sniffed_protocol: String::new(),
        process: proc_info,
    };
    let trace = router.simulate(ctx).await;
    Json(trace).into_response()
}

fn serialize_proxy_item(outbounds: &OutboundManager, tag: &str) -> Option<Value> {
    let history: Vec<Value> = outbounds
        .delay_history
        .get(tag)
        .map(|h| {
            h.iter()
                .map(|e| json!({"time": e.time, "delay": e.delay}))
                .collect()
        })
        .unwrap_or_default();

    if let Some(grp) = outbounds.selectors.get(tag) {
        let now = grp.selected.load().as_ref().clone();
        return Some(json!({
            "name": grp.tag,
            "type": grp.kind,
            "now": now,
            "all": grp.candidates,
            "history": history,
            "udp": true
        }));
    }

    let ob = outbounds.outbound_config(tag)?;
    let display_type = match ob.r#type.as_str() {
        "direct" => "Direct",
        "block" => "Reject",
        "shadowsocks" => "Shadowsocks",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria2" => "Hysteria2",
        "tuic" => "TUIC",
        "anytls" => "AnyTLS",
        "socks" => "Socks5",
        "http" => "Http",
        other => other,
    };
    Some(json!({
        "name": tag,
        "type": display_type,
        "history": history,
        "udp": !matches!(ob.r#type.as_str(), "http" | "anytls")
    }))
}

// ============================================================================
// Standalone Unified `traffic-box serve` Mode (`/api/*` + Static `ui_dist`)
// ============================================================================

#[derive(Clone)]
pub struct UnifiedServeState {
    pub config_path: PathBuf,
    pub ui_dir: Option<PathBuf>,
    pub app_cfg: Arc<RwLock<AppConfig>>,
    pub outbounds: Option<Arc<OutboundManager>>,
    pub router: Option<Arc<Router>>,
}

pub async fn run_unified_serve(
    config_path: PathBuf,
    ui_dir: Option<PathBuf>,
    outbounds: Option<Arc<OutboundManager>>,
    router: Option<Arc<Router>>,
) -> Result<()> {
    let app_cfg: AppConfig = if config_path.exists() {
        let raw = fs::read_to_string(&config_path)?;
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        AppConfig::default()
    };
    let listen_addr = app_cfg.listen_addr.clone();
    let state = UnifiedServeState {
        config_path,
        ui_dir,
        app_cfg: Arc::new(RwLock::new(app_cfg)),
        outbounds,
        router,
    };

    let router_app = build_unified_app_router(state);
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind unified serve API on {listen_addr}"))?;
    tracing::info!("traffic-box serve listening at http://{listen_addr}");
    axum::serve(listener, router_app).await?;
    Ok(())
}

pub fn build_unified_app_router(state: UnifiedServeState) -> AxumRouter {
    AxumRouter::new()
        .route("/api/ping", get(api_ping))
        .route("/api/tray-state", get(api_tray_state))
        .route("/api/status", get(api_status))
        .route("/api/settings", post(api_update_settings))
        .route("/api/proxies", get(api_list_proxies))
        .route("/api/series", get(api_list_series))
        .route("/api/clash", get(api_get_clash))
        .route("/api/monitor/connections", get(api_monitor_connections))
        .route("/api/simulate", post(api_simulate))
        .fallback(get(serve_static_ui))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn api_ping() -> Json<Value> {
    Json(json!({
        "ok": true,
        "engine_core": "traffic-box",
        "version": TRAFFIC_BOX_VERSION
    }))
}

async fn api_tray_state(State(st): State<UnifiedServeState>) -> Json<Value> {
    let cfg = st.app_cfg.read().clone();
    Json(json!({
        "enabled": cfg.enabled,
        "tun_enabled": cfg.tun_enabled,
        "engine_core": cfg.engine_core,
        "engine_version": format!("traffic-box {TRAFFIC_BOX_VERSION}"),
        "engine_memory_bytes": current_process_rss_bytes(),
        "traffic_box_available": true,
        "dispatcher_port": cfg.dispatcher_port
    }))
}

async fn api_status(State(st): State<UnifiedServeState>) -> Json<Value> {
    let cfg = st.app_cfg.read().clone();
    Json(json!({
        "enabled": cfg.enabled,
        "auto_start": cfg.auto_start,
        "tun_enabled": cfg.tun_enabled,
        "tun_active": cfg.tun_enabled,
        "engine_core": cfg.engine_core,
        "engine_version": format!("traffic-box {TRAFFIC_BOX_VERSION}"),
        "engine_memory_bytes": current_process_rss_bytes(),
        "traffic_box_available": true,
        "listen_addr": cfg.listen_addr,
        "dispatcher_port": cfg.dispatcher_port,
        "direct_dns_mode": cfg.direct_dns_mode,
        "residential_transit_mode": cfg.residential_transit_mode,
        "bypass_entries": cfg.bypass_entries,
        "bypass_apps": cfg.bypass_apps,
        "proxies": cfg.proxies,
        "series": cfg.series,
        "clash": cfg.clash
    }))
}

async fn api_update_settings(
    State(st): State<UnifiedServeState>,
    Json(patch): Json<HashMap<String, Value>>,
) -> Response {
    {
        let mut cfg = st.app_cfg.write();
        if let Some(v) = patch.get("enabled").and_then(|v| v.as_bool()) {
            cfg.enabled = v;
        }
        if let Some(v) = patch.get("tun_enabled").and_then(|v| v.as_bool()) {
            cfg.tun_enabled = v;
        }
        if let Some(v) = patch.get("engine_core").and_then(|v| v.as_str()) {
            cfg.engine_core = v.to_string();
        }
        if let Some(v) = patch.get("direct_dns_mode").and_then(|v| v.as_str()) {
            cfg.direct_dns_mode = v.to_string();
        }
        if let Ok(raw) = serde_json::to_string_pretty(&*cfg) {
            if let Some(parent) = st.config_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&st.config_path, raw);
        }
    }
    api_status(State(st)).await.into_response()
}

async fn api_list_proxies(State(st): State<UnifiedServeState>) -> Json<Value> {
    Json(json!({ "proxies": st.app_cfg.read().proxies }))
}

async fn api_list_series(State(st): State<UnifiedServeState>) -> Json<Value> {
    Json(json!({ "series": st.app_cfg.read().series }))
}

async fn api_get_clash(State(st): State<UnifiedServeState>) -> Json<Value> {
    Json(st.app_cfg.read().clash.clone())
}

async fn api_monitor_connections(State(st): State<UnifiedServeState>) -> Json<Value> {
    if let Some(ob) = &st.outbounds {
        Json(json!({
            "connections": ob.tracker.snapshot(),
            "memory": current_process_rss_bytes()
        }))
    } else {
        Json(json!({
            "connections": [],
            "memory": current_process_rss_bytes()
        }))
    }
}

async fn api_simulate(
    State(st): State<UnifiedServeState>,
    Json(req): Json<SimulateRequest>,
) -> Response {
    if let (Some(ob), Some(r)) = (&st.outbounds, &st.router) {
        let cs = ClashApiState {
            secret: String::new(),
            outbounds: Arc::clone(ob),
            router: Some(Arc::clone(r)),
        };
        return clash_simulate_route(State(cs), Json(req)).await;
    }
    Json(json!({
        "effective_host": req.host,
        "matched_rule": "final",
        "final_outbound": "direct",
        "chains": ["direct"],
        "rejected": false,
        "steps": []
    }))
    .into_response()
}

async fn serve_static_ui(State(st): State<UnifiedServeState>, req: Request) -> Response {
    let Some(base_dir) = &st.ui_dir else {
        return (StatusCode::NOT_FOUND, "UI directory not configured").into_response();
    };
    let rel = req.uri().path().trim_start_matches('/');
    let candidate = if rel.is_empty() {
        base_dir.join("index.html")
    } else {
        base_dir.join(rel)
    };
    let target_file = if candidate.is_file() {
        candidate
    } else {
        base_dir.join("index.html")
    };
    let Ok(bytes) = fs::read(&target_file) else {
        return (StatusCode::NOT_FOUND, "UI asset not found").into_response();
    };
    let mime = match target_file
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        _ => "application/octet-stream",
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .body(Body::from(bytes))
        .unwrap()
}

// ============================================================================
// Cross-Platform Process Physical Memory (RSS Bytes) Query
// ============================================================================

#[derive(Serialize)]
pub struct RssSample {
    pub rss_bytes: u64,
}

pub fn current_process_rss_bytes() -> u64 {
    #[cfg(target_os = "macos")]
    unsafe {
        // Query XNU `proc_pid_rusage(getpid(), RUSAGE_INFO_V2, ...)` -> `ri_phys_footprint` (offset 72 in 160-byte v2 struct),
        // which matches macOS Activity Monitor's "Memory" column and excludes shared dyld system cache pages.
        const RUSAGE_INFO_V2: i32 = 2;
        extern "C" {
            fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut u8) -> i32;
        }
        let mut rbuf = [0u8; 256];
        if proc_pid_rusage(libc::getpid(), RUSAGE_INFO_V2, rbuf.as_mut_ptr()) == 0 {
            let footprint = u64::from_ne_bytes(rbuf[72..80].try_into().unwrap());
            if footprint > 0 {
                return footprint;
            }
        }

        const MACH_TASK_BASIC_INFO: u32 = 20;
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [u32; 2],
            system_time: [u32; 2],
            policy: i32,
            suspend_count: i32,
        }
        extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: u32,
                task_info_out: *mut MachTaskBasicInfo,
                task_info_outCnt: *mut u32,
            ) -> i32;
        }
        let mut info: MachTaskBasicInfo = std::mem::zeroed();
        let mut count =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
        if task_info(
            mach_task_self(),
            MACH_TASK_BASIC_INFO,
            &mut info,
            &mut count,
        ) == 0
        {
            return info.resident_size;
        }
        0
    }

    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            return pmc.WorkingSetSize as u64;
        }
        0
    }

    #[cfg(target_os = "ios")]
    unsafe {
        const TASK_VM_INFO: u32 = 22;
        const MACH_TASK_BASIC_INFO: u32 = 20;
        #[repr(C)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [u32; 2],
            system_time: [u32; 2],
            policy: i32,
            suspend_count: i32,
        }
        extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: u32,
                task_info_out: *mut u8,
                task_info_outCnt: *mut u32,
            ) -> i32;
        }
        // Query XNU `TASK_VM_INFO` `phys_footprint` (offset 184 bytes in 64-bit Darwin `task_vm_info_data_t`),
        // matching iOS Jetsam's 50 MB NetworkExtension memory accounting.
        let mut vm_buf = [0u64; 64];
        let mut vm_cnt = ((std::mem::size_of_val(&vm_buf)) / std::mem::size_of::<u32>()) as u32;
        if task_info(
            mach_task_self(),
            TASK_VM_INFO,
            vm_buf.as_mut_ptr() as *mut u8,
            &mut vm_cnt,
        ) == 0
        {
            let footprint = vm_buf[23]; // 23 * 8 = byte offset 184 (`phys_footprint`)
            if footprint > 0 && footprint < (16 * 1024 * 1024 * 1024) {
                return footprint;
            }
        }
        let mut info: MachTaskBasicInfo = std::mem::zeroed();
        let mut count =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
        if task_info(
            mach_task_self(),
            MACH_TASK_BASIC_INFO,
            &mut info as *mut MachTaskBasicInfo as *mut u8,
            &mut count,
        ) == 0
        {
            return info.resident_size;
        }
        0
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
    {
        0
    }
}
