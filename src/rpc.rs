// src/rpc.rs
mod bitcoind;
mod wallet_rpc;

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use tower_http::cors::{AllowOrigin, CorsLayer};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::mempool::blind_box::QuantumMempool;
use crate::block::Block;
use crate::storage::QuantumStorage;
use crate::network::NetworkPayload;
// Included TxWitness for isolated signature processing.
use crate::transaction::{Transaction, TxIn, TxOut, TxWitness};
use sha2::{Digest, Sha256};

// Transfer sizing (ML-DSA-65 witnesses make each input ~5.3KB).
pub(crate) const TX_BASE_BYTES: u64 = 30;
pub(crate) const TX_IN_BYTES: u64 = 5350;
pub(crate) const TX_OUT_BYTES: u64 = 50;

pub(crate) fn transfer_fee_io(input_count: u64, output_count: u64) -> u64 {
    (TX_BASE_BYTES + input_count * TX_IN_BYTES + output_count * TX_OUT_BYTES)
        * crate::config::MIN_RELAY_FEE_RATE
        * 5
}

fn transfer_fee(input_count: u64) -> u64 {
    transfer_fee_io(input_count, 2)
}

#[derive(Clone)]
pub struct RpcState {
    pub port: u16, 
    pub datadir: String, // Industrial standard isolated storage path.
    pub mempool: Arc<Mutex<QuantumMempool>>,
    pub latest_block: Arc<Mutex<Block>>,
    pub utxo_tx: tokio::sync::mpsc::Sender<crate::utxo::UtxoCommand>,
    pub p2p_tx: tokio::sync::mpsc::Sender<NetworkPayload>,
    // Relies on row-level UTXO mutexes to allow concurrent state operations.
    
    // Integrated QuantumStorage to query physical chain height.
    pub storage: Arc<QuantumStorage>,
    pub explorer_enabled: bool,
}

#[derive(Serialize)]
pub struct NodeInfoResponse {
    pub current_height: u64,
    pub mempool_size: usize,
    pub status: String,
}

#[derive(Serialize)]
pub struct ApiResponse {
    pub success: bool,
    pub message: String,
    pub tx_hash: Option<String>, 
}

#[derive(Deserialize)]
pub struct BalanceRequest {
    pub address: String,
}

#[derive(Serialize)]
pub struct BalanceResponse {
    pub address: String,
    pub confirmed_sats: u64, 
    pub unconfirmed_sats: u64, 
    pub pending_sats: u64,     
    pub locked_sats: u64,      
    /// Received with a recovery key of somebody else, who can take the coins
    /// back later. Not part of any other amount here.
    pub recoverable_sats: u64,
    pub spendable_utxos: u64,
    /// Largest amount a single transfer can send after its own fee.
    pub max_send_sats: u64,
    pub max_send_fee_sats: u64,
    pub max_send_inputs: u64,
}

#[derive(Deserialize)]
pub struct TransferRequest {
    // Use string representation to prevent IEEE 754 precision loss.
    pub amount_qbtc: String,
    pub target_hex: String, 
    pub wallet_name: Option<String>, 
    pub password: Option<String>, 
}

#[derive(Deserialize)]
pub struct WalletActionReq {
    pub wallet_name: String, 
    pub mnemonic: Option<String>,
    pub password: Option<String>, 
}

#[derive(Serialize)]
pub struct WalletActionRes { 
    pub success: bool, 
    pub message: String, 
    pub address: Option<String>, 
    pub mnemonic: Option<String> 
}

#[derive(Deserialize)]
pub struct TxStatusRequest {
    pub tx_hash: String,
}

#[derive(Serialize)]
pub struct TxStatusResponse {
    pub status: String, 
}

#[derive(Deserialize)]
pub struct VerifyTargetRequest {
    pub target: String,
}

#[derive(Serialize)]
pub struct VerifyTargetResponse {
    pub is_valid: bool,
    pub exact_hex: Option<String>,
    pub message: String,
}

// Constant-time comparison so response timing doesn't leak the token.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The name in a Host header, without the port.
fn host_name(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    if host.starts_with('[') {
        host.split(']').next().map(|h| format!("{}]", h)).unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or("").to_string()
    }
}

fn is_loopback_name(name: &str) -> bool {
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

// Without a token the RPC is only trusted for requests that really target the
// local node. Checking Host stops pages that rebind their own domain to
// 127.0.0.1 from reaching it through the browser. Reverse proxies can list
// their public host names in QBTC_RPC_ALLOWED_HOSTS (or set QBTC_RPC_TOKEN).
fn host_allowed(req: &Request) -> bool {
    let host = match req.headers().get(header::HOST).and_then(|h| h.to_str().ok()) {
        Some(h) => h,
        None => return false,
    };
    let name = host_name(host);
    if is_loopback_name(&name) {
        return true;
    }
    std::env::var("QBTC_RPC_ALLOWED_HOSTS")
        .map(|list| list.split(',').any(|h| h.trim().eq_ignore_ascii_case(&name)))
        .unwrap_or(false)
}

fn allowed_origin_strings() -> Vec<String> {
    let mut list: Vec<String> = [
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    if let Ok(extra) = std::env::var("QBTC_RPC_CORS_ORIGINS") {
        for item in extra.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                list.push(trimmed.to_string());
            }
        }
    }
    list
}

// Blocks cross-origin browser requests (including CORS simple requests such as
// POST text/plain) before any RPC dispatcher or file I/O runs.
fn browser_request_blocked(req: &Request, allowed_origins: &[String]) -> bool {
    if let Some(site) = req.headers().get("sec-fetch-site") {
        let val = site.to_str().unwrap_or("");
        if val.eq_ignore_ascii_case("cross-site") {
            return true;
        }
    }
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        match origin.to_str() {
            Ok(o) => {
                if !allowed_origins.iter().any(|allowed| allowed == o) {
                    return true;
                }
            }
            Err(_) => return true,
        }
    }
    false
}

#[derive(Clone)]
struct RpcAuthConfig {
    explicit_token: Option<Arc<Zeroizing<Vec<u8>>>>,
    explicit_basic_b64: Option<Arc<Zeroizing<Vec<u8>>>>,
    cookie_basic_b64: Option<Arc<Zeroizing<Vec<u8>>>>,
    allowed_origins: Arc<Vec<String>>,
}

impl RpcAuthConfig {
    fn from_env_and_datadir(datadir: &str) -> Self {
        let token_opt = std::env::var("QBTC_RPC_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| Arc::new(Zeroizing::new(s.into_bytes())));

        let rpc_user = std::env::var("QBTC_RPC_USER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let rpc_pass = std::env::var("QBTC_RPC_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty());

        let basic_opt = rpc_pass.map(|pass| {
            let user = rpc_user.unwrap_or_else(|| "qbtc".to_string());
            let cred = Zeroizing::new(format!("{}:{}", user, pass));
            let encoded = BASE64_STD.encode(cred.as_bytes()).into_bytes();
            Arc::new(Zeroizing::new(encoded))
        });

        let cookie_opt = if token_opt.is_none() && basic_opt.is_none() {
            match Self::write_cookie_file(datadir) {
                Ok((cookie_path, b64)) => {
                    println!("[INFO] RPC: Cookie authentication active at {}", cookie_path);
                    Some(Arc::new(Zeroizing::new(b64.into_bytes())))
                }
                Err(e) => {
                    println!("[WARN] RPC: Failed to create .cookie file ({}); JSON-RPC requires QBTC_RPC_PASSWORD or QBTC_RPC_TOKEN.", e);
                    None
                }
            }
        } else {
            None
        };

        Self {
            explicit_token: token_opt,
            explicit_basic_b64: basic_opt,
            cookie_basic_b64: cookie_opt,
            allowed_origins: Arc::new(allowed_origin_strings()),
        }
    }

    fn write_cookie_file(datadir: &str) -> Result<(String, String), String> {
        use rand::rngs::SysRng;
        use rand::Rng;
        use rand_core::UnwrapErr;
        use std::io::Write;

        fs::create_dir_all(datadir).map_err(|e| e.to_string())?;
        let mut secret = Zeroizing::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(&mut *secret);
        let hex_secret: String = secret.iter().map(|b| format!("{:02x}", b)).collect();
        let cookie_plain = Zeroizing::new(format!("__cookie__:{}", hex_secret));
        let cookie_b64 = BASE64_STD.encode(cookie_plain.as_bytes());

        let cookie_path = format!("{}/.cookie", datadir);
        let mut rnd = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut rnd);
        let tmp_path = format!("{}.tmp.{:016x}", cookie_path, u64::from_le_bytes(rnd));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let res = (|| -> Result<(), String> {
            let mut f = opts.open(&tmp_path).map_err(|e| e.to_string())?;
            f.write_all(cookie_plain.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            fs::rename(&tmp_path, &cookie_path).map_err(|e| e.to_string())
        })();

        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok((cookie_path, cookie_b64))
    }

    fn has_explicit_credentials(&self) -> bool {
        self.explicit_token.is_some() || self.explicit_basic_b64.is_some()
    }

    fn verify_authorization(&self, raw_header: &[u8], allow_cookie: bool) -> bool {
        if let Some(tok) = &self.explicit_token {
            if ct_eq(raw_header, tok.as_slice()) {
                return true;
            }
        }

        let Ok(header_str) = std::str::from_utf8(raw_header) else {
            return false;
        };
        let trimmed = header_str.trim();

        if trimmed.len() > 7 && trimmed.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("bearer ")) {
            let bearer = trimmed[7..].trim().as_bytes();
            if let Some(tok) = &self.explicit_token {
                if ct_eq(bearer, tok.as_slice()) {
                    return true;
                }
            }
        }

        if trimmed.len() > 6 && trimmed.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("basic ")) {
            let b64_part = trimmed[6..].trim();
            if let Some(expected_b64) = &self.explicit_basic_b64 {
                if ct_eq(b64_part.as_bytes(), expected_b64.as_slice()) {
                    return true;
                }
            }
            if allow_cookie {
                if let Some(cookie_b64) = &self.cookie_basic_b64 {
                    if ct_eq(b64_part.as_bytes(), cookie_b64.as_slice()) {
                        return true;
                    }
                }
            }
            if let Some(tok) = &self.explicit_token {
                if b64_part.len() <= 512 {
                    if let Ok(decoded) = BASE64_STD.decode(b64_part.as_bytes()) {
                        let decoded = Zeroizing::new(decoded);
                        if let Some(colon_pos) = decoded.iter().position(|&b| b == b':') {
                            let pass_part = &decoded[colon_pos + 1..];
                            if ct_eq(pass_part, tok.as_slice()) {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        false
    }
}

// Preserves zero-config local desktop/pool behavior on /api/* when no explicit
// env credentials are set, while blocking cross-site browser requests.
async fn legacy_api_auth(
    State(cfg): State<RpcAuthConfig>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if browser_request_blocked(&req, &cfg.allowed_origins) {
        return Err(StatusCode::FORBIDDEN);
    }
    if !cfg.has_explicit_credentials() {
        if host_allowed(&req) {
            return Ok(next.run(req).await);
        }
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(auth) = req.headers().get(header::AUTHORIZATION) {
        if cfg.verify_authorization(auth.as_bytes(), false) {
            return Ok(next.run(req).await);
        }
    }
    Err(StatusCode::UNAUTHORIZED)
}

// Enforces mandatory Basic/Token/.cookie authentication on bitcoind JSON-RPC
// routes (`POST /` and `POST /wallet/:wallet_name`).
async fn bitcoind_rpc_auth(
    State(cfg): State<RpcAuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    if browser_request_blocked(&req, &cfg.allowed_origins) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !cfg.has_explicit_credentials() && !host_allowed(&req) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(auth) = req.headers().get(header::AUTHORIZATION) {
        if cfg.verify_authorization(auth.as_bytes(), true) {
            return next.run(req).await;
        }
    }
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"jsonrpc\"")],
    )
        .into_response()
}

// Browser origins allowed to call the RPC: the desktop app's webview, plus
// anything listed in QBTC_RPC_CORS_ORIGINS. Arbitrary websites are refused.
fn rpc_cors() -> CorsLayer {
    let origins: Vec<axum::http::HeaderValue> = allowed_origin_strings()
        .iter()
        .filter_map(|o| axum::http::HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
}

pub async fn start_rpc_server(port: u16, state: RpcState) {
    let rpc_port = port + 4000;
    let auth_cfg = RpcAuthConfig::from_env_and_datadir(&state.datadir);

    let bind_ip: IpAddr = std::env::var("QBTC_RPC_BIND")
        .ok()
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .filter(|ip| {
            if !ip.is_loopback() && !auth_cfg.has_explicit_credentials() {
                println!(
                    "[WARN] RPC: Refusing non-loopback QBTC_RPC_BIND={} without QBTC_RPC_PASSWORD or QBTC_RPC_TOKEN; binding 127.0.0.1.",
                    ip
                );
                false
            } else {
                true
            }
        })
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
    let addr = SocketAddr::new(bind_ip, rpc_port);

    let cors = rpc_cors();
    let bitcoind_ctx = bitcoind::BitcoindRpcContext::new(state.clone());

    let legacy_app = Router::new()
        .route("/api/get_info", get(get_node_info))
        .route("/api/get_balance", post(get_tactical_balance)) 
        .route("/api/execute_transfer", post(execute_transfer)) 
        .route("/api/wallet_gen", post(api_wallet_gen))
        .route("/api/wallet_restore", post(api_wallet_restore))
        .route("/api/wallet_unlock", post(api_wallet_unlock))
        .route("/api/tx_status", post(get_tx_status))
        .route("/api/verify_target", post(verify_tactical_target))
        .route("/api/get_block_template", post(api_get_block_template))
        .route("/api/submit_block", post(api_submit_block))
        .route("/api/get_block", post(get_block_by_height))
        .route_layer(middleware::from_fn_with_state(auth_cfg.clone(), legacy_api_auth))
        .with_state(state);

    let jsonrpc_app = Router::new()
        .route("/", post(bitcoind::handle_jsonrpc_root))
        .route("/wallet/:wallet_name", post(bitcoind::handle_jsonrpc_wallet))
        .route_layer(middleware::from_fn_with_state(auth_cfg, bitcoind_rpc_auth))
        .with_state(bitcoind_ctx);

    let app = legacy_app
        .merge(jsonrpc_app)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(cors);

    println!("[INFO] RPC: Server listening on http://{}", addr);
    let listener = TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

/// The password for a new wallet. There has to be one: /api asks for no
/// credentials unless some are set, so the password is all that guards the coins.
fn new_password(given: Option<String>) -> Result<String, &'static str> {
    match given {
        Some(p) if !p.trim().is_empty() && p != crate::wallet::NO_PASSWORD_LOCK && p != crate::wallet::RPC_UNENCRYPTED_KEY => Ok(p),
        _ => Err("A password is required to create or restore a wallet."),
    }
}

/// The password to open a wallet with. The key of wallets that createwallet makes
/// without a passphrase stands in the source, and those belong behind the cookie.
///
/// A wallet that was made without a password opens without one only for a caller
/// on this machine: through a reverse proxy that would be anybody.
fn open_password(given: Option<String>, headers: &HeaderMap) -> Result<String, &'static str> {
    match given {
        Some(p) if p == crate::wallet::RPC_UNENCRYPTED_KEY => Err("Authentication failed: Invalid password."),
        Some(p) if !p.trim().is_empty() && p != crate::wallet::NO_PASSWORD_LOCK => Ok(p),
        _ if came_through_proxy(headers) => Err("This wallet needs a password. Set one with wallet_change_password in the node's console."),
        _ => Ok(crate::wallet::NO_PASSWORD_LOCK.to_string()),
    }
}

/// Whether a request shows that it was passed on by a reverse proxy. A proxy that
/// hides both the host name and the client cannot be told from a local caller.
fn came_through_proxy(headers: &HeaderMap) -> bool {
    ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip", "via"].iter().any(|h| headers.contains_key(*h))
        || !headers.get(header::HOST).and_then(|h| h.to_str().ok()).is_some_and(|h| is_loopback_name(&host_name(h)))
}

async fn api_wallet_unlock(State(state): State<RpcState>, headers: HeaderMap, Json(req): Json<WalletActionReq>) -> Json<WalletActionRes> {
    let pwd = match open_password(req.password, &headers) {
        Ok(p) => p,
        Err(e) => return Json(WalletActionRes { success: false, message: format!("Access Denied: {e}"), address: None, mnemonic: None }),
    };
    match crate::wallet::QuantumWallet::load_from_disk_secure(&state.datadir, &req.wallet_name, &pwd) {
        Ok(mut w) => {
            let addr = w.qbtc_address.clone();
            w.zeroize_secrets();
            Json(WalletActionRes {
                success: true,
                message: "Vault unlocked successfully.".to_string(),
                address: Some(addr),
                mnemonic: None
            })
        },
        Err(e) => Json(WalletActionRes {
            success: false,
            message: format!("Access Denied: {}", e),
            address: None,
            mnemonic: None
        })
    }
}

async fn api_wallet_gen(State(state): State<RpcState>, Json(req): Json<WalletActionReq>) -> Json<WalletActionRes> {
    use rand::rngs::SysRng; use rand::Rng; use rand_core::UnwrapErr; use bip39::Mnemonic;
    let mut entropy = [0u8; 16]; UnwrapErr(SysRng).fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
    let phrase = mnemonic.to_string();
    let pwd = match new_password(req.password) {
        Ok(p) => p,
        Err(e) => return Json(WalletActionRes { success: false, message: e.to_string(), address: None, mnemonic: None }),
    };
    
    match crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase) {
        Ok(mut w) => {
            if let Err(e) = w.create_on_disk_secure(&state.datadir, &req.wallet_name, &pwd) {
                w.zeroize_secrets();
                return Json(WalletActionRes { success: false, message: e, address: None, mnemonic: None });
            }
            let addr = w.qbtc_address.clone();
            w.zeroize_secrets();
            Json(WalletActionRes { success: true, message: "Wallet initialized successfully.".to_string(), address: Some(addr), mnemonic: Some(phrase) })
        },
        Err(e) => Json(WalletActionRes { success: false, message: e, address: None, mnemonic: None })
    }
}

async fn api_wallet_restore(State(state): State<RpcState>, Json(req): Json<WalletActionReq>) -> Json<WalletActionRes> {
    if let Some(phrase) = req.mnemonic {
        let pwd = match new_password(req.password) {
            Ok(p) => p,
            Err(e) => return Json(WalletActionRes { success: false, message: e.to_string(), address: None, mnemonic: None }),
        };
        match crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase) {
            Ok(mut w) => {
                if let Err(e) = w.create_on_disk_secure(&state.datadir, &req.wallet_name, &pwd) {
                    w.zeroize_secrets();
                    return Json(WalletActionRes { success: false, message: e, address: None, mnemonic: None });
                }
                let addr = w.qbtc_address.clone();
                w.zeroize_secrets();
                Json(WalletActionRes { success: true, message: "Wallet restored successfully.".to_string(), address: Some(addr), mnemonic: None })
            },
            Err(e) => Json(WalletActionRes { success: false, message: e, address: None, mnemonic: None })
        }
    } else { Json(WalletActionRes { success: false, message: "Missing 12 words".to_string(), address: None, mnemonic: None }) }
}

async fn get_node_info(State(state): State<RpcState>) -> Json<NodeInfoResponse> {
    let mp = state.mempool.lock().unwrap_or_else(|e| e.into_inner());
    // Fetch physical chain length from storage instead of unix timestamp.
    let physical_height = state.storage.get_chain_list().len().saturating_sub(1) as u64;
    Json(NodeInfoResponse {
        current_height: physical_height, 
        mempool_size: mp.tx_pool.len(),
        status: "Node operational".to_string(),
    })
}

async fn get_tactical_balance(State(state): State<RpcState>, Json(req): Json<BalanceRequest>) -> Json<BalanceResponse> {
    let current_height = state.storage.get_chain_list().len() as u64;
    // Every mempool tx, not just the ones that fit the next block template:
    // a queued tx's inputs are already spent as far as this wallet is concerned.
    let pending_txs: Vec<Transaction> = state.mempool.lock().unwrap_or_else(|e| e.into_inner()).tx_pool.values().map(|e| e.tx.clone()).collect();

    let mut target_hash = [0u8; 32];
    let mut is_valid_target = false;

    if let Some(decoded) = crate::wallet::QuantumWallet::decode_qbtc_address(&req.address) {
        target_hash.copy_from_slice(&decoded[0..32]);
        is_valid_target = true;
    } else if let Some((pub_key, _)) = crate::wallet::QuantumWallet::get_public_info(&state.datadir, &req.address) {
        let mut h = Sha256::new(); h.update(&pub_key); target_hash = h.finalize().into();
        is_valid_target = true;
    }

    if !is_valid_target {
        return Json(BalanceResponse { 
            address: req.address, 
            confirmed_sats: 0, 
            unconfirmed_sats: 0,
            pending_sats: 0,      // Added missing field to satisfy Rust compiler
            locked_sats: 0,  // Added missing field to satisfy Rust compiler
            recoverable_sats: 0,
            spendable_utxos: 0,
            max_send_sats: 0,
            max_send_fee_sats: u64::default(),
            max_send_inputs: 0,
        });
    }

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = state.utxo_tx.send(crate::utxo::UtxoCommand::GetBalance { 
        pubkey_hash: target_hash, 
        current_height, 
        pending_txs: pending_txs.clone(),
        resp: resp_tx 
    }).await;
    
    // FIX: Removed the underscore from '_pending_sats' to actively receive the mempool pending balance.
    let (balance, pending_sats) = resp_rx.await.unwrap_or_default();
    let (mature_sats, locked_sats) = (balance.mature, balance.locked);

    // Mirror execute_transfer's largest-first selection: asking for the whole
    // mature balance returns every spendable UTXO in that order. The best
    // prefix is the one maximizing value minus fee (skips inputs worth less
    // than their own fee), capped by the wallet transaction size limit.
    let mut spendable_utxos = 0u64;
    let mut max_send_sats = 0u64;
    let mut max_send_fee_sats = 0u64;
    let mut max_send_inputs = 0u64;
    if mature_sats > 0 {
        let (sp_tx, sp_rx) = tokio::sync::oneshot::channel();
        let _ = state.utxo_tx.send(crate::utxo::UtxoCommand::GetSpendable {
            pubkey_hash: target_hash,
            current_height,
            required_amount: mature_sats,
            pending_txs,
            resp: sp_tx,
        }).await;
        if let Ok(Ok((selected, _))) = sp_rx.await {
            spendable_utxos = selected.len() as u64;
            let max_inputs = (crate::config::MAX_WALLET_TX_BYTES - TX_BASE_BYTES - 2 * TX_OUT_BYTES) / TX_IN_BYTES;
            let mut sum = 0u64;
            for (k, (_, record)) in selected.iter().enumerate().take(max_inputs as usize) {
                sum += record.output.value;
                let fee = transfer_fee(k as u64 + 1);
                if sum > fee && sum - fee > max_send_sats {
                    max_send_sats = sum - fee;
                    max_send_fee_sats = fee;
                    max_send_inputs = k as u64 + 1;
                }
            }
        }
    }

    // FIX: Strictly decouple pending and locked states for accurate frontend display.
    Json(BalanceResponse { 
        address: req.address, 
        confirmed_sats: mature_sats, 
        unconfirmed_sats: pending_sats + locked_sats, // Fallback
        pending_sats: pending_sats,
        locked_sats: locked_sats,
        recoverable_sats: balance.recoverable,
        spendable_utxos,
        max_send_sats,
        max_send_fee_sats,
        max_send_inputs,
    })
}

// =============================================================================
// Unified Transfer Protocol: Construct transaction, generate ML-DSA signatures,
// and broadcast directly to the network.
// =============================================================================
async fn execute_transfer(State(state): State<RpcState>, headers: HeaderMap, Json(req): Json<TransferRequest>) -> Json<ApiResponse> {
    let target_wallet = req.wallet_name.unwrap_or_else(|| "default".to_string());
    let pwd = match open_password(req.password, &headers) {
        Ok(p) => p,
        Err(e) => return Json(ApiResponse { success: false, message: format!("AUTHORIZATION FAILED: {e}"), tx_hash: None }),
    };
    
    let mut my_wallet = match crate::wallet::QuantumWallet::load_from_disk_secure(&state.datadir, &target_wallet, &pwd) {
        Ok(w) => w,
        Err(e) => return Json(ApiResponse { success: false, message: format!("AUTHORIZATION FAILED: {}", e), tx_hash: None }),
    };

    let mut target_hash = [0u8; 32]; 
    let mut is_valid_target = false;

    if let Some(decoded) = crate::wallet::QuantumWallet::decode_qbtc_address(&req.target_hex) {
        target_hash.copy_from_slice(&decoded[0..32]);
        is_valid_target = true;
    } else if let Some((pub_key, _)) = crate::wallet::QuantumWallet::get_public_info(&state.datadir, &req.target_hex) {
        let mut h = Sha256::new(); h.update(&pub_key); target_hash = h.finalize().into();
        is_valid_target = true;
    }

    if !is_valid_target {
        my_wallet.zeroize_secrets();
        return Json(ApiResponse { success: false, message: "INVALID TARGET: Base58 Checksum Failed.".to_string(), tx_hash: None });
    }

    // Fetch physical height for UTXO maturity validation.
    let current_height = state.storage.get_chain_list().len() as u64;
    
    let Some(amount_atomic) = crate::wallet::parse_amount(req.amount_qbtc.trim()) else {
        my_wallet.zeroize_secrets();
        return Json(ApiResponse { success: false, message: "INVALID AMOUNT: use a number like 10.5, with at most 8 decimals.".to_string(), tx_hash: None });
    };

    let mut root_h = Sha256::new(); root_h.update(&my_wallet.public_key);
    let my_pk_hash: [u8; 32] = root_h.finalize().into();

    // Every mempool tx, not just the ones that fit the next block template:
    // a queued tx's inputs are already spent as far as this wallet is concerned.
    let pending_txs: Vec<Transaction> = state.mempool.lock().unwrap_or_else(|e| e.into_inner()).tx_pool.values().map(|e| e.tx.clone()).collect();
    
    let mut target_fee_atomic: u64 = transfer_fee(1);
    let mut _utxo_query_result = Err("Insufficient deep liquidity to cover transaction.");

    for _iteration in 0..5 {
        let current_total_required = amount_atomic + target_fee_atomic;
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        
        let _ = state.utxo_tx.send(crate::utxo::UtxoCommand::GetSpendable {
            pubkey_hash: my_pk_hash,
            current_height,
            required_amount: current_total_required,
            pending_txs: pending_txs.clone(),
            resp: resp_tx
        }).await;

        match resp_rx.await.unwrap_or(Err("Actor Channel Closed")) {
            Ok((selected, gathered)) => {
                let input_count = selected.len() as u64;
                let projected_bytes = TX_BASE_BYTES + (input_count * TX_IN_BYTES) + (2 * TX_OUT_BYTES);
                
                if projected_bytes > crate::config::MAX_WALLET_TX_BYTES {
                    _utxo_query_result = Err("Transaction too large to relay; send a smaller amount (fewer inputs)");
                    break;
                }
                
                let projected_fee = transfer_fee(input_count);
                
                if gathered >= amount_atomic + projected_fee {
                    target_fee_atomic = projected_fee;
                    _utxo_query_result = Ok((selected, gathered));
                    break;
                } else {
                    target_fee_atomic = projected_fee;
                }
            }
            Err(e) => {
                _utxo_query_result = Err(e);
                break;
            }
        }
    }

    let utxo_query_result = _utxo_query_result;
    let total_required = amount_atomic + target_fee_atomic;

    match utxo_query_result {
        Ok((gathered_utxos, total_gathered)) => {
            let mut inputs = Vec::new();
            for (outpoint, _) in &gathered_utxos {
                inputs.push(TxIn { 
                    previous_output_hash: outpoint.tx_hash, 
                    vout: outpoint.vout, 
                });
            }
            
            let mut outputs = vec![TxOut { value: amount_atomic, public_key_hash: target_hash, recovery: None }];
            if total_gathered > total_required {
                outputs.push(TxOut { value: total_gathered - total_required, public_key_hash: my_pk_hash, recovery: None });
            }

            let temp_tx = Transaction { inputs: inputs.clone(), outputs: outputs.clone(), witnesses: vec![] };
            let tx_core_hash = temp_tx.calculate_id();
            
            let mut witnesses = Vec::new(); 
            for _ in 0..inputs.len() {
                let signature = my_wallet.sign_transaction(&tx_core_hash, false, 0);
                witnesses.push(TxWitness {
                    signature,
                    public_key: my_wallet.public_key.clone(),
                });
            }
            my_wallet.zeroize_secrets();
            
            let tx = Transaction { inputs, outputs, witnesses };
            let tx_hash = tx.calculate_id();

            let eval_height = state.storage.get_chain_list().len() as u64;
            let (val_tx, val_rx) = tokio::sync::oneshot::channel();
            let _ = state.utxo_tx.send(crate::utxo::UtxoCommand::ValidateMempoolTx { tx: tx.clone(), current_height: eval_height, crypto_pre_verified: false, resp: val_tx }).await;
            
            match val_rx.await.unwrap_or(Err("Actor Channel Closed")) {
                Ok(exact_fee) => {
                    if exact_fee < 1000 {
                        return Json(ApiResponse { success: false, message: "Fee too low.".to_string(), tx_hash: None });
                    }
                    
                    let admission_result = state.mempool.lock().unwrap_or_else(|e| e.into_inner()).add_transaction(tx.clone(), exact_fee);
                    
                    if admission_result.is_ok() {
                        let _ = state.p2p_tx.send(NetworkPayload::TransactionInv(tx.calculate_id())).await;
                        let hash_hex: String = tx_hash.iter().map(|b| format!("{:02x}", b)).collect();
                        return Json(ApiResponse { success: true, message: "Transaction broadcasted.".to_string(), tx_hash: Some(hash_hex) });
                    } else {
                        return Json(ApiResponse { success: false, message: "Mempool rejected the transaction.".to_string(), tx_hash: None });
                    }
                }
                Err(_) => {
                    return Json(ApiResponse { success: false, message: "UTXO validation failed.".to_string(), tx_hash: None });
                }
            }
        }
        Err(e) => {
            my_wallet.zeroize_secrets();
            Json(ApiResponse { success: false, message: e.to_string(), tx_hash: None })
        }
    }
}

async fn get_tx_status(State(state): State<RpcState>, Json(req): Json<TxStatusRequest>) -> Json<TxStatusResponse> {
    let Some(hash_bytes) = crate::wallet::parse_key_hash(&req.tx_hash) else {
        return Json(TxStatusResponse { status: "INVALID_HASH".to_string() });
    };

    let mp = state.mempool.lock().unwrap_or_else(|e| e.into_inner());
    if mp.tx_pool.contains_key(&hash_bytes) { return Json(TxStatusResponse { status: "PENDING".to_string() }); }
    Json(TxStatusResponse { status: "UNKNOWN_OR_MINED".to_string() })
}

async fn verify_tactical_target(State(state): State<RpcState>, Json(req): Json<VerifyTargetRequest>) -> Json<VerifyTargetResponse> {
    let target = req.target.trim();
    let mut exact_hex = String::new();
    let mut is_valid = false;

    if let Some(_) = crate::wallet::QuantumWallet::decode_qbtc_address(target) {
        exact_hex = target.to_string(); 
        is_valid = true;
    } else if let Some((pub_key, _)) = crate::wallet::QuantumWallet::get_public_info(&state.datadir, target) {
        let mut hasher = Sha256::new(); hasher.update(&pub_key);
        let hash: [u8; 32] = hasher.finalize().into();
        exact_hex = crate::wallet::QuantumWallet::encode_qbtc_address(&hash); 
        is_valid = true;
    }

    if is_valid {
        Json(VerifyTargetResponse { is_valid: true, exact_hex: Some(exact_hex), message: "Target verified.".to_string() })
    } else {
        Json(VerifyTargetResponse { is_valid: false, exact_hex: None, message: "Invalid target format.".to_string() })
    }
}


#[derive(Deserialize)]
pub struct BlockRequest {
    pub height: u64,
}

#[derive(Serialize)]
pub struct TxInputDetail {
    pub prev_txid: String,
    pub vout: u32,
}

#[derive(Serialize)]
pub struct TxOutputDetail {
    pub value_sats: u64,
    pub address_hash: String,
    /// Set when a second key can take the output later. See INTEGRATION.md.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<serde_json::Value>,
}

#[derive(Serialize)]
pub struct TxDetailResponse {
    pub txid: String,
    pub inputs: Vec<TxInputDetail>,
    pub outputs: Vec<TxOutputDetail>,
    pub is_quantum_secured: bool,
    pub witness_size_bytes: usize,
}

#[derive(Serialize)]
pub struct BlockResponse {
    pub height: u64,
    pub timestamp: u64,
    pub previous_hash: String,
    pub merkle_root: String,
    pub commit_merkle_root: String,
    pub nonce: u64,
    pub target: u64,
    pub tx_count: usize,
    pub transactions: Vec<TxDetailResponse>,
}

async fn get_block_by_height(State(state): State<RpcState>, Json(req): Json<BlockRequest>) -> Json<Option<BlockResponse>> {
    let chain = state.storage.get_chain_list();
    if req.height as usize >= chain.len() {
        return Json(None);
    }
    let target_hash = chain[req.height as usize];

    if let Some(block) = state.storage.get_block_by_hash(&target_hash, false) {
        let prev_hex: String = block.header.previous_hash.iter().map(|b| format!("{:02x}", b)).collect();
        let merkle_hex: String = block.header.merkle_root.iter().map(|b| format!("{:02x}", b)).collect();
        let commit_merkle_hex: String = block.header.commit_merkle_root.iter().map(|b| format!("{:02x}", b)).collect();

        let tx_details: Vec<TxDetailResponse> = block.transactions.iter().map(|tx| {
            let txid_hex = tx.calculate_id().iter().map(|b| format!("{:02x}", b)).collect();
            
            let inputs_detail = tx.inputs.iter().map(|vin| TxInputDetail {
                prev_txid: vin.previous_output_hash.iter().map(|b| format!("{:02x}", b)).collect(),
                vout: vin.vout,
            }).collect();

            let outputs_detail = tx.outputs.iter().map(|vout| TxOutputDetail {
                value_sats: vout.value,
                address_hash: vout.public_key_hash.iter().map(|b| format!("{:02x}", b)).collect(),
                recovery: vout.recovery.as_ref().map(|r| bitcoind::recovery_to_json(r, Some(req.height))),
            }).collect();

            let witness_size = tx.witnesses.iter().map(|w| w.signature.len() + w.public_key.len()).sum();

            TxDetailResponse {
                txid: txid_hex,
                inputs: inputs_detail,
                outputs: outputs_detail,
                is_quantum_secured: !tx.witnesses.is_empty(),
                witness_size_bytes: witness_size,
            }
        }).collect();

        return Json(Some(BlockResponse {
            height: req.height,
            timestamp: block.header.timestamp,
            previous_hash: prev_hex,
            merkle_root: merkle_hex,
            commit_merkle_root: commit_merkle_hex,
            nonce: block.header.nonce,
            target: block.header.target,
            tx_count: block.transactions.len(),
            transactions: tx_details,
        }));
    }
    Json(None)
}


// =============================================================================
// STRATUM POOL GATEWAY API (LAYER 2 INTEGRATION)
// =============================================================================

#[derive(Deserialize)]
pub struct GetBlockTemplateReq {
    pub miner_address: String,
}

#[derive(Serialize)]
pub struct GetBlockTemplateRes {
    pub previous_hash: String,
    pub current_height: u64,
    pub target: u64,
    pub transactions: Vec<Transaction>,
}

#[derive(Deserialize)]
pub struct SubmitBlockReq {
    pub block: Block,
}

async fn api_get_block_template(State(state): State<RpcState>, Json(req): Json<GetBlockTemplateReq>) -> Json<Option<GetBlockTemplateRes>> {
    let mut miner_pk_hash = [0u8; 32];
    if let Some(decoded) = crate::wallet::QuantumWallet::decode_qbtc_address(&req.miner_address) {
        miner_pk_hash.copy_from_slice(&decoded[0..32]);
    } else {
        return Json(None); 
    }

    let chain = state.storage.get_chain_list();
    let current_height = chain.len() as u64;
    
    let tip_hash = chain.last().copied().unwrap_or([0u8; 32]);
    let genesis_hash = chain.first().copied().unwrap_or([0u8; 32]);
    
    let tip_idx = state.storage.get_block_index(&tip_hash).unwrap();
    let genesis_idx = state.storage.get_block_index(&genesis_hash).unwrap();
    
    // Dynamic ASERTi3-2d target recalculation for external Stratum nodes.
    let target = crate::consensus::ConsensusEngine::required_target(
        genesis_idx.header.timestamp,
        genesis_idx.header.target,
        tip_idx.header.timestamp,
        current_height
    );

    let mut total_fees = 0u64;
    let mut txs = {
        let mempool_guard = state.mempool.lock().unwrap_or_else(|e| e.into_inner());
        let selected = mempool_guard.get_txs_for_mining();
        for tx in &selected {
            let tx_hash = tx.calculate_id();
            if let Some(entry) = mempool_guard.tx_pool.get(&tx_hash) {
                total_fees += entry.fee;
            }
        }
        selected
    };

    let coinbase_in = TxIn { previous_output_hash: [0u8; 32], vout: current_height as u32 };
    let coinbase_witness = TxWitness { signature: vec![], public_key: vec![] };
    let block_reward = crate::economics::CentralBank::get_block_reward(current_height) + total_fees;

    txs.insert(0, Transaction {
        inputs: vec![coinbase_in],
        outputs: vec![TxOut { value: block_reward, public_key_hash: miner_pk_hash, recovery: None }],
        witnesses: vec![coinbase_witness]
    });

    let previous_hash: String = tip_hash.iter().map(|b| format!("{:02x}", b)).collect();

    Json(Some(GetBlockTemplateRes {
        previous_hash,
        current_height,
        target,
        transactions: txs,
    }))
}

async fn api_submit_block(State(state): State<RpcState>, Json(req): Json<SubmitBlockReq>) -> Json<ApiResponse> {
    let header = req.block.header.clone();
    let p2p_tx = state.p2p_tx.clone();
    let answer = tokio::task::spawn_blocking(move || connect_submitted_block(&state, req.block)).await;
    let Ok(Json(answer)) = answer else {
        return Json(ApiResponse { success: false, message: "Internal error".to_string(), tx_hash: None });
    };
    if answer.success {
        // Network Broadcast via Gossipsub.
        let _ = p2p_tx.send(NetworkPayload::BlockAnnouncement(header)).await;
    }
    Json(answer)
}

/// Holds the tip from the first check to the last write, as every other path
/// that moves the chain does. Two blocks handed in at the same moment would
/// otherwise both be connected at the same height.
fn connect_submitted_block(state: &RpcState, block: Block) -> Json<ApiResponse> {
    let hash = block.calculate_hash();
    let mut latest_block = state.latest_block.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Tip validation to prevent stale submissions.
    let tip_hash = latest_block.calculate_hash();
    if block.header.previous_hash != tip_hash {
        return Json(ApiResponse { success: false, message: "Rejected: Orphan block or invalid tip".to_string(), tx_hash: None });
    }

    let current_height = state.storage.get_chain_list().len() as u64;

    // 2. PoW Validation with Hard Fork Gating
    if current_height >= crate::config::CONSENSUS_HARDFORK_V2_HEIGHT {
        let chain = state.storage.get_chain_list();
        let genesis_hash = chain.first().copied().unwrap_or([0u8; 32]);
        let genesis_idx = match state.storage.get_block_index(&genesis_hash) {
            Some(idx) => idx,
            None => return Json(ApiResponse { success: false, message: "Storage error: missing genesis".to_string(), tx_hash: None }),
        };
        let tip_idx = match state.storage.get_block_index(&tip_hash) {
            Some(idx) => idx,
            None => return Json(ApiResponse { success: false, message: "Storage error: missing tip".to_string(), tx_hash: None }),
        };

        let required = crate::consensus::ConsensusEngine::required_target(
            genesis_idx.header.timestamp,
            genesis_idx.header.target,
            tip_idx.header.timestamp,
            current_height,
        );
        if let Err(e) = crate::consensus::ConsensusEngine::verify_block_target_and_pow(&block, required) {
            return Json(ApiResponse { success: false, message: format!("Rejected: {e}"), tx_hash: None });
        }
    } else {
        let hash_u64 = u64::from_be_bytes(hash[..8].try_into().unwrap());
        if hash_u64 > block.header.target {
            return Json(ApiResponse { success: false, message: "Rejected: Invalid PoW".to_string(), tx_hash: None });
        }
    }

    // 3. The same structural checks the P2P path runs before touching state.
    if block.get_physical_size() > crate::config::MAX_BLOCK_SIZE_BYTES
        || block.get_block_weight() > crate::config::MAX_BLOCK_WEIGHT as u64
        || block.get_block_sigops() > crate::config::MAX_BLOCK_SIGOPS as usize {
        return Json(ApiResponse { success: false, message: "Rejected: block exceeds size, weight or sigops limits".to_string(), tx_hash: None });
    }
    if !crate::consensus::ConsensusEngine::verify_merkle_root(&block) {
        return Json(ApiResponse { success: false, message: "Rejected: merkle root mismatch".to_string(), tx_hash: None });
    }
    if current_height >= crate::config::WITNESS_COMMITMENT_ACTIVATION_HEIGHT
        && !crate::consensus::ConsensusEngine::verify_witness_commitment(&block) {
        return Json(ApiResponse { success: false, message: "Rejected: witness commitment mismatch".to_string(), tx_hash: None });
    }
    let past_timestamps: Vec<u64> = {
        let chain = state.storage.get_chain_list();
        let mut ts: Vec<u64> = chain.iter().rev().take(11)
            .filter_map(|h| state.storage.get_header(h).map(|hd| hd.timestamp))
            .collect();
        ts.reverse();
        ts
    };
    if let Err(e) = crate::consensus::ConsensusEngine::verify_timestamp(&block, &past_timestamps) {
        return Json(ApiResponse { success: false, message: format!("Rejected: {e}"), tx_hash: None });
    }

    // 3. Dispatch to isolated UtxoActor for ML-DSA-65 validation.
    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = state.utxo_tx.blocking_send(crate::utxo::UtxoCommand::ApplyBlock {
        block: block.clone(),
        height: current_height,
        is_historical: false,
        resp: resp_tx,
    });

    match resp_rx.blocking_recv().unwrap_or(Err("Actor Channel Closed")) {
        Ok(undo_log) => {
            // 4. Physical Commit Pipeline.
            let prev_hash = block.header.previous_hash;
            let current_work = state.storage.get_block_index(&prev_hash).map(|idx| idx.chain_work).unwrap_or(0);
            let new_work = current_work.saturating_add(block.header.get_block_proof());

            let (snap_tx, snap_rx) = tokio::sync::oneshot::channel();
            let _ = state.utxo_tx.blocking_send(crate::utxo::UtxoCommand::GetSnapshot { resp: snap_tx });
            let utxo_snap = snap_rx.blocking_recv().unwrap();

            state.storage.commit_state_transition(block.clone(), current_height, &undo_log, &utxo_snap, new_work);

            // 5. Memory Pointer Updates.
            *latest_block = block.clone();
            state.mempool.lock().unwrap_or_else(|e| e.into_inner()).atomic_sweep(&block.transactions);

            let hash_hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
            Json(ApiResponse { success: true, message: "Block accepted and broadcasted".to_string(), tx_hash: Some(hash_hex) })
        }
        Err(e) => {
            Json(ApiResponse { success: false, message: format!("Rejected by Consensus: {}", e), tx_hash: None })
        }
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    fn req_with_host(h: &str) -> Request {
        axum::http::Request::builder()
            .uri("/api/get_info")
            .header(header::HOST, h)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreT"));
        assert!(!ct_eq(b"secret", b"secret2"));
    }

    #[test]
    fn only_local_hosts_without_token() {
        assert!(host_allowed(&req_with_host("127.0.0.1:12001")));
        assert!(host_allowed(&req_with_host("localhost:12001")));
        assert!(host_allowed(&req_with_host("[::1]:12001")));
        assert!(!host_allowed(&req_with_host("evil.example:12001")));
        assert!(!host_allowed(&req_with_host("127.0.0.1.evil.example")));
    }

    #[test]
    fn cookie_and_basic_auth_and_csrf_guards() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap();
        let (cookie_path, cookie_b64) = RpcAuthConfig::write_cookie_file(datadir).unwrap();
        let raw_cookie = fs::read_to_string(&cookie_path).unwrap();
        assert!(raw_cookie.starts_with("__cookie__:"));

        let cfg = RpcAuthConfig {
            explicit_token: None,
            explicit_basic_b64: None,
            cookie_basic_b64: Some(Arc::new(Zeroizing::new(cookie_b64.clone().into_bytes()))),
            allowed_origins: Arc::new(vec!["tauri://localhost".to_string()]),
        };

        let valid_hdr = format!("Basic {}", cookie_b64);
        assert!(cfg.verify_authorization(valid_hdr.as_bytes(), true));
        assert!(!cfg.verify_authorization(valid_hdr.as_bytes(), false));
        assert!(!cfg.verify_authorization(b"Basic d3Jvbmc6cGFzcw==", true));

        let evil_req = axum::http::Request::builder()
            .uri("/")
            .header(header::HOST, "127.0.0.1:12001")
            .header(header::ORIGIN, "https://evil.example")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(browser_request_blocked(&evil_req, &cfg.allowed_origins));

        let tauri_req = axum::http::Request::builder()
            .uri("/api/get_info")
            .header(header::HOST, "127.0.0.1:12001")
            .header(header::ORIGIN, "tauri://localhost")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(!browser_request_blocked(&tauri_req, &cfg.allowed_origins));
    }

    fn test_state(dir: &tempfile::TempDir) -> RpcState {
        let datadir = dir.path().to_str().unwrap().to_string();
        let (utxo_tx, utxo_rx) = tokio::sync::mpsc::channel(128);
        crate::utxo::UtxoActor::new(crate::utxo::UtxoState::new(), utxo_rx).run();
        let (p2p_tx, _) = tokio::sync::mpsc::channel(32);
        RpcState {
            port: 8000,
            storage: Arc::new(QuantumStorage::new(format!("{datadir}/vault"))),
            datadir,
            mempool: Arc::new(Mutex::new(QuantumMempool::new())),
            latest_block: Arc::new(Mutex::new(Block::genesis())),
            utxo_tx,
            p2p_tx,
            explorer_enabled: false,
        }
    }

    fn action(name: &str, password: Option<&str>, mnemonic: Option<&str>) -> Json<WalletActionReq> {
        Json(serde_json::from_value(serde_json::json!({
            "wallet_name": name, "password": password, "mnemonic": mnemonic,
        })).unwrap())
    }

    fn headers(list: &[(&'static str, &'static str)]) -> HeaderMap {
        list.iter().map(|(k, v)| (header::HeaderName::from_static(k), header::HeaderValue::from_static(v))).collect()
    }

    fn local() -> HeaderMap {
        headers(&[("host", "127.0.0.1:12001")])
    }

    /// The operator of a public node can let its host name in. A wallet without a
    /// password must not be open to everybody then.
    #[tokio::test]
    async fn a_wallet_without_a_password_stays_shut_behind_a_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(&dir);
        let phrase = bip39::Mnemonic::from_entropy(&[0x44; 16]).unwrap().to_string();
        let wallet = crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
        wallet.create_on_disk_secure(&state.datadir, "old", crate::wallet::NO_PASSWORD_LOCK).unwrap();
        wallet.create_on_disk_secure(&state.datadir, "good", "a real one").unwrap();
        for from in [
            headers(&[]),
            headers(&[("host", "node.example")]),
            headers(&[("host", "127.0.0.1:12001"), ("x-forwarded-for", "192.0.2.1")]),
            headers(&[("host", "localhost"), ("x-real-ip", "192.0.2.1")]),
        ] {
            for password in [None, Some(""), Some(crate::wallet::NO_PASSWORD_LOCK)] {
                assert!(!api_wallet_unlock(State(state.clone()), from.clone(), action("old", password, None)).await.0.success, "{from:?} {password:?}");
            }
            let sent = execute_transfer(State(state.clone()), from.clone(), Json(serde_json::from_value(serde_json::json!({
                "wallet_name": "old", "amount_qbtc": "1", "target_hex": wallet.qbtc_address,
            })).unwrap())).await;
            assert!(sent.0.message.starts_with("AUTHORIZATION FAILED"), "{}", sent.0.message);
            assert!(api_wallet_unlock(State(state.clone()), from, action("good", Some("a real one"), None)).await.0.success);
        }
        assert!(api_wallet_unlock(State(state), local(), action("old", None, None)).await.0.success);
    }

    /// Without credentials set, /api asks for none. A password that anyone can
    /// read in the source must not open or lock a wallet there.
    #[tokio::test]
    async fn passwords_from_the_source_are_no_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(&dir);
        let phrase = bip39::Mnemonic::from_entropy(&[0x42; 16]).unwrap().to_string();

        for (n, password) in [None, Some(""), Some("  "), Some("CLI_DEFAULT_LOCK"), Some(crate::wallet::RPC_UNENCRYPTED_KEY)].into_iter().enumerate() {
            let made = api_wallet_gen(State(state.clone()), action(&format!("g{n}"), password, None)).await;
            assert!(!made.0.success && made.0.mnemonic.is_none(), "wallet_gen took {password:?}");
            let made = api_wallet_restore(State(state.clone()), action(&format!("r{n}"), password, Some(&phrase))).await;
            assert!(!made.0.success, "wallet_restore took {password:?}");
        }
        assert!(crate::wallet::QuantumWallet::list_wallet_names(&state.datadir).is_empty());

        // What createwallet makes without a passphrase, behind the cookie.
        let wallet = crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
        wallet.create_on_disk_secure(&state.datadir, "custody", crate::wallet::RPC_UNENCRYPTED_KEY).unwrap();
        let opened = api_wallet_unlock(State(state.clone()), local(), action("custody", Some(crate::wallet::RPC_UNENCRYPTED_KEY), None)).await;
        assert!(!opened.0.success, "wallet_unlock opened it");
        let sent = execute_transfer(State(state.clone()), local(), Json(serde_json::from_value(serde_json::json!({
            "wallet_name": "custody", "password": crate::wallet::RPC_UNENCRYPTED_KEY,
            "amount_qbtc": "1", "target_hex": wallet.qbtc_address,
        })).unwrap())).await;
        assert!(sent.0.message.starts_with("AUTHORIZATION FAILED"), "{}", sent.0.message);

        // A wallet made without a password before this still opens.
        wallet.create_on_disk_secure(&state.datadir, "old", "CLI_DEFAULT_LOCK").unwrap();
        assert!(api_wallet_unlock(State(state.clone()), local(), action("old", None, None)).await.0.success);
        // And a real password works as it did.
        assert!(api_wallet_gen(State(state.clone()), action("good", Some("a real one"), None)).await.0.success);
        assert!(api_wallet_unlock(State(state), local(), action("good", Some("a real one"), None)).await.0.success);
    }

    #[tokio::test]
    async fn a_transfer_with_an_unclear_amount_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(&dir);
        let phrase = bip39::Mnemonic::from_entropy(&[0x43; 16]).unwrap().to_string();
        let wallet = crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
        wallet.create_on_disk_secure(&state.datadir, "w", "pw").unwrap();
        for amount in ["", "abc", "1,5", "-1", "0", "0.000001", "1.000000019", "99999999999999", "1.2.3"] {
            let sent = execute_transfer(State(state.clone()), local(), Json(serde_json::from_value(serde_json::json!({
                "wallet_name": "w", "password": "pw", "amount_qbtc": amount, "target_hex": wallet.qbtc_address,
            })).unwrap())).await;
            assert!(sent.0.message.starts_with("INVALID AMOUNT"), "{amount:?}: {}", sent.0.message);
        }
    }

    #[test]
    fn a_header_with_other_letters_does_not_stop_the_check() {
        let cfg = RpcAuthConfig {
            explicit_token: Some(Arc::new(Zeroizing::new(b"secret".to_vec()))),
            explicit_basic_b64: None,
            cookie_basic_b64: None,
            allowed_origins: Arc::new(vec![]),
        };
        assert!(!cfg.verify_authorization("bearerééé".as_bytes(), false));
        assert!(!cfg.verify_authorization("basicééé".as_bytes(), false));
        assert!(cfg.verify_authorization(b"Bearer secret", false));
    }
}
