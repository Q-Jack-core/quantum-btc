// src/rpc/wallet_rpc.rs
// Multi-address HD wallet RPC handlers, timed unlock sessions, deposit
// scanning (listunspent / listsinceblock / gettransaction), and batch payouts.

use bip39::Mnemonic;
use rand::Rng;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use super::bitcoind::{
    BitcoindRpcContext, IndexedTx, RPC_CLIENT_IN_INITIAL_DOWNLOAD, RPC_INVALID_ADDRESS_OR_KEY,
    RPC_INVALID_PARAMETER, RPC_INVALID_PARAMS, RPC_INTERNAL_ERROR, RPC_METHOD_NOT_FOUND,
    RPC_MISC_ERROR, RPC_TYPE_ERROR, RPC_WALLET_ALREADY_UNLOCKED, RPC_WALLET_ERROR,
    RPC_WALLET_INSUFFICIENT_FUNDS, RPC_WALLET_KEYPOOL_RAN_OUT, RPC_WALLET_NOT_FOUND,
    RPC_WALLET_NOT_SPECIFIED, RPC_WALLET_PASSPHRASE_INCORRECT, RPC_WALLET_UNLOCK_NEEDED,
    RPC_WALLET_WRONG_ENC_STATE, RpcErr, RpcParams, RpcResult, UnlockedSession,
    broadcast_verified_tx, decode_raw_tx_bytes, encode_raw_tx_hex, hex_decode, hex_encode,
    is_coinbase_tx, is_node_in_ibd, parse_amount_to_sats, parse_hash32, recoveries_of,
    recovery_to_json, sats_to_btc_value, script_pubkey_hex, signed_sats_to_btc_value, sync_chain_index,
};
use super::{TX_BASE_BYTES, TX_IN_BYTES, TX_OUT_BYTES, transfer_fee_io};
use crate::config::{COINBASE_MATURITY, MAX_WALLET_TX_BYTES};
use crate::transaction::{OutPoint, RecoveryInfo, Transaction, TxIn, TxOut, TxWitness};
use crate::utxo::{DUST_LIMIT, MAX_MONEY, UtxoCommand};
use crate::wallet::{
    DEFAULT_GAP_LIMIT, DEFAULT_KEYPOOL_SIZE, DerivedAddressEntry, KeypoolError, QuantumWallet,
    RPC_UNENCRYPTED_KEY, WalletAddressIndex,
};

// Scrubs decrypted secret material from RAM automatically on scope exit.
struct WalletSecretGuard(QuantumWallet);

impl Drop for WalletSecretGuard {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_wallet_name(ctx: &BitcoindRpcContext, url_wallet: Option<&str>) -> Result<String, RpcErr> {
    let datadir = &ctx.state.datadir;
    if let Some(explicit) = url_wallet {
        let trimmed = explicit.trim();
        if QuantumWallet::get_public_info(datadir, trimmed).is_some() {
            return Ok(trimmed.to_string());
        }
        return Err(RpcErr::new(
            RPC_WALLET_NOT_FOUND,
            format!("Requested wallet '{}' does not exist", trimmed),
        ));
    }

    if let Ok(env_default) = std::env::var("QBTC_RPC_DEFAULT_WALLET") {
        let trimmed = env_default.trim();
        if !trimmed.is_empty() {
            if QuantumWallet::get_public_info(datadir, trimmed).is_some() {
                return Ok(trimmed.to_string());
            }
            return Err(RpcErr::new(
                RPC_WALLET_NOT_FOUND,
                format!("Default wallet '{}' not found", trimmed),
            ));
        }
    }

    let wallets = QuantumWallet::list_wallet_names(datadir);
    if wallets.is_empty() {
        return Err(RpcErr::new(
            RPC_WALLET_NOT_FOUND,
            "No wallet is loaded. Create a wallet first via createwallet",
        ));
    }
    if wallets.len() == 1 {
        return Ok(wallets[0].clone());
    }

    let cached_default = ctx
        .default_wallet
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(def) = cached_default {
        if wallets.iter().any(|w| w == &def) && wallets.len() == 1 {
            return Ok(def);
        }
    }

    Err(RpcErr::new(
        RPC_WALLET_NOT_SPECIFIED,
        "Wallet file not specified (must request wallet RPC through /wallet/<filename> uri-path)",
    ))
}

pub(super) fn is_address_mine(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    pubkey_hash: &[u8; 32],
) -> bool {
    if let Ok(wname) = resolve_wallet_name(ctx, url_wallet) {
        if let Ok(idx) = QuantumWallet::load_address_index(&ctx.state.datadir, &wname) {
            return idx.entries.values().any(|e| &e.pubkey_hash == pubkey_hash);
        }
    }
    false
}

fn active_session_passphrase(ctx: &BitcoindRpcContext, wallet_name: &str) -> Option<(Zeroizing<String>, u64)> {
    let now_inst = Instant::now();
    let mut map = ctx.unlocked_wallets.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, s| s.expires_at > now_inst);
    map.get(wallet_name).map(|s| {
        let rem_secs = s.expires_at.saturating_duration_since(now_inst).as_secs();
        (s.passphrase.clone(), unix_now().saturating_add(rem_secs))
    })
}

async fn load_unlocked_wallet(
    ctx: &BitcoindRpcContext,
    wallet_name: &str,
) -> Result<(WalletSecretGuard, Zeroizing<String>), RpcErr> {
    if let Some((pass, _)) = active_session_passphrase(ctx, wallet_name) {
        let datadir = ctx.state.datadir.clone();
        let wname = wallet_name.to_string();
        let pass_clone = pass.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            QuantumWallet::load_from_disk_secure(&datadir, &wname, &pass_clone)
        })
        .await
        .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?;

        return match loaded {
            Ok(w) => Ok((WalletSecretGuard(w), pass)),
            Err(_) => {
                ctx.unlocked_wallets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(wallet_name);
                Err(RpcErr::new(
                    RPC_WALLET_UNLOCK_NEEDED,
                    "Error: Please enter the wallet passphrase with walletpassphrase first.",
                ))
            }
        };
    }

    let datadir = ctx.state.datadir.clone();
    let wname = wallet_name.to_string();
    let probed = tokio::task::spawn_blocking(move || {
        QuantumWallet::probe_unencrypted_rpc_wallet(&datadir, &wname)
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?;

    match probed {
        Ok(Some(w)) => Ok((
            WalletSecretGuard(w),
            Zeroizing::new(RPC_UNENCRYPTED_KEY.to_string()),
        )),
        Ok(None) => Err(RpcErr::new(
            RPC_WALLET_UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        )),
        Err(e) => Err(RpcErr::new(RPC_WALLET_NOT_FOUND, e)),
    }
}

fn load_watched_maps(
    datadir: &str,
    wallet_name: &str,
) -> Result<(WalletAddressIndex, HashMap<[u8; 32], DerivedAddressEntry>, HashSet<[u8; 32]>), RpcErr> {
    let idx = QuantumWallet::load_address_index(datadir, wallet_name)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;
    let mut by_hash = HashMap::with_capacity(idx.entries.len());
    let mut set = HashSet::with_capacity(idx.entries.len());
    for entry in idx.entries.values() {
        by_hash.insert(entry.pubkey_hash, entry.clone());
        set.insert(entry.pubkey_hash);
    }
    Ok((idx, by_hash, set))
}

// Lightweight mempool overlay for balance & coin selection (clones zero transactions/witnesses).
fn mempool_balance_overlay(
    ctx: &BitcoindRpcContext,
    watched: &HashSet<[u8; 32]>,
) -> (HashSet<([u8; 32], u32)>, u64) {
    let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
    let spent = mp.spent_outpoints.clone();
    let mut pending_sats = 0u64;

    for (&txid, entry) in &mp.tx_pool {
        for (vout, out) in entry.tx.outputs.iter().enumerate() {
            if watched.contains(&out.public_key_hash)
                && !out.is_recoverable_by_other(|h| watched.contains(h))
                && !spent.contains(&(txid, vout as u32))
            {
                pending_sats = pending_sats.saturating_add(out.value);
            }
        }
    }

    (spent, pending_sats)
}

// Snapshots witness-stripped mempool transaction skeletons for unconfirmed history queries.
fn mempool_core_txs(
    ctx: &BitcoindRpcContext,
) -> (HashSet<([u8; 32], u32)>, Vec<([u8; 32], Transaction, u64, u64)>) {
    let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
    let spent = mp.spent_outpoints.clone();
    let mut txs = Vec::with_capacity(mp.tx_pool.len());

    for (&txid, entry) in &mp.tx_pool {
        let stripped = Transaction {
            inputs: entry.tx.inputs.clone(),
            outputs: entry.tx.outputs.clone(),
            witnesses: Vec::new(),
        };
        txs.push((txid, stripped, entry.fee, entry.timestamp));
    }

    (spent, txs)
}

pub(super) async fn dispatch_wallet_method(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    method: &str,
    params: &RpcParams,
) -> RpcResult {
    match method {
        "createwallet" => rpc_createwallet(ctx, params).await,
        "qbtc_importmnemonic" => rpc_importmnemonic(ctx, params).await,
        "loadwallet" => rpc_loadwallet(ctx, params).await,
        "listwallets" => Ok(json!(QuantumWallet::list_wallet_names(&ctx.state.datadir))),
        "listwalletdir" => {
            let wallets: Vec<Value> = QuantumWallet::list_wallet_names(&ctx.state.datadir)
                .into_iter()
                .map(|n| json!({ "name": n }))
                .collect();
            Ok(json!({ "wallets": wallets }))
        }
        "getwalletinfo" => rpc_getwalletinfo(ctx, url_wallet).await,
        "walletpassphrase" => rpc_walletpassphrase(ctx, url_wallet, params).await,
        "walletlock" => rpc_walletlock(ctx, url_wallet).await,
        "walletpassphrasechange" => rpc_walletpassphrasechange(ctx, url_wallet, params).await,
        "encryptwallet" => rpc_encryptwallet(ctx, url_wallet, params).await,
        "keypoolrefill" => rpc_keypoolrefill(ctx, url_wallet, params).await,
        "rescanblockchain" => rpc_rescanblockchain(ctx, url_wallet, params).await,
        "getnewaddress" => rpc_getnewaddress(ctx, url_wallet, params).await,
        "getrawchangeaddress" => {
            let wname = resolve_wallet_name(ctx, url_wallet)?;
            let idx = QuantumWallet::load_address_index(&ctx.state.datadir, &wname)
                .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;
            Ok(json!(idx.primary_address))
        }
        "setlabel" => {
            let wname = resolve_wallet_name(ctx, url_wallet)?;
            let addr = params.req_str(0, "address")?.trim().to_string();
            let label = params.opt_str(1, "label")?.unwrap_or("").to_string();
            let w_lock = ctx.wallet_mutex(&wname);
            let _guard = w_lock.lock().await;
            QuantumWallet::set_address_label(&ctx.state.datadir, &wname, &addr, &label)
                .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
            Ok(Value::Null)
        }
        "getaddressinfo" => rpc_getaddressinfo(ctx, url_wallet, params),
        "getaddressesbylabel" => rpc_getaddressesbylabel(ctx, url_wallet, params),
        "getaddressesbyaccount" => rpc_getaddressesbyaccount(ctx, url_wallet, params),
        "listaddressgroupings" => rpc_listaddressgroupings(ctx, url_wallet).await,
        "getbalance" => rpc_getbalance(ctx, url_wallet, params).await,
        "getunconfirmedbalance" => rpc_getunconfirmedbalance(ctx, url_wallet).await,
        "getbalances" => rpc_getbalances(ctx, url_wallet).await,
        "getreceivedbyaddress" => rpc_getreceivedbyaddress(ctx, url_wallet, params).await,
        "listreceivedbyaddress" => rpc_listreceivedbyaddress(ctx, url_wallet, params).await,
        "listunspent" => rpc_listunspent(ctx, url_wallet, params).await,
        "gettransaction" => rpc_gettransaction(ctx, url_wallet, params).await,
        "qbtc_claimrecoverable" => rpc_claimrecoverable(ctx, url_wallet).await,
        "listsinceblock" => rpc_listsinceblock(ctx, url_wallet, params).await,
        "listtransactions" => rpc_listtransactions(ctx, url_wallet, params).await,
        "sendtoaddress" => rpc_sendtoaddress(ctx, url_wallet, params).await,
        "sendmany" => rpc_sendmany(ctx, url_wallet, params).await,
        "signrawtransactionwithwallet" => rpc_signrawtransactionwithwallet(ctx, url_wallet, params).await,
        _ => Err(RpcErr::new(
            RPC_METHOD_NOT_FOUND,
            format!("Method '{}' not found", method),
        )),
    }
}

// -----------------------------------------------------------------------------
// Wallet Lifecycle, Keypool & Timed Passphrase Management
// -----------------------------------------------------------------------------

async fn rpc_createwallet(ctx: &BitcoindRpcContext, params: &RpcParams) -> RpcResult {
    let wallet_name = params.req_str(0, "wallet_name")?.trim().to_string();
    let disable_privkeys = params.opt_bool(1, "disable_private_keys", false)?;
    if disable_privkeys {
        return Err(RpcErr::new(
            RPC_INVALID_PARAMETER,
            "Watch-only wallets (disable_private_keys=true) are not supported",
        ));
    }
    let passphrase_arg = params.opt_str(3, "passphrase")?.unwrap_or("").to_string();
    QuantumWallet::validate_new_wallet_name(&wallet_name)
        .map_err(|e| RpcErr::new(RPC_INVALID_PARAMETER, e))?;

    let w_lock = ctx.wallet_mutex(&wallet_name);
    let _guard = w_lock.lock().await;
    let _permit = ctx
        .crypto_sem
        .acquire()
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;

    let datadir = ctx.state.datadir.clone();
    let wname = wallet_name.clone();
    let user_pass = Zeroizing::new(passphrase_arg);

    tokio::task::spawn_blocking(move || -> Result<(), RpcErr> {
        let mut entropy = Zeroizing::new([0u8; 16]);
        UnwrapErr(SysRng).fill_bytes(&mut *entropy);
        let mnemonic = Mnemonic::from_entropy(&*entropy)
            .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?;
        let phrase = Zeroizing::new(mnemonic.to_string());

        let (is_encrypted, disk_pwd): (bool, Zeroizing<String>) = if user_pass.is_empty() {
            (false, Zeroizing::new(RPC_UNENCRYPTED_KEY.to_string()))
        } else {
            (true, user_pass)
        };

        let wallet = QuantumWallet::restore_from_mnemonic(&phrase)
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        let mut guard = WalletSecretGuard(wallet);
        guard
            .0
            .create_on_disk_secure(&datadir, &wname, &disk_pwd)
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        guard
            .0
            .ensure_keypool(
                &datadir,
                &wname,
                &disk_pwd,
                DEFAULT_KEYPOOL_SIZE,
                Some(is_encrypted),
            )
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        Ok(())
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    {
        let mut def = ctx.default_wallet.lock().unwrap_or_else(|e| e.into_inner());
        if def.is_none() {
            *def = Some(wallet_name.clone());
        }
    }

    Ok(json!({ "name": wallet_name, "warning": "" }))
}

async fn rpc_importmnemonic(ctx: &BitcoindRpcContext, params: &RpcParams) -> RpcResult {
    let wallet_name = params.req_str(0, "wallet_name")?.trim().to_string();
    let phrase = Zeroizing::new(params.req_str(1, "mnemonic")?.trim().to_string());
    let passphrase_arg = Zeroizing::new(params.opt_str(2, "passphrase")?.unwrap_or("").to_string());
    let rescan = params.opt_bool(3, "rescan", true)?;

    QuantumWallet::validate_new_wallet_name(&wallet_name)
        .map_err(|e| RpcErr::new(RPC_INVALID_PARAMETER, e))?;

    let w_lock = ctx.wallet_mutex(&wallet_name);
    let _guard = w_lock.lock().await;

    let active_hashes: HashSet<[u8; 32]> = if rescan {
        sync_chain_index(ctx).await;
        let idx = ctx.chain_index.read().await;
        idx.addr_txs.keys().copied().collect()
    } else {
        HashSet::new()
    };

    let _permit = ctx
        .crypto_sem
        .acquire()
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;

    let datadir = ctx.state.datadir.clone();
    let wname = wallet_name.clone();
    let (primary_addr, highest_idx) =
        tokio::task::spawn_blocking(move || -> Result<(String, u32), RpcErr> {
            let (is_encrypted, disk_pwd): (bool, Zeroizing<String>) = if passphrase_arg.is_empty() {
                (false, Zeroizing::new(RPC_UNENCRYPTED_KEY.to_string()))
            } else {
                (true, passphrase_arg)
            };

            let wallet = QuantumWallet::restore_from_mnemonic(&phrase)
                .map_err(|e| RpcErr::new(RPC_INVALID_PARAMETER, e))?;
            let mut guard = WalletSecretGuard(wallet);
            guard
                .0
                .create_on_disk_secure(&datadir, &wname, &disk_pwd)
                .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;

            let mut highest = 0;
            if rescan && !active_hashes.is_empty() {
                let (h, mut rebuilt) = guard
                    .0
                    .discover_gap_limit(
                        &datadir,
                        &wname,
                        &disk_pwd,
                        &active_hashes,
                        DEFAULT_GAP_LIMIT,
                        DEFAULT_KEYPOOL_SIZE,
                    )
                    .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
                highest = h;
                if !is_encrypted {
                    rebuilt.is_encrypted = false;
                    QuantumWallet::save_address_index(&datadir, &wname, &rebuilt)
                        .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
                }
            } else {
                guard
                    .0
                    .ensure_keypool(
                        &datadir,
                        &wname,
                        &disk_pwd,
                        DEFAULT_KEYPOOL_SIZE,
                        Some(is_encrypted),
                    )
                    .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
            }
            Ok((guard.0.qbtc_address.clone(), highest))
        })
        .await
        .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    Ok(json!({
        "name": wallet_name,
        "address": primary_addr,
        "highest_recovered_index": highest_idx,
        "warning": "",
    }))
}

async fn rpc_loadwallet(ctx: &BitcoindRpcContext, params: &RpcParams) -> RpcResult {
    let name = params.req_str(0, "filename")?.trim().to_string();
    let _ = QuantumWallet::load_address_index(&ctx.state.datadir, &name)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;
    {
        let mut def = ctx.default_wallet.lock().unwrap_or_else(|e| e.into_inner());
        if def.is_none() {
            *def = Some(name.clone());
        }
    }
    Ok(json!({ "name": name, "warning": "" }))
}

async fn rpc_getwalletinfo(ctx: &BitcoindRpcContext, url_wallet: Option<&str>) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let (idx, _, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (mempool_spent, pending_sats) = mempool_balance_overlay(ctx, &watched);

    let current_height = ctx.state.storage.get_chain_list().len() as u64;
    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::GetMultiBalance {
            pubkey_hashes: watched.clone(),
            current_height,
            mempool_spent,
            resp: resp_tx,
        })
        .await;
    let balance = resp_rx.await.unwrap_or_default();

    sync_chain_index(ctx).await;
    let tx_count = {
        let cidx = ctx.chain_index.read().await;
        let mut unique_txs = HashSet::new();
        for pkh in &watched {
            if let Some(list) = cidx.addr_txs.get(pkh) {
                for id in list {
                    unique_txs.insert(*id);
                }
            }
        }
        unique_txs.len()
    };

    let free_pool = idx
        .entries
        .values()
        .filter(|e| e.index > 0 && !e.allocated)
        .count();

    let mut obj = json!({
        "walletname": wname,
        "walletversion": 169900,
        "format": "mldsa65_hd",
        "balance": sats_to_btc_value(balance.mature),
        "unconfirmed_balance": sats_to_btc_value(pending_sats),
        "immature_balance": sats_to_btc_value(balance.locked),
        "recoverable_balance": sats_to_btc_value(balance.recoverable),
        "txcount": tx_count,
        "keypoolsize": free_pool,
        "paytxfee": sats_to_btc_value(0),
        "private_keys_enabled": true,
        "avoid_reuse": false,
        "scanning": false,
    });

    if idx.is_encrypted {
        let until = active_session_passphrase(ctx, &wname)
            .map(|(_, ts)| ts)
            .unwrap_or(0);
        if let Some(map) = obj.as_object_mut() {
            map.insert("unlocked_until".to_string(), json!(until));
        }
    }
    Ok(obj)
}

async fn rpc_walletpassphrase(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let pass = Zeroizing::new(params.req_str(0, "passphrase")?.to_string());
    let timeout_secs = params
        .get(1, "timeout")
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing or invalid timeout (seconds)"))?;

    if pass.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Passphrase cannot be empty"));
    }

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;

    if active_session_passphrase(ctx, &wname).is_some() {
        return Err(RpcErr::new(
            RPC_WALLET_ALREADY_UNLOCKED,
            "Error: Wallet is already unlocked, use walletlock first if need to change unlock settings.",
        ));
    }

    let datadir = ctx.state.datadir.clone();
    let wname_probe = wname.clone();
    let is_unenc = tokio::task::spawn_blocking(move || {
        QuantumWallet::probe_unencrypted_rpc_wallet(&datadir, &wname_probe)
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?
    .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;

    if let Some(mut unenc_w) = is_unenc {
        unenc_w.zeroize_secrets();
        return Err(RpcErr::new(
            RPC_WALLET_WRONG_ENC_STATE,
            "Error: running with an unencrypted wallet, but walletpassphrase was called.",
        ));
    }

    let _permit = ctx
        .crypto_sem
        .acquire()
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;

    let datadir = ctx.state.datadir.clone();
    let wname_load = wname.clone();
    let pass_check = pass.clone();
    tokio::task::spawn_blocking(move || -> Result<(), RpcErr> {
        let wallet = QuantumWallet::load_from_disk_secure(&datadir, &wname_load, &pass_check)
            .map_err(|_| {
                RpcErr::new(
                    RPC_WALLET_PASSPHRASE_INCORRECT,
                    "Error: The wallet passphrase entered was incorrect.",
                )
            })?;
        let mut guard = WalletSecretGuard(wallet);
        // Automatically replenish the locked-mode deposit address pool on unlock.
        guard
            .0
            .ensure_keypool(
                &datadir,
                &wname_load,
                &pass_check,
                DEFAULT_KEYPOOL_SIZE,
                Some(true),
            )
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        Ok(())
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    let clamped_secs = timeout_secs.clamp(1, 31_536_000);
    let expires_at = Instant::now() + Duration::from_secs(clamped_secs);
    ctx.unlocked_wallets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            wname,
            UnlockedSession {
                passphrase: pass,
                expires_at,
            },
        );

    Ok(Value::Null)
}

async fn rpc_walletlock(ctx: &BitcoindRpcContext, url_wallet: Option<&str>) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;

    let idx = QuantumWallet::load_address_index(&ctx.state.datadir, &wname)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;
    if !idx.is_encrypted {
        return Err(RpcErr::new(
            RPC_WALLET_WRONG_ENC_STATE,
            "Error: running with an unencrypted wallet, but walletlock was called.",
        ));
    }

    ctx.unlocked_wallets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&wname);
    Ok(Value::Null)
}

async fn rpc_walletpassphrasechange(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let old_p = Zeroizing::new(params.req_str(0, "oldpassphrase")?.to_string());
    let new_p = Zeroizing::new(params.req_str(1, "newpassphrase")?.to_string());
    if new_p.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "New passphrase cannot be empty"));
    }

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;
    let idx = QuantumWallet::load_address_index(&ctx.state.datadir, &wname)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;
    if !idx.is_encrypted {
        return Err(RpcErr::new(
            RPC_WALLET_WRONG_ENC_STATE,
            "Error: running with an unencrypted wallet, but walletpassphrasechange was called.",
        ));
    }

    let datadir = ctx.state.datadir.clone();
    let wname_clone = wname.clone();
    let new_p_clone = new_p.clone();
    tokio::task::spawn_blocking(move || -> Result<(), RpcErr> {
        let wallet = QuantumWallet::load_from_disk_secure(&datadir, &wname_clone, &old_p)
            .map_err(|_| {
                RpcErr::new(
                    RPC_WALLET_PASSPHRASE_INCORRECT,
                    "Error: The wallet passphrase entered was incorrect.",
                )
            })?;
        let guard = WalletSecretGuard(wallet);
        guard
            .0
            .save_to_disk_secure(&datadir, &wname_clone, &new_p_clone)
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    let mut sessions = ctx.unlocked_wallets.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sess) = sessions.get_mut(&wname) {
        sess.passphrase = new_p;
    }
    Ok(Value::Null)
}

async fn rpc_encryptwallet(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let new_p = Zeroizing::new(params.req_str(0, "passphrase")?.to_string());
    if new_p.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Passphrase cannot be empty"));
    }

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;

    let datadir = ctx.state.datadir.clone();
    let wname_clone = wname.clone();
    tokio::task::spawn_blocking(move || -> Result<(), RpcErr> {
        let Some(wallet) = QuantumWallet::probe_unencrypted_rpc_wallet(&datadir, &wname_clone)
            .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?
        else {
            return Err(RpcErr::new(
                RPC_WALLET_WRONG_ENC_STATE,
                "Error: running with an encrypted wallet, but encryptwallet was called.",
            ));
        };
        let mut guard = WalletSecretGuard(wallet);
        guard
            .0
            .save_to_disk_secure(&datadir, &wname_clone, &new_p)
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        guard
            .0
            .ensure_keypool(&datadir, &wname_clone, &new_p, DEFAULT_KEYPOOL_SIZE, Some(true))
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
        Ok(())
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    ctx.unlocked_wallets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&wname);
    Ok(json!("wallet encrypted; keypool refreshed and wallet locked"))
}

async fn rpc_keypoolrefill(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let target = params
        .opt_u64(0, "newsize", DEFAULT_KEYPOOL_SIZE as u64)?
        .clamp(1, 10_000) as u32;

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;
    let (mut wallet_guard, pass) = load_unlocked_wallet(ctx, &wname).await?;
    let _permit = ctx
        .crypto_sem
        .acquire()
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;

    let datadir = ctx.state.datadir.clone();
    tokio::task::spawn_blocking(move || {
        wallet_guard
            .0
            .ensure_keypool(&datadir, &wname, &pass, target, None)
            .map(|_| ())
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    Ok(Value::Null)
}

async fn rpc_rescanblockchain(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    sync_chain_index(ctx).await;

    let tip_height = ctx.state.storage.get_chain_list().len().saturating_sub(1) as u64;
    let start_h = params.opt_u64(0, "start_height", 0)?;
    let stop_h = params.opt_u64(1, "stop_height", tip_height)?.min(tip_height);
    if start_h > stop_h {
        return Err(RpcErr::new(RPC_MISC_ERROR, "Invalid rescan height range"));
    }

    let mut active_hashes: HashSet<[u8; 32]> = {
        let cidx = ctx.chain_index.read().await;
        let mut set = HashSet::new();
        for h in start_h..=stop_h {
            if let Some(blk) = cidx.blocks.get(h as usize) {
                for txid in &blk.txids {
                    if let Some(itx) = cidx.txs.get(txid) {
                        for &(_, pkh) in itx.outputs.iter() {
                            set.insert(pkh);
                        }
                    }
                }
            }
        }
        set
    };
    {
        let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
        for entry in mp.tx_pool.values() {
            for out in &entry.tx.outputs {
                active_hashes.insert(out.public_key_hash);
            }
        }
    }

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;
    let (mut wallet_guard, pass) = load_unlocked_wallet(ctx, &wname).await?;
    let _permit = ctx
        .crypto_sem
        .acquire()
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;

    let datadir = ctx.state.datadir.clone();
    tokio::task::spawn_blocking(move || {
        wallet_guard
            .0
            .discover_gap_limit(
                &datadir,
                &wname,
                &pass,
                &active_hashes,
                DEFAULT_GAP_LIMIT,
                DEFAULT_KEYPOOL_SIZE,
            )
            .map(|_| ())
            .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))
    })
    .await
    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))??;

    Ok(json!({
        "start_height": start_h,
        "stop_height": stop_h,
    }))
}

async fn rpc_getnewaddress(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let label = params.opt_str(0, "label")?.unwrap_or("").to_string();

    let w_lock = ctx.wallet_mutex(&wname);
    let _guard = w_lock.lock().await;

    match QuantumWallet::allocate_next_address(&ctx.state.datadir, &wname, &label) {
        Ok(entry) => Ok(json!(entry.address)),
        Err(KeypoolError::WalletNotFound(m)) => Err(RpcErr::new(RPC_WALLET_NOT_FOUND, m)),
        Err(KeypoolError::IoError(m)) => Err(RpcErr::new(RPC_WALLET_ERROR, m)),
        Err(KeypoolError::KeypoolExhausted) => {
            // If the wallet is currently unlocked (or unencrypted), seamlessly refill and allocate.
            let Ok((mut wallet_guard, pass)) = load_unlocked_wallet(ctx, &wname).await else {
                return Err(RpcErr::new(
                    RPC_WALLET_KEYPOOL_RAN_OUT,
                    "Error: Keypool ran out, please call keypoolrefill first",
                ));
            };
            let _permit = ctx
                .crypto_sem
                .acquire()
                .await
                .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;
            let datadir = ctx.state.datadir.clone();
            let wname_refill = wname.clone();
            tokio::task::spawn_blocking(move || {
                wallet_guard
                    .0
                    .ensure_keypool(&datadir, &wname_refill, &pass, DEFAULT_KEYPOOL_SIZE, None)
                    .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?;
                QuantumWallet::allocate_next_address(&datadir, &wname_refill, &label)
                    .map(|e| json!(e.address))
                    .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e.to_string()))
            })
            .await
            .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?
        }
    }
}

// -----------------------------------------------------------------------------
// Address Metadata, Balances, UTXOs & Transaction History
// -----------------------------------------------------------------------------

fn rpc_getaddressinfo(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let addr = params.req_str(0, "address")?.trim();
    let decoded = QuantumWallet::decode_qbtc_address(addr)
        .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid QBTC address"))?;
    let mut pkh = [0u8; 32];
    pkh.copy_from_slice(&decoded[..32]);

    let (_, by_hash, _) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let entry_opt = by_hash.get(&pkh);
    let ismine = entry_opt.is_some();
    let label = entry_opt.map(|e| e.label.clone()).unwrap_or_default();

    let mut obj = json!({
        "address": addr,
        "scriptPubKey": script_pubkey_hex(&pkh),
        "ismine": ismine,
        "solvable": ismine,
        "iswatchonly": false,
        "isscript": false,
        "iswitness": true,
        "witness_version": 1,
        "witness_program": hex_encode(&pkh),
        "ischange": entry_opt.map(|e| e.index == 0).unwrap_or(false),
        "label": label,
        "labels": if label.is_empty() { json!([]) } else { json!([label]) },
    });

    if let (Some(entry), Some(map)) = (entry_opt, obj.as_object_mut()) {
        map.insert("hdkeypath".to_string(), json!(format!("m/0/{}", entry.index)));
    }
    Ok(obj)
}

fn rpc_getaddressesbylabel(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let target_label = params.req_str(0, "label")?;
    let idx = QuantumWallet::load_address_index(&ctx.state.datadir, &wname)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;

    let mut out = serde_json::Map::new();
    for entry in idx.entries.values() {
        if entry.allocated && entry.label == target_label {
            out.insert(entry.address.clone(), json!({ "purpose": "receive" }));
        }
    }
    if out.is_empty() {
        return Err(RpcErr::new(RPC_WALLET_ERROR, "No addresses with label"));
    }
    Ok(Value::Object(out))
}

fn rpc_getaddressesbyaccount(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let account = params.opt_str(0, "account")?.unwrap_or("");
    let idx = QuantumWallet::load_address_index(&ctx.state.datadir, &wname)
        .map_err(|e| RpcErr::new(RPC_WALLET_NOT_FOUND, e))?;

    let addrs: Vec<String> = idx
        .entries
        .values()
        .filter(|e| e.allocated && (account.is_empty() || e.label == account))
        .map(|e| e.address.clone())
        .collect();
    Ok(json!(addrs))
}

async fn rpc_listaddressgroupings(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let (idx, by_hash, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (mempool_spent, _) = mempool_balance_overlay(ctx, &watched);
    let current_height = ctx.state.storage.get_chain_list().len() as u64;

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::ListUnspent {
            pubkey_hashes: watched,
            current_height,
            min_conf: 1,
            max_conf: u64::MAX,
            mempool_spent,
            resp: resp_tx,
        })
        .await;
    let utxos = resp_rx.await.unwrap_or_default();

    let mut balances: HashMap<[u8; 32], u64> = HashMap::new();
    for item in utxos {
        if item.record.output.is_recoverable_by_other(|h| by_hash.contains_key(h)) {
            continue;
        }
        *balances.entry(item.record.output.public_key_hash).or_insert(0) += item.record.output.value;
    }

    let mut group = Vec::new();
    for entry in idx.entries.values() {
        let bal = balances.get(&entry.pubkey_hash).copied().unwrap_or(0);
        if entry.allocated || bal > 0 {
            group.push(json!([entry.address, sats_to_btc_value(bal), entry.label]));
        }
    }
    Ok(json!([group]))
}

async fn rpc_getbalance(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let min_conf = params.opt_u64(1, "minconf", 0)?;
    let (_, by_hash, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (mempool_spent, pending_sats) = mempool_balance_overlay(ctx, &watched);
    let current_height = ctx.state.storage.get_chain_list().len() as u64;

    if min_conf <= 1 {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let _ = ctx
            .state
            .utxo_tx
            .send(UtxoCommand::GetMultiBalance {
                pubkey_hashes: watched,
                current_height,
                mempool_spent,
                resp: resp_tx,
            })
            .await;
        let mature_sats = resp_rx.await.unwrap_or_default().mature;
        let total = if min_conf == 0 {
            mature_sats.saturating_add(pending_sats)
        } else {
            mature_sats
        };
        return Ok(sats_to_btc_value(total));
    }

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::ListUnspent {
            pubkey_hashes: watched,
            current_height,
            min_conf,
            max_conf: u64::MAX,
            mempool_spent,
            resp: resp_tx,
        })
        .await;
    let items = resp_rx.await.unwrap_or_default();
    let sum: u64 = items
        .iter()
        .map(|i| &i.record.output)
        .filter(|out| !out.is_recoverable_by_other(|h| by_hash.contains_key(h)))
        .map(|out| out.value)
        .sum();
    Ok(sats_to_btc_value(sum))
}

async fn rpc_getunconfirmedbalance(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let (_, _, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (_, pending_sats) = mempool_balance_overlay(ctx, &watched);
    Ok(sats_to_btc_value(pending_sats))
}

async fn rpc_getbalances(ctx: &BitcoindRpcContext, url_wallet: Option<&str>) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let (_, _, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (mempool_spent, pending_sats) = mempool_balance_overlay(ctx, &watched);
    let current_height = ctx.state.storage.get_chain_list().len() as u64;

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::GetMultiBalance {
            pubkey_hashes: watched,
            current_height,
            mempool_spent,
            resp: resp_tx,
        })
        .await;
    let balance = resp_rx.await.unwrap_or_default();

    Ok(json!({
        "mine": {
            "trusted": sats_to_btc_value(balance.mature),
            "untrusted_pending": sats_to_btc_value(pending_sats),
            "immature": sats_to_btc_value(balance.locked),
            "recoverable": sats_to_btc_value(balance.recoverable),
        }
    }))
}

async fn rpc_getreceivedbyaddress(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let addr = params.req_str(0, "address")?.trim();
    let min_conf = params.opt_u64(1, "minconf", 1)?;

    let decoded = QuantumWallet::decode_qbtc_address(addr)
        .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid QBTC address"))?;
    let mut pkh = [0u8; 32];
    pkh.copy_from_slice(&decoded[..32]);

    let (_, by_hash, _) = load_watched_maps(&ctx.state.datadir, &wname)?;
    if !by_hash.contains_key(&pkh) {
        return Err(RpcErr::new(RPC_WALLET_ERROR, "Address not found in wallet"));
    }

    sync_chain_index(ctx).await;
    let chain_len = ctx.state.storage.get_chain_list().len() as u64;
    let mut total_sats = 0u64;

    {
        let cidx = ctx.chain_index.read().await;
        if let Some(txids) = cidx.addr_txs.get(&pkh) {
            for txid in txids {
                if let Some(itx) = cidx.txs.get(txid) {
                    let confs = chain_len.saturating_sub(itx.height);
                    if confs < min_conf {
                        continue;
                    }
                    if itx.is_coinbase && confs < COINBASE_MATURITY {
                        continue;
                    }
                    for (vout, &(val, out_pkh)) in itx.outputs.iter().enumerate() {
                        if out_pkh == pkh && foreign_recovery(&itx.recoveries, vout, &by_hash).is_none() {
                            total_sats = total_sats.saturating_add(val);
                        }
                    }
                }
            }
        }
    }

    if min_conf == 0 {
        let (_, mp_txs) = mempool_core_txs(ctx);
        for (_, tx, _, _) in mp_txs {
            for out in &tx.outputs {
                if out.public_key_hash == pkh && !out.is_recoverable_by_other(|h| by_hash.contains_key(h)) {
                    total_sats = total_sats.saturating_add(out.value);
                }
            }
        }
    }

    Ok(sats_to_btc_value(total_sats))
}

async fn rpc_listreceivedbyaddress(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let min_conf = params.opt_u64(0, "minconf", 1)?;
    let include_empty = params.opt_bool(1, "include_empty", false)?;

    let (idx, by_hash, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    sync_chain_index(ctx).await;
    let chain_len = ctx.state.storage.get_chain_list().len() as u64;

    let mut totals: HashMap<[u8; 32], (u64, u64, Vec<String>)> = HashMap::new();
    {
        let cidx = ctx.chain_index.read().await;
        for entry in idx.entries.values() {
            if let Some(txids) = cidx.addr_txs.get(&entry.pubkey_hash) {
                for txid in txids {
                    if let Some(itx) = cidx.txs.get(txid) {
                        let confs = chain_len.saturating_sub(itx.height);
                        if confs < min_conf || (itx.is_coinbase && confs < COINBASE_MATURITY) {
                            continue;
                        }
                        let mut matched_val = 0u64;
                        for (vout, &(val, out_pkh)) in itx.outputs.iter().enumerate() {
                            if out_pkh == entry.pubkey_hash
                                && foreign_recovery(&itx.recoveries, vout, &by_hash).is_none()
                            {
                                matched_val = matched_val.saturating_add(val);
                            }
                        }
                        if matched_val > 0 {
                            let slot = totals
                                .entry(entry.pubkey_hash)
                                .or_insert_with(|| (0, u64::MAX, Vec::new()));
                            slot.0 = slot.0.saturating_add(matched_val);
                            slot.1 = slot.1.min(confs);
                            slot.2.push(hex_encode(&itx.txid));
                        }
                    }
                }
            }
        }
    }

    if min_conf == 0 {
        let (_, mp_txs) = mempool_core_txs(ctx);
        for (txid, tx, _, _) in mp_txs {
            for out in &tx.outputs {
                if watched.contains(&out.public_key_hash)
                    && !out.is_recoverable_by_other(|h| by_hash.contains_key(h))
                {
                    let slot = totals
                        .entry(out.public_key_hash)
                        .or_insert_with(|| (0, u64::MAX, Vec::new()));
                    slot.0 = slot.0.saturating_add(out.value);
                    slot.1 = 0;
                    slot.2.push(hex_encode(&txid));
                }
            }
        }
    }

    let mut out_arr = Vec::new();
    for entry in idx.entries.values() {
        if let Some((amt, min_c, txids)) = totals.remove(&entry.pubkey_hash) {
            out_arr.push(json!({
                "address": entry.address,
                "amount": sats_to_btc_value(amt),
                "confirmations": if min_c == u64::MAX { 0 } else { min_c },
                "label": entry.label,
                "txids": txids,
            }));
        } else if include_empty && entry.allocated {
            out_arr.push(json!({
                "address": entry.address,
                "amount": sats_to_btc_value(0),
                "confirmations": 0,
                "label": entry.label,
                "txids": [],
            }));
        }
    }
    Ok(Value::Array(out_arr))
}

async fn rpc_listunspent(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let min_conf = params.opt_u64(0, "minconf", 1)?;
    let max_conf = params.opt_u64(1, "maxconf", 9_999_999)?;

    let (_, by_hash, mut target_hashes) = load_watched_maps(&ctx.state.datadir, &wname)?;
    if let Some(addr_arr) = params.get(2, "addresses").or_else(|| params.get(2, "filter")) {
        let list = addr_arr
            .as_array()
            .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, "addresses filter must be an array"))?;
        if !list.is_empty() {
            let mut filtered = HashSet::with_capacity(list.len());
            for item in list {
                let s = item
                    .as_str()
                    .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, "address must be a string"))?;
                let decoded = QuantumWallet::decode_qbtc_address(s.trim())
                    .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, format!("Invalid address '{}'", s)))?;
                let mut pkh = [0u8; 32];
                pkh.copy_from_slice(&decoded[..32]);
                if by_hash.contains_key(&pkh) {
                    filtered.insert(pkh);
                }
            }
            target_hashes = filtered;
        }
    }

    let (mempool_spent, mp_txs) = mempool_core_txs(ctx);
    let current_height = ctx.state.storage.get_chain_list().len() as u64;

    let mut results = Vec::new();
    if max_conf >= 1 && !target_hashes.is_empty() {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let _ = ctx
            .state
            .utxo_tx
            .send(UtxoCommand::ListUnspent {
                pubkey_hashes: target_hashes.clone(),
                current_height,
                min_conf: min_conf.max(1),
                max_conf,
                mempool_spent: mempool_spent.clone(),
                resp: resp_tx,
            })
            .await;
        for item in resp_rx.await.unwrap_or_default() {
            let pkh = item.record.output.public_key_hash;
            let (addr, label) = match by_hash.get(&pkh) {
                Some(e) => (e.address.clone(), e.label.clone()),
                None => (QuantumWallet::encode_qbtc_address(&pkh), String::new()),
            };
            let foreign = item.record.output.is_recoverable_by_other(|h| by_hash.contains_key(h));
            let mut unspent = json!({
                "txid": hex_encode(&item.outpoint.tx_hash),
                "vout": item.outpoint.vout,
                "address": addr,
                "label": label,
                "scriptPubKey": script_pubkey_hex(&pkh),
                "amount": sats_to_btc_value(item.record.output.value),
                "amount_sats": item.record.output.value,
                "confirmations": item.confirmations,
                "spendable": true,
                "solvable": true,
                "safe": !foreign,
            });
            if let Some(recovery) = &item.record.output.recovery {
                unspent["recovery"] = recovery_to_json(recovery, Some(item.record.height));
                unspent["recoverable_by_other"] = json!(foreign);
            }
            results.push(unspent);
        }
    }

    if min_conf == 0 && !target_hashes.is_empty() {
        for (txid, tx, _, _) in mp_txs {
            for (vout, out) in tx.outputs.iter().enumerate() {
                if target_hashes.contains(&out.public_key_hash)
                    && !mempool_spent.contains(&(txid, vout as u32))
                {
                    let (addr, label) = match by_hash.get(&out.public_key_hash) {
                        Some(e) => (e.address.clone(), e.label.clone()),
                        None => (
                            QuantumWallet::encode_qbtc_address(&out.public_key_hash),
                            String::new(),
                        ),
                    };
                    let mut unspent = json!({
                        "txid": hex_encode(&txid),
                        "vout": vout,
                        "address": addr,
                        "label": label,
                        "scriptPubKey": script_pubkey_hex(&out.public_key_hash),
                        "amount": sats_to_btc_value(out.value),
                        "amount_sats": out.value,
                        "confirmations": 0,
                        "spendable": false,
                        "solvable": true,
                        "safe": false,
                    });
                    if let Some(recovery) = &out.recovery {
                        unspent["recovery"] = recovery_to_json(recovery, None);
                        unspent["recoverable_by_other"] =
                            json!(out.is_recoverable_by_other(|h| by_hash.contains_key(h)));
                    }
                    results.push(unspent);
                }
            }
        }
    }

    Ok(Value::Array(results))
}

struct TxAccountingSummary {
    touches_wallet: bool,
    debit_sats: u64,
    credit_sats: u64,
    fee_sats: u64,
    details: Vec<Value>,
}

/// The recovery key of an output, unless it has none or one of this wallet.
fn foreign_recovery<'a>(
    recoveries: &'a [(u32, RecoveryInfo)],
    vout: usize,
    by_hash: &HashMap<[u8; 32], DerivedAddressEntry>,
) -> Option<&'a RecoveryInfo> {
    let (_, recovery) = recoveries.iter().find(|(n, _)| *n as usize == vout)?;
    (!by_hash.contains_key(&recovery.recovery_hash)).then_some(recovery)
}

/// `height` is where the transaction was confirmed, if it was.
#[allow(clippy::too_many_arguments)]
fn summarize_wallet_tx(
    is_coinbase: bool,
    confirmations: u64,
    height: Option<u64>,
    inputs: &[OutPoint],
    outputs: &[(u64, [u8; 32])],
    recoveries: &[(u32, RecoveryInfo)],
    by_hash: &HashMap<[u8; 32], DerivedAddressEntry>,
    lookup_parent_output: impl Fn(&OutPoint) -> Option<(u64, [u8; 32])>,
) -> TxAccountingSummary {
    let mut debit_sats = 0u64;
    let mut total_in_sats = 0u64;
    let mut all_inputs_resolved = !is_coinbase;

    if !is_coinbase {
        for op in inputs {
            if let Some((val, pkh)) = lookup_parent_output(op) {
                total_in_sats = total_in_sats.saturating_add(val);
                if by_hash.contains_key(&pkh) {
                    debit_sats = debit_sats.saturating_add(val);
                }
            } else {
                all_inputs_resolved = false;
            }
        }
    }

    let mut total_out_sats = 0u64;
    let mut credit_sats = 0u64;
    let mut details = Vec::new();
    for (vout, &(val, pkh)) in outputs.iter().enumerate() {
        total_out_sats = total_out_sats.saturating_add(val);
        let Some(entry) = by_hash.get(&pkh) else { continue };
        // A category of its own: whoever credits deposits looks for "receive",
        // and these coins can be taken back.
        if let Some(recovery) = foreign_recovery(recoveries, vout, by_hash) {
            details.push(json!({
                "address": entry.address,
                "category": "recoverable",
                "amount": sats_to_btc_value(val),
                "label": entry.label,
                "vout": vout,
                "recovery": recovery_to_json(recovery, height),
            }));
            continue;
        }
        credit_sats = credit_sats.saturating_add(val);
    }

    if debit_sats == 0 && credit_sats == 0 && details.is_empty() {
        return TxAccountingSummary {
            touches_wallet: false,
            debit_sats: 0,
            credit_sats: 0,
            fee_sats: 0,
            details: Vec::new(),
        };
    }

    let fee_sats = if !is_coinbase && all_inputs_resolved && total_in_sats >= total_out_sats {
        total_in_sats - total_out_sats
    } else {
        0
    };

    let recoverable = |vout| foreign_recovery(recoveries, vout, by_hash).is_some();
    if debit_sats == 0 {
        // Pure incoming deposit or mined coinbase reward.
        let cat = if is_coinbase {
            if confirmations < COINBASE_MATURITY {
                "immature"
            } else {
                "generate"
            }
        } else {
            "receive"
        };
        for (vout, &(val, pkh)) in outputs.iter().enumerate() {
            if let Some(entry) = by_hash.get(&pkh).filter(|_| !recoverable(vout)) {
                details.push(json!({
                    "address": entry.address,
                    "category": cat,
                    "amount": sats_to_btc_value(val),
                    "label": entry.label,
                    "vout": vout,
                }));
            }
        }
    } else {
        // Wallet funded inputs: emit "send" for external recipients and any internal
        // child deposit addresses (index > 0), while treating index 0 as change.
        let fee_neg = signed_sats_to_btc_value(-(fee_sats as i128));
        for (vout, &(val, pkh)) in outputs.iter().enumerate() {
            match by_hash.get(&pkh) {
                None => {
                    let ext_addr = QuantumWallet::encode_qbtc_address(&pkh);
                    details.push(json!({
                        "address": ext_addr,
                        "category": "send",
                        "amount": signed_sats_to_btc_value(-(val as i128)),
                        "vout": vout,
                        "fee": fee_neg,
                    }));
                }
                Some(entry) if entry.index > 0 || outputs.len() == 1 => {
                    details.push(json!({
                        "address": entry.address,
                        "category": "send",
                        "amount": signed_sats_to_btc_value(-(val as i128)),
                        "label": entry.label,
                        "vout": vout,
                        "fee": fee_neg,
                    }));
                    if recoverable(vout) {
                        continue;
                    }
                    details.push(json!({
                        "address": entry.address,
                        "category": "receive",
                        "amount": sats_to_btc_value(val),
                        "label": entry.label,
                        "vout": vout,
                    }));
                }
                Some(_) => {
                    // Change swept back to index-0 primary vault; omitted from receive details.
                }
            }
        }
    }

    TxAccountingSummary {
        touches_wallet: true,
        debit_sats,
        credit_sats,
        fee_sats,
        details,
    }
}

fn flatten_tx_entries_for_list(
    txid: &[u8; 32],
    summary: &TxAccountingSummary,
    block_info: Option<([u8; 32], u64, u32, u64, u64)>, // (bhash, bheight, bindex, btime, confs)
    fallback_time: u64,
) -> Vec<Value> {
    let txid_hex = hex_encode(txid);
    let mut entries = Vec::with_capacity(summary.details.len());

    for det in &summary.details {
        let Some(dmap) = det.as_object() else {
            continue;
        };
        let recoverable = dmap.get("category") == Some(&json!("recoverable"));
        let mut item = serde_json::Map::new();
        for (k, v) in dmap {
            item.insert(k.clone(), v.clone());
        }
        item.insert("txid".to_string(), json!(txid_hex));
        item.insert("walletconflicts".to_string(), json!([]));

        match block_info {
            Some((bh, bheight, bidx, btime, confs)) => {
                item.insert("confirmations".to_string(), json!(confs));
                item.insert("blockhash".to_string(), json!(hex_encode(&bh)));
                item.insert("blockheight".to_string(), json!(bheight));
                item.insert("blockindex".to_string(), json!(bidx));
                item.insert("blocktime".to_string(), json!(btime));
                item.insert("time".to_string(), json!(btime));
                item.insert("timereceived".to_string(), json!(btime));
                item.insert("trusted".to_string(), json!(!recoverable));
            }
            None => {
                item.insert("confirmations".to_string(), json!(0));
                item.insert("time".to_string(), json!(fallback_time));
                item.insert("timereceived".to_string(), json!(fallback_time));
                item.insert("trusted".to_string(), json!(summary.debit_sats > 0 && !recoverable));
            }
        }
        entries.push(Value::Object(item));
    }
    entries
}

async fn rpc_gettransaction(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let txid = parse_hash32(params.req_str(0, "txid")?, "txid")?;
    let (_, by_hash, _) = load_watched_maps(&ctx.state.datadir, &wname)?;

    sync_chain_index(ctx).await;
    let chain_len = ctx.state.storage.get_chain_list().len() as u64;

    // 1. Check mempool first.
    let mp_hit: Option<(Transaction, u64, u64, HashMap<[u8; 32], Vec<TxOut>>)> = {
        let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
        mp.tx_pool.get(&txid).map(|entry| {
            let mut parents = HashMap::new();
            for inp in &entry.tx.inputs {
                if let Some(p) = mp.tx_pool.get(&inp.previous_output_hash) {
                    parents.insert(inp.previous_output_hash, p.tx.outputs.clone());
                }
            }
            (entry.tx.clone(), entry.fee, entry.timestamp, parents)
        })
    };

    if let Some((tx, mp_fee, ts, mp_parents)) = mp_hit {
        let inputs: Vec<OutPoint> = tx
            .inputs
            .iter()
            .map(|i| OutPoint {
                tx_hash: i.previous_output_hash,
                vout: i.vout,
            })
            .collect();
        let outputs: Vec<(u64, [u8; 32])> = tx
            .outputs
            .iter()
            .map(|o| (o.value, o.public_key_hash))
            .collect();

        let summary = {
            let cidx = ctx.chain_index.read().await;
            summarize_wallet_tx(
                is_coinbase_tx(&tx),
                0,
                None,
                &inputs,
                &outputs,
                &recoveries_of(&tx),
                &by_hash,
                |op| {
                    if let Some(pouts) = mp_parents.get(&op.tx_hash) {
                        if let Some(o) = pouts.get(op.vout as usize) {
                            return Some((o.value, o.public_key_hash));
                        }
                    }
                    cidx.txs
                        .get(&op.tx_hash)
                        .and_then(|p| p.outputs.get(op.vout as usize).copied())
                },
            )
        };

        if !summary.touches_wallet {
            return Err(RpcErr::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid or non-wallet transaction id",
            ));
        }

        let fee_sats = if summary.fee_sats > 0 { summary.fee_sats } else { mp_fee };
        let net_sats = if summary.debit_sats == 0 {
            summary.credit_sats as i128
        } else {
            (summary.credit_sats as i128) - (summary.debit_sats as i128) + (fee_sats as i128)
        };
        let raw_hex = encode_raw_tx_hex(&tx)?;
        let mut resp = json!({
            "amount": signed_sats_to_btc_value(net_sats),
            "confirmations": 0,
            "trusted": summary.debit_sats > 0,
            "txid": hex_encode(&txid),
            "walletconflicts": [],
            "time": ts,
            "timereceived": ts,
            "details": summary.details,
            "hex": raw_hex,
        });
        if summary.debit_sats > 0 {
            if let Some(m) = resp.as_object_mut() {
                m.insert("fee".to_string(), signed_sats_to_btc_value(-(fee_sats as i128)));
            }
        }
        return Ok(resp);
    }

    // 2. Lookup confirmed transaction in chain_index.
    let (loc, summary): (IndexedTx, TxAccountingSummary) = {
        let cidx = ctx.chain_index.read().await;
        let Some(itx) = cidx.txs.get(&txid).cloned() else {
            return Err(RpcErr::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid or non-wallet transaction id",
            ));
        };
        let confs = chain_len.saturating_sub(itx.height);
        let sum = summarize_wallet_tx(
            itx.is_coinbase,
            confs,
            Some(itx.height),
            &itx.inputs,
            &itx.outputs,
            &itx.recoveries,
            &by_hash,
            |op| {
                cidx.txs
                    .get(&op.tx_hash)
                    .and_then(|p| p.outputs.get(op.vout as usize).copied())
            },
        );
        (itx, sum)
    };

    if !summary.touches_wallet {
        return Err(RpcErr::new(
            RPC_INVALID_ADDRESS_OR_KEY,
            "Invalid or non-wallet transaction id",
        ));
    }

    let confs = chain_len.saturating_sub(loc.height);
    let raw_hex = ctx
        .state
        .storage
        .get_block_by_hash(&loc.block_hash, false)
        .and_then(|b| b.transactions.get(loc.tx_index as usize).cloned())
        .and_then(|t| encode_raw_tx_hex(&t).ok())
        .unwrap_or_default();

    let net_sats = if summary.debit_sats == 0 {
        summary.credit_sats as i128
    } else {
        (summary.credit_sats as i128) - (summary.debit_sats as i128) + (summary.fee_sats as i128)
    };

    let mut resp = json!({
        "amount": signed_sats_to_btc_value(net_sats),
        "confirmations": confs,
        "generated": loc.is_coinbase,
        "blockhash": hex_encode(&loc.block_hash),
        "blockheight": loc.height,
        "blockindex": loc.tx_index,
        "blocktime": loc.block_time,
        "txid": hex_encode(&loc.txid),
        "walletconflicts": [],
        "time": loc.block_time,
        "timereceived": loc.block_time,
        "details": summary.details,
        "hex": raw_hex,
    });
    if summary.debit_sats > 0 {
        if let Some(m) = resp.as_object_mut() {
            m.insert(
                "fee".to_string(),
                signed_sats_to_btc_value(-(summary.fee_sats as i128)),
            );
        }
    }
    Ok(resp)
}

async fn rpc_listsinceblock(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let blockhash_param = params.opt_str(0, "blockhash")?.unwrap_or("").trim();
    let target_confs = params.opt_u64(1, "target_confirmations", 1)?.max(1);

    let (_, by_hash, _) = load_watched_maps(&ctx.state.datadir, &wname)?;
    sync_chain_index(ctx).await;

    let chain = ctx.state.storage.get_chain_list();
    let chain_len = chain.len() as u64;

    // Resolve start_height; if caller passed an orphaned fork blockhash, walk back to its LCA on active chain.
    let start_height: usize = if blockhash_param.is_empty() {
        0
    } else {
        let anchor = parse_hash32(blockhash_param, "blockhash")?;
        let mut cur = anchor;
        let mut resolved: Option<usize> = None;
        for _ in 0..=chain.len() {
            if let Some(idx) = ctx.state.storage.get_block_index(&cur) {
                let h = idx.height as usize;
                if h < chain.len() && chain[h] == cur {
                    resolved = Some(h + 1);
                    break;
                }
                if idx.header.previous_hash == [0u8; 32] {
                    break;
                }
                cur = idx.header.previous_hash;
            } else {
                break;
            }
        }
        resolved.ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?
    };

    let mut tx_entries = Vec::new();
    {
        let cidx = ctx.chain_index.read().await;
        for h in start_height..cidx.blocks.len() {
            let blk = &cidx.blocks[h];
            let confs = chain_len.saturating_sub(h as u64);
            for txid in &blk.txids {
                let Some(itx) = cidx.txs.get(txid) else {
                    continue;
                };
                let sum = summarize_wallet_tx(
                    itx.is_coinbase,
                    confs,
                    Some(itx.height),
                    &itx.inputs,
                    &itx.outputs,
                    &itx.recoveries,
                    &by_hash,
                    |op| {
                        cidx.txs
                            .get(&op.tx_hash)
                            .and_then(|p| p.outputs.get(op.vout as usize).copied())
                    },
                );
                if sum.touches_wallet {
                    tx_entries.extend(flatten_tx_entries_for_list(
                        &itx.txid,
                        &sum,
                        Some((itx.block_hash, itx.height, itx.tx_index, itx.block_time, confs)),
                        itx.block_time,
                    ));
                }
            }
        }

        // Append unconfirmed mempool transactions touching the wallet.
        let (_, mp_txs) = mempool_core_txs(ctx);
        let mp_map: HashMap<[u8; 32], Transaction> =
            mp_txs.iter().map(|(id, t, _, _)| (*id, t.clone())).collect();
        for (txid, tx, _, ts) in mp_txs {
            let inputs: Vec<OutPoint> = tx
                .inputs
                .iter()
                .map(|i| OutPoint {
                    tx_hash: i.previous_output_hash,
                    vout: i.vout,
                })
                .collect();
            let outputs: Vec<(u64, [u8; 32])> = tx
                .outputs
                .iter()
                .map(|o| (o.value, o.public_key_hash))
                .collect();
            let sum = summarize_wallet_tx(
                is_coinbase_tx(&tx),
                0,
                None,
                &inputs,
                &outputs,
                &recoveries_of(&tx),
                &by_hash,
                |op| {
                    if let Some(ptx) = mp_map.get(&op.tx_hash) {
                        if let Some(o) = ptx.outputs.get(op.vout as usize) {
                            return Some((o.value, o.public_key_hash));
                        }
                    }
                    cidx.txs
                        .get(&op.tx_hash)
                        .and_then(|p| p.outputs.get(op.vout as usize).copied())
                },
            );
            if sum.touches_wallet {
                tx_entries.extend(flatten_tx_entries_for_list(&txid, &sum, None, ts));
            }
        }
    }

    let lastblock_hash = if chain.is_empty() {
        [0u8; 32]
    } else if target_confs as usize <= chain.len() {
        chain[chain.len() - (target_confs as usize)]
    } else {
        chain[0]
    };

    Ok(json!({
        "transactions": tx_entries,
        "removed": [],
        "lastblock": hex_encode(&lastblock_hash),
    }))
}

async fn rpc_listtransactions(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let label_filter = params.opt_str(0, "label")?.unwrap_or("*");
    let count = params.opt_u64(1, "count", 10)? as usize;
    let skip = params.opt_u64(2, "skip", 0)? as usize;

    let (_, by_hash, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    sync_chain_index(ctx).await;
    let chain_len = ctx.state.storage.get_chain_list().len() as u64;

    let mut all_entries = Vec::new();
    {
        let cidx = ctx.chain_index.read().await;
        let mut unique_txids: HashSet<[u8; 32]> = HashSet::new();
        for pkh in &watched {
            if let Some(list) = cidx.addr_txs.get(pkh) {
                for id in list {
                    unique_txids.insert(*id);
                }
            }
        }

        let mut ordered: Vec<IndexedTx> = unique_txids
            .into_iter()
            .filter_map(|id| cidx.txs.get(&id).cloned())
            .collect();
        ordered.sort_by(|a, b| {
            a.height
                .cmp(&b.height)
                .then_with(|| a.tx_index.cmp(&b.tx_index))
        });

        for itx in ordered {
            let confs = chain_len.saturating_sub(itx.height);
            let sum = summarize_wallet_tx(
                itx.is_coinbase,
                confs,
                Some(itx.height),
                &itx.inputs,
                &itx.outputs,
                &itx.recoveries,
                &by_hash,
                |op| {
                    cidx.txs
                        .get(&op.tx_hash)
                        .and_then(|p| p.outputs.get(op.vout as usize).copied())
                },
            );
            if sum.touches_wallet {
                all_entries.extend(flatten_tx_entries_for_list(
                    &itx.txid,
                    &sum,
                    Some((itx.block_hash, itx.height, itx.tx_index, itx.block_time, confs)),
                    itx.block_time,
                ));
            }
        }

        let (_, mp_txs) = mempool_core_txs(ctx);
        let mp_map: HashMap<[u8; 32], Transaction> =
            mp_txs.iter().map(|(id, t, _, _)| (*id, t.clone())).collect();
        for (txid, tx, _, ts) in mp_txs {
            let inputs: Vec<OutPoint> = tx
                .inputs
                .iter()
                .map(|i| OutPoint {
                    tx_hash: i.previous_output_hash,
                    vout: i.vout,
                })
                .collect();
            let outputs: Vec<(u64, [u8; 32])> = tx
                .outputs
                .iter()
                .map(|o| (o.value, o.public_key_hash))
                .collect();
            let sum = summarize_wallet_tx(
                is_coinbase_tx(&tx),
                0,
                None,
                &inputs,
                &outputs,
                &recoveries_of(&tx),
                &by_hash,
                |op| {
                    if let Some(ptx) = mp_map.get(&op.tx_hash) {
                        if let Some(o) = ptx.outputs.get(op.vout as usize) {
                            return Some((o.value, o.public_key_hash));
                        }
                    }
                    cidx.txs
                        .get(&op.tx_hash)
                        .and_then(|p| p.outputs.get(op.vout as usize).copied())
                },
            );
            if sum.touches_wallet {
                all_entries.extend(flatten_tx_entries_for_list(&txid, &sum, None, ts));
            }
        }
    }

    if label_filter != "*" {
        all_entries.retain(|v| v.get("label").and_then(Value::as_str) == Some(label_filter));
    }

    // Bitcoin Core returns newest last, after skipping `skip` from the newest end and taking `count`.
    let total = all_entries.len();
    let end = total.saturating_sub(skip);
    let start = end.saturating_sub(count);
    Ok(Value::Array(all_entries[start..end].to_vec()))
}

// -----------------------------------------------------------------------------
// Single & Batch Payout Engine (`sendtoaddress`, `sendmany`, `signrawtransactionwithwallet`)
// -----------------------------------------------------------------------------

struct PaymentRecipient {
    pubkey_hash: [u8; 32],
    amount_sats: u64,
    subtract_fee: bool,
}

async fn execute_wallet_payout(
    ctx: &BitcoindRpcContext,
    wallet_name: &str,
    recipients: Vec<PaymentRecipient>,
    min_conf: u64,
) -> RpcResult {
    if is_node_in_ibd(&ctx.state) {
        return Err(RpcErr::new(
            RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "Node is synchronizing blocks; payouts temporarily locked",
        ));
    }
    if recipients.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "No recipients specified"));
    }

    let mut total_send: u64 = 0;
    let mut subtract_count: u64 = 0;
    for r in &recipients {
        if r.amount_sats == 0 {
            return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Invalid amount (0)"));
        }
        if !r.subtract_fee && r.amount_sats < DUST_LIMIT {
            return Err(RpcErr::new(
                RPC_INVALID_PARAMETER,
                "Transaction amount too small (below 546 sats dust limit)",
            ));
        }
        if r.subtract_fee {
            subtract_count += 1;
        }
        total_send = total_send
            .checked_add(r.amount_sats)
            .filter(|&s| s <= MAX_MONEY)
            .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Total payout amount overflow"))?;
    }

    // Serialize UTXO selection -> signing -> mempool insertion per wallet.
    let w_lock = ctx.wallet_mutex(wallet_name);
    let _op_guard = w_lock.lock().await;

    let (wallet_guard, _pass) = load_unlocked_wallet(ctx, wallet_name).await?;
    let (idx, _, watched_hashes) = load_watched_maps(&ctx.state.datadir, wallet_name)?;

    let mut hash_to_child_idx: HashMap<[u8; 32], u32> = HashMap::with_capacity(idx.entries.len());
    for entry in idx.entries.values() {
        hash_to_child_idx.insert(entry.pubkey_hash, entry.index);
    }
    let primary_change_pkh = idx.root_pubkey_hash;

    let (mempool_spent, pending_sats) = mempool_balance_overlay(ctx, &watched_hashes);
    let current_height = ctx.state.storage.get_chain_list().len() as u64;
    let out_m = recipients.len() as u64;

    let map_insufficient = |pending: u64| -> RpcErr {
        if pending > 0 {
            RpcErr::new(
                RPC_WALLET_INSUFFICIENT_FUNDS,
                "Insufficient confirmed funds (unconfirmed change in mempool; wait 1 block or batch payouts via sendmany)",
            )
        } else {
            RpcErr::new(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds")
        }
    };

    let mut selected_utxos = Vec::new();
    let mut actual_fee: u64 = 0;
    let mut change_sats: Option<u64> = None;

    if subtract_count > 0 {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let _ = ctx
            .state
            .utxo_tx
            .send(UtxoCommand::GetMultiSpendable {
                pubkey_hashes: watched_hashes,
                current_height,
                required_amount: total_send,
                min_conf: min_conf.max(1),
                mempool_spent,
                resp: resp_tx,
            })
            .await;

        let (selected, gathered) = resp_rx
            .await
            .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor closed"))?
            .map_err(|_| map_insufficient(pending_sats))?;

        let in_count = selected.len() as u64;
        let rem = gathered - total_send;
        let (out_total_count, chg_opt) = if rem >= DUST_LIMIT {
            (out_m + 1, Some(rem))
        } else {
            (out_m, None)
        };
        let proj_bytes = TX_BASE_BYTES + in_count * TX_IN_BYTES + out_total_count * TX_OUT_BYTES;
        if proj_bytes > MAX_WALLET_TX_BYTES {
            return Err(RpcErr::new(
                RPC_WALLET_ERROR,
                "Transaction too large to relay; split batch into smaller payouts",
            ));
        }
        actual_fee = transfer_fee_io(in_count, out_total_count);
        change_sats = chg_opt;
        selected_utxos = selected;
    } else {
        let mut target_fee = transfer_fee_io(1, out_m + 1);
        let mut last_candidate: Option<(Vec<(OutPoint, crate::utxo::UtxoRecord)>, u64)> = None;
        let mut converged = false;

        for _ in 0..6 {
            let req_total = total_send
                .checked_add(target_fee)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Amount + fee overflow"))?;

            let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .utxo_tx
                .send(UtxoCommand::GetMultiSpendable {
                    pubkey_hashes: watched_hashes.clone(),
                    current_height,
                    required_amount: req_total,
                    min_conf: min_conf.max(1),
                    mempool_spent: mempool_spent.clone(),
                    resp: resp_tx,
                })
                .await;

            match resp_rx
                .await
                .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor closed"))?
            {
                Ok((sel, gathered)) => {
                    let in_count = sel.len() as u64;
                    let proj_bytes =
                        TX_BASE_BYTES + in_count * TX_IN_BYTES + (out_m + 1) * TX_OUT_BYTES;
                    if proj_bytes > MAX_WALLET_TX_BYTES {
                        return Err(RpcErr::new(
                            RPC_WALLET_ERROR,
                            "Transaction too large to relay; send a smaller amount (fewer inputs)",
                        ));
                    }
                    let fee_with_chg = transfer_fee_io(in_count, out_m + 1);
                    if gathered >= total_send + fee_with_chg {
                        let rem = gathered - total_send - fee_with_chg;
                        change_sats = if rem >= DUST_LIMIT { Some(rem) } else { None };
                        actual_fee = gathered - total_send - change_sats.unwrap_or(0);
                        selected_utxos = sel;
                        converged = true;
                        break;
                    }
                    last_candidate = Some((sel, gathered));
                    target_fee = fee_with_chg;
                }
                Err(_) => break,
            }
        }

        if !converged {
            // Fallback: check exact no-change payout so exact-balance sweeps aren't stranded.
            let candidate = if let Some(c) = last_candidate {
                Some(c)
            } else {
                let min_req = total_send.saturating_add(transfer_fee_io(1, out_m));
                let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .utxo_tx
                    .send(UtxoCommand::GetMultiSpendable {
                        pubkey_hashes: watched_hashes,
                        current_height,
                        required_amount: min_req,
                        min_conf: min_conf.max(1),
                        mempool_spent,
                        resp: resp_tx,
                    })
                    .await;
                resp_rx.await.ok().and_then(|r| r.ok())
            };

            if let Some((sel, gathered)) = candidate {
                let in_count = sel.len() as u64;
                let proj_bytes = TX_BASE_BYTES + in_count * TX_IN_BYTES + out_m * TX_OUT_BYTES;
                let fee_no_chg = transfer_fee_io(in_count, out_m);
                if proj_bytes <= MAX_WALLET_TX_BYTES && gathered >= total_send + fee_no_chg {
                    let rem = gathered - total_send - fee_no_chg;
                    change_sats = None;
                    actual_fee = fee_no_chg + rem;
                    selected_utxos = sel;
                    converged = true;
                }
            }

            if !converged {
                return Err(map_insufficient(pending_sats));
            }
        }
    }

    let mut inputs = Vec::with_capacity(selected_utxos.len());
    let mut signing_indices = Vec::with_capacity(selected_utxos.len());
    for (op, rec) in &selected_utxos {
        let child_idx = hash_to_child_idx
            .get(&rec.output.public_key_hash)
            .copied()
            .ok_or_else(|| RpcErr::new(RPC_WALLET_ERROR, "Missing HD index for selected UTXO"))?;
        inputs.push(TxIn {
            previous_output_hash: op.tx_hash,
            vout: op.vout,
        });
        signing_indices.push(child_idx);
    }

    let mut outputs = Vec::with_capacity(recipients.len() + 1);
    let base_deduct = if subtract_count > 0 {
        actual_fee / subtract_count
    } else {
        0
    };
    let mut rem_deduct = if subtract_count > 0 {
        actual_fee % subtract_count
    } else {
        0
    };

    for r in &recipients {
        let final_val = if r.subtract_fee {
            let extra = if rem_deduct > 0 {
                rem_deduct -= 1;
                1
            } else {
                0
            };
            let deduct = base_deduct + extra;
            if r.amount_sats <= deduct || r.amount_sats - deduct < DUST_LIMIT {
                return Err(RpcErr::new(
                    RPC_WALLET_ERROR,
                    "Recipient amount too small to pay subtracted fee above dust threshold",
                ));
            }
            r.amount_sats - deduct
        } else {
            r.amount_sats
        };
        outputs.push(TxOut {
            value: final_val,
            public_key_hash: r.pubkey_hash,
            recovery: None,
        });
    }

    // All change automatically sweeps back to the index-0 primary vault address.
    if let Some(chg) = change_sats {
        outputs.push(TxOut {
            value: chg,
            public_key_hash: primary_change_pkh,
            recovery: None,
        });
    }

    let txid = sign_and_broadcast(ctx, &wallet_guard, inputs, outputs, signing_indices).await?;
    Ok(json!(hex_encode(&txid)))
}

/// Signs each input with the wallet key at the index given for it.
async fn sign_and_broadcast(
    ctx: &BitcoindRpcContext,
    wallet_guard: &WalletSecretGuard,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    signing_indices: Vec<u32>,
) -> Result<[u8; 32], RpcErr> {
    let mut unsigned_tx = Transaction {
        inputs,
        outputs,
        witnesses: Vec::new(),
    };
    let core_hash = unsigned_tx.calculate_id();

    let witnesses = {
        let _permit = ctx
            .crypto_sem
            .acquire()
            .await
            .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;
        let wallet_clone = wallet_guard.0.clone();
        tokio::task::spawn_blocking(move || {
            let guard = WalletSecretGuard(wallet_clone);
            guard.0.sign_inputs_parallel(&core_hash, &signing_indices)
        })
        .await
        .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?
        .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?
    };

    unsigned_tx.witnesses = witnesses;
    broadcast_verified_tx(ctx, unsigned_tx, true).await
}

/// Moves the coins somebody else could take back to the primary address, which
/// makes them ordinary coins of this wallet. As many as fit in one transaction.
async fn rpc_claimrecoverable(ctx: &BitcoindRpcContext, url_wallet: Option<&str>) -> RpcResult {
    if is_node_in_ibd(&ctx.state) {
        return Err(RpcErr::new(
            RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "Node is synchronizing blocks; payouts temporarily locked",
        ));
    }
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let w_lock = ctx.wallet_mutex(&wname);
    let _op_guard = w_lock.lock().await;
    let (wallet_guard, _pass) = load_unlocked_wallet(ctx, &wname).await?;
    let (idx, by_hash, watched) = load_watched_maps(&ctx.state.datadir, &wname)?;
    let (mempool_spent, _) = mempool_balance_overlay(ctx, &watched);

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::ListUnspent {
            pubkey_hashes: watched,
            current_height: ctx.state.storage.get_chain_list().len() as u64,
            min_conf: 1,
            max_conf: u64::MAX,
            mempool_spent,
            resp: resp_tx,
        })
        .await;
    // Largest first. One that is worth less than its own input is left alone.
    let input_fee = transfer_fee_io(2, 1) - transfer_fee_io(1, 1);
    let mut claims = resp_rx.await.unwrap_or_default();
    claims.retain(|item| {
        item.record.output.value > input_fee
            && item.record.output.is_recoverable_by_other(|h| by_hash.contains_key(h))
    });
    let most = (MAX_WALLET_TX_BYTES - TX_BASE_BYTES - TX_OUT_BYTES) / TX_IN_BYTES;
    let remaining = claims.len().saturating_sub(most as usize);
    claims.truncate(most as usize);

    let total: u64 = claims.iter().map(|item| item.record.output.value).sum();
    let fee = transfer_fee_io(claims.len() as u64, 1);
    if claims.is_empty() || total < fee + DUST_LIMIT {
        return Err(RpcErr::new(
            RPC_WALLET_INSUFFICIENT_FUNDS,
            "No recoverable outputs worth claiming",
        ));
    }

    let mut inputs = Vec::with_capacity(claims.len());
    let mut signing_indices = Vec::with_capacity(claims.len());
    for item in &claims {
        let entry = by_hash
            .get(&item.record.output.public_key_hash)
            .ok_or_else(|| RpcErr::new(RPC_WALLET_ERROR, "Missing HD index for selected UTXO"))?;
        inputs.push(TxIn {
            previous_output_hash: item.outpoint.tx_hash,
            vout: item.outpoint.vout,
        });
        signing_indices.push(entry.index);
    }
    let outputs = vec![TxOut {
        value: total - fee,
        public_key_hash: idx.root_pubkey_hash,
        recovery: None,
    }];
    let txid = sign_and_broadcast(ctx, &wallet_guard, inputs, outputs, signing_indices).await?;
    Ok(json!({
        "txid": hex_encode(&txid),
        "amount": sats_to_btc_value(total - fee),
        "fee": sats_to_btc_value(fee),
        "claimed": claims.len(),
        "remaining": remaining,
    }))
}

async fn rpc_sendtoaddress(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let addr = params.req_str(0, "address")?.trim();
    let decoded = QuantumWallet::decode_qbtc_address(addr)
        .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid QBTC address"))?;
    let mut pkh = [0u8; 32];
    pkh.copy_from_slice(&decoded[..32]);

    let amount_val = params
        .get(1, "amount")
        .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing amount parameter"))?;
    let amount_sats = parse_amount_to_sats(amount_val)?;
    let subtract_fee = params.opt_bool(4, "subtractfeefromamount", false)?;

    execute_wallet_payout(
        ctx,
        &wname,
        vec![PaymentRecipient {
            pubkey_hash: pkh,
            amount_sats,
            subtract_fee,
        }],
        1,
    )
    .await
}

async fn rpc_sendmany(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    // bitcoind sendmany: (dummy, amounts, minconf=1, comment="", subtractfeefrom=[])
    let amounts_obj = params
        .get(1, "amounts")
        .and_then(Value::as_object)
        .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing amounts object"))?;
    if amounts_obj.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amounts object cannot be empty"));
    }
    let min_conf = params.opt_u64(2, "minconf", 1)?.max(1);

    let mut subtract_addrs = HashSet::new();
    if let Some(sub_val) = params.get(4, "subtractfeefrom") {
        let arr = sub_val
            .as_array()
            .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, "subtractfeefrom must be an array"))?;
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, "subtractfeefrom entry must be a string"))?;
            subtract_addrs.insert(s.trim().to_string());
        }
    }

    let mut recipients = Vec::with_capacity(amounts_obj.len());
    for (addr_str, amt_val) in amounts_obj {
        let trimmed = addr_str.trim();
        let decoded = QuantumWallet::decode_qbtc_address(trimmed).ok_or_else(|| {
            RpcErr::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                format!("Invalid QBTC address '{}'", trimmed),
            )
        })?;
        let mut pkh = [0u8; 32];
        pkh.copy_from_slice(&decoded[..32]);
        let amount_sats = parse_amount_to_sats(amt_val)?;
        recipients.push(PaymentRecipient {
            pubkey_hash: pkh,
            amount_sats,
            subtract_fee: subtract_addrs.contains(trimmed),
        });
    }

    execute_wallet_payout(ctx, &wname, recipients, min_conf).await
}

async fn rpc_signrawtransactionwithwallet(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    params: &RpcParams,
) -> RpcResult {
    let wname = resolve_wallet_name(ctx, url_wallet)?;
    let raw = hex_decode(params.req_str(0, "hexstring")?)?;
    let mut tx = decode_raw_tx_bytes(&raw)?;
    if tx.inputs.is_empty() {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Transaction has no inputs"));
    }

    let mut prev_override: HashMap<OutPoint, [u8; 32]> = HashMap::new();
    if let Some(prev_arr) = params.get(1, "prevtxs").and_then(Value::as_array) {
        for item in prev_arr {
            let Some(txid_s) = item.get("txid").and_then(Value::as_str) else {
                continue;
            };
            let Some(vout_n) = item.get("vout").and_then(Value::as_u64) else {
                continue;
            };
            let prev_h = parse_hash32(txid_s, "prevtx.txid")?;
            if let Some(addr_s) = item.get("address").and_then(Value::as_str) {
                if let Some(dec) = QuantumWallet::decode_qbtc_address(addr_s.trim()) {
                    let mut pkh = [0u8; 32];
                    pkh.copy_from_slice(&dec[..32]);
                    prev_override.insert(
                        OutPoint {
                            tx_hash: prev_h,
                            vout: vout_n as u32,
                        },
                        pkh,
                    );
                    continue;
                }
            }
            if let Some(spk_s) = item.get("scriptPubKey").and_then(Value::as_str) {
                let spk_trim = spk_s.trim();
                if spk_trim.len() == 68 && spk_trim.starts_with("5120") {
                    let pkh = parse_hash32(&spk_trim[4..], "scriptPubKey")?;
                    prev_override.insert(
                        OutPoint {
                            tx_hash: prev_h,
                            vout: vout_n as u32,
                        },
                        pkh,
                    );
                }
            }
        }
    }

    let w_lock = ctx.wallet_mutex(&wname);
    let _op_guard = w_lock.lock().await;
    let (wallet_guard, _pass) = load_unlocked_wallet(ctx, &wname).await?;
    let (idx, _, _) = load_watched_maps(&ctx.state.datadir, &wname)?;

    let mut hash_to_child_idx: HashMap<[u8; 32], u32> = HashMap::with_capacity(idx.entries.len());
    for entry in idx.entries.values() {
        hash_to_child_idx.insert(entry.pubkey_hash, entry.index);
    }

    let outpoints: Vec<OutPoint> = tx
        .inputs
        .iter()
        .map(|i| OutPoint {
            tx_hash: i.previous_output_hash,
            vout: i.vout,
        })
        .collect();

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    let _ = ctx
        .state
        .utxo_tx
        .send(UtxoCommand::GetUtxos {
            outpoints: outpoints.clone(),
            resp: resp_tx,
        })
        .await;
    let utxo_map = resp_rx.await.unwrap_or_default();

    let mut input_signing_plan: Vec<Option<u32>> = Vec::with_capacity(outpoints.len());
    let mut errors = Vec::new();

    // The L2 rules release most custody outputs, so there is nothing to sign. A
    // refund is signed with the key its ticket names.
    let refund_key = crate::l2::refund_key(&tx);
    let mut unsigned: HashSet<usize> = HashSet::new();

    for (i, op) in outpoints.iter().enumerate() {
        let custody = utxo_map.get(op).is_some_and(|r| crate::l2::is_custody(&r.output));
        if custody && crate::l2::is_l2(&tx) && refund_key.is_none() {
            unsigned.insert(i);
            input_signing_plan.push(None);
            continue;
        }
        let pkh_opt = refund_key
            .filter(|_| custody)
            .or_else(|| prev_override
            .get(op)
            .copied())
            .or_else(|| utxo_map.get(op).map(|r| r.output.public_key_hash))
            .or_else(|| {
                let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
                mp.tx_pool
                    .get(&op.tx_hash)
                    .and_then(|e| e.tx.outputs.get(op.vout as usize))
                    .map(|o| o.public_key_hash)
            });

        match pkh_opt {
            Some(pkh) => {
                if let Some(&child_idx) = hash_to_child_idx.get(&pkh) {
                    input_signing_plan.push(Some(child_idx));
                } else {
                    input_signing_plan.push(None);
                    errors.push(json!({
                        "txid": hex_encode(&op.tx_hash),
                        "vout": op.vout,
                        "error": format!("Input {} does not belong to wallet '{}'", i, wname),
                    }));
                }
            }
            None => {
                input_signing_plan.push(None);
                errors.push(json!({
                    "txid": hex_encode(&op.tx_hash),
                    "vout": op.vout,
                    "error": "Input UTXO not found or already spent",
                }));
            }
        }
    }

    let core_hash = tx.calculate_id();
    let signed_witnesses = {
        let _permit = ctx
            .crypto_sem
            .acquire()
            .await
            .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Semaphore closed"))?;
        let wallet_clone = wallet_guard.0.clone();
        tokio::task::spawn_blocking(move || {
            let guard = WalletSecretGuard(wallet_clone);
            guard.0.sign_selected_inputs(&core_hash, &input_signing_plan)
        })
        .await
        .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?
        .map_err(|e| RpcErr::new(RPC_WALLET_ERROR, e))?
    };

    // The envelope of an L2 transaction is a witness more than there are inputs.
    if tx.witnesses.len() != tx.inputs.len() && !crate::l2::is_l2(&tx) {
        tx.witnesses
            .resize(tx.inputs.len(), TxWitness { signature: vec![], public_key: vec![] });
    }
    for (i, w_opt) in signed_witnesses.into_iter().enumerate() {
        if let Some(w) = w_opt {
            tx.witnesses[i] = w;
        }
    }

    let complete = (0..tx.inputs.len()).filter(|i| !unsigned.contains(i)).all(|i| {
        tx.witnesses
            .get(i)
            .map(|w| !w.signature.is_empty() && tx.verify_witness(i, &core_hash))
            .unwrap_or(false)
    });

    Ok(json!({
        "hex": encode_raw_tx_hex(&tx)?,
        "complete": complete,
        "errors": errors,
    }))
}

#[cfg(test)]
mod bitcoind_compat_tests {
    use super::*;
    use axum::body::{Bytes, to_bytes};
    use axum::extract::{Path, State};
    use crate::block::Block;
    use crate::mempool::blind_box::QuantumMempool;
    use crate::storage::QuantumStorage;
    use crate::utxo::{UtxoActor, UtxoState};
    use std::sync::{Arc, Mutex};

    async fn rpc_call(ctx: &BitcoindRpcContext, wallet: Option<&str>, method: &str, params: Value) -> Value {
        let body = Bytes::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "1.0",
                "id": "test",
                "method": method,
                "params": params,
            }))
            .unwrap(),
        );
        let resp = match wallet {
            Some(w) => {
                super::super::bitcoind::handle_jsonrpc_wallet(
                    State(ctx.clone()),
                    Path(w.to_string()),
                    body,
                )
                .await
            }
            None => super::super::bitcoind::handle_jsonrpc_root(State(ctx.clone()), body).await,
        };
        let raw = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    async fn commit_test_block(ctx: &BitcoindRpcContext, txs: Vec<Transaction>) -> [u8; 32] {
        let height = ctx.state.storage.get_chain_list().len() as u64;
        let prev_hash = if height == 0 {
            [0u8; 32]
        } else {
            ctx.state.latest_block.lock().unwrap().calculate_hash()
        };
        let block = Block::new(prev_hash, txs, height, u64::MAX);
        let bhash = block.calculate_hash();

        let (tx, rx) = tokio::sync::oneshot::channel();
        ctx.state
            .utxo_tx
            .send(UtxoCommand::ApplyBlock {
                block: block.clone(),
                height,
                is_historical: true,
                resp: tx,
            })
            .await
            .unwrap();
        let undo = rx.await.unwrap().unwrap();

        let (stx, srx) = tokio::sync::oneshot::channel();
        ctx.state
            .utxo_tx
            .send(UtxoCommand::GetSnapshot { resp: stx })
            .await
            .unwrap();
        let snap = srx.await.unwrap();

        ctx.state
            .storage
            .commit_state_transition(block.clone(), height, &undo, &snap, (height + 1) as u128);
        *ctx.state.latest_block.lock().unwrap() = block.clone();
        ctx.state.mempool.lock().unwrap().atomic_sweep(&block.transactions);
        bhash
    }

    #[test]
    fn exact_decimal_parser_avoids_float_drift() {
        // 0.29 * 1e8 in IEEE-754 f64 truncates to 28_999_999; fixed-point parser must yield 29_000_000.
        assert_eq!(parse_amount_to_sats(&json!(0.29)).unwrap(), 29_000_000);
        assert_eq!(parse_amount_to_sats(&json!("0.29")).unwrap(), 29_000_000);
        assert_eq!(parse_amount_to_sats(&json!(0.00000546)).unwrap(), 546);
        assert_eq!(parse_amount_to_sats(&json!("21000000")).unwrap(), MAX_MONEY);
        assert!(parse_amount_to_sats(&json!("-1.0")).is_err());
        assert!(parse_amount_to_sats(&json!("0.123456789")).is_err());
        assert!(parse_amount_to_sats(&json!("21000001")).is_err());
    }

    /// Start an L2, deposit from the node's wallet and take the deposit back, all
    /// over RPC.
    #[tokio::test]
    async fn l2_transactions_are_built_signed_and_sent_over_rpc() {
        use crate::l2::testkit::{self, First};
        use crate::l2::{Destination, Kind};

        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap().to_string();
        let storage = Arc::new(QuantumStorage::new(format!("{}/vault", datadir)));
        let genesis = Block::genesis();
        let operator = testkit::key(1);
        let mut chain = testkit::Chain::new();
        let mut start = testkit::genesis(&mut chain, &operator);

        let (utxo_tx, utxo_rx) = tokio::sync::mpsc::channel(128);
        UtxoActor::with_l2_height(chain.state.clone(), utxo_rx, 1).run();
        let (p2p_tx, mut p2p_rx) = tokio::sync::mpsc::channel(32);
        let ctx = BitcoindRpcContext::new(super::super::RpcState {
            port: 8000,
            datadir,
            mempool: Arc::new(Mutex::new(QuantumMempool::new())),
            latest_block: Arc::new(Mutex::new(genesis.clone())),
            utxo_tx,
            p2p_tx,
            storage,
            explorer_enabled: false,
        });
        commit_test_block(&ctx, genesis.transactions.clone()).await;
        let coinbase = |height: u32| Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: height }],
            outputs: vec![TxOut { value: 1, public_key_hash: [0xEE; 32], recovery: None }],
            witnesses: vec![],
        };
        let hex = |tx: &Transaction| encode_raw_tx_hex(tx).map_err(|e| e.message).unwrap();

        rpc_call(&ctx, None, "createwallet", json!(["l2", false, false, "L2VaultPass!2026"])).await;
        rpc_call(&ctx, Some("l2"), "walletpassphrase", json!(["L2VaultPass!2026", 600])).await;
        let address = rpc_call(&ctx, Some("l2"), "getnewaddress", json!(["l2"])).await["result"].clone();
        let mut mine = [0u8; 32];
        mine.copy_from_slice(&QuantumWallet::decode_qbtc_address(address.as_str().unwrap()).unwrap()[..32]);

        // The pool starts at zero, which is dust anywhere else.
        start.rest = vec![TxOut { value: 9_900_000, public_key_hash: mine, recovery: None }];
        let start = start.build();
        let info = rpc_call(&ctx, None, "getl2info", json!([])).await["result"].clone();
        assert_eq!(info["started"], json!(false));
        let sent = rpc_call(&ctx, None, "sendrawtransaction", json!([hex(&start)])).await;
        assert_eq!(sent["result"], json!(hex_encode(&start.calculate_id())), "{sent}");
        assert!(matches!(p2p_rx.recv().await, Some(crate::network::NetworkPayload::TransactionInv(_))));
        let block = ctx.state.mempool.lock().unwrap().get_txs_for_mining();
        assert_eq!(block.len(), 1);
        commit_test_block(&ctx, [vec![coinbase(1)], block].concat()).await;
        let info = rpc_call(&ctx, None, "getl2info", json!([])).await["result"].clone();
        assert_eq!((&info["started"], &info["next_index"], &info["batch_no"]), (&json!(true), &json!(1), &json!(0)));
        assert_eq!(info["pool"]["txid"], json!(hex_encode(&start.calculate_id())));

        // A deposit, signed by the wallet. The envelope survives the signing.
        let owner = testkit::Key { public: vec![], secret: vec![], hash: mine };
        let mut deposit = testkit::deposit(&mut chain, &owner, Destination::Existing { index: 0 }, 5_000_000, 4);
        deposit.inputs = vec![(testkit::op(&start, 1), None)];
        deposit.rest[0].value = 4_800_000;
        let sign = |tx: Transaction| {
            let ctx = &ctx;
            async move { rpc_call(ctx, Some("l2"), "signrawtransactionwithwallet", json!([hex(&tx)])).await["result"].clone() }
        };
        let signed = sign(deposit.build()).await;
        assert_eq!(signed["complete"], json!(true), "{signed}");
        let decoded = rpc_call(&ctx, None, "decoderawtransaction", json!([signed["hex"]])).await["result"].clone();
        assert_eq!(decoded["l2"]["kind"], json!("deposit"));
        let sent = rpc_call(&ctx, None, "sendrawtransaction", json!([signed["hex"]])).await;
        assert!(sent["error"].is_null(), "{sent}");
        let block = ctx.state.mempool.lock().unwrap().get_txs_for_mining();
        let ticket = testkit::op(&block[0], 0);
        commit_test_block(&ctx, [vec![coinbase(2)], block].concat()).await;

        // The refund is signed with the key the ticket names, and waits for it to
        // expire.
        let refund = testkit::Draft {
            inputs: vec![(ticket, None)],
            first: First::None,
            rest: vec![TxOut { value: 4_900_000, public_key_hash: mine, recovery: None }],
            envelope: testkit::envelope(Kind::Refund, 0, testkit::shown(&deposit).to_preimage()),
        };
        let signed = sign(refund.build()).await;
        assert_eq!(signed["complete"], json!(true), "{signed}");
        let early = rpc_call(&ctx, None, "sendrawtransaction", json!([signed["hex"]])).await;
        assert!(early["error"]["message"].as_str().unwrap().contains("can still be swept"), "{early}");
        for height in 3..=4 {
            commit_test_block(&ctx, vec![coinbase(height)]).await;
        }
        let sent = rpc_call(&ctx, None, "sendrawtransaction", json!([signed["hex"]])).await;
        assert!(sent["error"].is_null(), "{sent}");

        // A batch signs nothing for the pool, so it is complete with one input
        // that carries no signature.
        let pool = testkit::op(&start, 0);
        let batch = testkit::Draft {
            inputs: vec![(pool, None)],
            first: First::None,
            rest: vec![TxOut { value: 600, public_key_hash: mine, recovery: None }],
            envelope: testkit::envelope(Kind::Batch, 0, vec![0; 37]),
        };
        assert_eq!(sign(batch.build()).await["complete"], json!(true));

        let claimed = rpc_call(&ctx, None, "getl2claimed", json!([[0, 5]])).await;
        assert_eq!(claimed["result"], json!([false, false]));
        assert!(!rpc_call(&ctx, None, "getl2claimed", json!([[1u64 << 30]])).await["error"].is_null());
    }

    #[tokio::test]
    async fn end_to_end_exchange_deposit_locked_keypool_and_batch_sendmany() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap().to_string();
        let storage = Arc::new(QuantumStorage::new(format!("{}/vault", datadir)));
        let genesis = Block::genesis();

        let (utxo_tx, utxo_rx) = tokio::sync::mpsc::channel(128);
        UtxoActor::new(UtxoState::new(), utxo_rx).run();
        let (p2p_tx, _p2p_rx) = tokio::sync::mpsc::channel(32);

        let rpc_state = super::super::RpcState {
            port: 8000,
            datadir,
            mempool: Arc::new(Mutex::new(QuantumMempool::new())),
            latest_block: Arc::new(Mutex::new(genesis.clone())),
            utxo_tx,
            p2p_tx,
            storage,
            explorer_enabled: false,
        };
        let ctx = BitcoindRpcContext::new(rpc_state);

        // Commit genesis block at height 0.
        let genesis_hash = commit_test_block(&ctx, genesis.transactions.clone()).await;

        // 1. Create an encrypted exchange wallet; verify it starts locked after creation.
        let cw = rpc_call(
            &ctx,
            None,
            "createwallet",
            json!(["exchange", false, false, "ExchVaultPass!2026"]),
        )
        .await;
        assert!(cw["error"].is_null(), "createwallet failed: {cw}");

        // 2. While wallet is LOCKED, allocate two distinct user deposit addresses.
        let dep1 = rpc_call(&ctx, Some("exchange"), "getnewaddress", json!(["user_101"])).await["result"]
            .as_str()
            .unwrap()
            .to_string();
        let dep2 = rpc_call(&ctx, Some("exchange"), "getnewaddress", json!(["user_102"])).await["result"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(dep1, dep2);
        assert!(dep1.starts_with("qbtc1"));

        let vinfo = rpc_call(&ctx, Some("exchange"), "validateaddress", json!([dep1])).await["result"].clone();
        assert_eq!(vinfo["isvalid"], json!(true));
        assert_eq!(vinfo["ismine"], json!(true));

        // 3. Fund external miner, mature coinbase (101 blocks), and send deposits to dep1 (15 QBTC) & dep2 (25 QBTC).
        let ext_phrase = Mnemonic::from_entropy(&[0x77u8; 16]).unwrap().to_string();
        let ext_wallet = QuantumWallet::restore_from_mnemonic(&ext_phrase).unwrap();
        let ext_pkh = QuantumWallet::pubkey_to_hash(&ext_wallet.public_key);

        let cb1 = Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: 1 }],
            outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: ext_pkh, recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        };
        let cb1_id = cb1.calculate_id();
        commit_test_block(&ctx, vec![cb1]).await;

        for h in 2..=102 {
            let filler = Transaction {
                inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: h }],
                outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: [0xEE; 32], recovery: None }],
                witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
            };
            commit_test_block(&ctx, vec![filler]).await;
        }

        let mut pkh1 = [0u8; 32];
        pkh1.copy_from_slice(&QuantumWallet::decode_qbtc_address(&dep1).unwrap());
        let mut pkh2 = [0u8; 32];
        pkh2.copy_from_slice(&QuantumWallet::decode_qbtc_address(&dep2).unwrap());

        let mut deposit_tx = Transaction {
            inputs: vec![TxIn { previous_output_hash: cb1_id, vout: 0 }],
            outputs: vec![
                TxOut { value: 15_0000_0000, public_key_hash: pkh1, recovery: None },
                TxOut { value: 25_0000_0000, public_key_hash: pkh2, recovery: None },
                TxOut { value: 9_9980_0000, public_key_hash: ext_pkh, recovery: None },
            ],
            witnesses: vec![],
        };
        let dep_id = deposit_tx.calculate_id();
        deposit_tx.witnesses = ext_wallet.sign_inputs_parallel(&dep_id, &[0]).unwrap();

        let cb_dep_blk = Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: 103 }],
            outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: [0xEE; 32], recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        };
        commit_test_block(&ctx, vec![cb_dep_blk, deposit_tx]).await;

        // 4. Verify locked balance aggregation, listunspent, and listsinceblock deposit detection.
        let bal = rpc_call(&ctx, Some("exchange"), "getbalance", json!(["*", 1])).await["result"]
            .as_f64()
            .unwrap();
        assert!((bal - 40.0).abs() < 1e-9, "expected 40 QBTC, got {bal}");

        let unspent = rpc_call(&ctx, Some("exchange"), "listunspent", json!([1])).await["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(unspent.len(), 2);

        let since = rpc_call(
            &ctx,
            Some("exchange"),
            "listsinceblock",
            json!([hex_encode(&genesis_hash), 1]),
        )
        .await["result"]
            .clone();
        assert_eq!(since["transactions"].as_array().unwrap().len(), 2);

        // 5. Locked payout must reject with -13; after walletpassphrase, batch sendmany combining
        //    dep1 (15) + dep2 (25) to pay 18 + 19 = 37 QBTC must succeed and sweep change to primary.
        let recipient_a = QuantumWallet::encode_qbtc_address(&[0xA1; 32]);
        let recipient_b = QuantumWallet::encode_qbtc_address(&[0xB2; 32]);
        let locked_attempt = rpc_call(
            &ctx,
            Some("exchange"),
            "sendtoaddress",
            json!([recipient_a, "1.0"]),
        )
        .await;
        assert_eq!(locked_attempt["error"]["code"], json!(RPC_WALLET_UNLOCK_NEEDED));

        let unlock = rpc_call(
            &ctx,
            Some("exchange"),
            "walletpassphrase",
            json!(["ExchVaultPass!2026", 60]),
        )
        .await;
        assert!(unlock["error"].is_null(), "unlock failed: {unlock}");

        let sendmany_res = rpc_call(
            &ctx,
            Some("exchange"),
            "sendmany",
            json!(["", { recipient_a.clone(): "18.0", recipient_b.clone(): 19.0 }, 1]),
        )
        .await;
        assert!(sendmany_res["error"].is_null(), "sendmany failed: {sendmany_res}");
        let payout_txid = sendmany_res["result"].as_str().unwrap().to_string();
        assert_eq!(payout_txid.len(), 64);

        let tx_detail = rpc_call(&ctx, Some("exchange"), "gettransaction", json!([payout_txid])).await["result"].clone();
        assert_eq!(tx_detail["confirmations"], json!(0));
        assert_eq!(tx_detail["details"].as_array().unwrap().len(), 2);

        // 6. Lock wallet immediately after withdrawal.
        let lock_res = rpc_call(&ctx, Some("exchange"), "walletlock", json!([])).await;
        assert!(lock_res["error"].is_null());
    }

    #[tokio::test]
    async fn offline_raw_tx_create_sign_and_broadcast_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap().to_string();
        let storage = Arc::new(QuantumStorage::new(format!("{}/vault", datadir)));
        let genesis = Block::genesis();

        let (utxo_tx, utxo_rx) = tokio::sync::mpsc::channel(128);
        UtxoActor::new(UtxoState::new(), utxo_rx).run();
        let (p2p_tx, _p2p_rx) = tokio::sync::mpsc::channel(32);

        let rpc_state = super::super::RpcState {
            port: 8000,
            datadir,
            mempool: Arc::new(Mutex::new(QuantumMempool::new())),
            latest_block: Arc::new(Mutex::new(genesis.clone())),
            utxo_tx,
            p2p_tx,
            storage,
            explorer_enabled: false,
        };
        let ctx = BitcoindRpcContext::new(rpc_state);
        commit_test_block(&ctx, genesis.transactions.clone()).await;

        // Create unencrypted custody wallet (empty passphrase).
        let cw = rpc_call(&ctx, None, "createwallet", json!(["custody", false, false, ""])).await;
        assert!(cw["error"].is_null());
        let child_addr = rpc_call(&ctx, Some("custody"), "getnewaddress", json!(["cold_in"])).await["result"]
            .as_str()
            .unwrap()
            .to_string();
        let mut child_pkh = [0u8; 32];
        child_pkh.copy_from_slice(&QuantumWallet::decode_qbtc_address(&child_addr).unwrap());

        // Mint matured coinbase directly to child_pkh.
        let cb = Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: 1 }],
            outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: child_pkh, recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        };
        let cb_txid = hex_encode(&cb.calculate_id());
        commit_test_block(&ctx, vec![cb]).await;
        for h in 2..=102 {
            let filler = Transaction {
                inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: h }],
                outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: [0xDD; 32], recovery: None }],
                witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
            };
            commit_test_block(&ctx, vec![filler]).await;
        }

        let dest = QuantumWallet::encode_qbtc_address(&[0xCC; 32]);
        let unsigned_hex = rpc_call(
            &ctx,
            Some("custody"),
            "createrawtransaction",
            json!([
                [{ "txid": cb_txid, "vout": 0 }],
                { dest: "49.99" }
            ]),
        )
        .await["result"]
            .as_str()
            .unwrap()
            .to_string();

        let signed = rpc_call(
            &ctx,
            Some("custody"),
            "signrawtransactionwithwallet",
            json!([unsigned_hex]),
        )
        .await["result"]
            .clone();
        assert_eq!(signed["complete"], json!(true));

        let broadcasted = rpc_call(
            &ctx,
            None,
            "sendrawtransaction",
            json!([signed["hex"].as_str().unwrap()]),
        )
        .await;
        assert!(broadcasted["error"].is_null(), "sendrawtransaction failed: {broadcasted}");
        assert_eq!(broadcasted["result"].as_str().unwrap().len(), 64);
    }

    /// A sender can name its own key as the recovery key of what it sends. Those
    /// coins must not look like a deposit until the wallet has moved them.
    #[tokio::test]
    async fn coins_the_sender_can_take_back_are_kept_apart_until_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap().to_string();
        let storage = Arc::new(QuantumStorage::new(format!("{}/vault", datadir)));
        let genesis = Block::genesis();
        let (utxo_tx, utxo_rx) = tokio::sync::mpsc::channel(128);
        UtxoActor::new(UtxoState::new(), utxo_rx).run();
        let (p2p_tx, _p2p_rx) = tokio::sync::mpsc::channel(32);
        let ctx = BitcoindRpcContext::new(super::super::RpcState {
            port: 8000,
            datadir,
            mempool: Arc::new(Mutex::new(QuantumMempool::new())),
            latest_block: Arc::new(Mutex::new(genesis.clone())),
            utxo_tx,
            p2p_tx,
            storage,
            explorer_enabled: false,
        });
        commit_test_block(&ctx, genesis.transactions.clone()).await;

        let wallet = Some("shop");
        rpc_call(&ctx, None, "createwallet", json!(["shop", false, false, "ShopVaultPass!2026"])).await;
        let pkh_of = |address: &Value| {
            let mut pkh = [0u8; 32];
            pkh.copy_from_slice(&QuantumWallet::decode_qbtc_address(address.as_str().unwrap()).unwrap());
            pkh
        };
        let deposit = rpc_call(&ctx, wallet, "getnewaddress", json!(["order_1"])).await["result"].clone();
        let backup = rpc_call(&ctx, wallet, "getnewaddress", json!(["backup"])).await["result"].clone();
        let (deposit_pkh, backup_pkh) = (pkh_of(&deposit), pkh_of(&backup));

        let phrase = Mnemonic::from_entropy(&[0x55u8; 16]).unwrap().to_string();
        let sender = QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
        let sender_pkh = QuantumWallet::pubkey_to_hash(&sender.public_key);
        let coinbase = |n: u32, pkh: [u8; 32]| Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: n }],
            outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: pkh, recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        };
        let funding = coinbase(1, sender_pkh);
        let funding_id = funding.calculate_id();
        commit_test_block(&ctx, vec![funding]).await;
        for h in 2..=102 {
            commit_test_block(&ctx, vec![coinbase(h, [0xEE; 32])]).await;
        }

        // 10 the sender can take back, 7 with a recovery key of the wallet itself, 5 plain.
        let out = |value, recovery_hash: Option<[u8; 32]>| TxOut {
            value,
            public_key_hash: deposit_pkh,
            recovery: recovery_hash.map(|recovery_hash| RecoveryInfo { recovery_hash, recovery_delay: 10 }),
        };
        let mut payment = Transaction {
            inputs: vec![TxIn { previous_output_hash: funding_id, vout: 0 }],
            outputs: vec![
                out(10_0000_0000, Some(sender_pkh)),
                out(7_0000_0000, Some(backup_pkh)),
                out(5_0000_0000, None),
                TxOut { value: 27_9990_0000, public_key_hash: sender_pkh, recovery: None },
            ],
            witnesses: vec![],
        };
        let payment_id = payment.calculate_id();
        payment.witnesses = sender.sign_inputs_parallel(&payment_id, &[0]).unwrap();

        // Unconfirmed, it is already kept out.
        ctx.state.mempool.lock().unwrap().add_transaction(payment.clone(), 10_0000).unwrap();
        assert_eq!(rpc_call(&ctx, wallet, "getunconfirmedbalance", json!([])).await["result"], json!(12.0));
        assert_eq!(
            rpc_call(&ctx, wallet, "getreceivedbyaddress", json!([deposit, 0])).await["result"],
            json!(12.0)
        );

        let height = ctx.state.storage.get_chain_list().len() as u64;
        commit_test_block(&ctx, vec![coinbase(103, [0xEE; 32]), payment]).await;

        // Every way of asking for the balance gives the same answer.
        for min_conf in [0, 1] {
            let got = rpc_call(&ctx, wallet, "getbalance", json!(["*", min_conf])).await;
            assert_eq!(got["result"], json!(12.0), "minconf {min_conf}");
        }
        commit_test_block(&ctx, vec![coinbase(104, [0xEE; 32])]).await;
        assert_eq!(rpc_call(&ctx, wallet, "getbalance", json!(["*", 2])).await["result"], json!(12.0));
        let mine = rpc_call(&ctx, wallet, "getbalances", json!([])).await["result"]["mine"].clone();
        assert_eq!((&mine["trusted"], &mine["recoverable"]), (&json!(12.0), &json!(10.0)));
        let info = rpc_call(&ctx, wallet, "getwalletinfo", json!([])).await["result"].clone();
        assert_eq!((&info["balance"], &info["recoverable_balance"]), (&json!(12.0), &json!(10.0)));
        assert_eq!(
            rpc_call(&ctx, wallet, "getreceivedbyaddress", json!([deposit])).await["result"],
            json!(12.0)
        );
        let received = rpc_call(&ctx, wallet, "listreceivedbyaddress", json!([])).await["result"].clone();
        assert_eq!(received[0]["amount"], json!(12.0));

        // listunspent still shows it, marked, with the height it can be taken from.
        let unspent = rpc_call(&ctx, wallet, "listunspent", json!([])).await["result"].clone();
        let unspent = unspent.as_array().unwrap();
        let at = |vout: u64| unspent.iter().find(|u| u["vout"] == json!(vout)).unwrap();
        assert_eq!(unspent.len(), 3);
        assert_eq!((&at(0)["safe"], &at(0)["recoverable_by_other"]), (&json!(false), &json!(true)));
        assert_eq!(
            at(0)["recovery"]["spendable_from_height"],
            json!(height + 10 + crate::utxo::RECOVERY_CHALLENGE_WINDOW)
        );
        assert_eq!((&at(1)["safe"], &at(1)["recoverable_by_other"]), (&json!(true), &json!(false)));
        assert_eq!((&at(2)["safe"], at(2).get("recovery")), (&json!(true), None));

        // The deposit scanners give it a category of its own.
        for (method, params) in [("listtransactions", json!(["*", 50])), ("listsinceblock", json!([]))] {
            let got = rpc_call(&ctx, wallet, method, params).await["result"].clone();
            let list = got.get("transactions").unwrap_or(&got).as_array().unwrap().clone();
            let sum = |category: &str| -> f64 {
                list.iter()
                    .filter(|t| t["category"] == json!(category))
                    .map(|t| t["amount"].as_f64().unwrap())
                    .sum()
            };
            assert_eq!((sum("receive"), sum("recoverable")), (12.0, 10.0), "{method}");
        }
        let detail = rpc_call(&ctx, wallet, "gettransaction", json!([hex_encode(&payment_id)])).await;
        assert_eq!(detail["result"]["amount"], json!(12.0));

        // Paying never picks it, though the wallet would have enough with it.
        rpc_call(&ctx, wallet, "walletpassphrase", json!(["ShopVaultPass!2026", 60])).await;
        let to = QuantumWallet::encode_qbtc_address(&[0xA1; 32]);
        let refused = rpc_call(&ctx, wallet, "sendtoaddress", json!([to, "15.0"])).await;
        assert_eq!(refused["error"]["code"], json!(RPC_WALLET_INSUFFICIENT_FUNDS));

        // Claimed and confirmed, it is an ordinary coin.
        let claim = rpc_call(&ctx, wallet, "qbtc_claimrecoverable", json!([])).await;
        assert!(claim["error"].is_null(), "claim failed: {claim}");
        assert_eq!(claim["result"]["claimed"], json!(1));
        let claim_tx = {
            let mp = ctx.state.mempool.lock().unwrap();
            assert_eq!(mp.tx_pool.len(), 1);
            mp.tx_pool.values().next().unwrap().tx.clone()
        };
        commit_test_block(&ctx, vec![coinbase(105, [0xEE; 32]), claim_tx]).await;
        let mine = rpc_call(&ctx, wallet, "getbalances", json!([])).await["result"]["mine"].clone();
        assert_eq!(mine["recoverable"], json!(0.0));
        let trusted = mine["trusted"].as_f64().unwrap();
        assert!(trusted > 21.99 && trusted < 22.0, "{trusted}");
        let again = rpc_call(&ctx, wallet, "qbtc_claimrecoverable", json!([])).await;
        assert_eq!(again["error"]["code"], json!(RPC_WALLET_INSUFFICIENT_FUNDS));
        let paid = rpc_call(&ctx, wallet, "sendtoaddress", json!([to, "15.0"])).await;
        assert!(paid["error"].is_null(), "{paid}");
    }
}
