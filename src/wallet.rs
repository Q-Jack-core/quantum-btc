// src/wallet.rs
// HD Keystore Engine (NIST FIPS 204 Compliant)
use serde::{Serialize, Deserialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use rand::rngs::SysRng;
use rand::Rng;
use rand_core::UnwrapErr;
use bip39::Mnemonic; // Restored: Required for mnemonic parsing
// BIP-350 Bech32m Standard Library
use bech32::{self, FromBase32, ToBase32, Variant};

// -----------------------------------------------------------------------------
// Encryption Suite
// -----------------------------------------------------------------------------
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::{Aead, KeyInit}};
use hmac::Hmac;
use pbkdf2::pbkdf2_hmac;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// Default free deposit address pool maintained in <name>.idx for locked operation.
pub const DEFAULT_KEYPOOL_SIZE: u32 = 256;

// Consecutive unused child addresses scanned during mnemonic recovery / rescan.
pub const DEFAULT_GAP_LIMIT: u32 = 256;

/// What /api used to lock a wallet with when it was given no password.
pub const NO_PASSWORD_LOCK: &str = "CLI_DEFAULT_LOCK";

// Internal disk keystore key used only when an RPC caller explicitly creates an
// unencrypted wallet via `createwallet` with an empty passphrase.
pub const RPC_UNENCRYPTED_KEY: &str = "QBTC_RPC_UNENCRYPTED_KEYSTORE";

const HD_EXTERNAL_DOMAIN: &[u8] = b"QBTC-ML-DSA-65-HD-EXTERNAL-V1";

fn default_true() -> bool {
    true
}

// -----------------------------------------------------------------------------
// Post-Quantum Wallet Structure
// -----------------------------------------------------------------------------
#[derive(Serialize, Deserialize, Clone)]
pub struct QuantumWallet {
    pub seed: Vec<u8>,             // Stores the ML-DSA Secret Key (SK)
    pub mnemonic: String,          
    pub external_index: u32,       
    pub internal_index: u32,       
    pub qbtc_address: String,      
    pub public_key: Vec<u8>,       // Stores the 1952-byte ML-DSA Public Key (PK)
}

#[derive(Serialize, Deserialize)]
pub struct EncryptedKeystoreV2 {
    pub root_pubkey: Vec<u8>,
    pub primary_address: String,
    pub external_index: u32,
    pub internal_index: u32,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,       
}

// Public-only sidecar address table (<name>.idx). Never stores secret keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DerivedAddressEntry {
    pub index: u32,
    pub address: String,
    pub pubkey_hash: [u8; 32],
    #[serde(default)]
    pub label: String,
    pub allocated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAddressIndex {
    pub version: u32,
    pub primary_address: String,
    pub root_pubkey_hash: [u8; 32],
    #[serde(default = "default_true")]
    pub is_encrypted: bool,
    pub entries: BTreeMap<u32, DerivedAddressEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeypoolError {
    WalletNotFound(String),
    KeypoolExhausted,
    IoError(String),
}

impl std::fmt::Display for KeypoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeypoolError::WalletNotFound(msg) => write!(f, "{}", msg),
            KeypoolError::KeypoolExhausted => {
                write!(f, "Error: Keypool ran out, please call keypoolrefill first")
            }
            KeypoolError::IoError(msg) => write!(f, "{}", msg),
        }
    }
}

impl QuantumWallet {

    // -------------------------------------------------------------------------
    // BIP-350 Bech32m Address Encoder & Verifier
    // -------------------------------------------------------------------------
    // Adheres to the Bech32m address format.
    // Utilizes BCH error-correcting codes and restricts character set to prevent visual ambiguity.

    /// Encodes a raw physical public key hash into a secure Bech32m QBTC address.
    pub fn encode_qbtc_address(pubkey_hash: &[u8]) -> String {
        // 1. Convert 8-bit bytes into 5-bit words (Base32) as required by BIP-173/350.
        let base32_data = pubkey_hash.to_base32();
        
        // 2. Encode the address using the "qbtc" Human-Readable Part (HRP) and Bech32m Variant.
        bech32::encode("qbtc", base32_data, Variant::Bech32m)
            .expect("Bech32m encoding failed.")
    }

    /// Verifies a QBTC address and extracts the raw public key hash if mathematically valid.
    /// Returns None silently if formatting is corrupted to prevent console spam during alias resolution.
    pub fn decode_qbtc_address(address: &str) -> Option<Vec<u8>> {
        // 1. Attempt BIP-350 decoding.
        match bech32::decode(address) {
            Ok((hrp, base32_data, variant)) => {
                // 2. Verify network prefix ("qbtc") and Bech32m variant silently.
                if hrp != "qbtc" || variant != Variant::Bech32m {
                    return None;
                }
                
                // 3. Convert 5-bit words back to 8-bit bytes.
                // Addresses carry exactly one 32-byte pubkey hash; anything else
                // would either panic callers that slice [0..32] or alias another
                // address that shares the same first 32 bytes.
                if let Ok(hash_bytes) = Vec::<u8>::from_base32(&base32_data) {
                    if hash_bytes.len() == 32 {
                        return Some(hash_bytes);
                    }
                }
                None
            }
            Err(_) => {
                // Silently return None to allow fallback to alias-based keystore routing.
                None
            }
        }
    }

    // -------------------------------------------------------------------------
    // Core Cryptography Logic (ML-DSA)
    // -------------------------------------------------------------------------

    pub fn pubkey_to_hash(pk: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(pk);
        hasher.finalize().into()
    }

    pub fn pk_to_address(pk: &[u8]) -> String {
        let hash = Self::pubkey_to_hash(pk);
        // Generate Bech32m encoded address.
        Self::encode_qbtc_address(&hash)
    }

    /// Explicitly scrubs in-memory secret key bytes and mnemonic phrase before drop.
    pub fn zeroize_secrets(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
        zeroize::Zeroize::zeroize(&mut self.mnemonic);
    }

    fn entry_from_pk(index: u32, pk: &[u8], allocated: bool) -> DerivedAddressEntry {
        let pubkey_hash = Self::pubkey_to_hash(pk);
        let address = Self::encode_qbtc_address(&pubkey_hash);
        DerivedAddressEntry {
            index,
            address,
            pubkey_hash,
            label: String::new(),
            allocated,
        }
    }

    pub fn extract_master_seed(&self) -> Result<Zeroizing<[u8; 64]>, String> {
        let parsed = Mnemonic::parse(&self.mnemonic).map_err(|_| "Invalid Mnemonic Phrase")?;
        Ok(Zeroizing::new(parsed.to_seed("")))
    }

    // Index 0 preserves the legacy SHA-256 seed derivation so existing wallets keep
    // their primary address. Child indices (>= 1) use domain-separated HMAC-SHA256.
    fn derive_child_seed(master_seed: &[u8; 64], index: u32) -> Zeroizing<[u8; 32]> {
        if index == 0 {
            let mut hasher = Sha256::new();
            hasher.update(master_seed);
            let out: [u8; 32] = hasher.finalize().into();
            Zeroizing::new(out)
        } else {
            let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(HD_EXTERNAL_DOMAIN)
                .expect("HMAC key length is valid");
            hmac::Mac::update(&mut mac, master_seed);
            hmac::Mac::update(&mut mac, &index.to_be_bytes());
            let out: [u8; 32] = hmac::Mac::finalize(mac).into_bytes().into();
            Zeroizing::new(out)
        }
    }

    pub fn derive_keypair_from_master(
        master_seed: &[u8; 64],
        index: u32,
    ) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let seed_32 = Self::derive_child_seed(master_seed, index);
        let (pk_der, sk_der) = crate::crypto::ml_dsa::generate_deterministic_keypair(&seed_32);
        (pk_der, Zeroizing::new(sk_der))
    }

    pub fn derive_keypair_at(&self, index: u32) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        if index == 0 {
            return Ok((self.public_key.clone(), Zeroizing::new(self.seed.clone())));
        }
        let master = self.extract_master_seed()?;
        Ok(Self::derive_keypair_from_master(&master, index))
    }

    pub fn derive_public_entry_at(&self, index: u32) -> Result<DerivedAddressEntry, String> {
        let (pk, _sk) = self.derive_keypair_at(index)?;
        Ok(Self::entry_from_pk(index, &pk, index == 0))
    }

    pub fn restore_from_mnemonic(phrase: &str) -> Result<Self, String> {
        let parsed_mnemonic = Mnemonic::parse(phrase).map_err(|_| "Invalid Mnemonic Phrase")?; 
        
        // -------------------------------------------------------------------------
        // Deterministic ML-DSA Seed Derivation
        // -------------------------------------------------------------------------
        // 1. Extract the raw 64-byte seed from the mnemonic phrase.
        let raw_seed = Zeroizing::new(parsed_mnemonic.to_seed("")); 
        
        // 2. Hash to 32 bytes to satisfy the ML-DSA PRNG requirement.
        let deterministic_seed_32 = Self::derive_child_seed(&raw_seed, 0);

        println!("[INFO] Wallet: Generating ML-DSA-65 keypair from mnemonic entropy.");
        
        // 3. Generate deterministic ML-DSA keypair.
        let (pk_der, sk_der) = crate::crypto::ml_dsa::generate_deterministic_keypair(&deterministic_seed_32);

        let mut wallet = Self {
            seed: sk_der, 
            mnemonic: phrase.to_string(),
            external_index: 0,
            internal_index: 0,
            qbtc_address: String::new(),
            public_key: pk_der, 
        };

        wallet.qbtc_address = Self::pk_to_address(&wallet.public_key);
        Ok(wallet)
    }

    // Keystore path for an alias. Rejects anything that could escape the
    // keystores directory (separators, "..", NUL, drive prefixes).
    fn keystore_file(datadir: &str, name: &str) -> Result<String, String> {
        if name.is_empty() || name.contains(['/', '\\', ':', '\0']) || name.contains("..") {
            return Err(format!("Invalid wallet name '{}'.", name));
        }
        Ok(format!("{}/keystores/{}.dat", datadir, name))
    }

    fn index_file(datadir: &str, name: &str) -> Result<String, String> {
        if name.is_empty() || name.contains(['/', '\\', ':', '\0']) || name.contains("..") {
            return Err(format!("Invalid wallet name '{}'.", name));
        }
        Ok(format!("{}/keystores/{}.idx", datadir, name))
    }

    // Write to a sibling temp file, fsync, and rename into place so an interrupted
    // save never leaves a truncated file on disk.
    fn write_file_atomic(target_path: &str, bytes: &[u8]) -> Result<(), String> {
        if let Some(parent) = Path::new(target_path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut rnd = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut rnd);
        let tmp_path = format!("{}.tmp.{:016x}", target_path, u64::from_le_bytes(rnd));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let res = (|| -> Result<(), String> {
            let mut file = opts.open(&tmp_path).map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);
            fs::rename(&tmp_path, target_path).map_err(|e| e.to_string())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    // Names allowed for newly created wallets.
    pub fn validate_new_wallet_name(name: &str) -> Result<(), String> {
        let ok_len = (1..=64).contains(&name.len());
        let ok_chars = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if ok_len && ok_chars {
            Ok(())
        } else {
            Err("Wallet name must be 1-64 characters: letters, digits, '_' or '-'.".to_string())
        }
    }

    // Creates a new keystore. Never replaces an existing one: overwriting a
    // keystore destroys its keys, and on a shared node anyone could do it to
    // someone else's wallet just by reusing the alias.
    pub fn create_on_disk_secure(&self, datadir: &str, name: &str, password: &str) -> Result<(), String> {
        Self::validate_new_wallet_name(name)?;
        let file_path = Self::keystore_file(datadir, name)?;
        let final_data = self.encrypt_keystore(password)?;
        let _ = fs::create_dir_all(format!("{}/keystores", datadir));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&file_path)
            .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("Wallet '{}' already exists. Choose a different name.", name)
            } else {
                e.to_string()
            })?;
        file.write_all(&final_data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }

    // Re-saves an existing keystore (e.g. password change). Overwrites atomically.
    pub fn save_to_disk_secure(&self, datadir: &str, name: &str, password: &str) -> Result<(), String> {
        let file_path = Self::keystore_file(datadir, name)?;
        let final_data = self.encrypt_keystore(password)?;
        Self::write_file_atomic(&file_path, &final_data)
    }

    fn encrypt_keystore(&self, password: &str) -> Result<Vec<u8>, String> {
        let mut salt = [0u8; 16];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        
        let mut encryption_key = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 100_000, &mut *encryption_key);
        
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*encryption_key));
        let mut nonce_bytes = [0u8; 12];
        UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let plaintext = Zeroizing::new(bincode::serialize(self).map_err(|e| e.to_string())?);
        let ciphertext = cipher.encrypt(nonce, plaintext.as_slice())
            .map_err(|e| format!("Encryption Error: {}", e))?;

        let keystore = EncryptedKeystoreV2 {
            root_pubkey: self.public_key.clone(),
            primary_address: self.qbtc_address.clone(),
            external_index: self.external_index,
            internal_index: self.internal_index,
            salt: salt.to_vec(),
            nonce: nonce_bytes.to_vec(),
            ciphertext,
        };

        bincode::serialize(&keystore).map_err(|e| e.to_string())
    }

    // Loads keystore using secure datadir decoupling.
    pub fn load_from_disk_secure(datadir: &str, name: &str, password: &str) -> Result<Self, String> {
        let file_path = Self::keystore_file(datadir, name)?;
        let data = fs::read(&file_path).map_err(|_| format!("Keystore file '{}.dat' not found in datadir.", name))?;
        
        if let Ok(keystore) = bincode::deserialize::<EncryptedKeystoreV2>(&data) {
            // A damaged file can still parse. A nonce of another length would stop
            // the program instead of giving an error.
            if keystore.nonce.len() != 12 {
                return Err("Unsupported wallet format.".to_string());
            }
            let mut encryption_key = Zeroizing::new([0u8; 32]);
            pbkdf2_hmac::<Sha256>(password.as_bytes(), &keystore.salt, 100_000, &mut *encryption_key);
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*encryption_key));
            let nonce = Nonce::from_slice(&keystore.nonce);
            let plaintext = Zeroizing::new(
                cipher.decrypt(nonce, keystore.ciphertext.as_slice())
                    .map_err(|_| "Authentication failed: Invalid password.")?
            );
            let mut wallet: Self = bincode::deserialize(&plaintext).map_err(|e| e.to_string())?;
            if keystore.external_index > wallet.external_index {
                wallet.external_index = keystore.external_index;
            }
            return Ok(wallet);
        }
        Err("Unsupported wallet format.".to_string())
    }

    pub fn read_keystore_metadata(datadir: &str, name: &str) -> Result<(Vec<u8>, String, u32, u32), String> {
        let file_path = Self::keystore_file(datadir, name)?;
        let data = fs::read(&file_path)
            .map_err(|_| format!("Keystore file '{}.dat' not found in datadir.", name))?;
        let keystore: EncryptedKeystoreV2 = bincode::deserialize(&data)
            .map_err(|_| "Unsupported wallet format.".to_string())?;
        Ok((
            keystore.root_pubkey,
            keystore.primary_address,
            keystore.external_index,
            keystore.internal_index,
        ))
    }

    // Retrieves public info using decoupled datadir path.
    pub fn get_public_info(datadir: &str, name: &str) -> Option<(Vec<u8>, String)> {
        Self::read_keystore_metadata(datadir, name)
            .ok()
            .map(|(pk, addr, _, _)| (pk, addr))
    }

    pub fn list_wallet_names(datadir: &str) -> Vec<String> {
        let dir_path = format!("{}/keystores", datadir);
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(dir_path) {
            for entry in entries.flatten() {
                if let Some(stem) = entry.file_name().to_str().and_then(|s| s.strip_suffix(".dat")) {
                    if Self::validate_new_wallet_name(stem).is_ok() {
                        names.push(stem.to_string());
                    }
                }
            }
        }
        names.sort();
        names
    }

    // Checks whether <name>.dat is an unencrypted RPC wallet (created via
    // createwallet without a passphrase). Fast-paths via <name>.idx when present
    // so encrypted wallets do not pay PBKDF2 overhead.
    pub fn probe_unencrypted_rpc_wallet(datadir: &str, name: &str) -> Result<Option<Self>, String> {
        let idx_path = Self::index_file(datadir, name)?;
        if let Ok(raw) = fs::read(&idx_path) {
            if let Ok(parsed) = serde_json::from_slice::<WalletAddressIndex>(&raw) {
                if parsed.is_encrypted {
                    return Ok(None);
                }
            }
        }
        match Self::load_from_disk_secure(datadir, name, RPC_UNENCRYPTED_KEY) {
            Ok(w) => Ok(Some(w)),
            Err(e) if e.contains("Invalid password") => Ok(None),
            Err(e) => Err(e),
        }
    }

    // -------------------------------------------------------------------------
    // Public Keypool & Multi-Address Index (<name>.idx)
    // -------------------------------------------------------------------------

    // Loads the public address table without unlocking the keystore. Verifies the
    // root pubkey hash against <name>.dat so a leftover .idx from an older wallet
    // with the same alias is ignored, and enforces index-0 primary fields.
    pub fn load_address_index(datadir: &str, name: &str) -> Result<WalletAddressIndex, String> {
        let (root_pubkey, primary_address, _, _) = Self::read_keystore_metadata(datadir, name)?;
        let root_pubkey_hash = Self::pubkey_to_hash(&root_pubkey);
        let idx_path = Self::index_file(datadir, name)?;

        if let Ok(raw) = fs::read(&idx_path) {
            if let Ok(mut parsed) = serde_json::from_slice::<WalletAddressIndex>(&raw) {
                if parsed.primary_address == primary_address
                    && parsed.root_pubkey_hash == root_pubkey_hash
                {
                    let existing_label = parsed
                        .entries
                        .get(&0)
                        .map(|e| e.label.clone())
                        .unwrap_or_default();
                    parsed.entries.insert(
                        0,
                        DerivedAddressEntry {
                            index: 0,
                            address: primary_address.clone(),
                            pubkey_hash: root_pubkey_hash,
                            label: existing_label,
                            allocated: true,
                        },
                    );
                    return Ok(parsed);
                }
            }
        }

        let mut entries = BTreeMap::new();
        entries.insert(
            0,
            DerivedAddressEntry {
                index: 0,
                address: primary_address.clone(),
                pubkey_hash: root_pubkey_hash,
                label: String::new(),
                allocated: true,
            },
        );
        Ok(WalletAddressIndex {
            version: 1,
            primary_address,
            root_pubkey_hash,
            is_encrypted: true,
            entries,
        })
    }

    pub fn save_address_index(datadir: &str, name: &str, idx: &WalletAddressIndex) -> Result<(), String> {
        let idx_path = Self::index_file(datadir, name)?;
        let serialized = serde_json::to_vec_pretty(idx).map_err(|e| e.to_string())?;
        Self::write_file_atomic(&idx_path, &serialized)
    }

    // Rebuilds any missing entries up to external_index as already allocated and
    // refills the free pool up to target_pool. Saves external_index to .dat
    // before writing .idx so a lost .idx never reissues an already handed-out address.
    pub fn ensure_keypool(
        &mut self,
        datadir: &str,
        name: &str,
        password: &str,
        target_pool: u32,
        is_encrypted_override: Option<bool>,
    ) -> Result<WalletAddressIndex, String> {
        let mut idx = Self::load_address_index(datadir, name)?;
        if let Some(enc_flag) = is_encrypted_override {
            idx.is_encrypted = enc_flag;
        }

        let max_in_idx = idx.entries.keys().copied().max().unwrap_or(0);
        if max_in_idx > self.external_index {
            self.external_index = max_in_idx;
        }

        let missing: Vec<u32> = (1..=self.external_index)
            .filter(|i| !idx.entries.contains_key(i))
            .collect();

        let mut master_cache: Option<Zeroizing<[u8; 64]>> = None;

        if !missing.is_empty() {
            let master = self.extract_master_seed()?;
            let rebuilt: Vec<DerivedAddressEntry> = missing
                .par_iter()
                .map(|&i| {
                    let (pk, _sk) = Self::derive_keypair_from_master(&master, i);
                    Self::entry_from_pk(i, &pk, true)
                })
                .collect();
            for entry in rebuilt {
                idx.entries.insert(entry.index, entry);
            }
            master_cache = Some(master);
        }

        let free_count = idx.entries.values().filter(|e| !e.allocated).count() as u32;
        if free_count < target_pool {
            let needed = target_pool - free_count;
            let start = self
                .external_index
                .checked_add(1)
                .ok_or_else(|| "Address index overflow".to_string())?;
            let end = start
                .checked_add(needed - 1)
                .ok_or_else(|| "Address index overflow".to_string())?;

            let master = match master_cache {
                Some(m) => m,
                None => self.extract_master_seed()?,
            };

            let range: Vec<u32> = (start..=end).collect();
            let fresh: Vec<DerivedAddressEntry> = range
                .par_iter()
                .map(|&i| {
                    let (pk, _sk) = Self::derive_keypair_from_master(&master, i);
                    Self::entry_from_pk(i, &pk, false)
                })
                .collect();

            self.external_index = end;
            self.save_to_disk_secure(datadir, name, password)?;

            for entry in fresh {
                idx.entries.insert(entry.index, entry);
            }
        } else if max_in_idx > 0 {
            let (_, _, disk_ext, _) = Self::read_keystore_metadata(datadir, name)?;
            if self.external_index > disk_ext {
                self.save_to_disk_secure(datadir, name, password)?;
            }
        }

        Self::save_address_index(datadir, name, &idx)?;
        Ok(idx)
    }

    pub fn allocate_next_address(
        datadir: &str,
        name: &str,
        label: &str,
    ) -> Result<DerivedAddressEntry, KeypoolError> {
        let mut idx = Self::load_address_index(datadir, name)
            .map_err(KeypoolError::WalletNotFound)?;

        let next_idx = idx
            .entries
            .iter()
            .find(|(&k, entry)| k > 0 && !entry.allocated)
            .map(|(&k, _)| k)
            .ok_or(KeypoolError::KeypoolExhausted)?;

        let assigned = {
            let entry = idx.entries.get_mut(&next_idx).unwrap();
            entry.allocated = true;
            entry.label = label.to_string();
            entry.clone()
        };

        Self::save_address_index(datadir, name, &idx).map_err(KeypoolError::IoError)?;
        Ok(assigned)
    }

    pub fn set_address_label(
        datadir: &str,
        name: &str,
        address: &str,
        label: &str,
    ) -> Result<(), String> {
        let mut idx = Self::load_address_index(datadir, name)?;
        let entry = idx
            .entries
            .values_mut()
            .find(|e| e.address == address)
            .ok_or_else(|| format!("Address '{}' does not belong to wallet '{}'.", address, name))?;
        entry.allocated = true;
        entry.label = label.to_string();
        Self::save_address_index(datadir, name, &idx)
    }

    // Scans child indices against active chain pubkey hashes until `gap_limit`
    // consecutive unused addresses are seen. Reuses existing sidecar entries to
    // avoid re-deriving known keys, and retires the (highest_active + gap) safety
    // window when recovering chain activity that lacked an up-to-date sidecar.
    pub fn discover_gap_limit(
        &mut self,
        datadir: &str,
        name: &str,
        password: &str,
        active_hashes: &HashSet<[u8; 32]>,
        gap_limit: u32,
        target_pool: u32,
    ) -> Result<(u32, WalletAddressIndex), String> {
        let gap = gap_limit.max(16);
        let idx_exists = Self::index_file(datadir, name)
            .map(|p| Path::new(&p).exists())
            .unwrap_or(false);
        let master = self.extract_master_seed()?;
        let mut idx = Self::load_address_index(datadir, name)?;

        let mut highest_active: Option<u32> = None;
        let mut unused_run: u32 = 0;
        let mut cursor: u32 = 1;
        let mut untracked_hit = !idx_exists;

        loop {
            let end = cursor.saturating_add(127);
            let unknown_indices: Vec<u32> = (cursor..=end)
                .filter(|i| !idx.entries.contains_key(i))
                .collect();

            if !unknown_indices.is_empty() {
                let derived_batch: Vec<DerivedAddressEntry> = unknown_indices
                    .par_iter()
                    .map(|&i| {
                        let (pk, _sk) = Self::derive_keypair_from_master(&master, i);
                        Self::entry_from_pk(i, &pk, false)
                    })
                    .collect();
                for entry in derived_batch {
                    idx.entries.insert(entry.index, entry);
                }
            }

            let mut done = false;
            for i in cursor..=end {
                let (is_active, was_allocated) = match idx.entries.get(&i) {
                    Some(e) => (active_hashes.contains(&e.pubkey_hash), e.allocated),
                    None => (false, false),
                };
                if is_active {
                    if !was_allocated {
                        untracked_hit = true;
                    }
                    if let Some(e) = idx.entries.get_mut(&i) {
                        e.allocated = true;
                    }
                    highest_active = Some(i);
                    unused_run = 0;
                } else {
                    unused_run = unused_run.saturating_add(1);
                }

                if unused_run >= gap && i >= self.external_index {
                    done = true;
                    break;
                }
            }

            if done || end == u32::MAX {
                break;
            }
            cursor = end.saturating_add(1);
        }

        let retire_to = match highest_active {
            Some(h) if untracked_hit => h.saturating_add(gap).max(self.external_index),
            Some(h) => h,
            None => 0,
        };
        let keep_to = self.external_index.max(retire_to);
        idx.entries.retain(|&k, e| k <= keep_to || e.allocated);
        for (&k, e) in idx.entries.iter_mut() {
            if k <= retire_to {
                e.allocated = true;
            }
        }

        if retire_to > self.external_index {
            self.external_index = retire_to;
            self.save_to_disk_secure(datadir, name, password)?;
        }
        Self::save_address_index(datadir, name, &idx)?;
        let updated = self.ensure_keypool(datadir, name, password, target_pool, None)?;
        Ok((highest_active.unwrap_or(0), updated))
    }

    // -------------------------------------------------------------------------
    // ML-DSA-65 Signature Execution
    // -------------------------------------------------------------------------
    pub fn sign_transaction(&self, message_hash: &[u8], _is_change: bool, index: u32) -> Vec<u8> {
        tracing::debug!("[DEBUG] Wallet: Initiating ML-DSA-65 signature generation.");
        
        let signature = if index == 0 {
            crate::crypto::ml_dsa::sign_message(message_hash, &self.seed)
        } else {
            let (_pk, sk) = self
                .derive_keypair_at(index)
                .expect("Child key derivation failed during signing");
            crate::crypto::ml_dsa::sign_message(message_hash, &sk)
        };
        
        tracing::debug!("[DEBUG] Wallet: ML-DSA-65 signature generated successfully.");
        signature
    }

    // Signs wallet-owned inputs (`Some(child_index)`) in parallel while leaving
    // foreign inputs (`None`) untouched for partial raw transaction signing.
    pub fn sign_selected_inputs(
        &self,
        message_hash: &[u8; 32],
        input_indices: &[Option<u32>],
    ) -> Result<Vec<Option<crate::transaction::TxWitness>>, String> {
        if input_indices.is_empty() {
            return Ok(Vec::new());
        }

        let mut need_zero = false;
        let mut unique_children_set = HashSet::new();
        for &idx in input_indices.iter().flatten() {
            if idx == 0 {
                need_zero = true;
            } else {
                unique_children_set.insert(idx);
            }
        }

        let mut keys: HashMap<u32, (Vec<u8>, Zeroizing<Vec<u8>>)> = HashMap::new();
        if need_zero {
            keys.insert(0, (self.public_key.clone(), Zeroizing::new(self.seed.clone())));
        }
        if !unique_children_set.is_empty() {
            let master = self.extract_master_seed()?;
            let unique_children: Vec<u32> = unique_children_set.into_iter().collect();
            let derived: Vec<(u32, (Vec<u8>, Zeroizing<Vec<u8>>))> = unique_children
                .par_iter()
                .map(|&i| (i, Self::derive_keypair_from_master(&master, i)))
                .collect();
            for (i, kp) in derived {
                keys.insert(i, kp);
            }
        }

        Ok(input_indices
            .par_iter()
            .map(|opt| {
                opt.map(|idx| {
                    let (pk, sk) = keys.get(&idx).expect("Missing derived key for input");
                    crate::transaction::TxWitness {
                        signature: crate::crypto::ml_dsa::sign_message(message_hash, sk),
                        public_key: pk.clone(),
                    }
                })
            })
            .collect())
    }

    pub fn sign_inputs_parallel(
        &self,
        message_hash: &[u8; 32],
        input_indices: &[u32],
    ) -> Result<Vec<crate::transaction::TxWitness>, String> {
        let wrapped: Vec<Option<u32>> = input_indices.iter().copied().map(Some).collect();
        let signed = self.sign_selected_inputs(message_hash, &wrapped)?;
        Ok(signed
            .into_iter()
            .map(|w| w.expect("Signed witness missing"))
            .collect())
    }
}

/// An amount in QBTC as typed, in satoshis. Anything unclear is refused: zero,
/// more than eight decimals, a comma, a sign.
pub fn parse_amount(text: &str) -> Option<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if (whole.is_empty() && fraction.is_empty()) || !digits(whole) || !digits(fraction) || fraction.len() > 8 {
        return None;
    }
    let sats = format!("{whole}{fraction:0<8}").parse::<u64>().ok()?;
    (crate::utxo::DUST_LIMIT..=crate::utxo::MAX_MONEY).contains(&sats).then_some(sats)
}

/// A public key hash typed as 64 hex digits. A wrong digit must not turn into
/// some other address: coins sent there are gone.
pub fn parse_key_hash(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut hash = [0u8; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn amounts_are_read_exactly_or_refused() {
        assert_eq!(parse_amount("1"), Some(100_000_000));
        assert_eq!(parse_amount("1.5"), Some(150_000_000));
        assert_eq!(parse_amount(".5"), Some(50_000_000));
        assert_eq!(parse_amount("0.00000546"), Some(546));
        for wrong in ["", ".", "0", "0.00000001", "1,5", "-1", "+1", "1.5x", "1.123456789", "1.2.3", "99999999999999999999", "21000001"] {
            assert_eq!(parse_amount(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_mistyped_hash_is_no_address() {
        let good = "ab".repeat(32);
        assert_eq!(parse_key_hash(&good), Some([0xAB; 32]));
        assert_eq!(parse_key_hash(&good.replacen('b', "g", 1)), None);
        assert_eq!(parse_key_hash(&good[1..]), None);
        assert_eq!(parse_key_hash(&"é".repeat(32)), None);
    }

    #[test]
    fn decode_accepts_only_32_byte_payloads() {
        let ok = QuantumWallet::encode_qbtc_address(&[7u8; 32]);
        assert_eq!(QuantumWallet::decode_qbtc_address(&ok).map(|v| v.len()), Some(32));

        let short = QuantumWallet::encode_qbtc_address(&[7u8; 20]);
        assert!(QuantumWallet::decode_qbtc_address(&short).is_none());

        let long = QuantumWallet::encode_qbtc_address(&[7u8; 40]);
        assert!(QuantumWallet::decode_qbtc_address(&long).is_none());
    }

    fn phrase_from_byte(b: u8) -> String {
        Mnemonic::from_entropy(&[b; 16]).unwrap().to_string()
    }

    /// A phrase has to give the same keys for ever. The generator behind them is
    /// rand's StdRng, which may change with a new version of the crate, and then
    /// nobody could restore a wallet from its words.
    #[test]
    fn a_phrase_gives_the_addresses_it_always_did() {
        let w = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x11)).unwrap();
        let got: Vec<String> = (0..3).map(|i| QuantumWallet::pk_to_address(&w.derive_keypair_at(i).unwrap().0)).collect();
        assert_eq!(got, [
            "qbtc1yahq67j6ta4z3vwmy26s08vl5qtvcep04v99p2g04emevdv9kzaspl6ykm",
            "qbtc1v0ggfq6zujr5qe0s2jvs9p7zcr5nm4x7m9wnenl0k3fn8a4ssxus0c5lw9",
            "qbtc1y7e59sdqhfskqx0m8zxaf9tnpcwk9qp9lm8tndndxe38xlqg2hwqga9qka",
        ]);
    }

    #[test]
    fn index_zero_preserves_legacy_address_and_keystore_format() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap();
        let w1 = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x11)).unwrap();
        w1.create_on_disk_secure(datadir, "legacy", "pass123").unwrap();

        let w2 = QuantumWallet::load_from_disk_secure(datadir, "legacy", "pass123").unwrap();
        assert_eq!(w1.qbtc_address, w2.qbtc_address);
        let (pk0, sk0) = w2.derive_keypair_at(0).unwrap();
        assert_eq!(pk0.as_slice(), w2.public_key.as_slice());
        assert_eq!(sk0.as_slice(), w2.seed.as_slice());
        assert_ne!(
            w2.derive_keypair_at(1).unwrap().0,
            w2.derive_keypair_at(2).unwrap().0
        );
    }

    #[test]
    fn a_keystore_with_a_nonce_of_the_wrong_length_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap();
        let wallet = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x31)).unwrap();
        wallet.create_on_disk_secure(datadir, "w", "pw").unwrap();
        let path = format!("{datadir}/keystores/w.dat");
        let mut keystore: EncryptedKeystoreV2 = bincode::deserialize(&fs::read(&path).unwrap()).unwrap();
        for length in [0, 11, 13, 64] {
            keystore.nonce = vec![7; length];
            fs::write(&path, bincode::serialize(&keystore).unwrap()).unwrap();
            assert!(QuantumWallet::load_from_disk_secure(datadir, "w", "pw").is_err());
        }
    }

    /// A wallet on disk against a second one from the same words that never
    /// touches the disk, through random loads, password changes, new addresses,
    /// labels, a lost index file and damaged copies.
    #[test]
    fn a_wallet_on_disk_stays_the_wallet_it_was() {
        let rounds = std::env::var("QBTC_TEST_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let pool = 4;
        for round in 0..rounds {
            let dir = tempfile::tempdir().unwrap();
            let datadir = dir.path().to_str().unwrap();
            let phrase = phrase_from_byte(0x40u8.wrapping_add(round as u8));
            let model = QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
            let mut password = format!("first-{round}");
            let mut given: Vec<(u32, String)> = Vec::new();
            let mut labels: BTreeMap<String, String> = BTreeMap::new();

            let mut wallet = QuantumWallet::restore_from_mnemonic(&phrase).unwrap();
            wallet.create_on_disk_secure(datadir, "w", &password).unwrap();
            wallet.ensure_keypool(datadir, "w", &password, pool, Some(true)).unwrap();
            drop(wallet);
            let keystore = format!("{datadir}/keystores/w.dat");

            for step in 0..14 {
                let what = format!("round {round} step {step}");
                match random(7) {
                    // The right password opens it, and it is the same wallet.
                    0 => {
                        let w = QuantumWallet::load_from_disk_secure(datadir, "w", &password).expect(&what);
                        assert_eq!((&w.public_key, &w.qbtc_address), (&model.public_key, &model.qbtc_address), "{what}");
                        let i = random(6) as u32;
                        assert_eq!(w.derive_keypair_at(i).unwrap().0, model.derive_keypair_at(i).unwrap().0, "{what}");
                    }
                    // A wrong one does not.
                    1 => {
                        assert!(QuantumWallet::load_from_disk_secure(datadir, "w", "not it").is_err(), "{what}");
                        assert!(QuantumWallet::load_from_disk_secure(datadir, "w", "").is_err(), "{what}");
                    }
                    // A new password takes the place of the old one.
                    2 => {
                        let w = QuantumWallet::load_from_disk_secure(datadir, "w", &password).expect(&what);
                        let new = format!("next-{round}-{step}");
                        w.save_to_disk_secure(datadir, "w", &new).expect(&what);
                        assert!(QuantumWallet::load_from_disk_secure(datadir, "w", &password).is_err(), "{what}");
                        password = new;
                    }
                    // A new address is one the words give, and never one given before.
                    3 => {
                        let entry = match QuantumWallet::allocate_next_address(datadir, "w", "") {
                            Err(KeypoolError::KeypoolExhausted) => {
                                let mut w = QuantumWallet::load_from_disk_secure(datadir, "w", &password).expect(&what);
                                w.ensure_keypool(datadir, "w", &password, pool, None).expect(&what);
                                QuantumWallet::allocate_next_address(datadir, "w", "")
                            }
                            other => other,
                        }
                        .unwrap_or_else(|e| panic!("{what}: {e}"));
                        assert!(given.iter().all(|(i, a)| *i < entry.index && *a != entry.address), "{what}: an address was given twice");
                        assert_eq!(entry.address, model.derive_public_entry_at(entry.index).unwrap().address, "{what}");
                        given.push((entry.index, entry.address));
                    }
                    4 if !given.is_empty() => {
                        let address = given[random(given.len() as u64) as usize].1.clone();
                        let label = format!("label-{step}");
                        QuantumWallet::set_address_label(datadir, "w", &address, &label).expect(&what);
                        labels.insert(address, label);
                    }
                    // The index file is lost. Labels live only there.
                    5 => {
                        let _ = fs::remove_file(format!("{datadir}/keystores/w.idx"));
                        let mut w = QuantumWallet::load_from_disk_secure(datadir, "w", &password).expect(&what);
                        w.ensure_keypool(datadir, "w", &password, pool, None).expect(&what);
                        labels.clear();
                    }
                    // The name is taken. And a damaged copy gives an error, or the
                    // same wallet, but never another one and never a crash.
                    _ => {
                        let before = fs::read(&keystore).unwrap();
                        assert!(model.create_on_disk_secure(datadir, "w", "other").is_err(), "{what}");
                        assert_eq!(fs::read(&keystore).unwrap(), before, "{what}: the keystore was written over");
                        let mut damaged = before.clone();
                        let at = random(before.len() as u64) as usize;
                        match random(3) {
                            0 => damaged.truncate(at),
                            1 => damaged[at] ^= 1 << random(8),
                            _ => damaged[at] = damaged[at].wrapping_add(1 + random(255) as u8),
                        }
                        fs::write(format!("{datadir}/keystores/copy.dat"), &damaged).unwrap();
                        if let Ok(w) = QuantumWallet::load_from_disk_secure(datadir, "copy", &password) {
                            assert_eq!(w.public_key, model.public_key, "{what}: a damaged file opened as another wallet");
                        }
                        let _ = QuantumWallet::read_keystore_metadata(datadir, "copy");
                    }
                }
                // After every step, what was given is still given, with its label.
                let index = QuantumWallet::load_address_index(datadir, "w").expect(&what);
                for (i, address) in &given {
                    let entry = index.entries.get(i).unwrap_or_else(|| panic!("{what}: address {i} is gone"));
                    assert!(entry.allocated && entry.address == *address, "{what}: address {i} is free again");
                    assert_eq!(entry.label, labels.get(address).cloned().unwrap_or_default(), "{what}");
                }
            }
        }
    }

    #[test]
    fn lost_sidecar_index_never_reissues_allocated_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap();
        let mut wallet = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x22)).unwrap();
        wallet.create_on_disk_secure(datadir, "exch", "vault_pwd").unwrap();
        wallet.ensure_keypool(datadir, "exch", "vault_pwd", 8, Some(true)).unwrap();
        drop(wallet);

        assert!(QuantumWallet::probe_unencrypted_rpc_wallet(datadir, "exch").unwrap().is_none());

        let a1 = QuantumWallet::allocate_next_address(datadir, "exch", "u1").unwrap();
        let _a2 = QuantumWallet::allocate_next_address(datadir, "exch", "u2").unwrap();
        let a3 = QuantumWallet::allocate_next_address(datadir, "exch", "u3").unwrap();
        assert_eq!((a1.index, a3.index), (1, 3));

        fs::remove_file(format!("{}/keystores/exch.idx", datadir)).unwrap();
        assert_eq!(
            QuantumWallet::allocate_next_address(datadir, "exch", "u4"),
            Err(KeypoolError::KeypoolExhausted)
        );

        let mut restored = QuantumWallet::load_from_disk_secure(datadir, "exch", "vault_pwd").unwrap();
        let rebuilt = restored.ensure_keypool(datadir, "exch", "vault_pwd", 8, None).unwrap();
        assert!(rebuilt.entries.get(&3).unwrap().allocated);
        assert_eq!(rebuilt.entries.get(&3).unwrap().address, a3.address);
        assert_eq!(
            QuantumWallet::allocate_next_address(datadir, "exch", "u4").unwrap().index,
            9
        );
    }

    #[test]
    fn partial_and_parallel_child_signatures_verify() {
        let wallet = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x33)).unwrap();
        let msg = [0xABu8; 32];
        let indices = vec![0, 3, 7, 3, 1];
        let witnesses = wallet.sign_inputs_parallel(&msg, &indices).unwrap();
        for (w, &idx) in witnesses.iter().zip(indices.iter()) {
            let entry = wallet.derive_public_entry_at(idx).unwrap();
            assert_eq!(QuantumWallet::pubkey_to_hash(&w.public_key), entry.pubkey_hash);
            assert!(crate::crypto::ml_dsa::verify_signature(&msg, &w.signature, &w.public_key));
        }

        let partial = wallet
            .sign_selected_inputs(&msg, &[Some(2), None, Some(0)])
            .unwrap();
        assert!(partial[0].is_some());
        assert!(partial[1].is_none());
        assert!(partial[2].is_some());
    }

    #[test]
    fn gap_discovery_retires_active_window_and_preserves_clean_pool() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().to_str().unwrap();
        let mut wallet = QuantumWallet::restore_from_mnemonic(&phrase_from_byte(0x44)).unwrap();
        wallet.create_on_disk_secure(datadir, "scan", "pwd").unwrap();

        let e12 = wallet.derive_public_entry_at(12).unwrap();
        let e28 = wallet.derive_public_entry_at(28).unwrap();
        let active: HashSet<[u8; 32]> = [e12.pubkey_hash, e28.pubkey_hash].into_iter().collect();

        // Recovery without existing .idx retires 1..=(28 + 20 = 48).
        let (highest, idx) = wallet
            .discover_gap_limit(datadir, "scan", "pwd", &active, 20, 10)
            .unwrap();
        assert_eq!(highest, 28);
        assert!(idx.entries.get(&28).unwrap().allocated);
        assert_eq!(
            QuantumWallet::allocate_next_address(datadir, "scan", "fresh").unwrap().index,
            49
        );

        // Subsequent rescan with intact .idx preserves remaining free pool (50..=58).
        let (_, _) = wallet
            .discover_gap_limit(datadir, "scan", "pwd", &active, 20, 10)
            .unwrap();
        assert_eq!(
            QuantumWallet::allocate_next_address(datadir, "scan", "fresh2").unwrap().index,
            50
        );
    }
}