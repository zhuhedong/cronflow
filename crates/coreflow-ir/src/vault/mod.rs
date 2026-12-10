use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{IrError, Result, UnifiedIrBundle};

const MAGIC_HEADER: &[u8; 4] = b"CFV1";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const BACKUP_V2_M_COST_KIB: u32 = 65_536;
const BACKUP_V2_T_COST: u32 = 3;
const BACKUP_V2_P_COST: u32 = 1;

/// Platform-abstracted provider for the 256-bit Master Encryption Key (MEK).
/// - macOS: Keychain Services (`com.coreflow.vault`)
/// - Windows: native Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`)
/// - Linux: Secret Service (`secret-tool`)
/// - Fallback: `0600` local key file created with `O_NOFOLLOW`
pub trait MasterKeyProvider: Send + Sync {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]>;
}

/// macOS Keychain master key provider (first-class default on macOS).
#[cfg(target_os = "macos")]
pub struct MacKeychainProvider {
    pub service: String,
    pub account: String,
}

#[cfg(target_os = "macos")]
impl Default for MacKeychainProvider {
    fn default() -> Self {
        Self {
            service: "com.coreflow.vault".to_string(),
            account: "master-encryption-key-v1".to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
impl MasterKeyProvider for MacKeychainProvider {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        use security_framework::passwords::{get_generic_password, set_generic_password};

        const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

        match get_generic_password(&self.service, &self.account) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() != KEY_LEN {
                    return Err(IrError::Vault(
                        "macOS Keychain 中存储的主密钥长度异常".to_string(),
                    ));
                }
                let mut key = [0u8; KEY_LEN];
                key.copy_from_slice(&bytes);
                Ok(key)
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => {
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                OsRng.fill_bytes(&mut *key);
                set_generic_password(&self.service, &self.account, &*key)
                    .map_err(|e| IrError::Vault(format!("写入 macOS Keychain 主密钥失败: {e}")))?;
                Ok(*key)
            }
            Err(err) => Err(IrError::Vault(format!(
                "访问 macOS Keychain 主密钥被拒绝或不可用 (OSStatus={}): {err}",
                err.code()
            ))),
        }
    }
}

/// Protected local file fallback provider (`0600` permissions + `O_NOFOLLOW` on Unix).
pub struct FileKeyProvider {
    path: PathBuf,
}

/// Linux Secret Service (`libsecret` / GNOME Keyring / KWallet via `secret-tool`) key provider.
#[cfg(target_os = "linux")]
pub struct LinuxSecretServiceProvider {
    pub service: String,
    pub account: String,
}

#[cfg(target_os = "linux")]
impl Default for LinuxSecretServiceProvider {
    fn default() -> Self {
        Self {
            service: "com.coreflow.vault".to_string(),
            account: "master-encryption-key-v1".to_string(),
        }
    }
}

#[cfg(target_os = "linux")]
impl MasterKeyProvider for LinuxSecretServiceProvider {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        use std::process::{Command, Stdio};

        let secret_tool_bin = if Path::new("/usr/bin/secret-tool").exists() {
            "/usr/bin/secret-tool"
        } else {
            "secret-tool"
        };

        let lookup = Command::new(secret_tool_bin)
            .args(["lookup", "service", &self.service, "account", &self.account])
            .output()
            .map_err(|e| IrError::Vault(format!("secret-tool 不可用: {e}")))?;

        if lookup.status.success() {
            let stdout_buf = Zeroizing::new(lookup.stdout);
            let hex_str = Zeroizing::new(String::from_utf8_lossy(&stdout_buf).trim().to_string());
            let decoded = Zeroizing::new(
                hex::decode(hex_str.as_str())
                    .map_err(|_| IrError::Vault("Linux Secret Service 中主密钥格式损坏".to_string()))?,
            );
            if decoded.len() != KEY_LEN {
                return Err(IrError::Vault(
                    "Linux Secret Service 中主密钥长度异常".to_string(),
                ));
            }
            let mut key = [0u8; KEY_LEN];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }

        // Only create a new key when secret-tool cleanly reports "not found" (exit 1 with empty stderr).
        let stderr = String::from_utf8_lossy(&lookup.stderr);
        if lookup.status.code() != Some(1) || !stderr.trim().is_empty() {
            return Err(IrError::Vault(format!(
                "Linux Secret Service 不可用或已锁定 (exit={}): {}",
                lookup.status,
                stderr.trim()
            )));
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);
        let hex_key = Zeroizing::new(hex::encode(*key));

        let mut child = Command::new(secret_tool_bin)
            .args([
                "store",
                "--label=CoreFlow Master Encryption Key",
                "service",
                &self.service,
                "account",
                &self.account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| IrError::Vault(format!("调用 secret-tool 存储失败: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(hex_key.as_bytes())
                .map_err(|e| IrError::Vault(format!("写入 secret-tool stdin 失败: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| IrError::Vault(format!("等待 secret-tool 失败: {e}")))?;
        if !status.success() {
            return Err(IrError::Vault("Linux Secret Service 拒绝存储密钥".to_string()));
        }
        Ok(*key)
    }
}

/// Native Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) per-user encrypted master key provider.
/// Zero PowerShell invocations, zero command-line secret exposure, never overwrites existing DPAPI blobs on error.
#[cfg(target_os = "windows")]
pub struct WindowsDpapiProvider {
    path: PathBuf,
}

#[cfg(target_os = "windows")]
impl WindowsDpapiProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[cfg(target_os = "windows")]
impl MasterKeyProvider for WindowsDpapiProvider {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        use base64::Engine as _;
        use std::ffi::c_void;
        use std::ptr;

        #[repr(C)]
        struct DataBlob {
            cb_data: u32,
            pb_data: *mut u8,
        }

        #[link(name = "crypt32")]
        unsafe extern "system" {
            fn CryptProtectData(
                p_data_in: *const DataBlob,
                sz_data_descr: *const u16,
                p_optional_entropy: *const DataBlob,
                pv_reserved: *mut c_void,
                p_prompt_struct: *const c_void,
                dw_flags: u32,
                p_data_out: *mut DataBlob,
            ) -> i32;
            fn CryptUnprotectData(
                p_data_in: *const DataBlob,
                ppsz_data_descr: *mut *mut u16,
                p_optional_entropy: *const DataBlob,
                pv_reserved: *mut c_void,
                p_prompt_struct: *const c_void,
                dw_flags: u32,
                p_data_out: *mut DataBlob,
            ) -> i32;
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        }

        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

        if self.path.exists() {
            let b64_cipher = fs::read_to_string(&self.path)
                .map_err(|e| IrError::Vault(format!("读取 DPAPI 密文失败: {e}")))?;
            let mut cipher = base64::engine::general_purpose::STANDARD
                .decode(b64_cipher.trim())
                .map_err(|e| IrError::Vault(format!("DPAPI 密文 Base64 损坏: {e}")))?;
            if cipher.is_empty() {
                return Err(IrError::Vault("DPAPI 密文为空".to_string()));
            }
            let in_blob = DataBlob {
                cb_data: cipher.len().min(u32::MAX as usize) as u32,
                pb_data: cipher.as_mut_ptr(),
            };
            let mut out_blob = DataBlob {
                cb_data: 0,
                pb_data: ptr::null_mut(),
            };
            let ok = unsafe {
                CryptUnprotectData(
                    &in_blob,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_blob,
                )
            };
            if ok == 0 || out_blob.pb_data.is_null() {
                return Err(IrError::Vault(
                    "Windows DPAPI 解密主密钥失败（拒绝覆盖已有密钥文件）".to_string(),
                ));
            }
            let plain_slice =
                unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
            let res = if plain_slice.len() == KEY_LEN {
                let mut key = [0u8; KEY_LEN];
                key.copy_from_slice(plain_slice);
                Ok(key)
            } else {
                Err(IrError::Vault("Windows DPAPI 解密出的主密钥长度异常".to_string()))
            };
            plain_slice.zeroize();
            unsafe {
                let _ = LocalFree(out_blob.pb_data as *mut c_void);
            }
            return res;
        }

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| IrError::Vault(format!("创建 DPAPI 密钥目录失败: {e}")))?;
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);

        let in_blob = DataBlob {
            cb_data: KEY_LEN as u32,
            pb_data: key.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(IrError::Vault("Windows DPAPI 保护主密钥失败".to_string()));
        }
        let enc_slice =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
        let encoded = base64::engine::general_purpose::STANDARD.encode(enc_slice);
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }

        match OpenOptions::new().write(true).create_new(true).open(&self.path) {
            Ok(mut f) => {
                f.write_all(encoded.as_bytes())
                    .and_then(|_| f.sync_all())
                    .map_err(|e| IrError::Vault(format!("保存 DPAPI 密钥文件失败: {e}")))?;
                Ok(*key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.load_or_create_key(),
            Err(e) => Err(IrError::Vault(format!("创建 DPAPI 密钥文件失败: {e}"))),
        }
    }
}

impl FileKeyProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read_existing_key(&self) -> Result<[u8; KEY_LEN]> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&self.path)
            .map_err(|e| IrError::Vault(format!("读取密钥文件失败: {e}")))?;

        let meta = file
            .metadata()
            .map_err(|e| IrError::Vault(format!("读取密钥文件元数据失败: {e}")))?;
        if !meta.is_file() {
            return Err(IrError::Vault("本地主密钥路径不是常规文件".to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| IrError::Vault(format!("收紧本地主密钥文件权限失败: {e}")))?;
            }
        }

        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN));
        file.read_to_end(&mut bytes)
            .map_err(|e| IrError::Vault(format!("读取密钥文件内容失败: {e}")))?;
        if bytes.len() != KEY_LEN {
            return Err(IrError::Vault("本地主密钥文件损坏".to_string()));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        Ok(key)
    }
}

impl MasterKeyProvider for FileKeyProvider {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        if self.path.exists() {
            return self.read_existing_key();
        }

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| IrError::Vault(format!("创建密钥目录失败: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        match opts.open(&self.path) {
            Ok(mut file) => {
                file.write_all(&*key)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| IrError::Vault(format!("写入密钥文件失败: {e}")))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                        .map_err(|e| IrError::Vault(format!("设置密钥文件 0600 权限失败: {e}")))?;
                }
                Ok(*key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.read_existing_key(),
            Err(e) => Err(IrError::Vault(format!("创建密钥文件失败: {e}"))),
        }
    }
}

/// Ephemeral in-memory key provider for unit tests and isolated sandboxes.
pub struct InMemoryKeyProvider {
    key: [u8; KEY_LEN],
}

impl Drop for InMemoryKeyProvider {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl InMemoryKeyProvider {
    pub fn random() -> Self {
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }
}

impl MasterKeyProvider for InMemoryKeyProvider {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        Ok(self.key)
    }
}

/// Envelope encryption engine backed by AES-256-GCM + AAD.
pub struct SecretVault {
    key: [u8; KEY_LEN],
}

impl Drop for SecretVault {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SecretVault {
    pub fn from_provider(provider: &dyn MasterKeyProvider) -> Result<Self> {
        let key = Zeroizing::new(provider.load_or_create_key()?);
        Ok(Self { key: *key })
    }

    /// Initializes the best available platform key provider (macOS Keychain / Windows DPAPI / Linux Secret Service).
    /// Refuses to silently fall back to generating a brand-new `.vault.key` when an existing encrypted
    /// database is present without `.vault.key`, preventing split-key corruption.
    pub fn open_default(data_dir: &Path) -> Result<Self> {
        let fallback_key_path = data_dir.join(".vault.key");
        let existing_db = data_dir.join("coreflow.db").exists();

        // If an earlier session explicitly initialized the local `.vault.key`, keep using it consistently.
        if fallback_key_path.exists() {
            let fallback = FileKeyProvider::new(fallback_key_path);
            return Self::from_provider(&fallback);
        }

        let platform_err: Option<IrError> = {
            #[cfg(target_os = "macos")]
            {
                let keychain = MacKeychainProvider::default();
                match Self::from_provider(&keychain) {
                    Ok(vault) => return Ok(vault),
                    Err(e) => Some(e),
                }
            }
            #[cfg(target_os = "windows")]
            {
                let dpapi = WindowsDpapiProvider::new(data_dir.join(".vault.dpapi"));
                match Self::from_provider(&dpapi) {
                    Ok(vault) => return Ok(vault),
                    Err(e) => Some(e),
                }
            }
            #[cfg(target_os = "linux")]
            {
                let secret_svc = LinuxSecretServiceProvider::default();
                match Self::from_provider(&secret_svc) {
                    Ok(vault) => return Ok(vault),
                    Err(e) => Some(e),
                }
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            {
                None
            }
        };

        if let Some(err) = platform_err {
            if existing_db {
                return Err(IrError::Vault(format!(
                    "检测到已有加密数据库，但系统密钥库不可用，已拒绝自动回退生成新密钥以防止数据损坏: {err}"
                )));
            }
            tracing::warn!(
                "Platform keystore unavailable for fresh initialization ({err}), falling back to 0600 local vault key"
            );
        }

        let fallback = FileKeyProvider::new(fallback_key_path);
        Self::from_provider(&fallback)
    }

    pub fn encrypt_bytes(&self, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| IrError::Vault(format!("AES-256-GCM 加密失败: {e}")))?;

        let mut out = Vec::with_capacity(MAGIC_HEADER.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC_HEADER);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt_bytes(&self, aad: &str, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < MAGIC_HEADER.len() + NONCE_LEN + 16 || &blob[..4] != MAGIC_HEADER {
            return Err(IrError::Vault("密文头无效或密文已损坏".to_string()));
        }
        let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
        let ciphertext = &blob[4 + NONCE_LEN..];
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| IrError::Vault("AES-256-GCM 解密校验失败（密钥不匹配或数据被篡改）".to_string()))
    }

    pub fn encrypt_json<T: Serialize>(&self, aad: &str, value: &T) -> Result<Vec<u8>> {
        let bytes = Zeroizing::new(
            serde_json::to_vec(value).map_err(|e| IrError::Serialization(e.to_string()))?,
        );
        self.encrypt_bytes(aad, &bytes)
    }

    pub fn decrypt_json<T: DeserializeOwned>(&self, aad: &str, blob: &[u8]) -> Result<T> {
        let plaintext = Zeroizing::new(self.decrypt_bytes(aad, blob)?);
        serde_json::from_slice(&plaintext).map_err(|e| IrError::Serialization(e.to_string()))
    }
}

/// Password-protected `.cfbak` cross-machine backup container (Argon2id + AES-256-GCM).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupFile {
    pub version: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_m_cost_kib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_p_cost: Option<u32>,
}

impl EncryptedBackupFile {
    pub fn seal(bundle: &UnifiedIrBundle, password: &str) -> Result<Self> {
        if password.chars().count() < 6 {
            return Err(IrError::Vault("备份加密密码长度至少 6 个字符".to_string()));
        }
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let params = Params::new(
            BACKUP_V2_M_COST_KIB,
            BACKUP_V2_T_COST,
            BACKUP_V2_P_COST,
            Some(KEY_LEN),
        )
        .map_err(|e| IrError::Vault(format!("Argon2id 参数无效: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived)
            .map_err(|e| IrError::Vault(format!("Argon2id 密钥派生失败: {e}")))?;

        let plaintext = Zeroizing::new(
            serde_json::to_vec(bundle).map_err(|e| IrError::Serialization(e.to_string()))?,
        );
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*derived));
        drop(derived);

        let aad = format!(
            "coreflow-backup-v2:m={BACKUP_V2_M_COST_KIB}:t={BACKUP_V2_T_COST}:p={BACKUP_V2_P_COST}"
        );
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| IrError::Vault(format!("备份加密失败: {e}")))?;

        Ok(Self {
            version: 2,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
            kdf_m_cost_kib: Some(BACKUP_V2_M_COST_KIB),
            kdf_t_cost: Some(BACKUP_V2_T_COST),
            kdf_p_cost: Some(BACKUP_V2_P_COST),
        })
    }

    pub fn open(&self, password: &str) -> Result<UnifiedIrBundle> {
        let salt = hex::decode(&self.salt_hex)
            .map_err(|e| IrError::Vault(format!("备份盐值无效: {e}")))?;
        if salt.len() != 16 {
            return Err(IrError::Vault("备份盐值长度错误".to_string()));
        }
        let nonce_bytes = hex::decode(&self.nonce_hex)
            .map_err(|e| IrError::Vault(format!("备份 Nonce 无效: {e}")))?;
        let ciphertext = hex::decode(&self.ciphertext_hex)
            .map_err(|e| IrError::Vault(format!("备份密文无效: {e}")))?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(IrError::Vault("备份 Nonce 长度错误".to_string()));
        }

        let (argon2, aad): (Argon2<'static>, String) = match self.version {
            1 => (Argon2::default(), "coreflow-backup-v1".to_string()),
            2 => {
                let m = self.kdf_m_cost_kib.unwrap_or(BACKUP_V2_M_COST_KIB);
                let t = self.kdf_t_cost.unwrap_or(BACKUP_V2_T_COST);
                let p = self.kdf_p_cost.unwrap_or(BACKUP_V2_P_COST);
                // Cap untrusted KDF memory/time parameters to prevent remote backup DoS (max 512 MiB, t<=10, p<=8)
                if !(8_192..=524_288).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p)
                {
                    return Err(IrError::Vault("备份 KDF 参数超出安全范围".to_string()));
                }
                let params = Params::new(m, t, p, Some(KEY_LEN))
                    .map_err(|e| IrError::Vault(format!("备份 Argon2id 参数无效: {e}")))?;
                (
                    Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
                    format!("coreflow-backup-v2:m={m}:t={t}:p={p}"),
                )
            }
            other => {
                return Err(IrError::Vault(format!(
                    "不支持的备份文件格式版本: v{other}"
                )));
            }
        };

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived)
            .map_err(|e| IrError::Vault(format!("Argon2id 密钥派生失败: {e}")))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*derived));
        drop(derived);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| IrError::Vault("备份密码错误或文件已损坏".to_string()))?,
        );

        serde_json::from_slice(&plaintext).map_err(|e| IrError::Serialization(e.to_string()))
    }
}
