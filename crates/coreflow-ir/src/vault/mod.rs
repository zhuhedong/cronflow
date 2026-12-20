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
const MIN_BACKUP_PASSWORD_CHARS: usize = 8;
const MAX_BACKUP_CIPHERTEXT_HEX_LEN: usize = 64 * 1024 * 1024;

/// Platform-abstracted provider for the 256-bit Master Encryption Key (MEK).
/// - macOS: Keychain Services (`com.coreflow.vault`)
/// - Windows: native Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`)
/// - Linux: Secret Service (`secret-tool`)
/// - Passphrase fallback: Argon2id + AES-256-GCM wrapped `.vault.enc`
pub trait MasterKeyProvider: Send + Sync {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>>;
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
impl MacKeychainProvider {
    pub fn load_existing_key(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>> {
        use security_framework::passwords::get_generic_password;

        const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

        match get_generic_password(&self.service, &self.account) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() != KEY_LEN {
                    return Err(IrError::Vault(
                        crate::i18n::tr(
                            "macOS Keychain 中存储的主密钥长度异常",
                            "The master key stored in the macOS Keychain has an unexpected length",
                        )
                        .to_string(),
                    ));
                }
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(IrError::Vault(crate::trf!(
                "访问 macOS Keychain 主密钥被拒绝或不可用 (OSStatus={}): {err}",
                "Access to the macOS Keychain master key was denied or is unavailable (OSStatus={}): {err}",
                err.code()
            ))),
        }
    }

    pub fn store_key(&self, key: &[u8; KEY_LEN]) -> Result<()> {
        use security_framework::passwords::set_generic_password;
        set_generic_password(&self.service, &self.account, key).map_err(|e| {
            IrError::Vault(crate::trf!(
                "写入 macOS Keychain 主密钥失败: {e}",
                "Failed to write the master key to the macOS Keychain: {e}"
            ))
        })
    }
}

#[cfg(target_os = "macos")]
impl MasterKeyProvider for MacKeychainProvider {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(existing) = self.load_existing_key()? {
            return Ok(existing);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);
        self.store_key(&key)?;
        Ok(key)
    }
}

/// Protected local file fallback provider (`0600` permissions + `O_NOFOLLOW` + `fchmod` on Unix).
pub struct FileKeyProvider {
    path: PathBuf,
}

/// Argon2id + AES-256-GCM passphrase-protected local master key file provider (`.vault.enc`).
pub struct PassphraseKeyProvider {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
struct WrappedKeyBlob {
    version: u32,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

impl PassphraseKeyProvider {
    pub fn new(path: impl Into<PathBuf>, passphrase: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            passphrase: Zeroizing::new(passphrase.into()),
        }
    }

    fn derive_wrapping_cipher(&self, salt: &[u8; 16]) -> Result<Aes256Gcm> {
        if self.passphrase.trim().is_empty() {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "本地主密钥保护口令不能为空",
                    "The master key passphrase must not be empty",
                )
                .to_string(),
            ));
        }
        let params = Params::new(
            BACKUP_V2_M_COST_KIB,
            BACKUP_V2_T_COST,
            BACKUP_V2_P_COST,
            Some(KEY_LEN),
        )
        .map_err(|e| {
            IrError::Vault(crate::trf!(
                "Argon2id 参数无效: {e}",
                "Invalid Argon2id parameters: {e}"
            ))
        })?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut *derived)
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "Argon2id 密钥派生失败: {e}",
                    "Argon2id key derivation failed: {e}"
                ))
            })?;
        Ok(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*derived)))
    }

    fn read_existing_wrapped_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&self.path).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取加密主密钥文件失败: {e}",
                "Failed to read the encrypted master key file: {e}"
            ))
        })?;
        let meta = file.metadata().map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取加密主密钥元数据失败: {e}",
                "Failed to read encrypted master key metadata: {e}"
            ))
        })?;
        if !meta.is_file() {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "加密主密钥路径不是常规文件",
                    "The encrypted master key path is not a regular file",
                )
                .to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        IrError::Vault(crate::trf!(
                            "收紧加密主密钥权限失败: {e}",
                            "Failed to restrict encrypted master key permissions: {e}"
                        ))
                    })?;
            }
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取加密主密钥内容失败: {e}",
                "Failed to read the encrypted master key: {e}"
            ))
        })?;
        let wrapped: WrappedKeyBlob = serde_json::from_str(&raw).map_err(|e| {
            IrError::Vault(crate::trf!(
                "加密主密钥格式损坏: {e}",
                "The encrypted master key is corrupt: {e}"
            ))
        })?;
        if wrapped.version != 1 {
            return Err(IrError::Vault(crate::trf!(
                "不支持的加密主密钥版本: v{}",
                "Unsupported encrypted master key version: v{}",
                wrapped.version
            )));
        }
        let salt_vec = hex::decode(&wrapped.salt_hex).map_err(|e| {
            IrError::Vault(crate::trf!(
                "加密主密钥盐值无效: {e}",
                "Invalid encrypted master key salt: {e}"
            ))
        })?;
        let salt: [u8; 16] = salt_vec.try_into().map_err(|_| {
            IrError::Vault(
                crate::i18n::tr(
                    "加密主密钥盐值长度错误",
                    "Wrong encrypted master key salt length",
                )
                .to_string(),
            )
        })?;
        let nonce_vec = hex::decode(&wrapped.nonce_hex).map_err(|e| {
            IrError::Vault(crate::trf!(
                "加密主密钥 Nonce 无效: {e}",
                "Invalid encrypted master key nonce: {e}"
            ))
        })?;
        if nonce_vec.len() != NONCE_LEN {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "加密主密钥 Nonce 长度错误",
                    "Wrong encrypted master key nonce length",
                )
                .to_string(),
            ));
        }
        if wrapped.ciphertext_hex.len() > 1024 {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "加密主密钥密文长度异常",
                    "Unexpected encrypted master key ciphertext length",
                )
                .to_string(),
            ));
        }
        let ciphertext = hex::decode(&wrapped.ciphertext_hex).map_err(|e| {
            IrError::Vault(crate::trf!(
                "加密主密钥密文无效: {e}",
                "Invalid encrypted master key ciphertext: {e}"
            ))
        })?;

        let cipher = self.derive_wrapping_cipher(&salt)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_vec),
                    Payload {
                        msg: &ciphertext,
                        aad: b"coreflow-vault-wrapped-mek-v1",
                    },
                )
                .map_err(|_| {
                    IrError::Vault(
                        crate::i18n::tr(
                            "加密主密钥口令错误或文件被篡改",
                            "Wrong master key passphrase or the file was tampered with",
                        )
                        .to_string(),
                    )
                })?,
        );
        if plain.len() != KEY_LEN {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "解密出的主密钥长度异常",
                    "The decrypted master key has an unexpected length",
                )
                .to_string(),
            ));
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&plain);
        Ok(key)
    }
}

impl MasterKeyProvider for PassphraseKeyProvider {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if self.path.symlink_metadata().is_ok() {
            return self.read_existing_wrapped_key();
        }
        if self.passphrase.chars().count() < MIN_BACKUP_PASSWORD_CHARS {
            return Err(IrError::Vault(crate::trf!(
                "本地主密钥保护口令至少需要 {} 个字符",
                "The master key passphrase needs at least {} characters",
                MIN_BACKUP_PASSWORD_CHARS
            )));
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                IrError::Vault(crate::trf!(
                    "创建密钥目录失败: {e}",
                    "Failed to create the key directory: {e}"
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut *key);
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let cipher = self.derive_wrapping_cipher(&salt)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &*key,
                    aad: b"coreflow-vault-wrapped-mek-v1",
                },
            )
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "封装主密钥失败: {e}",
                    "Failed to wrap the master key: {e}"
                ))
            })?;
        let wrapped = WrappedKeyBlob {
            version: 1,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
        };
        let encoded =
            serde_json::to_vec(&wrapped).map_err(|e| IrError::Serialization(e.to_string()))?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&self.path) {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            IrError::Vault(crate::trf!(
                                "设置加密主密钥 0600 权限失败: {e}",
                                "Failed to set 0600 permissions on the encrypted master key: {e}"
                            ))
                        })?;
                }
                file.write_all(&encoded)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| {
                        IrError::Vault(crate::trf!(
                            "写入加密主密钥文件失败: {e}",
                            "Failed to write the encrypted master key file: {e}"
                        ))
                    })?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                self.read_existing_wrapped_key()
            }
            Err(e) => Err(IrError::Vault(crate::trf!(
                "创建加密主密钥文件失败: {e}",
                "Failed to create the encrypted master key file: {e}"
            ))),
        }
    }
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
impl LinuxSecretServiceProvider {
    fn secret_tool_bin() -> &'static str {
        if Path::new("/usr/bin/secret-tool").exists() {
            "/usr/bin/secret-tool"
        } else {
            "secret-tool"
        }
    }

    pub fn load_existing_key(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>> {
        use std::process::Command;

        let lookup = Command::new(Self::secret_tool_bin())
            .args(["lookup", "service", &self.service, "account", &self.account])
            .output()
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "secret-tool 不可用: {e}",
                    "secret-tool is not available: {e}"
                ))
            })?;

        if lookup.status.success() {
            let stdout_buf = Zeroizing::new(lookup.stdout);
            let hex_str = Zeroizing::new(String::from_utf8_lossy(&stdout_buf).trim().to_string());
            let decoded = Zeroizing::new(hex::decode(hex_str.as_str()).map_err(|_| {
                IrError::Vault(
                    crate::i18n::tr(
                        "Linux Secret Service 中主密钥格式损坏",
                        "The master key in the Linux Secret Service is corrupt",
                    )
                    .to_string(),
                )
            })?);
            if decoded.len() != KEY_LEN {
                return Err(IrError::Vault(
                    crate::i18n::tr(
                        "Linux Secret Service 中主密钥长度异常",
                        "The master key in the Linux Secret Service has an unexpected length",
                    )
                    .to_string(),
                ));
            }
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&decoded);
            return Ok(Some(key));
        }

        // Only report `None` when secret-tool cleanly reports "not found" (exit 1 with empty stderr).
        let stderr = String::from_utf8_lossy(&lookup.stderr);
        if lookup.status.code() == Some(1) && stderr.trim().is_empty() {
            return Ok(None);
        }

        Err(IrError::Vault(crate::trf!(
            "Linux Secret Service 不可用或已锁定 (exit={}): {}",
            "The Linux Secret Service is unavailable or locked (exit={}): {}",
            lookup.status,
            stderr.trim()
        )))
    }

    pub fn store_key(&self, key: &[u8; KEY_LEN]) -> Result<()> {
        use std::process::{Command, Stdio};

        let hex_key = Zeroizing::new(hex::encode(key));
        let mut child = Command::new(Self::secret_tool_bin())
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
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "调用 secret-tool 存储失败: {e}",
                    "secret-tool store failed: {e}"
                ))
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(hex_key.as_bytes()).map_err(|e| {
                IrError::Vault(crate::trf!(
                    "写入 secret-tool stdin 失败: {e}",
                    "Failed to write to secret-tool stdin: {e}"
                ))
            })?;
        }
        let status = child.wait().map_err(|e| {
            IrError::Vault(crate::trf!(
                "等待 secret-tool 失败: {e}",
                "Waiting for secret-tool failed: {e}"
            ))
        })?;
        if !status.success() {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "Linux Secret Service 拒绝存储密钥",
                    "The Linux Secret Service refused to store the key",
                )
                .to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl MasterKeyProvider for LinuxSecretServiceProvider {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(existing) = self.load_existing_key()? {
            return Ok(existing);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);
        self.store_key(&key)?;
        Ok(key)
    }
}

/// Native Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) per-user encrypted master key provider.
/// Zero PowerShell invocations, zero command-line secret exposure, never overwrites existing DPAPI blobs on error,
/// and non-recursive on symlink / `AlreadyExists` races.
#[cfg(target_os = "windows")]
pub struct WindowsDpapiProvider {
    path: PathBuf,
}

#[cfg(target_os = "windows")]
impl WindowsDpapiProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load_existing_key(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>> {
        if self.path.symlink_metadata().is_err() {
            return Ok(None);
        }
        self.read_existing_dpapi_key().map(Some)
    }

    fn read_existing_dpapi_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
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

        let meta = fs::symlink_metadata(&self.path).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取 DPAPI 密钥文件元数据失败: {e}",
                "Failed to read DPAPI key file metadata: {e}"
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(IrError::Vault(
                crate::i18n::tr("Windows DPAPI 主密钥路径不是常规文件（拒绝跟随符号链接）", "The Windows DPAPI master key path is not a regular file (refusing to follow symlinks)").to_string(),
            ));
        }

        let b64_cipher = fs::read_to_string(&self.path).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取 DPAPI 密文失败: {e}",
                "Failed to read the DPAPI ciphertext: {e}"
            ))
        })?;
        let mut cipher = base64::engine::general_purpose::STANDARD
            .decode(b64_cipher.trim())
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "DPAPI 密文 Base64 损坏: {e}",
                    "The DPAPI ciphertext Base64 is corrupt: {e}"
                ))
            })?;
        if cipher.is_empty() {
            return Err(IrError::Vault(
                crate::i18n::tr("DPAPI 密文为空", "The DPAPI ciphertext is empty").to_string(),
            ));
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
                crate::i18n::tr("Windows DPAPI 解密主密钥失败（拒绝覆盖已有密钥文件）", "Windows DPAPI could not decrypt the master key (refusing to overwrite the existing key file)").to_string(),
            ));
        }
        let plain_slice =
            unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
        let res = if plain_slice.len() == KEY_LEN {
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(plain_slice);
            Ok(key)
        } else {
            Err(IrError::Vault(
                crate::i18n::tr(
                    "Windows DPAPI 解密出的主密钥长度异常",
                    "The master key decrypted by Windows DPAPI has an unexpected length",
                )
                .to_string(),
            ))
        };
        plain_slice.zeroize();
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }
        res
    }

    pub fn store_key(&self, key: &[u8; KEY_LEN]) -> Result<()> {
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
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        }

        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                IrError::Vault(crate::trf!(
                    "创建 DPAPI 密钥目录失败: {e}",
                    "Failed to create the DPAPI key directory: {e}"
                ))
            })?;
        }
        let mut key_copy = Zeroizing::new(*key);
        let in_blob = DataBlob {
            cb_data: KEY_LEN as u32,
            pb_data: key_copy.as_mut_ptr(),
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
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "Windows DPAPI 保护主密钥失败",
                    "Windows DPAPI failed to protect the master key",
                )
                .to_string(),
            ));
        }
        let enc_slice =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
        let encoded = base64::engine::general_purpose::STANDARD.encode(enc_slice);
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.path)
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "创建 DPAPI 密钥文件失败: {e}",
                    "Failed to create the DPAPI key file: {e}"
                ))
            })?;
        f.write_all(encoded.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "保存 DPAPI 密钥文件失败: {e}",
                    "Failed to save the DPAPI key file: {e}"
                ))
            })?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
impl MasterKeyProvider for WindowsDpapiProvider {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if self.path.symlink_metadata().is_ok() {
            return self.read_existing_dpapi_key();
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *key);
        match self.store_key(&key) {
            Ok(()) => Ok(key),
            Err(_) if self.path.symlink_metadata().is_ok() => self.read_existing_dpapi_key(),
            Err(e) => Err(e),
        }
    }
}

impl FileKeyProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read_existing_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&self.path).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取密钥文件失败: {e}",
                "Failed to read the key file: {e}"
            ))
        })?;

        let meta = file.metadata().map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取密钥文件元数据失败: {e}",
                "Failed to read key file metadata: {e}"
            ))
        })?;
        if !meta.is_file() {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "本地主密钥路径不是常规文件",
                    "The local master key path is not a regular file",
                )
                .to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                // Use fd-backed `fchmod` (`File::set_permissions`) rather than path-based `chmod` to eliminate TOCTOU.
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        IrError::Vault(crate::trf!(
                            "收紧本地主密钥文件权限失败: {e}",
                            "Failed to restrict local master key file permissions: {e}"
                        ))
                    })?;
            }
        }

        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN));
        file.read_to_end(&mut bytes).map_err(|e| {
            IrError::Vault(crate::trf!(
                "读取密钥文件内容失败: {e}",
                "Failed to read the key file content: {e}"
            ))
        })?;
        if bytes.len() != KEY_LEN {
            return Err(IrError::Vault(
                crate::i18n::tr("本地主密钥文件损坏", "The local master key file is corrupt")
                    .to_string(),
            ));
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&bytes);
        Ok(key)
    }
}

impl MasterKeyProvider for FileKeyProvider {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        if self.path.symlink_metadata().is_ok() {
            return self.read_existing_key();
        }

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                IrError::Vault(crate::trf!(
                    "创建密钥目录失败: {e}",
                    "Failed to create the key directory: {e}"
                ))
            })?;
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            IrError::Vault(crate::trf!(
                                "设置密钥文件 0600 权限失败: {e}",
                                "Failed to set 0600 permissions on the key file: {e}"
                            ))
                        })?;
                }
                file.write_all(&*key)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| {
                        IrError::Vault(crate::trf!(
                            "写入密钥文件失败: {e}",
                            "Failed to write the key file: {e}"
                        ))
                    })?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.read_existing_key(),
            Err(e) => Err(IrError::Vault(crate::trf!(
                "创建密钥文件失败: {e}",
                "Failed to create the key file: {e}"
            ))),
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
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        Ok(Zeroizing::new(self.key))
    }
}

/// Envelope encryption engine backed by pre-expanded AES-256-GCM + AAD.
pub struct SecretVault {
    cipher: Aes256Gcm,
}

impl SecretVault {
    fn from_raw_key(key: &[u8; KEY_LEN]) -> Self {
        Self {
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)),
        }
    }

    pub fn from_provider(provider: &dyn MasterKeyProvider) -> Result<Self> {
        let key = provider.load_or_create_key()?;
        Ok(Self::from_raw_key(&key))
    }

    /// Opens or initializes an Argon2id passphrase-wrapped local vault key (`data_dir/.vault.enc`).
    pub fn open_with_passphrase(data_dir: &Path, passphrase: &str) -> Result<Self> {
        let provider = PassphraseKeyProvider::new(data_dir.join(".vault.enc"), passphrase);
        Self::from_provider(&provider)
    }

    /// Initializes the platform key provider (macOS Keychain / Windows DPAPI / Linux Secret Service).
    /// - Always consults the OS keystore FIRST so a pre-planted `.vault.key` cannot hijack an existing keystore key.
    /// - Never silently writes an unencrypted `.vault.key` when the OS keystore is locked, denied, or unavailable
    ///   (unless `COREFLOW_VAULT_PASSPHRASE` is set for Argon2id `.vault.enc` or `COREFLOW_ALLOW_INSECURE_FILE_VAULT=1` is explicitly opted in).
    pub fn open_default(data_dir: &Path) -> Result<Self> {
        let wrapped_key_path = data_dir.join(".vault.enc");
        if wrapped_key_path.symlink_metadata().is_ok() {
            let pass = std::env::var("COREFLOW_VAULT_PASSPHRASE").unwrap_or_default();
            if pass.trim().is_empty() {
                return Err(IrError::Vault(
                    crate::i18n::tr("检测到 Argon2id 加密主密钥文件 (.vault.enc)，请提供口令 (COREFLOW_VAULT_PASSPHRASE)", "An Argon2id-encrypted master key file (.vault.enc) exists; provide the passphrase (COREFLOW_VAULT_PASSPHRASE)").to_string(),
                ));
            }
            return Self::open_with_passphrase(data_dir, &pass);
        }

        let fallback_key_path = data_dir.join(".vault.key");
        let existing_db = data_dir.join("coreflow.db").symlink_metadata().is_ok();
        let legacy_file_exists = fallback_key_path.symlink_metadata().is_ok();

        #[cfg(target_os = "macos")]
        {
            let keychain = MacKeychainProvider::default();
            match keychain.load_existing_key() {
                Ok(Some(key)) => Ok(Self::from_raw_key(&key)),
                Ok(None) => {
                    if existing_db && legacy_file_exists {
                        let legacy =
                            FileKeyProvider::new(&fallback_key_path).load_or_create_key()?;
                        let _ = keychain.store_key(&legacy);
                        Ok(Self::from_raw_key(&legacy))
                    } else {
                        let key = keychain.load_or_create_key()?;
                        Ok(Self::from_raw_key(&key))
                    }
                }
                Err(err) => Self::handle_keystore_unavailable(data_dir, existing_db, err),
            }
        }

        #[cfg(target_os = "windows")]
        {
            let dpapi = WindowsDpapiProvider::new(data_dir.join(".vault.dpapi"));
            match dpapi.load_existing_key() {
                Ok(Some(key)) => Ok(Self::from_raw_key(&key)),
                Ok(None) => {
                    if existing_db && legacy_file_exists {
                        let legacy =
                            FileKeyProvider::new(&fallback_key_path).load_or_create_key()?;
                        let _ = dpapi.store_key(&legacy);
                        Ok(Self::from_raw_key(&legacy))
                    } else {
                        let key = dpapi.load_or_create_key()?;
                        Ok(Self::from_raw_key(&key))
                    }
                }
                Err(err) => Self::handle_keystore_unavailable(data_dir, existing_db, err),
            }
        }

        #[cfg(target_os = "linux")]
        {
            let secret_svc = LinuxSecretServiceProvider::default();
            match secret_svc.load_existing_key() {
                Ok(Some(key)) => Ok(Self::from_raw_key(&key)),
                Ok(None) => {
                    if existing_db && legacy_file_exists {
                        let legacy =
                            FileKeyProvider::new(&fallback_key_path).load_or_create_key()?;
                        let _ = secret_svc.store_key(&legacy);
                        Ok(Self::from_raw_key(&legacy))
                    } else {
                        let key = secret_svc.load_or_create_key()?;
                        Ok(Self::from_raw_key(&key))
                    }
                }
                Err(err) => Self::handle_keystore_unavailable(data_dir, existing_db, err),
            }
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Self::handle_keystore_unavailable(
                data_dir,
                existing_db,
                IrError::Vault(
                    crate::i18n::tr(
                        "当前操作系统未内置系统密钥库后端",
                        "This operating system has no built-in key store backend",
                    )
                    .to_string(),
                ),
            )
        }
    }

    fn handle_keystore_unavailable(
        data_dir: &Path,
        existing_db: bool,
        err: IrError,
    ) -> Result<Self> {
        if let Ok(pass) = std::env::var("COREFLOW_VAULT_PASSPHRASE")
            && !pass.trim().is_empty()
        {
            if existing_db && data_dir.join(".vault.enc").symlink_metadata().is_err() {
                return Err(IrError::Vault(crate::trf!(
                    "检测到已有加密数据库，但系统密钥库不可用，已拒绝生成新密钥覆盖数据: {err}",
                    "An encrypted database exists but the system key store is unavailable; refusing to generate a new key that would orphan the data: {err}"
                )));
            }
            return Self::open_with_passphrase(data_dir, &pass);
        }

        let fallback_key_path = data_dir.join(".vault.key");
        let allow_insecure_file = std::env::var("COREFLOW_ALLOW_INSECURE_FILE_VAULT")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
            .unwrap_or(false);

        if allow_insecure_file {
            if existing_db && fallback_key_path.symlink_metadata().is_err() {
                return Err(IrError::Vault(crate::trf!(
                    "检测到已有加密数据库且无 .vault.key，已拒绝生成新密钥以防止数据损坏: {err}",
                    "An encrypted database exists without .vault.key; refusing to generate a new key to avoid data loss: {err}"
                )));
            }
            tracing::warn!(
                "COREFLOW_ALLOW_INSECURE_FILE_VAULT enabled while platform keystore failed ({err}); using 0600 .vault.key"
            );
            let fallback = FileKeyProvider::new(fallback_key_path);
            return Self::from_provider(&fallback);
        }

        Err(IrError::Vault(crate::trf!(
            "系统安全密钥库不可用，已拒绝静默明文落盘主密钥（请解锁系统钥匙串，或配置 COREFLOW_VAULT_PASSPHRASE 启用 Argon2id 加密密钥库）: {err}",
            "The system key store is unavailable; refusing to silently store the master key in plaintext (unlock the system keychain, or set COREFLOW_VAULT_PASSPHRASE for an Argon2id-encrypted key store): {err}"
        )))
    }

    pub fn encrypt_bytes(&self, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "AES-256-GCM 加密失败: {e}",
                    "AES-256-GCM encryption failed: {e}"
                ))
            })?;

        let mut out = Vec::with_capacity(MAGIC_HEADER.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC_HEADER);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt_bytes(&self, aad: &str, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < MAGIC_HEADER.len() + NONCE_LEN + 16 || &blob[..4] != MAGIC_HEADER {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "密文头无效或密文已损坏",
                    "Invalid ciphertext header or corrupt ciphertext",
                )
                .to_string(),
            ));
        }
        let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
        let ciphertext = &blob[4 + NONCE_LEN..];
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                IrError::Vault(
                    crate::i18n::tr(
                        "AES-256-GCM 解密校验失败（密钥不匹配或数据被篡改）",
                        "AES-256-GCM authentication failed (wrong key or tampered data)",
                    )
                    .to_string(),
                )
            })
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
        if password.chars().count() < MIN_BACKUP_PASSWORD_CHARS {
            return Err(IrError::Vault(crate::trf!(
                "备份加密密码长度至少 {MIN_BACKUP_PASSWORD_CHARS} 个字符",
                "The backup password needs at least {MIN_BACKUP_PASSWORD_CHARS} characters"
            )));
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
        .map_err(|e| {
            IrError::Vault(crate::trf!(
                "Argon2id 参数无效: {e}",
                "Invalid Argon2id parameters: {e}"
            ))
        })?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived)
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "Argon2id 密钥派生失败: {e}",
                    "Argon2id key derivation failed: {e}"
                ))
            })?;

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
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "备份加密失败: {e}",
                    "Backup encryption failed: {e}"
                ))
            })?;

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
        if self.ciphertext_hex.len() > MAX_BACKUP_CIPHERTEXT_HEX_LEN {
            return Err(IrError::Vault(
                crate::i18n::tr(
                    "备份文件密文体积超出安全上限 (32 MiB)",
                    "The backup ciphertext exceeds the safety limit (32 MiB)",
                )
                .to_string(),
            ));
        }
        let salt = hex::decode(&self.salt_hex).map_err(|e| {
            IrError::Vault(crate::trf!("备份盐值无效: {e}", "Invalid backup salt: {e}"))
        })?;
        if salt.len() != 16 {
            return Err(IrError::Vault(
                crate::i18n::tr("备份盐值长度错误", "Wrong backup salt length").to_string(),
            ));
        }
        let nonce_bytes = hex::decode(&self.nonce_hex).map_err(|e| {
            IrError::Vault(crate::trf!(
                "备份 Nonce 无效: {e}",
                "Invalid backup nonce: {e}"
            ))
        })?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(IrError::Vault(
                crate::i18n::tr("备份 Nonce 长度错误", "Wrong backup nonce length").to_string(),
            ));
        }
        let ciphertext = hex::decode(&self.ciphertext_hex).map_err(|e| {
            IrError::Vault(crate::trf!(
                "备份密文无效: {e}",
                "Invalid backup ciphertext: {e}"
            ))
        })?;

        let (argon2, aad): (Argon2<'static>, String) = match self.version {
            1 => (Argon2::default(), "coreflow-backup-v1".to_string()),
            2 => {
                let m = self.kdf_m_cost_kib.unwrap_or(BACKUP_V2_M_COST_KIB);
                let t = self.kdf_t_cost.unwrap_or(BACKUP_V2_T_COST);
                let p = self.kdf_p_cost.unwrap_or(BACKUP_V2_P_COST);
                // Cap untrusted KDF memory/time parameters to prevent remote backup DoS (max 512 MiB, t<=10, p<=8)
                if !(8_192..=524_288).contains(&m)
                    || !(1..=10).contains(&t)
                    || !(1..=8).contains(&p)
                {
                    return Err(IrError::Vault(
                        crate::i18n::tr(
                            "备份 KDF 参数超出安全范围",
                            "Backup KDF parameters are out of the safe range",
                        )
                        .to_string(),
                    ));
                }
                let params = Params::new(m, t, p, Some(KEY_LEN)).map_err(|e| {
                    IrError::Vault(crate::trf!(
                        "备份 Argon2id 参数无效: {e}",
                        "Invalid backup Argon2id parameters: {e}"
                    ))
                })?;
                (
                    Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
                    format!("coreflow-backup-v2:m={m}:t={t}:p={p}"),
                )
            }
            other => {
                return Err(IrError::Vault(crate::trf!(
                    "不支持的备份文件格式版本: v{other}",
                    "Unsupported backup format version: v{other}"
                )));
            }
        };

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived)
            .map_err(|e| {
                IrError::Vault(crate::trf!(
                    "Argon2id 密钥派生失败: {e}",
                    "Argon2id key derivation failed: {e}"
                ))
            })?;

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
                .map_err(|_| {
                    IrError::Vault(
                        crate::i18n::tr(
                            "备份密码错误或文件已损坏",
                            "Wrong backup password or corrupt file",
                        )
                        .to_string(),
                    )
                })?,
        );

        serde_json::from_slice(&plaintext).map_err(|e| IrError::Serialization(e.to_string()))
    }
}
