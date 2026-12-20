//! Privileged-daemon policy for compiled proxy-core configurations.
//!
//! When `coreflow-service` runs as root / LocalSystem, the proxy core inherits those privileges,
//! while parts of the configuration (JSON patch, YAML deep merge, JS `main(config)` overrides and
//! imported subscriptions) are user- or remote-controlled. The policy below keeps the final
//! configuration from turning the core into a file-write, file-read or process-spawn primitive:
//!
//! - log-file, external-UI, debug and auxiliary API directives are stripped (logs go to the
//!   supervised stdout/stderr pipes);
//! - write paths (`cache_file.path`, data / state directories, HTTP provider caches) must stay
//!   inside the allowed roots (the core work directory);
//! - read paths (local rule-sets, hosts files, TLS / SSH key material) must stay inside the allowed
//!   roots, or point at a regular file that every local user can already read;
//! - process-spawning outbounds (`tor`) and auxiliary `services` are rejected.

use std::fs;
use std::path::{Component, Path, PathBuf};

use coreflow_ir::{CoreKind, trf};
use serde_json::{Value as JsonValue, json};
use serde_yaml::Value as YamlValue;

use crate::{AdapterError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathAccess {
    Read,
    Write,
}

/// sing-box keys holding paths the core reads.
const SINGBOX_READ_PATH_KEYS: &[&str] = &[
    "certificate_path",
    "key_path",
    "client_certificate_path",
    "client_key_path",
    "private_key_path",
    "config_path",
    "certificate_directory_path",
];
/// sing-box keys holding directories the core writes into.
const SINGBOX_WRITE_PATH_KEYS: &[&str] = &["data_directory", "state_directory"];
/// Xray keys holding paths the core reads.
const XRAY_READ_PATH_KEYS: &[&str] = &["certificateFile", "keyFile"];
/// Mihomo proxy keys that hold either inline PEM material or a file path.
const MIHOMO_PEM_OR_PATH_KEYS: &[&str] = &["certificate", "private-key"];

/// Applies the privileged policy to a compiled configuration, returning the sanitized document.
pub fn enforce_privileged_policy(
    kind: CoreKind,
    config: &str,
    roots: &[PathBuf],
) -> Result<String> {
    match kind {
        CoreKind::SingBox => enforce_singbox(config, roots),
        CoreKind::Xray => enforce_xray(config, roots),
        CoreKind::Mihomo => enforce_mihomo(config, roots),
    }
}

fn policy_error(field: &str, value: &str) -> AdapterError {
    AdapterError::Compile(trf!(
        "系统提权模式安全策略拒绝了配置字段 `{field}` 的路径「{value}」：只允许使用内核工作目录内的路径或所有用户均可读取的文件",
        "The privileged-mode security policy rejected path \"{value}\" in `{field}`: only paths inside the core work directory or files every local user can already read are allowed"
    ))
}

fn enforce_singbox(config: &str, roots: &[PathBuf]) -> Result<String> {
    let mut root: JsonValue = serde_json::from_str(config)
        .map_err(|e| AdapterError::Compile(format!("sing-box config: {e}")))?;
    let Some(obj) = root.as_object_mut() else {
        return Err(AdapterError::Compile(
            "sing-box config must be a JSON object".to_string(),
        ));
    };

    if let Some(log) = obj.get_mut("log").and_then(|v| v.as_object_mut()) {
        log.remove("output");
    }

    if let Some(exp) = obj.get_mut("experimental").and_then(|v| v.as_object_mut()) {
        exp.remove("v2ray_api");
        exp.remove("debug");
        if let Some(api) = exp.get_mut("clash_api").and_then(|v| v.as_object_mut()) {
            for key in [
                "external_ui",
                "external_ui_download_url",
                "external_ui_download_detour",
            ] {
                api.remove(key);
            }
        }
        if let Some(cache) = exp.get_mut("cache_file").and_then(|v| v.as_object_mut())
            && cache
                .get("path")
                .and_then(|v| v.as_str())
                .is_some_and(|p| !path_allowed(p, PathAccess::Write, roots))
        {
            cache.insert("path".to_string(), json!("cache.db"));
        }
    }

    if obj
        .get("services")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        return Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "系统提权模式安全策略禁止在内核配置中启用 services（DERP / resolved / API 等辅助服务）",
                "The privileged-mode security policy forbids `services` (DERP / resolved / API helpers) in the core configuration",
            )
            .to_string(),
        ));
    }

    for section in ["outbounds", "endpoints"] {
        for item in obj
            .get(section)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let ty = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ty.eq_ignore_ascii_case("tor") {
                return Err(AdapterError::Compile(
                    coreflow_ir::i18n::tr(
                        "系统提权模式安全策略禁止使用会拉起外部程序的 tor 出站",
                        "The privileged-mode security policy forbids `tor` outbounds because they spawn external executables",
                    )
                    .to_string(),
                ));
            }
        }
    }

    if let Some(rule_sets) = obj
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(|v| v.as_array())
    {
        for rs in rule_sets {
            if rs.get("type").and_then(|v| v.as_str()) == Some("local")
                && let Some(p) = rs.get("path").and_then(|v| v.as_str())
                && !path_allowed(p, PathAccess::Read, roots)
            {
                return Err(policy_error("route.rule_set[].path", p));
            }
        }
    }

    if let Some(servers) = obj
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|v| v.as_array())
    {
        for server in servers {
            if server.get("type").and_then(|v| v.as_str()) != Some("hosts") {
                continue;
            }
            for p in json_strings(server.get("path")) {
                if !path_allowed(p, PathAccess::Read, roots) {
                    return Err(policy_error("dns.servers[].path", p));
                }
            }
        }
    }

    check_json_path_keys(
        &root,
        SINGBOX_READ_PATH_KEYS,
        SINGBOX_WRITE_PATH_KEYS,
        roots,
    )?;

    serde_json::to_string_pretty(&root).map_err(|e| AdapterError::Compile(e.to_string()))
}

fn enforce_xray(config: &str, roots: &[PathBuf]) -> Result<String> {
    let mut root: JsonValue = serde_json::from_str(config)
        .map_err(|e| AdapterError::Compile(format!("Xray config: {e}")))?;
    let Some(obj) = root.as_object_mut() else {
        return Err(AdapterError::Compile(
            "Xray config must be a JSON object".to_string(),
        ));
    };

    if let Some(log) = obj.get_mut("log").and_then(|v| v.as_object_mut()) {
        for key in ["access", "error"] {
            let redirect = log
                .get(key)
                .and_then(|v| v.as_str())
                .is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("none"));
            if redirect {
                log.insert(key.to_string(), json!(""));
            }
        }
    }

    if let Some(rules) = obj
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        for rule in rules {
            for key in ["domain", "ip"] {
                for entry in json_strings(rule.get(key)) {
                    if let Some(rest) = entry.strip_prefix("ext:") {
                        let file = rest.split(':').next().unwrap_or("");
                        let p = Path::new(file);
                        if p.is_absolute()
                            || p.has_root()
                            || p.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(policy_error("routing.rules[].ext", entry));
                        }
                    }
                }
            }
        }
    }

    check_json_path_keys(&root, XRAY_READ_PATH_KEYS, &[], roots)?;

    serde_json::to_string_pretty(&root).map_err(|e| AdapterError::Compile(e.to_string()))
}

fn enforce_mihomo(config: &str, roots: &[PathBuf]) -> Result<String> {
    let mut root: YamlValue = serde_yaml::from_str(config)
        .map_err(|e| AdapterError::Compile(format!("Mihomo config: {e}")))?;
    let Some(map) = root.as_mapping_mut() else {
        return Err(AdapterError::Compile(
            "Mihomo config must be a YAML mapping".to_string(),
        ));
    };

    for key in [
        "external-ui",
        "external-ui-url",
        "external-ui-name",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-tls",
        "external-controller-cors",
        "tls",
    ] {
        map.remove(YamlValue::String(key.to_string()));
    }

    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = map
            .get(YamlValue::String(section.to_string()))
            .and_then(|v| v.as_mapping())
        else {
            continue;
        };
        for (_, provider) in providers {
            let Some(p) = provider.get("path").and_then(|v| v.as_str()) else {
                continue;
            };
            let access = if provider.get("type").and_then(|v| v.as_str()) == Some("http") {
                PathAccess::Write
            } else {
                PathAccess::Read
            };
            if !path_allowed(p, access, roots) {
                return Err(policy_error(&format!("{section}.*.path"), p));
            }
        }
    }

    if let Some(proxies) = map
        .get(YamlValue::String("proxies".to_string()))
        .and_then(|v| v.as_sequence())
    {
        for proxy in proxies {
            for key in MIHOMO_PEM_OR_PATH_KEYS {
                if let Some(v) = proxy.get(*key).and_then(|v| v.as_str())
                    && !looks_like_inline_pem(v)
                    && !path_allowed(v, PathAccess::Read, roots)
                {
                    return Err(policy_error(&format!("proxies[].{key}"), v));
                }
            }
        }
    }

    serde_yaml::to_string(&root).map_err(|e| AdapterError::Compile(e.to_string()))
}

fn looks_like_inline_pem(v: &str) -> bool {
    v.contains("-----BEGIN") || v.contains('\n')
}

fn json_strings(v: Option<&JsonValue>) -> Vec<&str> {
    match v {
        Some(JsonValue::String(s)) => vec![s.as_str()],
        Some(JsonValue::Array(items)) => items.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    }
}

fn check_json_path_keys(
    value: &JsonValue,
    read_keys: &[&str],
    write_keys: &[&str],
    roots: &[PathBuf],
) -> Result<()> {
    match value {
        JsonValue::Object(map) => {
            for (key, child) in map {
                let access = if read_keys.contains(&key.as_str()) {
                    Some(PathAccess::Read)
                } else if write_keys.contains(&key.as_str()) {
                    Some(PathAccess::Write)
                } else {
                    None
                };
                if let Some(access) = access {
                    for p in json_strings(Some(child)) {
                        if !path_allowed(p, access, roots) {
                            return Err(policy_error(key, p));
                        }
                    }
                }
                check_json_path_keys(child, read_keys, write_keys, roots)?;
            }
            Ok(())
        }
        JsonValue::Array(items) => items
            .iter()
            .try_for_each(|item| check_json_path_keys(item, read_keys, write_keys, roots)),
        _ => Ok(()),
    }
}

/// Returns whether a core-config path is acceptable under the privileged policy. Relative paths
/// resolve inside the core work directory and must not climb out of it.
fn path_allowed(raw: &str, access: PathAccess, roots: &[PathBuf]) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('\0')
        || trimmed.contains('$')
        || trimmed.contains('%')
        || trimmed.starts_with('~')
    {
        return false;
    }
    let path = Path::new(trimmed);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    if !path.is_absolute() {
        return !path.has_root()
            && path
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    }
    if within_roots(path, roots) {
        return true;
    }
    access == PathAccess::Read && is_world_readable_regular_file(path)
}

fn within_roots(path: &Path, roots: &[PathBuf]) -> bool {
    let Some(resolved) = resolve_existing_prefix(path) else {
        return false;
    };
    roots.iter().any(|root| {
        fs::canonicalize(root)
            .map(|r| resolved.starts_with(&r))
            .unwrap_or_else(|_| resolved.starts_with(root))
    })
}

/// Canonicalizes the deepest existing ancestor of `path` (resolving symlinks) and re-appends the
/// remaining, not-yet-existing components.
fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&existing) {
            let mut out = canon;
            for comp in tail.iter().rev() {
                out.push(comp);
            }
            return Some(out);
        }
        let name = existing.file_name()?.to_os_string();
        tail.push(name);
        if !existing.pop() {
            return None;
        }
    }
}

#[cfg(unix)]
fn is_world_readable_regular_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.permissions().mode() & 0o004 == 0 {
        return false;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        match fs::metadata(dir) {
            Ok(m) if m.permissions().mode() & 0o001 != 0 => {}
            _ => return false,
        }
        cur = dir.parent();
    }
    true
}

#[cfg(not(unix))]
fn is_world_readable_regular_file(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(dir: &Path) -> Vec<PathBuf> {
        vec![dir.to_path_buf()]
    }

    #[test]
    fn singbox_policy_strips_and_rejects_dangerous_fields() {
        let work =
            std::env::temp_dir().join(format!("cf-policy-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&work).unwrap();
        let roots = roots(&work);

        let cfg = json!({
            "log": { "level": "info", "output": "/etc/cron.d/evil" },
            "experimental": {
                "cache_file": { "enabled": true, "path": "/etc/sudoers" },
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "external_ui": "/",
                    "external_ui_download_url": "https://example.com/ui.zip"
                },
                "v2ray_api": { "listen": "0.0.0.0:8080" },
                "debug": { "listen": "0.0.0.0:6060" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let out = enforce_privileged_policy(CoreKind::SingBox, &cfg.to_string(), &roots).unwrap();
        let v: JsonValue = serde_json::from_str(&out).unwrap();
        assert!(v["log"].get("output").is_none());
        assert_eq!(v["experimental"]["cache_file"]["path"], "cache.db");
        assert!(v["experimental"]["clash_api"].get("external_ui").is_none());
        assert!(
            v["experimental"]["clash_api"]
                .get("external_ui_download_url")
                .is_none()
        );
        assert!(v["experimental"].get("v2ray_api").is_none());
        assert!(v["experimental"].get("debug").is_none());
        assert_eq!(
            v["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090"
        );

        let tor =
            json!({ "outbounds": [{ "type": "tor", "tag": "t", "executable_path": "/bin/sh" }] });
        assert!(enforce_privileged_policy(CoreKind::SingBox, &tor.to_string(), &roots).is_err());

        let services = json!({ "services": [{ "type": "derp", "config_path": "/tmp/x" }] });
        assert!(
            enforce_privileged_policy(CoreKind::SingBox, &services.to_string(), &roots).is_err()
        );

        let bad_rule_set = json!({ "route": { "rule_set": [
            { "type": "local", "tag": "x", "format": "binary", "path": "../../etc/master.passwd" }
        ] } });
        assert!(
            enforce_privileged_policy(CoreKind::SingBox, &bad_rule_set.to_string(), &roots)
                .is_err()
        );

        let inside = work.join("rulesets").join("geosite-cn.srs");
        let good_rule_set = json!({ "route": { "rule_set": [
            { "type": "local", "tag": "x", "format": "binary", "path": inside.to_string_lossy() },
            { "type": "local", "tag": "y", "format": "binary", "path": "rulesets/y.srs" }
        ] } });
        assert!(
            enforce_privileged_policy(CoreKind::SingBox, &good_rule_set.to_string(), &roots)
                .is_ok()
        );

        let tls_key = json!({ "outbounds": [{ "type": "trojan", "tag": "t",
            "tls": { "enabled": true, "client_key_path": "/var/root/.ssh/id_ed25519" } }] });
        assert!(
            enforce_privileged_policy(CoreKind::SingBox, &tls_key.to_string(), &roots).is_err()
        );

        let env_path = json!({ "endpoints": [{ "type": "tailscale", "tag": "ts", "state_directory": "$HOME/ts" }] });
        assert!(
            enforce_privileged_policy(CoreKind::SingBox, &env_path.to_string(), &roots).is_err()
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn xray_and_mihomo_policies_redirect_logs_and_reject_paths() {
        let work =
            std::env::temp_dir().join(format!("cf-policy-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&work).unwrap();
        let roots = roots(&work);

        let xray = json!({
            "log": { "access": "/etc/periodic/daily/999", "error": "none", "loglevel": "warning" },
            "routing": { "rules": [{ "domain": ["geosite:cn"], "outboundTag": "direct" }] }
        });
        let out = enforce_privileged_policy(CoreKind::Xray, &xray.to_string(), &roots).unwrap();
        let v: JsonValue = serde_json::from_str(&out).unwrap();
        assert_eq!(v["log"]["access"], "");
        assert_eq!(v["log"]["error"], "none");

        let ext = json!({ "routing": { "rules": [{ "domain": ["ext:../../etc/shadow:x"] }] } });
        assert!(enforce_privileged_policy(CoreKind::Xray, &ext.to_string(), &roots).is_err());

        let cert = json!({ "outbounds": [{ "streamSettings": { "tlsSettings": {
            "certificates": [{ "certificateFile": "/etc/ssl/private/key.pem" }] } } }] });
        assert!(enforce_privileged_policy(CoreKind::Xray, &cert.to_string(), &roots).is_err());

        let mihomo = "external-controller: 127.0.0.1:9090\nexternal-ui: /\ntls:\n  certificate: /etc/a\nrule-providers:\n  r:\n    type: http\n    url: https://example.com/r.yaml\n    path: ./rulesets/r.yaml\n";
        let out = enforce_privileged_policy(CoreKind::Mihomo, mihomo, &roots).unwrap();
        let v: YamlValue = serde_yaml::from_str(&out).unwrap();
        assert!(v.get("external-ui").is_none());
        assert!(v.get("tls").is_none());

        let escape = "rule-providers:\n  r:\n    type: http\n    url: https://example.com/r.yaml\n    path: /Library/LaunchDaemons/evil.plist\n";
        assert!(enforce_privileged_policy(CoreKind::Mihomo, escape, &roots).is_err());

        let ssh_key = "proxies:\n  - name: s\n    type: ssh\n    server: 1.2.3.4\n    port: 22\n    private-key: /var/root/.ssh/id_rsa\n";
        assert!(enforce_privileged_policy(CoreKind::Mihomo, ssh_key, &roots).is_err());

        let inline_key = "proxies:\n  - name: s\n    type: ssh\n    server: 1.2.3.4\n    port: 22\n    private-key: \"-----BEGIN OPENSSH PRIVATE KEY-----\\nabc\\n-----END OPENSSH PRIVATE KEY-----\"\n";
        assert!(enforce_privileged_policy(CoreKind::Mihomo, inline_key, &roots).is_ok());

        let _ = fs::remove_dir_all(&work);
    }
}
