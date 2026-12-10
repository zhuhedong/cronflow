use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value as YamlValue};

use crate::{AdapterError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideTemplateKind {
    Yaml,
    JavaScript,
    Json,
}

#[derive(Debug, Clone)]
pub struct OverrideTemplate {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub kind: OverrideTemplateKind,
    pub content: &'static str,
}

pub const OVERRIDE_HUB_TEMPLATES: &[OverrideTemplate] = &[
    OverrideTemplate {
        id: "dns-anti-leak",
        title: "DNS 防泄漏与国内分流加速 (YAML)",
        description: "开启 respect-rules 让代理 DNS 严格遵循路由分流，并为国内与私有域名指定阿里/腾讯 DoH",
        kind: OverrideTemplateKind::Yaml,
        content: r#"dns:
  respect-rules: true
  nameserver-policy:
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
"#,
    },
    OverrideTemplate {
        id: "block-quic-443",
        title: "阻断 UDP 443 (QUIC) 规避运营商限速 (YAML)",
        description: "在规则表顶部注入复合规则拦截 UDP 443，使浏览器无缝回退至高吞吐 TCP TLS",
        kind: OverrideTemplateKind::Yaml,
        content: r#"prepend-rules:
  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT
"#,
    },
    OverrideTemplate {
        id: "ai-streaming-rules",
        title: "AI 与流媒体高优先级规则注入 (YAML)",
        description: "在现有规则前注入 OpenAI、Claude、Gemini 与 Netflix 域名集走默认代理出口",
        kind: OverrideTemplateKind::Yaml,
        content: r#"prepend-rules:
  - GEOSITE,openai,PROXY
  - DOMAIN-SUFFIX,anthropic.com,PROXY
  - DOMAIN-SUFFIX,claude.ai,PROXY
  - GEOSITE,google-gemini,PROXY
  - GEOSITE,netflix,PROXY
"#,
    },
    OverrideTemplate {
        id: "js-auto-region-groups",
        title: "JS 脚本：自动按地区聚合测速策略组",
        description: "Clash Party 兼容 main(config) 脚本，自动扫描所有节点并注入香港/日本/新加坡/美国 URL-Test 组",
        kind: OverrideTemplateKind::JavaScript,
        content: r#"function main(config, profileName) {
  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  if (proxies.length === 0) return config;

  const regions = [
    { name: "🇭🇰 香港自动", re: /香港|HK|Hong\s*Kong/i },
    { name: "🇯🇵 日本自动", re: /日本|东京|大阪|JP|Japan|Tokyo/i },
    { name: "🇸🇬 狮城自动", re: /新加坡|狮城|SG|Singapore/i },
    { name: "🇺🇸 美国自动", re: /美国|洛杉矶|硅谷|西雅图|US|United\s*States/i },
  ];

  config["proxy-groups"] = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  for (const r of regions) {
    const matched = proxies.filter(p => r.re.test(p.name)).map(p => p.name);
    if (matched.length > 0 && !config["proxy-groups"].some(g => g.name === r.name)) {
      config["proxy-groups"].push({
        name: r.name,
        type: "url-test",
        proxies: matched,
        url: "https://www.gstatic.com/generate_204",
        interval: 300,
        tolerance: 50
      });
    }
  }
  return config;
}
"#,
    },
    OverrideTemplate {
        id: "js-upgrade-smart",
        title: "JS 脚本：一键将 URL-Test 升级为 Smart 智能组",
        description: "将配置中所有 url-test 策略组自动转换为 Mihomo Smart 内核 LightGBM 智能优选组",
        kind: OverrideTemplateKind::JavaScript,
        content: r#"function main(config) {
  if (Array.isArray(config["proxy-groups"])) {
    for (const g of config["proxy-groups"]) {
      if (g && g.type === "url-test") {
        g.type = "smart";
        g.uselightgbm = true;
        g.collectdata = false;
        delete g.tolerance;
      }
    }
  }
  return config;
}
"#,
    },
    OverrideTemplate {
        id: "singbox-cache-tuning",
        title: "sing-box FakeIP 持久化缓存开启 (JSON)",
        description: "递归合并 experimental.cache_file 配置，加速 sing-box 冷启动与 FakeIP 映射持久化",
        kind: OverrideTemplateKind::Json,
        content: r#"{
  "experimental": {
    "cache_file": {
      "enabled": true,
      "store_fakeip": true
    }
  }
}"#,
    },
];

/// Recursively merges `patch` into `target` following RFC 7396 JSON Merge Patch semantics,
/// plus special `prepend-rules` / `append-rules` array helpers for routing configurations.
pub fn deep_merge_json(target: &mut serde_json::Value, patch: &serde_json::Value) {
    match (target, patch) {
        (serde_json::Value::Object(t_map), serde_json::Value::Object(p_map)) => {
            for (k, v) in p_map {
                if v.is_null() {
                    t_map.remove(k);
                    continue;
                }
                if k == "prepend-rules" {
                    if let Some(arr) = v.as_array()
                        && let Some(serde_json::Value::Array(existing)) = t_map.get_mut("rules")
                    {
                        let mut combined = arr.clone();
                        combined.append(existing);
                        *existing = combined;
                    }
                    continue;
                }
                if k == "append-rules" {
                    if let Some(arr) = v.as_array()
                        && let Some(serde_json::Value::Array(existing)) = t_map.get_mut("rules")
                    {
                        existing.extend(arr.iter().cloned());
                    }
                    continue;
                }
                match t_map.get_mut(k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        deep_merge_json(existing, v);
                    }
                    _ => {
                        t_map.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// Validates that a YAML override string parses cleanly as a top-level YAML mapping.
pub fn validate_yaml_override(yaml_override: &str) -> Result<()> {
    let mut dummy = Mapping::new();
    apply_yaml_deep_merge(&mut dummy, yaml_override, None)
}

/// Recursively merges a YAML override document into a Mihomo root `Mapping`.
///
/// Supports Clash Party / Clash Verge list directives:
/// - `prepend-rules` / `+rules`: inserts rules at the top of `rules`
/// - `append-rules` / `rules+`: inserts rules immediately before `MATCH,...` (or at end of `rules`)
/// - `prepend-proxies` / `append-proxies`
/// - `prepend-proxy-groups` / `append-proxy-groups`
///
/// Also replaces symbolic `PROXY` target in injected rules with `default_proxy_tag` when present.
pub fn apply_yaml_deep_merge(
    root: &mut Mapping,
    yaml_override: &str,
    default_proxy_tag: Option<&str>,
) -> Result<()> {
    let trimmed = yaml_override.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let patch: YamlValue = serde_yaml::from_str(trimmed)
        .map_err(|e| AdapterError::Compile(format!("YAML 覆写片段解析失败: {e}")))?;
    let Some(patch_map) = patch.as_mapping() else {
        return Err(AdapterError::Compile(
            "YAML 覆写片段顶层必须是键值映射 (Mapping)".to_string(),
        ));
    };

    for (k, v) in patch_map {
        let Some(key_str) = k.as_str() else {
            root.insert(k.clone(), v.clone());
            continue;
        };

        match key_str {
            "prepend-rules" | "+rules" => {
                if let Some(seq) = v.as_sequence() {
                    let normalized = normalize_injected_rules(seq, default_proxy_tag);
                    prepend_yaml_seq(root, "rules", normalized);
                }
            }
            "append-rules" | "rules+" => {
                if let Some(seq) = v.as_sequence() {
                    let normalized = normalize_injected_rules(seq, default_proxy_tag);
                    append_rules_before_match(root, normalized);
                }
            }
            "prepend-proxies" | "+proxies" => {
                if let Some(seq) = v.as_sequence() {
                    prepend_yaml_seq(root, "proxies", seq.clone());
                }
            }
            "append-proxies" | "proxies+" => {
                if let Some(seq) = v.as_sequence() {
                    append_yaml_seq(root, "proxies", seq.clone());
                }
            }
            "prepend-proxy-groups" | "+proxy-groups" => {
                if let Some(seq) = v.as_sequence() {
                    prepend_yaml_seq(root, "proxy-groups", seq.clone());
                }
            }
            "append-proxy-groups" | "proxy-groups+" => {
                if let Some(seq) = v.as_sequence() {
                    append_yaml_seq(root, "proxy-groups", seq.clone());
                }
            }
            _ => {
                let yaml_key = YamlValue::String(key_str.to_string());
                if v.is_null() {
                    root.remove(&yaml_key);
                    continue;
                }
                match (root.get_mut(&yaml_key), v) {
                    (Some(YamlValue::Mapping(existing_sub)), YamlValue::Mapping(patch_sub)) => {
                        deep_merge_yaml_mapping(existing_sub, patch_sub);
                    }
                    _ => {
                        root.insert(yaml_key, v.clone());
                    }
                }
            }
        }
    }

    Ok(())
}

fn deep_merge_yaml_mapping(target: &mut Mapping, patch: &Mapping) {
    for (k, v) in patch {
        if v.is_null() {
            target.remove(k);
            continue;
        }
        match (target.get_mut(k), v) {
            (Some(YamlValue::Mapping(t_sub)), YamlValue::Mapping(p_sub)) => {
                deep_merge_yaml_mapping(t_sub, p_sub);
            }
            _ => {
                target.insert(k.clone(), v.clone());
            }
        }
    }
}

fn normalize_injected_rules(seq: &[YamlValue], default_proxy_tag: Option<&str>) -> Vec<YamlValue> {
    // Fall back to `DIRECT` instead of leaving an undefined symbolic `PROXY` target that breaks Mihomo.
    let replacement = default_proxy_tag
        .filter(|t| !t.trim().is_empty())
        .unwrap_or("DIRECT");
    seq.iter()
        .map(|item| {
            if let Some(s) = item.as_str()
                && let Some(rewritten) = rewrite_clash_rule_proxy_target(s, replacement) {
                    return YamlValue::String(rewritten);
                }
            item.clone()
        })
        .collect()
}

fn rewrite_clash_rule_proxy_target(rule: &str, replacement: &str) -> Option<String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut suffix_tokens: Vec<&str> = Vec::new();
    let mut head = trimmed;
    while let Some((left, right)) = head.rsplit_once(',') {
        let r = right.trim();
        if r.eq_ignore_ascii_case("no-resolve") || r.eq_ignore_ascii_case("src") {
            suffix_tokens.push(r);
            head = left.trim();
        } else {
            break;
        }
    }
    let (prefix, target) = head.rsplit_once(',')?;
    if !target.trim().eq_ignore_ascii_case("PROXY") {
        return None;
    }
    suffix_tokens.reverse();
    let mut rebuilt = format!("{},{replacement}", prefix.trim());
    for tok in suffix_tokens {
        rebuilt.push(',');
        rebuilt.push_str(tok);
    }
    Some(rebuilt)
}

fn prepend_yaml_seq(root: &mut Mapping, field: &str, mut items: Vec<YamlValue>) {
    let key = YamlValue::String(field.to_string());
    if let Some(YamlValue::Sequence(existing)) = root.get_mut(&key) {
        items.append(existing);
        *existing = items;
    } else {
        root.insert(key, YamlValue::Sequence(items));
    }
}

fn append_yaml_seq(root: &mut Mapping, field: &str, items: Vec<YamlValue>) {
    let key = YamlValue::String(field.to_string());
    if let Some(YamlValue::Sequence(existing)) = root.get_mut(&key) {
        existing.extend(items);
    } else {
        root.insert(key, YamlValue::Sequence(items));
    }
}

fn append_rules_before_match(root: &mut Mapping, items: Vec<YamlValue>) {
    let key = YamlValue::String("rules".to_string());
    if let Some(YamlValue::Sequence(existing)) = root.get_mut(&key) {
        let match_pos = existing.iter().position(|v| {
            v.as_str()
                .map(|s| {
                    let u = s.trim_start().to_ascii_uppercase();
                    u.starts_with("MATCH,") || u.starts_with("FINAL,")
                })
                .unwrap_or(false)
        });
        if let Some(pos) = match_pos {
            for (offset, item) in items.into_iter().enumerate() {
                existing.insert(pos + offset, item);
            }
        } else {
            existing.extend(items);
        }
    } else {
        root.insert(key, YamlValue::Sequence(items));
    }
}

// ─── Native JavaScript `function main(config, profileName)` Override Engine ──

/// Executes a Clash Party compatible JavaScript override script (`function main(config, profileName)`)
/// against a JSON-serialized configuration object and returns the mutated configuration.
///
/// - **macOS**: Uses Apple's built-in `JavaScriptCore.framework` in-process C API (zero external dependencies).
/// - **Linux / Windows**: Probes `qjs`, `node`, or `deno` in non-interactive subprocess mode.
pub fn run_js_override(
    config: &serde_json::Value,
    script: &str,
    profile_name: &str,
) -> Result<serde_json::Value> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return Ok(config.clone());
    }

    let input_json =
        serde_json::to_string(config).map_err(|e| AdapterError::Compile(e.to_string()))?;
    let input_json_literal =
        serde_json::to_string(&input_json).map_err(|e| AdapterError::Compile(e.to_string()))?;
    let profile_literal =
        serde_json::to_string(profile_name).map_err(|e| AdapterError::Compile(e.to_string()))?;

    let wrapper = format!(
        r#"(function() {{
{trimmed}
if (typeof main !== "function") {{
    throw new Error("JS 覆写脚本必须定义 function main(config) 函数");
}}
const __cfg = JSON.parse({input_json_literal});
const __out = main(__cfg, {profile_literal});
return JSON.stringify(__out === undefined ? __cfg : __out);
}})()"#
    );

    let out_json_str = eval_js_expression(&wrapper)?;
    serde_json::from_str::<serde_json::Value>(&out_json_str).map_err(|e| {
        AdapterError::Compile(format!(
            "JS 覆写脚本返回值无法解析为有效配置对象: {e}"
        ))
    })
}

/// Applies `run_js_override` directly to a `serde_yaml::Mapping` (Mihomo root config).
pub fn apply_js_override_to_yaml(
    root: &mut Mapping,
    script: &str,
    profile_name: &str,
) -> Result<()> {
    if script.trim().is_empty() {
        return Ok(());
    }
    let json_val = serde_json::to_value(YamlValue::Mapping(root.clone()))
        .map_err(|e| AdapterError::Compile(format!("转换 YAML 至 JSON 供 JS 覆写失败: {e}")))?;
    let mutated_json = run_js_override(&json_val, script, profile_name)?;
    let mutated_yaml: YamlValue = serde_json::from_value(mutated_json)
        .map_err(|e| AdapterError::Compile(format!("转换 JS 覆写结果回 YAML 失败: {e}")))?;
    let Some(new_map) = mutated_yaml.as_mapping() else {
        return Err(AdapterError::Compile(
            "JS 覆写 main(config) 必须返回顶层配置对象".to_string(),
        ));
    };
    *root = new_map.clone();
    Ok(())
}

#[cfg(target_os = "macos")]
fn eval_js_expression(source: &str) -> Result<String> {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::ptr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    const JS_TIMEOUT: Duration = Duration::from_secs(2);
    const MAX_CONCURRENT_JSC_WORKERS: usize = 4;
    static ACTIVE_JSC_WORKERS: AtomicUsize = AtomicUsize::new(0);

    type JSGlobalContextRef = *mut c_void;
    type JSContextRef = *const c_void;
    type JSStringRef = *mut c_void;
    type JSObjectRef = *mut c_void;
    type JSValueRef = *const c_void;

    #[link(name = "JavaScriptCore", kind = "framework")]
    unsafe extern "C" {
        fn JSGlobalContextCreate(global_object_class: *mut c_void) -> JSGlobalContextRef;
        fn JSGlobalContextRelease(ctx: JSGlobalContextRef);
        fn JSStringCreateWithUTF8CString(string: *const c_char) -> JSStringRef;
        fn JSStringRelease(string: JSStringRef);
        fn JSStringGetMaximumUTF8CStringSize(string: JSStringRef) -> usize;
        fn JSStringGetUTF8CString(string: JSStringRef, buffer: *mut c_char, buffer_size: usize)
            -> usize;
        fn JSEvaluateScript(
            ctx: JSContextRef,
            script: JSStringRef,
            this_object: JSObjectRef,
            source_url: JSStringRef,
            starting_line_number: i32,
            exception: *mut JSValueRef,
        ) -> JSValueRef;
        fn JSValueToStringCopy(
            ctx: JSContextRef,
            value: JSValueRef,
            exception: *mut JSValueRef,
        ) -> JSStringRef;
    }

    unsafe fn js_string_to_rust(ctx: JSContextRef, val: JSValueRef) -> Option<String> {
        if val.is_null() {
            return None;
        }
        unsafe {
            let mut exc: JSValueRef = ptr::null();
            let js_str = JSValueToStringCopy(ctx, val, &mut exc);
            if js_str.is_null() {
                return None;
            }
            let max_len = JSStringGetMaximumUTF8CStringSize(js_str);
            let mut buf = vec![0u8; max_len.max(1)];
            JSStringGetUTF8CString(js_str, buf.as_mut_ptr() as *mut c_char, buf.len());
            JSStringRelease(js_str);
            let c_str = CStr::from_ptr(buf.as_ptr() as *const c_char);
            Some(c_str.to_string_lossy().into_owned())
        }
    }

    let c_source = CString::new(source)
        .map_err(|_| AdapterError::Compile("JS 脚本包含非法空字节".to_string()))?;

    let prev = ACTIVE_JSC_WORKERS.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_JSC_WORKERS {
        ACTIVE_JSC_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return Err(AdapterError::Compile(
            "JS 覆写执行队列繁忙（可能存在先前超时的脚本），请稍后重试".to_string(),
        ));
    }

    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("coreflow-jsc-eval".to_string())
        .spawn(move || {
            struct WorkerGuard;
            impl Drop for WorkerGuard {
                fn drop(&mut self) {
                    ACTIVE_JSC_WORKERS.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _guard = WorkerGuard;

            let res = unsafe {
                let ctx = JSGlobalContextCreate(ptr::null_mut());
                if ctx.is_null() {
                    Err(AdapterError::Compile(
                        "初始化 macOS JavaScriptCore 上下文失败".to_string(),
                    ))
                } else {
                    let script_ref = JSStringCreateWithUTF8CString(c_source.as_ptr());
                    if script_ref.is_null() {
                        JSGlobalContextRelease(ctx);
                        Err(AdapterError::Compile(
                            "创建 JavaScriptCore 脚本文本对象失败".to_string(),
                        ))
                    } else {
                        let mut exception: JSValueRef = ptr::null();
                        let result = JSEvaluateScript(
                            ctx as JSContextRef,
                            script_ref,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            1,
                            &mut exception,
                        );
                        JSStringRelease(script_ref);

                        if !exception.is_null() {
                            let err_msg = js_string_to_rust(ctx as JSContextRef, exception)
                                .unwrap_or_else(|| "未知 JS 执行异常".to_string());
                            JSGlobalContextRelease(ctx);
                            Err(AdapterError::Compile(format!(
                                "JS 覆写脚本执行异常: {err_msg}"
                            )))
                        } else {
                            let output = js_string_to_rust(ctx as JSContextRef, result);
                            JSGlobalContextRelease(ctx);
                            output.ok_or_else(|| {
                                AdapterError::Compile("JS 覆写脚本未返回有效字符串".to_string())
                            })
                        }
                    }
                }
            };
            let _ = tx.send(res);
        })
        .map_err(|e| {
            ACTIVE_JSC_WORKERS.fetch_sub(1, Ordering::AcqRel);
            AdapterError::Compile(format!("启动 JS 执行线程失败: {e}"))
        })?;

    match rx.recv_timeout(JS_TIMEOUT) {
        Ok(res) => res,
        Err(_) => Err(AdapterError::Compile(
            "JS 覆写脚本执行超时（超过 2 秒，已强制中止等待）".to_string(),
        )),
    }
}

#[cfg(not(target_os = "macos"))]
fn eval_js_expression(source: &str) -> Result<String> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Err(AdapterError::Compile(
            "出于安全隔离原则，禁止在 root 特权进程内通过外部子进程执行不受信任的 JS 覆写脚本"
                .to_string(),
        ));
    }

    const START_MARK: &str = "__COREFLOW_JS_RESULT_START__";
    const END_MARK: &str = "__COREFLOW_JS_RESULT_END__";
    let runner_code = format!(
        "const __cf_res = ({source});\nconsole.log(\"{START_MARK}\" + __cf_res + \"{END_MARK}\");\n"
    );
    let timeout = Duration::from_secs(2);

    // Never pass secrets or script source via argv (`-e`) and never enable `qjs --std` (OS/file access).
    // Prefer `deno eval --no-prompt` (zero permissions by default), then sandbox-less `qjs` via stdin.
    let candidates: &[(&str, &[&str])] = &[
        ("deno", &["eval", "--no-prompt", "-"]),
        ("qjs", &["/dev/stdin"]),
    ];

    for (bin, args) in candidates {
        let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            continue;
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(runner_code.as_bytes());
        }

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(AdapterError::Compile(format!(
                            "JS 覆写脚本执行超时（{bin}，超过 2 秒）"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    return Err(AdapterError::Compile(format!(
                        "等待 JS 运行时失败 ({bin}): {e}"
                    )));
                }
            }
        };

        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut out_pipe) = child.stdout.take() {
            let _ = out_pipe.take(8 * 1024 * 1024).read_to_string(&mut stdout);
        }
        if let Some(mut err_pipe) = child.stderr.take() {
            let _ = err_pipe.take(64 * 1024).read_to_string(&mut stderr);
        }

        if status.success() {
            if let Some(start) = stdout.find(START_MARK) {
                let rest = &stdout[start + START_MARK.len()..];
                if let Some(end) = rest.find(END_MARK) {
                    return Ok(rest[..end].to_string());
                }
            }
            return Err(AdapterError::Compile(
                "JS 覆写脚本未输出有效结果标记".to_string(),
            ));
        } else {
            return Err(AdapterError::Compile(format!(
                "JS 覆写脚本执行失败 ({bin}): {}",
                stderr.trim()
            )));
        }
    }

    Err(AdapterError::Compile(
        "当前系统未检测到 Deno 或 QuickJS (qjs) 安全运行时，无法执行 JS 覆写脚本".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_yaml_deep_merge_and_prepend_append_rules() {
        let base = r#"
mixed-port: 7897
dns:
  enable: true
  nameserver:
    - https://223.5.5.5/dns-query
rules:
  - DOMAIN-SUFFIX,google.com,node-1
  - MATCH,node-1
"#;
        let mut root_val: YamlValue = serde_yaml::from_str(base).unwrap();
        let root = root_val.as_mapping_mut().unwrap();

        let override_yaml = r#"
dns:
  respect-rules: true
prepend-rules:
  - GEOSITE,openai,PROXY
append-rules:
  - DOMAIN-SUFFIX,anthropic.com,PROXY
"#;
        apply_yaml_deep_merge(root, override_yaml, Some("group-main")).unwrap();

        // Verify `dns.enable` was NOT wiped out while `dns.respect-rules` was merged in!
        let dns = root
            .get(YamlValue::String("dns".to_string()))
            .unwrap()
            .as_mapping()
            .unwrap();
        assert_eq!(
            dns.get(YamlValue::String("enable".to_string())),
            Some(&YamlValue::Bool(true))
        );
        assert_eq!(
            dns.get(YamlValue::String("respect-rules".to_string())),
            Some(&YamlValue::Bool(true))
        );

        let rules: Vec<&str> = root
            .get(YamlValue::String("rules".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            rules,
            vec![
                "GEOSITE,openai,group-main",
                "DOMAIN-SUFFIX,google.com,node-1",
                "DOMAIN-SUFFIX,anthropic.com,group-main",
                "MATCH,node-1",
            ]
        );
    }

    #[test]
    fn test_javascript_main_override_engine() {
        let base_cfg = json!({
            "mixed-port": 7897,
            "proxies": [
                { "name": "香港 IEPL 01", "type": "ss" },
                { "name": "日本 东京 02", "type": "vless" }
            ],
            "proxy-groups": [
                { "name": "Auto", "type": "url-test", "proxies": ["香港 IEPL 01"] }
            ]
        });

        let tpl = OVERRIDE_HUB_TEMPLATES
            .iter()
            .find(|t| t.id == "js-auto-region-groups")
            .unwrap();
        let out = match run_js_override(&base_cfg, tpl.content, "主力订阅") {
            Ok(v) => v,
            Err(err) if !cfg!(target_os = "macos") && err.to_string().contains("未检测到 Deno") => {
                return;
            }
            Err(err) => panic!("js override failed: {err}"),
        };
        let groups = out["proxy-groups"].as_array().unwrap();
        assert!(groups.iter().any(|g| g["name"] == "🇭🇰 香港自动"));
        assert!(groups.iter().any(|g| g["name"] == "🇯🇵 日本自动"));

        let tpl_smart = OVERRIDE_HUB_TEMPLATES
            .iter()
            .find(|t| t.id == "js-upgrade-smart")
            .unwrap();
        let out2 = run_js_override(&out, tpl_smart.content, "主力订阅").expect("smart upgrade");
        for g in out2["proxy-groups"].as_array().unwrap() {
            assert_eq!(g["type"], "smart");
            assert_eq!(g["uselightgbm"], true);
        }
    }
}
