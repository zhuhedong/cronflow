use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value as YamlValue};

use crate::{AdapterError, Result};

/// Which JavaScript runtimes an override evaluation may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsRuntimePolicy {
    /// Desktop-user context: macOS JavaScriptCore, or `deno` → `qjs` → `node` elsewhere.
    Any,
    /// Privileged context: only engines without host I/O (JavaScriptCore on macOS, `deno` without
    /// permissions elsewhere) and only from administrator-owned install locations.
    DenoOnly,
}

/// Out-of-process evaluator installed by privileged daemons so override scripts never run inside
/// a root / LocalSystem process.
pub type JsSandboxExecutor = Box<dyn Fn(&str) -> Result<String> + Send + Sync>;

static JS_SANDBOX: OnceLock<JsSandboxExecutor> = OnceLock::new();

/// Routes every JS override evaluation through `executor`. Returns `false` when an executor was
/// already installed.
pub fn install_js_sandbox_executor(executor: JsSandboxExecutor) -> bool {
    JS_SANDBOX.set(executor).is_ok()
}

/// Evaluates a JS expression with the platform engine in the current process, bypassing any
/// installed sandbox executor (used by the sandbox child process itself).
pub fn eval_js_expression_in_process(source: &str, policy: JsRuntimePolicy) -> Result<String> {
    #[cfg(unix)]
    if policy == JsRuntimePolicy::Any && unsafe { libc::geteuid() } == 0 {
        return Err(refuse_root_js());
    }
    eval_js_in_process(source, policy)
}

#[cfg(unix)]
fn refuse_root_js() -> AdapterError {
    AdapterError::Compile(
        coreflow_ir::i18n::tr(
            "拒绝在 root 进程内直接执行 JS 覆写脚本（需要通过降权沙箱执行）",
            "Refusing to evaluate JS overrides inside a root process (a de-privileged sandbox is required)",
        )
        .to_string(),
    )
}

fn eval_js_expression(source: &str) -> Result<String> {
    if let Some(executor) = JS_SANDBOX.get() {
        return executor(source);
    }
    eval_js_expression_in_process(source, JsRuntimePolicy::Any)
}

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
    pub title_en: &'static str,
    pub description_en: &'static str,
    pub kind: OverrideTemplateKind,
    pub content: &'static str,
}

impl OverrideTemplate {
    pub fn localized_title(&self) -> &'static str {
        coreflow_ir::i18n::tr(self.title, self.title_en)
    }

    pub fn localized_description(&self) -> &'static str {
        coreflow_ir::i18n::tr(self.description, self.description_en)
    }
}

pub const OVERRIDE_HUB_TEMPLATES: &[OverrideTemplate] = &[
    OverrideTemplate {
        id: "dns-anti-leak",
        title: "DNS 防泄漏与国内分流加速 (YAML)",
        description: "开启 respect-rules 让代理 DNS 严格遵循路由分流，并为国内与私有域名指定阿里/腾讯 DoH",
        title_en: "DNS leak protection & domestic DNS split (YAML)",
        description_en: "Enables respect-rules so proxy DNS follows routing, and uses AliDNS / DNSPod DoH for domestic and private domains",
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
        title_en: "Block UDP 443 (QUIC) to avoid ISP throttling (YAML)",
        description_en: "Injects a top-level rule rejecting UDP 443 so browsers fall back to high-throughput TCP TLS",
        kind: OverrideTemplateKind::Yaml,
        content: r#"prepend-rules:
  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT
"#,
    },
    OverrideTemplate {
        id: "ai-streaming-rules",
        title: "AI 与流媒体高优先级规则注入 (YAML)",
        description: "在现有规则前注入 OpenAI、Claude、Gemini 与 Netflix 域名集走默认代理出口",
        title_en: "High-priority AI & streaming rules (YAML)",
        description_en: "Prepends OpenAI, Claude, Gemini and Netflix domain sets routed through the default proxy",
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
        title_en: "JS: auto-build per-region URL-Test groups",
        description_en: "Clash Party compatible main(config) script that scans all nodes and injects Hong Kong / Japan / Singapore / US URL-Test groups",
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
  const createdNames = [];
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
      createdNames.push(r.name);
    }
  }
  if (createdNames.length > 0) {
    for (const g of config["proxy-groups"]) {
      if (g && g.type === "select" && g.name !== "GLOBAL" && Array.isArray(g.proxies) && !createdNames.includes(g.name)) {
        const toAdd = createdNames.filter(n => !g.proxies.includes(n));
        g.proxies.push(...toAdd);
      }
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
        title_en: "JS: upgrade URL-Test groups to Smart",
        description_en: "Converts every url-test group into a Mihomo Smart (LightGBM) group",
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
        title_en: "Persistent sing-box Fake-IP cache (JSON)",
        description_en: "Merges experimental.cache_file to speed up sing-box cold start and persist Fake-IP mappings",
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
    let patch: YamlValue = serde_yaml::from_str(trimmed).map_err(|e| {
        AdapterError::Compile(coreflow_ir::trf!(
            "YAML 覆写片段解析失败: {e}",
            "Failed to parse the YAML override: {e}"
        ))
    })?;
    let Some(patch_map) = patch.as_mapping() else {
        return Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "YAML 覆写片段顶层必须是键值映射 (Mapping)",
                "The YAML override must be a mapping at the top level",
            )
            .to_string(),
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
                && let Some(rewritten) = rewrite_clash_rule_proxy_target(s, replacement)
            {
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
            existing.splice(pos..pos, items);
        } else {
            existing.extend(items);
        }
    } else {
        root.insert(key, YamlValue::Sequence(items));
    }
}

// ─── Native JavaScript `function main(config, profileName)` Override Engine ──

/// Rewrites top-level ES module `export` declarations in Clash Verge / Clash Party / Sub-Store
/// scripts so they evaluate cleanly inside a function scope alongside a CommonJS `module.exports` shim.
fn normalize_override_script_syntax(script: &str) -> String {
    let mut out = String::with_capacity(script.len() + 32);
    for line in script.lines() {
        let leading_ws_len = line.len() - line.trim_start().len();
        let ws = &line[..leading_ws_len];
        let trimmed = &line[leading_ws_len..];
        if let Some(rest) = trimmed.strip_prefix("export default function ") {
            out.push_str(ws);
            out.push_str("function ");
            out.push_str(rest);
        } else if let Some(rest) = trimmed.strip_prefix("export default ") {
            out.push_str(ws);
            out.push_str("module.exports = ");
            out.push_str(rest);
        } else if let Some(rest) = trimmed.strip_prefix("export function ") {
            out.push_str(ws);
            out.push_str("function ");
            out.push_str(rest);
        } else if let Some(rest) = trimmed.strip_prefix("export const ") {
            out.push_str(ws);
            out.push_str("const ");
            out.push_str(rest);
        } else if let Some(rest) = trimmed.strip_prefix("export let ") {
            out.push_str(ws);
            out.push_str("let ");
            out.push_str(rest);
        } else if let Some(rest) = trimmed.strip_prefix("export var ") {
            out.push_str(ws);
            out.push_str("var ");
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Escapes U+2028 / U+2029 so serialized JSON can be embedded directly as a JS expression
/// without double-JSON-encoding (`JSON.parse("...")`) a multi-megabyte profile string.
fn json_to_js_expr(json_str: &str) -> String {
    if !json_str.contains('\u{2028}') && !json_str.contains('\u{2029}') {
        return json_str.to_string();
    }
    json_str
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Executes a Clash Party / Clash Verge / Sub-Store compatible JavaScript override script
/// (`function main(config, profileName)`, `export default function main(...)`, or `module.exports`)
/// against a JSON-serialized configuration object and returns the mutated configuration.
///
/// - **macOS**: Uses Apple's `JavaScriptCore.framework` with `JSContextGroupSetExecutionTimeLimit`
///   in-process VM watchdog so infinite loops (`while(true){}`) terminate cleanly without leaking threads.
/// - **Linux / Windows**: Spawns `deno`, `qjs`, or `node` with concurrent bounded pipe I/O,
///   per-run random result nonces and temp-file execution.
/// - **Privileged daemons** install a [`JsSandboxExecutor`] so the script runs in a de-privileged
///   child process (or the permission-less Deno sandbox) instead of the root / LocalSystem process.
pub fn run_js_override(
    config: &serde_json::Value,
    script: &str,
    profile_name: &str,
) -> Result<serde_json::Value> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return Ok(config.clone());
    }

    let normalized_script = normalize_override_script_syntax(trimmed);
    let input_json =
        serde_json::to_string(config).map_err(|e| AdapterError::Compile(e.to_string()))?;
    let input_expr = json_to_js_expr(&input_json);
    let profile_literal =
        serde_json::to_string(profile_name).map_err(|e| AdapterError::Compile(e.to_string()))?;
    let missing_main_msg = serde_json::to_string(coreflow_ir::i18n::tr(
        "JS 覆写脚本必须定义 function main(config) 函数",
        "The JS override must define function main(config)",
    ))
    .map_err(|e| AdapterError::Compile(e.to_string()))?;

    let wrapper = format!(
        r#"(function() {{
const module = {{ exports: {{}} }};
const exports = module.exports;
if (typeof globalThis.console === "undefined") {{
    globalThis.console = {{ log(){{}}, warn(){{}}, error(){{}}, info(){{}}, debug(){{}} }};
}}
const __cf_user_fn = (function() {{
{normalized_script}
if (typeof main === "function") return main;
if (typeof module.exports === "function") return module.exports;
if (module.exports && typeof module.exports.main === "function") return module.exports.main;
if (module.exports && typeof module.exports.parse === "function") return module.exports.parse;
return null;
}})();
if (typeof __cf_user_fn !== "function") {{
    throw new Error({missing_main_msg});
}}
const __cfg = ({input_expr});
const __out = __cf_user_fn(__cfg, {profile_literal});
return JSON.stringify(__out === undefined ? __cfg : __out);
}})()"#
    );

    let out_json_str = eval_js_expression(&wrapper)?;
    serde_json::from_str::<serde_json::Value>(&out_json_str).map_err(|e| {
        AdapterError::Compile(coreflow_ir::trf!(
            "JS 覆写脚本返回值无法解析为有效配置对象: {e}",
            "The JS override returned a value that is not a valid configuration object: {e}"
        ))
    })
}

/// Applies `run_js_override` directly to a `serde_yaml::Mapping` (Mihomo root config)
/// without cloning the full `Mapping` upfront.
pub fn apply_js_override_to_yaml(
    root: &mut Mapping,
    script: &str,
    profile_name: &str,
) -> Result<()> {
    if script.trim().is_empty() {
        return Ok(());
    }
    let json_val = serde_json::to_value(&*root).map_err(|e| {
        AdapterError::Compile(coreflow_ir::trf!(
            "转换 YAML 至 JSON 供 JS 覆写失败: {e}",
            "Failed to convert YAML to JSON for the JS override: {e}"
        ))
    })?;
    let mutated_json = run_js_override(&json_val, script, profile_name)?;
    let mutated_yaml: YamlValue = serde_json::from_value(mutated_json).map_err(|e| {
        AdapterError::Compile(coreflow_ir::trf!(
            "转换 JS 覆写结果回 YAML 失败: {e}",
            "Failed to convert the JS override result back to YAML: {e}"
        ))
    })?;
    match mutated_yaml {
        YamlValue::Mapping(new_map) => {
            *root = new_map;
            Ok(())
        }
        _ => Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "JS 覆写 main(config) 必须返回顶层配置对象",
                "JS override main(config) must return the top-level configuration object",
            )
            .to_string(),
        )),
    }
}

#[cfg(target_os = "macos")]
fn eval_js_in_process(source: &str, _policy: JsRuntimePolicy) -> Result<String> {
    use std::ffi::{CStr, CString, c_char, c_double, c_void};
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    const JS_WATCHDOG_SECS: c_double = 1.8;
    const JS_WAIT_TIMEOUT: Duration = Duration::from_millis(2500);
    const MAX_CONCURRENT_JSC_WORKERS: usize = 4;
    static ACTIVE_JSC_WORKERS: AtomicUsize = AtomicUsize::new(0);

    type JSContextGroupRef = *mut c_void;
    type JSGlobalContextRef = *mut c_void;
    type JSContextRef = *const c_void;
    type JSStringRef = *mut c_void;
    type JSObjectRef = *mut c_void;
    type JSValueRef = *const c_void;
    type JSShouldTerminateCallback =
        unsafe extern "C" fn(ctx: JSContextRef, context: *mut c_void) -> bool;

    #[link(name = "JavaScriptCore", kind = "framework")]
    unsafe extern "C" {
        fn JSContextGroupCreate() -> JSContextGroupRef;
        fn JSContextGroupRelease(group: JSContextGroupRef);
        fn JSContextGroupSetExecutionTimeLimit(
            group: JSContextGroupRef,
            limit: c_double,
            callback: Option<JSShouldTerminateCallback>,
            context: *mut c_void,
        );
        fn JSGlobalContextCreateInGroup(
            group: JSContextGroupRef,
            global_object_class: *mut c_void,
        ) -> JSGlobalContextRef;
        fn JSGlobalContextRelease(ctx: JSGlobalContextRef);
        fn JSStringCreateWithUTF8CString(string: *const c_char) -> JSStringRef;
        fn JSStringRelease(string: JSStringRef);
        fn JSStringGetMaximumUTF8CStringSize(string: JSStringRef) -> usize;
        fn JSStringGetUTF8CString(
            string: JSStringRef,
            buffer: *mut c_char,
            buffer_size: usize,
        ) -> usize;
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

    unsafe extern "C" fn on_jsc_timeout(_ctx: JSContextRef, context: *mut c_void) -> bool {
        if !context.is_null() {
            let flag = unsafe { &*(context as *const AtomicBool) };
            flag.store(true, Ordering::Release);
        }
        true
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

    let c_source = CString::new(source).map_err(|_| {
        AdapterError::Compile(
            coreflow_ir::i18n::tr("JS 脚本包含非法空字节", "The JS script contains a NUL byte")
                .to_string(),
        )
    })?;

    let prev = ACTIVE_JSC_WORKERS.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_JSC_WORKERS {
        ACTIVE_JSC_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "JS 覆写执行队列繁忙，请稍后重试",
                "The JS override queue is busy; retry later",
            )
            .to_string(),
        ));
    }

    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_worker = Arc::clone(&timed_out);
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
                let group = JSContextGroupCreate();
                if group.is_null() {
                    Err(AdapterError::Compile(
                        coreflow_ir::i18n::tr("初始化 macOS JavaScriptCore 上下文组失败", "Failed to initialize the macOS JavaScriptCore context group").to_string(),
                    ))
                } else {
                    let flag_ptr = Arc::as_ptr(&timed_out_worker) as *mut c_void;
                    JSContextGroupSetExecutionTimeLimit(
                        group,
                        JS_WATCHDOG_SECS,
                        Some(on_jsc_timeout),
                        flag_ptr,
                    );
                    let ctx = JSGlobalContextCreateInGroup(group, ptr::null_mut());
                    if ctx.is_null() {
                        JSContextGroupRelease(group);
                        Err(AdapterError::Compile(
                            coreflow_ir::i18n::tr("初始化 macOS JavaScriptCore 上下文失败", "Failed to initialize the macOS JavaScriptCore context").to_string(),
                        ))
                    } else {
                        let script_ref = JSStringCreateWithUTF8CString(c_source.as_ptr());
                        if script_ref.is_null() {
                            JSGlobalContextRelease(ctx);
                            JSContextGroupRelease(group);
                            Err(AdapterError::Compile(
                                coreflow_ir::i18n::tr("创建 JavaScriptCore 脚本文本对象失败", "Failed to create the JavaScriptCore script string").to_string(),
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

                            let out = if timed_out_worker.load(Ordering::Acquire) {
                                Err(AdapterError::Compile(
                                    coreflow_ir::i18n::tr("JS 覆写脚本执行超时（超过 1.8 秒，已被看门狗强制终止）", "The JS override timed out (over 1.8 s) and was terminated by the watchdog")
                                        .to_string(),
                                ))
                            } else if !exception.is_null() {
                                let err_msg = js_string_to_rust(ctx as JSContextRef, exception)
                                    .unwrap_or_else(|| coreflow_ir::i18n::tr("未知 JS 执行异常", "Unknown JS exception").to_string());
                                Err(AdapterError::Compile(coreflow_ir::trf!(
                                    "JS 覆写脚本执行异常: {err_msg}",
"The JS override threw: {err_msg}"
                                )))
                            } else {
                                js_string_to_rust(ctx as JSContextRef, result).ok_or_else(|| {
                                    AdapterError::Compile(coreflow_ir::i18n::tr("JS 覆写脚本未返回有效字符串", "The JS override did not return a valid string").to_string())
                                })
                            };
                            JSGlobalContextRelease(ctx);
                            JSContextGroupRelease(group);
                            out
                        }
                    }
                }
            };
            let _ = tx.send(res);
        })
        .map_err(|e| {
            ACTIVE_JSC_WORKERS.fetch_sub(1, Ordering::AcqRel);
            AdapterError::Compile(coreflow_ir::trf!("启动 JS 执行线程失败: {e}",
"Failed to start the JS worker thread: {e}"))
        })?;

    match rx.recv_timeout(JS_WAIT_TIMEOUT) {
        Ok(res) => res,
        Err(_) => Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "JS 覆写脚本执行超时（超过 2 秒，已强制中止等待）",
                "The JS override timed out (over 2 s); stopped waiting for it",
            )
            .to_string(),
        )),
    }
}

#[cfg(not(target_os = "macos"))]
fn eval_js_in_process(source: &str, policy: JsRuntimePolicy) -> Result<String> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const MAX_STDOUT_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_STDERR_BYTES: u64 = 64 * 1024;
    let nonce = uuid::Uuid::new_v4().simple();
    let start_mark = format!("__CF_JS_START_{nonce}__");
    let end_mark = format!("__CF_JS_END_{nonce}__");
    let runner_code = format!(
        r#"const __cf_emit = typeof print === "function" ? print : console.log.bind(console);
if (typeof console !== "undefined") {{
    console.log = function(){{}};
    console.info = function(){{}};
    console.warn = function(){{}};
    console.debug = function(){{}};
}}
const __cf_res = ({source});
__cf_emit("{start_mark}" + __cf_res + "{end_mark}");
"#
    );
    // Covers the runtime's cold start as well as the script: a first `node` / `deno` launch can
    // take seconds while antivirus scans it, so a tight cap fails healthy overrides.
    let timeout = Duration::from_secs(10);
    let strict = policy == JsRuntimePolicy::DenoOnly;

    // Resolve runtimes only from fixed install locations. Privileged evaluations never consult
    // `PATH` or per-user directories, which an unprivileged user could plant binaries into.
    fn resolve_js_runtime_bin(name: &str, strict: bool) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            let _ = strict;
            for dir in ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/bin"] {
                let cand = Path::new(dir).join(name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            None
        }
        #[cfg(windows)]
        {
            let exe = format!("{name}.exe");
            let mut roots: Vec<PathBuf> = Vec::new();
            for var in ["ProgramFiles", "ProgramW6432"] {
                if let Ok(pf) = std::env::var(var) {
                    for sub in ["Deno", "deno\\bin", "nodejs", "QuickJS"] {
                        roots.push(Path::new(&pf).join(sub));
                    }
                }
            }
            if let Ok(pd) = std::env::var("ProgramData") {
                roots.push(Path::new(&pd).join("chocolatey").join("bin"));
            }
            for root in roots {
                let cand = root.join(&exe);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            if strict {
                return None;
            }
            if let Ok(home) = std::env::var("USERPROFILE") {
                let deno_cand = Path::new(&home).join(".deno").join("bin").join(&exe);
                if deno_cand.is_file() {
                    return Some(deno_cand);
                }
            }
            Some(PathBuf::from(exe))
        }
    }

    struct TempPathGuard(Option<PathBuf>);
    impl Drop for TempPathGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(p);
                } else {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
    }

    // Desktop-user evaluations write the program to a 0600 temporary `.js` file (`/dev/stdin` does
    // not exist on Windows). Privileged evaluations feed it to `deno run -` through stdin and give
    // Deno a throwaway cache directory.
    let temp_script = if strict {
        None
    } else {
        let path = std::env::temp_dir().join(format!(".cf-override-{nonce}.js"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&path).map_err(|e| {
            AdapterError::Compile(coreflow_ir::trf!(
                "创建临时 JS 脚本失败: {e}",
                "Failed to create the temporary JS script: {e}"
            ))
        })?;
        f.write_all(runner_code.as_bytes()).map_err(|e| {
            AdapterError::Compile(coreflow_ir::trf!(
                "写入临时 JS 脚本失败: {e}",
                "Failed to write the temporary JS script: {e}"
            ))
        })?;
        drop(f);
        Some(path)
    };
    let _temp_guard = TempPathGuard(temp_script.clone());
    let deno_dir = strict.then(|| std::env::temp_dir().join(format!("cf-deno-{nonce}")));
    let _deno_dir_guard = TempPathGuard(deno_dir.clone());

    let runtime_names: &[&str] = if strict {
        &["deno"]
    } else {
        &["deno", "qjs", "node"]
    };
    for rt_name in runtime_names.iter().copied() {
        let Some(bin_path) = resolve_js_runtime_bin(rt_name, strict) else {
            continue;
        };
        let mut cmd = Command::new(&bin_path);
        if let Some(ref script_file) = temp_script {
            match rt_name {
                "deno" => {
                    cmd.args(["run", "--quiet", "--no-prompt", "--no-remote"])
                        .arg(script_file);
                }
                "qjs" => {
                    cmd.arg(script_file);
                }
                _ => {
                    cmd.arg("--disallow-code-generation-from-strings")
                        .arg(script_file);
                }
            }
            cmd.stdin(Stdio::null());
        } else {
            cmd.args([
                "run",
                "--quiet",
                "--no-prompt",
                "--no-remote",
                "--no-npm",
                "--no-config",
                "-",
            ])
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped());
            if let Some(ref dir) = deno_dir {
                let _ = std::fs::create_dir_all(dir);
                cmd.env("DENO_DIR", dir);
            }
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }

        let Ok(mut child) = cmd.spawn() else {
            continue;
        };

        // Drain stdout/stderr and feed stdin concurrently BEFORE waiting so >64KiB/4KiB payloads never deadlock!
        let stdin_writer = child.stdin.take().map(|mut stdin| {
            let payload = runner_code.clone().into_bytes();
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        });
        let stdout_reader = child.stdout.take().map(|out_pipe| {
            std::thread::spawn(move || {
                let mut s = String::new();
                let _ = out_pipe.take(MAX_STDOUT_BYTES).read_to_string(&mut s);
                s
            })
        });
        let stderr_reader = child.stderr.take().map(|err_pipe| {
            std::thread::spawn(move || {
                let mut s = String::new();
                let _ = err_pipe.take(MAX_STDERR_BYTES).read_to_string(&mut s);
                s
            })
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(AdapterError::Compile(coreflow_ir::trf!(
                            "JS 覆写脚本执行超时（{rt_name}，超过 10 秒）",
                            "The JS override timed out ({rt_name}, over 10 seconds)"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AdapterError::Compile(coreflow_ir::trf!(
                        "等待 JS 运行时失败 ({rt_name}): {e}",
                        "Failed to wait for the JS runtime ({rt_name}): {e}"
                    )));
                }
            }
        };

        if let Some(w) = stdin_writer {
            let _ = w.join();
        }
        let stdout = stdout_reader
            .and_then(|r| r.join().ok())
            .unwrap_or_default();
        let stderr = stderr_reader
            .and_then(|r| r.join().ok())
            .unwrap_or_default();

        if status.success() {
            if let Some(start) = stdout.find(&start_mark) {
                let rest = &stdout[start + start_mark.len()..];
                if let Some(end) = rest.find(&end_mark) {
                    return Ok(rest[..end].to_string());
                }
            }
            return Err(AdapterError::Compile(
                coreflow_ir::i18n::tr(
                    "JS 覆写脚本未输出有效结果标记",
                    "The JS override did not print a valid result marker",
                )
                .to_string(),
            ));
        } else {
            let detail = stderr.trim();
            return Err(AdapterError::Compile(coreflow_ir::trf!(
                "JS 覆写脚本执行失败 ({rt_name}): {detail}",
                "The JS override failed ({rt_name}): {detail}"
            )));
        }
    }

    Err(AdapterError::Compile(
        if strict {
            coreflow_ir::i18n::tr(
                "系统提权模式下 JS 覆写只能在 Deno 沙箱中执行：请把 Deno 安装到系统目录（如 /usr/local/bin 或 %ProgramFiles%\\Deno）后重试",
                "In privileged mode JS overrides only run in the Deno sandbox: install Deno into a system location (e.g. /usr/local/bin or %ProgramFiles%\\Deno) and retry",
            )
        } else {
            coreflow_ir::i18n::tr(
                "当前系统未检测到 Deno、QuickJS (qjs) 或 Node.js 运行时，无法执行 JS 覆写脚本",
                "No Deno, QuickJS (qjs) or Node.js runtime was found, so the JS override cannot run",
            )
        }
        .to_string(),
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
            Err(err)
                if !cfg!(target_os = "macos")
                    && (err.to_string().contains("未检测到 Deno")
                        || err.to_string().contains("No Deno")) =>
            {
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
