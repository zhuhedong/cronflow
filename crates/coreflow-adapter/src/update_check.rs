//! CoreFlow application update check against GitHub Releases.
//!
//! Runs in the desktop client process: checking for updates needs no privileges, so it never goes
//! through the root / LocalSystem daemon.

use std::time::Duration;

use coreflow_ir::{AppUpdateStatus, COREFLOW_RELEASE_REPO, trf};

fn http_client(proxy_port: Option<u16>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("CoreFlow/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15));
    builder = match proxy_port.filter(|&p| p > 0) {
        Some(port) => builder.proxy(
            reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
                .map_err(|e| e.to_string())?,
        ),
        None => builder.no_proxy(),
    };
    builder.build().map_err(|e| e.to_string())
}

/// Checks GitHub Releases of [`COREFLOW_RELEASE_REPO`] for a newer CoreFlow version, trying the
/// local proxy port first, then a direct connection and finally the optional `https://` mirror.
pub async fn check_app_update(
    current_version: &str,
    mirror_prefix: Option<&str>,
    proxy_port: Option<u16>,
) -> Result<AppUpdateStatus, String> {
    let repo = COREFLOW_RELEASE_REPO;
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let mut candidates: Vec<(String, Option<u16>)> = Vec::new();
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        candidates.push((api_url.clone(), Some(port)));
    }
    candidates.push((api_url.clone(), None));
    if let Some(mirror) = mirror_prefix
        .map(str::trim)
        .filter(|m| m.starts_with("https://"))
    {
        candidates.push((format!("{}/{api_url}", mirror.trim_end_matches('/')), None));
    }

    let mut last_err = String::new();
    let mut json: Option<serde_json::Value> = None;
    for (url, port) in candidates {
        let client = http_client(port)?;
        match client
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json().await {
                Ok(value) => {
                    json = Some(value);
                    break;
                }
                Err(e) => {
                    last_err = trf!(
                        "解析 GitHub Release 响应失败: {e}",
                        "Failed to parse the GitHub Release response: {e}"
                    )
                }
            },
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                last_err = trf!(
                    "发布仓库 {repo} 不存在、为私有仓库或尚无正式版本，无法检查更新",
                    "The release repository {repo} does not exist, is private or has no release yet, so updates cannot be checked"
                );
            }
            Ok(resp) => {
                let status = resp.status();
                last_err = trf!(
                    "GitHub API 返回 HTTP {status}",
                    "The GitHub API returned HTTP {status}"
                );
            }
            Err(e) => {
                last_err = trf!(
                    "请求 GitHub API 失败: {e}",
                    "Request to the GitHub API failed: {e}"
                )
            }
        }
    }
    let json = json.ok_or(last_err)?;

    let raw_tag = json["tag_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            coreflow_ir::i18n::tr(
                "GitHub Release 响应缺少有效的 tag_name 版本号",
                "The GitHub Release response has no valid tag_name",
            )
            .to_string()
        })?;
    let latest_tag = raw_tag.trim_start_matches(['v', 'V']).to_string();
    let cur_clean = current_version.trim().trim_start_matches(['v', 'V']);
    let release_url = json["html_url"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases"));
    Ok(AppUpdateStatus {
        current_version: cur_clean.to_string(),
        update_available: is_semver_newer(&latest_tag, cur_clean),
        latest_version: latest_tag,
        release_url,
        release_notes: json["body"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(400)
            .collect(),
    })
}

/// SemVer 2.0 comparison supporting prerelease ordering (`1.0.0 > 1.0.0-rc.1 > 1.0.0-beta.2`).
pub fn is_semver_newer(latest: &str, current: &str) -> bool {
    #[derive(PartialEq, Eq)]
    enum PreId<'a> {
        Num(u64),
        Str(&'a str),
    }

    fn parse_semver(s: &str) -> ((u64, u64, u64), Option<Vec<PreId<'_>>>) {
        let stripped = s.trim().trim_start_matches(['v', 'V']);
        let without_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut nums = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        let major = nums.next().unwrap_or(0);
        let minor = nums.next().unwrap_or(0);
        let patch = nums.next().unwrap_or(0);
        let pre_ids = pre.map(|p| {
            p.split('.')
                .map(|id| match id.parse::<u64>() {
                    Ok(n) => PreId::Num(n),
                    Err(_) => PreId::Str(id),
                })
                .collect()
        });
        ((major, minor, patch), pre_ids)
    }

    let (l_core, l_pre) = parse_semver(latest);
    let (c_core, c_pre) = parse_semver(current);
    if l_core != c_core {
        return l_core > c_core;
    }
    match (l_pre, c_pre) {
        (None, Some(_)) => true, // Stable release is newer than prerelease of same version
        (Some(_), None) => false, // Prerelease is older than stable release
        (None, None) => false,
        (Some(lp), Some(cp)) => {
            for (a, b) in lp.iter().zip(cp.iter()) {
                match (a, b) {
                    (PreId::Num(x), PreId::Num(y)) if x != y => return x > y,
                    (PreId::Str(x), PreId::Str(y)) if x != y => return x > y,
                    (PreId::Num(_), PreId::Str(_)) => return false,
                    (PreId::Str(_), PreId::Num(_)) => return true,
                    _ => {}
                }
            }
            lp.len() > cp.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_and_release_repo() {
        assert!(is_semver_newer("0.2.0", "0.1.0"));
        assert!(is_semver_newer("v1.0.0", "0.9.9"));
        assert!(!is_semver_newer("0.1.0", "0.1.0"));
        assert!(is_semver_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_semver_newer("1.0.0-rc.1", "1.0.0"));
        assert!(is_semver_newer("1.0.0-beta.2", "1.0.0-beta.1"));
        assert!(!is_semver_newer("1.0.0-beta.1", "1.0.0-beta.2"));
        assert!(COREFLOW_RELEASE_REPO.contains('/'));
        assert!(!COREFLOW_RELEASE_REPO.contains("coreflow-proxy/coreflow"));
    }
}
