//! Built-in Theme Hub (`theme_hub`) providing 6 curated dual-mode (Light + Dark) color themes
//! plus live hot-reloading of custom `.json` theme files in `~/Library/Application Support/CoreFlow/themes/`.
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

use coreflow_ir::CoreFlowStore;
use gpui_kit::component::theme::{Theme, ThemeMode, ThemeRegistry};
use gpui_kit::*;
use parking_lot::RwLock;

const MAX_CUSTOM_THEME_FILE_BYTES: u64 = 1024 * 1024;
static BUILTINS_LOADED: AtomicBool = AtomicBool::new(false);
static CUSTOM_THEME_NAMES: RwLock<Vec<String>> = RwLock::new(Vec::new());

#[derive(Debug, Clone, Copy)]
pub struct ThemeFamilyPreset {
    pub id: &'static str,
    pub display_zh: &'static str,
    pub display_en: &'static str,
    pub light_name: &'static str,
    pub dark_name: &'static str,
    pub swatch_hex: u32,
}

pub const THEME_HUB_FAMILIES: &[ThemeFamilyPreset] = &[
    ThemeFamilyPreset {
        id: "Default",
        display_zh: "极简中性 (Default)",
        display_en: "Default Neutral",
        light_name: "Default Light",
        dark_name: "Default Dark",
        swatch_hex: 0x18181b,
    },
    ThemeFamilyPreset {
        id: "Clash Party Ocean",
        display_zh: "海盐深蓝 (Party Ocean)",
        display_en: "Party Ocean",
        light_name: "Party Ocean Light",
        dark_name: "Party Ocean Dark",
        swatch_hex: 0x2563eb,
    },
    ThemeFamilyPreset {
        id: "Catppuccin",
        display_zh: "猫布奇诺 (Catppuccin)",
        display_en: "Catppuccin",
        light_name: "Catppuccin Latte",
        dark_name: "Catppuccin Mocha",
        swatch_hex: 0x8839ef,
    },
    ThemeFamilyPreset {
        id: "Nord Frost",
        display_zh: "北欧极光 (Nord Frost)",
        display_en: "Nord Frost",
        light_name: "Nord Snow",
        dark_name: "Nord Polar",
        swatch_hex: 0x5e81ac,
    },
    ThemeFamilyPreset {
        id: "Rose Pine",
        display_zh: "玫瑰松木 (Rosé Pine)",
        display_en: "Rosé Pine",
        light_name: "Rose Pine Dawn",
        dark_name: "Rose Pine Moon",
        swatch_hex: 0xd7827e,
    },
    ThemeFamilyPreset {
        id: "Emerald Matrix",
        display_zh: "翡翠极客 (Emerald)",
        display_en: "Emerald Matrix",
        light_name: "Emerald Mint",
        dark_name: "Emerald Matrix",
        swatch_hex: 0x10b981,
    },
];

const BUILTIN_THEME_HUB_JSON: &str = r##"{
  "name": "CoreFlow Theme Hub",
  "author": "CoreFlow",
  "themes": [
    {
      "name": "Party Ocean Light",
      "mode": "light",
      "colors": {
        "background": "#f8fafc",
        "foreground": "#0f172a",
        "border": "#e2e8f0",
        "primary.background": "#2563eb",
        "primary.foreground": "#ffffff",
        "primary.hover.background": "#1d4ed8",
        "secondary.background": "#eff6ff",
        "secondary.foreground": "#1e3a8a",
        "muted.background": "#f1f5f9",
        "muted.foreground": "#64748b",
        "accent.background": "#dbeafe",
        "accent.foreground": "#1e40af",
        "list.background": "#ffffff",
        "list.even.background": "#f8fafc",
        "sidebar.background": "#f1f5f9",
        "title_bar.background": "#f8fafc"
      }
    },
    {
      "name": "Party Ocean Dark",
      "mode": "dark",
      "colors": {
        "background": "#0b1120",
        "foreground": "#f1f5f9",
        "border": "#1e293b",
        "primary.background": "#3b82f6",
        "primary.foreground": "#ffffff",
        "primary.hover.background": "#60a5fa",
        "secondary.background": "#152036",
        "secondary.foreground": "#e2e8f0",
        "muted.background": "#1e293b",
        "muted.foreground": "#94a3b8",
        "accent.background": "#1e3a8a",
        "accent.foreground": "#dbeafe",
        "list.background": "#0f172a",
        "list.even.background": "#111a2e",
        "sidebar.background": "#090e1a",
        "title_bar.background": "#0b1120"
      }
    },
    {
      "name": "Catppuccin Latte",
      "mode": "light",
      "colors": {
        "background": "#eff1f5",
        "foreground": "#4c4f69",
        "border": "#ccd0da",
        "primary.background": "#8839ef",
        "primary.foreground": "#eff1f5",
        "primary.hover.background": "#7287fd",
        "secondary.background": "#e6e9ef",
        "secondary.foreground": "#4c4f69",
        "muted.background": "#dce0e8",
        "muted.foreground": "#6c6f85",
        "list.background": "#f5f7fa",
        "sidebar.background": "#e6e9ef",
        "title_bar.background": "#eff1f5"
      }
    },
    {
      "name": "Catppuccin Mocha",
      "mode": "dark",
      "colors": {
        "background": "#1e1e2e",
        "foreground": "#cdd6f4",
        "border": "#313244",
        "primary.background": "#cba6f7",
        "primary.foreground": "#11111b",
        "primary.hover.background": "#b4befe",
        "secondary.background": "#262639",
        "secondary.foreground": "#cdd6f4",
        "muted.background": "#313244",
        "muted.foreground": "#a6adc8",
        "list.background": "#181825",
        "sidebar.background": "#181825",
        "title_bar.background": "#1e1e2e"
      }
    },
    {
      "name": "Nord Snow",
      "mode": "light",
      "colors": {
        "background": "#eceff4",
        "foreground": "#2e3440",
        "border": "#d8dee9",
        "primary.background": "#5e81ac",
        "primary.foreground": "#eceff4",
        "primary.hover.background": "#81a1c1",
        "secondary.background": "#e5e9f0",
        "secondary.foreground": "#3b4252",
        "muted.background": "#d8dee9",
        "muted.foreground": "#4c566a",
        "list.background": "#f4f6f9",
        "sidebar.background": "#e5e9f0",
        "title_bar.background": "#eceff4"
      }
    },
    {
      "name": "Nord Polar",
      "mode": "dark",
      "colors": {
        "background": "#2e3440",
        "foreground": "#eceff4",
        "border": "#434c5e",
        "primary.background": "#88c0d0",
        "primary.foreground": "#2e3440",
        "primary.hover.background": "#81a1c1",
        "secondary.background": "#3b4252",
        "secondary.foreground": "#e5e9f0",
        "muted.background": "#434c5e",
        "muted.foreground": "#d8dee9",
        "list.background": "#292e39",
        "sidebar.background": "#272c36",
        "title_bar.background": "#2e3440"
      }
    },
    {
      "name": "Rose Pine Dawn",
      "mode": "light",
      "colors": {
        "background": "#faf4ed",
        "foreground": "#575279",
        "border": "#dfdad9",
        "primary.background": "#d7827e",
        "primary.foreground": "#faf4ed",
        "primary.hover.background": "#b4637a",
        "secondary.background": "#f2e9e1",
        "secondary.foreground": "#575279",
        "muted.background": "#f2e9e1",
        "muted.foreground": "#797593",
        "list.background": "#fffaf3",
        "sidebar.background": "#f2e9e1",
        "title_bar.background": "#faf4ed"
      }
    },
    {
      "name": "Rose Pine Moon",
      "mode": "dark",
      "colors": {
        "background": "#232136",
        "foreground": "#e0def4",
        "border": "#393552",
        "primary.background": "#ea9a97",
        "primary.foreground": "#191724",
        "primary.hover.background": "#eb6f92",
        "secondary.background": "#2a273f",
        "secondary.foreground": "#e0def4",
        "muted.background": "#393552",
        "muted.foreground": "#908caa",
        "list.background": "#1f1d2e",
        "sidebar.background": "#191724",
        "title_bar.background": "#232136"
      }
    },
    {
      "name": "Emerald Mint",
      "mode": "light",
      "colors": {
        "background": "#f4fbf8",
        "foreground": "#064e3b",
        "border": "#d1fae5",
        "primary.background": "#059669",
        "primary.foreground": "#ffffff",
        "primary.hover.background": "#047857",
        "secondary.background": "#ecfdf5",
        "secondary.foreground": "#065f46",
        "muted.background": "#e6f7f0",
        "muted.foreground": "#4b6b60",
        "list.background": "#ffffff",
        "sidebar.background": "#ecf8f3",
        "title_bar.background": "#f4fbf8"
      }
    },
    {
      "name": "Emerald Matrix",
      "mode": "dark",
      "colors": {
        "background": "#091410",
        "foreground": "#ecfdf5",
        "border": "#163026",
        "primary.background": "#10b981",
        "primary.foreground": "#052e16",
        "primary.hover.background": "#34d399",
        "secondary.background": "#10241c",
        "secondary.foreground": "#d1fae5",
        "muted.background": "#163026",
        "muted.foreground": "#86aa9b",
        "list.background": "#0c1b15",
        "sidebar.background": "#07100c",
        "title_bar.background": "#091410"
      }
    }
  ]
}"##;

#[derive(serde::Deserialize)]
struct CustomThemeManifest {
    #[serde(default)]
    themes: Vec<CustomThemeEntry>,
}

#[derive(serde::Deserialize)]
struct CustomThemeEntry {
    #[serde(default)]
    name: String,
}

/// Reads and pre-validates user `.json` theme files (capped at 1 MiB each) from `themes/`
/// without touching GPUI state, suitable for background worker execution.
pub fn read_custom_theme_files_from_disk() -> Vec<(String, Vec<String>)> {
    let custom_dir = CoreFlowStore::default_data_dir().join("themes");
    let _ = fs::create_dir_all(&custom_dir);

    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&custom_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CUSTOM_THEME_FILE_BYTES {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<CustomThemeManifest>(&raw) else {
            continue;
        };
        let names: Vec<String> = manifest
            .themes
            .into_iter()
            .map(|t| t.name.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
        if !names.is_empty() {
            out.push((raw, names));
        }
    }
    out
}

/// Applies pre-read custom theme payloads onto GPUI's `ThemeRegistry` in a single pass.
pub fn apply_custom_theme_files(files: Vec<(String, Vec<String>)>, cx: &mut App) -> usize {
    let builtin_names: std::collections::HashSet<&str> = THEME_HUB_FAMILIES
        .iter()
        .flat_map(|f| [f.light_name, f.dark_name])
        .collect();

    let mut discovered = Vec::new();
    for (raw, names) in files {
        if ThemeRegistry::global_mut(cx)
            .load_themes_from_str(&raw)
            .is_ok()
        {
            for trimmed in names {
                if !builtin_names.contains(trimmed.as_str())
                    && !discovered
                        .iter()
                        .any(|n: &String| n.eq_ignore_ascii_case(&trimmed))
                {
                    discovered.push(trimmed);
                }
            }
        }
    }
    discovered.sort();
    let count = discovered.len();
    *CUSTOM_THEME_NAMES.write() = discovered;
    count
}

/// Returns the names of custom themes loaded from `~/Library/Application Support/CoreFlow/themes/*.json`.
pub fn list_custom_theme_names() -> Vec<String> {
    CUSTOM_THEME_NAMES.read().clone()
}

/// Reloads user `.json` theme files (capped at 1 MiB each) from `themes/`.
pub fn reload_custom_themes(cx: &mut App) -> usize {
    let files = read_custom_theme_files_from_disk();
    apply_custom_theme_files(files, cx)
}

/// Registers CoreFlow's built-in Theme Hub presets and loads custom user themes.
pub fn init_theme_hub(cx: &mut App) {
    if !BUILTINS_LOADED.swap(true, Ordering::SeqCst) {
        let _ = ThemeRegistry::global_mut(cx).load_themes_from_str(BUILTIN_THEME_HUB_JSON);
    }
    let _ = reload_custom_themes(cx);
}

/// Applies the requested theme family (`id`, or custom theme name) and appearance preference (`"system"` / `"light"` / `"dark"`).
pub fn apply_theme_selection(
    family_id: &str,
    mode_pref: &str,
    mut window: Option<&mut Window>,
    cx: &mut App,
) {
    if !BUILTINS_LOADED.swap(true, Ordering::SeqCst) {
        let _ = ThemeRegistry::global_mut(cx).load_themes_from_str(BUILTIN_THEME_HUB_JSON);
    }

    if let Some(preset) = THEME_HUB_FAMILIES
        .iter()
        .find(|f| f.id.eq_ignore_ascii_case(family_id))
    {
        let light_cfg = ThemeRegistry::global(cx)
            .themes()
            .get(&SharedString::from(preset.light_name))
            .cloned();
        let dark_cfg = ThemeRegistry::global(cx)
            .themes()
            .get(&SharedString::from(preset.dark_name))
            .cloned();

        if let Some(l) = light_cfg {
            Theme::global_mut(cx).light_theme = l;
        }
        if let Some(d) = dark_cfg {
            Theme::global_mut(cx).dark_theme = d;
        }
    } else if let Some(custom_cfg) = ThemeRegistry::global(cx)
        .themes()
        .get(&SharedString::from(family_id.to_string()))
        .cloned()
    {
        // Custom single theme overrides both light & dark slots so selecting it always takes effect.
        Theme::global_mut(cx).light_theme = custom_cfg.clone();
        Theme::global_mut(cx).dark_theme = custom_cfg;
    } else {
        let preset = &THEME_HUB_FAMILIES[0];
        let light_cfg = ThemeRegistry::global(cx)
            .themes()
            .get(&SharedString::from(preset.light_name))
            .cloned();
        let dark_cfg = ThemeRegistry::global(cx)
            .themes()
            .get(&SharedString::from(preset.dark_name))
            .cloned();
        if let Some(l) = light_cfg {
            Theme::global_mut(cx).light_theme = l;
        }
        if let Some(d) = dark_cfg {
            Theme::global_mut(cx).dark_theme = d;
        }
    }

    match mode_pref.trim().to_ascii_lowercase().as_str() {
        "light" => {
            Theme::change(ThemeMode::Light, window.as_deref_mut(), cx);
        }
        "dark" => {
            Theme::change(ThemeMode::Dark, window.as_deref_mut(), cx);
        }
        _ => {
            Theme::sync_system_appearance(window, cx);
        }
    }
    cx.refresh_windows();
}
