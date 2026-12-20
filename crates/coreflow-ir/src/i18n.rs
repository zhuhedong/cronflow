//! Process-wide language selection for user-facing messages produced by the backend crates
//! (`coreflow-ir`, `coreflow-adapter`, `coreflow-divert`, `coreflow-service`).
//!
//! The GUI sets it from `ConfigOverride.ui_language`; the daemon sets it from the client's
//! `AuthHello { ui_language }` / `SetMessageLanguage` request.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageLang {
    #[default]
    Zh,
    En,
}

impl MessageLang {
    /// Parses a BCP-47 / locale code (`"en"`, `"en-US"`, `"zh-CN"`); anything that is not English
    /// falls back to Chinese.
    pub fn from_code(code: &str) -> Self {
        let lower = code.trim().to_ascii_lowercase();
        if lower == "en"
            || lower == "english"
            || lower.starts_with("en-")
            || lower.starts_with("en_")
        {
            Self::En
        } else {
            Self::Zh
        }
    }
}

static MESSAGE_LANG: AtomicU8 = AtomicU8::new(0);

pub fn set_message_lang(lang: MessageLang) {
    MESSAGE_LANG.store(lang as u8, Ordering::Relaxed);
}

pub fn set_message_lang_code(code: &str) {
    set_message_lang(MessageLang::from_code(code));
}

pub fn message_lang() -> MessageLang {
    match MESSAGE_LANG.load(Ordering::Relaxed) {
        1 => MessageLang::En,
        _ => MessageLang::Zh,
    }
}

/// Picks the Chinese or English variant of a static message.
#[inline]
pub fn tr<'a>(zh: &'a str, en: &'a str) -> &'a str {
    match message_lang() {
        MessageLang::En => en,
        MessageLang::Zh => zh,
    }
}

/// `format!` counterpart of [`tr`]: `trf!("节点「{name}」", "Node \"{name}\"")`.
#[macro_export]
macro_rules! trf {
    ($zh:literal, $en:literal $(, $args:expr)* $(,)?) => {
        match $crate::i18n::message_lang() {
            $crate::i18n::MessageLang::En => format!($en $(, $args)*),
            $crate::i18n::MessageLang::Zh => format!($zh $(, $args)*),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_codes_and_switches_messages() {
        assert_eq!(MessageLang::from_code("en-US"), MessageLang::En);
        assert_eq!(MessageLang::from_code("EN_gb"), MessageLang::En);
        assert_eq!(MessageLang::from_code("zh-CN"), MessageLang::Zh);
        assert_eq!(MessageLang::from_code(""), MessageLang::Zh);

        set_message_lang(MessageLang::En);
        let n = 2;
        assert_eq!(tr("中文", "English"), "English");
        assert_eq!(trf!("共 {n} 项", "{n} items"), "2 items");
        set_message_lang(MessageLang::Zh);
        assert_eq!(trf!("共 {n} 项", "{n} items"), "共 2 项");
    }
}
