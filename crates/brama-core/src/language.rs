// SPDX-License-Identifier: GPL-3.0-or-later
//! The interface language: which environment the process needs so that
//! gettext (ours, GTK's and libadwaita's) uses the chosen language.
//!
//! - `LANGUAGE` picks the catalogue, but GNU gettext ignores it when the
//!   messages locale is `C`, `C.UTF-8`, `POSIX`, unset or not installed
//!   (docs/recon.md §11.1). Then `LC_MESSAGES` is pointed at an installed
//!   UTF-8 locale; formats of dates and numbers keep the system's.
//! - The variables are set by starting the program again with them, before
//!   GTK starts (§11.1): changing the environment of a running process with
//!   GLib's threads is not safe.
//! - The system's own values are kept in `BRAMA_SYSTEM_*` across that start,
//!   so «Same as system» and later restarts work from them.

/// The languages of the interface: code and the name in that language.
/// The empty code is «Same as system».
pub const LANGUAGES: &[(&str, &str)] = &[
    ("uk", "Українська"),
    ("en", "English"),
    ("de", "Deutsch"),
    ("fr", "Français"),
    ("es", "Español"),
    ("it", "Italiano"),
    ("pl", "Polski"),
    ("pt", "Português"),
];

/// Locales tried for `LC_MESSAGES`, the chosen language's first. Any
/// installed UTF-8 locale other than `C` lets `LANGUAGE` work.
const LOCALES: &[(&str, &[&str])] = &[
    ("uk", &["uk_UA.UTF-8"]),
    ("en", &["en_US.UTF-8", "en_GB.UTF-8"]),
    ("de", &["de_DE.UTF-8", "de_AT.UTF-8", "de_CH.UTF-8"]),
    (
        "fr",
        &["fr_FR.UTF-8", "fr_BE.UTF-8", "fr_CA.UTF-8", "fr_CH.UTF-8"],
    ),
    ("es", &["es_ES.UTF-8", "es_MX.UTF-8", "es_AR.UTF-8"]),
    ("it", &["it_IT.UTF-8", "it_CH.UTF-8"]),
    ("pl", &["pl_PL.UTF-8"]),
    ("pt", &["pt_PT.UTF-8", "pt_BR.UTF-8"]),
];

/// The marker that the `BRAMA_SYSTEM_*` variables hold the system's values.
pub const SYSTEM_MARKER: &str = "BRAMA_SYSTEM_LOCALE";

/// The variables that decide the language of messages, by precedence.
pub const VARIABLES: [&str; 4] = ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"];

/// Where the system's value of `variable` is kept.
pub fn saved_name(variable: &str) -> String {
    format!("BRAMA_SYSTEM_{variable}")
}

pub fn is_known(code: &str) -> bool {
    LANGUAGES.iter().any(|(c, _)| *c == code)
}

/// Every candidate for `LC_MESSAGES`: the chosen language's, then English,
/// then the others.
pub fn candidate_locales(code: &str) -> Vec<&'static str> {
    let mut order: Vec<&str> = vec![code, "en"];
    order.extend(LOCALES.iter().map(|(c, _)| *c));
    let mut locales = Vec::new();
    for language in order {
        for (c, list) in LOCALES {
            if *c == language {
                for locale in *list {
                    if !locales.contains(locale) {
                        locales.push(*locale);
                    }
                }
            }
        }
    }
    locales
}

/// The locale variables of a process; `None` is unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocaleEnv {
    pub language: Option<String>,
    pub lc_all: Option<String>,
    pub lc_messages: Option<String>,
    pub lang: Option<String>,
}

impl LocaleEnv {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            language: get("LANGUAGE"),
            lc_all: get("LC_ALL"),
            lc_messages: get("LC_MESSAGES"),
            lang: get("LANG"),
        }
    }

    pub fn get(&self, variable: &str) -> Option<&str> {
        match variable {
            "LANGUAGE" => self.language.as_deref(),
            "LC_ALL" => self.lc_all.as_deref(),
            "LC_MESSAGES" => self.lc_messages.as_deref(),
            "LANG" => self.lang.as_deref(),
            _ => None,
        }
    }

    /// The locale messages come from, as setlocale resolves it: `LC_ALL`,
    /// then `LC_MESSAGES`, then `LANG`; empty values do not count.
    pub fn messages_locale(&self) -> Option<&str> {
        [&self.lc_all, &self.lc_messages, &self.lang]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .find(|value| !value.is_empty())
    }
}

/// A locale name as `locale -a` lists it: the codeset in lower case without
/// dashes («uk_UA.UTF-8» → «uk_UA.utf8»).
pub fn normalize_locale(name: &str) -> String {
    let (base, modifier) = match name.split_once('@') {
        Some((base, modifier)) => (base, Some(modifier)),
        None => (name, None),
    };
    let mut normalized = match base.split_once('.') {
        Some((language, codeset)) => {
            let codeset: String = codeset
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            format!("{language}.{codeset}")
        }
        None => base.to_owned(),
    };
    if let Some(modifier) = modifier {
        normalized.push('@');
        normalized.push_str(modifier);
    }
    normalized
}

/// `C`, `POSIX` and `C.<codeset>`: gettext translates nothing in them.
pub fn is_c_locale(locale: &str) -> bool {
    locale.is_empty() || locale == "C" || locale == "POSIX" || locale.starts_with("C.")
}

/// The environment for `choice` («» = the system's), from the system's own
/// values. `installed` tells whether a locale exists on this computer.
pub fn plan(choice: &str, system: &LocaleEnv, installed: impl Fn(&str) -> bool) -> LocaleEnv {
    if choice.is_empty() || !is_known(choice) {
        return system.clone();
    }
    let mut env = system.clone();
    env.language = Some(choice.to_owned());

    let works = system
        .messages_locale()
        .is_some_and(|locale| !is_c_locale(locale) && installed(locale));
    if works {
        return env;
    }
    let Some(locale) = candidate_locales(choice)
        .into_iter()
        .find(|locale| installed(locale))
    else {
        // Nothing to point LC_MESSAGES at: the interface stays in English.
        return env;
    };
    // LC_ALL would override LC_MESSAGES: its value moves to LANG, so the
    // other categories (formats) keep it.
    if let Some(all) = env.lc_all.take().filter(|value| !value.is_empty()) {
        env.lang = Some(all);
    }
    env.lc_messages = Some(locale.to_owned());
    env
}

/// The package with the standard GTK and libadwaita translations of a
/// language on Ubuntu (docs/recon.md §11.2); `None` for English.
pub fn toolkit_package(code: &str) -> Option<String> {
    if code.is_empty() || code == "en" {
        return None;
    }
    Some(format!("language-pack-gnome-{code}"))
}

/// The files whose presence shows that libadwaita is translated to `code`.
pub fn toolkit_catalogues(code: &str) -> Vec<String> {
    ["/usr/share/locale-langpack", "/usr/share/locale"]
        .iter()
        .map(|dir| format!("{dir}/{code}/LC_MESSAGES/libadwaita.mo"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(lang: Option<&str>) -> LocaleEnv {
        LocaleEnv {
            lang: lang.map(str::to_owned),
            ..LocaleEnv::default()
        }
    }

    fn installed(list: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |locale| list.contains(&locale)
    }

    #[test]
    fn system_choice_keeps_everything() {
        let system = LocaleEnv {
            language: Some("uk:en".into()),
            lang: Some("uk_UA.UTF-8".into()),
            ..LocaleEnv::default()
        };
        assert_eq!(plan("", &system, installed(&[])), system);
        assert_eq!(plan("xx", &system, installed(&[])), system);
    }

    #[test]
    fn real_locale_needs_only_language() {
        let system = env(Some("en_US.UTF-8"));
        let planned = plan("de", &system, installed(&["en_US.UTF-8"]));
        assert_eq!(planned.language.as_deref(), Some("de"));
        assert_eq!(planned.lang.as_deref(), Some("en_US.UTF-8"));
        assert_eq!(planned.lc_messages, None);
    }

    #[test]
    fn c_locale_gets_messages_locale() {
        for system in [env(Some("C.UTF-8")), env(Some("C")), env(None)] {
            let planned = plan("uk", &system, installed(&["en_US.UTF-8", "uk_UA.UTF-8"]));
            assert_eq!(planned.language.as_deref(), Some("uk"));
            assert_eq!(planned.lc_messages.as_deref(), Some("uk_UA.UTF-8"));
            // Formats stay as they were.
            assert_eq!(planned.lang, system.lang);
        }
        // The language's own locale is missing: any other one works.
        let planned = plan("de", &env(Some("C.UTF-8")), installed(&["uk_UA.UTF-8"]));
        assert_eq!(planned.lc_messages.as_deref(), Some("uk_UA.UTF-8"));
        let planned = plan(
            "de",
            &env(Some("C.UTF-8")),
            installed(&["uk_UA.UTF-8", "en_US.UTF-8"]),
        );
        assert_eq!(planned.lc_messages.as_deref(), Some("en_US.UTF-8"));
    }

    #[test]
    fn locale_not_installed_counts_as_c() {
        let planned = plan("pl", &env(Some("de_DE.UTF-8")), installed(&["en_US.UTF-8"]));
        assert_eq!(planned.lc_messages.as_deref(), Some("en_US.UTF-8"));
        assert_eq!(planned.lang.as_deref(), Some("de_DE.UTF-8"));
    }

    #[test]
    fn lc_all_moves_to_lang() {
        let system = LocaleEnv {
            lc_all: Some("C.UTF-8".into()),
            lang: Some("uk_UA.UTF-8".into()),
            ..LocaleEnv::default()
        };
        let planned = plan("fr", &system, installed(&["uk_UA.UTF-8"]));
        assert_eq!(planned.lc_all, None);
        assert_eq!(planned.lang.as_deref(), Some("C.UTF-8"));
        assert_eq!(planned.lc_messages.as_deref(), Some("uk_UA.UTF-8"));
        // LC_MESSAGES of the system is overridden by LC_ALL, so it does not
        // count.
        let system = LocaleEnv {
            lc_all: Some("C".into()),
            lc_messages: Some("uk_UA.UTF-8".into()),
            ..LocaleEnv::default()
        };
        let planned = plan("uk", &system, installed(&["uk_UA.UTF-8"]));
        assert_eq!(planned.lc_messages.as_deref(), Some("uk_UA.UTF-8"));
        assert_eq!(planned.lc_all, None);
    }

    #[test]
    fn nothing_installed_sets_only_language() {
        let planned = plan("it", &env(Some("C.UTF-8")), installed(&[]));
        assert_eq!(planned.language.as_deref(), Some("it"));
        assert_eq!(planned.lc_messages, None);
        assert_eq!(planned.lang.as_deref(), Some("C.UTF-8"));
    }

    #[test]
    fn planning_again_changes_nothing() {
        let system = env(Some("C.UTF-8"));
        let list = installed(&["en_US.UTF-8"]);
        let once = plan("es", &system, &list);
        // A second start plans from the same system values.
        assert_eq!(plan("es", &system, &list), once);
    }

    #[test]
    fn locale_names_as_listed() {
        assert_eq!(normalize_locale("uk_UA.UTF-8"), "uk_UA.utf8");
        assert_eq!(normalize_locale("uk_UA.utf8"), "uk_UA.utf8");
        assert_eq!(normalize_locale("sr_RS.UTF-8@latin"), "sr_RS.utf8@latin");
        assert_eq!(normalize_locale("C"), "C");
        assert_eq!(normalize_locale("de_DE.ISO-8859-1"), "de_DE.iso88591");
    }

    #[test]
    fn helpers() {
        assert!(is_c_locale("C") && is_c_locale("C.UTF-8") && is_c_locale("POSIX"));
        assert!(!is_c_locale("en_US.UTF-8"));
        assert_eq!(candidate_locales("pl")[0], "pl_PL.UTF-8");
        assert_eq!(candidate_locales("pl")[1], "en_US.UTF-8");
        assert_eq!(candidate_locales("en")[0], "en_US.UTF-8");
        assert_eq!(
            toolkit_package("de").as_deref(),
            Some("language-pack-gnome-de")
        );
        assert_eq!(toolkit_package("en"), None);
        assert!(LANGUAGES.iter().all(|(code, _)| is_known(code)));
        assert_eq!(saved_name("LANG"), "BRAMA_SYSTEM_LANG");
    }
}
