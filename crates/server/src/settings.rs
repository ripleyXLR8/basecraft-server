//! The server's settings (ADM-01, docs/admin/settings.md): one JSON file
//! read at start (`--config FILE`) and rewritten when the Admin API or
//! `fmsadmin set` changes a setting. Command-line options override the
//! file for one run. The `general` and `security` sections use the
//! Admin API's names (public Claris documentation).

use std::path::Path;

use serde_json::{Value as Json, json};

#[derive(Clone, Copy)]
enum Kind {
    Int(u64, u64),
    Bool,
    /// A string or null.
    Text,
    /// A list of strings.
    List,
}

/// Every setting: section, name, kind, default.
const SPEC: &[(&str, &str, Kind)] = &[
    ("server", "name", Kind::Text),
    ("server", "bind", Kind::Text),
    ("server", "port", Kind::Int(1, 65535)),
    ("server", "httpsPort", Kind::Int(0, 65535)),
    ("server", "databases", Kind::Text),
    ("server", "backups", Kind::Text),
    ("server", "schedules", Kind::Text),
    ("server", "scriptsDir", Kind::Text),
    ("server", "additionalDatabases", Kind::List),
    ("server", "progressive", Kind::Text),
    ("server", "progressiveMinutes", Kind::Int(0, 100_000)),
    ("server", "giopFragment", Kind::Int(0, 1 << 30)),
    ("server", "earKeys", Kind::Text),
    ("server", "certs", Kind::Text),
    ("server", "certsSecret", Kind::Text),
    ("server", "admin", Kind::Text),
    ("server", "logs", Kind::Text),
    ("server", "tlsCert", Kind::Text),
    ("server", "tlsKey", Kind::Text),
    ("server", "tlsSelfSigned", Kind::Bool),
    ("server", "httpsTunnel", Kind::Bool),
    ("server", "maxBodyMB", Kind::Int(1, 1 << 20)),
    ("general", "cacheSize", Kind::Int(64, 1 << 20)),
    ("general", "maxFiles", Kind::Int(1, 256)),
    ("general", "maxProConnections", Kind::Int(0, 2000)),
    ("general", "maxPSOS", Kind::Int(0, 500)),
    ("general", "openDatabasesOnStart", Kind::Bool),
    ("general", "onlyOpenLastOpenedDatabases", Kind::Bool),
    ("general", "useSchedules", Kind::Bool),
    ("general", "autostartDBS", Kind::Bool),
    ("general", "autostartWPE", Kind::Bool),
    ("general", "autostartAIServer", Kind::Bool),
    ("security", "requireSecureDB", Kind::Bool),
    ("security", "denyGuestAndAutoLogin", Kind::Bool),
    ("security", "allowIP", Kind::List),
    ("security", "denyIP", Kind::List),
    ("security", "idleMinutes", Kind::Int(0, 100_000)),
    ("security", "listAllFiles", Kind::Bool),
    ("security", "lockout", Kind::Int(0, 1000)),
    ("security", "lockoutMinutes", Kind::Int(0, 100_000)),
    ("dataAPI", "enabled", Kind::Bool),
    ("dataAPI", "maxSessions", Kind::Int(1, 100_000)),
    ("email", "notifications", Kind::Bool),
    ("email", "smtpServer", Kind::Text),
    ("email", "smtpPort", Kind::Int(1, 65535)),
    ("email", "smtpSecurity", Kind::Text),
    ("email", "smtpAuth", Kind::Text),
    ("email", "smtpUser", Kind::Text),
    ("email", "smtpPassword", Kind::Text),
    ("email", "from", Kind::Text),
    ("email", "replyTo", Kind::Text),
    ("email", "to", Kind::Text),
    ("logging", "sizeMB", Kind::Int(1, 1000)),
    ("logging", "statsSeconds", Kind::Int(1, 3600)),
    ("logging", "stats", Kind::Bool),
    ("logging", "topCallStats", Kind::Bool),
    ("logging", "clientStats", Kind::Bool),
];

fn defaults() -> Json {
    json!({
        "server": {
            "name": null, "bind": "0.0.0.0", "port": 5003, "httpsPort": 443,
            "databases": null, "backups": null, "schedules": null, "scriptsDir": null, "earKeys": null, "certs": null, "certsSecret": null,
            "additionalDatabases": [], "progressive": null, "progressiveMinutes": 5,
            "giopFragment": 0,
            "admin": null,
            "logs": null, "tlsCert": null, "tlsKey": null, "tlsSelfSigned": false, "httpsTunnel": false,
            "maxBodyMB": 256,
        },
        "general": {
            "cacheSize": 512, "maxFiles": 125, "maxProConnections": 0, "maxPSOS": 100,
            "openDatabasesOnStart": true, "onlyOpenLastOpenedDatabases": false,
            "useSchedules": true, "autostartDBS": true, "autostartWPE": false,
            "autostartAIServer": false,
        },
        "security": {
            "requireSecureDB": false, "denyGuestAndAutoLogin": false, "allowIP": [], "denyIP": [], "idleMinutes": 0,
            "listAllFiles": false, "lockout": 5, "lockoutMinutes": crate::lockout::MINUTES,
        },
        "dataAPI": {"enabled": true, "maxSessions": 500},
        "email": {"notifications": false, "smtpServer": null, "smtpPort": 25,
                  "smtpSecurity": "none", "smtpAuth": "none", "smtpUser": null,
                  "smtpPassword": null, "from": null, "replyTo": null, "to": null},
        "logging": {"sizeMB": 40, "statsSeconds": 30, "stats": true,
                    "topCallStats": false, "clientStats": false},
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings(Json);

impl Default for Settings {
    fn default() -> Self {
        Settings(defaults())
    }
}

impl Settings {
    /// The settings of `text` over the defaults; an unknown name or a
    /// value out of bounds is an error.
    pub fn parse(text: &str) -> Result<Settings, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut s = Settings::default();
        s.patch_all(&j)?;
        Ok(s)
    }

    /// Reads `path`; a missing file gives the defaults.
    pub fn load(path: &Path) -> Result<Settings, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Settings::parse(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Writes the settings to `path` (through a temporary file).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&self.0).map_err(|e| e.to_string())? + "\n";
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Sets one value after checking it.
    pub fn set(&mut self, section: &str, key: &str, v: Json) -> Result<(), String> {
        let Some((_, _, kind)) = SPEC.iter().find(|(s, k, _)| *s == section && *k == key) else {
            return Err(format!("unknown setting {section}.{key}"));
        };
        let ok = match kind {
            Kind::Int(lo, hi) => v.as_u64().is_some_and(|n| (*lo..=*hi).contains(&n)),
            Kind::Bool => v.is_boolean(),
            Kind::Text => v.is_null() || v.is_string(),
            Kind::List => v.as_array().is_some_and(|a| a.iter().all(Json::is_string)),
        };
        if !ok {
            let want = match kind {
                Kind::Int(lo, hi) => format!("a whole number from {lo} to {hi}"),
                Kind::Bool => "true or false".into(),
                Kind::Text => "a string".into(),
                Kind::List => "a list of strings".into(),
            };
            return Err(format!("{key} must be {want}"));
        }
        self.0[section][key] = v;
        Ok(())
    }

    /// Sets the values of `j`'s section `section`, all or none.
    pub fn patch(&mut self, section: &str, j: &Json) -> Result<(), String> {
        let Some(o) = j.as_object() else {
            return Err(format!("{section} must be an object"));
        };
        let mut next = self.clone();
        for (k, v) in o {
            next.set(section, k, v.clone())?;
        }
        *self = next;
        Ok(())
    }

    /// Sets every section of `j`, all or none.
    pub fn patch_all(&mut self, j: &Json) -> Result<(), String> {
        let Some(o) = j.as_object() else {
            return Err("the settings must be a JSON object".into());
        };
        let mut next = self.clone();
        for (section, v) in o {
            next.patch(section, v)?;
        }
        *self = next;
        Ok(())
    }

    pub fn section(&self, section: &str) -> Json {
        self.0[section].clone()
    }

    pub fn int(&self, section: &str, key: &str) -> u64 {
        self.0[section][key].as_u64().unwrap_or(0)
    }

    pub fn flag(&self, section: &str, key: &str) -> bool {
        self.0[section][key].as_bool().unwrap_or(false)
    }

    pub fn text(&self, section: &str, key: &str) -> Option<String> {
        self.0[section][key].as_str().map(str::to_string)
    }

    pub fn list(&self, section: &str, key: &str) -> Vec<String> {
        let a = self.0[section][key].as_array();
        a.into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    }

    pub fn json(&self) -> &Json {
        &self.0
    }
}

/// The `fmsadmin get/set serverconfig` names (public Claris
/// documentation) and the general settings they stand for.
pub const SERVERCONFIG: &[(&str, &str)] = &[
    ("CacheSize", "cacheSize"),
    ("HostedFiles", "maxFiles"),
    ("ProConnections", "maxProConnections"),
    ("ScriptSessions", "maxPSOS"),
    ("OnlyOpenLastOpenedDatabases", "onlyOpenLastOpenedDatabases"),
    ("UseSchedules", "useSchedules"),
];

/// The general setting named `name`: an `fmsadmin` name or an Admin API
/// one, in any case.
pub fn general_key(name: &str) -> Option<&'static str> {
    SERVERCONFIG
        .iter()
        .flat_map(|(a, b)| [(*a, *b), (*b, *b)])
        .chain(
            SPEC.iter()
                .filter(|(s, _, _)| *s == "general")
                .map(|(_, k, _)| (*k, *k)),
        )
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, k)| k)
}

/// A `name=value` of `fmsadmin set serverconfig` as JSON: numbers and
/// `true`/`false`.
pub fn parse_value(v: &str) -> Json {
    match v.to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" => json!(true),
        "false" | "off" | "no" => json!(false),
        _ => v.parse::<u64>().map_or_else(|_| json!(v), |n| json!(n)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bounds_and_round_trip() {
        let s = Settings::default();
        assert_eq!(s.int("server", "port"), 5003);
        assert_eq!(s.int("general", "maxFiles"), 125);
        assert!(s.flag("dataAPI", "enabled"));
        assert_eq!(s.text("server", "databases"), None);
        // ADM-01 T2: above the bound.
        let mut t = s.clone();
        assert!(
            t.patch("general", &json!({"maxFiles": 257}))
                .is_err_and(|e| e.contains("1 to 256"))
        );
        // All or none.
        assert!(
            t.patch("general", &json!({"maxPSOS": 10, "cacheSize": 1}))
                .is_err()
        );
        assert_eq!(t, s);
        assert!(t.patch("general", &json!({"bogus": 1})).is_err());
        assert!(Settings::parse(r#"{"server": {"port": "x"}}"#).is_err());
        let p = Settings::parse(
            r#"{"server": {"databases": "D", "port": 6000}, "security": {"allowIP": ["10.0.0.0/8"]}}"#,
        );
        let p = p.unwrap_or_default();
        assert_eq!(p.text("server", "databases").as_deref(), Some("D"));
        assert_eq!(p.int("server", "port"), 6000);
        assert_eq!(p.list("security", "allowIP"), ["10.0.0.0/8"]);
        assert_eq!(p.int("server", "httpsPort"), 443);
        let back = Settings::parse(&p.json().to_string());
        assert_eq!(back, Ok(p));
    }

    #[test]
    fn serverconfig_names() {
        assert_eq!(general_key("hostedfiles"), Some("maxFiles"));
        assert_eq!(general_key("MAXPSOS"), Some("maxPSOS"));
        assert_eq!(general_key("autostartWPE"), Some("autostartWPE"));
        assert_eq!(general_key("nope"), None);
        assert_eq!(parse_value("12"), json!(12));
        assert_eq!(parse_value("On"), json!(true));
    }

    #[test]
    fn file_save_and_load() {
        let p = std::env::temp_dir().join(format!("bcsrv-settings-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert_eq!(Settings::load(&p), Ok(Settings::default()));
        let mut s = Settings::default();
        assert!(s.set("general", "maxProConnections", json!(20)).is_ok());
        assert!(s.save(&p).is_ok());
        assert_eq!(Settings::load(&p), Ok(s));
        let _ = std::fs::remove_file(&p);
    }
}
