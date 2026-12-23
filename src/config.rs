use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MIN_KSU: u32 = 32525;
pub const MIN_MAGISK: u32 = 28000;
pub const DATA_DIR: &str = "/data/adb/altdb";
pub const MAX_HOSTS: usize = 32;
pub const MAX_INTERFACES: usize = 32;
pub const MAX_TRANSPORTS: usize = 8;
pub const MAX_STREAMS: usize = 64;
pub const PAIR_SECONDS: u64 = 300;
/// TLS identities older than this are regenerated on daemon start. 0 disables
/// automatic rotation.
pub const IDENTITY_ROTATE_DAYS: u64 = 30;
pub const MAX_PAIR_FAILURES: u32 = 10;

pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UsbMode {
    #[default]
    Off,
    Boot,
    Always,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    #[default]
    Tcp,
    Vsock,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortMode {
    #[default]
    Random,
    Fixed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    #[serde(default)]
    pub backend: Backend,
    #[serde(default)]
    pub usb: UsbMode,
    pub port_mode: PortMode,
    pub fixed_port: u16,
    #[serde(default = "default_mdns_enabled")]
    pub mdns_enabled: bool,
    /// Custom mDNS discovery label; None keeps the default `altdb-<guid>` name.
    #[serde(default)]
    pub mdns_name: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub private_pts: bool,
    pub allow_adb_root: bool,
}

fn default_mdns_enabled() -> bool {
    // mDNS advertising is off by default: the service only becomes discoverable
    // while a pairing window is open (see PairStart handling in the daemon).
    false
}

/// Sanitize a custom mDNS label. Dots are stripped so the name can never
/// inject extra DNS labels or impersonate another record type; control
/// characters are removed and DNS's 63-byte label cap is enforced on UTF-8
/// character boundaries.
fn sanitize_mdns_name(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let cleaned = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .replace('.', " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(63);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let cut = trimmed[..end].trim();
    if cut.is_empty() {
        None
    } else {
        Some(cut.to_owned())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: Backend::Tcp,
            usb: UsbMode::Off,
            port_mode: PortMode::Random,
            fixed_port: 5555,
            mdns_enabled: false,
            mdns_name: None,
            interfaces: vec![],
            private_pts: false,
            allow_adb_root: false,
        }
    }
}

impl Config {
    pub fn mdns(&self) -> bool {
        self.backend == Backend::Tcp && self.mdns_enabled
    }

    pub fn normalize(&mut self) {
        self.mdns_name = sanitize_mdns_name(self.mdns_name.as_deref());
        self.interfaces.sort();
        self.interfaces.dedup();
    }

    fn interface_set(&self) -> BTreeSet<&str> {
        self.interfaces.iter().map(String::as_str).collect()
    }

    pub fn endpoints_changed(&self, previous: &Self) -> bool {
        self.backend != previous.backend
            || self.enabled != previous.enabled
            || self.port() != previous.port()
            || self.mdns() != previous.mdns()
            || self.mdns_name != previous.mdns_name
            || (self.backend == Backend::Tcp && self.interface_set() != previous.interface_set())
    }

    pub fn validate(&self) -> Result<()> {
        if self.backend == Backend::Tcp {
            ensure!(self.fixed_port >= 1024, "fixed port must be 1024–65535");
        }
        ensure!(
            self.interfaces.len() <= MAX_INTERFACES,
            "too many configured interfaces"
        );
        for name in &self.interfaces {
            ensure!(valid_interface_name(name), "invalid network interface name");
        }
        Ok(())
    }

    pub fn port(&self) -> u16 {
        if self.backend == Backend::Vsock {
            5555
        } else if self.port_mode == PortMode::Random {
            0
        } else {
            self.fixed_port
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub fingerprint: String,
    pub public_key: String,
    pub name: String,
    pub paired_at: u64,
    pub last_connected: Option<u64>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativeDebugAction {
    Off,
    On,
    Restart,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Status,
    Configure { config: Config },
    Toggle,
    PairStart,
    PairStop,
    Revoke { fingerprint: String },
    ResetIdentity,
    NativeDebug { action: NativeDebugAction },
    Logs,
    Stop,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_defaults() {
        let c = Config::default();
        assert_eq!(c.port(), 0);
        assert!(c.mdns_enabled);
        assert!(!c.private_pts);
        assert!(!c.allow_adb_root);
        assert!(serde_json::from_str::<Config>(r#"{"enabled":true}"#).is_err());
    }
    #[test]
    fn legacy_config_disables_mdns() {
        let c: Config = serde_json::from_str(
            r#"{"enabled":true,"port_mode":"random","fixed_port":5555,"allow_adb_root":false}"#,
        )
        .unwrap();
        assert_eq!(c, Config::default());
        assert!(!c.mdns_enabled);
    }
    #[test]
    fn mdns_name_sanitized_in_normalize() {
        let mut c = Config {
            mdns_name: Some("  my.phone  ".into()),
            ..Default::default()
        };
        c.normalize();
        assert_eq!(c.mdns_name.as_deref(), Some("my phone"));
        c.mdns_name = Some("de.vi.ce".into());
        c.normalize();
        assert_eq!(c.mdns_name.as_deref(), Some("de vi ce"));
        c.mdns_name = Some("\u{7}x\u{1f}".into());
        c.normalize();
        assert_eq!(c.mdns_name.as_deref(), Some("x"));
        c.mdns_name = Some("   ".into());
        c.normalize();
        assert_eq!(c.mdns_name, None);
        c.mdns_name = Some("中文名".into());
        c.normalize();
        assert_eq!(c.mdns_name.as_deref(), Some("中文名"));
        let long = "a".repeat(80);
        c.mdns_name = Some(long.clone());
        c.normalize();
        assert_eq!(c.mdns_name.as_deref().map(str::len), Some(63));
        assert!(long.starts_with(c.mdns_name.as_deref().unwrap()));
    }
    #[test]
    fn usb_modes_do_not_restart_network() {
        let old = Config::default();
        assert_eq!(old.usb, UsbMode::Off);
        for usb in [UsbMode::Off, UsbMode::Boot, UsbMode::Always] {
            let next = Config { usb, ..old.clone() };
            assert!(!old.endpoints_changed(&next));
            assert_eq!(
                serde_json::from_value::<Config>(serde_json::to_value(&next).unwrap()).unwrap(),
                next
            );
        }
    }
    #[test]
    fn reject_privileged_port() {
        let c = Config {
            fixed_port: 80,
            ..Config::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn private_pts_applies_to_new_services_without_changing_endpoints() {
        let previous = Config::default();
        let updated = Config {
            private_pts: true,
            ..previous.clone()
        };
        assert!(!updated.endpoints_changed(&previous));
        let saved = serde_json::to_string(&updated).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&saved).unwrap(), updated);
    }

    #[test]
    fn interface_config_validation_and_endpoint_change() {
        let mut c = Config {
            interfaces: vec!["tun0".into(), "wlan0".into(), "tun0".into()],
            ..Config::default()
        };
        assert!(c.validate().is_ok());
        assert!(c.endpoints_changed(&Config::default()));
        let mut normalized = c.clone();
        normalized.normalize();
        assert_eq!(normalized.interfaces, vec!["tun0", "wlan0"]);
        assert!(!normalized.endpoints_changed(&c));

        let vsock_prev = Config {
            backend: Backend::Vsock,
            ..Config::default()
        };
        let vsock_next = Config {
            interfaces: vec!["tun0".into()],
            ..vsock_prev.clone()
        };
        assert!(!vsock_next.endpoints_changed(&vsock_prev));

        for invalid in [
            "",
            "../etc",
            "wlan0/foo",
            "wlan 0",
            "a.b",
            "0123456789abcdef",
        ] {
            c.interfaces = vec![invalid.into()];
            assert!(c.validate().is_err(), "{invalid}");
        }
        c.interfaces = (0..=MAX_INTERFACES).map(|i| format!("eth{i}")).collect();
        assert!(c.validate().is_err());
    }
}
