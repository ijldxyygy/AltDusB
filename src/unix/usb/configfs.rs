//! Discover existing ConfigFS gadgets and lease one function. Never create or
//! delete a gadget: Android owns the lifetime of the associated sysfs nodes.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Stage {
    Early, // Standalone on an idle gadget
    Join,  // Prepare a composite interface before the HAL binds
    Live,  // Re-enumerate an already bound configuration
}
impl Stage {
    pub fn instance(self) -> &'static str {
        if self == Self::Early {
            "altdbearly"
        } else {
            "altdb"
        }
    }
}
fn read(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .trim()
        .to_owned())
}
fn write(path: &Path, value: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let data = format!("{value}\n");
    let n = file
        .write(data.as_bytes())
        .with_context(|| format!("write {value} to {}", path.display()))?;
    ensure!(n == data.len(), "short write to {}", path.display());
    Ok(())
}
fn directories(path: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = vec![];
    for entry in fs::read_dir(path).with_context(|| format!("inspect {}", path.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

// Store names and destinations, not just the number of functions. HALs
// name links differently and can replace them while the UDC is detached.
type Links = BTreeMap<PathBuf, PathBuf>;
fn links(config: &Path) -> Result<Links> {
    let mut result = Links::new();
    for entry in fs::read_dir(config)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            let path = entry.path();
            result.insert(path.clone(), path.canonicalize()?);
        }
    }
    Ok(result)
}
fn ready(function: &Path) -> Result<bool> {
    let attr = function.join("ready");
    // Native kernel functions and some older FunctionFS implementations
    // have no ready attribute. An existing ADB link still takes priority.
    Ok(attr.try_exists()? && read(&attr)? == "1")
}
fn adb_linked(functions: &Links) -> bool {
    functions.values().any(|p| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| name == "ffs.adb" || name.starts_with("adb."))
    })
}
fn gadget(config: &Path) -> &Path {
    config
        .parent()
        .and_then(Path::parent)
        .expect("config under gadget/configs")
}

fn root() -> Result<PathBuf> {
    for path in ["/config/usb_gadget", "/sys/kernel/config/usb_gadget"] {
        if Path::new(path).is_dir() {
            return Ok(path.into());
        }
    }
    for line in fs::read_to_string("/proc/self/mountinfo")?.lines() {
        if line.contains(" - configfs ")
            && let Some(path) = line.split_ascii_whitespace().nth(4)
        {
            let root = Path::new(path).join("usb_gadget");
            if root.is_dir() {
                return Ok(root);
            }
        }
    }
    anyhow::bail!("no ConfigFS USB gadget tree")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Layout {
    pub udc: String,
    primary: PathBuf,
    config: PathBuf,
    original: Links,
    // Only fill unset USB IDs for a standalone session.
    ids: [String; 2],
}
const IDS: [(&str, &str); 2] = [("idVendor", "0x18d1"), ("idProduct", "0x4e11")];

impl Layout {
    pub fn discover(udc: String, early: bool) -> Result<(Self, Stage)> {
        Self::select(&root()?, udc, early)
    }
    fn select(root: &Path, udc: String, early: bool) -> Result<(Self, Stage)> {
        let mut candidates = vec![];
        for base in directories(root)? {
            let bound = read(&base.join("UDC"))?;
            if !bound.is_empty() && bound != udc {
                continue;
            }
            for config in directories(&base.join("configs"))? {
                let original = links(&config)?;
                let rank = (
                    bound == udc,
                    !original.is_empty(),
                    base.join("functions/ffs.adb").is_dir(),
                );
                candidates.push((rank, config, original));
            }
        }
        candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.0));
        let ((bound, _, _), primary, original) = candidates
            .first()
            .context("no USB configuration for controller")?;
        let mut config = primary.clone();
        let stage = if *bound {
            Stage::Live
        } else if !original.is_empty() {
            Stage::Join
        } else {
            // Prefer an empty spare gadget for early rescue. A single idle
            // gadget is usable too; leave all pre-existing functions intact.
            if early {
                for (_, candidate, functions) in &candidates {
                    let base = gadget(candidate);
                    if base != gadget(primary)
                        && functions.is_empty()
                        && directories(&base.join("functions"))?
                            .iter()
                            .all(|p| p.ends_with("ffs.altdbearly"))
                    {
                        config = candidate.clone();
                        break;
                    }
                }
            }
            Stage::Early
        };
        let base = gadget(&config);
        let ids = [
            read(&base.join("idVendor"))?,
            read(&base.join("idProduct"))?,
        ];
        let layout = Self {
            udc,
            primary: primary.clone(),
            config,
            original: original.clone(),
            ids,
        };
        layout.check(stage)?;
        Ok((layout, stage))
    }
    pub fn uses_spare(&self) -> bool {
        self.config != self.primary
    }

    pub fn description(&self) -> String {
        format!("{} on {}", self.config.display(), self.udc)
    }
    fn base(&self) -> &Path {
        gadget(&self.config)
    }
    fn link(&self, s: Stage) -> PathBuf {
        self.config.join(s.instance())
    }
    pub fn function(&self, s: Stage) -> PathBuf {
        self.base()
            .join("functions")
            .join(format!("ffs.{}", s.instance()))
    }
    pub fn bound(&self) -> Result<String> {
        read(&self.base().join("UDC"))
    }
    pub fn native_ready(&self) -> Result<bool> {
        ready(&gadget(&self.primary).join("functions/ffs.adb"))
    }
    pub fn owns(&self, s: Stage) -> bool {
        self.link(s)
            .canonicalize()
            .is_ok_and(|p| p == self.function(s))
    }
    fn unchanged(&self, s: Stage) -> Result<bool> {
        let mut now = links(&self.config)?;
        if self.owns(s) {
            now.remove(&self.link(s));
        }
        Ok(now == self.original)
    }
    pub fn check(&self, s: Stage) -> Result<()> {
        ensure!(
            !self.native_ready()? && !adb_linked(&self.original),
            "native ADB active"
        );
        ensure!(
            links(&self.config)? == self.original,
            "USB configuration changed"
        );
        ensure!(
            !self.original.contains_key(&self.link(s)),
            "USB link already in use"
        );
        let current = self.bound()?;
        match s {
            Stage::Live => ensure!(current == self.udc, "controller no longer bound"),
            Stage::Early | Stage::Join => ensure!(current.is_empty(), "controller already bound"),
        }
        if self.uses_spare() {
            ensure!(
                links(&self.primary)?.is_empty()
                    && read(&gadget(&self.primary).join("UDC"))?.is_empty(),
                "HAL claimed primary gadget"
            );
        }
        Ok(())
    }
    /// Once Android starts building the primary configuration we can keep
    /// the early interface only until the framework prepares to bind it.
    pub fn transitioning(&self) -> Result<bool> {
        if self.primary != self.config && !read(&gadget(&self.primary).join("UDC"))?.is_empty() {
            return Ok(true);
        }
        let mut now = links(&self.primary)?;
        if !self.uses_spare() {
            now.remove(&self.link(Stage::Early));
        }
        if self.native_ready()? || adb_linked(&now) {
            return Ok(true);
        }
        if now.is_empty() {
            return Ok(false);
        }
        if !self.uses_spare() {
            return Ok(true);
        }
        for function in now.values() {
            if !function.join("ready").try_exists()? || ready(function)? {
                return Ok(true);
            }
        }
        crate::unix::platform::process_running("system_server")
    }
    fn unbind(&self) -> Result<()> {
        let path = self.base().join("UDC");
        // Android kernels also accept "none"; upstream ConfigFS expects
        // an empty controller name. Do not retry if ownership changed.
        if let Err(e) = write(&path, "") {
            if self.bound()? != self.udc {
                return Err(e);
            }
            write(&path, "none")?;
        }
        Ok(())
    }
    pub fn detach(&self) -> Result<()> {
        self.check(Stage::Live)?;
        self.unbind()
    }
    pub fn attach(&self, s: Stage) -> Result<()> {
        if s == Stage::Live {
            ensure!(
                self.bound()?.is_empty()
                    && !self.native_ready()?
                    && links(&self.config)? == self.original,
                "USB configuration changed during unbind"
            );
        } else {
            self.check(s)?;
        }
        if s == Stage::Early {
            for (i, (field, id)) in IDS.iter().enumerate() {
                let path = self.base().join(field);
                ensure!(read(&path)? == self.ids[i], "USB IDs changed");
                if self.ids[i] == "0x0000" {
                    write(&path, id)?;
                }
            }
        }
        let link = self.link(s);
        symlink(self.function(s), &link).with_context(|| format!("link {}", link.display()))?;
        if s != Stage::Join {
            ensure!(
                self.owns(s)
                    && self.unchanged(s)?
                    && self.bound()?.is_empty()
                    && !self.native_ready()?,
                "USB changed before bind"
            );
            if s == Stage::Early {
                ensure!(!self.transitioning()?, "HAL claimed primary gadget");
            }
            write(&self.base().join("UDC"), &self.udc)?;
        }
        Ok(())
    }
    pub fn restore(
        &self,
        s: Stage,
        mut pending: bool,
        native_idle: impl Fn() -> bool,
        settle: impl Fn(),
    ) -> Result<()> {
        let udc = self.base().join("UDC");
        if self.owns(s) {
            let bound = self.bound()?;
            if bound == self.udc {
                ensure!(
                    self.unchanged(s)?,
                    "HAL changed active layout; leaving controller untouched"
                );
                self.unbind()?;
                if s != Stage::Early {
                    pending = true;
                    settle();
                }
            } else if bound.is_empty()
                && s != Stage::Early
                && self.unchanged(s)?
                && !ready(&self.function(s))?
                && native_idle()
            {
                settle();
                pending = self.owns(s) && self.unchanged(s)? && !ready(&self.function(s))?;
            }
            if self.bound()?.is_empty() && self.owns(s) {
                fs::remove_file(self.link(s))?;
            }
        }
        if !self.bound()?.is_empty() || links(&self.config)? != self.original {
            return Ok(());
        }
        if s == Stage::Early {
            for (i, (field, id)) in IDS.iter().enumerate() {
                let path = self.base().join(field);
                if self.ids[i] == "0x0000" && read(&path)? == *id {
                    write(&path, &self.ids[i])?;
                }
            }
        } else if pending && native_idle() && !self.native_ready()? {
            write(&udc, &self.udc)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gadget_dir(root: &Path, name: &str) -> PathBuf {
        let base = root.join(name);
        fs::create_dir_all(base.join("configs/c.1")).unwrap();
        fs::create_dir(base.join("functions")).unwrap();
        for (file, value) in [("UDC", ""), ("idVendor", "0x1234"), ("idProduct", "0x0000")] {
            fs::write(base.join(file), value).unwrap();
        }
        base
    }

    #[test]
    fn spare_selection_is_stable_when_the_guard_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let spare = gadget_dir(&root, "aux");
        let primary = gadget_dir(&root, "phone");
        fs::create_dir(primary.join("functions/ffs.adb")).unwrap();
        for use_spare in [false, true] {
            let (layout, stage) = Layout::select(&root, "udc".into(), use_spare).unwrap();
            assert_eq!(layout.base(), if use_spare { &spare } else { &primary });
            fs::create_dir(layout.function(stage)).unwrap();
            let again = Layout::select(&root, "udc".into(), layout.uses_spare()).unwrap();
            assert_eq!(again, (layout, stage));
        }
    }

    #[test]
    fn single_idle_gadget_without_mtp_preserves_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let base = gadget_dir(&root, "device");
        let (layout, stage) = Layout::select(&root, "udc".into(), true).unwrap();
        assert_eq!(stage, Stage::Early);
        fs::create_dir(layout.function(stage)).unwrap();
        layout.attach(stage).unwrap();
        assert_eq!(layout.bound().unwrap(), "udc");
        fs::write(base.join("UDC"), "").unwrap();
        layout.restore(stage, false, || true, || {}).unwrap();
        assert_eq!(read(&base.join("idVendor")).unwrap(), "0x1234");
        assert_eq!(read(&base.join("idProduct")).unwrap(), "0x0000");
        assert!(!layout.owns(stage));
    }

    #[test]
    fn bound_configuration_preserves_arbitrary_functions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        gadget_dir(&root, "spare");
        let base = gadget_dir(&root, "usb0");
        for (link, name) in [("f1", "midi.gs5"), ("vendor", "ffs.ptp")] {
            let target = base.join("functions").join(name);
            fs::create_dir(&target).unwrap();
            symlink(target, base.join("configs/c.1").join(link)).unwrap();
        }
        fs::write(base.join("UDC"), "udc").unwrap();
        let (layout, stage) = Layout::select(&root, "udc".into(), false).unwrap();
        assert_eq!(stage, Stage::Live);
        assert_eq!(layout.base(), base);
        fs::create_dir(layout.function(stage)).unwrap();
        layout.detach().unwrap();
        // A regular file needs explicit truncation to emulate the UDC attribute.
        fs::write(base.join("UDC"), "").unwrap();
        layout.attach(stage).unwrap();
        layout
            .restore(
                stage,
                false,
                || true,
                || fs::write(base.join("UDC"), "").unwrap(),
            )
            .unwrap();
        assert_eq!(layout.bound().unwrap(), "udc");
        assert_eq!(links(&layout.config).unwrap(), layout.original);
    }

    #[test]
    fn never_replaces_a_native_link_during_handover() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let base = gadget_dir(&root, "phone");
        let cfg = base.join("configs/c.1");
        let mtp = base.join("functions/ffs.mtp");
        let adb = base.join("functions/ffs.adb");
        fs::create_dir(&mtp).unwrap();
        fs::create_dir(&adb).unwrap();
        symlink(mtp, cfg.join("vendor")).unwrap();
        let (layout, stage) = Layout::select(&root, "udc".into(), false).unwrap();
        assert_eq!(stage, Stage::Join);
        fs::create_dir(layout.function(stage)).unwrap();
        layout.attach(stage).unwrap();
        assert!(layout.bound().unwrap().is_empty());
        layout
            .restore(
                stage,
                false,
                || true,
                || {
                    fs::remove_file(layout.link(stage)).unwrap();
                    symlink(&adb, layout.link(stage)).unwrap();
                },
            )
            .unwrap();
        assert_eq!(layout.link(stage).canonicalize().unwrap(), adb);
        assert!(layout.bound().unwrap().is_empty());
        assert!(Layout::select(&root, "udc".into(), false).is_err());
    }
}
