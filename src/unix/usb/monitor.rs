use super::{Lifetime, configfs::Layout};
use crate::unix::platform;
use anyhow::{Context, Result, bail, ensure};
use std::{fs, path::Path};

pub(super) fn native_idle() -> bool {
    // Keep USB takeover in lockstep with the daemon's native debugging
    // policy. A single init.svc.adbd check misses native wireless debugging
    // (persist.adb.tls_server.enable) and an active USB adb configuration,
    // so check every native debug channel and any live adbd process. Any
    // read failure is conservatively treated as busy.
    matches!(platform::native_properties(), Ok(None))
        && matches!(platform::native_processes(), Ok(None))
}
pub(super) fn boot_open() -> Result<bool> {
    Ok(Lifetime::Boot
        .check_boot(&platform::property("sys.boot_completed")?)
        .is_ok())
}

pub(super) fn controller() -> Result<String> {
    let root = Path::new("/sys/class/udc");
    for prop in [
        "sys.usb.controller",
        "vendor.usb.controller",
        "ro.boot.usbcontroller",
    ] {
        let name = platform::property(prop)?;
        if !name.is_empty()
            && !name.contains('/')
            && name != "."
            && name != ".."
            && root.join(&name).join("state").is_file()
        {
            return Ok(name);
        }
    }
    let controllers = fs::read_dir(root)
        .context("list USB controllers")?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut configured = controllers.iter().filter(|path| {
        fs::read_to_string(path.join("state")).is_ok_and(|s| s.trim() == "configured")
    });
    let selected = if controllers.len() == 1 {
        &controllers[0]
    } else {
        let active = configured.next().context("no active USB controller")?;
        ensure!(
            configured.next().is_none(),
            "multiple active USB controllers"
        );
        active
    };
    Ok(selected
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid UDC name")?
        .to_owned())
}

pub(super) fn configured(layout: &Layout) -> bool {
    fs::read_to_string(Path::new("/sys/class/udc").join(&layout.udc).join("state"))
        .is_ok_and(|s| s.trim() == "configured")
}

pub(super) fn free(layout: &Layout) -> Result<()> {
    let path = Path::new("/sys/class/udc")
        .join(&layout.udc)
        .join("function");
    if path.try_exists()? && !fs::read_to_string(path)?.trim().is_empty() {
        bail!("UDC already bound")
    }
    Ok(())
}