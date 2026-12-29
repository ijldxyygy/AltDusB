//! Runtime root-solution abstraction (KernelSU and Magisk).
//!
//! Both managers expose the same module layout, boot scripts, `sepolicy.rule`
//! and `su` client, but differ in their kernel escalation controls and root
//! SELinux domains. This module detects the active solution once, verifies its
//! escalation isolation in a disposable process, and provides the single set
//! of privilege-transition entry points used by the daemon and its workers.

use super::{ksu, magisk};
use crate::config::MIN_KSU;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

pub use super::ksu::{
    NativeMonitor, SETTINGS_UNAVAILABLE, child_setup, native_processes, native_properties,
    process_running, property, set_native_debug, watch_properties,
};

pub const NETWORK_CONTEXT: &str = "u:r:altdb_net:s0";
pub const SHELL_CONTEXT: &str = "u:r:shell:s0";
pub const DAEMON_CONTEXT: &str = "u:r:altdb:s0";

/// Move the supervisor out of the manager's root domain (Magisk). KernelSU
/// supervisors already run in their own domain and keep it. A dedicated
/// domain keeps day-to-day supervisor activity out of `u:r:magisk:s0`; the
/// `altdb` policy is permissive, so a missed rule degrades to a logged AVC.
pub fn enter_daemon_domain() -> Result<()> {
    if check()?.name() != "Magisk" {
        return Ok(());
    }
    std::fs::write("/proc/self/attr/current", DAEMON_CONTEXT)?;
    Ok(())
}
static CURRENT: OnceLock<Platform> = OnceLock::new();

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum Platform {
    KernelSU { kernelsu: ksu::Info },
    Magisk { magisk: magisk::Info },
}

impl Platform {
    pub fn name(&self) -> &'static str {
        match self {
            Self::KernelSU { .. } => "KernelSU",
            Self::Magisk { .. } => "Magisk",
        }
    }

    pub fn root_context(&self) -> &'static str {
        match self {
            Self::KernelSU { .. } => ksu::ROOT_CONTEXT,
            Self::Magisk { .. } => magisk::ROOT_CONTEXT,
        }
    }

    pub fn root_bin_dir(&self) -> &'static str {
        match self {
            Self::KernelSU { .. } => "/data/adb/ksu/bin",
            Self::Magisk { .. } => magisk::ROOT_BIN_DIR,
        }
    }

    pub fn root_rc(&self) -> Option<&'static str> {
        match self {
            Self::KernelSU { .. } => Some("/data/adb/ksu/.ksurc"),
            Self::Magisk { .. } => None,
        }
    }

    pub fn isolation(&self) -> &'static str {
        match self {
            Self::KernelSU { .. } => "ksu_no_new_privs",
            Self::Magisk { .. } => "seccomp",
        }
    }

    pub fn doctor_json(&self) -> serde_json::Value {
        match self {
            Self::KernelSU { kernelsu } => serde_json::json!({
                "platform": "kernelsu",
                "kernelsu": kernelsu,
                "isolation": self.isolation(),
                "android_min": 30,
                "arch": "aarch64",
            }),
            Self::Magisk { magisk } => serde_json::json!({
                "platform": "magisk",
                "magisk": magisk,
                "isolation": self.isolation(),
                "android_min": 30,
                "arch": "aarch64",
            }),
        }
    }
}

fn detect() -> Result<Platform> {
    #[cfg(not(target_os = "android"))]
    {
        // Host-side tests emulate the KernelSU environment unless overridden.
        let _ = MIN_KSU;
        return Ok(Platform::KernelSU {
            kernelsu: ksu::Info {
                version: MIN_KSU,
                uapi_version: 2,
                ..ksu::Info::default()
            },
        });
    }
    #[cfg(target_os = "android")]
    {
        ensure!(unsafe { libc::geteuid() } == 0, "requires root");
        ensure!(
            property("ro.build.version.sdk")?.parse::<u32>()? >= 30,
            "requires Android 11+"
        );
        ensure!(cfg!(target_arch = "aarch64"), "requires ARM64");
        match ksu::info() {
            Ok(info) => {
                ksu::validate_info(&info)?;
                // Probe in a disposable process: this flag must never taint the supervisor.
                let status = Command::new(std::env::current_exe()?)
                    .arg("probe-ksu")
                    .status()?;
                ensure!(
                    status.success(),
                    "kernel does not implement KSU_NO_NEW_PRIVS"
                );
                Ok(Platform::KernelSU { kernelsu: info })
            }
            Err(ksu_error) => {
                if let Ok(info) = magisk::info() {
                    let status = Command::new(std::env::current_exe()?)
                        .arg("probe-seccomp")
                        .status()?;
                    ensure!(
                        status.success(),
                        "kernel does not support seccomp isolation"
                    );
                    return Ok(Platform::Magisk { magisk: info });
                }
                anyhow::bail!(
                    "requires KernelSU v3.2.5 / {MIN_KSU}+ or Magisk v28.0+; \
                     KernelSU unavailable: {ksu_error}; Magisk unavailable or too old"
                );
            }
        }
    }
}

/// Detect and cache the active root solution, verifying its isolation.
pub fn check() -> Result<&'static Platform> {
    if let Some(platform) = CURRENT.get() {
        return Ok(platform);
    }
    let detected = detect()?;
    let _ = CURRENT.set(detected);
    Ok(CURRENT.get().expect("platform initialized"))
}

fn isolation(platform: &Platform) -> Result<()> {
    match platform {
        Platform::KernelSU { .. } => ksu::prevent_escalation(),
        Platform::Magisk { .. } => magisk::restrict_escalation(),
    }
}

pub fn restrict_network(test: bool) -> Result<()> {
    if test {
        ensure!(
            !cfg!(target_os = "android"),
            "test mode is unavailable on Android"
        );
        return Ok(());
    }
    eprintln!("[worker] restrict: isolation enter");
    let platform = check()?;
    isolation(platform)?;
    eprintln!("[worker] restrict: isolation ok");
    ksu::identity(2000, &[3003])?;
    eprintln!("[worker] restrict: identity ok (uid 2000)");
    // On some ROMs (vivo) the kernel kills ANY process that transitions into
    // altdb_net, even from the magisk domain with every allow rule live. The
    // network worker therefore stays in the permissive altdb domain there;
    // the uid drop and no_new_privs below remain the privilege boundary.
    if !matches!(platform, Platform::Magisk { .. }) {
        ksu::context(NETWORK_CONTEXT)?;
    }
    eprintln!("[worker] restrict: context ok");
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "no_new_privs failed"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0,
        "dump protection failed"
    );
    Ok(())
}

pub fn restrict_service(root: bool, test: bool) -> Result<()> {
    if test {
        ensure!(
            !cfg!(target_os = "android"),
            "test mode is unavailable on Android"
        );
        return Ok(());
    }
    if root {
        let r = ksu::context(check()?.root_context());
        crate::unix::services::mark(format!("restrict root-context done ok={}", r.is_ok()));
        return r;
    }
    crate::unix::services::mark("restrict identity start");
    let r = ksu::identity(
        2000,
        &[
            1004, 1007, 1011, 1015, 1028, 1078, 3001, 3002, 3003, 3006, 3009, 3011,
        ],
    );
    crate::unix::services::mark(format!("restrict identity done ok={}", r.is_ok()));
    r?;
    crate::unix::services::mark("restrict shell-context start");
    let c = ksu::context(SHELL_CONTEXT);
    crate::unix::services::mark(format!("restrict shell-context done ok={}", c.is_ok()));
    c
}

/// Invoked only in a disposable local diagnostic process. It execs su after
/// dropping to the normal shell service identity. Only the blocked diagnostic
/// applies the root solution's escalation isolation; normal shell services
/// follow the manager's su authorization.
pub fn probe_shell_su(allow: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;
    ensure!(unsafe { libc::geteuid() } == 0, "probe requires root");
    let platform = check()?;
    if !allow {
        isolation(platform)?;
    }
    ksu::identity(
        2000,
        &[
            1004, 1007, 1011, 1015, 1028, 1078, 3001, 3002, 3003, 3006, 3009, 3011,
        ],
    )?;
    ksu::context(SHELL_CONTEXT)?;
    let error = Command::new("/system/bin/su")
        .args(["-c", "id -u"])
        .env_clear()
        .env("PATH", "/system/bin:/system/xbin")
        .exec();
    Err(error.into())
}

pub fn verify_su_isolation() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let platform = check()?;
    let mut outcomes = vec![];
    for mode in ["allow", "block"] {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["probe-shell-su", mode])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) < 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let mut output = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut data = vec![];
            output
                .by_ref()
                .take(1024)
                .read_to_end(&mut data)
                .map(|_| data)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                anyhow::bail!(
                    "su probe timed out; pre-authorize shell in {} before testing",
                    platform.name()
                )
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let bytes = reader
            .join()
            .map_err(|_| anyhow::anyhow!("probe reader failed"))??;
        outcomes.push(status.success() && bytes == b"0\n");
    }
    ensure!(
        outcomes[0],
        "baseline su did not obtain root; authorize shell in {} and repeat",
        platform.name()
    );
    ensure!(!outcomes[1], "{} failed to block su", platform.isolation());
    Ok(())
}