//! Coordinate a single gadget lease. Each endpoint process exits at disconnect;
//! the TCP/vsock worker is never restarted as part of a USB transition.
use super::{
    Lifetime,
    configfs::{Layout, Stage},
    functionfs, monitor,
};
use crate::{
    config::DATA_DIR,
    unix::{ipc, platform},
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const SHORT: Duration = Duration::from_millis(20);
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}
fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}
fn settle() {
    thread::sleep(Duration::from_secs(1));
}
fn release(layout: &Layout, s: Stage, pending: bool) -> Result<()> {
    layout.restore(s, pending, monitor::native_idle, settle)
}
fn remove(layout: &Layout, s: Stage) -> Result<()> {
    // The mount itself dies with the session's private namespace.
    // Only the empty directory belongs to this namespace.
    let dir = functionfs::mountpoint();
    if dir.try_exists()? {
        fs::remove_dir(&dir).context("remove FunctionFS mountpoint")?;
    }
    let path = layout.function(s);
    if path.try_exists()? {
        fs::remove_dir(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

// fd 3 is a private seqpacket socket. Do not set PDEATHSIG on this child:
// its only job is to restore the lease when the owner disappears.
pub fn guard() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0 && ipc::peer_uid(3)? == 0,
        "USB guard requires a root owner"
    );
    let ((stage, layout), locks) = ipc::receive::<(Stage, Layout)>(3)?;
    ensure!(
        locks.len() == 1
            && Layout::discover(monitor::controller()?, layout.uses_spare())?
                == (layout.clone(), stage),
        "invalid guard bootstrap"
    );
    ipc::send(3, &true, &[])?;
    let mut pending = false;
    while let Ok((detached, _)) = ipc::receive::<Option<bool>>(3) {
        match detached {
            None => return Ok(()),
            Some(value) => pending = value,
        }
    }
    release(&layout, stage, pending)?;
    remove(&layout, stage)
}

struct Lease<'a> {
    layout: &'a Layout,
    stage: Stage,
    endpoint: Option<Child>,
    guard: Option<(Child, OwnedFd)>,
    pending: bool,
    finished: bool,
}
impl Lease<'_> {
    fn cleanup(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let result = if self.guard.is_some() {
            release(self.layout, self.stage, self.pending)
        } else {
            Ok(())
        };
        if let Some(mut child) = self.endpoint.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let cleaned = result.and_then(|()| remove(self.layout, self.stage));
        if let Some((mut guard, fd)) = self.guard.take() {
            if cleaned.is_ok() {
                let _ = ipc::send(fd.as_raw_fd(), &Option::<bool>::None, &[]);
            }
            drop(fd);
            let _ = guard.wait();
        }
        cleaned
    }
    fn mark(&mut self, pending: bool) -> Result<()> {
        self.pending = pending;
        let (_, fd) = self.guard.as_ref().context("missing USB guard")?;
        ipc::send(fd.as_raw_fd(), &Some(pending), &[])
    }
    fn protect(&mut self, lock: &File) -> Result<()> {
        let (a, b) = ipc::pair()?;
        let mut guard = ipc::spawn("usb-guard", b.as_raw_fd())?;
        drop(b);
        let result = (|| -> Result<()> {
            ipc::send(
                a.as_raw_fd(),
                &(self.stage, self.layout),
                &[lock.as_raw_fd()],
            )?;
            ensure!(
                ipc::receive::<bool>(a.as_raw_fd())?.0,
                "guard rejected lease"
            );
            Ok(())
        })();
        if let Err(e) = result {
            drop(a);
            let _ = guard.wait();
            return Err(e);
        }
        self.guard = Some((guard, a));
        Ok(())
    }
    fn start(&mut self, lifetime: Lifetime) -> Result<UnixStream> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("usb-session")
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(writer.try_clone()?)))
            .stderr(Stdio::from(OwnedFd::from(writer)));
        if self.stage == Stage::Early {
            cmd.arg(if lifetime == Lifetime::Boot {
                "--early"
            } else {
                "--standalone"
            });
        } else if lifetime == Lifetime::Boot {
            cmd.arg("--until-boot-complete");
        }
        let owner = std::process::id();
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != owner {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        self.endpoint = Some(cmd.spawn()?);
        Ok(reader)
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.cleanup() {
            eprintln!("USB rollback: {e:#}");
        }
    }
}

fn output(reader: &mut UnixStream, text: &mut String) -> Result<()> {
    let mut data = [0; 1024];
    loop {
        match reader.read(&mut data) {
            Ok(0) => break,
            Ok(n) => {
                ensure!(text.len() + n <= 8192, "USB session output exceeded limit");
                text.push_str(&String::from_utf8_lossy(&data[..n]));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn allowed(lifetime: Lifetime) -> Result<bool> {
    Ok(!stopped()
        && monitor::native_idle()
        && (lifetime != Lifetime::Boot || monitor::boot_open()?))
}

fn session(
    layout: &Layout,
    stage: Stage,
    lifetime: Lifetime,
    lock: &File,
    log: &impl Fn(&str),
) -> Result<bool> {
    ensure!(
        allowed(lifetime)?,
        "native debugging active or boot complete"
    );
    layout.check(stage)?;
    fs::create_dir(layout.function(stage)).context("create USB function")?;
    let mut lease = Lease {
        layout,
        stage,
        endpoint: None,
        guard: None,
        pending: false,
        finished: false,
    };
    let mut reader = lease.start(lifetime)?;
    lease.protect(lock)?;
    let mut text = String::new();
    let started = Instant::now();
    loop {
        output(&mut reader, &mut text)?;
        if text.lines().any(|line| line == "ready") {
            if let Some(message) = text.lines().find(|line| line.starts_with("FunctionFS:")) {
                log(message);
            }
            break;
        }
        ensure!(
            lease.endpoint.as_mut().unwrap().try_wait()?.is_none(),
            "USB startup: {}",
            text.trim()
        );
        ensure!(
            started.elapsed() < Duration::from_secs(5) && allowed(lifetime)?,
            "USB startup cancelled or timed out"
        );
        thread::sleep(SHORT);
    }
    layout.check(stage)?;
    ensure!(allowed(lifetime)?, "USB window closed");
    if stage == Stage::Live {
        layout.detach()?;
        lease.mark(true)?;
        settle();
    }
    if stage == Stage::Early {
        monitor::free(layout)?;
    }
    ensure!(
        allowed(lifetime)? && lease.endpoint.as_mut().unwrap().try_wait()?.is_none(),
        "USB session cancelled"
    );
    layout.attach(stage)?;
    if lease.pending {
        lease.mark(false)?;
    }
    log(&format!("{stage:?} interface attached"));
    let mut verified = false;
    let mut bound = stage != Stage::Join;
    while allowed(lifetime)? && layout.owns(stage) {
        output(&mut reader, &mut text)?;
        if !verified && text.lines().any(|l| l == "verified") {
            verified = true;
            log("paired USB host connected");
        }
        if let Some(status) = lease.endpoint.as_mut().unwrap().try_wait()? {
            if !status.success() {
                output(&mut reader, &mut text)?;
                log(&format!("endpoint {status}: {}", text.trim()));
            }
            break;
        }
        ensure!(
            lease.guard.as_mut().unwrap().0.try_wait()?.is_none(),
            "USB rollback guard exited"
        );
        if stage == Stage::Early {
            if layout.bound()? != layout.udc || layout.transitioning()? {
                break;
            }
            thread::sleep(SHORT);
        } else {
            let controller = layout.bound()?;
            if controller == layout.udc {
                bound = true;
            } else if bound || !controller.is_empty() {
                break;
            }
            if layout.native_ready()? {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    lease.cleanup()?;
    log(&format!("{stage:?} interface released"));
    Ok(verified)
}

pub(super) fn run(mode: Lifetime, log: impl Fn(&str)) -> Result<()> {
    platform::check()?;
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new(DATA_DIR).join("usb.lock"))?;
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "another USB controller is active"
    );
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as usize);
        libc::signal(libc::SIGINT, stop as *const () as usize);
    }
    let boot = mode == Lifetime::Boot;
    let mut early_done = false;
    let mut waiting = String::new();
    let mut failures = 0u32;
    let mut last = None;
    while !stopped() {
        if boot && !monitor::boot_open()? {
            log("boot complete");
            break;
        }
        if !monitor::native_idle() {
            if waiting != "paused for native debugging" {
                waiting = "paused for native debugging".to_owned();
                log(&waiting);
            }
            if boot {
                break;
            }
            last = None;
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        let candidate =
            monitor::controller().and_then(|udc| Layout::discover(udc, boot && !early_done));
        let (layout, stage) = match candidate {
            Ok(pair) => pair,
            Err(error) => {
                let reason = format!("waiting for USB: {error:#}");
                if reason != waiting {
                    log(&reason);
                    waiting = reason;
                }
                last = None;
                thread::sleep(if boot {
                    Duration::from_millis(50)
                } else {
                    Duration::from_secs(1)
                });
                continue;
            }
        };
        if boot && early_done && stage == Stage::Early {
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        if stage == Stage::Live && !monitor::configured(&layout) {
            last = None;
            thread::sleep(Duration::from_millis(250));
            continue;
        }
        // A transient empty configuration is common during HAL transitions.
        // Debounce the layout before changing it, especially after unplug.
        let delay = if !boot {
            Duration::from_secs(2)
        } else if stage == Stage::Early {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(100)
        };
        let now = Instant::now();
        if !matches!(&last, Some((previous, _, s)) if previous == &layout && *s == stage) {
            last = Some((layout, now, stage));
        } else if last.as_ref().unwrap().1.elapsed() >= delay {
            last = None;
            waiting.clear();
            if !allowed(mode)? {
                continue;
            }
            log(&format!("{stage:?}: {}", layout.description()));
            let start = Instant::now();
            let verified = match session(&layout, stage, mode, &lock, &log) {
                Ok(value) => value,
                Err(e) => {
                    log(&format!("session failed: {e:#}"));
                    false
                }
            };
            if boot {
                if stage != Stage::Early {
                    break;
                }
                early_done = true;
                continue;
            }
            if !verified {
                log("waiting for USB disconnect or a configuration change");
                while !stopped()
                    && monitor::configured(&layout)
                    && monitor::native_idle()
                    && layout.check(stage).is_ok()
                {
                    thread::sleep(Duration::from_millis(250));
                }
            }
            failures = if start.elapsed() >= Duration::from_secs(30) {
                0
            } else {
                (failures + 1).min(5)
            };
            for _ in 0..(1 << failures) {
                if stopped() {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
        thread::sleep(if boot {
            SHORT
        } else {
            Duration::from_millis(250)
        });
    }
    Ok(())
}