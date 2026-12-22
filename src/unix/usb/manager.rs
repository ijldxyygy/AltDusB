//! Keep USB independent of listener rebinding and network-worker restarts.
use super::{Lifetime, lifecycle, monitor};
use crate::{
    config::UsbMode,
    unix::{ipc, platform},
};
use anyhow::Result;
use std::{
    os::fd::{AsRawFd, OwnedFd},
    process::Child,
    thread,
    time::Duration,
};

pub fn managed() -> Result<()> {
    platform::child_setup()?;
    let (mode, _) = ipc::receive::<UsbMode>(3)?;
    let report = |s: &str| {
        let _ = ipc::send(3, &s, &[]);
    };
    let result = (|| -> Result<()> {
        if monitor::boot_open()? {
            if let Err(error) = lifecycle::run(Lifetime::Boot, report) {
                if mode != UsbMode::Always {
                    return Err(error);
                }
                report(&format!("boot session ended: {error:#}"));
            }
        } else if mode == UsbMode::Boot {
            report("armed for next boot");
        }
        if mode == UsbMode::Always {
            lifecycle::run(Lifetime::Runtime, report)?;
        }
        Ok(())
    })();
    if let Err(e) = &result {
        report(&format!("{e:#}"));
    }
    result
}

#[derive(Default)]
pub(crate) struct Manager {
    mode: UsbMode,
    waiting_for_host: bool,
    running: Option<(Child, OwnedFd)>,
}
impl Manager {
    fn stop(&mut self) {
        if let Some((mut child, _fd)) = self.running.take()
            && matches!(child.try_wait(), Ok(None))
        {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            for _ in 0..60 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn update(
        &mut self,
        requested: UsbMode,
        paired: bool,
        mut log: impl FnMut(&str),
    ) -> Result<()> {
        let waiting = requested != UsbMode::Off && !paired;
        if waiting && !self.waiting_for_host {
            log("pair a computer to enable USB");
        }
        self.waiting_for_host = waiting;
        let mode = if paired { requested } else { UsbMode::Off };
        if self.mode != mode {
            self.stop();
            self.mode = mode;
            if mode == UsbMode::Off {
                if !waiting {
                    log("disabled");
                }
                return Ok(());
            }
            let (a, b) = ipc::pair()?;
            let child = ipc::spawn("usb-managed", b.as_raw_fd())?;
            drop(b);
            self.running = Some((child, a));
            let fd = self.running.as_ref().unwrap().1.as_raw_fd();
            ipc::send(fd, &mode, &[])?;
        }
        if let Some((child, fd)) = &mut self.running {
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            while unsafe { libc::poll(&mut poll, 1, 0) } > 0 && poll.revents & libc::POLLIN != 0 {
                let Ok((line, _)) = ipc::receive::<String>(poll.fd) else {
                    break;
                };
                log(&line);
            }
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    log(&format!("controller stopped: {status}"));
                }
                self.running = None;
            }
        }
        Ok(())
    }
}
impl Drop for Manager {
    fn drop(&mut self) {
        self.stop()
    }
}
