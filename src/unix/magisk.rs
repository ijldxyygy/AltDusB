//! Magisk-specific detection and escalation isolation.
//!
//! Unlike KernelSU, Magisk provides no kernel ioctl equivalent to
//! KSU_NO_NEW_PRIVS. On Magisk the network worker relies on three layers:
//! dropping UID/GID and capabilities plus Linux `no_new_privs`, an enforcing
//! `altdb_net` SELinux domain denied `connectto` on the `magisk` domain, and a
//! seccomp filter that blocks `execve`, `execveat`, `connect` and
//! `socket(AF_UNIX, ...)`. The seccomp filter closes the MagiskSU IPC path even
//! if a future policy change were to relax the SELinux restriction.

use crate::config::MIN_MAGISK;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    fs,
    process::{Command, Stdio},
};

pub const ROOT_CONTEXT: &str = "u:r:magisk:s0";
pub const ROOT_BIN_DIR: &str = "/data/adb/magisk";
const MAGISK_BIN: &str = "/data/adb/magisk/magisk";
const SU_BIN: &str = "/system/bin/su";

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Info {
    pub version: String,
    pub version_code: u32,
}

pub fn available() -> bool {
    fs::metadata(MAGISK_BIN).is_ok_and(|meta| meta.is_file())
}

/// Query the running Magisk daemon version without requesting root.
fn query(binary: &str, flag: &str) -> Result<String> {
    let output = Command::new(binary).arg(flag).output()?;
    ensure!(
        output.status.success(),
        "cannot query Magisk version via {binary} {flag}"
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn info() -> Result<Info> {
    ensure!(available(), "Magisk installation not found");
    let code = query(MAGISK_BIN, "-V")
        .or_else(|_| query(SU_BIN, "-V"))?
        .parse::<u32>()?;
    ensure!(
        code >= MIN_MAGISK,
        "requires Magisk v28.0 / {MIN_MAGISK}+; detected {code}"
    );
    let version = query(MAGISK_BIN, "-v")
        .or_else(|_| query(SU_BIN, "-v"))
        .ok()
        .and_then(|text| text.split(':').next().map(str::trim).map(str::to_owned))
        .unwrap_or_else(|| format!("v{code}"));
    Ok(Info {
        version,
        version_code: code,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const DENY: u32 = SECCOMP_RET_ERRNO | 1; // EPERM
const AF_UNIX: u32 = 1;

#[cfg(any(target_os = "android", target_os = "linux"))]
const SYS_EXECVE: u32 = libc::SYS_execve as u32;
#[cfg(any(target_os = "android", target_os = "linux"))]
const SYS_EXECVEAT: u32 = libc::SYS_execveat as u32;
#[cfg(any(target_os = "android", target_os = "linux"))]
const SYS_CONNECT: u32 = libc::SYS_connect as u32;
#[cfg(any(target_os = "android", target_os = "linux"))]
const SYS_SOCKET: u32 = libc::SYS_socket as u32;
#[cfg(any(target_os = "android", target_os = "linux"))]
const NR_OFFSET: u32 = std::mem::offset_of!(SeccompData, nr) as u32;
#[cfg(any(target_os = "android", target_os = "linux"))]
const ARG0_OFFSET: u32 = std::mem::offset_of!(SeccompData, args) as u32;

// Host-only constants keep the filter builder testable on non-Linux hosts.
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const SYS_EXECVE: u32 = 221;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const SYS_EXECVEAT: u32 = 281;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const SYS_CONNECT: u32 = 203;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const SYS_SOCKET: u32 = 198;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const NR_OFFSET: u32 = 0;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const ARG0_OFFSET: u32 = 16;

#[cfg(any(target_os = "android", target_os = "linux"))]
#[repr(C)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

fn ld(offset: u32) -> Insn {
    Insn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

fn jeq(nr: u32, jt: u8, jf: u8) -> Insn {
    Insn {
        code: BPF_JMP_JEQ_K,
        jt,
        jf,
        k: nr,
    }
}

fn ret(value: u32) -> Insn {
    Insn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: value,
    }
}

/// `seccomp_data.nr` is loaded once; the deny and allow instructions are at
/// fixed indices so the jump offsets below can be checked by unit tests.
fn filter() -> Vec<Insn> {
    const DENY_INDEX: usize = 7;
    const ALLOW_INDEX: usize = 8;
    let jump_to_deny = |pc: usize| u8::try_from(DENY_INDEX - pc - 1).unwrap();
    vec![
        ld(NR_OFFSET),                                              // 0
        jeq(SYS_EXECVE, jump_to_deny(1), 0),                        // 1
        jeq(SYS_EXECVEAT, jump_to_deny(2), 0),                      // 2
        jeq(SYS_CONNECT, jump_to_deny(3), 0),                       // 3
        jeq(SYS_SOCKET, 0, u8::try_from(ALLOW_INDEX - 5).unwrap()), // 4
        ld(ARG0_OFFSET),                                            // 5
        jeq(AF_UNIX, 0, 1),                                         // 6
        ret(DENY),                                                  // 7
        ret(SECCOMP_RET_ALLOW),                                     // 8
    ]
}

/// Install the filter in the calling thread. Must only be called in the
/// restricted worker (or a disposable diagnostic process), never in the
/// supervisor.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn restrict_escalation() -> Result<()> {
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "no_new_privs failed"
    );
    let program = filter();
    let mut filters: Vec<libc::sock_filter> = program
        .iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    let prog = libc::sock_fprog {
        len: u16::try_from(filters.len())?,
        filter: filters.as_mut_ptr(),
    };
    ensure!(
        unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const _,
            )
        } == 0,
        "seccomp filter installation failed"
    );
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
pub fn restrict_escalation() -> Result<()> {
    anyhow::bail!("seccomp isolation requires Linux or Android")
}

/// Disposable probe invoked from the supervisor to verify that the kernel
/// accepts the seccomp filter before the daemon commits to Magisk mode.
pub fn probe() -> Result<()> {
    restrict_escalation()?;
    // The filter must make a follow-up exec fail with EPERM.
    let error = Command::new("/system/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    ensure!(
        matches!(error, Err(ref e) if e.raw_os_error() == Some(libc::EPERM)),
        "seccomp filter did not block execve with EPERM: {error:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_jumps_to_the_expected_terminal_instructions() {
        let program = filter();
        assert_eq!(program.len(), 9);
        assert_eq!(program[7], ret(DENY));
        assert_eq!(program[8], ret(SECCOMP_RET_ALLOW));

        for (pc, nr) in [(1, SYS_EXECVE), (2, SYS_EXECVEAT), (3, SYS_CONNECT)] {
            assert_eq!(pc + 1 + program[pc].jt as usize, 7, "syscall {nr}");
            assert_eq!(program[pc].jf, 0);
        }
        assert_eq!(program[4].jt, 0);
        assert_eq!(4 + 1 + program[4].jf as usize, 8);
        assert_eq!(program[6], jeq(AF_UNIX, 0, 1));
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn seccomp_blocks_execve_but_keeps_inherited_pairs_usable() {
        use std::os::unix::net::UnixStream;

        // seccomp filters are per-thread, so this cannot affect other tests.
        restrict_escalation().unwrap();
        assert!(Command::new("/bin/true").status().is_err());
        assert!(UnixStream::pair().is_ok());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_ok());
    }
}
