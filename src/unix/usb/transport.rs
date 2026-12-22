use super::SESSION;
use super::auth::{AUTH, verify};
use crate::{
    config::{Host, MAX_HOSTS},
    crypto,
    protocol::{CHUNK, CNXN, Packet, VERSION},
    unix::{
        ipc::{self, Request},
        platform,
        transport::{self, Link},
        worker::Broker,
    },
};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    sync::atomic::AtomicBool,
};

struct Usb {
    input: UnixStream,
    // SOCK_SEQPACKET preserves transfer boundaries across the privilege boundary.
    output: File,
}
impl Read for Usb {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}
pub(super) fn transfer(file: &mut File, data: &[u8]) -> io::Result<()> {
    if file.write(data)? != data.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
impl Link for Usb {
    fn input_fd(&self) -> RawFd {
        self.input.as_raw_fd()
    }
    fn queued(&self) -> usize {
        0
    }
    fn flush_output(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn send(&mut self, p: &Packet) -> io::Result<()> {
        if p.data.len() > CHUNK {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = Vec::with_capacity(24 + p.data.len());
        p.write(&mut bytes, true)?;
        transfer(&mut self.output, &bytes[..24])?;
        if !p.data.is_empty() {
            transfer(&mut self.output, &bytes[24..])?;
        }
        Ok(())
    }
}

pub fn worker() -> Result<()> {
    platform::child_setup()?;
    let control = unsafe { OwnedFd::from_raw_fd(3) };
    let (hosts, mut fds) = ipc::receive::<Vec<Host>>(control.as_raw_fd())?;
    ensure!(
        fds.len() == 2 && !hosts.is_empty() && hosts.len() <= MAX_HOSTS,
        "invalid USB bootstrap"
    );
    let banner = transport::device_banner();
    platform::restrict_network(false)?;
    let mut link = Usb {
        input: fds.remove(0).into(),
        output: fds.remove(0).into(),
    };
    let hello = Packet::read(&mut link, 4096, false)?;
    ensure!(
        hello.command == CNXN && hello.arg0 >= VERSION && hello.arg1 >= 4096,
        "modern ADB required"
    );
    let max = CHUNK.min(hello.arg1 as usize);
    let token = crypto::random::<20>()?;
    link.send(&Packet::new(AUTH, 1, 0, token))?;
    let response = Packet::read(&mut link, 256, false)?;
    let fingerprint = verify(&hosts, &token, &response)?;
    let broker = Broker::dedicated(control);
    broker.call(Request::Authenticated {
        transport: SESSION,
        fingerprint,
    })?;
    link.send(&Packet::new(CNXN, VERSION, max as u32, banner))?;
    link.input.set_nonblocking(true)?;
    transport::serve(link, broker, SESSION, max, &AtomicBool::new(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usb_keeps_header_and_payload_in_separate_transfers() {
        let (rx, tx) = ipc::pair().unwrap();
        let mut reader = File::from(rx);
        let mut usb = Usb {
            input: UnixStream::pair().unwrap().0,
            output: File::from(tx),
        };
        let mut data = vec![0; CHUNK + 24];
        for size in [0, 512, CHUNK] {
            let p = Packet::new(CNXN, VERSION, CHUNK as u32, vec![77; size]);
            usb.send(&p).unwrap();
            assert_eq!(reader.read(&mut data).unwrap(), 24);
            if size != 0 {
                assert_eq!(reader.read(&mut data[24..]).unwrap(), size);
            }
            assert_eq!(
                Packet::read(&mut &data[..24 + size], CHUNK, true).unwrap(),
                p
            );
        }
        assert!(
            usb.send(&Packet::new(CNXN, 0, 0, vec![0; CHUNK + 1]))
                .is_err()
        );
    }
}
