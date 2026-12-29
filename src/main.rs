use altdb::config::{Control, DATA_DIR, NativeDebugAction};
use altdb::unix::{daemon, ksu, magisk, platform, pty, services, worker};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use std::path::Path;

fn report_error(e: &anyhow::Error) {
    use std::io::Write;
    // Never let error reporting itself abort the process: after a service
    // downgrades to the shell domain, writing to a supervisor-owned log fd
    // can fail with EACCES and turn every failure into a silent SIGABRT.
    for mut target in [Box::new(std::io::stderr()) as Box<dyn Write>] {
        let _ = writeln!(target, "altdb: {e}");
    }
    for path in ["/data/adb/altdb/service.log", "/data/local/tmp/altdb-svc.log"] {
        if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let mut file = Box::new(file) as Box<dyn Write>;
            let _ = writeln!(file, "altdb: {e}");
        }
    }
}

fn main() {
    if let Err(e) = run() {
        report_error(&e);
        if e.is::<altdb::unix::store::AlreadyRunning>() {
            std::process::exit(73);
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" {
        println!(
            "altdb {}\n  daemon\n  ctl <status|logs|pair-start|pair-stop|toggle|stop>\n  ctl --request <base64url-json>\n  doctor",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if args[0] == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let path = Path::new(DATA_DIR);
    match args[0].as_str() {
        "daemon" => {
            ensure!(args.len() == 1, "unexpected daemon options");
            daemon::run(path, false)
        }
        "usb-managed" if args.len() == 1 => altdb::unix::usb::managed(),
        "usb-guard" if args.len() == 1 => altdb::unix::usb::guard(),
        "usb-session" => {
            use altdb::unix::usb::{self, Lifetime};
            match &args[1..] {
                [] => usb::run(Lifetime::Runtime, false),
                [flag] if flag == "--standalone" => usb::run(Lifetime::Runtime, true),
                [flag] if flag == "--early" => usb::run(Lifetime::Boot, true),
                [flag] if flag == "--until-boot-complete" => usb::run(Lifetime::Boot, false),
                _ => bail!("invalid USB session mode"),
            }
        }
        "usb-worker" if args.len() == 1 => altdb::unix::usb::worker(),
        "worker" => worker::run(),
        "service" => services::run(),
        "pty" => pty::run(),
        "probe-ksu" => ksu::prevent_escalation(),
        "probe-seccomp" => magisk::probe(),
        "probe-shell-su" => {
            ensure!(args.len() == 2, "probe mode required");
            platform::probe_shell_su(args[1] == "allow")
        }
        "doctor" => {
            if args.get(1).map(String::as_str) == Some("--verify-su-isolation") {
                ensure!(args.len() == 2, "unexpected doctor options");
                let checked = platform::check()?;
                let result = platform::verify_su_isolation();
                println!(
                    "{}",
                    match &result {
                        Ok(()) => json!({
                            "ok": true,
                            "platform": checked.name(),
                            "shell_authorized": true,
                            "isolation": checked.isolation(),
                            "isolation_blocks_su": true,
                        }),
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    }
                );
                return result;
            }
            ensure!(args.len() == 1, "unexpected doctor options");
            match platform::check() {
                Ok(checked) => {
                    let mut output = checked.doctor_json();
                    output["ok"] = json!(true);
                    println!("{output}");
                    Ok(())
                }
                Err(e) => {
                    println!("{}", json!({"ok": false, "error": e.to_string()}));
                    bail!("environment check failed")
                }
            }
        }
        "ctl" => {
            let request = if args.get(1).map(String::as_str) == Some("--request") {
                ensure!(
                    args.len() == 3 && args[2].len() <= 22000,
                    "invalid control payload"
                );
                serde_json::from_slice::<Control>(&URL_SAFE_NO_PAD.decode(&args[2])?)?
            } else {
                ensure!(args.len() == 2, "one control operation required");
                match args[1].as_str() {
                    "status" => Control::Status,
                    "logs" => Control::Logs,
                    "pair-start" => Control::PairStart,
                    "pair-stop" => Control::PairStop,
                    "toggle" => Control::Toggle,
                    "rotate" => Control::ResetIdentity,
                    "native-off" => Control::NativeDebug {
                        action: NativeDebugAction::Off,
                    },
                    "native-on" => Control::NativeDebug {
                        action: NativeDebugAction::On,
                    },
                    "native-restart" => Control::NativeDebug {
                        action: NativeDebugAction::Restart,
                    },
                    "stop" => Control::Stop,
                    _ => bail!("unsupported control operation"),
                }
            };
            let reply = daemon::control(path, &request)?;
            if args[1] == "toggle" && reply["ok"].as_bool() == Some(true) {
                let enabled = reply["data"]["config"]["enabled"]
                    .as_bool()
                    .ok_or_else(|| anyhow::anyhow!("invalid toggle response"))?;
                println!("altdb {}", if enabled { "enabled" } else { "disabled" });
            } else {
                println!("{reply}");
            }
            ensure!(
                reply["ok"].as_bool() == Some(true),
                "control operation failed"
            );
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        "test-daemon" => {
            ensure!(args.len() == 2, "test state path required");
            daemon::run(Path::new(&args[1]), true)
        }
        #[cfg(not(target_os = "android"))]
        "test-ctl" => {
            ensure!(args.len() == 3, "test state path and JSON required");
            let request: Control = serde_json::from_str(&args[2])?;
            println!("{}", daemon::control(Path::new(&args[1]), &request)?);
            Ok(())
        }
        _ => bail!("unsupported operation"),
    }
}