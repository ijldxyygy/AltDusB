# altdb

A standalone ADB daemon for **KernelSU** and **Magisk** with TLS over TCP or guest-to-host `vsock`, plus optional USB rescue.

Connect with the standard `adb` client. On KernelSU, manage pairing, ports, interfaces, and permissions from the module WebUI; on Magisk, use the `altdb ctl` CLI (or the module **Action** button to toggle). System `adbd` and its existing keys are left untouched.

## Highlights

- **TLS 1.3 for network transports**: TCP connections use 6-digit SPAKE2 pairing and per-host key authorization with no plaintext fallback. `vsock` authenticates the VM host (CID 2) directly via TLS without pairing.
- **Privilege separation**: Network parsing runs in an unprivileged `altdb_net` worker (UID 2000, capabilities cleared, `no_new_privs`); root escalation is blocked by `KSU_NO_NEW_PRIVS` on KernelSU, or by an enforcing SELinux `deny` plus a seccomp filter (no `execve`/`execveat`/`connect`/`socket(AF_UNIX)`) on Magisk. Each ADB service runs in its own isolated child process.
- **Everyday ADB support**: Interactive and non-interactive shell, `push`/`pull` file sync, app install/uninstall, `logcat`, `reboot`, and `forward`/`reverse` port forwarding.
- **Flexible networking**: Auto-binds active Wi-Fi IPv4 interfaces with mDNS discovery by default, or bind specific interfaces (Ethernet, VPN, cellular) with per-interface socket binding and ingress filtering.
- **Clean lifecycle**: Starts early during `post-fs-data`, yields automatically whenever system debugging is enabled, supports KernelSU hot install and Magisk `service.sh` fallback, and preserves active sessions across framework-only soft restarts.
- **Built-in WebUI (KernelSU)**: Live status, one-tap copy commands, pairing code display, settings, host management, and diagnostics in English and Simplified Chinese. Magisk has no built-in WebUI; the same controls are available through the CLI.

## Requirements

- **Android 11+** (API 30+) on **ARM64** (`arm64-v8a`)
- **KernelSU v3.2.5** (`32525`) or later, **or Magisk v28.0** (`28000`) or later
  - A single ZIP installs on either manager; the installer selects the matching SELinux policy and root domain automatically.
- A computer with standard **`adb`** installed:
  - **TCP**: reachable IPv4 network
  - **vsock**: VM environment with `AF_VSOCK` transport

## Quick Start (TCP)

1. Install the module ZIP in KernelSU Manager or the Magisk app. On KernelSU versions with hot install, altdb starts immediately; otherwise reboot as prompted (Magisk also applies new modules on reboot).
2. Disable system **USB debugging** and **Wireless debugging**.
3. Open the module **WebUI** and select **Start pairing** (KernelSU), or run `su -c '/data/adb/modules/altdb/bin/altdb ctl pair-start'` and read the code/endpoints from `su -c '/data/adb/modules/altdb/bin/altdb ctl status'` (Magisk).
4. Run the commands on your computer and enter the 6-digit pairing code:

   ```sh
   adb pair <PHONE_IP>:<PAIRING_PORT>
   adb connect <PHONE_IP>:<CONNECTION_PORT>
   ```

> Pairing and connection use different ports. A pairing window stays open for 5 minutes and closes automatically after one successful pairing. Afterward, reconnect with `adb connect` directly (or let `adb` discover the device via mDNS).

## Controls & Coexistence

- **Enable / disable**: Toggle altdb using the WebUI master switch (KernelSU), the module **Action** button (both managers), or `altdb ctl toggle`. Turning it off persists the state and disconnects active sessions.
- **System debugging coexistence**: Both TCP and `vsock` backends automatically pause while system USB or wireless debugging is enabled (or system `adbd` is running), closing listeners and sessions. Once debugging is turned off and `adbd` has stopped, altdb resumes automatically in `shell` mode.

## Settings

On KernelSU all options are configured from the module WebUI. On Magisk, use `altdb ctl --request` with a base64url-encoded JSON control payload (the same `Control` operations as the WebUI), for example to change `allow_adb_root`, `port_mode`, `interfaces`, `usb`, `backend`, or `mdns_enabled`.

| Setting | Default | Description |
| --- | --- | --- |
| **Transport backend** | `TCP` | Choose between `TCP` and `vsock`. Switching disconnects sessions and closes pairing; TCP settings are saved while hidden in `vsock` mode. |
| **USB** | `Off` | `Boot only` provides rescue access until Android finishes booting. `Always` also watches for USB connections after boot. System adbd has priority. |
| **Connection port** *(TCP)* | `Random` | Use a random port or a fixed port (`1024–65535`). Port conflicts are reported as an error. `vsock` always listens on port `5555`. |
| **mDNS discovery** *(TCP)* | `On` | Advertises connection and pairing services on bound LAN interfaces (`Wi-Fi` / Ethernet). Interfaces that reject multicast are skipped without blocking startup. |
| **Network interfaces** *(TCP)* | `Auto (Wi-Fi)` | Automatically binds active Wi-Fi IPv4 interfaces when none are selected, or binds only selected interfaces (Ethernet, VPN, cellular, etc.) with per-interface socket binding and ingress filtering. |
| **Allow adb root** | `Off` | Permits `adb root` / `adb unroot` to switch permissions for *new* services across connections without dropping TLS sessions or changing running services. Toggling this setting disconnects existing sessions; a service restart resets to `shell`. |
| **Private PTY** | `Off` | Allocates new terminal PTYs in a separate `devpts` instance while keeping the shell in its original mount namespace. Programs that reopen their terminal should use existing FDs or `/dev/tty` rather than the path returned by `tty`. |
| **Paired computers** *(TCP)* | — | Revoking a host immediately disconnects it; it must pair again to reconnect. |
| **Language** | `System` | Follows system locale (`English` / `简体中文`) or stores a manual override on the device. |

### Permissions, Shell Environment & Upgrades

- Sessions start with `shell` permissions by default; access to `su` follows the active manager's grant for `shell`.
- After `adb root`, new shells append `/data/adb/ksu/bin` (KernelSU, plus `/data/adb/ksu/.ksurc` for interactive shells) or `/data/adb/magisk` (Magisk) to `PATH`. Non-interactive commands (`adb shell <cmd>`, `adb exec-out <cmd>`) do not load rc files. Running `adb unroot` restores the default environment for new shells.
- Module updates preserve settings and paired computers (KernelSU hot install restarts the daemon and disconnects active sessions without requiring re-pairing; Magisk updates take effect on reboot). Uninstalling removes altdb's own data directory (`/data/adb/altdb`).

## USB rescue

Pair the computer over TCP once, then select **USB** in Settings. The paired key works offline with the stock adb client. USB uses ADB AUTH with no transport encryption. Use a trusted cable and host. Shell, PTY, exec and file sync run as the Android shell user. USB does not expose new pairing, adb root or port forwarding.

USB requires a device-mode controller, an existing ConfigFS gadget with a configuration, and FunctionFS support. The controller discovers the layout at runtime, including single-gadget setups and configurations without MTP. It never creates or deletes a gadget. Firmware support varies. Adding an interface or handing control back to Android can briefly interrupt other USB functions. Open a new shell after enumeration. Use **Diagnostics** to check USB events. The connection count covers the network backend.

## vsock Backend

Select **vsock** in the WebUI (or set `"backend": "vsock"` in the configuration). The `vsock` backend is completely independent of Wi-Fi, Ethernet, and IP addresses.

- Listens on `AF_VSOCK` port `5555` and accepts TLS 1.3 connections only from the VM host (`CID 2`).
- The host proves possession of its ADB key during the TLS handshake—no pairing step or pairing records are used, so any host running the VM can connect immediately with its own ADB key.
- Works directly with SuperAVD's host bridge. On a Linux VM host, forward the guest endpoint to loopback (bind only to `127.0.0.1`, as any client able to reach the bridge shares host ADB access):

```sh
socat TCP4-LISTEN:15555,bind=127.0.0.1,reuseaddr,fork VSOCK-CONNECT:<GUEST_CID>:5555
adb connect 127.0.0.1:15555
```

## CLI

The binary is installed at `/data/adb/modules/altdb/bin/altdb` (CLI output is always in English):

```sh
altdb ctl status       # Show daemon state, endpoints, config, and paired hosts (JSON)
altdb ctl toggle       # Enable or disable altdb
altdb ctl pair-start   # Open a 5-minute TCP pairing window
altdb ctl pair-stop    # Close the active pairing window
altdb ctl logs         # Show recent daemon events
altdb doctor           # Check root solution, version/UAPI, and escalation isolation
```

## Magisk notes

- At install time, `customize.sh` selects the SELinux rules for the active manager. On Magisk, `altdb_net` stays enforcing, is explicitly denied `unix_stream_socket connectto` on the `magisk` domain, and its seccomp filter blocks `execve`, `execveat`, `connect` and `socket(AF_UNIX, ...)`. This replaces KernelSU's `KSU_NO_NEW_PRIVS` protection for the network parser.
- Magisk has no built-in module WebUI or hot-install hook: use `altdb ctl` for configuration and reboot after installing or updating. The module **Action** button is supported on both managers.
- Keep `/cache` or `/metadata` intact on Magisk: custom sepolicy rules are persisted there for pre-init loading.

## Scope & Troubleshooting

- **Not supported**: JDWP/IDE debugging, incremental installation, `remount`, `verity`, and recovery sideload. Some commands remain subject to device permissions.
- **Connection issues**: Check the status reason and **Diagnostics** log in the WebUI, confirm system USB/wireless debugging is off, run `altdb doctor` if the service is unavailable, and try the manual `adb connect` command shown on the page.

## Documentation

- [Architecture & Security Boundaries](docs/ARCHITECTURE.md)
- [Building & Development](docs/BUILD.md)
- [Validation Notes](docs/VALIDATION.md)
