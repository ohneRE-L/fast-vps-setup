# Fast VPS Setup

**English** | [Русский](README.ru.md)

Harden and tune a fresh Debian / Ubuntu VPS with one command.

[![Release](https://img.shields.io/github/v/release/ohneRE-L/fast-vps-setup)](https://github.com/ohneRE-L/fast-vps-setup/releases/latest)
[![CI](https://github.com/ohneRE-L/fast-vps-setup/actions/workflows/build.yml/badge.svg)](https://github.com/ohneRE-L/fast-vps-setup/actions/workflows/build.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/ohneRE-L/fast-vps-setup)](go.mod)
![Arch](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-informational)

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ohneRE-L/fast-vps-setup/main/install.sh)"
```

## Requirements

- Debian 11/12 or Ubuntu 22.04/24.04, `amd64` or `arm64`.
- Root privileges.
- An SSH session with `SSH_CONNECTION` set, if you change the SSH port or disable password login. With sudo, use `sudo --preserve-env=SSH_CONNECTION bash -c "..."` if your sudo policy allows it.

## Quick start

1. Run the install command above.
2. Choose the interface language: Russian (`1`) or English (`2`).
3. Pick components from the menu. Accepted input: lists separated by commas, spaces or semicolons, ranges such as `1-4,7,12`, `all` for everything, `0` to exit.
4. Read the summary, then test a new SSH login in a second terminal before closing the current one.

`install.sh` downloads the release binary for your architecture, checks its SHA-256 against `checksums.txt` and stops on any mismatch or download error. It then installs the binary to `/usr/local/bin/setup_server` and starts it. To pin a release, set `FAST_VPS_VERSION=vX.Y.Z`.

## Components

| # | Component | What it does | Ports |
|---|---|---|---|
| 1 | SSH port | Moves SSH to a custom port, rolls back on failure | custom |
| 2 | SSH key | Installs a key and disables passwords once key login is verified | — |
| 3 | UFW | Default deny incoming, SSH rule first, labeled service rules | see [Ports](#ports-and-ufw) |
| 4 | 3x-ui | Panel with random login, password and URL path | 3, 443, 10443 |
| 5 | telemt | Installs telemt | 443, 8443 |
| 6 | WARP Watchdog | Restarts a pre-installed Cloudflare WARP when it stops responding | 40000 (local) |
| 7 | BBR | BBR + `fq`, TCP buffers sized by RAM, TCP Fast Open | — |
| 8 | Fail2Ban | `[sshd]` jail on the active SSH port | — |
| 9 | DNS | Cloudflare + Google via `systemd-resolved`: IPv4, IPv6 or both | — |
| 10 | Disable SSH socket | Switches from `ssh.socket` to `ssh.service` | — |
| 11 | System update | `apt-get update`, `dist-upgrade`, `autoremove` | — |
| 12 | Swap | 2 GB `/swapfile`, `vm.swappiness=10` | — |

<details>
<summary>Component details</summary>

1. **SSH port.** Accepts ports `1–65535` except the reserved `3`, `443`, `8443`, `9000`, `10443` and `40000`. Works with classic `sshd` / `ssh.service` and `ssh.socket`. With UFW active, the installer [copies supported SSH rules](#ports-and-ufw) and asks you to confirm login on the new port. Failures trigger rollback.
2. **SSH key.** Installs the key for `root` and `SUDO_USER`, then asks you to test it in a second terminal and explicitly confirm successful login before disabling passwords. Keep the original session open. The program also checks the effective SSH configuration; missing connection context leaves existing authentication enabled. After an interrupted run, start the program again to recover unconfirmed key changes. If an authorized keys file has changed, recovery skips that file, processes the other entries and keeps `/var/lib/fast-vps-setup/pending-ssh-keys.json` for administrator review.
3. **UFW.** Sets `default deny incoming` and `allow outgoing`, prepends the SSH rule and adds the [service rules](#ports-and-ufw). If UFW is already active and you select option 1, general firewall setup is skipped with a warning to preserve access restrictions.
4. **3x-ui.** Installs the panel on port `3` with a random login, password and Web Base Path, sets up the `x-ui` command and enables `systemd-timesyncd` for TLS / VLESS / Reality.
5. **telemt.** Installs telemt on port `8443` and enables `systemd-timesyncd`.
6. **WARP Watchdog.** Checks `warp-svc` / `warp-cli` on local port `40000` every minute with `/usr/local/bin/warp-watchdog.sh`, a `cron` job under `flock` and weekly `logrotate` for `/var/log/warp-watchdog.log`.
7. **BBR.** Enables `tcp_bbr` + `fq`, sets TCP buffers between 8 MB and 64 MB depending on RAM, `tcp_fastopen=3`, MTU probing, socket reuse and tunnel keepalives in `/etc/sysctl.d/99-bbr.conf`.
8. **Fail2Ban.** Installs `fail2ban` and `python3-systemd`, enables the systemd `[sshd]` jail with `maxretry = 5`, `findtime = 10m`, `bantime = 1h`.
9. **DNS.** Mode `1` sets IPv4 only, `2` IPv6 only, `3` both (default). Servers: `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `2606:4700:4700::1111`, `2606:4700:4700::1001`, `2001:4860:4860::8888`, `2001:4860:4860::8844`. Resets earlier global `DNS=` / `FallbackDNS=` without touching per-interface DNS and points `/etc/resolv.conf` to `systemd-resolved`. Resolution is verified with a real query to the first three nameservers, as glibc uses them. On failure the previous state is restored. An immutable `/etc/resolv.conf` is left untouched.
10. **Disable SSH socket.** Turns off `ssh.socket` activation on Ubuntu 24.04 and runs `ssh.service` on the configured port.
11. **System update.** Non-interactive `apt-get update && apt-get dist-upgrade -y && apt-get autoremove -y`. Waits for `dpkg` locks. `autoremove` is skipped if the upgrade fails.
12. **Swap.** Creates a `2 GB` `/swapfile` with mode `0600`, adds it to `/etc/fstab` and sets `vm.swappiness=10`. Checks free space first. Skipped when `zram` is active. If another swap is already active, only `vm.swappiness` is set.

</details>

<details>
<summary>Automatic tuning</summary>

- **File descriptor limits.** Raises `nofile` to `65535` soft and at least `524288` hard, without lowering higher OS defaults such as `1048576`. Applies to the process, PAM (`/etc/security/limits.d/99-custom.conf`) and systemd drop-ins for `x-ui` / `telemt`. Runs when BBR, 3x-ui or telemt is selected.
- **Conntrack.** When `nf_conntrack` is loaded, scales `nf_conntrack_max` (65536–262144+ by RAM) and `hashsize`, and sets 30 s TCP wait timeouts.
- **Journald.** Limits the journal to `SystemMaxUse=200M` and `MaxRetentionSec=7day`.
- **Utilities.** Installs `curl`, `wget`, `htop`, `iftop`, `iotop`, `net-tools`, `dnsutils`, `jq`, `socat`, `tar`, `unzip` and `ca-certificates` during updates or network setup.

</details>

## Ports and UFW

### Changing the SSH port with UFW active

1. Select option 1. The installer checks that the new TCP port is free and copies the original SSH rules in order. It preserves `ALLOW`, `LIMIT`, `DENY`, `REJECT`, IPv4/IPv6, the source address or subnet and the incoming interface. It labels the copies `fast-vps-ssh-…`.
2. **Keep the original session open.** A temporary `sshd` listens on the new port at the original addresses. Within five minutes, log in on the new port from a second terminal. Enter `yes` in the first terminal only after login succeeds. If you also select option 2, test the new key on the original port first.
3. The installer switches the main service and verifies SSH. Log in again before closing the original session. **The old UFW rules remain in place** after the old listener stops. Review them before reusing that port.

Migration requires `ss` from `iproute2`, stock UFW `before*` and `after*` files and unambiguous inbound rules with single numeric ports. Profiles (including `OpenSSH`), ranges, all-port rules, destination address restrictions, outbound or routed rules, a busy port or an existing TCP rule for the new port block migration. Provider firewalls and separate nftables/iptables policies remain under administrator control.

On rejection, timeout or error, the installer restores affected SSH configuration and removes its own rules after checking the original port. After a crash, run the installer again. If the crash occurred during SSH configuration changes, the old port cannot be confirmed or the rules have changed, it keeps the rules and `/var/lib/fast-vps-setup/pending-ufw-ssh.json` for administrator review.

### General UFW setup (option 3)

| Port | Protocol | Label | Opened when |
|---|---|---|---|
| SSH port | tcp | `SSH` | First rule during general setup |
| 443 | tcp, udp | `VPN` | 3x-ui or telemt is selected or installed |
| 3 | tcp | `PANEL` | 3x-ui is set up with public access (choice `2`) |
| 10443 | tcp | `SUBSCRIPTION` | 3x-ui is selected or installed |
| 8443 | tcp | `telemt` | telemt is selected or installed |
| 9000 | — | `nginx` | Always denied |
| 40000 | — | `warp` | Always denied |

## After installation

The summary shows the result of each component and the SSH port. After a successful 3x-ui setup it also shows the panel URL, the random login and password, and the SSH tunnel command for local mode. The `x-ui` command is available in the server console.

**Panel access.** By default (choice `1`) the panel listens on `127.0.0.1:3`. Run the printed SSH command on your computer, keep it running and open `http://127.0.0.1:8080/<secret_path>/`. Choice `2` exposes HTTP on port `3`.

**Exit codes.** Errors take precedence over warnings.

| Code | Meaning |
|---|---|
| `0` | Success or a normal skip |
| `1` | At least one error |
| `2` | Warnings, no errors |

## Security

> [!WARNING]
> Keep the current SSH session open until you have logged in from a second terminal. The local banner check cannot see your provider's firewall.

> [!CAUTION]
> Public panel mode (choice `2`) serves HTTP without TLS. Configure TLS before sending credentials over a public network.

> [!NOTE]
> Reboot after a kernel update or after enabling BBR.

## Build from source

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o setup_server .
go vet ./... && go test ./...
```

GitHub Actions runs `go vet`, `go test` (including `386`) and `shellcheck install.sh` on every push and pull request. Tags matching `v*` publish `setup_server_amd64`, `setup_server_arm64` and `checksums.txt` to [Releases](https://github.com/ohneRE-L/fast-vps-setup/releases).
