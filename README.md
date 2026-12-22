# harden-debian13

An interactive baseline-hardening script for fresh **Debian 13 (trixie)** servers,
built for repeatable fleet rollout. One script applies a consistent security
baseline, previews what it will change, and verifies a box after the fact.

## What it does

Applied as drop-in config files (idempotent; existing files are backed up to
`*.bak.<timestamp>` before any change):

- **SSH** — key-only auth, no root login, `AuthenticationMethods publickey`,
  `MaxAuthTries 3`, `MaxSessions 4`, `LoginGraceTime 30`, `RequiredRSASize 3072`,
  strong MACs, `LogLevel VERBOSE`, X11/agent/TCP forwarding and the Debian banner
  off, on a chosen port.
  Validated with `sshd -t` and reloaded (never restarted), with rollback on error.
- **ufw** — default-deny inbound, SSH scoped to your admin networks, optional
  web (80/443), scoped DNS (53), and a WireGuard UDP port.
- **fail2ban** — `sshd` + `recidive` jails, `banaction = ufw`, systemd backend,
  Debian journalmatch, escalating bans, with `python3-systemd`.
- **unattended-upgrades** — enabled with an auto-reboot window, optional
  security-only origins and failure email, plus `needrestart` in automatic mode.
- **sysctl** — kernel/network hardening drop-in (incl. `kernel.sysrq=0`); `ip_forward`
  set per the box's role.
- **auditd** — optional baseline audit ruleset watching identity/sudoers/sshd files,
  time changes, and kernel module loads.
- **misc** — disables core dumps, restricts cron dirs to root, locks the sshd drop-in
  dir, disables CUPS, checks AppArmor and time sync, optional passwordless sudo for an
  admin user (validated with `visudo`), optional Lynis audit, and an optional
  [WGDashboard](https://github.com/donaldzou/WGDashboard) web UI install.
- **container stack** *(optional — conveniences, not hardening)* — Docker CE from
  the official repo plus a `docker compose` stack in `/opt/server-stack`:
  [Portainer CE](https://www.portainer.io/) (Docker web UI),
  [Uptime Kuma](https://github.com/louislam/uptime-kuma) (monitoring), and
  [ntfy](https://ntfy.sh/) (push notifications for Kuma alerts). See
  [Container stack](#container-stack) for the firewall caveat.

**Not** handled: your SSH public keys (set those up yourself — the script disables
passwords) and the WireGuard tunnel itself (interface + peers).

## Usage

```bash
sudo ./harden-debian13.sh            # apply (interactive prompts)
sudo ./harden-debian13.sh --plan     # gather inputs, print what WOULD change, exit
sudo ./harden-debian13.sh --check     # read-only audit; exit 1 if any check FAILs
sudo ./harden-debian13.sh --revert   # undo hardening; restore pre-hardening ufw rules
sudo ./harden-debian13.sh --help
```

Four modes: `--plan` (before — preview resolved actions), apply, `--check`
(after — verify), and `--revert` (undo). `--check` exits non-zero on any failure,
so it can gate a provisioning run.

### Reverting a box

`--revert` removes the script's drop-ins, disables the services it enabled, undoes
the permission changes, and **restores the firewall**. On apply it snapshots your
existing ufw rules to `/etc/ufw/pre-harden.bak` first; `--revert` restores from
that, or — for boxes hardened by an older version — falls back to ufw's own
reset-time backups (`/etc/ufw/user.rules.<timestamp>`). It leaves installed
packages, any passwordless-sudo file, and WGDashboard in place (remove by hand).
Set `REVERT_YES=yes` to skip the confirmation prompt. As with apply, keep your
current session open and verify SSH/ufw before closing it.

### Unattended / fleet rollout

Pre-seed any prompt via environment variable and set `ASSUME_YES=1`:

```bash
sudo SSH_PORT=60104 ADMIN_CIDRS="192.168.0.0/24 10.0.0.0/16" \
     WG_PORT=51820 ADMIN_USER=alice OPEN_WEB=yes \
     INSTALL_WGDASH=yes WGDASH_PORT=10086 ASSUME_YES=1 \
     ./harden-debian13.sh
```

| Variable | Purpose |
|---|---|
| `SSH_PORT` | SSH listen port (default: `60000` + the host's last IP octet) |
| `ADMIN_CIDRS` | Space-separated networks allowed to reach SSH / used as fail2ban ignoreip |
| `DISABLE_FORWARDING` | `Y` to disable all SSH forwarding; `N` keeps TCP forwarding on |
| `BOX_ROUTES` | `Y` on routing / container / VPN-gateway boxes (sets `ip_forward=1`) |
| `OPEN_WEB` / `OPEN_DNS` | open 80/443, and scoped 53 |
| `WG_PORT` | WireGuard UDP port to open in ufw |
| `ADMIN_USER` | grant this user passwordless sudo (NOPASSWD ALL) |
| `INSTALL_WGDASH` / `WGDASH_PORT` | install WGDashboard and its web UI port |
| `REBOOT_TIME` / `UU_MAIL` / `SEC_ONLY` | auto-reboot time, failure email, security-only updates |
| `INSTALL_DOCKER` | `Y` to install Docker CE (implied if any tool below is selected) |
| `INSTALL_PORTAINER` / `INSTALL_KUMA` / `INSTALL_NTFY` | select the container tools |
| `STACK_BIND` | bind address for the tools' ports (`127.0.0.1` default, or `0.0.0.0`) |
| `PORTAINER_PORT` / `KUMA_PORT` / `NTFY_PORT` | ports (default `9443` / `3001` / `8080`) |
| `NTFY_BASEURL` | public base URL clients use to reach ntfy |
| `DOCKER_GROUP` | `Y` to add `ADMIN_USER` to the (root-equivalent) docker group |
| `ASSUME_YES` | take defaults for any unanswered prompt (non-interactive) |

## Container stack

Optional, and purely a convenience to save post-build installs — it is **not** part
of the hardening. Selecting any of Portainer / Uptime Kuma / ntfy pulls in Docker CE
and writes a `docker compose` stack to `/opt/server-stack`. Uptime Kuma reaches ntfy
over the internal compose network (`http://ntfy/`), so Kuma can fire alerts to ntfy
out of the box; the script auto-creates an ntfy `alerts` user with rw on the
`monitoring` topic and prints its password/token once.

**Docker bypasses ufw.** A published container port is inserted into iptables ahead
of ufw's rules, so ufw will *not* filter it. The script handles this by where it
**binds** the ports (`STACK_BIND`):

- `127.0.0.1` (default) — ports are on loopback only; reach them with an SSH tunnel,
  e.g. `ssh -p <sshport> -L 9443:127.0.0.1:9443 user@host`. Nothing is exposed.
- `0.0.0.0` — ports are on all interfaces. Use this **only** when an upstream/edge
  firewall controls access (e.g. a **Hostinger cloud firewall**), which filters
  traffic before it reaches the VPS and Docker. Allow only your admin/home network
  to the stack ports there; the script prints the exact port list at the end.

`--revert` stops the stack (`docker compose down`) but keeps Docker, images, and the
named data volumes. Purge data with `docker compose down -v`.

## Safety

- **Install your SSH key first** — the script disables password auth; it warns and
  requires confirmation if it can't find an `authorized_keys`.
- Keep your current session open and test a new SSH session on the new port before
  closing it. The firewall preserves established connections during the run.
- Every changed file is backed up to `*.bak.<timestamp>`.

## Notes

- Tuned for Debian 13; it warns (but continues) on other releases.
- The WGDashboard step is the one piece that fetches from outside Debian's repos
  (GitHub/PyPI) and depends on that project's installer — opt-in, and pinned to a
  release tag.
- Requires root.

## License

GPLv3 — see [LICENSE](LICENSE).
