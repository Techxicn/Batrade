# Batrade Home-SOC

Batrade is a passive intrusion detection system for home and small-office networks. It monitors the local LAN, maintains a device inventory, detects known threat patterns, and delivers alerts via Telegram, Discord, or a local log file. It never blocks traffic.

## What it detects

- ARP spoofing (MAC-IP binding conflicts, gateway impersonation)
- ARP sweep / host enumeration
- SYN port scans
- Rogue DHCP servers
- Router reboots (gateway MAC change)
- New or unauthorized devices joining the network
- Device-type classification (router, camera, printer, TV, phone, PC, server, IoT) with explainable reasons and manual override (`D-17`)
- Role-based port policies: Telnet or SMB on a camera/IoT device is critical even if the port is not in the generic risky list (`D-18`)
- Risky open ports on known devices — TCP (Telnet, RDP, VNC, SMB…) and, with `CAP_NET_RAW`, UDP (UPnP/SSDP 1900, mDNS 5353)

## Requirements

- Python 3.11 or later.
- Linux with `nmap` and `iproute2` (`ip` ships with every desktop/server distribution).
- `arp-scan` for full live mode (optional — the sensor degrades gracefully without it).
- Python packages: `PyYAML`, `Flask`, `defusedxml`, `scapy` (from the distribution or from a virtualenv).
- `CAP_NET_RAW` for live mode: passive capture, `arp-scan` and the UDP pass. Without it the sensor runs in `degraded` mode.

On distributions that mark the system interpreter as externally managed (PEP 668: Fedora, recent Debian/Ubuntu, Arch), use the `--venv` installer flag.

## Supported distributions

Batrade has no distribution-specific code: it only shells out to `iproute2` (`ip`), `nmap`, optionally `arp-scan` and (for the service guard) `systemctl`. The installer detects the distribution from `/etc/os-release` and picks the matching package manager:

| Family | Distributions | Manager | Packages |
|---|---|---|---|
| Debian | Debian, Ubuntu, Kali, Parrot, Mint, Pop!_OS | `apt` | `nmap arp-scan iproute2 python3 python3-venv python3-yaml python3-flask python3-defusedxml python3-scapy` |
| Fedora / RHEL | Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux | `dnf` | `nmap arp-scan iproute python3 python3-pyyaml python3-flask python3-defusedxml python3-scapy` |
| Arch | Arch, BlackArch, Manjaro | `pacman` | `nmap arp-scan iproute2 python python-pyyaml python-flask python-defusedxml python-scapy` |
| openSUSE | Leap, Tumbleweed, SLES | `zypper` | `nmap arp-scan iproute2 python3 python3-PyYAML python3-Flask python3-defusedxml python3-scapy` |
| Alpine | Alpine (edge) | `apk` | `nmap arp-scan iproute2 python3 py3-yaml py3-flask py3-defusedxml py3-scapy` |

## Installation

### From the repository

```bash
bash install.sh                  # environment check + database (system Python)
bash install.sh --venv --link    # recommended for development: .venv + `batrade` in ~/.local/bin
bash install.sh --install-deps   # also installs nmap/arp-scan/iproute2 with the detected manager
bash install.sh --systemd        # installs the systemd units (root required)
bash install.sh --venv --ml      # also installs numpy, needed by the flow engine
```

The repository installer:

1. detects the distribution and package manager (apt, dnf, pacman, zypper, apk);
2. reports missing system tools and, with `--install-deps`, installs them;
3. verifies the Python modules (system interpreter or `.venv`);
4. creates `var/` and `.env` (mode 600) when missing and leaves `config.yaml` untouched;
5. initializes the database, lists the interfaces and runs `doctor`.

`--link` warns when the target directory is not in `PATH`. Re-running the installer is safe: it never replaces the database, the configuration or the secrets file.

### System-wide installation (machines and VMs)

```bash
sudo bash install.sh --system                          # install to /opt/batrade
sudo bash install.sh --system --install-deps --start   # + system packages, then start sensor and panel
sudo bash install.sh --system --prefix /srv/batrade --dry-run   # show the plan, change nothing
sudo bash install.sh --system --ml                     # also installs numpy (flow engine)
bash install.sh --proxy                                # print the TLS reverse-proxy recipe, install nothing
sudo bash install.sh --uninstall                       # remove code and command, keep var/, .env, config.yaml
sudo bash install.sh --uninstall --purge --yes         # also delete data and configuration
```

- Runs as root; otherwise it tells you to use `sudo`.
- Copies the repository **without** `.git`, `var/`, `.venv`, `.env` or build cruft, creates the virtualenv inside the prefix and installs the package there.
- Writes `/usr/local/bin/batrade` as a small wrapper that pins `BATRADE_ROOT` to the prefix and execs the venv binary, so `batrade` works from any directory. It warns if that directory is not in `PATH` (sudo commonly uses `secure_path`). `BATRADE_BIN_DIR` overrides that directory — needed when you run more than one instance (see *Multi-VLAN*).
- `--proxy` needs no root and installs nothing: it prints the Caddy/Nginx recipe, the `openssl rand -hex 32` line for `DASHBOARD_TOKEN` and the reminder that the Flask stays on `127.0.0.1:8000`.
- **Upgrades preserve state**: an existing `config.yaml`, `.env` and `var/` are reused, never overwritten.
- `--dry-run` prints every step and changes nothing. `--start` launches sensor and dashboard at the end.
- `--ml` also installs the `[ml]` extra (numpy) in the venv. Without numpy the flow engine starts but scores nothing, so the installer always reports whether numpy is there.
- `--uninstall` refuses while a CLI-managed component is alive, removes the wrapper and the code, and keeps `var/`, `.env` and `config.yaml`; `--purge` deletes those too after asking you to type `BORRAR` (`--yes` skips the prompt).

### Manual installation

Install the system packages from the table above, then:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
python3 -m batrade init
```

## Quick start

This section assumes `batrade` is in `PATH` (from `--link` or `--system`); otherwise use `.venv/bin/batrade` or `python3 -m batrade`.

**1. Check what will be monitored.**

```bash
batrade interfaces
batrade doctor
```

`interfaces` lists every IPv4 interface with its kind (Ethernet, Wi-Fi, loopback), address and whether it carries the default route. `doctor` shows the interface, subnet, gateway, effective mode, effective user, schema version, heartbeat age and a "prueba en VM" block. `batrade init` is safe to repeat.

**2. Start both components in the background.**

```bash
batrade start
batrade status
```

`start` launches the sensor and the dashboard detached, with PID files in `var/` and logs in `var/log/`. `status` prints both PIDs, the heartbeat age, the effective user and mode, and the panel URL. Open **http://127.0.0.1:8000**:

| Route | Content |
|---|---|
| `/` | Summary: today's alerts by severity, devices online, unknown/unauthorized, latest events |
| `/devices` | Inventory with trust state, device type, vendor, hostname, last seen |
| `/events` | Alert history with severity, verification state and false-positive marking |
| `/health` | Heartbeat, capabilities, mode, interface/subnet, tool status, UDP coverage |
| `/learning` | Baseline review and `approve-baseline` button |

Check it without a browser:

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/health
```

Stop or restart with `batrade stop` / `batrade restart`. Use `--only sensor` or `--only dashboard` to control one component, and `start --mode degraded` to force a sensor mode. If a component dies immediately (for example because port 8000 is taken), `start` prints the last lines of its log.

**3. Run in the foreground (optional).** Use two terminals; Ctrl+C stops each component.

```bash
batrade sensor       # prints the selected mode and interface
batrade dashboard    # http://127.0.0.1:8000
```

`auto` uses `live` when `CAP_NET_RAW` and `arp-scan` are available, otherwise `degraded` (netlink neighbor table + nmap TCP connect). The dashboard listens only on loopback by default; use `--host` / `--port` to change it, and exposing it beyond loopback requires `DASHBOARD_TOKEN` in `.env` (configuration validation refuses to start otherwise).

Logs live in `var/log/`: `sensor.out` / `dashboard.out` (console copy) and `batrade.log` (JSONL, rotated). Alerts append to `var/alerts.log` when the local channel is enabled and the event is warn/crit.

**4. Try the demo without any privileges** (does not touch the network). Stop the sensor first because it shares the database:

```bash
batrade stop
batrade demo
batrade dashboard
```

`demo` seeds the database with synthetic detection scenarios. See *Resetting the database* to clean it up afterwards.

**What to expect on first run:** devices appear in `/devices` after the first sweep (immediately at startup, then every 30 s by default), new-device events are `info` while learning mode is active, and alerts only start once a `warn`/`crit` pattern is detected. Review the inventory and run `batrade approve-baseline` to end learning mode.

## Network auto-detection (Ethernet and Wi-Fi)

The default `config.yaml` needs no editing:

```yaml
network:
  interface: auto   # eth0, enp3s0, wlp2s0, wlan0... chosen at startup
  cidr: auto        # derived from the interface address and netmask
  gateway_ip: null  # taken from the default route
```

Selection order:

1. the interface named in `network.interface`, when set explicitly;
2. the interface carrying the IPv4 default route (unless it is a VPN or virtual bridge);
3. a wired interface with a private IPv4 address, preferring Ethernet over Wi-Fi;
4. any non-virtual interface with IPv4. Docker, libvirt, veth and tailscale bridges are ignored.

`cidr: auto` derives a normalized CIDR (for example `192.168.0.0/24`) from the chosen interface. `gateway_ip: null` adopts the default route only when it belongs to the monitored subnet; otherwise the gateway stays unset and the dashboard says so.

**`dhcp_server_ip` from the config always wins.** When it is set, the DHCP rule compares every `DHCPOFFER` against that address and a different server is an immediate `crit`. Left empty, the sensor *learns* the first DHCP server it sees: convenient on day one, and blind to a rogue server that answers before the real one. `doctor` warns while the server is being learned and suggests pinning it in `config.yaml`.

Pin `gateway_ip` for the same reason. With `null` the sensor adopts the default route at every start; that is right for a laptop that moves between networks, but a fixed gateway is what turns *the gateway changed its MAC* into an immediate `crit` instead of a quiet re-learning. `gateway_ip` from the config (or from the stored baseline) wins over the route.

**Mirror port (SPAN): `capture_interface`.** Leave it `null` when the sensor captures on the interface it is managed through. On a switch port mirror, set `network.capture_interface` to the monitoring NIC: the sniffer opens it in promiscuous mode so it keeps every replicated frame, not only the ones addressed to the sensor. That NIC usually has no IPv4 and that is fine — `doctor` says so and the sweep, the gateway learning and the ARP verification keep using `network.interface`. If the capture NIC *does* have an address, discovery probes from it; if it does not, discovery falls back to the management interface, because `arp-scan` cannot transmit from a port without an address.

List the interfaces with their kind, address, MAC and whether they carry the default route:

```bash
batrade interfaces
```

```
INTERFAZ      TIPO      ESTADO  IP/CIDR             MAC                RUTA
eth0          ethernet  up      192.168.0.50/24     aa:bb:cc:00:11:33  defecto
wlp2s0        wi-fi     up      10.0.0.20/24        aa:bb:cc:00:11:33
vmnet19       ethernet  up      192.168.150.1/24    aa:bb:cc:00:11:33
lo            loopback  up      127.0.0.1/8         00:00:00:00:00:00
```

To monitor a specific network, set the name explicitly and keep `cidr` automatic:

```yaml
network:
  interface: vmnet19
  cidr: auto
```

For example, `interface: wlp2s0` monitors the wireless LAN even when Ethernet carries the default route; use the wired name (`eth0`, `enp3s0`, `eno1`) when the cable is the network under watch.

Wi-Fi works for discovery and netlink monitoring, but a managed-mode card cannot capture other clients' unicast traffic. Passive sniffing only sees the sensor's own traffic and broadcast/multicast frames; use a wired port mirror or a monitor-mode interface when full packet visibility is required. `doctor` warns when the selected interface is wireless or looks like a hypervisor NIC.

## Sensor modes

The sensor has five modes (`sensor.mode`: `auto`, `live`, `degraded`, `replay`, `simulate`). `auto` picks the best one the current process can actually run, and `doctor` shows the decision.

| Mode | Requires | Description |
|---|---|---|
| `live` | `CAP_NET_RAW`, `arp-scan` | Passive packet sniffing + active ARP sweep + UDP pass |
| `degraded` | nothing extra | Netlink neighbor table + nmap TCP connect scan (no UDP pass) |
| `replay` | `scapy` | Feeds the detection engine from a recorded `.pcap` file |
| `simulate` | `scapy` | Feeds the engine with built-in synthetic scenarios |
| `auto` | — | Picks `live` or `degraded` based on available capabilities |

**Flow engine (off by default).** `flow.enabled: false` keeps the sensor exactly as it was: no extra thread, no extra callback on the sniffer. When enabled, the sniffer hands every raw packet to `batrade/flow`, which groups conversations into a `flow.window_s` window, extracts features and scores each closed flow; a score above `flow.anomaly_threshold` becomes a `flow_anomaly` warning stored like any other finding. Flows with fewer than 3 packets are not scored: training discards them, so the model has never seen one and every DNS lookup or ARP exchange would look anomalous (D-14). Short flows that matter (scans, sweeps) belong to the rules (D-09).

The scorer is an isolation forest written against `numpy` (no scikit-learn), fed with a baseline of normal traffic:

```bash
pip install '.[ml]'                      # numpy, optional extra (or: install.sh --system --ml)
python scripts/train_baseline.py --pcap fixtures/pcaps/baseline.pcap --out var/flow_model
# with segmentation (default kmeans; `segmentado` scores per segment):
python scripts/train_baseline.py --pcap fixtures/pcaps/baseline.pcap \
    --out var/flow_model --segmenter segmentado
# with a capture of your network: keep the last 20 % aside to measure false positives (D-15)
python scripts/train_baseline.py --pcap baseline.pcap --out var/flow_model --holdout 0.2
# retraining with panel feedback: fold `fp`-labeled flow anomalies into the baseline and check `tp` ones (D-16)
python scripts/train_baseline.py --pcap baseline.pcap --out var/flow_model --holdout 0.2 --db var/batrade.db
```

`flow.segmenter` matches the flag: `none` scores with the global forest, `kmeans` keeps the same score and only labels each flow with its segment, `segmentado` scores with the forest of the flow's segment (a segment with fewer flows than the training minimum falls back to the global one). The number of segments is chosen once from the baseline (2..8, by silhouette) and stored in the JSON. `segmentado` is **experimental** (D-11): with a 60-flow synthetic baseline it *worsens* the separation (C2 0.9826 -> 0.9538, a normal flow 0.42 -> 0.83) because a 14-26 flow segment gives each score step a resolution of ~4 %. Do not enable it until you retrain with hundreds or thousands of flows per segment and the measurement improves.

**What the flow engine sees, and what it does not.** The global Isolation Forest flags conversations that are globally rare: data exfiltration (large asymmetric byte counts), flows with an impossible shape, and connections to unusual destination ports. It does **not** detect long-period C2 beaconing with regular jitter (D-10): with ten per-flow features and one random feature per split, a single anomalous dimension is diluted, and a periodic beacon lands around the 97th percentile of the baseline (0.9826) rather than outside it. Beacon detection needs per-origin aggregate features and a real baseline that passes D-15 (at least 300 training flows and at most 1 % of a held-out slice above the threshold); until that data exists the feature work is not open, and lowering the threshold will not create the capability. Port scans and host sweeps are still `SynScanRule` and `ArpSweepRule` territory, not the flow engine (D-09).

That writes `var/flow_model.npz` (the trees) and `var/flow_model.json` (format version, tree count, seed, training date, pcap hash, Batrade version and, with `--holdout`, the held-out measurement). Without a model — or without `numpy` — the engine falls back to `DummyScorer`, logs `modelo no entrenado` and emits nothing. There is a synthetic baseline capture in `fixtures/pcaps/baseline.pcap` (normal sessions, DNS and ARP) so the command works out of the box; retrain on a capture of *your* network before trusting it. Scores stay at or below `0.9` for flows inside the baseline and climb towards `1.0` only beyond it, so a threshold of `0.95` means "nothing like this was in the baseline" while `0.99` demands an even clearer outlier.

That holds by construction, so the training scores say nothing about false positives. `--holdout 0.2` trains on the first 80 % of the capture (by time), scores the last 20 % the way the sensor would and prints how many flows cross `--threshold` (set it to your `flow.anomaly_threshold`) and how many alerts per day that rate means before deduplication. The saved model is the one that was measured. The script also says whether the baseline passes D-15 and, if not, why.

**Retraining with panel labels (D-16).** When you mark a `flow_anomaly` alert as a false positive (`fp`) in `/events`, its feature vector is already stored in `detalle_json`. Passing `--db var/batrade.db` to `train_baseline.py` adds those `fp` vectors to the training set (never to the temporal holdout), verifies that any `flow_anomaly` marked as real (`tp`) still stays above `--threshold`, and records the summary under `feedback` in the model JSON. Use `/events` or `batrade stats` to inspect the per-rule false-positive rate across evaluated alerts.

**Capturing your baseline.** Leave the sensor running in `live` mode with `flow.enabled: false`, so its own ARP sweeps are part of what is normal, and capture on the capture interface with the sniffer's filter. Do not pass `-s`: packet sizes are features, and truncated packets teach the model something else.

```bash
sudo tcpdump -i <capture-interface> -w baseline.pcap 'arp or (ip and (tcp or udp))'
```

Capture at least 24 hours, ideally a week, of traffic with no tests or unusual devices on the network, and use the same `--window-s` as `flow.window_s`. The pcap holds full packet contents, including any clear-text credentials, so keep it at mode 600 and delete it after training; the model only stores its hash. Without a mirror port the sensor only sees its own traffic plus broadcast and multicast, so that is all the model learns and watches; retrain if you move the sensor to a mirror port.

## Port scanning, UDP and scheduling

`scan` in `config.yaml` controls both what nmap does and when it runs:

| Key | Default | Effect |
|---|---|---|
| `enabled` | `true` | Enables the scan workers and automatic scheduling |
| `max_concurrent` | `2` | Simultaneous nmap processes; also the per-sweep budget for weekly rescans |
| `timing` | `-T3` | nmap timing template |
| `standard_timeout` | `300` | Process timeout of the `standard` profile (capped at 300 s) |
| `quick_timeout` | `120` | Process timeout of the `quick` profile |
| `udp_timeout` | `60` | `--host-timeout` of the UDP pass (minimum 5); the nmap process gets this plus 30 s |
| `quick_periodic_hours` | `24` | A device whose last scan is older than this gets a `quick` rescan |
| `weekly_rescan_days` | `7` | Trusted (`confiable`) devices get a new `standard` scan after this many days (RF-10) |
| `exclude` | `[]` | Targets never scanned: bare IPv4 addresses or CIDR networks |
| `risky_ports` | 10-port catalogue | `{port, protocol, service, reason}`; `protocol` is mandatory |

Scheduling happens after each sweep: a device seen for the first time gets a `standard` scan; an overdue trusted device gets a new `standard`; anything else overdue gets a `quick`. Weekly rescans are staggered — at most `max_concurrent` per sweep, oldest first — so a network that was offline for a week does not fire a burst of nmap processes. In-flight jobs are coalesced by `(address, profile)`, and the same pair requested from the dashboard cannot be queued twice.

**When a target does not answer.** A scan that ends in timeout, or whose XML comes back truncated or empty (nmap was killed mid-run), is a *target* failure, not a broken tool: it does not touch `tool_status.fallos_consecutivos`, the partial XML is deleted immediately, and the attempt is recorded in `scans` as `error`. That record is what backs off the target: a trusted device whose `standard` scan just failed is not rescanned on every sweep, only after `quick_periodic_hours`. `/health` shows the latest failures with a sentence saying what happened and what to do — if the host will never answer, list it under `scan.exclude` and it stops being scanned, both automatically and from the dashboard.

**UDP pass.** The catalogue's UDP ports are scanned with a second, tightly bounded nmap invocation (`-sU -sV --version-light -p U:<catalogue> --host-timeout <scan.udp_timeout>s --max-retries 1`) only when the sensor has `CAP_NET_RAW`. Version detection is what turns an `open|filtered` into `open` when the service answers the probe; only ports reported `open` are stored, because `open|filtered` is the normal outcome for UDP without a reply and would produce false positives. Without raw capture the pass is skipped, the sensor logs the limitation once per scan, and `/health` shows *"UDP no verificable sin CAP_NET_RAW"*. A protocol that was not scanned never marks its known ports as closed.

**Closing ports is a claim, and only `standard`/`vuln` may make it.** `quick` (`-F`) covers roughly the top 100 TCP ports, so its silence about everything else proves nothing: it only opens and updates ports. A port that really disappears is marked `closed` by the next `standard` scan, and if it later comes back, that reappearance is reported again as `port_new` (and `port_risky` for catalogue ports) because a service that returns is news. The trade-off: a genuine closure can take until the next `standard` scan (weekly by default) to be reflected in the panel.

### Verifying UDP detection by hand

This cannot be automated in the test suite: it needs `CAP_NET_RAW`, nmap probing a real device, and a service that actually answers. Do it on the VM with a device that speaks SSDP or mDNS (a smart TV, a printer, a NAS, or the router itself).

1. Confirm the sensor really has raw capture: `batrade doctor` must print `CAP_NET_RAW : sí` and `modo … efectivo: live`.
2. Make sure ports `1900` and `5353` (UDP) are in `scan.risky_ports` — the default catalogue includes both.
3. Trigger a `standard` scan of that device: dashboard → device detail → *Escaneo manual* → `standard`, or `sudo batrade sensor --mode live` and wait for the first sweep.
4. Expected result: a `port_risky` (warn) event in `/events` for that device mentioning `1900/udp` (UPnP/SSDP) or `5353/udp` (mDNS), and the port listed in the device detail with protocol `udp`.
5. If the pass only times out, raise `scan.udp_timeout` and retry. If nmap still reports `open|filtered` for a device you know is answering, that is expected for services that ignore version probes; Batrade deliberately does not turn `open|filtered` into an event.

## Data retention

The sensor purges once an hour, using `sensor.retention_days` (default 90):

- `events` older than the cutoff (`last_ts`);
- finished `scans` rows and their nmap XML files under `paths.scans_dir`;
- `device_history` presence rows;
- `notification_queue` rows already `enviado` or `agotado`.

Pending notifications are never removed: a network outage must not lose alerts. XML files are deleted only after resolving the real path and confirming it stays inside `paths.scans_dir`; a manipulated path or a symlink pointing elsewhere is ignored and logged, and a missing file is tolerated.

## Database schema and migrations

The schema is versioned with `PRAGMA user_version` and an ordered `MIGRATIONS` list in `batrade/db.py`. `SCHEMA_VERSION` is derived from that list, so there is a single source of truth (currently **v3**, which adds the device-type columns and index). On startup (`init`, `doctor`, sensor, dashboard) only the pending migrations are applied, each one in its own transaction together with the version bump: a migration that fails leaves the schema and the version untouched. Migrations are additive and idempotent.

Before migrating an existing database with data, a backup is written next to it as `<db>.bak-v<N>` with mode `600`; an existing backup is never overwritten (`-2`, `-3`, … are appended). A brand-new database receives every migration and ends at the latest version. `batrade init` and `batrade doctor` print the schema version actually stored in the file.

## Resetting the database

`demo`, `replay` and `simulate` write real rows into the same database as the live sensor, so after a test session the inventory and events are polluted. `reset-db` cleans them:

```bash
sudo batrade stop                      # the sensor must not be running
sudo batrade reset-db                  # asks you to type REINICIAR
sudo batrade reset-db --yes            # non-interactive
sudo batrade reset-db --keep-devices   # keep inventory, wipe events/ports/scans
sudo batrade reset-db --keep-logs      # keep scan XML and var/alerts.log
sudo batrade reset-db --no-backup      # skip the safety copy
```

- **Root only.** The command checks `geteuid() == 0` and refuses otherwise; it does not implement its own password.
- **Sensor stopped.** If a CLI-managed sensor or `batrade-sensor.service` is running it refuses and tells you to stop it first (it never stops it for you).
- **Confirmation.** Without `--yes` it prints what will be deleted (path, size, row counts) and requires typing `REINICIAR`; without a TTY it aborts.
- **Backup by default.** `<db>.bak-reset-<epoch_ms>` with mode 600, created with SQLite's backup API and never overwritten.
- **Scope.** By default every data table is emptied (inventory, history, ports, scans, events, queue, requests, heartbeat, tool status, baseline) and `init` runs again: learning mode back on, no baseline. `--keep-devices` keeps inventory, history and baseline and only clears events/ports/scans/queue/requests/tool status.
- **Artifacts.** Scan XML under `paths.scans_dir` and `var/alerts.log` are cleared too (path containment enforced; symlinks and files outside the directory are ignored).
- **Audit.** The operation is logged in `var/log/batrade.log` with scope, row counts and the invoking user (`SUDO_USER`), never inventory contents.

### Restoring a backup

There are two kinds of backup, both next to the database and both mode `600`:

- `<db>.bak-v<N>` — written automatically before a migration.
- `<db>.bak-reset-<epoch_ms>` — written by `reset-db` unless you passed `--no-backup`.

To go back, stop the writer and swap the file (SQLite must not be open):

```bash
sudo batrade stop
cd var
mv batrade.db batrade.db.roto              # keep the bad one, don't delete it
cp batrade.db.bak-reset-1730000000000 batrade.db
sudo batrade doctor                       # schema version and row counts
```

If the backup is older than the code, the next start applies the pending migrations
(and writes a new `.bak-v<N>` first). A `-2`, `-3`… suffix means an earlier copy with the
same tag already existed; sorted by name, the highest suffix is the newest.

Exit codes: `0` done, `1` refused or cancelled, `2` invalid arguments or configuration. The reset is **never** exposed in the dashboard and never runs automatically.

## CLI reference

```
batrade <command> [options]

Commands:
  doctor            Check environment capabilities and configuration
  init              Create the database and required directories
  interfaces        List detected IPv4 interfaces (alias: ifaces)
  start             Start sensor and dashboard in the background
  stop              Stop both components
  restart           Restart both components
  status            Show PIDs, heartbeat age, user and effective mode
  sensor            Run the monitoring daemon in the foreground
  dashboard         Serve the web dashboard in the foreground
  demo              Seed the database with demonstration scenarios
  approve-baseline  Mark all current devices as trusted
  reset-db          Wipe data and scan artifacts (root only, sensor stopped)
  export            Export devices, events, or ports as CSV or JSON
  stats             Show per-rule TP/FP counts, false-positive rates, and ML feedback readiness
  explain           Explain an alert on demand with any LLM via API key (D-19)

Global options:
  --config FILE     Path to config.yaml (default: config.yaml)
  --root DIR        Project root (default: BATRADE_ROOT, else the installed package)
  --version         Print version and exit
```

The root is resolved as `--root` > `BATRADE_ROOT` > the directory of the installed package, so the command works from any working directory. `--system` installs the wrapper in `/usr/local/bin`; `--venv --link` links the venv script into `~/.local/bin`; otherwise use `.venv/bin/batrade` or `python3 -m batrade`.

## Alerts

The sensor supports three notification channels, configured under `notify.channels` in `config.yaml`:

- `local` — enabled by default; appends plain-text alerts to `var/alerts.log`
- `telegram` — sends a message to a Telegram chat; requires `TELEGRAM_TOKEN` and `TELEGRAM_CHAT_ID` in `.env`
- `discord` — posts to a Discord webhook; requires `DISCORD_WEBHOOK` in `.env`

Copy `.env.example` to `.env`, fill in the credentials you want to use, and restrict permissions:

```bash
cp .env.example .env
chmod 600 .env
```

Every alert answers *what happened / why it matters / what to do*, plus event, time, source/destination and accumulated repetitions. A failed delivery never loses the event: it stays queued with backoff and visible in the panel.

## AI configuration and on-demand recommendations

The gear icon in the top bar opens `/config/llm`, a single SSR screen for the AI
provider. It supports OpenAI, Anthropic, Gemini, Ollama and a generic
**OpenAI-compatible** option for DeepSeek, GLM, OpenRouter, Groq, Mistral, xAI,
Together, LM Studio or any endpoint that implements `GET /models` and
`POST /chat/completions`. The generic option requires a base URL such as
`https://api.deepseek.com/v1`.

**Settings screen.** One screen, one save button:

| Control | What it does |
|---|---|
| **Preset** | Fills provider, base URL and model for a known service (DeepSeek, GLM, Together, OpenRouter, Groq, Mistral, xAI, Ollama). |
| **Provider** | `openai`, `anthropic`, `gemini`, `ollama` or `openai-compatible`. |
| **Base URL** | Provider endpoint. Empty uses the provider's official endpoint; **required** for `openai-compatible`. |
| **API key** | Password field, write-only. It is never rendered back, not even masked. |
| **Test connection and find models** | Calls the provider's list endpoint and fills the model selector; non-chat ids are filtered. |
| **Model** | Text field plus a selector populated by the test. If the provider does not expose a list, type the model by hand. |
| **Save configuration** | Persists provider, base URL and model in the panel database. |
| **Disconnect / Change API** | Appears when the panel has a saved configuration or an in-memory key. Clears both and lets you start over; it never edits `.env`. |

Typical base URLs:

| Provider | Base URL |
|---|---|
| OpenAI | `https://api.openai.com/v1` (or empty) |
| DeepSeek | `https://api.deepseek.com/v1` |
| GLM (Zhipu) | `https://open.bigmodel.cn/api/paas/v4` |
| Ollama (native) | `http://127.0.0.1:11434` |
| Ollama (OpenAI-compatible) | `http://127.0.0.1:11434/v1` |
| Anthropic | `https://api.anthropic.com` (or empty) |
| Gemini | `https://generativelanguage.googleapis.com` (or empty) |

**Where each value lives.** Provider, endpoint and model go to SQLite
(`network_baseline`, keys `settings.llm.*`). The API key never goes to SQLite:
it stays in the panel process memory for the current session (8 h) and is lost
on restart, or it is read from `LLM_API_KEY` in `.env` with mode `600`. The
screen shows only the key source (`sesión (memoria)`, `.env (LLM_API_KEY)` or
`ninguna`). The key is scoped per provider, so changing provider does not reuse
the previous one's key. For a multi-worker deployment, use `.env`; the
in-memory key is per process.

**Timeouts.** Model listing and text generation use `llm.timeout_s`, default
**45 seconds** (range 1..120). Increase it for slow cloud models or long
recommendations; a timeout returns an actionable error that names the configured
limit instead of the raw `urllib` message.

**Managed by `.env`.** If the active key comes from `.env`, the screen is
read-only: provider, endpoint, model and key inputs are locked, **Save** is
disabled, and a banner explains that the configuration must be changed in the
file. **Test connection** remains available to verify the `.env` configuration.
The panel never rewrites `.env`.

**Disconnect / Change API.** For panel-saved configurations, this button clears
the `settings.llm.*` values and the in-memory key for the current session, so the
next request starts from an empty configuration. It does not delete or modify
`LLM_API_KEY` in `.env`; if that key exists, it becomes the fallback after the
panel configuration is cleared.

- **Test connection.** `POST /config/llm/test` calls the provider's list
  endpoint and returns the chat model ids as JSON; obvious non-chat entries
  (embeddings, audio, moderation, rerank) are filtered. If the provider does not
  expose a list, the screen shows a default list and the model can be typed by
  hand.
- **Save.** `POST /config/llm/save` stores only `provider`, `endpoint` and
  `model` in the panel database (`network_baseline`, keys `settings.llm.*`).
  **The API key is never written to SQLite.** It lives in the panel process
  memory for the current session (8 h) and is lost on restart; for persistence,
  put `LLM_API_KEY` in `.env` with mode `600`. The screen never renders the key,
  only its source (`sesión (memoria)`, `.env (...)` or `ninguna`).
- **Device recommendations.** The *observed ports* card of `/devices/<id>` has a
  `[ solicitar recomendaciones ]` button. It is disabled with the tooltip
  *Configure la IA en ajustes* until provider, model and key are available.
  `POST /devices/<id>/recomendar` builds a context with identity, open ports and
  the latest alerts, wraps it in `<device_data>...</device_data>`, and asks the
  configured model for a **brief tactical report**: risk, findings and a
  numbered action list. The reply is parsed by a small built-in Markdown
  renderer (bold, lists, tables and paragraphs) that creates DOM nodes with
  `textContent` — never `innerHTML` — and long answers or wide tables scroll
  inside the `.ai-panel` instead of breaking the page layout.
- **No background calls.** Nothing is sent to a provider until the operator
  presses *Test*, *Explain* or *Request recommendations*. Only metadata already
  stored by Batrade is sent: no packet payloads or captures.
- **Security.** The configuration POSTs require the panel CSRF token and, when
  `DASHBOARD_TOKEN` is set, an authenticated session. HTTPS is required for
  public endpoints whenever an API key is sent; plain HTTP is accepted only for
  loopback or private-LAN hosts. The key is redacted from provider errors and
  never appears in logs or HTML.

The event-level explainer at `/events/<id>/explicar` (and `batrade explain`)
shares the same configuration and uses the same `<evento_json>` containment.

## Live panel

The panel no longer needs a manual reload. Every `dashboard.live_poll_s` seconds (3 by
default, range 1..60) the browser requests `GET /api/live` — the read-only JSON
route used by the live panel — and uses the answer to refresh the *Panel* counters, the
*Alerts* table, the sensor heartbeat and the in-page notices. No WebSockets and no SSE:
one `GET` every few seconds.

- **Cursor, not history.** The first response only carries `max_id`, the summary and the
  heartbeat; from then on the client asks for `?after=<id>`. Opening or reloading the
  panel never fires notices for what was already in the database. Deduplicated
  repetitions do not come back (same rule as the sensor notifications); a `warn`→`crit`
  escalation does, because it is a new event with its own id.
- **Pop-ups.** Up to four at a time. A `crit` stays until you close it; a `warn` fades
  after 10 s. More than three in one cycle collapse into a single "N new alerts" notice.
- **Sound.** Synthesized with Web Audio, no files and no CDN: one tone for `warn` and a
  lower double tone for `crit`. A `warn` plays at most once every 5 s; a `crit` always
  plays, with a 1 s floor between any two sounds. The "Avisos" switch in the top bar
  stores the preferences (sound, notifications, criticals only) in `localStorage`.
- **Notifications and title.** With a secure context and permission granted, every alert
  raises a browser notification that focuses the tab and opens `/events` when clicked;
  while the tab is in the background the title becomes `(N) Batrade` and clears when you
  come back.
- **Severity bar.** The *Panel* opens with today's alerts as a segmented bar (critical,
  warning, informative) plus the false-positive count; it refreshes with every poll.
- **Look.** The interface uses the terminal theme "Fósforo": monospace type, square
  corners and severity labels such as `[CRÍTICO]`. Every color is a CSS variable in the
  `:root` block of `batrade/dashboard/static/style.css`, so a new theme only redefines
  those variables. The font (JetBrains Mono) is served from `static/fonts/`, never from a
  CDN, and its ligatures are disabled so `->`, `<=` or `==` in network data read as typed.

### Known limits

- **Sound needs a click.** Browsers do not allow audio before an interaction: until you
  press "Avisos" the panel stays silent. If the preference survives a reload, the first
  click or keypress on the page re-enables it.
- **Notifications need a secure context.** `localhost` and `127.0.0.1` count as secure;
  plain HTTP on a LAN IP does not. In that case the notice stays in the page pop-up and
  the top bar explains why (same if the browser has no `Notification` support or the
  permission is blocked). To get browser notifications from another machine, forward the
  port over SSH and open it as `localhost` — see *Remote access to the panel* below.

- **Closed tab, no panel.** Polling lives in the page: closing the tab stops the notices,
  and a background tab slows down to 15 s while alerts pile up in the title. Telegram and
  Discord remain the sensor's job.
- **No connection.** If the panel does not answer, "Sin conexión con el panel" appears and
  polling backs off up to 30 s; it resumes on its own when the server comes back. Any
  request that takes longer than 10 s is aborted and treated as a failure. With
  `DASHBOARD_TOKEN` set, an expired session stops polling with a 401 and you have to sign
  in again.
- **What does not refresh.** On *Devices* the online state is still updated only on
  reload: doing it live would need another JSON route, which is out of scope.

## Remote access to the panel

The panel binds `127.0.0.1:8000` and is meant to stay there. To use it from another machine on the LAN there are two supported paths; both leave the Flask process on loopback and neither requires changing the panel code.

### SSH tunnel (recommended)

One command, no server to install on the sensor host:

```bash
ssh -L 8000:127.0.0.1:8000 user@sensor-host
# then open http://localhost:8000 on your own machine
```

The tunnel keeps `localhost` as the origin on your machine, and `localhost` counts as a **secure context** for the browser. That matters beyond habit: `Notification` and the Web Audio switch only work in a secure context, so opening `http://192.168.1.20:8000` would silently lose browser notifications (the panel degrades to in-page pop-ups and says why). Through the tunnel everything behaves as if the panel ran locally.

If port 8000 is already taken on your machine, forward to another local port — only the right-hand side must be the panel:

```bash
ssh -L 8001:127.0.0.1:8000 user@sensor-host
# then open http://localhost:8001
```

Check that the tunnel is alive and the panel answers through it:

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/health
# 200
```

For a tunnel that survives disconnects, run it under `autossh` (`autossh -M 0 -f -N -L 8000:127.0.0.1:8000 user@sensor-host`) or as a `systemd --user` unit with `ExecStart=/usr/bin/ssh -N -L 8000:127.0.0.1:8000 user@sensor-host`.

### Reverse proxy with TLS (advanced)

Use this only when the panel must have its own hostname and certificate (several operators, bookmarks, no SSH client on the client machine). The proxy terminates TLS and talks to the panel over loopback; **`DASHBOARD_TOKEN` is mandatory** in this mode, because a proxy makes the panel reachable by anyone who can resolve the hostname.

Caddy, which obtains and renews the certificate by itself for an internal name if your DNS/ACME setup allows it:

```
panel.example.lan {
    reverse_proxy 127.0.0.1:8000
}
```

Nginx with an existing certificate:

```
server {
    listen 443 ssl;
    server_name panel.example.lan;
    ssl_certificate     /etc/ssl/certs/panel.crt;
    ssl_certificate_key /etc/ssl/private/panel.key;
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Generate the token and put it in the `.env` of the user that runs the panel, then restart the dashboard unit:

```bash
openssl rand -hex 32
# DASHBOARD_TOKEN=<the 64 hex characters>
chmod 600 .env
```

With `DASHBOARD_TOKEN` set, every request needs a signed-in session; without it the panel answers 401 and never leaks event data. Changing the token invalidates the existing sessions.

> **Never expose port 8000 directly.** `batrade dashboard` runs Flask's development server: no TLS, no request limits, no hardened WSGI layer. Config validation refuses to start with `dashboard.host` outside loopback unless `DASHBOARD_TOKEN` is set, and the systemd unit ships on `127.0.0.1`. `batrade dashboard --host` applies the same rule and refuses to start when the effective host leaves loopback without a token, so the tunnel and the proxy are the only two ways in.

### Multi-VLAN (one instance per VLAN)

The sniffer and the flow engine each work on a single interface, so multi-VLAN is handled with **one instance per VLAN** (D-04), not with several interfaces in one sensor. Each instance is a complete install with its own prefix, configuration and database:

```bash
sudo bash install.sh --system --prefix /opt/batrade-vlan10 --start
sudo bash install.sh --system --prefix /opt/batrade-vlan20 --start
```

What changes from one instance to the next:

| Per instance | Why |
|---|---|
| `network.capture_interface` | the mirror port of that VLAN (`eth1`, `eth2`, …) |
| `network.cidr` (and `gateway_ip`) | the subnet that instance watches |
| `dashboard.port` | `8000`, `8001`, … — two panels on loopback collide otherwise |
| `BATRADE_BIN_DIR` | where the `batrade` wrapper lives: `/opt/batrade-vlan10/bin`, `/opt/batrade-vlan20/bin` |

`var/`, the SQLite database, the logs, the pidfiles and the trained flow model all live under the prefix, so two instances never share a row, a file or a process. The one thing that does collide is the wrapper: `install.sh` writes it to `/usr/local/bin/batrade` unless `BATRADE_BIN_DIR` says otherwise, and a second install overwrites the first. Each wrapper pins `BATRADE_ROOT` to its own prefix, so the survivor points at the last instance installed — give each instance its own `BATRADE_BIN_DIR`, or drive them explicitly with `sudo /opt/batrade-vlan10/.venv/bin/batrade`.

Both access methods from above apply unchanged: one tunnel per panel port (`ssh -L 8001:127.0.0.1:8001 user@sensor-host`) or one hostname per instance behind the reverse proxy (`panel-vlan10.example.lan`, `panel-vlan20.example.lan`).

## Production deployment (systemd)

**The dashboard is a Flask development server on purpose.** Both `batrade dashboard` and the unit listen on `127.0.0.1` and are meant for one operator on the same machine: there is no WSGI/HTTPS layer to maintain. To use it from another machine see *Remote access to the panel* above — an SSH tunnel by default, a TLS reverse proxy only if you need a hostname. Never expose port 8000 directly.

The `deploy/` directory contains two unit files:

- `batrade-sensor.service` — runs the sensor with `CAP_NET_RAW` and `CAP_NET_ADMIN`
- `batrade-dashboard.service` — serves the Flask dashboard

```bash
sudo bash install.sh --systemd      # from the repository; rewrites paths and ExecStart
```

The installer rewrites `WorkingDirectory`, `ReadWritePaths` and `ExecStart` for the real install path and Python, creates the `batrade` service user when missing, and gives it ownership of `var/`. It does **not** enable the units; do that with `systemctl enable --now batrade-sensor batrade-dashboard`.

`ProtectHome=true` is part of the hardening, so a unit cannot read a project under `/home`: keep the installation outside your home (for example `/opt/batrade`, where `--system` puts it) or use the CLI instead. `--system` alone does not install the units; run `--systemd` afterwards from the installed prefix if you want the service.

**Pick one control plane per installation.** If `batrade-sensor.service` (or the dashboard unit) is active, `batrade start` and `batrade restart` refuse to run and tell you to use `systemctl` or stop the unit first: two sensors over the same database would mean two writers. `status` and `doctor` show the effective user, the real mode and, when `CAP_NET_RAW` is missing, the hint to run with `sudo` for `live`.

## Real test on a VM

This is the recommended path for a first real run.

**VM requirements**

- Any modern Linux from the table above with Python ≥ 3.11.
- A second network adapter in **bridged** mode on the LAN you want to watch, or the host's physical adapter passed through. NAT works but limits visibility: the VM only sees its own traffic, so ARP spoofing aimed at other hosts and most broadcasts are invisible.
- Allow **promiscuous mode** on the virtual switch if it offers that option (VirtualBox: *Promiscuous Mode: Allow All*; VMware: *Promiscuous*); without it the vNIC drops frames not addressed to it.
- 1 vCPU and 512 MB are enough; 2 GB leaves room for `vuln` scans.
- Root or `sudo` inside the VM (needed for `CAP_NET_RAW`, i.e. live mode).

**Install and check**

```bash
sudo bash install.sh --system --install-deps --start
batrade status
batrade doctor          # expects "efectivo: live" and CAP_NET_RAW: sí
batrade interfaces
curl -s http://127.0.0.1:8000/health
```

If `doctor` says `degraded`, the sensor still works (netlink + TCP connect scans) but does not capture packets or scan UDP; run it with `sudo`. With the repository in place and no systemd, `sudo batrade start` is the simplest control plane.

**First-use flow**

1. Let it sweep for a few minutes and open `http://<vm>:8000/devices`.
2. Review the inventory while learning mode is active (new devices are `info`, not alerted).
3. Annotate what you recognize (alias + trust state) and check `/learning` for candidates with random MACs.
4. Run `sudo batrade approve-baseline` once the inventory is complete: from then on new or unauthorized devices alert normally.

**Demo, cleanup and UDP check**

```bash
batrade stop && batrade demo && batrade dashboard   # inspect /events and /devices
batrade stop
sudo batrade reset-db --yes                          # full wipe + restart of the baseline
sudo batrade reset-db --keep-devices                 # keep inventory, drop simulated events
```

Then run the manual UDP check described in *Verifying UDP detection by hand*. This is the one check the automated suite cannot do for you. To remove the installation, see *System-wide installation* (`--uninstall`, `--purge`).

## Updating Batrade

**Stop both writers first.** The sensor, the dashboard and the CLI open the same SQLite file; updating while the sensor runs means two writers over one database and, on the first start of the new code, a migration racing against a process that is still using it. Stop them before pulling code, whichever control plane you use:

```bash
batrade stop                                          # CLI-managed sensor and panel
sudo systemctl stop batrade-sensor batrade-dashboard  # systemd units
```

### Repository install (development)

```bash
git pull origin main
pip install -e ".[dev,ml]"       # dev: pytest + ruff; ml: numpy for the flow engine
batrade init                     # applies the pending migrations
batrade restart
```

If you installed with `install.sh --venv`, activate the environment first (`. .venv/bin/activate`) so `pip` and `batrade` are the ones inside `.venv`; otherwise you upgrade the system interpreter and leave the venv running the old code. `batrade restart` launches the sensor in the background, so run it with `sudo` when you want `live` capture (the units grant the capabilities; the CLI does not).

### System-wide install (`--system`)

```bash
cd ~/code/Batrade                                         # the clone you installed from
git pull origin main
sudo bash install.sh --system                             # re-copies the code, rebuilds the venv
sudo systemctl restart batrade-sensor batrade-dashboard   # if you use the units
batrade restart                                           # if you use the CLI instead
```

The prefix (`/opt/batrade` by default) has no `.git`, so the pull happens in the clone and the installer is what refreshes the installed copy. Re-running it is idempotent: the copy skips `.git`, `var/`, `.venv`, `.env` and `config.yaml`, so the inventory, the events, the secrets and your configuration survive, and the `--delete` pass cannot remove them because rsync never touches excluded paths. It also rewrites the `/usr/local/bin/batrade` wrapper (and the units, with `--systemd`) for the current prefix. Keep one control plane per installation: with the units active, `batrade restart` refuses and tells you to use `systemctl` (see *Production deployment*).

### Migrations after an update

`batrade init` applies only the pending migrations, and so does the next start of the sensor or the dashboard — an update never needs a manual migration step. Each migration runs in its own transaction together with the version bump, and before modifying a database that already has data a `<db>.bak-v<N>` copy (mode 600) is written next to it; an existing backup is never overwritten (`-2`, `-3`, … are appended). A migration that fails leaves the schema and the stored version untouched. `batrade doctor` prints the stored schema version, the effective mode and the capabilities: the quick check that the new code is the one running.

Do **not** run `reset-db` to "finish" an update. It empties the history and the inventory and asks you to type `REINICIAR`; it exists for wiping a database polluted by `demo`, `replay` or `simulate`, nothing else. If you really want a clean start, see *Resetting the database*.

## Troubleshooting

- **`network.interface inexistente`** — run `batrade interfaces` and copy a real name, or leave `interface: auto`.
- **No detection at all** — run `batrade doctor`: without `CAP_NET_RAW` the passive sniffer, `arp-scan` and the UDP pass are unavailable, so the sensor runs in `degraded` mode. For full mode grant the capability (the systemd unit does) or run as root.
- **`start` refuses with a systemctl message** — the systemd unit is active. Use `sudo systemctl restart batrade-sensor` or stop the unit before using the CLI.
- **`reset-db` refuses** — it needs root and a stopped sensor; stop it with `batrade stop` or `systemctl stop`, and rerun with `sudo`.
- **`batrade: command not found` after `--system`** — `/usr/local/bin` is not in `PATH` (sudo often uses `secure_path`); call `/usr/local/bin/batrade` or fix `PATH`.
- **Wi-Fi sees little traffic** — expected in managed mode; see the Wi-Fi note above.
- **`externally-managed-environment` from pip** — use `bash install.sh --venv` or `pip install --user`.
- **Fedora/RHEL with SELinux** — a custom unit runs unconfined by default; if you add a policy, allow read access to the install path and write access to `var/`.
- **No vendor names** — Batrade uses a local OUI file and falls back across the usual nmap, arp-scan and Wireshark locations. Install `nmap` or `arp-scan` to populate it; vendor names are cosmetic.
- **Dashboard shows a stale gateway** — the sensor stores the learned gateway in `network_baseline`; rerun `batrade init` after changing networks.
- **AI request times out** — raise `llm.timeout_s` in `config.yaml` (default 45 s, range 1..120) and restart the panel. The error now names the configured limit.
- **AI fields are locked** — the active key comes from `.env`; edit `LLM_API_KEY` in the file and restart the panel. The screen only allows testing in that mode.
- **AI key disappears after restart** — that is expected for a key pasted in the panel: it lives in process memory only. Put it in `.env` (mode `600`) for persistence.

## Running tests

```bash
pip install -e ".[dev]"    # pytest; on distribution-managed systems use a venv
python3 -m pytest
```

Tests cover the detection engine, rules, inventory, device-type classification and port policies, flow feedback/holdout and metrics, notification queue, store, dashboard routes (including write hardening and 503 on a busy database), the live-panel JSON endpoint and its cursor, the AI configuration screen and device recommendations (including static checks for the DOM-only Markdown renderer), secret redaction, configuration limits, file permissions, log rotation, interface auto-detection, migrations (with mixed DDL+DML), scan scheduling and close policy, target failures (timeout and truncated XML), `scan.exclude`, orphan XML cleanup, UDP parsing, ARP verification and thread supervision, retention, `reset-db`, the installer and project metadata. They run entirely offline and without privileges, using synthetic observations and the fixtures in `fixtures/pcaps/` and `fixtures/nmap/`. CI runs the suite on Python 3.11, 3.12 and 3.13 (`.github/workflows/tests.yml`).

## Project layout

```
SECURITY.md        How to report a vulnerability, scope and disclosure timeline
CONTRIBUTING.md    Tests, invariants, commit style and how to propose a change
DECISIONS.md       Architecture decisions D-01..D-20
batrade/           Python package
  cli.py           Entry point, subcommands and root resolution
  daemon.py        Background start/stop/status; systemd guard
  sensor.py        Monitoring daemon (multi-threaded)
  inventory.py     Device tracking and trust management
  device_type.py   Explainable device-type classification (D-17) and port policies (D-18)
  llm.py           On-demand alert explanation, AI settings and device recommendations (D-19/D-20)
  notify.py        Alert dispatch with retry and deduplication
  db.py            Schema, versioned migrations, backups and connections
  store.py         Data access layer (all SQL)
  config.py        Configuration loading and validation
  events.py        Finding persistence helpers
  demo.py          Demo data seeding
  logging_setup.py JSONL logging with rotation
  detect/          Detection subsystem
    engine.py      Rule orchestration and throttling
    rules.py       Stateless detection rules
    state.py       Sliding-window state for the rules
    scenarios.py   Synthetic traffic for tests and demo
    sniffer.py     Passive packet capture (live mode)
    observation.py Normalized packet representation
  flow/            Per-conversation anomaly detection (opt-in, `flow.enabled`)
    flow.py        Flow record (5-tuple, counters, sizes, inter-arrival)
    collector.py   Bidirectional flow grouping in time windows
    features.py    Feature vector extracted from a closed flow
    scorer.py      Scorer interface and the always-zero DummyScorer
    engine.py      Queue + thread: packets -> flows -> scored findings
  net/             Network utilities
    caps.py        Capability detection and mode resolution
    ifaces.py      IPv4 interface discovery (Ethernet/Wi-Fi) and selection
    discovery.py   Host sweep (arp-scan / netlink fallback)
    nmap_scan.py   Port scanning wrapper (TCP and UDP passes)
    neigh.py       Netlink neighbor table reader
    verify.py      Active ARP binding verification
    oui.py         OUI vendor lookup (multi-distro paths)
    iputil.py      IP/MAC normalization helpers
  dashboard/       Flask web dashboard
    app.py         Routes and view logic
    templates/     Jinja2 HTML templates
    static/        CSS and vanilla JS (live.js, ai.js, llm_config.js)
deploy/            systemd units
fixtures/pcaps/    Recorded captures for tests
fixtures/nmap/     Synthetic nmap XML fixtures (UDP pass and version detection)
scripts/           make_fixtures.py (regenerate captures), sync_tree.sh (installer copy)
tests/             pytest suite
.github/           CI workflow (3.11 / 3.12 / 3.13)
config.yaml        Main configuration
install.sh         Multi-distro installer (repository, --system, --uninstall)
.env.example       Secret variable names (values go only in .env)
REPORTE_*.md       Audit and change reports (REPORTE_FALLOS.md, historical triage)
```

## License

Batrade is released under the **MIT License** (see `LICENSE`).

- **Third-party dependencies.** PyYAML (MIT), Flask (BSD-3-Clause), defusedxml (PSFL) and numpy (BSD-3-Clause) are permissive; `scapy` is **GPL-2.0-only**, so nothing from its source may be copied into this tree and it stays an external dependency.
- **Bundled font.** JetBrains Mono (SIL Open Font License 1.1) ships in `batrade/dashboard/static/fonts/` together with its license, `OFL-JetBrainsMono.txt`.
- **The fixtures are synthetic.** `fixtures/pcaps/` is generated by `scripts/make_fixtures.py`; no third-party capture is bundled.

See `SECURITY.md` for vulnerability reporting, scope and disclosure timeline, and `CONTRIBUTING.md` for how to run the tests, the invariants a change must keep and the commit style.
