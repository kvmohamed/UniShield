# Linux installation

Use a Linux host or VM with Docker Engine and the Compose plugin. Direct interface
capture needs the mirror NIC available inside that host/VM. Docker Desktop's NAT
adapter is not a substitute for physical mirror access. The capture override
requires Compose 2.24.4+ for `!reset`.

## Standard deployment

From the repository root:

```bash
docker compose version
docker compose config --quiet
docker compose build
docker compose run --rm api unishield-admin user create admin --role admin
docker compose up -d --wait
docker compose ps
docker compose logs --tail=100 api
```

The account command prompts for a password of at least 12 characters. There are
no default accounts. Open http://127.0.0.1:8000/dashboard and sign in. The API is
published only on loopback. Use an SSH tunnel or a TLS reverse proxy for remote
analysts; do not transmit credentials over untrusted plain HTTP.

Place captures under `./data` and enter their container path in the dashboard,
for example `/app/data/example.pcap`. Inputs and configs are read-only mounts.
For a first replay, the repository includes the synthetic scan sample at
`./data/samples/attack_portscan.pcap`. Select
`/app/data/samples/attack_portscan.pcap` in the dashboard and confirm a
`PORT_SCAN` alert. The sample contains no real site traffic.
Set `network.home_networks` to the actual monitored subnets before interpreting
direction. SQLite, exports and logs use persistent named volumes.

Read `/health` JSON as well as container status: missing administrator/model or
failed analysis is degraded; database failure is unhealthy (HTTP 503).
Docker logs rotate at 10 MB with three files retained.

### One-click Kali launcher

Download the `unishield-kali-bundle` workflow artifact, extract its ZIP and
then extract the contained `.tar.gz` to a permanent directory on a Kali desktop.
The tar archive preserves executable permissions. Open
**Install-UniShield.desktop** once. The desktop environment may ask you to trust
the downloaded launcher. It installs the regular UniShield shortcut and starts
the application. Subsequent launches use the **UniShield** desktop or menu icon.
Do not move the extracted directory after installing its shortcut.
The Compose project is named `unishield`, so an updated bundle in a new
directory uses the same named data volumes. Keep only one UniShield service
running on the host and retain the old bundle until the new one is verified.

From a Git checkout, or if the desktop environment cannot launch the installer,
install the desktop shortcut from the repository directory with:

```bash
bash scripts/install_kali_launcher.sh
```

You can add `--start` to install and launch in the same command. Then
double-click **UniShield** on the desktop or in the applications menu. A terminal
window asks for sudo access, installs missing `docker.io`, `docker-compose` and
`docker-buildx` packages from Kali's package repository if missing, starts the
Docker service, loads the bundled image or builds a Git checkout,
creates the first administrator only when the database has no users, waits for
Compose and the API to be healthy, then opens the dashboard. On later clicks it
keeps existing named volumes and accounts. A failed start leaves the terminal
open with an error message. The launcher does not pull code from the internet or
start packet capture; use the dashboard to start an authorized input.

The first setup needs internet access for missing Kali packages. A Git checkout
also needs network access to build its image; the release bundle includes one.
The Kali user must be able to use `sudo`. The script does not add the user to the
`docker` group. A downloaded archive still has to be extracted, or the repository
cloned, before the desktop shortcut can be installed.

If the desktop environment asks whether to trust the new launcher, allow it
once. On Kali, the graphical launcher requires an active desktop session;
headless servers should use the standard Compose commands above.

## Live flow exports and Zeek

The default UDP collector binds container loopback. For external exporters, set
`live.netflow_bind: 0.0.0.0`, restrict `live.allowed_exporters`, and add an override:

```yaml
services:
  api:
    ports:
      - "RECEIVER_IP:2055:2055/udp"
```

Replace RECEIVER_IP with the intended host receive address. Start the listener
from the dashboard. UDP flow export receives no acknowledgements; watch template,
malformed and loss counters. Exporter timeouts and allowed lateness add delay.

For Zeek, mount the sensor's log directory beneath `/app/data` read-only and select
Follow Zeek logs. Rotation is supported. Zeek is an external sensor; UniShield
does not install or launch it.

## Direct mirrored-interface capture

Use a dedicated Linux mirror/TAP NIC with no IPv4/IPv6 address, DHCP client,
IPv6 autoconfiguration, route, or application service attached. Provision it
through host administration. UniShield does not reconfigure interfaces, probe
hosts, or execute firewall commands. Application code cannot create a physical
data diode; use hardware isolation where one-way enforcement is required.

Set `UNISHIELD_CAPTURE_INTERFACE=mirror0` in `.env`, replacing the example name:

```bash
docker compose -f docker-compose.yml -f compose.capture.yml config --quiet
docker compose -f docker-compose.yml -f compose.capture.yml up -d --build --wait
```

Sign in and select **Start interface capture**. The ordinary Stop button stops
it. Addressed interfaces are rejected; locally outgoing frames are ignored.
Idle ticks release sessions and close windows when input is quiet.
The **Network map** dashboard tab updates after each closed analysis window.
It shows the largest observed source-to-destination connections by bytes, with
protocol colors and a detailed table. This is metadata from the selected input,
not a full discovery of every device on the network. The same view works for
PCAP replay, flow exports, Zeek input, and synthetic demonstrations.

The override uses host networking, CAP_NET_RAW and CAP_DAC_OVERRIDE, not
privileged mode or NET_ADMIN. DAC_OVERRIDE lets the capture process reopen
files in existing volumes owned by the normal application user. It runs as
UID 0 with the normal application's group and group-writable new files so a
later switch back to the standard deployment can use the same volumes. Other
capabilities remain dropped; the root filesystem stays read-only and
no-new-privileges remains set. This is a deliberate privileged reception mode;
the standard replay deployment remains non-root. The API stays on host loopback.
Prefer a dedicated sensor host rather than a production application server.

The reader has simulated-socket tests and an opt-in isolated-veth Linux CI test.
Verify on your Linux NIC before claiming physical capture works on your deployment.
Current reader counters cover received frames, skipped frames and decode errors;
they do not measure kernel/NIC packet drops. Monitor host interface/drop statistics
alongside UniShield, and do not interpret received-frame counts as lossless capture.

## Smoke check

With an administrator service token in `UNISHIELD_ADMIN_API_KEY`:

```bash
python3 scripts/smoke_deployment.py
# On a test deployment, add synthetic benign, beacon and scan runs:
python3 scripts/smoke_deployment.py --exercise-demo
```

The optional test adds alerts without clearing existing data. The script accepts
only loopback IP URLs and ignores proxy environment variables. It checks health,
authentication, dashboard delivery, and expected detection classes.

## Offline installation

The release-candidate artifact contains a Compose-ready bundle: the source and
Dockerfile, configuration, sample PCAP, packaged evaluation reports, scripts,
documentation, and a versioned container archive. Extract it into its own
directory on the target host. For an offline install, load the image first:

```bash
docker load -i unishield-image.tar.gz
docker compose config --quiet
docker compose run --rm --no-deps api unishield-admin user create admin --role admin
docker compose up -d --no-build --wait
```

The account command is needed only for a new installation. For an existing
installation, retain its named volumes and administrator account. The loaded
image tag must match `UNISHIELD_VERSION` or the Compose default. Verify the
artifact's `SHA256SUMS` before loading it.

If preparing an image separately while dependencies are available:

```bash
docker save unishield:0.1.0 -o unishield-0.1.0.tar
```

Transfer the image, Compose files and configs through your approved mechanism.
On the target use `docker load -i unishield-0.1.0.tar`, create the administrator
if needed, then `docker compose up -d --no-build --wait`. Offline startup does
not download datasets, models or threat feeds.

Ordinary `docker compose down` preserves data. **Do not use `down -v` unless the
installation is disposable: it deletes persistent volumes.**
