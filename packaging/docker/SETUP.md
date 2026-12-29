# Run eMuleBB with Docker Compose

Use Docker Engine and Docker Compose on a Linux amd64 or arm64 host, or a Linux Docker engine running in a VM. Follow the section for the YAML file in your bundle. A Nightly bundle includes an `.env` file with `EMULEBB_IMAGE` pinned to its Debian image. If you downloaded the source YAML, create `.env` next to it and set `EMULEBB_IMAGE` to the **Debian OCI index reference** named in the qualified Nightly's manifest. An index reference selects the host CPU automatically.

```dotenv
EMULEBB_IMAGE=ghcr.io/emulebb/emulebb-rust@sha256:<Debian-OCI-index-digest>
PUID=1000
PGID=1000
TZ=UTC
```

Use a non-root UID and GID that can read any host shares and write any host data directories you mount. On Linux, `id -u` and `id -g` show your account's IDs.

## Direct connection

Use `compose.example.yaml` on a host that should connect directly. Run the commands from the directory containing the YAML and `.env` files.

```sh
docker compose -f compose.example.yaml pull
docker compose -f compose.example.yaml up -d --wait
```

Open `http://127.0.0.1:20017/`. Find the generated `[rest]` `api_key` in `/config/emulebb-rust/emulebb-rust-settings.toml` inside the container and enter it in the WebUI. Keep this key private.

```sh
docker compose -f compose.example.yaml exec emulebb-rust \
  cat /config/emulebb-rust/emulebb-rust-settings.toml
```

For LAN access, set `EMULEBB_WEBUI_BIND` to the Docker host's LAN IPv4 address in `.env`, recreate the service, and visit `http://<host-LAN-IP>:20017/` with the same key. Restrict the port to trusted clients with the host firewall. For access over untrusted networks, use an authenticated HTTPS proxy or an SSH tunnel to the loopback binding. If you kept an older profile with the example API key, stop the daemon and replace `[rest]` `api_key` in its bootstrap file with a private value before enabling LAN access. `openssl rand -hex 32` generates a suitable key.

The direct example publishes TCP `20019` and UDP `20020`. Set `EMULEBB_PEER_BIND` to a specific host IPv4 address to narrow their exposure. For Internet inbound peers, allow these ports in the host firewall and forward the matching TCP and UDP ports through your router if your connection permits it. Keep the WebUI port private.

### One port for TCP and UDP

If your router or VPN forwards both protocols on one number, open **Settings → Network**.
For example, enter `45678` for **TCP listening port**, then select **Copy TCP port to UDP**.
The copy sets the UDP value once. Both fields remain independently editable.
If the forward is configured on the router or by a VPN client, disable
`network.nat.enabled` to avoid competing mapping requests. Save and restart the daemon.
Check the running listener addresses in **Network status**.

In the direct example, change the two peer entries under `ports` to
`45678:45678/tcp` and `45678:45678/udp`. Keep the WebUI entry separate and private.
The UDP socket serves both Kad and eD2K clients. Replies to outgoing server
queries use a separate, temporary local socket and need no additional forward.

For a headless setup, get the current `meta.settingsRevision` from
`GET /api/v1/settings`. Use that revision in a single authenticated
`PATCH /api/v1/settings` request. This example assumes the forward is already managed.

```json
{
  "expectedRevision": "1",
  "set": {
    "network": {
      "p2p": { "tcpPort": 45678, "udpPort": 45678 },
      "nat": { "enabled": false }
    }
  }
}
```

## Gluetun with a custom OpenVPN profile

Use `compose.gluetun.example.yaml` on a Linux Docker engine with `/dev/net/tun` available. Run the commands from the directory containing the YAML and `.env` files. Gluetun owns the tunnel capability, firewall, and published WebUI port. Compose waits for Gluetun's own health check before starting eMuleBB in its network namespace.

Set `EMULEBB_TEST_VPN_PRIVATE_ROOT` in `.env` to the absolute path of your private directory. Provide the following files from your provider and keep the directory outside the repository.

| File | Contents |
| --- | --- |
| `custom.conf` | Provider's OpenVPN profile. Its separate CA and static-key references must resolve to `/gluetun/ca.pem` and `/gluetun/StaticKey.pem` when used. |
| `ca.pem` | OpenVPN CA certificate. |
| `StaticKey.pem` | Provider's `tls-auth` or `tls-crypt` key, as required by the supplied profile. |
| `openvpn_user` | OpenVPN username. |
| `openvpn_password` | OpenVPN password. |

The example mounts all three configuration files read-only and supplies the username and password as Compose secrets. If your provider embeds its CA or key, adapt the corresponding bind mounts to match its profile.

Set `EMULEBB_GLUETUN_DNS` to a DNS server reachable **through the VPN**, with an explicit IPv4 address and port. The default is `1.1.1.1:53`. The tested Hide.me setup uses `9.9.9.9:53`.

```dotenv
EMULEBB_TEST_VPN_PRIVATE_ROOT=/srv/private/emulebb-vpn
EMULEBB_GLUETUN_DNS=9.9.9.9:53
```

```sh
docker compose -f compose.gluetun.example.yaml pull
docker compose -f compose.gluetun.example.yaml up -d --wait
```

On a fresh profile, `emulebb-profile-init` configures eMuleBB's DNS resolver and binds peer networking to `tun0`. Leave `network.p2p.bindIp` unset to let the daemon follow a renewed tunnel address. Gluetun's firewall is the kill switch for this shared network namespace. The example selects VPN Guard `off` for fresh profiles. Set `EMULEBB_GLUETUN_VPN_GUARD=block` before first startup to enable the additional daemon guard. eMuleBB owns its NAT-PMP leases when port mapping is enabled.

A tunnel reset can briefly leave peer networking waiting for the configured
interface while the WebUI and REST stay available. When Gluetun restores
`tun0`, the daemon reopens its peer listeners, DNS resolver, and NAT-PMP
leases on the new address. A manual eD2K disconnect or Kad stop during the
outage remains in effect.

The Compose environment seeds fresh profiles only. For an existing profile, stop eMuleBB and leave Gluetun running so the shared network namespace stays available. Apply the intended changes with offline settings commands as your configured container UID and GID. This example uses UID and GID `1000` from the defaults and the Hide.me resolver.

```sh
docker compose -f compose.gluetun.example.yaml stop emulebb-rust
docker compose -f compose.gluetun.example.yaml run --rm --no-deps --user 1000:1000 \
  --entrypoint /usr/lib/emulebb-rust/emulebb-rust emulebb-rust \
  --profile /config/emulebb-rust settings set network.hostnameLookup.dnsServers '["9.9.9.9:53"]'
docker compose -f compose.gluetun.example.yaml run --rm --no-deps --user 1000:1000 \
  --entrypoint /usr/lib/emulebb-rust/emulebb-rust emulebb-rust \
  --profile /config/emulebb-rust settings set network.hostnameLookup.enabled true
docker compose -f compose.gluetun.example.yaml run --rm --no-deps --user 1000:1000 \
  --entrypoint /usr/lib/emulebb-rust/emulebb-rust emulebb-rust \
  --profile /config/emulebb-rust settings set network.p2p.bindInterface tun0
docker compose -f compose.gluetun.example.yaml run --rm --no-deps --user 1000:1000 \
  --entrypoint /usr/lib/emulebb-rust/emulebb-rust emulebb-rust \
  --profile /config/emulebb-rust settings set security.vpnGuard.mode off
docker compose -f compose.gluetun.example.yaml up -d --wait
```

Open `http://127.0.0.1:20017/` and enter the `[rest]` `api_key` from the container's profile. The same LAN binding and API key guidance applies to both configurations.

```sh
docker compose -f compose.gluetun.example.yaml exec emulebb-rust \
  cat /config/emulebb-rust/emulebb-rust-settings.toml
```

Publishing TCP `20017` on Gluetun provides authenticated WebUI access. Inbound peer connectivity requires a compatible port assignment from the VPN provider, matching eMuleBB listener settings, and the corresponding tunnel firewall rule in Gluetun. Confirm the provider route before relying on inbound peers.

### Forwarding through the tunnel

Keep `network_mode: service:gluetun`. Do not publish peer ports on the Docker
host for VPN traffic. A static VPN forward needs the matching tunnel input
rule in Gluetun (`FIREWALL_VPN_INPUT_PORTS` for a manually managed assignment).
Keep the management port out of that rule. When Gluetun owns forwarding,
let it maintain the tunnel rule. Only one component should manage the lease.

For [hide.me dynamic forwarding](https://hide.me/en/help/how-do-i-activate-dynamic-port-forwarding/),
enable forwarding on the VPN connection first. On manually configured
connections, follow hide.me's instructions for the `@pf` username suffix.
Use VPN Guard in Block mode, select the tunnel interface and permit the local
TCP and UDP listener numbers through the tunnel firewall. If eMuleBB owns the leases,
leave Gluetun port forwarding off. Set `network.nat.enabled` to `true` and
use `["pcp-natpmp"]` for `network.nat.backendOrder`. If automatic discovery
cannot find the VPN gateway, use only a confirmed tunnel gateway IPv4 address
for `network.nat.pcpServerIp`. Never point this at the physical LAN router.
Leave UPnP off on a pinned interface. Its gateway HTTP requests cannot
be confined to that interface. The VPN gateway can translate TCP and UDP to
different public numbers even with equal local ports. A translated grant
does not require changing the local listener.

### Follow a port assigned by another service

Use this mode only when the other service assigns the **local listening**
number. For a translated hide.me NAT-PMP lease, use the preceding setup.
Check that the provider accepts inbound connections. Gluetun support for
custom OpenVPN configurations does not imply support for the provider's
forwarding API.

1. Select **Gluetun** or **External lease file** under **Settings → Network →
   Peer port source**. Select the tunnel interface, leave its IP unset,
   set VPN Guard to **Block**, disable automatic NAT mapping and its initial
   requirement, and clear any external IP override. Save together and restart
   once. Keep automatic connection enabled for unattended startup.
2. Keep the management interface private. Share the Gluetun network namespace.
   Supply only the selected input under `/config/emulebb-rust/forwarding`.
   Mount the directory read-only, with files readable by the daemon UID.
   Prepare an existing, daemon-owned profile before adding the nested mount.
   External port modes restrict REST and WebUI to loopback and private
   IPv4 clients on a separate private interface such as the Docker bridge.
   Use a local proxy for other management networks. Keep the tunnel firewall
   closed to management traffic even if the provider chooses port 20017.
3. The daemon keeps the configured listener numbers saved. While an external
   source is selected, P2P waits for a fresh assignment and the selected
   interface. Both transports use the assigned number. REST stays available
   through port changes. Check **Network status** for the assignment, last
   change, blocked binds, actual sockets and independent reachability evidence.

For a provider with [native Gluetun forwarding](https://github.com/qdm12/gluetun-wiki/blob/7600890e50b286c0905158df1dd7dacd08af9fb6/setup/advanced/vpn-port-forwarding.md),
set `VPN_PORT_FORWARDING=on` and `HTTP_CONTROL_SERVER_ADDRESS=127.0.0.1:8000`
on Gluetun. Keep its control port unpublished. In Gluetun's
`/gluetun/auth/config.toml`, create a dedicated [control role](https://github.com/qdm12/gluetun-wiki/blob/7600890e50b286c0905158df1dd7dacd08af9fb6/setup/advanced/control-server.md).

```toml
[[roles]]
name = "emulebb"
routes = ["GET /v1/portforward"]
auth = "apikey"
apikey = "<replace with a dedicated random key>"
```

Give eMuleBB only that key as `forwarding/gluetun-api-key` (mode 0600).
Never use VPN credentials or give eMuleBB the Docker socket. The daemon
makes a local, authenticated GET about every ten seconds. It rejects multiple ports and conflicting values.
It follows no redirects and uses no proxies. A temporary connection failure can retain a current
assignment for at most 30 seconds from the last good response. Loss of
the selected route, invalid input, denial or explicit withdrawal stops P2P.

For a different forwarding owner select `leaseFile`. Have the owner
atomically replace `forwarding/lease.json` in the mounted directory.
Use an integer port from 1 to 65535 and UTC Unix timestamps in milliseconds.
For example, a grant issued at `1800000000000` and valid for 90 seconds
has this format. Use current timestamps from the owner.

```json
{"port":45678,"issuedAtUnixMs":1800000000000,"expiresAtUnixMs":1800000090000}
```

The owner must renew before expiry with a newer issue time and a lifetime
of at most five minutes. Remove the file to withdraw a grant. After a daemon
start or route replacement, the first current interface check sets a freshness
cutoff. The daemon waits for a file issued after that cutoff even when the
number has not changed. Renew periodically, for example every 30 seconds
on a 90-second lease. Mount the directory so atomic replacements remain
visible. On Unix, keep the lease file free of group and world write access.
The old plain Gluetun status file cannot establish freshness.

For a headless client the corresponding authenticated settings change is
shown below. Use the current settings revision and the correct interface.
Choose `"leaseFile"` instead of `"gluetun"` for the file input.

```json
{
  "expectedRevision": "1",
  "set": {
    "network": {
      "p2p": { "forwardedPortSource": "gluetun", "bindInterface": "tun0" },
      "nat": { "enabled": false, "requireInitialMapping": false }
    },
    "security": { "vpnGuard": { "mode": "block" } }
  }
}
```

Use `"configured"` to return to the stored ports. Keep one mapping
owner. Providers can assign only TCP or report just one of two different
numbers. If the two numbers differ, use separate configured ports or
independent gateway mappings.

### Verify forwarding

A provider can
forward only TCP, only UDP or neither. Verify the two protocols separately
after a reconnect. Check the actual listeners, the advertised ports, and the
grant and remaining lifetime for each daemon-managed mapping. An eD2K High ID
confirms the server's TCP verdict. Check Kad's TCP and UDP firewall states
separately. A working tunnel or a gateway grant alone cannot establish either.
For High ID with firewalled UDP, check UDP coverage and the tunnel firewall.
For open UDP with Low ID, check the TCP forward and server login. A provider
without inbound forwarding can still allow outbound transfers.

## Storage, upgrades, and continuous operation

Both examples persist the profile in `/config` and downloads in `/data`. New profiles use `/data/incoming` and `/data/temp`. The direct and Gluetun examples have different Compose project names and separate volumes. If you used the earlier Gluetun example, use `-p emulebb-rust-beta-test` to continue using its volumes after checking profile schema compatibility with the chosen image.

For additional shared files, add a read-only bind mount under `services.emulebb-rust.volumes`, like `- /srv/media:/shares/media:ro`. Add `/shares/media` as a shared directory in the WebUI. Mount `/data` to a writable host directory if you need direct host access to completed downloads.

Both services use `restart: unless-stopped`. Enable your Docker engine to start when the host boots and keep the host and any backing disks available. Use `docker compose ps` and `docker compose logs --tail 100 emulebb-rust` with your selected Compose file to check operation. With Gluetun, check its health in `docker compose ps` as well.

Before upgrading, stop the daemon, back up the profile and check the supported schema range in the release notes. Stable releases upgrade supported profiles on startup. Restore the backup before returning to an older image that cannot read the upgraded profile. Change `EMULEBB_IMAGE` to the new qualified index reference and rerun `pull` and `up -d --wait`. `docker compose down` preserves named volumes, while `docker compose down --volumes` removes them.
