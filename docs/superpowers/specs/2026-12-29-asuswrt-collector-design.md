# AsusWRT collector (`asuswrt`)

Status: approved.

## Intent
Rackward has no Asus collector, so a network whose only managed device is an Asus router shows almost nothing. Add
one, so the map shows the router, its ports, and who is connected and how. First target: an RT-AX58U on AsusWRT-Merlin
388.13, in router mode.

## Goals
- The router as a device: model, firmware, WAN port, four LAN ports and two radios, with link state.
- Clients from the ARP table and DHCP leases, with names.
- Which LAN port a wired client is behind (bridge MAC table).
- Which radio a Wi-Fi client is on, with its signal (`Snapshot.WiFi`, as the Velop reader does).
- LAN and WAN networks, DHCP pool, leases, and the WAN as a gateway health item.
- Added from the Sources page or `config.yaml`, like any other source.

## Not in this version
Port forwards, UPnP, VPN, config history, firmware updates, logs, AiMesh satellite nodes, DHCP reservations, client
names from the router's own client list, a drawn front panel, access-point mode,
guest networks (all off on the target router). Nothing writes to the router.

## Constraints
- CONTRIBUTING.md applies: read-only, `Fetch` does all I/O, `Parse` is pure, every call has a timeout, secrets stored
  encrypted, no real addresses, MACs or names in git.
- Asus has no read-only account. The SSH key Rackward holds can do anything on the router, so read-only is enforced by
  Rackward alone. The setup guide must say so plainly.

## Approaches
1. **SSH with a key (chosen).** Gives port, bridge and Wi-Fi data. Costs: an admin-capable key, and the first
   collector to use SSH.
2. **The router's web API.** Might also cover stock firmware, but needs the admin password, is undocumented and
   untested here, and bad logins could lock the account.

The `asus-router` MCP is for exploring and checking while building. Rackward does not use it.

## Design

**Where.** In `internal/collector/router`, reusing `info` / `build`, extended to carry the bridge MAC table and Wi-Fi.

**Connection.** `golang.org/x/crypto/ssh` (already a dependency). The host key is pinned, with no trust on first use,
as `internal/actions/ssh.go` does. Collectors must not import `internal/actions`.

**Commands.** A fixed list in the code, like `owCalls`; nothing from config or from the router's answers is ever put
into a command unchecked (a MAC used for a signal reading must parse as a MAC). Never `nvram show` or any read that
returns passwords: only named `nvram get` keys.

| What | Read |
|---|---|
| Identity | `nvram get` productid, buildno, extendno, lan_hostname, lan_hwaddr |
| Ports | `/sys/class/net/<if>/{address,operstate,speed}`, `nvram get` wan0_ifname, lan_ifnames, wl_ifnames |
| MAC table | `brctl showmacs br0`, `brctl showstp br0` (port number to interface) |
| Wi-Fi | `wl -i <if> assoclist`, `rssi <mac>`, `channel`; `nvram get wlN_nband` |
| Hosts | `/proc/net/arp`, `/var/lib/misc/dnsmasq.leases` |
| Networks, WAN | `nvram get` lan_ipaddr, lan_netmask, dhcp_start, dhcp_end, wan0_ipaddr, wan0_netmask, wan0_gateway, wan0_state_t |

A failed identity or port read fails the run; any other failed part goes in `_missing.txt`.

**Source settings.** `url` (`ssh://10.0.0.1`, port 22 by default), `username`, `private_key` (no passphrase),
`host_key` (one public key line). The Sources page has no multi-line field, so add a `textarea` field type for the
private key, stored encrypted like other secrets.

**Key setup (done by the router's owner).** Make a key just for Rackward and add its public half in the router's web
UI under Administration, System, Authorized Keys. Keep SSH on "LAN only".

## Settled after the builder check
- Clients are ARP entries plus associated Wi-Fi clients, with or without an address. A lease alone adds no client.
- Bridge MACs learned on radio interfaces stay out of the wired MAC table.
- A cable is drawn only when a LAN port has one known device behind it (existing `correlate` behaviour). Enough here.
- If `eth0`-`eth3` can't be told apart or matched to sockets, ship with interface names and say the wired part is
  unverified. Interface names stay as `Name`; "LAN 1" and so on go in `Label` once matched.
- `private_key` joins `allSecretNames` in `internal/sources/sources.go`.

## Done when
- Parser tests pass on a hand-written fixture in `testdata/asuswrt/synthetic-388/`, marked SYNTHETIC.
- A test shows only the listed commands can be sent, and one against a fake SSH server shows a wrong host key is
  refused.
- `go test ./...` passes and the web UI builds.
- A run against the real router lists its ports, and the clients match its ARP table and Wi-Fi association lists.
- Docs: package README, `config.example.yaml`, a setup guide section, decision record `0177`. The "verified" table
  gets a row only for what ran on the real router.

## To check while building
- Which of `eth0`–`eth3` is which labelled LAN port. No LAN cable is in use now, so this needs the owner to plug a
  device into one port at a time. Until checked, ports keep their interface names.
- Whether `operstate` and `speed` of `eth0`–`eth3` follow the physical sockets (all read down now, with nothing seen
  behind them).

## Left to the builder
File layout, raw file names, parsing details, help texts.

## Build environment
Node is installed here; Go and `make` are not. Go builds and tests would run in a `golang` Docker image.
