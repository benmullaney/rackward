# AsusWRT Collector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** An `asuswrt` source that reads an AsusWRT(-Merlin) router over SSH.

**Architecture:** A fourth kind of reader in `internal/collector/router`: `Fetch` runs fixed commands over SSH and
keeps their text output as raw files; a pure `Parse` turns them into `info`, then `build`, then adds the MAC table
and Wi-Fi to the snapshot.

**Tech Stack:** Go (`golang.org/x/crypto/ssh`, already in go.mod), React/TypeScript. Go runs in Docker.

**Spec:** `docs/superpowers/specs/2026-12-29-asuswrt-collector-design.md`

## Global Constraints

- Read-only. Only the listed commands are sent; only named `nvram get` keys, never `nvram show`.
- Host key pinned, no trust on first use. No import of `internal/actions`.
- `Parse` is pure; every network call has a deadline.
- No real addresses, MACs or names in git (`10.0.0.0/8`, `02:00:00:xx:xx:xx`).
- No new dependency. Nothing is committed unless the owner asks.

Test command (all tasks), from the repo root:
`docker run --rm -v "C:/source/rackward:/src" -v rackward-gomod:/go/pkg/mod -v rackward-gocache:/root/.cache/go-build -w /src golang:<go.mod version> go test <pkgs>`

## Review Focus

- Wrong or changed host key: the run fails before any login, with a message that says so.
- A radio with no clients, or `wl` failing on one radio: no error for the first, a `_missing.txt` line for the second.
- Router output that isn't a MAC (an error line in `assoclist`): never reaches a command line.
- ARP entry with flags `0x0` or MAC `00:00:00:00:00:00`, or on the WAN interface: no client.
- A down port whose `speed` reads `-1` or nothing: speed 0, not an error.

---

### Task 1: Parser

**Files:** Create `internal/collector/router/asuswrt.go`, `asuswrt_test.go`,
`testdata/asuswrt/synthetic-388/` (raw files + `README.md` marked SYNTHETIC); modify `testdata/README.md`,
`router.go` (kind registration moves in Task 2).

**Interfaces — Produces:**
- `const KindAsusWRT = "asuswrt"`; `func ParseAsusWRT(name string, raw collector.Raw) (*collector.Snapshot, error)`
- Raw files: `nvram.txt` (`key=value` lines), `net.txt` (`<if> <address> <operstate> <speed>` lines), `showmacs.txt`,
  `showstp.txt`, `assoc.txt` (`<if> <mac>` lines), `rssi.txt` (`<if> <mac> <dbm>`), `channel.txt` (`<if> <n>`),
  `arp.txt`, `leases.txt` (`<expiry> <mac> <ip> <name> <clientid>`), plus `_host.txt`, `_at.txt`, `_missing.txt`.

- [ ] **Step 1: Write the fixture and failing test** `TestParseAsusWRT`. Fixture: WAN `eth4` up 1000, `eth0` up 1000
  with one wired client, `eth1` up with two MACs, `eth2`/`eth3` down (speed `-1`), radios `eth5` (nband 2) and `eth6`
  (nband 1) with one client each, one of them absent from ARP; an ARP entry with flags `0x0`; a lease with no ARP
  entry. Assert:
  - router device: kind router, vendor `ASUSTek`, model = `productid`, OS `AsusWRT`, OSVersion `388.13_0`
    (`buildno_extendno`), `MayBeGuest` false.
  - interfaces `eth0`-`eth3` (`IfEthernet`, no `Label` yet), `eth4` label `WAN`, `eth5`/`eth6` `IfWireless` labels
    `2.4 GHz`/`5 GHz`, `br0` `IfBridge` with the LAN address.
  - FDB: exactly the non-local MACs on `eth0` and `eth1`; none on `eth5`/`eth6`/`eth4`.
  - `WiFi`: one AP for device `router`, radios band `2.4` and `5` with channel and client count; clients carry
    `SignalDBm` and `DeviceKey "client:<mac>"`.
  - clients: ARP (br0, flags not `0x0`) plus associated; lease name applied; no client for the lease-only host.
  - `Routers[0]`: LAN CIDR with DHCP start/end, WAN with gateway; health item kind gateway, OK when
    `wan0_state_t=2`, degraded otherwise.
- [ ] **Step 2:** Run `go test ./internal/collector/router/ -run AsusWRT`; expect a compile failure.
- [ ] **Step 3:** Implement. Port numbers in `showmacs` map to interfaces through the `ethN (M)` lines of `showstp`.
  Set `snap.FDB` and `snap.WiFi` after `build`, then `snap.Sort()`. Associated clients are `Seen{Connected: true}`.
- [ ] **Step 4:** Run again; PASS.

### Task 2: SSH fetch, config, registration

**Files:** Create `internal/collector/router/asuswrt_ssh.go`, `asuswrt_ssh_test.go`; modify `router.go` (register),
`internal/config/config.go`, `validate.go`, `config.example.yaml`, the package `README.md`,
`internal/collector/README.md`.

**Interfaces — Produces:**
- `config.AsusWRT{Common; Username, PrivateKey, HostKey string}`, yaml `asuswrt`, `username`, `private_key`,
  `host_key`; `Collectors.AsusWRT []AsusWRT`.
- `func NewAsusWRT(c config.AsusWRT, log *slog.Logger) (*AsusWRT, error)` implementing `collector.Fetcher`.
- URL `ssh://host[:port]`, port 22 by default. All four settings required when enabled.

- [ ] **Step 1: Failing tests** against an in-process `ssh.ServerConn` that records each exec command:
  - `TestAsusWRTFetch`: every command received is one of the fixed ones (the `rssi` form matched by an anchored
    regexp with a listed radio and a valid MAC); the result parses.
  - `TestAsusWRTHostKey`: wrong pinned key → error containing `host_key`, server saw no auth attempt.
  - `TestAsusWRTNoInjection`: an `assoclist` line `assoclist x; reboot` yields no command containing `reboot`.
  - `TestAsusWRTParts`: a failing `brctl` → `_missing.txt`; a failing identity or port read → error.
  - `TestAsusWRTHang`: a command that never answers ends at the context deadline.
  - config validation: missing `host_key` is reported at `collectors.asuswrt[0].host_key`.
- [ ] **Step 2:** Run; expect failure.
- [ ] **Step 3:** Implement. Commands are Go constants; interface names taken from the router must match
  `^[a-z0-9.]{1,15}$` before use. One connection per fetch, one session per command.
- [ ] **Step 4:** Run `go test ./internal/collector/... ./internal/config/`; PASS.

### Task 3: Sources page, docs

**Files:** Modify `internal/sources/sources.go` (kind spec, mapping, `private_key` in `allSecretNames`, field type
`textarea`), `guides.go`, `web/src/SourcesPage.tsx` (render `textarea`, never pre-filled, newlines kept),
`docs/setup-guide.md`, `CHANGELOG.md`; create `docs/decisions/0177-asuswrt-over-ssh.md`. Check every other list of
kinds (`internal/api`, `internal/exposure/grade.go` admin apps, `internal/showcase`) for where `velop` appears.

- [ ] **Step 1: Failing test** `TestAsusWRTSource` in `internal/sources`: a source added with a multi-line key comes
  back from the list without it, the stored row doesn't contain the key in clear, and the built config has it intact.
- [ ] **Step 2:** Run; FAIL. **Step 3:** Implement; follow the `velop` entries. **Step 4:** `go test ./...` PASS
  (compare with the baseline run); in `web/`, `npm ci && npm run build` succeeds.
- [ ] **Step 5:** Setup guide section: the key is admin-capable; making the key; adding it under Administration,
  System, Authorized Keys; getting `host_key` with `ssh-keyscan -t ed25519 <router>`.

### Task 4: Real router

- [ ] Owner adds Rackward's public key on the router.
- [ ] `rackward probe asuswrt` with a local config outside the repo; compare ports and clients with the router's ARP
  table and `assoclist`.
- [ ] Owner plugs a device into each LAN socket in turn; record which interface changes; if they map, set `Label`
  `LAN 1`..`LAN 4` (test updated); if not, say so in the README.
- [ ] Add the "verified" row for what actually ran.
