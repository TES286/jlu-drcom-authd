# Dhcp4: IPv4 DHCP server (shared pool, sticky leases)

The `Dhcp4` feature turns the box into the IPv4 address manager of the
LAN: one shared pool served on every configured interface, sticky
per-device addresses, per-lease `/32` host routes and `proxy_arp` — the
IPv4 counterpart of the IPv6 relay's `/128` + `NTF_PROXY` design. Like
the relay, the data plane stays in the kernel and the daemon only runs
the control plane.

The service is deliberately **not** gated on the Drcom authentication
state: the LAN (printers, NAS, host-to-host) must keep working through
auth blips; upstream reachability is the authd state machine's problem.

## How it works

```
  client on lan1 (udhcpc)                    client on lan2
  DISCOVER ------------------>  jlu-drcom-authd host        <----
      OFFER  <----------------  [ one UDP :67 socket ] ----> OFFER
      REQUEST ----------------->  IP_PKTINFO: arrival iface  ----> REQUEST
      ACK     <----------------- [ one AF_PACKET socket ] <------- ACK
                                       |
                     pool bitmap + lease hash (sticky core)
                     /32 route via the receiving segment
                     proxy_arp on every serving interface
  same-segment traffic: L2-direct (proxy_arp answers cross-segment ARP)
  cross-segment traffic: routed (the /32 route points at the segment)
```

**Receive path**: one UDP socket bound to `0.0.0.0:67` with
`IP_PKTINFO` — the kernel validates IP/UDP, demuxes broadcasts and tags
every datagram with its arrival interface. Nothing is parsed in
userspace before the DHCP option walk.

**Transmit path**: one cooked `AF_PACKET` socket. Replies are handed
to the kernel as ready IP/UDP frames (`drcom_dhcp4_build_ip()`, header
checksum computed, UDP checksum 0 — legal per RFC 768) with the
Ethernet destination chosen directly: unicast to the client's chaddr,
or broadcast when the client set the broadcast bit (and for NAKs,
whose recipients have no usable address). This never stalls in ARP
INCOMPLETE the way a plain UDP send to an unconfigured client would.

**Server identifiers are per-interface**: the in-pool address of the
receiving segment. A client that moves segments keeps its lease —
server-id matching accepts any of our addresses.

## The allocation strategy

The pool (`a.b.c.d/plen`, plen 20..30) is shared by all interfaces.
The network address, the broadcast address and every serving
interface's own address are reserved. The allocation is **sticky**:
the same device keeps getting the same address, in preference order:

1. the client's current lease (renewal),
2. the client's *remembered* lease — expired, RELEASEd or surviving a
   daemon restart via the lease file,
3. the requested address when free,
4. the lowest free offset.

"Unless it cannot be achieved": when the remembered address is
actively leased to a different client, the requester gets the next
free address; a REQUEST that insists on someone else's address is
NAKed.

The client identity is option 61 (client-id) when present, else the
chaddr MAC — so a client that changes segments (or OS network stack)
but sends the same identifier keeps its address.

## RFC 2131 handling

`drcom_dhcp4core_handle()` implements the 4.3 server decision table:
DISCOVER → OFFER (no offer holds; the first REQUEST wins), REQUEST in
its SELECTING / INIT-REBOOT / RENEWING-REBINDING states (server-id
matching, silent drop for renewals from unknown clients, NAK on
wrong-address / out-of-pool), DECLINE → the address is quarantined
~10 minutes and the client's preference forgotten, RELEASE → freed
but remembered, INFORM → ACK with parameters and no lease.

Replies carry the core options (53, 54, 51, subnet mask) plus the
PRL-filtered parameters (router, DNS, domain name, broadcast address,
T1/T2 — configured or `lease/2` and `7*lease/8`), capped at
max(576, the client's Maximum Message Size) with the least essential
options dropped first.

## Kernel integration

* Every committing ACK installs a `/32` host route via the receiving
  interface (rtnetlink, idempotent replace) — the exact analogue of
  the IPv6 `/128`. RELEASE, DECLINE and lease expiry remove it.
* `proxy_arp` is enabled on every serving interface at engine start
  (idempotent, warns on failure and continues). Clients with a /24
  mask ARP directly for peers on other segments; the kernel answers
  on the router's behalf. The shipped sysctl.d snippet documents the
  prerequisite; the daemon's per-interface write is authoritative.
* With both in place: same-segment traffic stays L2-direct,
  cross-segment traffic is routed, and the two behaviors flip purely
  on where the `/32` route points.
* Leased addresses loaded from the lease file at startup do not carry
  their segment; their `/32` route is (re-)installed when the client
  first re-REQUESTs.

## Prerequisites

* `net.ipv4.ip_forward = 1` on the router (cross-segment routing).
* Every serving interface must hold an address inside the pool at
  engine start (validated fail-fast; re-resolved when missing).
* The daemon needs `CAP_NET_BIND_SERVICE` (port 67), `CAP_NET_RAW`
  (AF_PACKET) and `CAP_NET_ADMIN` (/32 routes); the packaged units
  request exactly those.

## Configuration

See `systemd/jlu-drcom-authd.conf.example`. Briefly:

| Key | Default | Meaning |
| --- | ------- | ------- |
| `Enabled` | false | Master switch. |
| `Interfaces` | — | Served interfaces, comma-separated, 1..8, required. |
| `Pool` | — | `a.b.c.d/plen`, plen 20..30, required. |
| `LeaseTimeSec` | 43200 | Lease time, >= 60. |
| `RenewalTimeSec` | 0 | T1 override; 0 = lease/2. |
| `RebindingTimeSec` | 0 | T2 override; 0 = 7*lease/8. |
| `Router` | auto | Option 3; the receiving interface's address. |
| `Dns` | auto | Option 6; [Network] `DnsServer` when an IPv4 literal. |
| `DomainName` | none | Option 15. |
| `MaxLeases` | pool size | Active lease cap, 0 or >= 8. |
| `LeaseFile` | `/var/lib/jlu-drcom-authd/dhcp4.leases` | dnsmasq-compatible text. |

The lease file uses the dnsmasq format
(`<epoch-expiry> <mac> <ip> <hostname> <clientid>`): active leases
carry their wall-clock expiry, remembered (sticky) ones expire 1 so
any loader treats them as past. The file is written atomically at
most once per second on change; loading skips corrupt lines, ignores
out-of-pool addresses, and turns dnsmasq-written files into
remembered preferences.

## Non-goals

DHCPv6 server/relay (the RA M/O policy stays 0), RFC 1542 relay-agent
(giaddr) forwarding, static host reservations, multiple pools,
option-overload parsing on receive, ARP-conflict probing before OFFER,
and DNS update (option 81). All are clean future extensions.

## Testing

`tests/unit/test_dhcp4pkt.c` covers the wire formats (golden DISCOVER
parse, option matrix, IP/UDP framing + checksum, malformed input) and
`tests/unit/test_dhcp4core.c` the allocation matrix (sticky, remembered,
collisions, moves, expiry, quarantine, exhaustion, persistence
round-trip) — both with an injected clock and no sockets.

`tests/e2e/dhcp4.py` builds four network namespaces with two LAN
segments sharing one pool, runs busybox **udhcpc** as the reference
real-world client on one segment and a hand-crafted raw-socket client
(with injectable identity) on the other, and asserts: leases from the
shared pool on both segments, per-lease `/32` routes via the right
segments, daemon-enabled proxy_arp, cross-segment pings, stickiness
across a daemon restart and across RELEASE, the freed address being
reused, a moved client keeping its address with the route following,
a NAK for an out-of-pool REQUEST, and a unicast renewal. It needs
root and is executed under `sudo` in CI (amd64 and arm64 runners).

## References

* RFC 2131 (DHCP), RFC 2132 (options), RFC 768 (UDP checksum 0),
  RFC 1071 (checksum) — dnsmasq's reply shaping and lease file format
  as the production-proven reference.
