# IPv6Relay: same-/64 RA relay + NDP proxy

The `IPv6Relay` feature gives downstream (LAN) hosts real IPv6
connectivity on a campus network that hands out exactly one /64 per port
via SLAAC and provides no Prefix Delegation. The daemon re-announces the
upstream /64 (plus any configured extra prefixes, e.g. a local ULA) on
every configured downstream interface (RA relay) and repairs Neighbor
Discovery on the upstream side (NDP proxy), so downstream hosts
autoconfigure addresses from the same /64 and stay reachable from
outside. The data plane itself stays in the Linux kernel.

This is deliberately non-standard in one spot: re-advertising a prefix
that is on-link on the *upstream* link to hosts on the *downstream* link
(the L bit is cleared, see below), which is the same engineering choice
OpenWrt's odhcpd relay makes for this scenario.

## How it works

```
  campus router (upstream/WAN)        jlu-drcom-authd host          downstream (LAN)
  ---------------------------   --------------------------------   ----------------
  RA (PIO /64, L=1 A=1)  ─────▶ raw ICMPv6 socket (join ff02::1)
                                        │ parse + prefix cache
  RS ◀── re-trigger ──────────────      ▼
                                re-originated RA (our LAN link-local
  NS (mcast) for P::a  ────────▶  kernel NTF_PROXY entry answers)
  NS (unicast NUD) P::a ───────▶  AF_PACKET tap ─▶ NA (our WAN MAC)
  DAD/NS/RS from hosts  ────────▶  AF_PACKET tap ─▶ learn P::a ─▶ NTF_PROXY + /128 route
  packets                     ─────▶  kernel forwarding (P::/64 on WAN + per-host /128 via LAN)
```

Feature 1, RA relay: upstream Router Advertisements are validated
(hop limit 255, code 0, link-local source, per-option bounds) and then
*re-originated* on every configured downstream interface — transparent
forwarding is impossible because the upstream router's MAC is not
reachable on the LAN. Each LAN gets its own SLLA (that link's MAC),
its own jitter draw and its own MinDelayBetweenRAs budget; an upstream
RA triggers an (independently jittered) RA on every LAN, an RS on one
LAN is answered on that LAN only, and the periodic safety RAs run per
LAN with independent jitter. The relayed RA uses:

* our LAN link-local address as source and our MAC in SLLA;
* every upstream PIO, with the **L bit cleared and A bit kept**;
* M/O forced to 0 (we do not relay DHCPv6);
* the RFC 4389 proxy bit (0x04);
* MTU relayed when `RelayMtu` is on;
* router lifetime copied from upstream (capped at 9000 s), or the
  configured override;
* valid/preferred lifetimes decayed from the moment the upstream RA
  arrived.

The L bit is cleared on purpose: RFC 4861 defines L=0 as "no on-link
statement", so hosts route everything — including same-/64 destinations
— through their default router, which is us. Linux and macOS
autoconfigure addresses from A=1/L=0 prefixes (verified against kernel
`addrconf_prefix_rcv` and XNU); Windows' behaviour with L=0 PIOs could
not be verified from authoritative sources and is the known
compatibility risk of this design.

Sending follows RFC 4861 6.2.6: event-driven relay of each upstream RA
(plus a periodic safety RA at `MaxRtrAdvIntervalSec`), 0–500 ms random
delay, `MinDelayBetweenRAs` 3 s rate limit for multicast RAs, unicast
replies to RS when the RS source is specified, and lifetime-0
invalidation RAs on withdraw, upstream expiry and daemon shutdown.

Feature 2, NDP proxy ("neighbor repair") has three parts, and omitting
any of them breaks the same-/64 model:

1. **/128 host route via the LAN** for every learned downstream address.
   Without it the kernel would resolve downstream addresses on the WAN
   (the /64 is connected there) and never get an answer.
2. **NTF_PROXY neighbor entries on the WAN** (`ip -6 neigh replace
   proxy` equivalent, installed via rtnetlink). The kernel answers
   upstream multicast NS with zero userspace cost and joins each
   proxied address's solicited-node multicast group itself.
3. **Userspace answers for unicast NUD probes**: once the upstream
   router knows our WAN MAC for a proxied address, its reachability
   probes are unicast NS to the downstream host's *global* address —
   packets the kernel neither answers nor delivers. An AF_PACKET tap
   on the WAN answers them (S=1, O=0 per RFC 4861 7.2.8, TLLA = our
   WAN MAC) so upstream sessions do not fall back to multicast every
   ~30 s.

Address learning (which decides whether the first packet to a fresh
downstream host is lost): DAD/NS/RS snooping on an ALLMULTI + BPF
AF_PACKET tap on the LAN, kernel RTM_NEWNEIGH notifications, and an
RTM_GETNEIGH dump at startup (covers daemon restarts). Learned
addresses carry a TTL (`AddressTtlSec`) with one refresh probe (NS to
the solicited-node multicast on the LAN) before their kernel state is
removed. Unknown multicast NS from upstream for an address inside the
prefix starts a 3×1 s probe; confirmed addresses answer the queued
requester immediately.

Loop guards (RFC 4389 §6): an upstream RA carrying the P bit (another
proxy upstream) or any RA on the downstream interface (another router
on the LAN) disables RA relaying with a journal warning.

The relay's *campus-facing* advertisement is gated on authentication:
main.c wires `drcom_authd_set_status_cb()` so relayed prefixes are
advertised only while the drcom session is ONLINE; losing ONLINE (or
the upstream router's lifetime expiring) deprecates just the relayed
PIOs. Configured extra prefixes stay advertised (see above) and their
host routes stay installed, so intra-LAN routing survives the blip.
The address table is keyed by (address, LAN): a host that moves
segments simply creates a second entry — the /128 host route goes via
the segment it is currently seen on — and the old entry expires
through the normal TTL/GC.

## Prerequisites

The shipped sysctl.d snippet sets `net.ipv6.conf.all.proxy_ndp = 1`
(the kernel only answers NTF_PROXY entries with proxy_ndp enabled).
The admin must additionally have, on the router host:

```
net.ipv6.conf.all.forwarding = 1          # it is a router
net.ipv6.conf.<upstream>.accept_ra = 2    # keep SLAACing despite forwarding
```

The daemon itself needs CAP_NET_RAW and CAP_NET_ADMIN; the packaged
units request exactly those two. The daemon logs a warning when the
forwarding/proxy_ndp sysctls are unset at startup.

## Extra prefixes

`ExtraPrefix` (repeatable, up to 8, `addr/plen`) announces additional
prefixes in every re-originated RA — typically a local ULA that keeps
the LAN talking to itself. The PIO flag policy is exactly the same as
for relayed prefixes: **L cleared, A kept** (hosts SLAAC from it but
route through us), M/O stay 0 and the RFC 4389 proxy bit is set. An
extra prefix that overlaps a currently relayed upstream prefix is
skipped with a one-time journal note (the relayed, lifetime-decayed PIO
wins). Learning covers the union of relayed and extra prefixes, but
only relayed-prefix addresses are proxied upstream (NTF_PROXY + NUD
answers) — nobody on the WAN can route to the extras; their hosts get
the /128 host route via their LAN so segment-to-segment traffic works.

Extra prefixes are advertised whenever the engine runs, independently
of the authentication state: withdrawing them on an auth blip would
deprecate the LAN's own addresses and break intra-LAN routing (with
L=0, hosts have no on-link route to each other). When they are
configured the relay also advertises upstream-independently (RA = extra
PIOs only, router lifetime = `RouterLifetimeSec` if set, else
3 x `MaxRtrAdvIntervalSec` capped at 9000), enabling pure-LAN
deployments.

## Configuration

See `systemd/jlu-drcom-authd.conf.example`. Briefly:

| Key                  | Default | Meaning |
| -------------------- | ------- | ------- |
| `Enabled`            | false   | Master switch. |
| `UpstreamIface`      | Network.Interface | WAN (campus) side. |
| `DownstreamIface`    | —       | LAN side(s), required: comma-separated list of 1..8 interfaces. |
| `ExtraPrefix`        | none    | Repeatable `addr/plen`, announced in every RA. |
| `ExtraPrefixValidSec` | 86400  | Valid lifetime of extra prefixes, 60..604800. |
| `ExtraPrefixPreferredSec` | 14400 | Preferred lifetime of extra prefixes. |
| `MaxRtrAdvIntervalSec` | 600    | Periodic safety RA interval, 4..1800. |
| `RouterLifetimeSec`  | 0       | 0 = copy upstream (capped 9000), else fixed override. |
| `AddressTtlSec`      | 3600    | Liveness TTL of learned addresses. |
| `MaxAddresses`       | 4096    | Learning cap (kernel state budget). |
| `RelayMtu`           | true    | Relay the upstream MTU option. |

RDNSS/DNSSL options are validated but not relayed; downstream DNS
configuration is out of scope.

## Operational notes

* Kernel proxy answers for multicast NS are delayed by a random
  [0, 0.8) s (`net.ipv6.ipv4.conf.*.proxy_delay` equivalent:
  `net/ipv6` neighbor sysctl, default 80 in USER_HZ); upstream NS
  retransmits cover it. Tune per-interface if needed.
* Per-LAN state assumes the LANs are separate, non-bridged links; the
  loop guard (an RA from another router seen on LAN i) stops
  advertising on that LAN only.
* MLD-snooping switches between hosts and this router must pass
  solicited-node multicast (the kernel's proxy entries join them; the
  daemon's own taps rely on IFF_ALLMULTI).
* WAN and LAN must be separate, non-bridged links; the loop guards
  only warn.
* Everything is observable via `journalctl -t jlu-drcom-authd` with
  the `ipv6 relay:` prefix.

## Testing

`tests/e2e/ipv6_relay.py` builds four network namespaces — radvd as
the reference campus router plus the mock Drcom server in "up", the
daemon with `IPv6Relay` serving **two** LANs in "rtr", and one host per
LAN — and asserts: WAN SLAAC, both hosts SLAACing the campus /64 from
the re-originated RAs, both hosts SLAACing the configured ULA
`ExtraPrefix`, per-LAN SLLA correctness (each RA carries its own
link's MAC), per-segment /128 route lookups, upstream NS resolution
through the proxy entries for both hosts, cross-segment ULA pings both
directions, pings to upstream, and the lifetime-0 withdraw on SIGTERM
on both LANs. It needs root and is executed under `sudo` in CI (amd64
and arm64 runners).

## References

* RFC 4861 (Neighbor Discovery), RFC 4862 (SLAAC), RFC 4389 (ND
  proxies), RFC 3542 §3.1 (raw ICMPv6 checksums are kernel-provided).
* OpenWrt odhcpd (`src/router.c`, `src/ndp.c`) — the production-proven
  relay this design borrows from.
* ndppd — the userspace session-model alternative.
* Linux `net/ipv6/ndisc.c` — NTF_PROXY answering, proxy delay,
  solicited-node group joins; `Documentation/networking/ip-sysctl.rst`.
