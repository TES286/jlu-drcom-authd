/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file ndp.c
 * @brief Same-/64 IPv6 relay engine: RA relay + NDP proxy.
 *
 * Data plane stays in the kernel (forwarding + /64 connected route on the
 * WAN + per-host /128 routes via the LAN); this engine only handles the
 * control plane: RA re-origination, downstream address learning and the
 * upstream neighbor-repair state (NTF_PROXY entries plus userspace
 * answers for unicast NUD probes, which the kernel never sees).
 *
 * Sockets:
 *   up_icmp_fd   raw IPPROTO_ICMPV6, filter {RA, NA}, joined ff02::1;
 *   down_icmp_fd raw IPPROTO_ICMPV6, filter {RS, RA, NA}, joined ff02::1/2;
 *   up_tap_fd    AF_PACKET (cooked), BPF = ICMPv6 NS, IFF_ALLMULTI;
 *   down_tap_fd  AF_PACKET (cooked), BPF = ICMPv6 NS, IFF_ALLMULTI.
 *
 * Timers: a 1 s tick (RA periodicity, expiry, GC, probe retransmits) and
 * a one-shot jitter timer for RFC 4861 6.2.6 random RA delays.
 */
#define _GNU_SOURCE 1
#include "crypto.h" /* drcom_random() for jitter */
#include "log.h"
#include "ndp.h"
#include "netlink.h"
#include "util.h" /* drcom_get_mac() */

#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h> /* NUD_* */
#include <linux/rtnetlink.h> /* RTMGRP_* */
#include <net/if.h>
#include <netinet/icmp6.h> /* struct icmp6_filter, ICMP6_FILTER */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "icmp6.h"

/* ---- constants ---- */

#define ND_TICK_MS 1000
/** RFC 4861 10: MinDelayBetweenRAs (multicast RA rate limit). */
#define ND_MIN_DELAY_BETWEEN_RAS_MS 3000
/** RFC 4861 10: MAX_RA_DELAY_TIME for RS-triggered replies. */
#define ND_MAX_RA_DELAY_MS 500
/** NS probe retransmit interval / tries (RFC 4861 10 defaults). */
#define ND_PROBE_RETRANS_MS 1000
#define ND_PROBE_MAX_TRIES 3
#define ND_PROBE_SLOTS 8
#define ND_PENDING_SLOTS 16
#define ND_MAX_PACKET 1500
/** Router lifetime cap (RFC 4861 6.2.1). */
#define ND_ROUTER_LIFETIME_MAX 9000u

enum ndp_slot_state {
	SLOT_EMPTY = 0,
	SLOT_USED,
	SLOT_TOMBSTONE,
};

/** One learned downstream address. */
struct ndp_addr_entry {
	uint8_t state;	/* enum ndp_slot_state */
	bool installed; /* proxy + route present in the kernel */
	struct in6_addr addr;
	uint64_t last_seen_ms;		  /* SLOT_USED only */
	uint64_t refresh_deadline_ms; /* probe deadline while refreshing, 0 = none */
};

/** Probe: NS toward the LAN for a possibly-downstream address. */
struct ndp_probe {
	bool active;
	uint8_t tries;
	struct in6_addr target;
	uint64_t deadline_ms;
};

/** Pending requester to answer after its target is confirmed. */
struct ndp_pending {
	bool active;
	struct in6_addr target;
	struct in6_addr requester;
};

struct drcom_ndp {
	drcom_appconf_t conf;
	sd_event *event;

	/* Interfaces. */
	char up_name[IFNAMSIZ];
	char down_name[IFNAMSIZ];
	int up_idx;
	int down_idx;
	uint8_t up_mac[6];
	uint8_t down_mac[6];
	struct in6_addr up_ll;
	struct in6_addr down_ll;
	bool have_up_ll;
	bool have_down_ll;
	bool up_link;
	bool down_link;

	/* Sockets + event sources. */
	int up_icmp_fd;
	int down_icmp_fd;
	int up_tap_fd;
	int down_tap_fd;
	sd_event_source *up_icmp_src;
	sd_event_source *down_icmp_src;
	sd_event_source *up_tap_src;
	sd_event_source *down_tap_src;
	drcom_netlink_t *nlm;
	sd_event_source *tick_src;
	sd_event_source *jitter_src;

	bool started;
	bool enabled;

	/* Upstream RA state. */
	bool upstream_seen;	 /* at least one relayable RA cached */
	bool upstream_alive; /* last RA within its router lifetime */
	uint64_t last_ra_ms;
	uint16_t upstream_lifetime; /* raw value of the last RA */
	drcom_icmp6_ra_info_t ra;
	bool proxy_loop_seen;		 /* P-bit RA seen upstream (RFC 4389 loop) */
	bool downstream_router_seen; /* RA seen on the LAN */
	uint64_t last_mcast_ra_ms;
	uint64_t next_periodic_ra_ms;
	uint64_t last_rs_ms;

	/* One-shot jittered RA: dest + mcast flag. */
	bool jitter_mcast;
	struct in6_addr jitter_dst;

	/* Learned addresses (open-addressing hash table). */
	struct ndp_addr_entry *addrs;
	size_t addr_cap; /* power of two */
	size_t addr_count;

	struct ndp_probe probes[ND_PROBE_SLOTS];
	struct ndp_pending pendings[ND_PENDING_SLOTS];

	char status_buf[128];
};

/* ---- small helpers ---- */

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/** Uniform jitter in [0, @p mod_ms) from drcom_random(). */
static uint64_t rand_below(uint64_t mod_ms)
{
	uint8_t r[4];
	drcom_random(r, sizeof(r));
	uint32_t v =
		((uint32_t)r[0] << 24) | ((uint32_t)r[1] << 16) | ((uint32_t)r[2] << 8) | r[3];
	return (uint64_t)v % mod_ms;
}

static bool addr_is_global(const struct in6_addr *a)
{
	/* fe80::/10 check via IN6_IS_ADDR_LINKLOCAL; multicast/loopback out. */
	return !IN6_IS_ADDR_LINKLOCAL(a) && !IN6_IS_ADDR_MULTICAST(a) &&
		   !IN6_IS_ADDR_LOOPBACK(a) && !IN6_IS_ADDR_UNSPECIFIED(a);
}

/** True when @p a falls inside any prefix we currently relay. */
static bool addr_in_prefixes(const drcom_ndp_t *n, const struct in6_addr *a)
{
	for (unsigned i = 0; i < n->ra.n_prefixes; i++) {
		const struct in6_addr *p = &n->ra.prefixes[i].prefix;
		unsigned plen = n->ra.prefixes[i].prefix_len;
		if (plen > 128)
			continue;
		unsigned full = plen / 8;
		unsigned rem = plen % 8;
		if (memcmp(a->s6_addr, p->s6_addr, full) != 0)
			continue;
		if (rem == 0)
			return true;
		uint8_t mask = (uint8_t)(0xffu << (8 - rem));
		if ((a->s6_addr[full] & mask) == (p->s6_addr[full] & mask))
			return true;
	}
	return false;
}

/* ---- address table ---- */

static uint64_t addr_hash(const struct in6_addr *a)
{
	uint64_t h;
	memcpy(&h, a->s6_addr, sizeof(h));
	return h * UINT64_C(0x9E3779B97F4A7C15);
}

static struct ndp_addr_entry *addr_find_slot(drcom_ndp_t *n, const struct in6_addr *a)
{
	size_t mask = n->addr_cap - 1;
	size_t i = (size_t)(addr_hash(a) & (uint64_t)mask);
	for (size_t k = 0; k < n->addr_cap; k++) {
		struct ndp_addr_entry *e = &n->addrs[(i + k) & mask];
		if (e->state == SLOT_EMPTY)
			return NULL;
		if (e->state == SLOT_TOMBSTONE)
			continue;
		if (IN6_ARE_ADDR_EQUAL(&e->addr, a))
			return e;
	}
	return NULL;
}

static void addr_install(drcom_ndp_t *n, struct ndp_addr_entry *e);

/** Learn/refresh @p a as a downstream address; installs kernel state when
 *  the relay is enabled. */
static void addr_learn(drcom_ndp_t *n, const struct in6_addr *a)
{
	struct ndp_addr_entry *e = addr_find_slot(n, a);
	if (e) {
		e->last_seen_ms = now_ms();
		e->refresh_deadline_ms = 0;
		if (n->enabled && !e->installed)
			addr_install(n, e);
		return;
	}

	if (n->addr_count >= n->conf.max_addresses) {
		static uint64_t last_warn_ms;
		uint64_t now = now_ms();
		if (now - last_warn_ms > 60000) {
			last_warn_ms = now;
			drcom_log_warn(
				"ipv6 relay: address table full (%u entries); not learning more",
				(unsigned)n->addr_count);
		}
		return;
	}

	size_t mask = n->addr_cap - 1;
	size_t i = (size_t)(addr_hash(a) & (uint64_t)mask);
	for (size_t k = 0; k < n->addr_cap; k++) {
		struct ndp_addr_entry *slot = &n->addrs[(i + k) & mask];
		if (slot->state == SLOT_EMPTY || slot->state == SLOT_TOMBSTONE) {
			memset(slot, 0, sizeof(*slot));
			slot->state = SLOT_USED;
			slot->addr = *a;
			slot->last_seen_ms = now_ms();
			n->addr_count++;
			drcom_log_debug("ipv6 relay: learned downstream address");
			if (n->enabled)
				addr_install(n, slot);
			return;
		}
	}
}

static void addr_uninstall(drcom_ndp_t *n, struct ndp_addr_entry *e)
{
	if (!e->installed)
		return;
	int r1 = drcom_netlink_neigh_proxy(n->up_idx, &e->addr, false);
	int r2 = drcom_netlink_route_host(n->down_idx, &e->addr, false);
	if (r1 < 0 || r2 < 0)
		drcom_log_warn(
			"ipv6 relay: removing state for a host failed: proxy=%d route=%d", r1, r2);
	e->installed = false;
}

static void addr_install(drcom_ndp_t *n, struct ndp_addr_entry *e)
{
	int r1 = drcom_netlink_neigh_proxy(n->up_idx, &e->addr, true);
	int r2 = drcom_netlink_route_host(n->down_idx, &e->addr, true);
	if (r1 < 0 || r2 < 0) {
		drcom_log_warn(
			"ipv6 relay: installing state for a host failed: proxy=%d route=%d", r1, r2);
		return;
	}
	e->installed = true;
}

static void addr_remove_entry(drcom_ndp_t *n, struct ndp_addr_entry *e)
{
	addr_uninstall(n, e);
	e->state = SLOT_TOMBSTONE;
	e->last_seen_ms = 0;
	e->refresh_deadline_ms = 0;
	n->addr_count--;
}

/* ---- probes + pendings ---- */

static struct ndp_probe *probe_find(drcom_ndp_t *n, const struct in6_addr *target)
{
	for (int i = 0; i < ND_PROBE_SLOTS; i++) {
		if (n->probes[i].active && IN6_ARE_ADDR_EQUAL(&n->probes[i].target, target))
			return &n->probes[i];
	}
	return NULL;
}

static void probe_send_ns(drcom_ndp_t *n, const struct in6_addr *target)
{
	uint8_t ns[64];
	size_t len = drcom_icmp6_build_ns(ns, sizeof(ns), target, n->down_mac);
	if (!len || !n->have_down_ll)
		return;

	struct in6_addr dst;
	drcom_icmp6_solicited_node(target, &dst);
	/* Sent via the downstream raw socket; NA replies arrive unicast. */
	struct iovec iov = {ns, len};
	struct sockaddr_in6 to = {0};
	to.sin6_family = AF_INET6;
	to.sin6_addr = dst;
	char cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
	struct msghdr msg = {0};
	msg.msg_name = &to;
	msg.msg_namelen = sizeof(to);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = IPPROTO_IPV6;
	c->cmsg_type = IPV6_PKTINFO;
	c->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	struct in6_pktinfo *pi = (struct in6_pktinfo *)CMSG_DATA(c);
	pi->ipi6_ifindex = (unsigned)n->down_idx;
	pi->ipi6_addr = n->down_ll;
	(void)sendmsg(n->down_icmp_fd, &msg, MSG_DONTWAIT);
}

static void probe_start(drcom_ndp_t *n,
						const struct in6_addr *target,
						const struct in6_addr *requester)
{
	struct ndp_probe *pr = probe_find(n, target);
	if (pr)
		pr->deadline_ms = now_ms() + ND_PROBE_RETRANS_MS; /* keepalive */
	if (!pr) {
		for (int i = 0; i < ND_PROBE_SLOTS; i++) {
			if (!n->probes[i].active) {
				pr = &n->probes[i];
				memset(pr, 0, sizeof(*pr));
				pr->active = true;
				pr->target = *target;
				pr->tries = 1;
				pr->deadline_ms = now_ms() + ND_PROBE_RETRANS_MS;
				break;
			}
		}
	}
	if (!pr) {
		drcom_log_debug("ipv6 relay: probe slots exhausted");
		return;
	}
	probe_send_ns(n, target);

	if (requester) {
		for (int i = 0; i < ND_PENDING_SLOTS; i++) {
			if (n->pendings[i].active &&
				IN6_ARE_ADDR_EQUAL(&n->pendings[i].target, target) &&
				IN6_ARE_ADDR_EQUAL(&n->pendings[i].requester, requester))
				return; /* already queued */
		}
		for (int i = 0; i < ND_PENDING_SLOTS; i++) {
			if (!n->pendings[i].active) {
				n->pendings[i].active = true;
				n->pendings[i].target = *target;
				n->pendings[i].requester = *requester;
				return;
			}
		}
	}
}

/** NA for a probed target confirmed: learn + answer pending requesters. */
static void probe_confirm(drcom_ndp_t *n, const struct in6_addr *target)
{
	struct ndp_probe *pr = probe_find(n, target);
	if (pr) {
		pr->active = false;
		addr_learn(n, target);
	}

	uint8_t na[64];
	size_t len = drcom_icmp6_build_na(na,
									  sizeof(na),
									  target,
									  n->up_mac,
									  /*solicited=*/true,
									  /*override=*/false,
									  /*router=*/false);
	for (int i = 0; i < ND_PENDING_SLOTS && len > 0; i++) {
		if (!n->pendings[i].active || !IN6_ARE_ADDR_EQUAL(&n->pendings[i].target, target))
			continue;
		/* NA unicast to the original requester, from our WAN link-local. */
		struct iovec iov = {na, len};
		struct sockaddr_in6 to = {0};
		to.sin6_family = AF_INET6;
		to.sin6_addr = n->pendings[i].requester;
		char cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
		struct msghdr msg = {0};
		msg.msg_name = &to;
		msg.msg_namelen = sizeof(to);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
		c->cmsg_level = IPPROTO_IPV6;
		c->cmsg_type = IPV6_PKTINFO;
		c->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
		struct in6_pktinfo *pi = (struct in6_pktinfo *)CMSG_DATA(c);
		pi->ipi6_ifindex = (unsigned)n->up_idx;
		pi->ipi6_addr = n->up_ll;
		(void)sendmsg(n->up_icmp_fd, &msg, MSG_DONTWAIT);
		n->pendings[i].active = false;
	}
}

static void probes_clear(drcom_ndp_t *n)
{
	memset(n->probes, 0, sizeof(n->probes));
	memset(n->pendings, 0, sizeof(n->pendings));
}

/* ---- RA construction ---- */

/** Build the RA we advertise downstream, with lifetimes decayed since the
 *  last upstream RA (or zeroed when invalidating, RFC 4862 5.5.3). */
static size_t build_relayed_ra(drcom_ndp_t *n, uint8_t *out, size_t cap, bool invalidate)
{
	drcom_icmp6_ra_info_t ra = n->ra;

	uint16_t lifetime;
	if (n->conf.router_lifetime_sec) {
		lifetime = (uint16_t)(n->conf.router_lifetime_sec > ND_ROUTER_LIFETIME_MAX
								  ? ND_ROUTER_LIFETIME_MAX
								  : n->conf.router_lifetime_sec);
	} else {
		lifetime = invalidate ? 0
							  : (n->upstream_lifetime > ND_ROUTER_LIFETIME_MAX
									 ? ND_ROUTER_LIFETIME_MAX
									 : n->upstream_lifetime);
	}
	ra.router_lifetime = lifetime;

	uint64_t elapsed_s = invalidate ? 0 : (now_ms() - n->last_ra_ms) / 1000;
	for (unsigned i = 0; i < ra.n_prefixes; i++) {
		if (invalidate) {
			ra.prefixes[i].valid_lifetime = 0;
			ra.prefixes[i].preferred_lifetime = 0;
		} else {
			uint64_t v = ra.prefixes[i].valid_lifetime;
			uint64_t p = ra.prefixes[i].preferred_lifetime;
			ra.prefixes[i].valid_lifetime = (uint32_t)(v > elapsed_s ? v - elapsed_s : 0);
			ra.prefixes[i].preferred_lifetime =
				(uint32_t)(p > elapsed_s ? p - elapsed_s : 0);
		}
	}

	drcom_icmp6_ra_build_opts_t opts = {
		.set_proxy_flag = true,
		.clear_onlink = true,
		.clear_managed_other = true,
		.relay_mtu = n->conf.relay_mtu != 0,
		.include_slla = true,
		.slla = n->down_mac,
	};
	return drcom_icmp6_build_ra(out, cap, &ra, &opts);
}

static int icmp6_send_on(int fd,
						 int ifindex,
						 const struct in6_addr *src,
						 const struct in6_addr *dst,
						 const uint8_t *buf,
						 size_t len)
{
	struct iovec iov = {(void *)buf, len};
	struct sockaddr_in6 to = {0};
	to.sin6_family = AF_INET6;
	to.sin6_addr = *dst;
	char cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
	struct msghdr msg = {0};
	msg.msg_name = &to;
	msg.msg_namelen = sizeof(to);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = IPPROTO_IPV6;
	c->cmsg_type = IPV6_PKTINFO;
	c->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	struct in6_pktinfo *pi = (struct in6_pktinfo *)CMSG_DATA(c);
	pi->ipi6_ifindex = (unsigned)ifindex;
	pi->ipi6_addr = *src;
	if (sendmsg(fd, &msg, MSG_DONTWAIT) < 0)
		return -errno;
	return 0;
}

static int send_ra(drcom_ndp_t *n, bool mcast, const struct in6_addr *to)
{
	if (!n->started || !n->enabled || !n->upstream_seen || n->downstream_router_seen ||
		!n->down_link || !n->have_down_ll)
		return -ESTALE;

	uint8_t buf[ND_MAX_PACKET];
	size_t len = build_relayed_ra(n, buf, sizeof(buf), false);
	if (!len)
		return -EMSGSIZE;

	static const struct in6_addr all_nodes = {
		.s6_addr = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
	struct in6_addr dst = mcast ? all_nodes : *to;
	int r = icmp6_send_on(n->down_icmp_fd, n->down_idx, &n->down_ll, &dst, buf, len);
	if (r < 0)
		drcom_log_warn("ipv6 relay: RA send failed: %s", strerror(-r));
	else if (mcast)
		drcom_log_debug("ipv6 relay: relayed RA to ff02::1 (%zu bytes, lifetime %u)",
						len,
						(unsigned)n->ra.router_lifetime);
	if (mcast)
		n->last_mcast_ra_ms = now_ms();
	return r;
}

/** One lifetime-0 RA to deprecate the advertised prefix (RFC 4861 6.2.5). */
static int send_invalidation_ra(drcom_ndp_t *n)
{
	if (!n->started || !n->upstream_seen || !n->down_link || !n->have_down_ll)
		return -ESTALE;

	uint8_t buf[ND_MAX_PACKET];
	size_t len = build_relayed_ra(n, buf, sizeof(buf), true);
	if (!len)
		return -EMSGSIZE;

	static const struct in6_addr all_nodes = {
		.s6_addr = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
	int r =
		icmp6_send_on(n->down_icmp_fd, n->down_idx, &n->down_ll, &all_nodes, buf, len);
	if (r < 0)
		drcom_log_warn("ipv6 relay: invalidation RA send failed: %s", strerror(-r));
	else
		drcom_log_notice("ipv6 relay: sent invalidation RA (lifetime 0)");
	return r;
}

/** Send an RS upstream to refresh RA state (odhcpd-style re-trigger). */
static void send_rs_upstream(drcom_ndp_t *n)
{
	if (!n->started || !n->up_link || !n->have_up_ll)
		return;
	uint64_t now = now_ms();
	if (now - n->last_rs_ms < 2000)
		return;
	n->last_rs_ms = now;

	uint8_t rs[16];
	size_t len = drcom_icmp6_build_rs(rs, sizeof(rs), n->up_mac);
	if (!len)
		return;
	static const struct in6_addr all_routers = {
		.s6_addr = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
	int r = icmp6_send_on(n->up_icmp_fd, n->up_idx, &n->up_ll, &all_routers, rs, len);
	if (r < 0)
		drcom_log_warn("ipv6 relay: RS send upstream failed: %s", strerror(-r));
	else
		drcom_log_debug("ipv6 relay: sent RS upstream");
}

/* ---- jitter timer (RFC 4861 6.2.6 RA delay) ---- */

static int on_ra_jitter(sd_event_source *s, uint64_t usec, void *userdata);

static void schedule_ra(drcom_ndp_t *n, bool mcast, const struct in6_addr *to)
{
	if (!n->started || !n->enabled || !n->upstream_seen || n->downstream_router_seen)
		return;
	if (mcast && now_ms() - n->last_mcast_ra_ms < ND_MIN_DELAY_BETWEEN_RAS_MS)
		return; /* rate limited: the periodic RA carries the state */

	n->jitter_mcast = mcast;
	if (!mcast && to)
		n->jitter_dst = *to;

	if (n->jitter_src)
		return; /* one already scheduled: latest state is cached anyway */

	uint64_t delay = rand_below(ND_MAX_RA_DELAY_MS) + 1;
	uint64_t at;
	sd_event_now(n->event, CLOCK_MONOTONIC, &at);
	int r = sd_event_add_time(n->event,
							  &n->jitter_src,
							  CLOCK_MONOTONIC,
							  at + delay * UINT64_C(1000),
							  1,
							  on_ra_jitter,
							  n);
	if (r < 0) {
		n->jitter_src = NULL;
		(void)send_ra(n, mcast, to);
	}
}

static int on_ra_jitter(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)usec;
	drcom_ndp_t *n = userdata;
	n->jitter_src = NULL;
	sd_event_source_unref(s);

	if (n->jitter_mcast)
		(void)send_ra(n, true, NULL);
	else
		(void)send_ra(n, false, &n->jitter_dst);
	return 0;
}

/* ---- ICMPv6 socket receive paths ---- */

struct icmp6_rx {
	struct in6_addr src;
	struct in6_addr dst;
	int hop_limit;
	const uint8_t *msg;
	size_t msg_len;
};

static void handle_up_icmp_msg(drcom_ndp_t *n, const struct icmp6_rx *rx);
static void handle_down_icmp_msg(drcom_ndp_t *n, const struct icmp6_rx *rx);

/** Drain one raw ICMPv6 socket, extracting pktinfo/hoplimit cmsgs. */
static int icmp6_rx_drain(int fd,
						  void (*handler)(drcom_ndp_t *, const struct icmp6_rx *),
						  drcom_ndp_t *n)
{
	for (;;) {
		uint8_t buf[ND_MAX_PACKET];
		struct iovec iov = {buf, sizeof(buf)};
		struct sockaddr_in6 from = {0};
		char cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(int))];
		struct msghdr msg = {0};
		msg.msg_name = &from;
		msg.msg_namelen = sizeof(from);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);

		ssize_t len = recvmsg(fd, &msg, MSG_DONTWAIT);
		if (len < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (len == 0)
			break;

		struct icmp6_rx rx = {0};
		rx.src = from.sin6_addr;
		rx.msg = buf;
		rx.msg_len = (size_t)len;
		for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
			if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
				c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
				const struct in6_pktinfo *pi = (const void *)CMSG_DATA(c);
				rx.dst = pi->ipi6_addr;
			} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT &&
					   c->cmsg_len >= CMSG_LEN(sizeof(int))) {
				memcpy(&rx.hop_limit, CMSG_DATA(c), sizeof(int));
			}
		}
		handler(n, &rx);
	}
	return 0;
}

static int on_up_icmp(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	return icmp6_rx_drain(fd, handle_up_icmp_msg, userdata);
}

static int on_down_icmp(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	return icmp6_rx_drain(fd, handle_down_icmp_msg, userdata);
}

/** Upstream raw socket: RA (relay) and NA (probe confirmations). */
static void handle_up_icmp_msg(drcom_ndp_t *n, const struct icmp6_rx *rx)
{
	if (rx->hop_limit != DRCOM_ND_HOPLIMIT) {
		drcom_log_debug("ipv6 relay: upstream ICMPv6 type %u dropped: hop limit %d",
						rx->msg_len ? rx->msg[0] : 0,
						rx->hop_limit);
		return; /* RFC 4861 6.1.2 */
	}
	if (rx->msg_len < 1)
		return;

	if (rx->msg[0] == DRCOM_ICMP6_ROUTER_ADVERT) {
		if (!IN6_IS_ADDR_LINKLOCAL(&rx->src)) {
			drcom_log_debug("ipv6 relay: upstream RA dropped: source not link-local");
			return; /* RFC 4861 6.1.2 */
		}

		drcom_icmp6_ra_info_t ra;
		int r = drcom_icmp6_parse_ra(rx->msg, rx->msg_len, &ra);
		if (r < 0) {
			drcom_log_debug("ipv6 relay: malformed upstream RA dropped");
			return;
		}
		if (ra.flags & DRCOM_ND_RA_FLAG_PROXY) {
			if (!n->proxy_loop_seen)
				drcom_log_warn("ipv6 relay: upstream RA carries the RFC 4389 "
							   "proxy bit; refusing to relay (loop)");
			n->proxy_loop_seen = true;
			return;
		}

		drcom_log_debug("ipv6 relay: upstream RA: lifetime=%u prefixes=%u",
						(unsigned)ra.router_lifetime,
						ra.n_prefixes);
		n->ra = ra;
		n->upstream_seen = true;
		n->upstream_lifetime = ra.router_lifetime;
		n->upstream_alive = ra.router_lifetime > 0;
		n->last_ra_ms = now_ms();

		uint64_t max_ms = (uint64_t)n->conf.ra_max_interval_sec * 1000;
		uint64_t min_ms = max_ms / 3;
		n->next_periodic_ra_ms = now_ms() + min_ms + rand_below(max_ms - min_ms + 1);

		if (n->enabled) {
			/* Event-driven relay: immediate (jittered) RA downstream. */
			schedule_ra(n, true, NULL);
		}
		return;
	}

	if (rx->msg[0] == DRCOM_ICMP6_NEIGHBOR_ADVERT) {
		struct in6_addr target;
		uint8_t flags;
		const uint8_t *tlla;
		int r = drcom_icmp6_parse_na(rx->msg, rx->msg_len, &target, &flags, &tlla);
		if (r < 0)
			return;
		probe_confirm(n, &target);
	}
}

/** Downstream raw socket: RS (reply + upstream refresh), RA (loop guard),
 *  NA (probe confirmations from LAN probes). */
static void handle_down_icmp_msg(drcom_ndp_t *n, const struct icmp6_rx *rx)
{
	if (rx->hop_limit != DRCOM_ND_HOPLIMIT)
		return;
	if (rx->msg_len < 1)
		return;

	if (rx->msg[0] == DRCOM_ICMP6_ROUTER_SOLICIT) {
		int r = drcom_icmp6_parse_rs(rx->msg, rx->msg_len);
		if (r < 0)
			return;

		if (!IN6_IS_ADDR_UNSPECIFIED(&rx->src) && addr_in_prefixes(n, &rx->src))
			addr_learn(n, &rx->src);

		if (n->enabled && n->upstream_seen) {
			if (IN6_IS_ADDR_UNSPECIFIED(&rx->src))
				schedule_ra(n, true, NULL); /* RFC 4861 6.2.6 */
			else
				schedule_ra(n, false, &rx->src);
			send_rs_upstream(n); /* refresh upstream cache */
		}
		return;
	}

	if (rx->msg[0] == DRCOM_ICMP6_ROUTER_ADVERT) {
		if (!n->downstream_router_seen)
			drcom_log_warn("ipv6 relay: RA from another router seen on the "
						   "downstream interface; disabling RA relay");
		n->downstream_router_seen = true;
		return;
	}

	if (rx->msg[0] == DRCOM_ICMP6_NEIGHBOR_ADVERT) {
		struct in6_addr target;
		uint8_t flags;
		const uint8_t *tlla;
		int r = drcom_icmp6_parse_na(rx->msg, rx->msg_len, &target, &flags, &tlla);
		if (r < 0)
			return;
		probe_confirm(n, &target);
	}
}

/* ---- AF_PACKET tap receive paths ---- */

static int tap_drain(int fd, bool is_up, drcom_ndp_t *n);

static int on_up_tap(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	return tap_drain(fd, true, userdata);
}

static int on_down_tap(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	return tap_drain(fd, false, userdata);
}

/** Handle one NS seen on a tap. */
static void handle_tap_ns(drcom_ndp_t *n,
						  bool is_up,
						  const struct sockaddr_ll *sll,
						  const drcom_ipv6_pkt_t *ip,
						  const uint8_t *msg,
						  size_t msg_len)
{
	struct in6_addr target;
	const uint8_t *slla;
	int r = drcom_icmp6_parse_ns(msg, msg_len, &target, &slla);
	if (r < 0)
		return;

	const uint8_t *our_mac = is_up ? n->up_mac : n->down_mac;
	if (sll->sll_halen == 6 && memcmp(sll->sll_addr, our_mac, 6) == 0)
		return; /* our own emission */

	if (IN6_IS_ADDR_UNSPECIFIED(&ip->src)) {
		/* DAD from a downstream host: learn the claimed address. */
		if (!is_up && addr_in_prefixes(n, &target))
			addr_learn(n, &target);
		return;
	}

	if (is_up) {
		bool mcast = IN6_IS_ADDR_MULTICAST(&ip->dst);
		struct ndp_addr_entry *e = addr_find_slot(n, &target);

		if (e) {
			/* Liveness evidence: NUD probe from upstream. */
			e->last_seen_ms = now_ms();
			e->refresh_deadline_ms = 0;
			if (!mcast) {
				/* Unicast NUD probe for a proxied global: answer
				 * in userspace (the kernel never sees these). */
				uint8_t na[64];
				size_t len = drcom_icmp6_build_na(
					na, sizeof(na), &target, n->up_mac, true, false, false);
				if (len)
					(void)icmp6_send_on(
						n->up_icmp_fd, n->up_idx, &n->up_ll, &ip->src, na, len);
			}
			return;
		}

		if (mcast && addr_in_prefixes(n, &target) && n->enabled)
			probe_start(n, &target, &ip->src);
	} else {
		/* NS from a downstream host: learn its source address. */
		if (addr_in_prefixes(n, &ip->src))
			addr_learn(n, &ip->src);
	}
}

static int tap_drain(int fd, bool is_up, drcom_ndp_t *n)
{
	for (;;) {
		uint8_t buf[ND_MAX_PACKET];
		struct sockaddr_ll sll = {0};
		socklen_t slen = sizeof(sll);
		ssize_t len =
			recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&sll, &slen);
		if (len < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			return -errno;
		}

		drcom_ipv6_pkt_t ip;
		if (drcom_icmp6_parse_ipv6(buf, (size_t)len, &ip) < 0)
			continue;
		if (ip.hop_limit != DRCOM_ND_HOPLIMIT)
			continue; /* forged/forwarded ND, RFC 4861 6.1.1 */
		if (ip.next_header != IPPROTO_ICMPV6)
			continue;
		if (ip.payload_len < 1 || ip.payload[0] != DRCOM_ICMP6_NEIGHBOR_SOLICIT)
			continue;
		handle_tap_ns(n, is_up, &sll, &ip, ip.payload, ip.payload_len);
	}
	return 0;
}

/* ---- netlink callbacks ---- */

static void on_link_event(int ifindex, const char *ifname, bool link_up, void *userdata)
{
	(void)ifname;
	drcom_ndp_t *n = userdata;
	if ((int)ifindex == n->up_idx) {
		n->up_link = link_up;
		if (link_up) {
			struct in6_addr ll;
			if (drcom_netlink_get_linklocal(n->up_name, &ll) == 0) {
				n->up_ll = ll;
				n->have_up_ll = true;
			}
			if (n->enabled)
				send_rs_upstream(n);
		} else {
			n->upstream_alive = false;
		}
		return;
	}
	if ((int)ifindex == n->down_idx)
		n->down_link = link_up;
}

static void on_neigh_event(int ifindex,
						   const struct in6_addr *addr,
						   bool is_proxy,
						   int nud_state,
						   bool removed,
						   void *userdata)
{
	drcom_ndp_t *n = userdata;
	if (is_proxy || removed)
		return; /* our own entries / removals are handled by our TTLs */
	if (ifindex != n->down_idx)
		return;

	switch (nud_state) {
	case NUD_REACHABLE:
	case NUD_STALE:
	case NUD_DELAY:
	case NUD_PROBE:
	case NUD_PERMANENT:
	case NUD_NOARP:
		break;
	default:
		return; /* incomplete/failed entries say nothing about liveness */
	}

	if (addr_is_global(addr) && addr_in_prefixes(n, addr))
		addr_learn(n, addr);
}

/** Entry collector for the startup dump. */
static void on_dump_entry(int ifindex,
						  const struct in6_addr *addr,
						  bool is_proxy,
						  int nud_state,
						  bool removed,
						  void *userdata)
{
	(void)ifindex;
	(void)is_proxy;
	(void)nud_state;
	(void)removed;
	drcom_ndp_t *n = userdata;
	if (addr_is_global(addr) && addr_in_prefixes(n, addr))
		addr_learn(n, addr);
}

/* ---- tick ---- */

static int on_tick(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)usec;
	drcom_ndp_t *n = userdata;
	uint64_t now = now_ms();

	/* Upstream router expiry (grace of one tick window). */
	if (n->upstream_alive && n->upstream_lifetime > 0 &&
		now - n->last_ra_ms > (uint64_t)n->upstream_lifetime * 1000 + 5000) {
		n->upstream_alive = false;
		drcom_log_notice("ipv6 relay: upstream router lifetime expired");
		if (n->enabled)
			(void)send_invalidation_ra(n);
	}

	/* Periodic safety RA while the upstream is alive. */
	if (n->enabled && n->upstream_alive && now >= n->next_periodic_ra_ms) {
		(void)send_ra(n, true, NULL);
		uint64_t max_ms = (uint64_t)n->conf.ra_max_interval_sec * 1000;
		uint64_t min_ms = max_ms / 3;
		n->next_periodic_ra_ms = now + min_ms + rand_below(max_ms - min_ms + 1);
	}

	/* Refresh upstream state at 2/3 of the router lifetime. */
	if (n->enabled && n->upstream_alive && n->upstream_lifetime > 3 &&
		now - n->last_ra_ms > (uint64_t)n->upstream_lifetime * 2000 / 3)
		send_rs_upstream(n);

	/* Probe retransmissions. */
	for (int i = 0; i < ND_PROBE_SLOTS; i++) {
		struct ndp_probe *p = &n->probes[i];
		if (!p->active || now < p->deadline_ms)
			continue;
		if (p->tries < ND_PROBE_MAX_TRIES) {
			p->tries++;
			p->deadline_ms = now + ND_PROBE_RETRANS_MS;
			probe_send_ns(n, &p->target);
		} else {
			p->active = false;
			/* Drop pendings for a target that never answered. */
			for (int k = 0; k < ND_PENDING_SLOTS; k++) {
				if (n->pendings[k].active &&
					IN6_ARE_ADDR_EQUAL(&n->pendings[k].target, &p->target))
					n->pendings[k].active = false;
			}
		}
	}

	/* Address table GC: probe once at TTL expiry, remove if silent. */
	uint64_t ttl_ms = (uint64_t)n->conf.address_ttl_sec * 1000;
	for (size_t i = 0; i < n->addr_cap; i++) {
		struct ndp_addr_entry *e = &n->addrs[i];
		if (e->state != SLOT_USED)
			continue;
		if (now - e->last_seen_ms < ttl_ms)
			continue;
		if (e->refresh_deadline_ms == 0) {
			e->refresh_deadline_ms =
				now + (uint64_t)ND_PROBE_MAX_TRIES * ND_PROBE_RETRANS_MS + 500;
			probe_start(n, &e->addr, NULL);
		} else if (now >= e->refresh_deadline_ms) {
			addr_remove_entry(n, e);
		}
	}

	/* Re-arm the repeating timer. */
	uint64_t at;
	sd_event_now(n->event, CLOCK_MONOTONIC, &at);
	sd_event_source_set_time(s, at + ND_TICK_MS * UINT64_C(1000));
	return 0;
}

/* ---- socket setup ---- */

/** Classic-BPF program: cooked IPv6 + ICMPv6 type == NS only. */
static const struct sock_filter ns_filter_insns[] = {
	{BPF_LD | BPF_B | BPF_ABS, 0, 0, 6}, /* ip6_nxt */
	{BPF_JMP | BPF_JEQ | BPF_K, 0, 3, IPPROTO_ICMPV6},
	{BPF_LD | BPF_B | BPF_ABS, 0, 0, 40}, /* icmp6 type */
	{BPF_JMP | BPF_JEQ | BPF_K, 0, 1, DRCOM_ICMP6_NEIGHBOR_SOLICIT},
	{BPF_RET | BPF_K, 0, 0, 0xffffffff},
	{BPF_RET | BPF_K, 0, 0, 0},
};
static const struct sock_fprog ns_filter = {
	.len = (unsigned short)(sizeof(ns_filter_insns) / sizeof(ns_filter_insns[0])),
	.filter = (struct sock_filter *)ns_filter_insns,
};

static int open_icmp6_socket(const char *ifname,
							 int ifindex,
							 const uint8_t *pass_types,
							 unsigned n_types,
							 const struct in6_addr *join_groups,
							 unsigned n_groups)
{
	int fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);
	if (fd < 0)
		return -errno;

	if (setsockopt(
			fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1)) < 0)
		goto fail;
	int hops = 255;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops)) < 0)
		goto fail;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) < 0)
		goto fail;
	int zero = 0; /* we never want our own mcast back */
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &zero, sizeof(zero)) < 0)
		goto fail;

	struct icmp6_filter filt;
	ICMP6_FILTER_SETBLOCKALL(&filt);
	for (unsigned i = 0; i < n_types; i++)
		ICMP6_FILTER_SETPASS(pass_types[i], &filt);
	if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt)) < 0)
		goto fail;

	int on = 1;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) < 0)
		goto fail;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0)
		goto fail;

	for (unsigned i = 0; i < n_groups; i++) {
		struct ipv6_mreq mreq = {0};
		mreq.ipv6mr_multiaddr = join_groups[i];
		mreq.ipv6mr_interface = (unsigned)ifindex;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0)
			goto fail;
	}
	return fd;

fail: {
	int e = errno;
	close(fd);
	return -e;
}
}

static int open_tap_socket(int ifindex)
{
	int fd =
		socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_IPV6));
	if (fd < 0)
		return -errno;

	struct sockaddr_ll sll = {0};
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IPV6);
	sll.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0)
		goto fail;

	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &ns_filter, sizeof(ns_filter)) < 0)
		goto fail;

	struct packet_mreq mr = {0};
	mr.mr_ifindex = ifindex;
	mr.mr_type = PACKET_MR_ALLMULTI;
	if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0)
		goto fail;
	return fd;

fail: {
	int e = errno;
	close(fd);
	return -e;
}
}

/* ---- sysctl sanity check (warnings only; the sysctl.d snippet applies) ---- */

static void warn_missing_sysctls(const drcom_ndp_t *n)
{
	FILE *fp;
	unsigned v;

	fp = fopen("/proc/sys/net/ipv6/conf/all/forwarding", "r");
	if (fp) {
		v = 0;
		if (fscanf(fp, "%u", &v) == 1 && v == 0)
			drcom_log_warn("ipv6 relay: net.ipv6.conf.all.forwarding=0; "
						   "routing and kernel proxy answers are disabled");
		fclose(fp);
	}
	fp = fopen("/proc/sys/net/ipv6/conf/all/proxy_ndp", "r");
	if (fp) {
		v = 0;
		if (fscanf(fp, "%u", &v) == 1 && v == 0)
			drcom_log_warn("ipv6 relay: net.ipv6.conf.all.proxy_ndp=0; the kernel "
						   "will not answer proxied multicast NS (sysctl.d snippet)");
		fclose(fp);
	}
	(void)n;
}

/* ---- lifecycle ---- */

drcom_ndp_t *drcom_ndp_new(const drcom_appconf_t *conf, sd_event *event)
{
	if (!conf || !event)
		return NULL;

	drcom_ndp_t *n = calloc(1, sizeof(*n));
	if (!n)
		return NULL;
	n->conf = *conf;
	n->event = event;
	n->up_icmp_fd = n->down_icmp_fd = n->up_tap_fd = n->down_tap_fd = -1;
	n->up_idx = n->down_idx = -1;
	n->up_link = n->down_link = true; /* assume up; netlink corrects */

	const char *up =
		conf->ipv6_upstream_iface[0] ? conf->ipv6_upstream_iface : conf->interface;
	if (!up[0]) {
		char ifn[DRCOM_IFACE_MAX];
		uint8_t mac[6];
		if (drcom_detect_interface(ifn, sizeof(ifn), mac) < 0) {
			drcom_log_err("ipv6 relay: no upstream interface could be detected");
			free(n);
			return NULL;
		}
		snprintf(n->up_name, sizeof(n->up_name), "%s", ifn);
	} else {
		snprintf(n->up_name, sizeof(n->up_name), "%s", up);
	}
	/* Temporary until the engine manages the full list: relay on the
	 *  first configured downstream interface. */
	snprintf(n->down_name, sizeof(n->down_name), "%s", conf->ipv6_downstream_ifaces[0]);
	if (conf->n_ipv6_downstream_ifaces > 1)
		drcom_log_warn("ipv6 relay: %u downstream interfaces configured; "
					   "only '%s' is used for now",
					   conf->n_ipv6_downstream_ifaces,
					   n->down_name);

	unsigned up_idx = if_nametoindex(n->up_name);
	unsigned down_idx = if_nametoindex(n->down_name);
	if (up_idx == 0 || down_idx == 0) {
		drcom_log_err("ipv6 relay: interface '%s' or '%s' does not exist",
					  n->up_name,
					  n->down_name);
		free(n);
		return NULL;
	}
	n->up_idx = (int)up_idx;
	n->down_idx = (int)down_idx;

	if (drcom_get_mac(n->up_name, n->up_mac) < 0 ||
		drcom_get_mac(n->down_name, n->down_mac) < 0) {
		drcom_log_err(
			"ipv6 relay: cannot read MAC of '%s'/'%s'", n->up_name, n->down_name);
		free(n);
		return NULL;
	}
	if (drcom_netlink_get_linklocal(n->up_name, &n->up_ll) == 0)
		n->have_up_ll = true;
	if (drcom_netlink_get_linklocal(n->down_name, &n->down_ll) == 0)
		n->have_down_ll = true;

	size_t cap = 64;
	while (cap < (size_t)conf->max_addresses * 2)
		cap *= 2;
	n->addrs = calloc(cap, sizeof(*n->addrs));
	n->addr_cap = cap;
	if (!n->addrs) {
		free(n);
		return NULL;
	}

	drcom_log_info("ipv6 relay: upstream %s (idx %d), downstream %s (idx %d)",
				   n->up_name,
				   n->up_idx,
				   n->down_name,
				   n->down_idx);
	return n;
}

int drcom_ndp_start(drcom_ndp_t *n)
{
	if (!n || n->started)
		return n ? 0 : -EINVAL;

	static const uint8_t up_types[] = {DRCOM_ICMP6_ROUTER_ADVERT,
									   DRCOM_ICMP6_NEIGHBOR_ADVERT};
	static const uint8_t down_types[] = {DRCOM_ICMP6_ROUTER_SOLICIT,
										 DRCOM_ICMP6_ROUTER_ADVERT,
										 DRCOM_ICMP6_NEIGHBOR_ADVERT};
	static const struct in6_addr all_nodes = {
		.s6_addr = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
	static const struct in6_addr all_routers = {
		.s6_addr = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};

	n->up_icmp_fd = open_icmp6_socket(n->up_name,
									  n->up_idx,
									  up_types,
									  sizeof(up_types) / sizeof(up_types[0]),
									  &all_nodes,
									  1);
	if (n->up_icmp_fd < 0) {
		drcom_log_err("ipv6 relay: upstream ICMPv6 socket: %s", strerror(-n->up_icmp_fd));
		return n->up_icmp_fd;
	}
	const struct in6_addr down_groups[] = {all_nodes, all_routers};
	n->down_icmp_fd = open_icmp6_socket(n->down_name,
										n->down_idx,
										down_types,
										sizeof(down_types) / sizeof(down_types[0]),
										down_groups,
										2);
	if (n->down_icmp_fd < 0) {
		drcom_log_err("ipv6 relay: downstream ICMPv6 socket: %s",
					  strerror(-n->down_icmp_fd));
		goto fail;
	}
	n->up_tap_fd = open_tap_socket(n->up_idx);
	if (n->up_tap_fd < 0) {
		drcom_log_err("ipv6 relay: upstream AF_PACKET tap: %s", strerror(-n->up_tap_fd));
		goto fail;
	}
	n->down_tap_fd = open_tap_socket(n->down_idx);
	if (n->down_tap_fd < 0) {
		drcom_log_err("ipv6 relay: downstream AF_PACKET tap: %s",
					  strerror(-n->down_tap_fd));
		goto fail;
	}

	int r =
		sd_event_add_io(n->event, &n->up_icmp_src, n->up_icmp_fd, EPOLLIN, on_up_icmp, n);
	if (r < 0)
		goto fail;
	r = sd_event_add_io(
		n->event, &n->down_icmp_src, n->down_icmp_fd, EPOLLIN, on_down_icmp, n);
	if (r < 0)
		goto fail;
	r = sd_event_add_io(n->event, &n->up_tap_src, n->up_tap_fd, EPOLLIN, on_up_tap, n);
	if (r < 0)
		goto fail;
	r = sd_event_add_io(
		n->event, &n->down_tap_src, n->down_tap_fd, EPOLLIN, on_down_tap, n);
	if (r < 0)
		goto fail;

	r = drcom_netlink_new_full(
		&n->nlm, n->event, RTMGRP_LINK | RTMGRP_NEIGH, on_link_event, on_neigh_event, n);
	if (r < 0)
		goto fail;

	uint64_t at;
	sd_event_now(n->event, CLOCK_MONOTONIC, &at);
	r = sd_event_add_time(n->event,
						  &n->tick_src,
						  CLOCK_MONOTONIC,
						  at + ND_TICK_MS * UINT64_C(1000),
						  1,
						  on_tick,
						  n);
	if (r < 0)
		goto fail;

	warn_missing_sysctls(n);

	/* Re-learn hosts the kernel already knows on the downstream link. */
	(void)drcom_netlink_dump_neigh(n->down_idx, on_dump_entry, n);

	n->started = true;
	drcom_log_info("ipv6 relay: engine started (learning until authenticated)");
	return 0;

fail:
	drcom_ndp_stop(n);
	return -EIO;
}

int drcom_ndp_stop(drcom_ndp_t *n)
{
	if (!n)
		return 0;

	if (n->enabled && n->upstream_seen)
		(void)send_invalidation_ra(n);

	/* Remove every installed kernel proxy/route state. */
	for (size_t i = 0; i < n->addr_cap; i++) {
		if (n->addrs[i].state == SLOT_USED)
			addr_uninstall(n, &n->addrs[i]);
	}
	probes_clear(n);

	if (n->tick_src)
		sd_event_source_unref(n->tick_src);
	n->tick_src = NULL;
	if (n->jitter_src)
		sd_event_source_unref(n->jitter_src);
	n->jitter_src = NULL;
	if (n->nlm)
		drcom_netlink_free(n->nlm);
	n->nlm = NULL;
	if (n->up_icmp_src)
		sd_event_source_unref(n->up_icmp_src);
	n->up_icmp_src = NULL;
	if (n->down_icmp_src)
		sd_event_source_unref(n->down_icmp_src);
	n->down_icmp_src = NULL;
	if (n->up_tap_src)
		sd_event_source_unref(n->up_tap_src);
	n->up_tap_src = NULL;
	if (n->down_tap_src)
		sd_event_source_unref(n->down_tap_src);
	n->down_tap_src = NULL;

	if (n->up_icmp_fd >= 0)
		close(n->up_icmp_fd);
	if (n->down_icmp_fd >= 0)
		close(n->down_icmp_fd);
	if (n->up_tap_fd >= 0)
		close(n->up_tap_fd);
	if (n->down_tap_fd >= 0)
		close(n->down_tap_fd);
	n->up_icmp_fd = n->down_icmp_fd = n->up_tap_fd = n->down_tap_fd = -1;

	n->started = false;
	n->enabled = false;
	return 0;
}

void drcom_ndp_set_enabled(drcom_ndp_t *n, bool enabled)
{
	if (!n)
		return;

	if (enabled) {
		if (!n->started) {
			int r = drcom_ndp_start(n);
			if (r < 0)
				return;
		}
		if (n->enabled)
			return;
		n->enabled = true;
		drcom_log_info("ipv6 relay: enabled (authenticated)");

		/* Re-install kernel state for everything learned so far. */
		for (size_t i = 0; i < n->addr_cap; i++) {
			if (n->addrs[i].state == SLOT_USED && !n->addrs[i].installed)
				addr_install(n, &n->addrs[i]);
		}
		if (n->upstream_seen) {
			n->last_mcast_ra_ms = 0; /* bypass the rate limit once */
			schedule_ra(n, true, NULL);
		}
		send_rs_upstream(n);
		return;
	}

	if (!n->enabled)
		return;
	n->enabled = false;
	drcom_log_notice("ipv6 relay: disabled (withdrawing advertisements)");

	if (n->upstream_seen)
		(void)send_invalidation_ra(n);
	for (size_t i = 0; i < n->addr_cap; i++) {
		if (n->addrs[i].state == SLOT_USED)
			addr_uninstall(n, &n->addrs[i]);
	}
	probes_clear(n);
	n->upstream_alive = false;
}

bool drcom_ndp_started(const drcom_ndp_t *n)
{
	return n && n->started;
}

const char *drcom_ndp_status(const drcom_ndp_t *n)
{
	if (!n)
		return "relay off";
	unsigned hosts = (unsigned)n->addr_count;
	if (!n->upstream_seen)
		snprintf(
			(char *)n->status_buf, sizeof(n->status_buf), "relay idle (%u hosts)", hosts);
	else if (n->enabled)
		snprintf((char *)n->status_buf,
				 sizeof(n->status_buf),
				 "relay active (%u hosts)",
				 hosts);
	else
		snprintf((char *)n->status_buf,
				 sizeof(n->status_buf),
				 "relay standby (%u hosts)",
				 hosts);
	return n->status_buf;
}

void drcom_ndp_free(drcom_ndp_t *n)
{
	if (!n)
		return;
	drcom_ndp_stop(n);
	free(n->addrs);
	free(n);
}
