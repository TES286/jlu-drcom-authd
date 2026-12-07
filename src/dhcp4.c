/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4.c
 * @brief IPv4 DHCP server engine: sockets, replies, /32 routes, proxy_arp.
 *
 * The receive path is one UDP socket (kernel-validated, IP_PKTINFO tags
 * the arrival interface).  The transmit path is a cooked AF_PACKET
 * socket: the reply's Ethernet destination is the client's chaddr (or
 * broadcast), which never waits on ARP for an address the client has
 * not configured yet.  Every ACK that commits a lease installs a /32
 * host route via the receiving interface; RELEASE, DECLINE and lease
 * expiry remove it — the exact IPv4 analogue of the IPv6 relay's /128
 * + NTF_PROXY design.  proxy_arp on the serving interfaces makes the
 * kernel answer cross-segment ARP for the shared subnet.
 *
 * Not gated on the Drcom auth state (a LAN service survives auth blips).
 */
#define _GNU_SOURCE 1
#include "dhcp4.h"
#include "log.h"
#include "netlink.h"
#include "util.h" /* drcom_get_mac() */

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dhcp4core.h"
#include "dhcp4pkt.h"

#define DHCP4_TICK_MS 1000
/** Re-resolve missing interface addresses every 10 s (netlink dump). */
#define DHCP4_ADDR_REFRESH_TICKS 10
#define DHCP4_MAX_PACKET 1500

struct dhcp4_iface {
	char name[IFNAMSIZ];
	int ifidx;
	uint8_t mac[6];
	uint32_t addr; /* in-pool address == server id on this segment */
	bool have_addr;
	bool link;
};

struct drcom_dhcp4 {
	drcom_appconf_t conf;
	sd_event *event;

	struct dhcp4_iface ifaces[DRCOM_DHCP4_MAX_IFACES];
	unsigned n_ifaces;

	int udp_fd; /* 0.0.0.0:67 receive, IP_PKTINFO */
	int tap_fd; /* cooked AF_PACKET send */
	sd_event_source *udp_src;
	drcom_netlink_t *nlm;
	sd_event_source *tick_src;

	drcom_dhcp4core_t *core;

	bool started;
	bool dirty; /* lease file needs a flush */
	bool saved_once;
	char status_buf[128];
};

/* ---- helpers ---- */

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts); /* wall clock: lease file format */
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static struct dhcp4_iface *iface_by_ifindex(drcom_dhcp4_t *d, int ifindex)
{
	for (unsigned i = 0; i < d->n_ifaces; i++) {
		if (d->ifaces[i].ifidx == ifindex)
			return &d->ifaces[i];
	}
	return NULL;
}

static uint32_t pool_size(const drcom_dhcp4_t *d)
{
	return UINT32_C(1) << (32 - d->conf.dhcp4_pool_plen);
}

static uint32_t pool_mask(const drcom_dhcp4_t *d)
{
	return (pool_size(d) == 0) ? 0 : ~(pool_size(d) - 1);
}

static bool addr_in_pool(const drcom_dhcp4_t *d, uint32_t addr)
{
	return (addr & pool_mask(d)) == (d->conf.dhcp4_pool_addr & pool_mask(d));
}

/** True when @p server_id matches one of our serving addresses. */
static bool server_id_is_ours(const drcom_dhcp4_t *d, uint32_t server_id)
{
	for (unsigned i = 0; i < d->n_ifaces; i++) {
		if (d->ifaces[i].have_addr && d->ifaces[i].addr == server_id)
			return true;
	}
	return false;
}

/* ---- lease file ---- */

static void flush_leases(drcom_dhcp4_t *d)
{
	int r = drcom_dhcp4core_save(d->core, d->conf.dhcp4_lease_file, now_ms());
	if (r < 0)
		drcom_log_warn("dhcp4: saving lease file failed: %s", strerror(-r));
	else
		d->dirty = false;
}

/* ---- transmit ---- */

/** Send a DHCP payload as an IP/UDP frame on @p ifn's link, with the
 *  L2 destination chosen per RFC 2131 4.1 table 3: broadcast when the
 *  client asked for it (or a NAK, whose recipient has no usable
 *  address), else unicast to its chaddr. */
static int send_reply(int tap_fd,
					  struct dhcp4_iface *ifn,
					  bool broadcast,
					  uint32_t dst_ip,
					  const uint8_t chaddr[16],
					  const uint8_t *dhcp,
					  size_t dhcp_len)
{
	uint8_t frame[DHCP4_MAX_PACKET];
	uint32_t src_ip = ifn->addr;
	uint32_t dst = broadcast ? 0xffffffffu : dst_ip;
	size_t len = drcom_dhcp4_build_ip(frame, sizeof(frame), src_ip, dst, dhcp, dhcp_len);
	if (!len)
		return -EMSGSIZE;

	struct sockaddr_ll sll = {0};
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IP);
	sll.sll_ifindex = ifn->ifidx;
	sll.sll_halen = 6;
	if (broadcast) {
		memset(sll.sll_addr, 0xff, 6);
	} else {
		memcpy(sll.sll_addr, chaddr, 6);
	}
	if (sendto(tap_fd, frame, len, MSG_DONTWAIT, (struct sockaddr *)&sll, sizeof(sll)) <
		0)
		return -errno;
	return 0;
}

/* ---- the request handler ---- */

static void
handle_msg(drcom_dhcp4_t *d, struct dhcp4_iface *ifn, const drcom_dhcp4_pkt_t *p)
{
	drcom_dhcp4_client_t cl;
	uint8_t id[DRCOM_DHCP4_CLIENT_ID_MAX];
	size_t id_len;

	if (p->has_client_id) {
		memcpy(id, p->client_id, p->client_id_len);
		id_len = p->client_id_len;
	} else {
		/* chaddr identity: the MAC only. */
		memcpy(id, p->chaddr, 6);
		id_len = 6;
	}
	cl.id = id;
	cl.len = id_len;

	drcom_dhcp4_request_t req = {
		.msg_type = p->msg_type,
		.ciaddr = p->ciaddr,
		.requested_ip = p->requested_ip,
		.has_server_id = p->server_id != 0,
		.server_id_is_ours = server_id_is_ours(d, p->server_id),
		.chaddr = p->chaddr,
	};

	drcom_dhcp4core_result_t res = drcom_dhcp4core_handle(d->core, &cl, &req, now_ms());

	if (res.action == DRCOM_DHCP4_ACTION_SILENT) {
		/* No reply — but RELEASE/DECLINE still drop their /32 route
		 *  (RELEASE: ciaddr; DECLINE: the requested address) and mark
		 *  the lease file dirty. */
		if (p->msg_type == DRCOM_DHCP4_MSG_RELEASE ||
			p->msg_type == DRCOM_DHCP4_MSG_DECLINE) {
			uint32_t gone =
				p->msg_type == DRCOM_DHCP4_MSG_RELEASE ? p->ciaddr : p->requested_ip;
			if (gone != 0 && drcom_netlink_route_host_v4(ifn->ifidx, gone, false) < 0)
				drcom_log_warn("dhcp4: removing /32 route failed");
			d->dirty = true;
		}
		return;
	}

	/* Build the reply. */
	drcom_dhcp4_reply_t r = {
		.msg_type = res.action == DRCOM_DHCP4_ACTION_OFFER ? DRCOM_DHCP4_MSG_OFFER
					: res.action == DRCOM_DHCP4_ACTION_ACK ? DRCOM_DHCP4_MSG_ACK
														   : DRCOM_DHCP4_MSG_NAK,
		.xid = p->xid,
		.flags = p->flags,
		.yiaddr = res.addr,
		.giaddr = p->giaddr,
		.chaddr = p->chaddr,
		.htype = p->htype,
		.hlen = p->hlen,
		.server_id = ifn->addr,
		.lease_sec = d->conf.dhcp4_lease_sec,
		.mask = pool_mask(d),
		.router = d->conf.dhcp4_router_set ? d->conf.dhcp4_router : ifn->addr,
		.n_dns = d->conf.n_dhcp4_dns,
		.dns = d->conf.dhcp4_dns,
		.domain_name = d->conf.dhcp4_domain_name[0] ? d->conf.dhcp4_domain_name : NULL,
		.broadcast = (d->conf.dhcp4_pool_addr & pool_mask(d)) | (pool_size(d) - 1),
		.renewal_sec = d->conf.dhcp4_renewal_sec,
		.rebinding_sec = d->conf.dhcp4_rebinding_sec,
		.prl = p->prl,
		.n_prl = p->n_prl,
		.max_msg_size = p->max_msg_size,
	};
	bool informing = p->msg_type == DRCOM_DHCP4_MSG_INFORM;
	r.has_lease = !informing && res.action != DRCOM_DHCP4_ACTION_NAK;
	r.has_mask = res.action != DRCOM_DHCP4_ACTION_NAK;
	r.has_router = r.has_lease || informing;
	r.has_broadcast = r.has_lease;
	if (informing) {
		/* Parameters only (RFC 2131 4.3.5): ciaddr already holds the
		 *  client's configured address; no yiaddr, no lease. */
		r.ciaddr = p->ciaddr;
		r.yiaddr = 0;
		r.has_lease = false;
		r.has_broadcast = false;
	}

	uint8_t out[DHCP4_MAX_PACKET];
	size_t len = drcom_dhcp4_build(out, sizeof(out), &r);
	if (!len) {
		drcom_log_warn("dhcp4: building reply failed");
		return;
	}

	/* RFC 2131 4.1 table 3: broadcast when the client asks for it or
	 *  when it has no usable address (NAK); RENEWING/REBINDING ACKs go
	 *  unicast to ciaddr; fresh OFFER/ACK unicast to chaddr. */
	bool nak = r.msg_type == DRCOM_DHCP4_MSG_NAK;
	bool broadcast = p->broadcast || nak;
	uint32_t dst_ip = p->ciaddr != 0 ? p->ciaddr : res.addr;

	int err = send_reply(d->tap_fd, ifn, broadcast, dst_ip, p->chaddr, out, len);
	if (err < 0) {
		drcom_log_warn("dhcp4: reply send failed: %s", strerror(-err));
		return;
	}

	/* Commit side effects: /32 route steering + lease file dirt. */
	if (res.action == DRCOM_DHCP4_ACTION_ACK && p->msg_type != DRCOM_DHCP4_MSG_INFORM) {
		if (drcom_netlink_route_host_v4(ifn->ifidx, res.addr, true) < 0)
			drcom_log_warn("dhcp4: installing /32 route failed");
		d->dirty = true;
	}

	static uint64_t last_log_ms;
	uint64_t now = now_ms();
	if (now - last_log_ms > 10000) {
		last_log_ms = now;
		struct in_addr la = {.s_addr = htonl(res.addr)};
		drcom_log_info("dhcp4: %s %s to a client on %s (%u active leases)",
					   res.action == DRCOM_DHCP4_ACTION_OFFER ? "offered" : "acked",
					   inet_ntoa(la),
					   ifn->name,
					   drcom_dhcp4core_active_leases(d->core));
	}
}

/* ---- UDP receive path ---- */

static int on_udp(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	drcom_dhcp4_t *d = userdata;

	for (;;) {
		uint8_t buf[DHCP4_MAX_PACKET];
		struct iovec iov = {buf, sizeof(buf)};
		struct sockaddr_in from = {0};
		char cbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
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
		if (len < (ssize_t)DRCOM_DHCP4_HEADER_SIZE)
			continue;

		int ifindex = 0;
		for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
			if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
				c->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
				const struct in_pktinfo *pi = (const void *)CMSG_DATA(c);
				ifindex = (int)pi->ipi_ifindex;
			}
		}
		if (ifindex == 0)
			continue; /* no arrival interface: not ours to answer */

		struct dhcp4_iface *ifn = iface_by_ifindex(d, ifindex);
		if (!ifn || !ifn->have_addr || !ifn->link)
			continue;

		drcom_dhcp4_pkt_t p;
		if (drcom_dhcp4_parse(buf, (size_t)len, &p) < 0) {
			drcom_log_debug("dhcp4: malformed request dropped");
			continue;
		}
		if (p.msg_type < 0)
			continue; /* plain BOOTP: out of scope */

		handle_msg(d, ifn, &p);
	}
	return 0;
}

/* ---- link state ---- */

static void on_link_event(int ifindex, const char *ifname, bool link_up, void *userdata)
{
	(void)ifname;
	drcom_dhcp4_t *d = userdata;
	struct dhcp4_iface *ifn = iface_by_ifindex(d, ifindex);
	if (ifn)
		ifn->link = link_up;
}

/* ---- interface address resolution ---- */

struct addr_fill_ctx {
	drcom_dhcp4_t *d;
};

static void addr_fill_cb(int ifindex, uint32_t addr, void *userdata)
{
	struct addr_fill_ctx *ctx = userdata;
	struct dhcp4_iface *ifn = iface_by_ifindex(ctx->d, ifindex);
	if (!ifn || ifn->have_addr)
		return;
	if (addr_in_pool(ctx->d, addr)) {
		ifn->addr = addr;
		ifn->have_addr = true;
	}
}

/** Resolve each serving interface's in-pool address via a netlink dump. */
static void resolve_iface_addrs(drcom_dhcp4_t *d, bool fail_fast)
{
	struct addr_fill_ctx ctx = {.d = d};
	(void)drcom_netlink_dump_addr4(addr_fill_cb, &ctx);

	for (unsigned i = 0; i < d->n_ifaces; i++) {
		if (!d->ifaces[i].have_addr) {
			if (fail_fast) {
				drcom_log_err("dhcp4: interface %s has no address inside the pool",
							  d->ifaces[i].name);
			} else {
				drcom_log_warn("dhcp4: interface %s lost its in-pool address; "
							   "re-resolving",
							   d->ifaces[i].name);
			}
		}
	}
}

/* ---- tick ---- */

static int on_tick(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)usec;
	drcom_dhcp4_t *d = userdata;
	uint64_t now = now_ms();

	/* Expire leases; drop the /32 routes of the expired ones. */
	uint32_t expired[64];
	unsigned n =
		drcom_dhcp4core_gc(d->core, now, expired, sizeof(expired) / sizeof(expired[0]));
	for (unsigned i = 0; i < n && i < sizeof(expired) / sizeof(expired[0]); i++) {
		/* DELROUTE matches on the destination; any serving interface
		 *  removes the host route. */
		if (drcom_netlink_route_host_v4(d->ifaces[0].ifidx, expired[i], false) < 0)
			drcom_log_warn("dhcp4: removing expired /32 route failed");
	}
	if (n > 0)
		d->dirty = true;

	/* Flush the lease file at most once per tick. */
	if (d->dirty)
		flush_leases(d);

	/* Re-resolve missing interface addresses now and then. */
	static unsigned ticks;
	if (++ticks % DHCP4_ADDR_REFRESH_TICKS == 0) {
		bool missing = false;
		for (unsigned i = 0; i < d->n_ifaces; i++)
			missing = missing || !d->ifaces[i].have_addr;
		if (missing)
			resolve_iface_addrs(d, false);
	}

	uint64_t at;
	sd_event_now(d->event, CLOCK_MONOTONIC, &at);
	sd_event_source_set_time(s, at + DHCP4_TICK_MS * UINT64_C(1000));
	return 0;
}

/* ---- proxy_arp ---- */

static void write_proxy_arp(const struct dhcp4_iface *ifn)
{
	char path[128];
	snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/proxy_arp", ifn->name);

	FILE *fp = fopen(path, "w");
	if (!fp) {
		drcom_log_warn("dhcp4: cannot enable proxy_arp on %s (%s); cross-segment "
					   "ARP will not be answered",
					   ifn->name,
					   strerror(errno));
		return;
	}
	fputs("1\n", fp);
	fclose(fp);
}

/* ---- lifecycle ---- */

drcom_dhcp4_t *drcom_dhcp4_new(const drcom_appconf_t *conf, sd_event *event)
{
	if (!conf || !event)
		return NULL;
	if (conf->n_dhcp4_ifaces == 0 || !conf->dhcp4_pool_set) {
		drcom_log_err("dhcp4: Interfaces and Pool are required");
		return NULL;
	}

	drcom_dhcp4_t *d = calloc(1, sizeof(*d));
	if (!d)
		return NULL;
	d->conf = *conf;
	d->event = event;
	d->udp_fd = d->tap_fd = -1;

	for (unsigned i = 0; i < conf->n_dhcp4_ifaces; i++) {
		struct dhcp4_iface *ifn = &d->ifaces[d->n_ifaces];
		memset(ifn, 0, sizeof(*ifn));
		snprintf(ifn->name, sizeof(ifn->name), "%s", conf->dhcp4_ifaces[i]);

		unsigned idx = if_nametoindex(ifn->name);
		if (idx == 0) {
			drcom_log_err("dhcp4: interface '%s' does not exist", ifn->name);
			free(d);
			return NULL;
		}
		ifn->ifidx = (int)idx;
		if (drcom_get_mac(ifn->name, ifn->mac) < 0) {
			drcom_log_err("dhcp4: cannot read MAC of '%s'", ifn->name);
			free(d);
			return NULL;
		}
		ifn->link = true;
		d->n_ifaces++;
	}

	/* Every serving interface needs an in-pool address (the server id
	 *  for that segment); resolve now so the constructor fails fast. */
	resolve_iface_addrs(d, true);
	for (unsigned i = 0; i < d->n_ifaces; i++) {
		if (!d->ifaces[i].have_addr) {
			free(d);
			return NULL;
		}
	}

	/* The core: shared pool, network/broadcast/our addresses reserved. */
	uint32_t size = pool_size(d);
	unsigned max_leases = d->conf.dhcp4_max_leases ? d->conf.dhcp4_max_leases : size - 2;
	drcom_dhcp4core_conf_t cc = {
		.pool_addr = d->conf.dhcp4_pool_addr & pool_mask(d),
		.pool_plen = d->conf.dhcp4_pool_plen,
		.lease_sec = d->conf.dhcp4_lease_sec,
		.max_leases = max_leases,
		.n_reserved = 0,
	};
	for (unsigned i = 0; i < d->n_ifaces && i < DRCOM_DHCP4_RESERVED_MAX; i++)
		cc.reserved[cc.n_reserved++] = d->ifaces[i].addr;

	d->core = drcom_dhcp4core_new(&cc);
	if (!d->core) {
		drcom_log_err("dhcp4: pool/policy configuration rejected by the core");
		free(d);
		return NULL;
	}

	/* Sticky across restarts. */
	if (drcom_dhcp4core_load(d->core, d->conf.dhcp4_lease_file, now_ms()) < 0)
		drcom_log_warn("dhcp4: loading lease file failed; starting clean");

	char addrbuf[INET_ADDRSTRLEN] = "?";
	struct in_addr a = {.s_addr = htonl(d->ifaces[0].addr)};
	inet_ntop(AF_INET, &a, addrbuf, sizeof(addrbuf));
	drcom_log_info("dhcp4: %u interface(s), pool %s/%u, %u active lease(s) loaded",
				   d->n_ifaces,
				   addrbuf,
				   d->conf.dhcp4_pool_plen,
				   drcom_dhcp4core_active_leases(d->core));
	return d;
}

int drcom_dhcp4_start(drcom_dhcp4_t *d)
{
	if (!d || d->started)
		return d ? 0 : -EINVAL;

	/* Receive: one UDP socket, arrival interface via IP_PKTINFO. */
	d->udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (d->udp_fd < 0)
		goto fail;
	int on = 1;
	if (setsockopt(d->udp_fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) < 0)
		goto fail;
	struct sockaddr_in bind_addr = {0};
	bind_addr.sin_family = AF_INET;
	bind_addr.sin_port = htons(DRCOM_DHCP4_SERVER_PORT);
	if (bind(d->udp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
		drcom_log_err("dhcp4: bind :67 failed: %s (CAP_NET_BIND_SERVICE?)",
					  strerror(errno));
		goto fail;
	}

	/* Transmit: one cooked AF_PACKET socket (L2 destination control). */
	d->tap_fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (d->tap_fd < 0)
		goto fail;

	int r = sd_event_add_io(d->event, &d->udp_src, d->udp_fd, EPOLLIN, on_udp, d);
	if (r < 0)
		goto fail;

	r = drcom_netlink_new_full(&d->nlm, d->event, RTMGRP_LINK, on_link_event, NULL, d);
	if (r < 0)
		goto fail;

	uint64_t at;
	sd_event_now(d->event, CLOCK_MONOTONIC, &at);
	r = sd_event_add_time(d->event,
						  &d->tick_src,
						  CLOCK_MONOTONIC,
						  at + DHCP4_TICK_MS * UINT64_C(1000),
						  1,
						  on_tick,
						  d);
	if (r < 0)
		goto fail;

	/* The shared-subnet-over-multiple-segments model needs the kernel
	 *  to answer cross-segment ARP on our behalf. */
	for (unsigned i = 0; i < d->n_ifaces; i++)
		write_proxy_arp(&d->ifaces[i]);

	d->started = true;
	drcom_log_info("dhcp4: engine started (%u interfaces, %u active leases)",
				   d->n_ifaces,
				   drcom_dhcp4core_active_leases(d->core));
	return 0;

fail: {
	int e = errno;
	drcom_dhcp4_stop(d);
	return e != 0 ? -e : -EIO;
}
}

int drcom_dhcp4_stop(drcom_dhcp4_t *d)
{
	if (!d)
		return 0;

	if (d->dirty)
		flush_leases(d);

	if (d->tick_src)
		sd_event_source_unref(d->tick_src);
	d->tick_src = NULL;
	if (d->nlm)
		drcom_netlink_free(d->nlm);
	d->nlm = NULL;
	if (d->udp_src)
		sd_event_source_unref(d->udp_src);
	d->udp_src = NULL;

	if (d->udp_fd >= 0)
		close(d->udp_fd);
	d->udp_fd = -1;
	if (d->tap_fd >= 0)
		close(d->tap_fd);
	d->tap_fd = -1;

	d->started = false;
	return 0;
}

bool drcom_dhcp4_started(const drcom_dhcp4_t *d)
{
	return d && d->started;
}

const char *drcom_dhcp4_status(const drcom_dhcp4_t *d)
{
	if (!d)
		return "dhcp4 off";
	snprintf((char *)d->status_buf,
			 sizeof(d->status_buf),
			 "dhcp4: %u active lease(s)",
			 d->core ? drcom_dhcp4core_active_leases(d->core) : 0);
	return d->status_buf;
}

void drcom_dhcp4_free(drcom_dhcp4_t *d)
{
	if (!d)
		return;
	drcom_dhcp4_stop(d);
	if (d->core)
		drcom_dhcp4core_free(d->core);
	free(d);
}
