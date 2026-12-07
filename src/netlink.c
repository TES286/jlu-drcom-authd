/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file netlink.c
 * @brief rtnetlink link state monitoring.
 *
 * The socket is opened as SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC on
 * NETLINK_ROUTE and bound to RTMGRP_LINK.  We then add it as an IO
 * source to the sd_event loop.  On EPOLLIN, we drain the socket in a
 * loop (NLMSG_DONE-aware) and dispatch each RTM_NEWLINK / RTM_DELLINK
 * message to the callback.
 *
 * The message parsing follows the rtnetlink(7) layout:
 *   [nlmsghdr][ifinfomsg][rtattr...][rtattr...]
 * We extract IFLA_IFNAME to get the interface name and check
 * ifi_flags & (IFF_UP | IFF_LOWER_UP) for the link-up state.
 */
#define _GNU_SOURCE 1
#include "appconf.h" /* for DRCOM_LOG_LEVEL_* used by log.h macros */
#include "log.h"
#include "netlink.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h> /* SIOCGIFFLAGS */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h> /* ioctl() */
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <systemd/sd-event.h>

/* if_nametoindex() is declared in <net/if.h>, which cannot be included
 * together with <linux/if.h> (conflicting IFF_* definitions). */
unsigned int if_nametoindex(const char *ifname);

struct drcom_netlink {
	int fd;
	sd_event_source *io_source;
	drcom_link_cb_t cb;
	drcom_neigh_cb_t neigh_cb;
	void *userdata;
};

static int parse_ifinfomsg(const struct nlmsghdr *nh,
						   int *out_ifindex,
						   char *out_ifname,
						   size_t ifname_cap,
						   unsigned *out_flags)
{
	if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
		return -EBADMSG;

	const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(nh);
	*out_ifindex = ifi->ifi_index;
	*out_flags = ifi->ifi_flags;

	/* Default ifname to empty; IFLA_IFNAME may override. */
	if (ifname_cap > 0)
		out_ifname[0] = 0;

	/* Walk rtattr list. */
	const struct rtattr *rta = (const struct rtattr *)RTM_RTA(ifi);
	size_t remaining = RTM_PAYLOAD(nh);
	for (; RTA_OK(rta, remaining); rta = RTA_NEXT(rta, remaining)) {
		if (rta->rta_type == IFLA_IFNAME) {
			size_t len = RTA_PAYLOAD(rta);
			if (len >= ifname_cap)
				len = ifname_cap - 1;
			memcpy(out_ifname, RTA_DATA(rta), len);
			out_ifname[len] = 0;
		}
	}
	return 0;
}

/** Parse an RTM_NEWNEIGH/RTM_DELNEIGH message into its fields. */
static int parse_ndmsg(const struct nlmsghdr *nh,
					   int *out_ifindex,
					   struct in6_addr *out_addr,
					   bool *out_is_proxy,
					   int *out_state)
{
	if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg)))
		return -EBADMSG;

	const struct ndmsg *nd = (const struct ndmsg *)NLMSG_DATA(nh);
	if (nd->ndm_family != AF_INET6)
		return -EPROTO; /* caller ignores non-IPv6 entries */

	*out_ifindex = nd->ndm_ifindex;
	*out_is_proxy = (nd->ndm_flags & NTF_PROXY) != 0;
	*out_state = nd->ndm_state;
	*out_addr = (struct in6_addr){0};

	const struct rtattr *rta = (const struct rtattr *)RTM_RTA(nd);
	size_t remaining = RTM_PAYLOAD(nh);
	for (; RTA_OK(rta, remaining); rta = RTA_NEXT(rta, remaining)) {
		if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) == sizeof(*out_addr))
			memcpy(out_addr, RTA_DATA(rta), sizeof(*out_addr));
	}
	return 0;
}

static int on_netlink_io(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	(void)s;
	(void)revents;
	drcom_netlink_t *nl = userdata;

	/* Drain the socket.  NETLINK sockets deliver each notification as
	 * a separate datagram, so a single recvfrom() returns one message
	 * (or a buffer-full if the kernel batches). */
	for (;;) {
		uint8_t buf[8192];
		ssize_t len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (len < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break; /* drained */
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (len == 0)
			break;

		/* Iterate over nlmsghdr entries in the buffer. */
		for (const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
			 NLMSG_OK(nh, (size_t)len);
			 nh = NLMSG_NEXT(nh, len)) {
			if (nh->nlmsg_type == NLMSG_DONE)
				return 0;
			if (nh->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
				if (err->error != 0)
					drcom_log_debug("netlink error: %s", strerror(-err->error));
				continue;
			}

			if (nh->nlmsg_type == RTM_NEWNEIGH || nh->nlmsg_type == RTM_DELNEIGH) {
				int ifindex;
				struct in6_addr addr;
				bool is_proxy;
				int state;
				if (parse_ndmsg(nh, &ifindex, &addr, &is_proxy, &state) == 0 &&
					nl->neigh_cb) {
					nl->neigh_cb(ifindex,
								 &addr,
								 is_proxy,
								 state,
								 nh->nlmsg_type == RTM_DELNEIGH,
								 nl->userdata);
				}
				continue;
			}

			if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
				continue;

			int ifindex;
			char ifname[IFNAMSIZ] = "";
			unsigned flags = 0;
			if (parse_ifinfomsg(nh, &ifindex, ifname, sizeof(ifname), &flags) < 0)
				continue;

			/* link_up = administratively up AND carrier present.
			 * In the netlink ifinfomsg, ifi_flags is 32-bit and
			 * IFF_LOWER_UP (1<<16) indicates L1 carrier.  For
			 * RTM_DELLINK the interface is gone, so always treat
			 * it as down. */
			bool link_up;
			if (nh->nlmsg_type == RTM_DELLINK)
				link_up = false;
			else
				link_up = (flags & (IFF_UP | IFF_LOWER_UP)) == (IFF_UP | IFF_LOWER_UP);

			if (nl->cb)
				nl->cb(ifindex, ifname, link_up, nl->userdata);
		}
	}
	return 0;
}

int drcom_netlink_new(drcom_netlink_t **out,
					  sd_event *event,
					  drcom_link_cb_t cb,
					  void *userdata)
{
	return drcom_netlink_new_full(out, event, RTMGRP_LINK, cb, NULL, userdata);
}

int drcom_netlink_new_full(drcom_netlink_t **out,
						   sd_event *event,
						   uint32_t groups,
						   drcom_link_cb_t cb,
						   drcom_neigh_cb_t neigh_cb,
						   void *userdata)
{
	if (!out || !event)
		return -EINVAL;

	drcom_netlink_t *nl = calloc(1, sizeof(*nl));
	if (!nl)
		return -ENOMEM;
	nl->fd = -1;
	nl->cb = cb;
	nl->neigh_cb = neigh_cb;
	nl->userdata = userdata;

	nl->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl->fd < 0) {
		int e = errno;
		free(nl);
		return -e;
	}

	struct sockaddr_nl sa = {0};
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = groups;
	if (bind(nl->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		int e = errno;
		close(nl->fd);
		free(nl);
		return -e;
	}

	int r = sd_event_add_io(event, &nl->io_source, nl->fd, EPOLLIN, on_netlink_io, nl);
	if (r < 0) {
		close(nl->fd);
		free(nl);
		return r;
	}

	*out = nl;
	return 0;
}

void drcom_netlink_free(drcom_netlink_t *nl)
{
	if (!nl)
		return;
	if (nl->io_source)
		sd_event_source_unref(nl->io_source);
	if (nl->fd >= 0)
		close(nl->fd);
	free(nl);
}

int drcom_netlink_query_link(const char *ifname)
{
	if (!ifname || !*ifname)
		return -EINVAL;

	/* Use SIOCGIFFLAGS via ioctl — simpler than a rtnetlink round-trip
	 * and sufficient for a one-shot query at startup. */
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	struct ifreq ifr = {0};
	ifr.ifr_addr.sa_family = AF_INET;
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	int rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
	int saved_errno = errno;
	close(fd);
	if (rc < 0)
		return -saved_errno;

	/* ifr_flags is a 16-bit short, so IFF_LOWER_UP (1<<16) is truncated
	 * away.  IFF_RUNNING (1<<6) indicates the interface is operational
	 * (RFC 2863 OPER_UP), which implies carrier.  Use it for the ioctl
	 * path; the netlink path (32-bit ifi_flags) uses IFF_LOWER_UP. */
	unsigned flags = (unsigned)(unsigned short)ifr.ifr_flags;
	bool link_up = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
	return link_up ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* IPv6 NDP-relay support. */

/** Monotonic sequence counter for one-shot netlink requests. */
static uint32_t nl_seq;

struct nl_req_buf {
	struct nlmsghdr nh;
	union {
		struct ndmsg nd;
		struct rtmsg rt;
		struct ifaddrmsg ifa;
	} u;
	uint8_t attrs[128];
};

/** Append an rtattr with @p data to the request buffer; returns 0 or -ENOBUFS. */
static int
req_append_attr(struct nl_req_buf *b, unsigned short type, const void *data, size_t len)
{
	size_t off = NLMSG_ALIGN(b->nh.nlmsg_len);
	size_t need = off + RTA_SPACE(len);
	if (need > sizeof(*b))
		return -ENOBUFS;

	struct rtattr *rta = (struct rtattr *)((uint8_t *)b + off);
	rta->rta_type = type;
	rta->rta_len = (unsigned short)RTA_LENGTH(len);
	memcpy(RTA_DATA(rta), data, len);
	b->nh.nlmsg_len = (uint32_t)need;
	return 0;
}

/** Open a blocking NETLINK_ROUTE socket for one-shot request/response. */
static int nl_request_socket(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0)
		return -errno;

	struct timeval tv = {.tv_sec = 0, .tv_usec = 250 * 1000};
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	struct sockaddr_nl sa = {0};
	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		int e = errno;
		close(fd);
		return -e;
	}
	return fd;
}

/**
 * Send a request and wait for the NLM_F_ERROR ack.  -ENOENT is tolerated
 * when @p tolerate_enoent (idempotent deletes) and returned as success.
 */
static int nl_talk(int fd, const struct nl_req_buf *b, bool tolerate_enoent)
{
	ssize_t n = send(fd, b, b->nh.nlmsg_len, 0);
	if (n < 0)
		return -errno;

	for (;;) {
		uint8_t rbuf[8192];
		n = recv(fd, rbuf, sizeof(rbuf), 0);
		if (n < 0)
			return -errno;

		const struct nlmsghdr *nh = (const struct nlmsghdr *)rbuf;
		if (!NLMSG_OK(nh, (size_t)n))
			return -EBADMSG;
		if (nh->nlmsg_type == NLMSG_ERROR) {
			const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
			if (err->error == 0)
				return 0;
			if (err->error == -ENOENT && tolerate_enoent)
				return 0;
			return err->error;
		}
		/* Non-ack replies (e.g. concurrent notifications) are skipped. */
	}
}

int drcom_netlink_neigh_proxy(int ifindex, const struct in6_addr *addr, bool add)
{
	if (ifindex <= 0 || !addr)
		return -EINVAL;

	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	b.nh.nlmsg_type = add ? RTM_NEWNEIGH : RTM_DELNEIGH;
	b.nh.nlmsg_flags =
		NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0);
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.nd.ndm_family = AF_INET6;
	b.u.nd.ndm_ifindex = ifindex;
	b.u.nd.ndm_state = NUD_PERMANENT;
	b.u.nd.ndm_flags = NTF_PROXY;

	int r = req_append_attr(&b, NDA_DST, addr, sizeof(*addr));
	if (r < 0)
		return r;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;
	r = nl_talk(fd, &b, !add);
	close(fd);
	return r;
}

int drcom_netlink_route_host(int ifindex, const struct in6_addr *addr, bool add)
{
	if (ifindex <= 0 || !addr)
		return -EINVAL;

	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	b.nh.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
	b.nh.nlmsg_flags =
		NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0);
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.rt.rtm_family = AF_INET6;
	b.u.rt.rtm_dst_len = 128;
	b.u.rt.rtm_table = RT_TABLE_MAIN;
	b.u.rt.rtm_protocol = RTPROT_STATIC;
	b.u.rt.rtm_scope = RT_SCOPE_UNIVERSE;
	b.u.rt.rtm_type = RTN_UNICAST;

	static const uint32_t metric = 1024;
	int r = req_append_attr(&b, RTA_DST, addr, sizeof(*addr));
	if (r == 0)
		r = req_append_attr(&b, RTA_OIF, &ifindex, sizeof(ifindex));
	if (r == 0)
		r = req_append_attr(&b, RTA_PRIORITY, &metric, sizeof(metric));
	if (r < 0)
		return r;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;
	r = nl_talk(fd, &b, !add);
	close(fd);
	return r;
}

int drcom_netlink_dump_neigh(int ifindex, drcom_neigh_cb_t cb, void *userdata)
{
	if (!cb)
		return -EINVAL;

	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	b.nh.nlmsg_type = RTM_GETNEIGH;
	b.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.nd.ndm_family = AF_INET6;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;

	int rc = 0;
	if (send(fd, &b, b.nh.nlmsg_len, 0) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}

	for (;;) {
		uint8_t buf[8192];
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0) {
			rc = -errno;
			break;
		}

		bool done = false;
		for (const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
			 NLMSG_OK(nh, (size_t)n);
			 nh = NLMSG_NEXT(nh, n)) {
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				break;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
				rc = err->error != 0 ? err->error : -EIO;
				done = true;
				break;
			}
			if (nh->nlmsg_type != RTM_NEWNEIGH)
				continue;

			int idx;
			struct in6_addr addr;
			bool is_proxy;
			int state;
			if (parse_ndmsg(nh, &idx, &addr, &is_proxy, &state) != 0)
				continue; /* non-IPv6 entry */
			if (ifindex && idx != ifindex)
				continue;
			cb(idx, &addr, is_proxy, state, false, userdata);
		}
		if (done || rc)
			break;
	}
	close(fd);
	return rc;
}

int drcom_netlink_get_linklocal(const char *ifname, struct in6_addr *out)
{
	if (!ifname || !*ifname || !out)
		return -EINVAL;

	unsigned idx = if_nametoindex(ifname);
	if (idx == 0)
		return -ENODEV;

	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	b.nh.nlmsg_type = RTM_GETADDR;
	b.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.ifa.ifa_family = AF_INET6;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;

	int rc = -ENOENT;
	if (send(fd, &b, b.nh.nlmsg_len, 0) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}

	for (;;) {
		uint8_t buf[8192];
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break; /* dump finished without NLMSG_DONE seen */
			rc = -errno;
			break;
		}

		bool done = false;
		bool found = false;
		for (const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
			 NLMSG_OK(nh, (size_t)n);
			 nh = NLMSG_NEXT(nh, n)) {
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				break;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
				rc = err->error != 0 ? err->error : -EIO;
				done = true;
				break;
			}
			if (nh->nlmsg_type != RTM_NEWADDR)
				continue;

			const struct ifaddrmsg *ifa = (const struct ifaddrmsg *)NLMSG_DATA(nh);
			if (ifa->ifa_family != AF_INET6 || ifa->ifa_index != idx)
				continue;

			/* IPv6 dumps carry the address in IFA_ADDRESS (IFA_LOCAL
			 * appears for IPv4 / point-to-point links), so accept
			 * either, preferring IFA_LOCAL. */
			struct in6_addr local = {0}, address = {0};
			bool have_local = false, have_address = false;
			const struct rtattr *rta = (const struct rtattr *)IFA_RTA(ifa);
			size_t remaining = IFA_PAYLOAD(nh);
			for (; RTA_OK(rta, remaining); rta = RTA_NEXT(rta, remaining)) {
				if (RTA_PAYLOAD(rta) != sizeof(local))
					continue;
				if (rta->rta_type == IFA_LOCAL) {
					memcpy(&local, RTA_DATA(rta), sizeof(local));
					have_local = true;
				} else if (rta->rta_type == IFA_ADDRESS) {
					memcpy(&address, RTA_DATA(rta), sizeof(address));
					have_address = true;
				}
			}
			struct in6_addr candidate = have_local ? local : address;
			if ((have_local || have_address) && IN6_IS_ADDR_LINKLOCAL(&candidate)) {
				memcpy(out, &candidate, sizeof(candidate));
				rc = 0;
				found = true;
			}
			if (found)
				break;
		}
		if (done || found || rc != -ENOENT)
			break;
	}
	close(fd);
	return rc;
}

int drcom_netlink_route_host_v4(int ifindex, uint32_t addr, bool add)
{
	if (ifindex <= 0)
		return -EINVAL;

	uint32_t dst = htonl(addr);
	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	b.nh.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
	b.nh.nlmsg_flags =
		NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0);
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.rt.rtm_family = AF_INET;
	b.u.rt.rtm_dst_len = 32;
	b.u.rt.rtm_table = RT_TABLE_MAIN;
	b.u.rt.rtm_protocol = RTPROT_STATIC;
	b.u.rt.rtm_scope = RT_SCOPE_UNIVERSE;
	b.u.rt.rtm_type = RTN_UNICAST;

	static const uint32_t metric = 1024;
	int r = req_append_attr(&b, RTA_DST, &dst, sizeof(dst));
	if (r == 0)
		r = req_append_attr(&b, RTA_OIF, &ifindex, sizeof(ifindex));
	if (r == 0)
		r = req_append_attr(&b, RTA_PRIORITY, &metric, sizeof(metric));
	if (r < 0)
		return r;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;
	r = nl_talk(fd, &b, !add);
	close(fd);
	return r;
}

int drcom_netlink_dump_addr4(drcom_ipv4_addr_cb_t cb, void *userdata)
{
	if (!cb)
		return -EINVAL;

	struct nl_req_buf b = {0};
	b.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	b.nh.nlmsg_type = RTM_GETADDR;
	b.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	b.nh.nlmsg_seq = ++nl_seq;
	b.u.ifa.ifa_family = AF_INET;

	int fd = nl_request_socket();
	if (fd < 0)
		return fd;

	int rc = 0;
	if (send(fd, &b, b.nh.nlmsg_len, 0) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}

	for (;;) {
		uint8_t buf[8192];
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break; /* dump finished without NLMSG_DONE seen */
			rc = -errno;
			break;
		}

		bool done = false;
		for (const struct nlmsghdr *nh = (const struct nlmsghdr *)buf;
			 NLMSG_OK(nh, (size_t)n);
			 nh = NLMSG_NEXT(nh, n)) {
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				break;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
				rc = err->error != 0 ? err->error : -EIO;
				done = true;
				break;
			}
			if (nh->nlmsg_type != RTM_NEWADDR)
				continue;

			const struct ifaddrmsg *ifa = (const struct ifaddrmsg *)NLMSG_DATA(nh);
			if (ifa->ifa_family != AF_INET)
				continue;

			/* IPv4 carries the local address in IFA_LOCAL. */
			const struct rtattr *rta = (const struct rtattr *)IFA_RTA(ifa);
			size_t remaining = IFA_PAYLOAD(nh);
			for (; RTA_OK(rta, remaining); rta = RTA_NEXT(rta, remaining)) {
				if (rta->rta_type != IFA_LOCAL || RTA_PAYLOAD(rta) != sizeof(uint32_t))
					continue;
				uint32_t be;
				memcpy(&be, RTA_DATA(rta), sizeof(be));
				cb((int)ifa->ifa_index, ntohl(be), userdata);
			}
		}
		if (done)
			break;
	}
	close(fd);
	return rc;
}
