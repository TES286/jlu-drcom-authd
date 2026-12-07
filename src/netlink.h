/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file netlink.h
 * @brief Monitor network interface up/down state via rtnetlink.
 *
 * Opens an AF_NETLINK / NETLINK_ROUTE socket subscribed to RTMGRP_LINK
 * and wires it into an sd_event loop.  When the kernel sends
 * RTM_NEWLINK/RTM_DELLINK notifications (interface create/destroy or
 * flag changes such as IFF_UP / IFF_LOWER_UP toggling), the registered
 * callback is invoked with the interface index, name, and new link-up
 * state.
 *
 * This lets the authd state machine react to link state changes in
 * ~1 ms instead of waiting for a keepalive timeout (up to 20 s).
 *
 * Kernel ABI reference:
 *   https://www.kernel.org/doc/html/latest/userspace-api/netlink/index.html
 *   https://man7.org/linux/man-pages/man7/rtnetlink.7.html
 */
#ifndef DRCOM_NETLINK_H
#define DRCOM_NETLINK_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

#include <systemd/sd-event.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct drcom_netlink drcom_netlink_t;

/**
 * Callback invoked on every link state change.
 *
 * @param ifindex  Kernel interface index (1-based; matches if_nametoindex).
 * @param ifname   Interface name (e.g. "eth0").  May be empty for
 *                 RTM_DELLINK of an already-removed interface.
 * @param link_up  True if the interface is administratively up AND has
 *                 carrier (IFF_UP | IFF_LOWER_UP).  False otherwise.
 * @param userdata Caller-supplied opaque pointer.
 */
typedef void (*drcom_link_cb_t)(int ifindex,
								const char *ifname,
								bool link_up,
								void *userdata);

/**
 * Open a netlink route socket, subscribe to link notifications, and
 * register it with @p event.
 *
 * @param nl       Output handle (caller-owned, free with drcom_netlink_free).
 * @param event    sd_event loop to attach to.
 * @param cb       Callback for link state changes.
 * @param userdata Opaque pointer passed to @p cb.
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_new(drcom_netlink_t **nl,
					  sd_event *event,
					  drcom_link_cb_t cb,
					  void *userdata);

void drcom_netlink_free(drcom_netlink_t *nl);

/**
 * Query the current link-up state of @p ifname (IFF_UP | IFF_LOWER_UP).
 *
 * @param ifname  Interface name (e.g. "eth0").
 * @return 1 if link is up, 0 if down, negative errno on error.
 */
int drcom_netlink_query_link(const char *ifname);

/* ------------------------------------------------------------------ */
/* IPv6 NDP-relay support: proxy neighbor entries, /128 host routes,
 * neighbor notifications and dumps.  Used by the IPv6Relay engine. */

/**
 * Callback invoked on every IPv6 neighbor-table change notification.
 *
 * @param ifindex  Interface the entry belongs to.
 * @param addr     Neighbor address (valid while the callback runs).
 * @param is_proxy True when the entry carries NTF_PROXY (installed by us).
 * @param nud_state Raw ndm_state (NUD_REACHABLE, NUD_STALE, ...).
 * @param removed  True for RTM_DELNEIGH, false for RTM_NEWNEIGH.
 * @param userdata Caller-supplied opaque pointer.
 */
typedef void (*drcom_neigh_cb_t)(int ifindex,
								 const struct in6_addr *addr,
								 bool is_proxy,
								 int nud_state,
								 bool removed,
								 void *userdata);

/**
 * Open a netlink route socket subscribed to @p groups and register it
 * with @p event.  Extends drcom_netlink_new() with neighbor-table
 * notifications: pass RTMGRP_LINK | RTMGRP_NEIGH (rtnetlink groups)
 * to receive both.
 *
 * @param nl        Output handle (free with drcom_netlink_free).
 * @param event     sd_event loop to attach to.
 * @param groups    Notification groups to bind (e.g. RTMGRP_LINK|RTMGRP_NEIGH).
 * @param link_cb   Optional link state change callback.
 * @param neigh_cb  Optional neighbor change callback.
 * @param userdata  Opaque pointer passed to the callbacks.
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_new_full(drcom_netlink_t **nl,
						   sd_event *event,
						   uint32_t groups,
						   drcom_link_cb_t link_cb,
						   drcom_neigh_cb_t neigh_cb,
						   void *userdata);

/**
 * Install or remove a proxy neighbor entry (NTF_PROXY) for @p addr on
 * @p ifindex, the `ip -6 neigh replace proxy <addr> dev <if>`
 * equivalent.  Requires CAP_NET_ADMIN.  Idempotent: adding twice replaces,
 * removing a missing entry succeeds.
 *
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_neigh_proxy(int ifindex, const struct in6_addr *addr, bool add);

/**
 * Install or remove a /128 host route for @p addr via @p ifindex
 * (main table, static protocol, metric 1024).  Requires CAP_NET_ADMIN.
 * Idempotent like drcom_netlink_neigh_proxy().
 *
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_route_host(int ifindex, const struct in6_addr *addr, bool add);

/**
 * One-shot dump (RTM_GETNEIGH, family AF_INET6) of the current neighbor
 * table, invoking @p cb once per entry.  Entries flagged NTF_PROXY are
 * included and reported via @p is_proxy.  May be called without root.
 *
 * @param ifindex Restrict to one interface, 0 for all.
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_dump_neigh(int ifindex, drcom_neigh_cb_t cb, void *userdata);

/**
 * Fetch the first link-local (fe80::/10) address of @p ifname via
 * RTM_GETADDR.  Works inside network namespaces.
 *
 * @return 0 on success (address written to @p out), -ENOENT when the
 *         interface has no link-local address yet, negative errno on error.
 */
int drcom_netlink_get_linklocal(const char *ifname, struct in6_addr *out);

/* ------------------------------------------------------------------ */
/* DHCPv4 server support: IPv4 /32 host routes and an address dump.
 * Used by the [Dhcp4] engine. */

/**
 * Install or remove an IPv4 /32 host route for @p addr via @p ifindex
 * (main table, static protocol, metric 1024) — the IPv4 analogue of
 * drcom_netlink_route_host().  Requires CAP_NET_ADMIN.  Idempotent.
 *
 * @param addr Host-order IPv4 address.
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_route_host_v4(int ifindex, uint32_t addr, bool add);

/**
 * Callback invoked once per IPv4 address from the interface dump.
 *
 * @param ifindex Interface the address belongs to.
 * @param addr    Host-order IPv4 address.
 * @param userdata Caller-supplied opaque pointer.
 */
typedef void (*drcom_ipv4_addr_cb_t)(int ifindex, uint32_t addr, void *userdata);

/**
 * One-shot dump (RTM_GETADDR, family AF_INET) of all IPv4 interface
 * addresses, invoking @p cb once per address (all interfaces, so a
 * caller can build its own view).  May be called without root.
 *
 * @return 0 on success, negative errno on failure.
 */
int drcom_netlink_dump_addr4(drcom_ipv4_addr_cb_t cb, void *userdata);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_NETLINK_H */
