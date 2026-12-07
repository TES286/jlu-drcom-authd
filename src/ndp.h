/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file ndp.h
 * @brief Same-/64 IPv6 relay engine: RA relay + NDP proxy.
 *
 * The engine relays Router Advertisements received on the upstream (WAN)
 * interface by re-originating them on every configured downstream (LAN)
 * interface with our own link-local source and per-LAN SLLA, the PIO
 * L-bit cleared (downstream traffic routes via us) and the RFC 4389 proxy
 * bit set, so downstream hosts SLAAC addresses from the campus /64.
 * Neighbor Discovery for learned downstream addresses is repaired with a
 * kernel/hybrid split:
 *
 *  - learned address  ->  NTF_PROXY neighbor entry on the WAN (kernel
 *    answers upstream multicast NS, zero userspace cost) + /128 host route
 *    via the LAN the address was learned on (so the kernel resolves
 *    downstream hosts on the right segment);
 *  - unicast NUD probes for downstream globals are answered in userspace
 *    from an AF_PACKET tap (the kernel never sees those packets);
 *  - addresses are learned per (address, LAN) from DAD/NS/RS snooping on
 *    the LAN taps, from kernel RTM_NEWNEIGH notifications and an initial
 *    neighbor dump, and can be probed (NS toward the solicited-node
 *    multicast) on demand.
 *
 * Advertised state is gated on the drcom authentication state: the
 * caller (main.c) wires drcom_authd_set_status_cb() to
 * drcom_ndp_set_enabled().
 */
#ifndef DRCOM_NDP_H
#define DRCOM_NDP_H

#include "appconf.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

#include <systemd/sd-event.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct drcom_ndp drcom_ndp_t;

/**
 * Allocate the engine and resolve the upstream/downstream interfaces
 * (ifindex, MAC, link-local address).  The upstream interface falls back
 * to [Network] Interface when [IPv6Relay] UpstreamIface is unset; every
 * configured DownstreamIface entry is resolved into its own LAN slot.
 *
 * @return NULL on OOM or unresolvable interfaces (errno-style reason in
 *         the journal).
 */
drcom_ndp_t *drcom_ndp_new(const drcom_appconf_t *conf, sd_event *event);

void drcom_ndp_free(drcom_ndp_t *ndp);

/**
 * Open sockets (upstream raw ICMPv6 + AF_PACKET tap, one pair per LAN),
 * subscribe RTMGRP_LINK|RTMGRP_NEIGH notifications, dump the downstream
 * neighbor tables and arm the timers.  Nothing is advertised until
 * drcom_ndp_set_enabled(true).
 *
 * @return 0 on success, negative errno on failure (e.g. -EPERM when the
 *         process lacks CAP_NET_RAW/CAP_NET_ADMIN).
 */
int drcom_ndp_start(drcom_ndp_t *ndp);

/**
 * Withdraw and tear down: deprecate the advertised prefixes on every
 * LAN, remove every installed proxy neighbor entry and host route,
 * close all sockets.  Safe to call on a stopped engine.
 */
int drcom_ndp_stop(drcom_ndp_t *ndp);

/**
 * Gate the relay on the drcom authentication state.  Enabling starts
 * advertising (after refreshing upstream state with an RS); disabling
 * withdraws: one lifetime-0 RA on every LAN plus removal of all proxy
 * entries and host routes.  Idempotent.
 */
void drcom_ndp_set_enabled(drcom_ndp_t *ndp, bool enabled);

/** True when drcom_ndp_start() has been called successfully. */
bool drcom_ndp_started(const drcom_ndp_t *ndp);

/** One-line status for logs: upstream prefix state + learned host count. */
const char *drcom_ndp_status(const drcom_ndp_t *ndp);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_NDP_H */
