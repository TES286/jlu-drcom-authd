/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4.h
 * @brief IPv4 DHCP server engine: sockets, replies, /32 routes, proxy_arp.
 *
 * One engine serves every configured [Dhcp4] Interfaces entry from one
 * shared pool ([Dhcp4] Pool, see docs/dhcp4.md).  It is deliberately
 * NOT gated on the Drcom authentication state: it is a LAN-side service
 * and must keep the local network (printers, NAS, host-to-host) alive
 * through auth blips; upstream reachability is the authd state machine's
 * problem.  Allocation policy lives in dhcp4core; wire formats in
 * dhcp4pkt; this engine owns sockets, the sd_event wiring, the per-lease
 * /32 routes and proxy_arp on the serving interfaces.
 *
 * Sockets (two):
 *  - one UDP socket bound to 0.0.0.0:67 with IP_PKTINFO, so the kernel
 *    validates IP/UDP, demuxes broadcasts and tags each datagram with
 *    its arrival interface — the fastest possible receive path;
 *  - one cooked AF_PACKET socket for sending: we control the L2
 *    destination directly (chaddr or broadcast), so replies to
 *    not-yet-configured clients never stall in ARP INCOMPLETE.
 */
#ifndef DRCOM_DHCP4_H
#define DRCOM_DHCP4_H

#include "appconf.h"

#include <stdbool.h>

#include <systemd/sd-event.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct drcom_dhcp4 drcom_dhcp4_t;

/**
 * Allocate the engine: resolve every configured interface (ifindex,
 * MAC), require each to hold an address inside the pool (fail-fast),
 * construct the core with the reserved addresses and load the lease
 * file (sticky across restarts).
 *
 * @return NULL on OOM, an unresolvable interface or no in-pool address
 *         (reason in the journal).
 */
drcom_dhcp4_t *drcom_dhcp4_new(const drcom_appconf_t *conf, sd_event *event);

void drcom_dhcp4_free(drcom_dhcp4_t *d);

/**
 * Open the sockets, subscribe link notifications, enable proxy_arp on
 * every serving interface (idempotent; failures warn), write the
 * per-lease /32 routes for loaded active leases and arm the tick.
 *
 * @return 0 on success, negative errno on failure (e.g. -EPERM when the
 *         process lacks CAP_NET_BIND_SERVICE / CAP_NET_RAW / CAP_NET_ADMIN).
 */
int drcom_dhcp4_start(drcom_dhcp4_t *d);

/** Tear down: remove every installed /32 route, close sockets, save the
 *  lease file.  Safe to call on a stopped engine. */
int drcom_dhcp4_stop(drcom_dhcp4_t *d);

/** True when drcom_dhcp4_start() has been called successfully. */
bool drcom_dhcp4_started(const drcom_dhcp4_t *d);

/** One-line status for logs: interface count + active lease count. */
const char *drcom_dhcp4_status(const drcom_dhcp4_t *d);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_DHCP4_H */
