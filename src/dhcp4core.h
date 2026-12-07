/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4core.h
 * @brief DHCPv4 server core: shared pool, sticky leases, RFC 2131 table.
 *
 * Pure state, no sockets: the engine (dhcp4.c) feeds validated client
 * messages in and gets the RFC 2131 4.3 decision (OFFER/ACK/NAK/silent)
 * out.  All allocation policy lives here so it is unit-testable without
 * root — the same split that made icmp6.c testable while ndp.c is covered
 * by the netns e2e.
 *
 * The one shared pool serves every interface of the DHCP engine.  The
 * allocation strategy is sticky: the same client keeps getting the same
 * address across expiry, RELEASE and daemon restarts, unless that
 * address is actively leased to a different client ("same device, same
 * address, unless it cannot be achieved").
 */
#ifndef DRCOM_DHCP4CORE_H
#define DRCOM_DHCP4CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dhcp4pkt.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Pool prefix length bounds (see the design doc: /20../30). */
#define DRCOM_DHCP4_POOL_PLEN_MIN 20
#define DRCOM_DHCP4_POOL_PLEN_MAX 30
/** Quarantine after a DECLINE (RFC 2131 4.3.3): ~10 minutes. */
#define DRCOM_DHCP4_QUARANTINE_MS (10u * 60u * 1000u)
/** Cap on reserved (never-allocatable) pool addresses. */
#define DRCOM_DHCP4_RESERVED_MAX 16

/** Client identity: option 61 bytes, or the chaddr MAC when absent.
 *  Same bytes = same client. */
typedef struct {
	const uint8_t *id;
	size_t len; /**< 1..DRCOM_DHCP4_CLIENT_ID_MAX */
} drcom_dhcp4_client_t;

/** One client message, already pre-filtered by the engine. */
typedef struct {
	int msg_type;			/**< DRCOM_DHCP4_MSG_* from option 53 */
	uint32_t ciaddr;		/**< host order */
	uint32_t requested_ip;	/**< host order, 0 = absent */
	bool has_server_id;		/**< option 54 present */
	bool server_id_is_ours; /**< engine matched it against its addresses */
	const uint8_t *chaddr;	/**< 16 bytes, for lease bookkeeping */
} drcom_dhcp4_request_t;

/** What the engine should do with one client message. */
typedef enum {
	DRCOM_DHCP4_ACTION_SILENT = 0, /**< drop, no reply */
	DRCOM_DHCP4_ACTION_OFFER,	   /**< reply OFFER with result.addr */
	DRCOM_DHCP4_ACTION_ACK,		   /**< reply ACK with result.addr */
	DRCOM_DHCP4_ACTION_NAK,		   /**< reply NAK */
} drcom_dhcp4core_action_t;

typedef struct {
	drcom_dhcp4core_action_t action;
	uint32_t addr; /**< host order: yiaddr, or ciaddr for INFORM */
} drcom_dhcp4core_result_t;

/** Pool + policy configuration. */
typedef struct {
	uint32_t pool_addr;	 /**< host order, network address */
	uint8_t pool_plen;	 /**< DRCOM_DHCP4_POOL_PLEN_MIN..MAX */
	uint32_t lease_sec;	 /**< lease time offered/committed */
	unsigned max_leases; /**< active lease cap (>= 8) */
	/** Reserved host-order addresses (network and broadcast are
	 *  reserved automatically; add every serving interface's in-pool
	 *  address here). */
	uint32_t reserved[DRCOM_DHCP4_RESERVED_MAX];
	unsigned n_reserved;
} drcom_dhcp4core_conf_t;

typedef struct drcom_dhcp4core drcom_dhcp4core_t;

/**
 * Allocate the core.  The pool covers pool_addr/pool_plen; the network
 * address, the broadcast address and every reserved[] entry are excluded
 * from allocation.
 *
 * @return NULL on OOM or an invalid configuration.
 */
drcom_dhcp4core_t *drcom_dhcp4core_new(const drcom_dhcp4core_conf_t *conf);

void drcom_dhcp4core_free(drcom_dhcp4core_t *core);

/** True when @p addr (host order) falls inside the pool. */
bool drcom_dhcp4core_in_pool(const drcom_dhcp4core_t *core, uint32_t addr);

/**
 * The complete RFC 2131 4.3 server decision table for one message.
 *
 * - DISCOVER: OFFER the sticky preference (current lease, remembered
 *   lease, requested-ip when free, lowest free offset); no address is
 *   held for the offer — the first REQUEST wins.  Silent when the
 *   pool is exhausted and the client has nothing to renew.
 * - REQUEST (SELECTING, server-id present): silent when the client chose
 *   another server; otherwise commit the requested address (NAK when it
 *   is out of pool or actively leased to a different client).
 * - REQUEST (INIT-REBOOT): commit the requested address when it is the
 *   client's own or free; NAK when out of pool or taken.
 * - REQUEST (RENEWING/REBINDING, ciaddr): silent for clients without a
 *   matching active lease; NAK when ciaddr is not the leased address;
 *   otherwise extend (ACK).
 * - DECLINE: quarantine the address ~10 minutes, forget the client's
 *   address preference, stay silent.
 * - RELEASE: free the lease but remember the address for the client,
 *   stay silent.
 * - INFORM: ACK with ciaddr and no lease.
 */
drcom_dhcp4core_result_t drcom_dhcp4core_handle(drcom_dhcp4core_t *core,
												const drcom_dhcp4_client_t *client,
												const drcom_dhcp4_request_t *req,
												uint64_t now_ms);

/**
 * Expire active leases past their deadline; their offsets become free
 * but stay remembered for their clients.  Up to @p cap expired
 * addresses are written to @p expired (so the engine can drop their
 * /32 routes); @p expired may be NULL.
 *
 * @return the number of leases expired.
 */
unsigned drcom_dhcp4core_gc(drcom_dhcp4core_t *core,
							uint64_t now_ms,
							uint32_t *expired,
							size_t cap);

/** Number of active leases. */
unsigned drcom_dhcp4core_active_leases(const drcom_dhcp4core_t *core);

/**
 * Persist the lease table to @p path in the dnsmasq-compatible text
 * format (one "<epoch-expiry> <mac> <ip> <hostname> <clientid>" line
 * per lease, atomically via rename).  Active leases carry their wall
 * clock expiry; remembered leases carry expiry 1 so any loader treats
 * them as past.
 *
 * The core runs on wall clock milliseconds (what the lease file needs),
 * injected by the engine and by the tests.
 *
 * @param now_ms current wall clock milliseconds (injected for testing).
 * @return 0 on success, negative errno on failure.
 */
int drcom_dhcp4core_save(const drcom_dhcp4core_t *core,
						 const char *path,
						 uint64_t now_ms);

/**
 * Load a lease file written by drcom_dhcp4core_save() (or dnsmasq):
 * future expiries become active leases, past ones become remembered
 * (sticky) preferences.  Corrupt lines are skipped.  Addresses outside
 * the pool, and conflicts, are ignored.
 *
 * @param now_ms current wall clock milliseconds (injected for testing).
 * @return 0 on success (missing file is success), negative errno on I/O
 *         or allocation failure.
 */
int drcom_dhcp4core_load(drcom_dhcp4core_t *core, const char *path, uint64_t now_ms);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_DHCP4CORE_H */
