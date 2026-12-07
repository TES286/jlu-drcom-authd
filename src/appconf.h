/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file appconf.h
 * @brief Runtime configuration: parse /etc/jlu-drcom-authd/jlu-drcom-authd.conf
 *
 * The file uses an INI-like grammar compatible with systemd's
 * configuration file conventions: comments start with '#' or ';', sections
 * are written as '[name]', and entries are 'Key = Value'.
 */
#ifndef DRCOM_APPCONF_H
#define DRCOM_APPCONF_H

#include "protocol.h" /* for DRCOM_USERNAME_MAX / PASSWORD_MAX / HOSTNAME_MAX */

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DRCOM_HOST_MAX 64
#define DRCOM_IFACE_MAX 16
/** Max downstream (LAN) interfaces managed by one IPv6Relay engine. */
#define DRCOM_IPV6_MAX_DOWNSTREAM 8
/** Max ExtraPrefix entries advertised in addition to relayed PIOs. */
#define DRCOM_IPV6_MAX_EXTRA_PREFIXES 8
/** Max interfaces served by one [Dhcp4] engine (shared pool). */
#define DRCOM_DHCP4_MAX_IFACES 8
/** Max DNS servers in [Dhcp4] Dns. */
#define DRCOM_DHCP4_MAX_DNS 4

typedef enum {
        DRCOM_LOG_LEVEL_EMERG = 0,
        DRCOM_LOG_LEVEL_ALERT = 1,
        DRCOM_LOG_LEVEL_CRIT = 2,
        DRCOM_LOG_LEVEL_ERR = 3,
        DRCOM_LOG_LEVEL_WARN = 4,
        DRCOM_LOG_LEVEL_NOTICE = 5,
        DRCOM_LOG_LEVEL_INFO = 6,
        DRCOM_LOG_LEVEL_DEBUG = 7,
} drcom_log_level_t;

typedef struct {
        /* [Authentication] */
        char username[DRCOM_USERNAME_MAX];
        char password[DRCOM_PASSWORD_MAX];
        /** Optional password file path (read once at startup, mode 0600). */
        char password_file[256];

        /* [Network] */
        char server[DRCOM_HOST_MAX];     /* hostname or IP */
        uint16_t port;                                   /* default 61440 */
        char interface[DRCOM_IFACE_MAX]; /* optional, auto-detect if empty */
        uint8_t mac[6];                                  /* explicit override, all-zero = auto */
        char hostname[DRCOM_HOSTNAME_MAX];
        /** Optional: DNS server to query for resolving Server when the
         *  system resolver is unavailable (pre-authentication).  Empty
         *  string = use system getaddrinfo(3) only. */
        char dns_server[DRCOM_HOST_MAX];

        /* [Daemon] */
        unsigned keepalive_sec;           /* default 20 */
        unsigned recv_timeout_ms;         /* default 5000 */
        unsigned restart_backoff_sec; /* default 5 */
        unsigned max_keepalive_fails; /* default 5; 0 = never exit */
        int log_level;                            /* drcom_log_level_t */
        int foreground;                           /* 1 = do not call daemon(3) */

        /* [IPv6Relay] — same-/64 RA relay + NDP proxy; see docs/ipv6-relay.md */
        int ipv6_relay_enabled; /* default 0 */
        /** Upstream (WAN) interface; empty = Network.Interface. */
        char ipv6_upstream_iface[DRCOM_IFACE_MAX];
        /** Downstream (LAN) interfaces, 1..DRCOM_IPV6_MAX_DOWNSTREAM;
         *  comma-separated list in DownstreamIface.  Required when enabled. */
        char ipv6_downstream_ifaces[DRCOM_IPV6_MAX_DOWNSTREAM][DRCOM_IFACE_MAX];
        unsigned n_ipv6_downstream_ifaces;
        /** Extra prefixes (ExtraPrefix, repeatable) advertised in addition
         *  to relayed upstream PIOs; address + prefix length per entry. */
        struct in6_addr extra_prefixes[DRCOM_IPV6_MAX_EXTRA_PREFIXES];
        uint8_t extra_prefix_lens[DRCOM_IPV6_MAX_EXTRA_PREFIXES];
        unsigned n_extra_prefixes;
        /** Valid lifetime advertised for extra prefixes, 60..604800. */
        unsigned extra_prefix_valid_sec; /* default 86400 */
        /** Preferred lifetime advertised for extra prefixes, 60..valid. */
        unsigned extra_prefix_preferred_sec; /* default 14400 */
        /** MaxRtrAdvInterval for our downstream RAs, 4..1800 (RFC 4861 6.2.1). */
        unsigned ra_max_interval_sec; /* default 600 */
        /** Router lifetime advertised downstream; 0 = copy the upstream value
         *  (capped at 9000 s), else fixed override >= MaxRtrAdvInterval. */
        unsigned router_lifetime_sec; /* default 0 */
        /** Liveness TTL of learned downstream addresses, seconds. */
        unsigned address_ttl_sec; /* default 3600 */
        /** Cap on learned addresses (the kernel proxy/route state budget). */
        unsigned max_addresses; /* default 4096 */
        /** Relay the upstream MTU option. */
        int relay_mtu; /* default 1 */

        /* [Dhcp4] — IPv4 DHCP server (shared pool); see docs/dhcp4.md */
        int dhcp4_enabled; /* default 0 */
        /** Served interfaces, 1..DRCOM_DHCP4_MAX_IFACES (Interfaces list). */
        char dhcp4_ifaces[DRCOM_DHCP4_MAX_IFACES][DRCOM_IFACE_MAX];
        unsigned n_dhcp4_ifaces;
        /** Pool network address + prefix length (Pool, a.b.c.d/plen). */
        uint32_t dhcp4_pool_addr; /* host order */
        uint8_t dhcp4_pool_plen;
        int dhcp4_pool_set;
        /** Lease time offered, 60..2^31-1 (LeaseTimeSec). */
        unsigned dhcp4_lease_sec; /* default 43200 */
        /** Renewal (T1) / rebinding (T2) overrides; 0 = lease/2, 7*lease/8. */
        unsigned dhcp4_renewal_sec;
        unsigned dhcp4_rebinding_sec;
        /** Option 3 override; 0 = the receiving interface's address. */
        uint32_t dhcp4_router;
        int dhcp4_router_set;
        /** Option 6 addresses; empty defaults to [Network] DnsServer when
         *  it is an IPv4 literal. */
        uint32_t dhcp4_dns[DRCOM_DHCP4_MAX_DNS];
        unsigned n_dhcp4_dns;
        /** Option 15; empty = omitted. */
        char dhcp4_domain_name[64];
        /** Active lease cap; 0 = pool size (MaxLeases). */
        unsigned dhcp4_max_leases;
        /** Lease file path (LeaseFile). */
        char dhcp4_lease_file[256];
} drcom_appconf_t;

/** Reset to defaults. */
void drcom_appconf_defaults(drcom_appconf_t *c);

/**
 * Parse a config file.
 *
 * @param c      Config to populate (call drcom_appconf_defaults first).
 * @param path   File to parse.  Use "-" for stdin.
 * @param errbuf Optional error buffer (256 bytes).
 * @return 0 on success, negative errno-style code on failure.
 */
int drcom_appconf_load(drcom_appconf_t *c,
                                           const char *path,
                                           char *errbuf,
                                           size_t errbuf_sz);

/** Parse a single 'Key = Value' line in the context of the current section. */
int drcom_appconf_set(drcom_appconf_t *c,
                                          const char *section,
                                          const char *key,
                                          const char *value,
                                          char *errbuf,
                                          size_t errbuf_sz);

/** Resolve environment overrides on top of an existing config. */
void drcom_appconf_apply_env(drcom_appconf_t *c);

/** Resolve password from password_file if set.  Returns 0 on success. */
int drcom_appconf_resolve_password(drcom_appconf_t *c, char *errbuf, size_t errbuf_sz);

/**
 * Validate cross-field constraints that drcom_appconf_load() cannot check
 * while parsing individual lines.
 *
 * Checks performed:
 *   - Username must be set.
 *   - Password must be set (either inline or resolved from PasswordFile).
 *   - Server must be set and non-empty.
 *   - Port must be in 1..65535.
 *   - If Interface is set, the interface must exist and have a MAC.
 *   - If MAC is set, it must not be all-zero.
 *   - If neither Interface nor MAC is set, an auto-detectable interface
 *     must exist.
 *   - Hostname, if set, must be non-empty and fit the protocol field.
 *   - KeepAliveSec, RecvTimeoutMs, RestartBackoffSec must be > 0.
 *   - IPv6Relay (when enabled): every DownstreamIface entry must exist
 *     and have a MAC, and none may equal the upstream interface.
 *   - ExtraPrefix lifetime constraints: preferred <= valid.
 *   - Dhcp4 (when enabled): Interfaces must list existing interfaces,
 *     Pool must be a.b.c.d/plen with plen 20..30, T1 < T2 < lease when
 *     overridden, MaxLeases >= 8 or 0.
 *
 * @return 0 on success, negative errno-style code on failure (errbuf
 *         filled with a human-readable message).
 */
int drcom_appconf_validate(const drcom_appconf_t *c, char *errbuf, size_t errbuf_sz);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_APPCONF_H */
