/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file icmp6.h
 * @brief ICMPv6 Neighbor Discovery wire formats, parser and builders.
 *
 * Everything in this module operates on plain byte buffers so it can be
 * unit-tested without sockets.  The ICMPv6 checksum is intentionally not
 * computed here: the kernel always calculates and verifies it for
 * IPPROTO_ICMPV6 raw sockets (RFC 3542 section 3.1), which is the only
 * socket type this daemon uses to send ND traffic.
 *
 * All multi-byte wire fields are kept in network byte order inside the
 * on-wire structs; host-order copies live in the parsed structures.
 */
#ifndef DRCOM_ICMP6_H
#define DRCOM_ICMP6_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ICMPv6 types used by Neighbor Discovery (RFC 4861 section 4). */
#define DRCOM_ICMP6_ROUTER_SOLICIT 133
#define DRCOM_ICMP6_ROUTER_ADVERT 134
#define DRCOM_ICMP6_NEIGHBOR_SOLICIT 135
#define DRCOM_ICMP6_NEIGHBOR_ADVERT 136

/* ND messages must be received with hop limit 255 (RFC 4861 6.1.1). */
#define DRCOM_ND_HOPLIMIT 255

/* Router Advertisement flags byte (RFC 4861 4.2, RFC 4389 4.1.3.3). */
#define DRCOM_ND_RA_FLAG_MANAGED 0x80u
#define DRCOM_ND_RA_FLAG_OTHER 0x40u
#define DRCOM_ND_RA_FLAG_HOME_AGENT 0x20u
#define DRCOM_ND_RA_FLAG_PREF_MASK 0x18u
/** RFC 4389 "Proxy" bit — set by proxies on relayed advertisements. */
#define DRCOM_ND_RA_FLAG_PROXY 0x04u

/* Neighbor Advertisement flags (RFC 4861 4.4). */
#define DRCOM_ND_NA_FLAG_ROUTER 0x80u
#define DRCOM_ND_NA_FLAG_SOLICITED 0x40u
#define DRCOM_ND_NA_FLAG_OVERRIDE 0x20u

/* ND options (RFC 4861 4.6). */
#define DRCOM_ND_OPT_SLLA 1
#define DRCOM_ND_OPT_TLLA 2
#define DRCOM_ND_OPT_PI 3
#define DRCOM_ND_OPT_MTU 5
#define DRCOM_ND_OPT_RDNSS 25
#define DRCOM_ND_OPT_DNSSL 31

/* Prefix Information Option flags (RFC 4861 4.6.2). */
#define DRCOM_ND_OPT_PI_FLAG_ONLINK 0x80u
#define DRCOM_ND_OPT_PI_FLAG_AUTO 0x40u

/* Fixed on-wire sizes, asserted in icmp6.c. */
#define DRCOM_ND_RS_SIZE 8
#define DRCOM_ND_RA_SIZE 16
#define DRCOM_ND_NS_SIZE 24
#define DRCOM_ND_NA_SIZE 24
#define DRCOM_ND_OPT_LLADDR_SIZE 8
#define DRCOM_ND_OPT_PI_SIZE 32
#define DRCOM_ND_OPT_MTU_SIZE 8

/** Maximum Prefix Information Options digested from a single RA. */
#define DRCOM_ICMP6_MAX_PREFIXES 8

/* ------------------------------------------------------------------ */
/* On-wire structs.  Packed; scalar fields in network byte order. */

/** Router Solicitation (RFC 4861 4.1). */
struct drcom_nd_rs {
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint32_t reserved;
} __attribute__((packed));

/** Router Advertisement (RFC 4861 4.2). */
struct drcom_nd_ra {
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint8_t cur_hop_limit;
	uint8_t flags;
	uint16_t router_lifetime;
	uint32_t reachable_time;
	uint32_t retrans_timer;
} __attribute__((packed));

/** Neighbor Solicitation (RFC 4861 4.3). */
struct drcom_nd_ns {
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint32_t reserved;
	struct in6_addr target;
} __attribute__((packed));

/** Neighbor Advertisement (RFC 4861 4.4). */
struct drcom_nd_na {
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint8_t flags;
	uint8_t reserved[3];
	struct in6_addr target;
} __attribute__((packed));

/** Generic ND option header (RFC 4861 4.6). */
struct drcom_nd_opt_hdr {
	uint8_t type;
	/** Length in units of 8 octets, 0 is invalid. */
	uint8_t len;
} __attribute__((packed));

/** Source/Target Link-Layer Address option (RFC 4861 4.6.1). */
struct drcom_nd_opt_lladdr {
	uint8_t type;
	uint8_t len;
	uint8_t addr[6];
} __attribute__((packed));

/** Prefix Information Option (RFC 4861 4.6.2). */
struct drcom_nd_opt_pi {
	uint8_t type;
	uint8_t len;
	uint8_t prefix_len;
	uint8_t flags;
	uint32_t valid_lifetime;
	uint32_t preferred_lifetime;
	uint32_t reserved;
	struct in6_addr prefix;
} __attribute__((packed));

/** MTU option (RFC 4861 4.6.4). */
struct drcom_nd_opt_mtu {
	uint8_t type;
	uint8_t len;
	uint16_t reserved;
	uint32_t mtu;
} __attribute__((packed));

/* ------------------------------------------------------------------ */
/* Parsed (host-order) representations. */

/**
 * Parsed Router Advertisement.  Only the fields this daemon relays are
 * captured; options we do not re-advertise (RDNSS/DNSSL per policy) are
 * validated for length but otherwise skipped.
 */
typedef struct {
	uint8_t cur_hop_limit;
	uint8_t flags;			  /**< DRCOM_ND_RA_FLAG_* */
	uint16_t router_lifetime; /**< seconds, host order */
	uint32_t reachable_time;  /**< milliseconds, host order */
	uint32_t retrans_timer;	  /**< milliseconds, host order */
	bool has_mtu;
	uint32_t mtu;
	unsigned n_prefixes;
	struct {
		struct in6_addr prefix;
		uint8_t prefix_len;
		uint8_t flags;				 /**< DRCOM_ND_OPT_PI_FLAG_* */
		uint32_t valid_lifetime;	 /**< seconds, host order */
		uint32_t preferred_lifetime; /**< seconds, host order */
	} prefixes[DRCOM_ICMP6_MAX_PREFIXES];
	/** True when the RA carried more than DRCOM_ICMP6_MAX_PREFIXES PIOs. */
	bool prefixes_overflow;
} drcom_icmp6_ra_info_t;

/** A parsed IPv6 datagram header plus a pointer to its payload. */
typedef struct {
	uint8_t hop_limit;
	uint8_t next_header;
	struct in6_addr src;
	struct in6_addr dst;
	/** Payload after the fixed 40-byte header (never owned). */
	const uint8_t *payload;
	size_t payload_len;
} drcom_ipv6_pkt_t;

/* ------------------------------------------------------------------ */
/* Parsers.  All return 0 on success, negative errno on malformed input
 * and leave the output partially filled on failure. */

/**
 * Parse an ICMPv6 Router Advertisement payload (without the IPv6 header).
 * Requires type/code 134/0 and every option to be length-valid.
 */
int drcom_icmp6_parse_ra(const uint8_t *buf, size_t len, drcom_icmp6_ra_info_t *out);

/**
 * Parse an ICMPv6 Neighbor Solicitation payload.  @p slla receives a
 * pointer to 6 bytes inside @p buf when the SLLA option is present, or
 * NULL when absent.  The target must not be a multicast address
 * (RFC 4861 7.3).
 */
int drcom_icmp6_parse_ns(const uint8_t *buf,
						 size_t len,
						 struct in6_addr *target,
						 const uint8_t **slla);

/**
 * Parse an ICMPv6 Neighbor Advertisement payload.  @p flags receives the
 * DRCOM_ND_NA_FLAG_* bits; @p tlla receives a pointer to 6 bytes inside
 * @p buf when the TLLA option is present, or NULL.
 */
int drcom_icmp6_parse_na(const uint8_t *buf,
						 size_t len,
						 struct in6_addr *target,
						 uint8_t *flags,
						 const uint8_t **tlla);

/** Parse an ICMPv6 Router Solicitation payload (type/code 133/0). */
int drcom_icmp6_parse_rs(const uint8_t *buf, size_t len);

/**
 * Parse an IPv6 datagram header out of an L2-captured frame.
 * Requires at least 40 header bytes, a non-zero payload length that fits
 * the buffer, and no jumbogram.
 */
int drcom_icmp6_parse_ipv6(const uint8_t *buf, size_t len, drcom_ipv6_pkt_t *out);

/* ------------------------------------------------------------------ */
/* Builders.  All return the number of bytes written, or 0 when @p cap
 * is too small.  The checksum field is left zero: the kernel fills it. */

/**
 * An extra Prefix Information Option advertised in addition to the
 * relayed upstream PIOs (configured prefixes, e.g. a local ULA).
 */
typedef struct {
	struct in6_addr prefix;
	uint8_t prefix_len;
	uint32_t valid_lifetime;	 /**< seconds, host order */
	uint32_t preferred_lifetime; /**< seconds, host order */
} drcom_icmp6_extra_prefix_t;

/**
 * Re-origination policy applied by drcom_icmp6_build_ra().
 */
typedef struct {
	/** Set the RFC 4389 proxy bit (0x04). */
	bool set_proxy_flag;
	/** Clear the L (on-link) bit of every PIO: relayed prefixes are not
	 *  on-link for the downstream link. */
	bool clear_onlink;
	/** Force M=0/O=0: we do not relay DHCPv6. */
	bool clear_managed_other;
	/** Relay the upstream MTU option when present. */
	bool relay_mtu;
	/** Emit a SLLA option with @p slla (our MAC on the downstream link). */
	bool include_slla;
	const uint8_t *slla; /**< 6 bytes, used when include_slla */
	/** Extra prefixes appended after the relayed PIOs (may be NULL/0). */
	const drcom_icmp6_extra_prefix_t *extra_prefixes;
	unsigned n_extra_prefixes;
} drcom_icmp6_ra_build_opts_t;

/**
 * Build a re-originated Router Advertisement from a parsed upstream RA.
 * PIOs, MTU (per policy) and header fields are copied with lifetimes
 * taken verbatim from @p ra; the caller is expected to decay them first
 * when serving a cached RA.  Extra prefixes (opts->extra_prefixes) are
 * appended after the relayed PIOs and carry the same re-origination
 * flag policy: the A (autonomous) bit set, no L (on-link) bit.
 */
size_t drcom_icmp6_build_ra(uint8_t *out,
							size_t cap,
							const drcom_icmp6_ra_info_t *ra,
							const drcom_icmp6_ra_build_opts_t *opts);

/**
 * Build a Neighbor Advertisement with a TLLA option.
 * @param solicited set the S bit.
 * @param override  set the O bit (RFC 4861 7.2.8: proxy replies use O=0).
 * @param router    set the R bit.
 */
size_t drcom_icmp6_build_na(uint8_t *out,
							size_t cap,
							const struct in6_addr *target,
							const uint8_t mac[6],
							bool solicited,
							bool override,
							bool router);

/**
 * Build a Neighbor Solicitation for @p target with an optional SLLA.
 * @param mac 6-byte SLLA, or NULL to omit the option.
 */
size_t drcom_icmp6_build_ns(uint8_t *out,
							size_t cap,
							const struct in6_addr *target,
							const uint8_t mac[6]);

/**
 * Build a Router Solicitation with an optional SLLA.
 * @param mac 6-byte SLLA, or NULL to omit the option.
 */
size_t drcom_icmp6_build_rs(uint8_t *out, size_t cap, const uint8_t mac[6]);

/**
 * Compute the solicited-node multicast address of @p addr
 * (ff02::1:ffXX:XXXX from the low 24 bits, RFC 4291 2.7.1).
 */
void drcom_icmp6_solicited_node(const struct in6_addr *addr, struct in6_addr *out);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_ICMP6_H */
