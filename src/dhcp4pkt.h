/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4pkt.h
 * @brief DHCPv4 wire formats: parser, reply builder, IP/UDP framing.
 *
 * Everything in this module operates on plain byte buffers so it can be
 * unit-tested without sockets (the same split as icmp6.c).  The receive
 * path parses a BOOTREQUEST payload (DISCOVER/REQUEST/DECLINE/RELEASE/
 * INFORM); the transmit path builds a BOOTREPLY payload (OFFER/ACK/NAK)
 * filtered through the client's Parameter Request List and capped at its
 * Maximum DHCP Message Size.  drcom_dhcp4_build_ip() wraps the payload in
 * the IPv4 + UDP headers needed for a cooked AF_PACKET send: the IP
 * header checksum is computed, the UDP checksum is left 0, which RFC 768
 * explicitly allows for IPv4.
 *
 * Multi-byte wire fields are kept in network byte order inside the
 * on-wire structs; host-order copies live in drcom_dhcp4_pkt_t.
 */
#ifndef DRCOM_DHCP4PKT_H
#define DRCOM_DHCP4PKT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Ports (RFC 2131 1.5). */
#define DRCOM_DHCP4_SERVER_PORT 67
#define DRCOM_DHCP4_CLIENT_PORT 68

/* Fixed BOOTP header + magic cookie size (RFC 2131 2). */
#define DRCOM_DHCP4_HEADER_SIZE 240
#define DRCOM_DHCP4_MAGIC UINT32_C(0x63825363)

/* op field. */
#define DRCOM_DHCP4_BOOTREQUEST 1
#define DRCOM_DHCP4_BOOTREPLY 2

/* Broadcast flag (RFC 2131 4.1, flags field). */
#define DRCOM_DHCP4_FLAG_BROADCAST 0x8000u

/* DHCP message types (option 53). */
enum {
	DRCOM_DHCP4_MSG_DISCOVER = 1,
	DRCOM_DHCP4_MSG_OFFER = 2,
	DRCOM_DHCP4_MSG_REQUEST = 3,
	DRCOM_DHCP4_MSG_DECLINE = 4,
	DRCOM_DHCP4_MSG_ACK = 5,
	DRCOM_DHCP4_MSG_NAK = 6,
	DRCOM_DHCP4_MSG_RELEASE = 7,
	DRCOM_DHCP4_MSG_INFORM = 8,
};

/* DHCP options we consume or emit (RFC 2132). */
#define DRCOM_DHCP4_OPT_PAD 0
#define DRCOM_DHCP4_OPT_MASK 1
#define DRCOM_DHCP4_OPT_ROUTER 3
#define DRCOM_DHCP4_OPT_DNS 6
#define DRCOM_DHCP4_OPT_DOMAIN_NAME 15
#define DRCOM_DHCP4_OPT_BROADCAST 28
#define DRCOM_DHCP4_OPT_REQUESTED_IP 50
#define DRCOM_DHCP4_OPT_LEASE_TIME 51
#define DRCOM_DHCP4_OPT_MSG_TYPE 53
#define DRCOM_DHCP4_OPT_SERVER_ID 54
#define DRCOM_DHCP4_OPT_PRL 55
#define DRCOM_DHCP4_OPT_MAX_MSG_SIZE 57
#define DRCOM_DHCP4_OPT_RENEWAL 58
#define DRCOM_DHCP4_OPT_REBINDING 59
#define DRCOM_DHCP4_OPT_CLIENT_ID 61
#define DRCOM_DHCP4_OPT_END 255

/** Longest client-id (option 61) we track; longer ids are ignored and
 *  the client falls back to chaddr identity.  Covers type+MAC, DUID-LL,
 *  DUID-LLT and UUID DUIDs. */
#define DRCOM_DHCP4_CLIENT_ID_MAX 32
/** Longest Parameter Request List (option 55) we honor. */
#define DRCOM_DHCP4_PRL_MAX 64
/** Longest option data per entry we accept (RFC 2132 bound). */
#define DRCOM_DHCP4_OPT_DATA_MAX 255
/** RFC 2131 5.5: minimum IP datagram every client must accept. */
#define DRCOM_DHCP4_MIN_MSG_SIZE 576

/** Effective DHCP payload when DRCOM_DHCP4_MIN_MSG_SIZE is the cap. */
#define DRCOM_DHCP4_PAYLOAD_MAX (DRCOM_DHCP4_MIN_MSG_SIZE - 20 - 8)

/* ------------------------------------------------------------------ */
/* On-wire structs.  Packed; scalar fields in network byte order. */

/** Fixed BOOTP header plus the magic cookie (RFC 2131 2). */
struct drcom_dhcp4_hdr {
	uint8_t op;
	uint8_t htype;
	uint8_t hlen;
	uint8_t hops;
	uint32_t xid;
	uint16_t secs;
	uint16_t flags;
	uint32_t ciaddr;
	uint32_t yiaddr;
	uint32_t siaddr;
	uint32_t giaddr;
	uint8_t chaddr[16];
	uint8_t sname[64];
	uint8_t file[128];
	uint32_t magic;
} __attribute__((packed));

/** IPv4 header (no options) followed by UDP, for AF_PACKET sends. */
struct drcom_dhcp4_ip_udp {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	uint8_t ihl : 4;
	uint8_t version : 4;
#else
	uint8_t version : 4;
	uint8_t ihl : 4;
#endif
	uint8_t tos;
	uint16_t tot_len;
	uint16_t id;
	uint16_t frag_off;
	uint8_t ttl;
	uint8_t protocol;
	uint16_t check;
	uint32_t saddr;
	uint32_t daddr;

	uint16_t sport;
	uint16_t dport;
	uint16_t len;
	uint16_t udp_check; /* always 0: legal per RFC 768 for IPv4 */
} __attribute__((packed));

/* ------------------------------------------------------------------ */
/* Parsed (host-order) client request. */

typedef struct {
	uint8_t op; /**< DRCOM_DHCP4_BOOTREQUEST (validated). */
	uint8_t htype;
	uint8_t hlen;
	uint8_t hops;
	uint32_t xid;
	uint16_t secs;
	uint16_t flags; /**< raw flags, host order */
	bool broadcast; /**< flags broadcast bit */

	uint32_t ciaddr; /**< host order */
	uint32_t yiaddr;
	uint32_t siaddr;
	uint32_t giaddr;
	uint8_t chaddr[16];

	int msg_type;		   /**< option 53, -1 when absent */
	uint32_t server_id;	   /**< option 54, 0 when absent */
	uint32_t requested_ip; /**< option 50, 0 when absent */

	/** Client identity: option 61 when present and short enough,
	 *  else the chaddr MAC (len 6).  Raw bytes, no type stripping. */
	bool has_client_id;
	uint8_t client_id[DRCOM_DHCP4_CLIENT_ID_MAX];
	uint8_t client_id_len;

	bool has_prl;
	uint8_t prl[DRCOM_DHCP4_PRL_MAX];
	uint8_t n_prl;

	/** Option 57, 0 when absent (engine treats 0 as 576). */
	uint16_t max_msg_size;
} drcom_dhcp4_pkt_t;

/**
 * Parse a BOOTREQUEST DHCP payload.
 *
 * Requires op == BOOTREQUEST, the magic cookie and length-valid options;
 * option-overload (file/sname) is not interpreted.  Absent options leave
 * neutral values (msg_type = -1, server_id/requested_ip = 0); a BOOTP
 * message without option 53 parses successfully with msg_type = -1 so the
 * caller can decide how to treat it.  A client-id longer than
 * DRCOM_DHCP4_CLIENT_ID_MAX is ignored (the caller falls back to the
 * chaddr identity) rather than rejected.
 *
 * @return 0 on success, negative errno on malformed input.
 */
int drcom_dhcp4_parse(const uint8_t *buf, size_t len, drcom_dhcp4_pkt_t *out);

/* ------------------------------------------------------------------ */
/* Reply construction. */

typedef struct {
	uint8_t msg_type;	   /**< OFFER / ACK / NAK */
	uint32_t xid;		   /**< copied from the request */
	uint16_t flags;		   /**< copied from the request */
	uint32_t ciaddr;	   /**< host order, 0 unless replying to RENEWING */
	uint32_t yiaddr;	   /**< host order, offered/acknowledged address */
	uint32_t giaddr;	   /**< host order, copied from the request */
	const uint8_t *chaddr; /**< 16 bytes, copied */
	uint8_t htype;
	uint8_t hlen;

	uint32_t server_id; /**< our address on the receiving interface */

	/* Options; each emitted only when its has_ flag is set (except the
	 * core set: 53, 54 always, 51 when has_lease). */
	bool has_lease;
	uint32_t lease_sec; /**< option 51 */
	bool has_mask;
	uint32_t mask; /**< option 1 */
	bool has_router;
	uint32_t router;		 /**< option 3 */
	unsigned n_dns;			 /**< option 6, up to 4 addresses */
	const uint32_t *dns;	 /* host order */
	const char *domain_name; /**< option 15, NULL = omit */
	bool has_broadcast;
	uint32_t broadcast;		/**< option 28 */
	uint32_t renewal_sec;	/**< option 58, 0 = lease/2 */
	uint32_t rebinding_sec; /**< option 59, 0 = 7*lease/8 */

	/** Client's Parameter Request List; NULL/0 = send the standard set. */
	const uint8_t *prl;
	unsigned n_prl;
	/** Client's Maximum DHCP Message Size (IP datagram), 0 = 576. */
	uint16_t max_msg_size;
} drcom_dhcp4_reply_t;

/**
 * Build a BOOTREPLY DHCP payload.  Options are emitted in PRL order
 * priority; the core options (53, 54, 51) are always included, and the
 * reply is capped at max(576, max_msg_size) bytes, dropping the least
 * essential options first when they would not fit.
 *
 * @return payload length, or 0 when @p cap is too small for the core.
 */
size_t drcom_dhcp4_build(uint8_t *out, size_t cap, const drcom_dhcp4_reply_t *r);

/**
 * Wrap a DHCP payload in the IPv4 + UDP headers for a cooked AF_PACKET
 * send (the kernel prepends the Ethernet header).  The IP header
 * checksum is computed; the UDP checksum stays 0 (RFC 768 allows it for
 * IPv4 and it saves a pass over a tiny packet).
 *
 * @return total frame length (20 + 8 + dhcp_len), or 0 when @p cap is
 *         too small.
 */
size_t drcom_dhcp4_build_ip(uint8_t *out,
							size_t cap,
							uint32_t src_ip,
							uint32_t dst_ip,
							const uint8_t *dhcp,
							size_t dhcp_len);

/** Internet checksum over a buffer (RFC 1071), host-order result. */
uint16_t drcom_dhcp4_checksum(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* DRCOM_DHCP4PKT_H */
