/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4pkt.c
 * @brief DHCPv4 wire formats: parser, reply builder, IP/UDP framing.
 *
 * Pure byte-buffer logic with no socket dependencies, so the unit tests
 * can drive it with hand-built golden vectors.  The option walker
 * enforces RFC 2132 length rules so malformed packets are rejected before
 * any state is updated by the caller.
 */
#include "dhcp4pkt.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

_Static_assert(sizeof(struct drcom_dhcp4_hdr) == DRCOM_DHCP4_HEADER_SIZE,
			   "BOOTP header layout");
_Static_assert(sizeof(struct drcom_dhcp4_ip_udp) == 20 + 8, "IP+UDP layout");

int drcom_dhcp4_parse(const uint8_t *buf, size_t len, drcom_dhcp4_pkt_t *out)
{
	if (!buf || !out || len < DRCOM_DHCP4_HEADER_SIZE)
		return -EBADMSG;

	const struct drcom_dhcp4_hdr *h = (const struct drcom_dhcp4_hdr *)buf;
	if (h->op != DRCOM_DHCP4_BOOTREQUEST)
		return -EBADMSG;
	if (ntohl(h->magic) != DRCOM_DHCP4_MAGIC)
		return -EBADMSG;

	memset(out, 0, sizeof(*out));
	out->op = h->op;
	out->htype = h->htype;
	out->hlen = h->hlen;
	out->hops = h->hops;
	out->xid = ntohl(h->xid);
	out->secs = ntohs(h->secs);
	out->flags = ntohs(h->flags);
	out->broadcast = (out->flags & DRCOM_DHCP4_FLAG_BROADCAST) != 0;
	out->ciaddr = ntohl(h->ciaddr);
	out->yiaddr = ntohl(h->yiaddr);
	out->siaddr = ntohl(h->siaddr);
	out->giaddr = ntohl(h->giaddr);
	memcpy(out->chaddr, h->chaddr, sizeof(out->chaddr));
	out->msg_type = -1;

	const uint8_t *p = buf + DRCOM_DHCP4_HEADER_SIZE;
	size_t rem = len - DRCOM_DHCP4_HEADER_SIZE;

	while (rem > 0) {
		uint8_t code = *p++;
		rem--;

		if (code == DRCOM_DHCP4_OPT_PAD)
			continue;
		if (code == DRCOM_DHCP4_OPT_END)
			break;

		if (rem < 1)
			return -EBADMSG;
		uint8_t olen = *p++;
		rem--;
		if (rem < olen)
			return -EBADMSG;

		const uint8_t *data = p;
		switch (code) {
		case DRCOM_DHCP4_OPT_MSG_TYPE:
			if (olen != 1)
				return -EBADMSG;
			out->msg_type = data[0];
			break;
		case DRCOM_DHCP4_OPT_SERVER_ID:
			if (olen != 4)
				return -EBADMSG;
			memcpy(&out->server_id, data, 4);
			out->server_id = ntohl(out->server_id);
			break;
		case DRCOM_DHCP4_OPT_REQUESTED_IP:
			if (olen != 4)
				return -EBADMSG;
			memcpy(&out->requested_ip, data, 4);
			out->requested_ip = ntohl(out->requested_ip);
			break;
		case DRCOM_DHCP4_OPT_MAX_MSG_SIZE:
			if (olen != 2)
				return -EBADMSG;
			out->max_msg_size = (uint16_t)((data[0] << 8) | data[1]);
			break;
		case DRCOM_DHCP4_OPT_CLIENT_ID:
			if (olen <= DRCOM_DHCP4_CLIENT_ID_MAX) {
				memcpy(out->client_id, data, olen);
				out->client_id_len = olen;
				out->has_client_id = true;
			}
			/* Overlong client-ids are ignored: the caller falls
			 *  back to the chaddr identity instead of failing. */
			break;
		case DRCOM_DHCP4_OPT_PRL: {
			unsigned n = olen;
			if (n > DRCOM_DHCP4_PRL_MAX)
				n = DRCOM_DHCP4_PRL_MAX;
			memcpy(out->prl, data, n);
			out->n_prl = (uint8_t)n;
			out->has_prl = true;
			break;
		}
		default:
			/* Options we do not act on: length-validated, skipped. */
			break;
		}

		p += olen;
		rem -= olen;
	}

	return 0;
}

/* ---- reply construction ---- */

/** Growable option cursor over the tail of the reply buffer. */
struct opt_writer {
	uint8_t *p;
	size_t rem;
};

/** True when @p code appears in the client's Parameter Request List
 *  (or when there is no list and the standard set applies). */
static bool prl_wants(const drcom_dhcp4_reply_t *r, uint8_t code)
{
	if (!r->prl || r->n_prl == 0)
		return true; /* no list: send the standard set */
	for (unsigned i = 0; i < r->n_prl; i++) {
		if (r->prl[i] == code)
			return true;
	}
	return false;
}

/** Append one option.  @return true when it fit (and was written);
 *  false when the budget ran out — the caller decides whether that is
 *  fatal (core options) or just drops the option. */
static bool put_opt(struct opt_writer *w, uint8_t code, const void *data, uint8_t len)
{
	if (w->rem < (size_t)len + 2)
		return false;
	*w->p++ = code;
	*w->p++ = len;
	memcpy(w->p, data, len);
	w->p += len;
	w->rem -= (size_t)len + 2;
	return true;
}

static bool put_opt_u32(struct opt_writer *w, uint8_t code, uint32_t v)
{
	uint32_t be = htonl(v);
	return put_opt(w, code, &be, 4);
}

size_t drcom_dhcp4_build(uint8_t *out, size_t cap, const drcom_dhcp4_reply_t *r)
{
	if (!out || !r || !r->chaddr)
		return 0;
	if (cap < DRCOM_DHCP4_HEADER_SIZE)
		return 0;

	/* The reply is capped at the client's maximum IP datagram size
	 * (floor 576 per RFC 2131 5.5) and, transitively, at our buffer. */
	size_t effective = DRCOM_DHCP4_MIN_MSG_SIZE;
	if (r->max_msg_size > DRCOM_DHCP4_MIN_MSG_SIZE)
		effective = r->max_msg_size;
	size_t budget = effective - 20 - 8; /* DHCP payload budget */
	if (budget > cap)
		budget = cap;

	struct drcom_dhcp4_hdr *h = (struct drcom_dhcp4_hdr *)out;
	memset(h, 0, DRCOM_DHCP4_HEADER_SIZE);
	h->op = DRCOM_DHCP4_BOOTREPLY;
	h->htype = r->htype;
	h->hlen = r->hlen;
	h->xid = htonl(r->xid);
	h->flags = htons(r->flags);
	h->ciaddr = htonl(r->ciaddr);
	h->yiaddr = htonl(r->yiaddr);
	h->giaddr = htonl(r->giaddr);
	memcpy(h->chaddr, r->chaddr, sizeof(h->chaddr));
	h->magic = htonl(DRCOM_DHCP4_MAGIC);

	struct opt_writer w = {
		.p = out + DRCOM_DHCP4_HEADER_SIZE,
		.rem = budget - DRCOM_DHCP4_HEADER_SIZE,
	};

	/* Core options: message type, server id, lease time, subnet mask.
	 *  The reply is useless without them — refuse when they do not fit. */
	if (!put_opt(&w, DRCOM_DHCP4_OPT_MSG_TYPE, &r->msg_type, 1))
		return 0;
	if (r->server_id != 0 && !put_opt_u32(&w, DRCOM_DHCP4_OPT_SERVER_ID, r->server_id))
		return 0;
	if (r->has_lease && !put_opt_u32(&w, DRCOM_DHCP4_OPT_LEASE_TIME, r->lease_sec))
		return 0;
	if (r->has_mask && !put_opt_u32(&w, DRCOM_DHCP4_OPT_MASK, r->mask))
		return 0;

	/* T1/T2: configured, else the RFC 2131 4.3.1 defaults off the
	 *  lease time.  Emitted before the bulk options so they survive
	 *  a tight Maximum Message Size. */
	uint32_t t1 = r->renewal_sec;
	uint32_t t2 = r->rebinding_sec;
	if (t1 == 0 && r->has_lease)
		t1 = r->lease_sec / 2;
	if (t2 == 0 && r->has_lease)
		t2 = (r->lease_sec / 8) * 7;
	if (t1 != 0 && prl_wants(r, DRCOM_DHCP4_OPT_RENEWAL))
		(void)put_opt_u32(&w, DRCOM_DHCP4_OPT_RENEWAL, t1);
	if (t2 != 0 && prl_wants(r, DRCOM_DHCP4_OPT_REBINDING))
		(void)put_opt_u32(&w, DRCOM_DHCP4_OPT_REBINDING, t2);

	/* PRL-filtered parameters, least essential last: whatever does not
	 *  fit the client's Maximum Message Size is silently dropped. */
	if (r->has_router && prl_wants(r, DRCOM_DHCP4_OPT_ROUTER))
		(void)put_opt_u32(&w, DRCOM_DHCP4_OPT_ROUTER, r->router);
	if (r->n_dns > 0 && r->dns && prl_wants(r, DRCOM_DHCP4_OPT_DNS)) {
		uint8_t dnsbuf[4 * 4];
		unsigned n = r->n_dns > 4 ? 4 : r->n_dns;
		for (unsigned i = 0; i < n; i++) {
			uint32_t be = htonl(r->dns[i]);
			memcpy(dnsbuf + 4 * i, &be, 4);
		}
		(void)put_opt(&w, DRCOM_DHCP4_OPT_DNS, dnsbuf, (uint8_t)(4 * n));
	}
	if (r->domain_name && prl_wants(r, DRCOM_DHCP4_OPT_DOMAIN_NAME)) {
		size_t dn = strlen(r->domain_name);
		if (dn > DRCOM_DHCP4_OPT_DATA_MAX)
			dn = DRCOM_DHCP4_OPT_DATA_MAX;
		(void)put_opt(&w, DRCOM_DHCP4_OPT_DOMAIN_NAME, r->domain_name, (uint8_t)dn);
	}
	if (r->has_broadcast && prl_wants(r, DRCOM_DHCP4_OPT_BROADCAST))
		(void)put_opt_u32(&w, DRCOM_DHCP4_OPT_BROADCAST, r->broadcast);

	/* End option (single byte, no length field). */
	if (w.rem < 1)
		return 0;
	*w.p++ = DRCOM_DHCP4_OPT_END;
	w.rem--;

	return (size_t)(w.p - out);
}

/* ---- IP/UDP framing ---- */

uint16_t drcom_dhcp4_checksum(const uint8_t *buf, size_t len)
{
	uint32_t sum = 0;

	while (len > 1) {
		uint16_t v;
		memcpy(&v, buf, 2);
		sum += ntohs(v);
		buf += 2;
		len -= 2;
	}
	if (len == 1)
		sum += (uint32_t)buf[0] << 8;

	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);

	return (uint16_t)(~sum & 0xffffu);
}

size_t drcom_dhcp4_build_ip(uint8_t *out,
							size_t cap,
							uint32_t src_ip,
							uint32_t dst_ip,
							const uint8_t *dhcp,
							size_t dhcp_len)
{
	if (!out || !dhcp || dhcp_len == 0 ||
		cap < sizeof(struct drcom_dhcp4_ip_udp) + dhcp_len)
		return 0;

	struct drcom_dhcp4_ip_udp *u = (struct drcom_dhcp4_ip_udp *)out;
	memset(u, 0, sizeof(*u));
	u->version = 4;
	u->ihl = 5;
	u->tot_len = htons((uint16_t)(sizeof(*u) + dhcp_len));
	u->ttl = 64;
	u->protocol = 17; /* UDP */
	u->saddr = htonl(src_ip);
	u->daddr = htonl(dst_ip);
	u->sport = htons(DRCOM_DHCP4_SERVER_PORT);
	u->dport = htons(DRCOM_DHCP4_CLIENT_PORT);
	u->len = htons((uint16_t)(8 + dhcp_len));
	u->udp_check = 0; /* RFC 768: a zero UDP checksum is legal for IPv4 */

	memcpy(out + sizeof(*u), dhcp, dhcp_len);
	u->check = htons(drcom_dhcp4_checksum(out, 20)); /* IP header only */

	return sizeof(*u) + dhcp_len;
}
