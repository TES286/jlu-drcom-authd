/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file icmp6.c
 * @brief ICMPv6 Neighbor Discovery parser and builders.
 *
 * Pure byte-buffer logic with no socket dependencies, so the unit tests
 * can drive it with hand-built golden vectors.  All option walks enforce
 * RFC 4861 4.6 length rules (option length 0 is invalid; options must
 * fit inside the message) so malformed packets are rejected before any
 * state is updated by the caller.
 */
#include "icmp6.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip6.h>
#include <string.h>

_Static_assert(sizeof(struct drcom_nd_rs) == DRCOM_ND_RS_SIZE, "RS layout");
_Static_assert(sizeof(struct drcom_nd_ra) == DRCOM_ND_RA_SIZE, "RA layout");
_Static_assert(sizeof(struct drcom_nd_ns) == DRCOM_ND_NS_SIZE, "NS layout");
_Static_assert(sizeof(struct drcom_nd_na) == DRCOM_ND_NA_SIZE, "NA layout");
_Static_assert(sizeof(struct drcom_nd_opt_lladdr) == DRCOM_ND_OPT_LLADDR_SIZE,
			   "SLLA/TLLA layout");
_Static_assert(sizeof(struct drcom_nd_opt_pi) == DRCOM_ND_OPT_PI_SIZE, "PIO layout");
_Static_assert(sizeof(struct drcom_nd_opt_mtu) == DRCOM_ND_OPT_MTU_SIZE, "MTU layout");

/**
 * Iterator over a chain of ND options.  Returns 1 when the next option
 * header is available, 0 at end of chain, -EBADMSG on a malformed chain.
 */
static int nd_opt_next(
	const uint8_t **p, size_t *rem, uint8_t *type, const uint8_t **data, size_t *dlen)
{
	if (*rem == 0)
		return 0;
	if (*rem < sizeof(struct drcom_nd_opt_hdr))
		return -EBADMSG;

	const struct drcom_nd_opt_hdr *h = (const struct drcom_nd_opt_hdr *)*p;
	if (h->len == 0)
		return -EBADMSG;

	size_t octets = (size_t)h->len * 8u;
	if (*rem < octets)
		return -EBADMSG;

	*type = h->type;
	*data = *p + sizeof(*h);
	*dlen = octets - sizeof(*h);
	*p += octets;
	*rem -= octets;
	return 1;
}

int drcom_icmp6_parse_ra(const uint8_t *buf, size_t len, drcom_icmp6_ra_info_t *out)
{
	if (!buf || !out || len < DRCOM_ND_RA_SIZE)
		return -EBADMSG;

	const struct drcom_nd_ra *ra = (const struct drcom_nd_ra *)buf;
	if (ra->type != DRCOM_ICMP6_ROUTER_ADVERT || ra->code != 0)
		return -EBADMSG;

	memset(out, 0, sizeof(*out));
	out->cur_hop_limit = ra->cur_hop_limit;
	out->flags = ra->flags;
	out->router_lifetime = ntohs(ra->router_lifetime);
	out->reachable_time = ntohl(ra->reachable_time);
	out->retrans_timer = ntohl(ra->retrans_timer);

	const uint8_t *p = buf + DRCOM_ND_RA_SIZE;
	size_t rem = len - DRCOM_ND_RA_SIZE;

	for (;;) {
		uint8_t type;
		const uint8_t *data;
		size_t dlen;
		int r = nd_opt_next(&p, &rem, &type, &data, &dlen);
		if (r < 0)
			return r;
		if (r == 0)
			break;

		switch (type) {
		case DRCOM_ND_OPT_SLLA:
			/* Upstream router MAC: not relayed, only validated. */
			if (dlen != 6)
				return -EBADMSG;
			break;
		case DRCOM_ND_OPT_PI: {
			if (dlen != DRCOM_ND_OPT_PI_SIZE - sizeof(struct drcom_nd_opt_hdr))
				return -EBADMSG;
			const struct drcom_nd_opt_pi *pi =
				(const struct drcom_nd_opt_pi *)(data - sizeof(struct drcom_nd_opt_hdr));
			if (out->n_prefixes < DRCOM_ICMP6_MAX_PREFIXES) {
				drcom_icmp6_ra_info_t *o = out;
				unsigned i = out->n_prefixes;
				o->prefixes[i].prefix = pi->prefix;
				o->prefixes[i].prefix_len = pi->prefix_len;
				o->prefixes[i].flags = pi->flags;
				o->prefixes[i].valid_lifetime = ntohl(pi->valid_lifetime);
				o->prefixes[i].preferred_lifetime = ntohl(pi->preferred_lifetime);
				out->n_prefixes++;
			} else {
				out->prefixes_overflow = true;
			}
			break;
		}
		case DRCOM_ND_OPT_MTU: {
			if (dlen != DRCOM_ND_OPT_MTU_SIZE - sizeof(struct drcom_nd_opt_hdr))
				return -EBADMSG;
			const struct drcom_nd_opt_mtu *mtu =
				(const struct drcom_nd_opt_mtu *)(data - sizeof(struct drcom_nd_opt_hdr));
			out->has_mtu = true;
			out->mtu = ntohl(mtu->mtu);
			break;
		}
		default:
			/* RDNSS/DNSSL/Route Info/etc: length-validated, not relayed. */
			break;
		}
	}
	return 0;
}

int drcom_icmp6_parse_ns(const uint8_t *buf,
						 size_t len,
						 struct in6_addr *target,
						 const uint8_t **slla)
{
	if (!buf || !target || len < DRCOM_ND_NS_SIZE)
		return -EBADMSG;

	const struct drcom_nd_ns *ns = (const struct drcom_nd_ns *)buf;
	if (ns->type != DRCOM_ICMP6_NEIGHBOR_SOLICIT || ns->code != 0)
		return -EBADMSG;
	if (IN6_IS_ADDR_MULTICAST(&ns->target))
		return -EINVAL;

	*target = ns->target;
	if (slla)
		*slla = NULL;

	const uint8_t *p = buf + DRCOM_ND_NS_SIZE;
	size_t rem = len - DRCOM_ND_NS_SIZE;
	for (;;) {
		uint8_t type;
		const uint8_t *data;
		size_t dlen;
		int r = nd_opt_next(&p, &rem, &type, &data, &dlen);
		if (r < 0)
			return r;
		if (r == 0)
			break;
		if (type == DRCOM_ND_OPT_SLLA && dlen == 6 && slla)
			*slla = data;
	}
	return 0;
}

int drcom_icmp6_parse_na(const uint8_t *buf,
						 size_t len,
						 struct in6_addr *target,
						 uint8_t *flags,
						 const uint8_t **tlla)
{
	if (!buf || !target || !flags || len < DRCOM_ND_NA_SIZE)
		return -EBADMSG;

	const struct drcom_nd_na *na = (const struct drcom_nd_na *)buf;
	if (na->type != DRCOM_ICMP6_NEIGHBOR_ADVERT || na->code != 0)
		return -EBADMSG;

	*target = na->target;
	*flags = na->flags;
	if (tlla)
		*tlla = NULL;

	const uint8_t *p = buf + DRCOM_ND_NA_SIZE;
	size_t rem = len - DRCOM_ND_NA_SIZE;
	for (;;) {
		uint8_t type;
		const uint8_t *data;
		size_t dlen;
		int r = nd_opt_next(&p, &rem, &type, &data, &dlen);
		if (r < 0)
			return r;
		if (r == 0)
			break;
		if (type == DRCOM_ND_OPT_TLLA && dlen == 6 && tlla)
			*tlla = data;
	}
	return 0;
}

int drcom_icmp6_parse_rs(const uint8_t *buf, size_t len)
{
	if (!buf || len < DRCOM_ND_RS_SIZE)
		return -EBADMSG;
	const struct drcom_nd_rs *rs = (const struct drcom_nd_rs *)buf;
	if (rs->type != DRCOM_ICMP6_ROUTER_SOLICIT || rs->code != 0)
		return -EBADMSG;
	return 0;
}

int drcom_icmp6_parse_ipv6(const uint8_t *buf, size_t len, drcom_ipv6_pkt_t *out)
{
	if (!buf || !out || len < sizeof(struct ip6_hdr))
		return -EBADMSG;

	const struct ip6_hdr *ip6 = (const struct ip6_hdr *)buf;
	size_t plen = ntohs(ip6->ip6_plen);
	if (plen == 0)
		return -EBADMSG; /* jumbograms are out of scope */
	if (sizeof(struct ip6_hdr) + plen > len)
		return -EBADMSG;

	out->hop_limit = ip6->ip6_hlim;
	out->next_header = ip6->ip6_nxt;
	out->src = ip6->ip6_src;
	out->dst = ip6->ip6_dst;
	out->payload = buf + sizeof(struct ip6_hdr);
	out->payload_len = plen;
	return 0;
}

size_t drcom_icmp6_build_ra(uint8_t *out,
							size_t cap,
							const drcom_icmp6_ra_info_t *ra,
							const drcom_icmp6_ra_build_opts_t *opts)
{
	if (!out || !ra || !opts)
		return 0;
	if (opts->n_extra_prefixes > 0 && !opts->extra_prefixes)
		return 0;

	size_t need = DRCOM_ND_RA_SIZE;
	if (opts->include_slla && opts->slla)
		need += DRCOM_ND_OPT_LLADDR_SIZE;
	need += (size_t)ra->n_prefixes * DRCOM_ND_OPT_PI_SIZE;
	need += (size_t)opts->n_extra_prefixes * DRCOM_ND_OPT_PI_SIZE;
	if (ra->has_mtu && opts->relay_mtu)
		need += DRCOM_ND_OPT_MTU_SIZE;
	if (cap < need)
		return 0;

	struct drcom_nd_ra *hdr = (struct drcom_nd_ra *)out;
	memset(hdr, 0, DRCOM_ND_RA_SIZE);
	hdr->type = DRCOM_ICMP6_ROUTER_ADVERT;
	hdr->code = 0;
	hdr->cur_hop_limit = ra->cur_hop_limit;
	hdr->flags = ra->flags;
	if (opts->clear_managed_other)
		hdr->flags &= (uint8_t) ~(DRCOM_ND_RA_FLAG_MANAGED | DRCOM_ND_RA_FLAG_OTHER);
	if (opts->set_proxy_flag)
		hdr->flags |= DRCOM_ND_RA_FLAG_PROXY;
	hdr->router_lifetime = htons(ra->router_lifetime);
	hdr->reachable_time = htonl(ra->reachable_time);
	hdr->retrans_timer = htonl(ra->retrans_timer);

	uint8_t *p = out + DRCOM_ND_RA_SIZE;

	if (opts->include_slla && opts->slla) {
		struct drcom_nd_opt_lladdr *ll = (struct drcom_nd_opt_lladdr *)p;
		ll->type = DRCOM_ND_OPT_SLLA;
		ll->len = 1;
		memcpy(ll->addr, opts->slla, 6);
		p += DRCOM_ND_OPT_LLADDR_SIZE;
	}

	for (unsigned i = 0; i < ra->n_prefixes; i++) {
		struct drcom_nd_opt_pi *pi = (struct drcom_nd_opt_pi *)p;
		pi->type = DRCOM_ND_OPT_PI;
		pi->len = 4;
		pi->prefix_len = ra->prefixes[i].prefix_len;
		pi->flags = ra->prefixes[i].flags;
		if (opts->clear_onlink)
			pi->flags &= (uint8_t)~DRCOM_ND_OPT_PI_FLAG_ONLINK;
		pi->valid_lifetime = htonl(ra->prefixes[i].valid_lifetime);
		pi->preferred_lifetime = htonl(ra->prefixes[i].preferred_lifetime);
		pi->reserved = 0;
		pi->prefix = ra->prefixes[i].prefix;
		p += DRCOM_ND_OPT_PI_SIZE;
	}

	/* Extra prefixes: same re-origination flag policy as relayed PIOs
	 *  (A kept, L clear) with configured lifetimes. */
	for (unsigned i = 0; i < opts->n_extra_prefixes; i++) {
		struct drcom_nd_opt_pi *pi = (struct drcom_nd_opt_pi *)p;
		pi->type = DRCOM_ND_OPT_PI;
		pi->len = 4;
		pi->prefix_len = opts->extra_prefixes[i].prefix_len;
		pi->flags = DRCOM_ND_OPT_PI_FLAG_AUTO;
		pi->valid_lifetime = htonl(opts->extra_prefixes[i].valid_lifetime);
		pi->preferred_lifetime = htonl(opts->extra_prefixes[i].preferred_lifetime);
		pi->reserved = 0;
		pi->prefix = opts->extra_prefixes[i].prefix;
		p += DRCOM_ND_OPT_PI_SIZE;
	}

	if (ra->has_mtu && opts->relay_mtu) {
		struct drcom_nd_opt_mtu *mtu = (struct drcom_nd_opt_mtu *)p;
		mtu->type = DRCOM_ND_OPT_MTU;
		mtu->len = 1;
		mtu->reserved = 0;
		mtu->mtu = htonl(ra->mtu);
		p += DRCOM_ND_OPT_MTU_SIZE;
	}

	return (size_t)(p - out);
}

size_t drcom_icmp6_build_na(uint8_t *out,
							size_t cap,
							const struct in6_addr *target,
							const uint8_t mac[6],
							bool solicited,
							bool override,
							bool router)
{
	if (!out || !target || !mac || cap < DRCOM_ND_NA_SIZE + DRCOM_ND_OPT_LLADDR_SIZE)
		return 0;

	struct drcom_nd_na *na = (struct drcom_nd_na *)out;
	memset(na, 0, DRCOM_ND_NA_SIZE);
	na->type = DRCOM_ICMP6_NEIGHBOR_ADVERT;
	na->flags = 0;
	if (router)
		na->flags |= DRCOM_ND_NA_FLAG_ROUTER;
	if (solicited)
		na->flags |= DRCOM_ND_NA_FLAG_SOLICITED;
	if (override)
		na->flags |= DRCOM_ND_NA_FLAG_OVERRIDE;
	na->target = *target;

	struct drcom_nd_opt_lladdr *ll =
		(struct drcom_nd_opt_lladdr *)(out + DRCOM_ND_NA_SIZE);
	ll->type = DRCOM_ND_OPT_TLLA;
	ll->len = 1;
	memcpy(ll->addr, mac, 6);

	return DRCOM_ND_NA_SIZE + DRCOM_ND_OPT_LLADDR_SIZE;
}

size_t drcom_icmp6_build_ns(uint8_t *out,
							size_t cap,
							const struct in6_addr *target,
							const uint8_t mac[6])
{
	if (!out || !target)
		return 0;

	size_t need = DRCOM_ND_NS_SIZE + (mac ? DRCOM_ND_OPT_LLADDR_SIZE : 0);
	if (cap < need)
		return 0;

	struct drcom_nd_ns *ns = (struct drcom_nd_ns *)out;
	memset(ns, 0, DRCOM_ND_NS_SIZE);
	ns->type = DRCOM_ICMP6_NEIGHBOR_SOLICIT;
	ns->target = *target;

	if (mac) {
		struct drcom_nd_opt_lladdr *ll =
			(struct drcom_nd_opt_lladdr *)(out + DRCOM_ND_NS_SIZE);
		ll->type = DRCOM_ND_OPT_SLLA;
		ll->len = 1;
		memcpy(ll->addr, mac, 6);
	}
	return need;
}

size_t drcom_icmp6_build_rs(uint8_t *out, size_t cap, const uint8_t mac[6])
{
	if (!out)
		return 0;

	size_t need = DRCOM_ND_RS_SIZE + (mac ? DRCOM_ND_OPT_LLADDR_SIZE : 0);
	if (cap < need)
		return 0;

	struct drcom_nd_rs *rs = (struct drcom_nd_rs *)out;
	memset(rs, 0, DRCOM_ND_RS_SIZE);
	rs->type = DRCOM_ICMP6_ROUTER_SOLICIT;

	if (mac) {
		struct drcom_nd_opt_lladdr *ll =
			(struct drcom_nd_opt_lladdr *)(out + DRCOM_ND_RS_SIZE);
		ll->type = DRCOM_ND_OPT_SLLA;
		ll->len = 1;
		memcpy(ll->addr, mac, 6);
	}
	return need;
}

void drcom_icmp6_solicited_node(const struct in6_addr *addr, struct in6_addr *out)
{
	static const uint8_t prefix[13] = {
		0xff,
		0x02,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x01,
		0xff,
	};
	const uint8_t *raw = (const uint8_t *)addr;

	memset(out, 0, sizeof(*out));
	memcpy(out->s6_addr, prefix, sizeof(prefix));
	out->s6_addr[13] = raw[13];
	out->s6_addr[14] = raw[14];
	out->s6_addr[15] = raw[15];
}
