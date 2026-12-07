/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file test_dhcp4pkt.c
 * @brief Unit tests for the DHCPv4 wire formats.
 *
 * Drives drcom_dhcp4_* with hand-built golden vectors: a full DISCOVER
 * parse, the reply builder's option policy (core set, PRL filtering, T1/T2
 * defaults, Maximum Message Size trimming), the IP/UDP framing with its
 * header checksum, and malformed-input rejection.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "dhcp4pkt.h"

static int failures = 0;

#define CHECK(cond, ...)                                                                 \
	do {                                                                                 \
		if (!(cond)) {                                                                   \
			fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                         \
			fprintf(stderr, __VA_ARGS__);                                                \
			fprintf(stderr, "\n");                                                       \
			failures++;                                                                  \
		}                                                                                \
	} while (0)

/* DISCOVER: ethernet, xid 0x12345678, broadcast flag, chaddr
 * 02:00:00:00:00:01, client-id (01 02:00:00:00:00:01), PRL {1,3,6,15},
 * max message size 576.  240 header bytes + 23 option bytes. */
static const uint8_t discover[] = {
	/* op, htype, hlen, hops */
	0x01,
	0x01,
	0x06,
	0x00,
	/* xid */
	0x12,
	0x34,
	0x56,
	0x78,
	/* secs, flags (broadcast) */
	0x00,
	0x00,
	0x80,
	0x00,
	/* ciaddr */
	0,
	0,
	0,
	0,
	/* yiaddr */
	0,
	0,
	0,
	0,
	/* siaddr */
	0,
	0,
	0,
	0,
	/* giaddr */
	0,
	0,
	0,
	0,
	/* chaddr[16] */
	0x02,
	0x00,
	0x00,
	0x00,
	0x00,
	0x01,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	/* sname[64] */
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	/* file[128] */
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	/* magic cookie */
	0x63,
	0x82,
	0x53,
	0x63,
	/* 53: DISCOVER */
	0x35,
	0x01,
	0x01,
	/* 61: client-id (type 1 ethernet + mac) */
	0x3d,
	0x07,
	0x01,
	0x02,
	0x00,
	0x00,
	0x00,
	0x00,
	0x01,
	/* 55: PRL 1,3,6,15 */
	0x37,
	0x04,
	0x01,
	0x03,
	0x06,
	0x0f,
	/* 57: max msg 576 */
	0x39,
	0x02,
	0x02,
	0x40,
	/* end */
	0xff,
};

_Static_assert(sizeof(discover) == 240 + 23, "golden DISCOVER layout");

static void test_parse_discover(void)
{
	drcom_dhcp4_pkt_t p;
	int r = drcom_dhcp4_parse(discover, sizeof(discover), &p);
	CHECK(r == 0, "parse failed: %d", r);
	if (r != 0)
		return;

	CHECK(p.op == DRCOM_DHCP4_BOOTREQUEST, "op %u", p.op);
	CHECK(p.htype == 1 && p.hlen == 6, "htype/hlen");
	CHECK(p.xid == 0x12345678u, "xid 0x%x", p.xid);
	CHECK(p.broadcast, "broadcast flag not parsed");
	CHECK(p.flags == 0x8000, "flags 0x%x", p.flags);
	CHECK(p.ciaddr == 0 && p.yiaddr == 0 && p.giaddr == 0, "addresses");
	CHECK(p.msg_type == DRCOM_DHCP4_MSG_DISCOVER, "msg_type %d", p.msg_type);
	CHECK(p.server_id == 0 && p.requested_ip == 0, "absent options");
	CHECK(p.max_msg_size == 576, "max_msg_size %u", p.max_msg_size);

	CHECK(p.has_client_id && p.client_id_len == 7, "client-id len %u", p.client_id_len);
	CHECK(p.client_id[0] == 1 && p.client_id[1] == 0x02 && p.client_id[6] == 0x01,
		  "client-id bytes");

	CHECK(p.has_prl && p.n_prl == 4, "PRL len %u", p.n_prl);
	CHECK(p.prl[0] == DRCOM_DHCP4_OPT_MASK && p.prl[1] == DRCOM_DHCP4_OPT_ROUTER &&
			  p.prl[2] == DRCOM_DHCP4_OPT_DNS && p.prl[3] == DRCOM_DHCP4_OPT_DOMAIN_NAME,
		  "PRL contents");

	CHECK(p.chaddr[0] == 0x02 && p.chaddr[5] == 0x01, "chaddr");
}

static void test_parse_request(void)
{
	/* REQUEST (SELECTING): requested-ip 10.1.2.3, server-id 10.1.2.1,
	 * same client, no broadcast flag. */
	uint8_t buf[272];
	memcpy(buf, discover, sizeof(discover));
	memset(buf + sizeof(discover), 0, sizeof(buf) - sizeof(discover));

	struct drcom_dhcp4_hdr *h = (struct drcom_dhcp4_hdr *)buf;
	h->flags = htons(0);
	uint8_t *opt = buf + 240;
	size_t used = 0;

	/* 53: REQUEST */
	opt[used++] = DRCOM_DHCP4_OPT_MSG_TYPE;
	opt[used++] = 1;
	opt[used++] = DRCOM_DHCP4_MSG_REQUEST;
	/* 50: requested ip */
	opt[used++] = DRCOM_DHCP4_OPT_REQUESTED_IP;
	opt[used++] = 4;
	uint32_t rip = htonl(0x0a010203);
	memcpy(opt + used, &rip, 4);
	used += 4;
	/* 54: server id */
	opt[used++] = DRCOM_DHCP4_OPT_SERVER_ID;
	opt[used++] = 4;
	uint32_t sid = htonl(0x0a010201);
	memcpy(opt + used, &sid, 4);
	used += 4;
	/* 61: same client-id */
	opt[used++] = DRCOM_DHCP4_OPT_CLIENT_ID;
	opt[used++] = 7;
	memcpy(opt + used, (const uint8_t[]){1, 0x02, 0, 0, 0, 0, 0x01}, 7);
	used += 7;
	opt[used++] = DRCOM_DHCP4_OPT_END;

	drcom_dhcp4_pkt_t p;
	int r = drcom_dhcp4_parse(buf, 240 + used, &p);
	CHECK(r == 0, "parse failed: %d", r);
	if (r != 0)
		return;

	CHECK(p.msg_type == DRCOM_DHCP4_MSG_REQUEST, "msg_type %d", p.msg_type);
	CHECK(p.requested_ip == 0x0a010203u, "requested_ip 0x%x", p.requested_ip);
	CHECK(p.server_id == 0x0a010201u, "server_id 0x%x", p.server_id);
	CHECK(!p.broadcast, "broadcast flag should be clear");
	CHECK(p.has_client_id && p.client_id_len == 7, "client-id");
}

static void test_parse_malformed(void)
{
	drcom_dhcp4_pkt_t p;
	int r;

	/* Short buffer / NULL out. */
	CHECK(drcom_dhcp4_parse(discover, 239, &p) < 0, "short buffer accepted");
	CHECK(drcom_dhcp4_parse(discover, sizeof(discover), NULL) < 0, "NULL out accepted");

	/* Wrong op / bad magic. */
	/* Room for the overlong client-id appended below (writes up to
	 * offset 275). */
	uint8_t buf[320];
	memcpy(buf, discover, sizeof(discover));
	buf[0] = DRCOM_DHCP4_BOOTREPLY;
	CHECK(drcom_dhcp4_parse(buf, sizeof(buf), &p) < 0, "BOOTREPLY accepted");
	buf[0] = DRCOM_DHCP4_BOOTREQUEST;
	buf[236] = 0x99;
	CHECK(drcom_dhcp4_parse(buf, sizeof(buf), &p) < 0, "bad magic accepted");

	/* Option length runs past the buffer end. */
	memcpy(buf, discover, sizeof(discover));
	buf[240] = DRCOM_DHCP4_OPT_LEASE_TIME; /* len-4 option */
	buf[241] = 200;						   /* 200 > remaining */
	CHECK(drcom_dhcp4_parse(buf, 243, &p) < 0, "overlong option accepted");

	/* Option header cut: code byte without a length byte. */
	memcpy(buf, discover, sizeof(discover));
	CHECK(drcom_dhcp4_parse(buf, 241, &p) < 0, "option header cut accepted");

	/* msg_type with wrong length. */
	memcpy(buf, discover, sizeof(discover));
	buf[240] = DRCOM_DHCP4_OPT_MSG_TYPE;
	buf[241] = 2;
	buf[242] = 1;
	buf[243] = 1;
	CHECK(drcom_dhcp4_parse(buf, 245, &p) < 0, "bad msg_type length accepted");

	/* BOOTP without option 53 parses fine with msg_type == -1. */
	memcpy(buf, discover, sizeof(discover));
	buf[240] = DRCOM_DHCP4_OPT_END;
	r = drcom_dhcp4_parse(buf, 241, &p);
	CHECK(r == 0, "plain BOOTP rejected");
	CHECK(p.msg_type == -1, "BOOTP msg_type should be -1, got %d", p.msg_type);

	/* An overlong client-id is ignored (falls back to chaddr), not
	 * rejected. */
	memcpy(buf, discover, sizeof(discover));
	buf[240] = DRCOM_DHCP4_OPT_CLIENT_ID;
	buf[241] = 33; /* > DRCOM_DHCP4_CLIENT_ID_MAX */
	for (unsigned i = 0; i < 33; i++)
		buf[242 + i] = (uint8_t)i;
	buf[242 + 33] = DRCOM_DHCP4_OPT_END;
	r = drcom_dhcp4_parse(buf, 242 + 34, &p);
	CHECK(r == 0, "overlong client-id rejected outright");
	CHECK(!p.has_client_id, "overlong client-id must be ignored");
}

/** Walk @p payload's options; for each known option call back with the
 *  code, data pointer and length. */
struct opt_seen {
	bool seen[256];
};

static void walk_opts(const uint8_t *payload, size_t len, struct opt_seen *seen)
{
	const uint8_t *p = payload + 240;
	size_t rem = len - 240;
	while (rem > 0 && *p != DRCOM_DHCP4_OPT_END) {
		uint8_t code = *p++;
		rem--;
		if (code == DRCOM_DHCP4_OPT_PAD)
			continue;
		uint8_t olen = *p++;
		rem--;
		if (olen > rem)
			break; /* malformed: stop walking */
		seen->seen[code] = true;
		p += olen;
		rem -= olen;
	}
}

static void test_build_offer(void)
{
	drcom_dhcp4_pkt_t req;
	CHECK(drcom_dhcp4_parse(discover, sizeof(discover), &req) == 0, "parse");

	static const uint8_t chaddr[16] = {0x02, 0, 0, 0, 0, 0x01};
	static const uint32_t dns[1] = {0x0a0a0a0a}; /* 10.10.10.10 */
	/* Full request list: everything we may emit. */
	static const uint8_t prl[7] = {DRCOM_DHCP4_OPT_MASK,
								   DRCOM_DHCP4_OPT_ROUTER,
								   DRCOM_DHCP4_OPT_DNS,
								   DRCOM_DHCP4_OPT_DOMAIN_NAME,
								   DRCOM_DHCP4_OPT_BROADCAST,
								   DRCOM_DHCP4_OPT_RENEWAL,
								   DRCOM_DHCP4_OPT_REBINDING};

	drcom_dhcp4_reply_t r = {
		.msg_type = DRCOM_DHCP4_MSG_OFFER,
		.xid = req.xid,
		.flags = req.flags,
		.yiaddr = 0x0a010203, /* 10.1.2.3 */
		.chaddr = chaddr,
		.htype = 1,
		.hlen = 6,
		.server_id = 0x0a010201, /* 10.1.2.1 */
		.has_lease = true,
		.lease_sec = 43200,
		.has_mask = true,
		.mask = 0xffffff00,
		.has_router = true,
		.router = 0x0a010201,
		.n_dns = 1,
		.dns = dns,
		.domain_name = "example.org",
		.has_broadcast = true,
		.broadcast = 0x0a0102ff,
		.prl = prl,
		.n_prl = sizeof(prl),
		.max_msg_size = 576,
	};

	uint8_t out[548];
	size_t n = drcom_dhcp4_build(out, sizeof(out), &r);
	CHECK(n > 240, "build failed (%zu)", n);
	if (n <= 240)
		return;

	/* Header fields. */
	const struct drcom_dhcp4_hdr *h = (const struct drcom_dhcp4_hdr *)out;
	CHECK(h->op == DRCOM_DHCP4_BOOTREPLY, "op %u", h->op);
	CHECK(h->xid == htonl(req.xid), "xid not copied");
	CHECK(h->yiaddr == htonl(0x0a010203), "yiaddr");
	CHECK(memcmp(h->chaddr, chaddr, 16) == 0, "chaddr not copied");
	CHECK(ntohl(h->magic) == DRCOM_DHCP4_MAGIC, "magic");

	/* Every option that was requested and configured is present. */
	struct opt_seen seen = {0};
	walk_opts(out, n, &seen);
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MSG_TYPE], "53 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_SERVER_ID], "54 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_LEASE_TIME], "51 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MASK], "1 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_ROUTER], "3 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_DNS], "6 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_DOMAIN_NAME], "15 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_BROADCAST], "28 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_RENEWAL], "58 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_REBINDING], "59 missing");

	/* Byte-verify the option values (a handful of spot checks). */
	const uint8_t *p = out + 240;
	size_t rem = n - 240;
	uint32_t lease = 0, t1 = 0, t2 = 0;
	while (rem > 0 && *p != DRCOM_DHCP4_OPT_END) {
		uint8_t code = *p++;
		rem--;
		if (code == DRCOM_DHCP4_OPT_PAD)
			continue;
		uint8_t olen = *p++;
		rem--;
		if (olen > rem)
			break;
		if (code == DRCOM_DHCP4_OPT_LEASE_TIME && olen == 4) {
			memcpy(&lease, p, 4);
			lease = ntohl(lease);
		} else if (code == DRCOM_DHCP4_OPT_RENEWAL && olen == 4) {
			memcpy(&t1, p, 4);
			t1 = ntohl(t1);
		} else if (code == DRCOM_DHCP4_OPT_REBINDING && olen == 4) {
			memcpy(&t2, p, 4);
			t2 = ntohl(t2);
		}
		p += olen;
		rem -= olen;
	}
	CHECK(lease == 43200, "lease %u", lease);
	CHECK(t1 == 21600, "T1 %u (want lease/2)", t1);
	CHECK(t2 == 37800, "T2 %u (want 7*lease/8)", t2);

	/* Explicit T1/T2 override the RFC defaults. */
	r.renewal_sec = 100;
	r.rebinding_sec = 200;
	n = drcom_dhcp4_build(out, sizeof(out), &r);
	CHECK(n > 240, "rebuild failed");
	t1 = t2 = 0;
	p = out + 240;
	rem = n - 240;
	while (rem > 0 && *p != DRCOM_DHCP4_OPT_END) {
		uint8_t code = *p++;
		rem--;
		if (code == DRCOM_DHCP4_OPT_PAD)
			continue;
		uint8_t olen = *p++;
		rem--;
		if (code == DRCOM_DHCP4_OPT_RENEWAL && olen == 4) {
			memcpy(&t1, p, 4);
			t1 = ntohl(t1);
		} else if (code == DRCOM_DHCP4_OPT_REBINDING && olen == 4) {
			memcpy(&t2, p, 4);
			t2 = ntohl(t2);
		}
		p += olen;
		rem -= olen;
	}
	CHECK(t1 == 100 && t2 == 200, "T1/T2 override %u/%u", t1, t2);
}

static void test_build_prl_filtering(void)
{
	/* PRL {mask, dns}: router, domain and broadcast must be omitted;
	 * the core set stays. */
	static const uint8_t chaddr[16] = {0x02, 0, 0, 0, 0, 0x01};
	static const uint32_t dns[1] = {0x0a0a0a0a};
	static const uint8_t prl[2] = {DRCOM_DHCP4_OPT_MASK, DRCOM_DHCP4_OPT_DNS};

	drcom_dhcp4_reply_t r = {
		.msg_type = DRCOM_DHCP4_MSG_ACK,
		.xid = 1,
		.yiaddr = 0x0a010203,
		.chaddr = chaddr,
		.htype = 1,
		.hlen = 6,
		.server_id = 0x0a010201,
		.has_lease = true,
		.lease_sec = 43200,
		.has_mask = true,
		.mask = 0xffffff00,
		.has_router = true,
		.router = 0x0a010201,
		.n_dns = 1,
		.dns = dns,
		.domain_name = "example.org",
		.has_broadcast = true,
		.broadcast = 0x0a0102ff,
		.prl = prl,
		.n_prl = sizeof(prl),
	};

	uint8_t out[548];
	size_t n = drcom_dhcp4_build(out, sizeof(out), &r);
	CHECK(n > 240, "build failed");

	struct opt_seen seen = {0};
	walk_opts(out, n, &seen);
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MSG_TYPE], "core 53 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_SERVER_ID], "core 54 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_LEASE_TIME], "core 51 missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MASK], "mask (requested) missing");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_DNS], "dns (requested) missing");
	CHECK(!seen.seen[DRCOM_DHCP4_OPT_ROUTER], "router emitted despite PRL");
	CHECK(!seen.seen[DRCOM_DHCP4_OPT_DOMAIN_NAME], "domain emitted despite PRL");
	CHECK(!seen.seen[DRCOM_DHCP4_OPT_BROADCAST], "broadcast emitted despite PRL");
	CHECK(!seen.seen[DRCOM_DHCP4_OPT_RENEWAL], "T1 emitted despite PRL");
}

static void test_build_no_prl(void)
{
	/* Without a PRL the standard set applies. */
	static const uint8_t chaddr[16] = {0x02, 0, 0, 0, 0, 0x01};
	drcom_dhcp4_reply_t r = {
		.msg_type = DRCOM_DHCP4_MSG_ACK,
		.xid = 1,
		.yiaddr = 0x0a010203,
		.chaddr = chaddr,
		.htype = 1,
		.hlen = 6,
		.server_id = 0x0a010201,
		.has_lease = true,
		.lease_sec = 43200,
		.has_mask = true,
		.mask = 0xffffff00,
		.has_router = true,
		.router = 0x0a010201,
		.has_broadcast = true,
		.broadcast = 0x0a0102ff,
	};

	uint8_t out[548];
	size_t n = drcom_dhcp4_build(out, sizeof(out), &r);
	CHECK(n > 240, "build failed");

	struct opt_seen seen = {0};
	walk_opts(out, n, &seen);
	CHECK(seen.seen[DRCOM_DHCP4_OPT_ROUTER], "router missing without PRL");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_BROADCAST], "broadcast missing without PRL");
}

static void test_build_size_trim(void)
{
	/* A tight Maximum Message Size (the 576 floor) must not lose the
	 * core set; a tiny buffer must be refused outright. */
	static const uint8_t chaddr[16] = {0x02, 0, 0, 0, 0, 0x01};
	static const uint32_t dns[4] = {1, 2, 3, 4};
	drcom_dhcp4_reply_t r = {
		.msg_type = DRCOM_DHCP4_MSG_ACK,
		.xid = 1,
		.yiaddr = 0x0a010203,
		.chaddr = chaddr,
		.htype = 1,
		.hlen = 6,
		.server_id = 0x0a010201,
		.has_lease = true,
		.lease_sec = 43200,
		.has_mask = true,
		.mask = 0xffffff00,
		.has_router = true,
		.router = 0x0a010201,
		.n_dns = 4,
		.dns = dns,
		.domain_name = "example.org",
		.has_broadcast = true,
		.broadcast = 0x0a0102ff,
		.max_msg_size = 576, /* minimum: 548-byte payload budget */
	};

	uint8_t out[548];
	size_t n = drcom_dhcp4_build(out, sizeof(out), &r);
	CHECK(n > 240 && n <= 548, "build %zu out of budget", n);

	struct opt_seen seen = {0};
	walk_opts(out, n, &seen);
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MSG_TYPE], "core 53 trimmed");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_SERVER_ID], "core 54 trimmed");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_LEASE_TIME], "core 51 trimmed");
	CHECK(seen.seen[DRCOM_DHCP4_OPT_MASK], "core 1 trimmed");

	/* Caps smaller than the core set: refused rather than truncated. */
	CHECK(drcom_dhcp4_build(out, 250, &r) == 0, "small cap accepted");
	CHECK(drcom_dhcp4_build(out, 240, &r) == 0, "header-only cap accepted");
	CHECK(drcom_dhcp4_build(NULL, 548, &r) == 0, "NULL out accepted");
	CHECK(drcom_dhcp4_build(out, sizeof(out), NULL) == 0, "NULL opts accepted");
}

static void test_ip_frame(void)
{
	static const uint8_t chaddr[16] = {0x02, 0, 0, 0, 0, 0x01};
	drcom_dhcp4_reply_t r = {
		.msg_type = DRCOM_DHCP4_MSG_ACK,
		.xid = 0x12345678,
		.yiaddr = 0x0a010203,
		.chaddr = chaddr,
		.htype = 1,
		.hlen = 6,
		.server_id = 0x0a010201,
		.has_lease = true,
		.lease_sec = 43200,
		.has_mask = true,
		.mask = 0xffffff00,
	};

	uint8_t dhcp[548];
	size_t dn = drcom_dhcp4_build(dhcp, sizeof(dhcp), &r);
	CHECK(dn > 240, "dhcp build");

	uint8_t frame[20 + 8 + 548];
	size_t fn =
		drcom_dhcp4_build_ip(frame, sizeof(frame), 0x0a010201, 0x0a010203, dhcp, dn);
	CHECK(fn == 20 + 8 + dn, "frame size %zu", fn);

	const struct drcom_dhcp4_ip_udp *u = (const struct drcom_dhcp4_ip_udp *)frame;
	CHECK(u->version == 4 && u->ihl == 5, "version/ihl");
	CHECK(ntohs(u->tot_len) == fn, "total length");
	CHECK(u->protocol == 17, "protocol");
	CHECK(ntohs(u->sport) == DRCOM_DHCP4_SERVER_PORT &&
			  ntohs(u->dport) == DRCOM_DHCP4_CLIENT_PORT,
		  "ports");
	CHECK(ntohs(u->len) == 8 + dn, "udp length");
	CHECK(u->udp_check == 0, "udp checksum must be 0");

	/* The IP header checksum verifies: summing over the header including
	 * the stored value must fold to 0xffff. */
	uint32_t sum = 0;
	for (size_t i = 0; i < 20; i += 2) {
		uint16_t v;
		memcpy(&v, frame + i, 2);
		sum += ntohs(v);
	}
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	CHECK(sum == 0xffff, "ip checksum invalid (fold 0x%x)", sum);

	CHECK(memcmp(frame + 28, dhcp, dn) == 0, "payload not copied");
	CHECK(drcom_dhcp4_build_ip(frame, 20, 1, 2, dhcp, dn) == 0, "small cap accepted");
	CHECK(drcom_dhcp4_build_ip(frame, sizeof(frame), 1, 2, dhcp, 0) == 0,
		  "empty payload accepted");
}

static void test_checksum(void)
{
	/* RFC 1071 example: sum 0x0001f203f4f5f6f7 -> checksum 0x220d. */
	static const uint8_t data[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
	uint16_t c = drcom_dhcp4_checksum(data, sizeof(data));
	CHECK(c == 0x220d, "checksum 0x%x (want 0x220d)", c);

	/* Odd length: the trailing byte is padded on the low byte side of a
	 * big-endian 16-bit word, i.e. shifted high: 0x0102 + 0x0300. */
	static const uint8_t odd[] = {0x01, 0x02, 0x03};
	c = drcom_dhcp4_checksum(odd, sizeof(odd));
	CHECK(c == 0xfbfd, "odd checksum 0x%x (want 0xfbfd)", c);

	CHECK(drcom_dhcp4_checksum(data, 0) == 0xffff, "empty buffer checksum");
}

int main(void)
{
	test_parse_discover();
	test_parse_request();
	test_parse_malformed();
	test_build_offer();
	test_build_prl_filtering();
	test_build_no_prl();
	test_build_size_trim();
	test_ip_frame();
	test_checksum();

	if (failures == 0) {
		printf("test_dhcp4pkt: PASS\n");
		return 0;
	}
	printf("test_dhcp4pkt: %d FAILURES\n", failures);
	return 1;
}
