/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file test_icmp6.c
 * @brief Unit tests for the ICMPv6 ND parser/builders.
 *
 * Drives drcom_icmp6_* with hand-built golden vectors covering: a full
 * RA (header + SLLA + PIO + MTU) round-trip, the re-origination policy
 * (SLLA replaced, L cleared, M/O cleared, P set, MTU relayed), NS/NA/RS
 * builders, solicited-node computation, and malformed-input rejection.
 */
#include <arpa/inet.h>
#include <netinet/ip6.h>
#include <stdio.h>
#include <string.h>

#include "icmp6.h"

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

/* RA: curhop=64, M=0 O=0, lifetime=1800, reachable=0, retrans=0,
 * SLLA=11:22:33:44:55:66, PIO 2001:db8:dead:beef::/64 L|A valid=14400
 * preferred=7200, MTU=1500. */
static const uint8_t ra_golden[] = {
	0x86, 0x00, 0x00, 0x00, /* type 134, code 0, cksum 0 */
	0x40, 0x00, 0x07, 0x08, /* curhop 64, flags 0, lifetime 1800 */
	0x00, 0x00, 0x00, 0x00, /* reachable 0 */
	0x00, 0x00, 0x00, 0x00, /* retrans 0 */
	0x01, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, /* SLLA */
	0x03, 0x04, 0x40, 0xC0,							/* PIO len 4, plen 64, L|A */
	0x00, 0x00, 0x38, 0x40,							/* valid 14400 */
	0x00, 0x00, 0x1c, 0x20,							/* preferred 7200 */
	0x00, 0x00, 0x00, 0x00,							/* reserved */
	0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* prefix */
	0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc, /* MTU 1500 */
};

static void test_parse_ra(void)
{
	drcom_icmp6_ra_info_t ra;
	int r = drcom_icmp6_parse_ra(ra_golden, sizeof(ra_golden), &ra);
	CHECK(r == 0, "parse_ra failed: %d", r);
	if (r != 0)
		return;

	CHECK(ra.cur_hop_limit == 64, "curhop %u", ra.cur_hop_limit);
	CHECK(ra.flags == 0, "flags 0x%x", ra.flags);
	CHECK(ra.router_lifetime == 1800, "lifetime %u", ra.router_lifetime);
	CHECK(ra.reachable_time == 0 && ra.retrans_timer == 0, "timers");
	CHECK(ra.has_mtu && ra.mtu == 1500, "mtu");
	CHECK(ra.n_prefixes == 1, "prefixes %u", ra.n_prefixes);
	CHECK(!ra.prefixes_overflow, "overflow flag set");

	char buf[64];
	const char *pfx = inet_ntop(AF_INET6, &ra.prefixes[0].prefix, buf, sizeof(buf));
	CHECK(pfx && strcmp(buf, "2001:db8:dead:beef::") == 0, "prefix %s", buf);
	CHECK(ra.prefixes[0].prefix_len == 64, "plen %u", ra.prefixes[0].prefix_len);
	CHECK(ra.prefixes[0].flags ==
			  (DRCOM_ND_OPT_PI_FLAG_ONLINK | DRCOM_ND_OPT_PI_FLAG_AUTO),
		  "pio flags 0x%x",
		  ra.prefixes[0].flags);
	CHECK(ra.prefixes[0].valid_lifetime == 14400,
		  "valid %u",
		  ra.prefixes[0].valid_lifetime);
	CHECK(ra.prefixes[0].preferred_lifetime == 7200,
		  "preferred %u",
		  ra.prefixes[0].preferred_lifetime);
}

/* Same RA re-originated with our policy: SLLA replaced by aa:bb:cc:dd:ee:ff,
 * L cleared (A kept), M/O already 0, P set, MTU relayed. */
static const uint8_t ra_expected[] = {
	0x86, 0x00, 0x00, 0x00, 0x40, 0x04, 0x07, 0x08, /* flags: P bit set */
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0xaa, 0xbb,
	0xcc, 0xdd, 0xee, 0xff, /* our SLLA */
	0x03, 0x04, 0x40, 0x40, /* PIO: L cleared, A kept */
	0x00, 0x00, 0x38, 0x40, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x00, 0x00, 0x00,
	0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc,
};

static void test_build_ra(void)
{
	drcom_icmp6_ra_info_t ra;
	int r = drcom_icmp6_parse_ra(ra_golden, sizeof(ra_golden), &ra);
	CHECK(r == 0, "parse for build failed: %d", r);
	if (r != 0)
		return;

	static const uint8_t our_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	drcom_icmp6_ra_build_opts_t opts = {
		.set_proxy_flag = true,
		.clear_onlink = true,
		.clear_managed_other = true,
		.relay_mtu = true,
		.include_slla = true,
		.slla = our_mac,
	};

	uint8_t out[128];
	size_t n = drcom_icmp6_build_ra(out, sizeof(out), &ra, &opts);
	CHECK(n == sizeof(ra_expected),
		  "built %zu bytes, expected %zu",
		  n,
		  sizeof(ra_expected));
	if (n != sizeof(ra_expected))
		return;
	CHECK(memcmp(out, ra_expected, n) == 0, "built RA bytes mismatch");

	/* Too-small buffer must refuse rather than truncate. */
	CHECK(drcom_icmp6_build_ra(out, 8, &ra, &opts) == 0, "small cap accepted");
}

static void test_build_ra_managed_flags(void)
{
	/* M|O set upstream must be cleared when clear_managed_other. */
	drcom_icmp6_ra_info_t ra = {
		.cur_hop_limit = 64,
		.flags = DRCOM_ND_RA_FLAG_MANAGED | DRCOM_ND_RA_FLAG_OTHER,
		.router_lifetime = 100,
		.n_prefixes = 0,
	};
	drcom_icmp6_ra_build_opts_t opts = {
		.set_proxy_flag = true,
		.clear_onlink = true,
		.clear_managed_other = true,
		.relay_mtu = false,
		.include_slla = false,
	};
	uint8_t out[64];
	size_t n = drcom_icmp6_build_ra(out, sizeof(out), &ra, &opts);
	CHECK(n == DRCOM_ND_RA_SIZE, "header only, got %zu", n);
	CHECK(out[5] == DRCOM_ND_RA_FLAG_PROXY, "flags 0x%x (want P only)", out[5]);
}

/* Re-origination with two extra prefixes appended after the relayed PIO:
 * extra PIOs carry the same flag policy (A set, L clear). */
static void test_build_ra_extra_prefixes(void)
{
	drcom_icmp6_ra_info_t ra;
	int r = drcom_icmp6_parse_ra(ra_golden, sizeof(ra_golden), &ra);
	CHECK(r == 0, "parse for build failed: %d", r);
	if (r != 0)
		return;

	drcom_icmp6_extra_prefix_t extras[2];
	inet_pton(AF_INET6, "fd12:3456:789a::", &extras[0].prefix);
	extras[0].prefix_len = 64;
	extras[0].valid_lifetime = 86400;
	extras[0].preferred_lifetime = 14400;
	inet_pton(AF_INET6, "2001:db8:1111:2222::", &extras[1].prefix);
	extras[1].prefix_len = 64;
	extras[1].valid_lifetime = 86400;
	extras[1].preferred_lifetime = 14400;

	static const uint8_t our_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	drcom_icmp6_ra_build_opts_t opts = {
		.set_proxy_flag = true,
		.clear_onlink = true,
		.clear_managed_other = true,
		.relay_mtu = true,
		.include_slla = true,
		.slla = our_mac,
		.extra_prefixes = extras,
		.n_extra_prefixes = 2,
	};

	uint8_t out[256];
	size_t n = drcom_icmp6_build_ra(out, sizeof(out), &ra, &opts);
	size_t want = sizeof(ra_expected) + 2 * DRCOM_ND_OPT_PI_SIZE;
	CHECK(n == want, "built %zu bytes, expected %zu", n, want);
	if (n != want)
		return;

	/* Layout: header, SLLA, relayed PIO, extra PIOs, MTU.  The relayed
	 * part matches ra_expected minus its trailing MTU option. */
	size_t base = sizeof(ra_expected) - DRCOM_ND_OPT_MTU_SIZE;
	CHECK(memcmp(out, ra_expected, base) == 0, "relayed part changed by extras");

	/* Extra PIOs sit right after the relayed PIO, before the MTU. */
	const struct drcom_nd_opt_pi *pi0 = (const struct drcom_nd_opt_pi *)(out + base);
	CHECK(pi0->type == DRCOM_ND_OPT_PI && pi0->len == 4, "extra PIO 0 header");
	CHECK(pi0->prefix_len == 64, "extra PIO 0 plen %u", pi0->prefix_len);
	CHECK(pi0->flags == DRCOM_ND_OPT_PI_FLAG_AUTO,
		  "extra PIO 0 flags 0x%x (want A only)",
		  pi0->flags);
	CHECK(ntohl(pi0->valid_lifetime) == 86400, "extra PIO 0 valid");
	CHECK(ntohl(pi0->preferred_lifetime) == 14400, "extra PIO 0 preferred");
	struct in6_addr want_pfx;
	inet_pton(AF_INET6, "fd12:3456:789a::", &want_pfx);
	CHECK(IN6_ARE_ADDR_EQUAL(&pi0->prefix, &want_pfx), "extra PIO 0 prefix");

	const struct drcom_nd_opt_pi *pi1 =
		(const struct drcom_nd_opt_pi *)(out + base + DRCOM_ND_OPT_PI_SIZE);
	CHECK(pi1->flags == DRCOM_ND_OPT_PI_FLAG_AUTO, "extra PIO 1 flags 0x%x", pi1->flags);
	inet_pton(AF_INET6, "2001:db8:1111:2222::", &want_pfx);
	CHECK(IN6_ARE_ADDR_EQUAL(&pi1->prefix, &want_pfx), "extra PIO 1 prefix");

	/* The MTU option still follows the last extra PIO. */
	const struct drcom_nd_opt_mtu *mtu =
		(const struct drcom_nd_opt_mtu *)(out + base + 2 * DRCOM_ND_OPT_PI_SIZE);
	CHECK(mtu->type == DRCOM_ND_OPT_MTU && ntohl(mtu->mtu) == 1500, "MTU after extras");

	/* The built RA parses back with all three prefixes. */
	drcom_icmp6_ra_info_t back;
	CHECK(drcom_icmp6_parse_ra(out, n, &back) == 0, "round-trip parse failed");
	CHECK(back.n_prefixes == 3, "round-trip prefixes %u", back.n_prefixes);

	/* Too-small buffer must refuse rather than truncate. */
	CHECK(drcom_icmp6_build_ra(out, want - 1, &ra, &opts) == 0, "small cap accepted");
	/* Zero extras with a NULL pointer is fine (backward compatible). */
	opts.extra_prefixes = NULL;
	opts.n_extra_prefixes = 0;
	CHECK(drcom_icmp6_build_ra(out, sizeof(out), &ra, &opts) == sizeof(ra_expected),
		  "no-extras build changed");

	/* Nonzero count with a NULL pointer is refused, not dereferenced. */
	opts.n_extra_prefixes = 2;
	CHECK(drcom_icmp6_build_ra(out, sizeof(out), &ra, &opts) == 0,
		  "NULL extras array accepted");
}

static void test_parse_rs_ns_na(void)
{
	/* RS with SLLA. */
	static const uint8_t rs[] = {0x85,
								 0x00,
								 0x00,
								 0x00,
								 0x00,
								 0x00,
								 0x00,
								 0x00,
								 0x01,
								 0x01,
								 0xde,
								 0xad,
								 0xbe,
								 0xef,
								 0x00,
								 0x01};
	CHECK(drcom_icmp6_parse_rs(rs, sizeof(rs)) == 0, "valid RS rejected");
	CHECK(drcom_icmp6_parse_rs(rs, 7) < 0, "truncated RS accepted");

	/* NS with target 2001:db8::1 + SLLA. */
	static const uint8_t ns[] = {
		0x87, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d,
		0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x01, 0x01, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
	};
	struct in6_addr target;
	const uint8_t *slla = NULL;
	int r = drcom_icmp6_parse_ns(ns, sizeof(ns), &target, &slla);
	CHECK(r == 0, "valid NS rejected: %d", r);
	if (r == 0) {
		char buf[64];
		inet_ntop(AF_INET6, &target, buf, sizeof(buf));
		CHECK(strcmp(buf, "2001:db8::1") == 0, "target %s", buf);
		CHECK(slla != NULL && slla[0] == 0x12 && slla[5] == 0xbc, "SLLA");
	}

	/* NS without options: no SLLA pointer. */
	r = drcom_icmp6_parse_ns(ns, DRCOM_ND_NS_SIZE, &target, &slla);
	CHECK(r == 0 && slla == NULL, "no-SLLA NS: r=%d slla=%p", r, (void *)slla);

	/* NS with multicast target must be rejected (RFC 4861 7.3). */
	uint8_t ns_bad[24];
	memcpy(ns_bad, ns, 24);
	ns_bad[8] = 0xff; /* ff02::1 */
	ns_bad[9] = 0x02;
	memset(ns_bad + 10, 0, 5);
	ns_bad[15] = 1;
	CHECK(drcom_icmp6_parse_ns(ns_bad, sizeof(ns_bad), &target, NULL) < 0,
		  "multicast NS target accepted");
}

static void test_build_ns_na_rs(void)
{
	struct in6_addr target;
	inet_pton(AF_INET6, "2001:db8::1", &target);
	static const uint8_t mac[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

	uint8_t buf[64];
	size_t n = drcom_icmp6_build_ns(buf, sizeof(buf), &target, mac);
	CHECK(n == 32, "NS built %zu", n);
	CHECK(buf[0] == DRCOM_ICMP6_NEIGHBOR_SOLICIT, "NS type");
	CHECK(buf[4] == 0 && buf[7] == 0, "NS reserved zeroed");
	CHECK(memcmp(buf + 8, &target, 16) == 0, "NS target");
	CHECK(buf[24] == DRCOM_ND_OPT_SLLA && buf[25] == 1, "NS SLLA opt");
	CHECK(memcmp(buf + 26, mac, 6) == 0, "NS SLLA mac");

	n = drcom_icmp6_build_ns(buf, sizeof(buf), &target, NULL);
	CHECK(n == 24, "NS without SLLA built %zu", n);

	n = drcom_icmp6_build_na(buf,
							 sizeof(buf),
							 &target,
							 mac,
							 /*solicited=*/true,
							 /*override=*/false,
							 /*router=*/true);
	CHECK(n == 32, "NA built %zu", n);
	const struct drcom_nd_na *na = (const struct drcom_nd_na *)buf;
	CHECK(na->type == DRCOM_ICMP6_NEIGHBOR_ADVERT, "NA type");
	CHECK(na->flags == (DRCOM_ND_NA_FLAG_ROUTER | DRCOM_ND_NA_FLAG_SOLICITED),
		  "NA flags 0x%x",
		  na->flags);
	CHECK(buf[24] == DRCOM_ND_OPT_TLLA && memcmp(buf + 26, mac, 6) == 0, "NA TLLA");

	n = drcom_icmp6_build_rs(buf, sizeof(buf), mac);
	CHECK(n == 16, "RS built %zu", n);
	CHECK(buf[0] == DRCOM_ICMP6_ROUTER_SOLICIT && buf[1] == 0, "RS hdr");
	CHECK(buf[8] == DRCOM_ND_OPT_SLLA && buf[9] == 1, "RS SLLA");

	CHECK(drcom_icmp6_build_na(buf, 20, &target, mac, true, false, false) == 0,
		  "NA small cap accepted");
}

static void test_solicited_node(void)
{
	struct in6_addr addr, out;
	inet_pton(AF_INET6, "2001:db8:0:1:1234:5678:9abc:def0", &addr);
	drcom_icmp6_solicited_node(&addr, &out);
	char buf[64];
	inet_ntop(AF_INET6, &out, buf, sizeof(buf));
	CHECK(strcmp(buf, "ff02::1:ffbc:def0") == 0, "got %s", buf);
}

static void test_parse_ipv6(void)
{
	/* 40-byte header + NS payload from the vector above. */
	uint8_t pkt[40 + 32];
	memset(pkt, 0, 40);
	pkt[0] = 0x60; /* version 6 */
	struct ip6_hdr *h = (struct ip6_hdr *)pkt;
	h->ip6_plen = htons(24);
	h->ip6_nxt = 58; /* ICMPv6 */
	h->ip6_hlim = 255;
	inet_pton(AF_INET6, "fe80::1", &h->ip6_src);
	inet_pton(AF_INET6, "ff02::1:ff00:1", &h->ip6_dst);

	struct in6_addr target;
	inet_pton(AF_INET6, "2001:db8::1", &target);
	uint8_t ns[32];
	CHECK(drcom_icmp6_build_ns(ns, sizeof(ns), &target, NULL) == 24, "helper NS");
	memcpy(pkt + 40, ns, 24);

	drcom_ipv6_pkt_t p;
	int r = drcom_icmp6_parse_ipv6(pkt, sizeof(pkt), &p);
	CHECK(r == 0, "parse_ipv6: %d", r);
	if (r == 0) {
		CHECK(p.hop_limit == 255 && p.next_header == 58, "hdr fields");
		CHECK(p.payload_len == 24 && p.payload == pkt + 40, "payload bounds");
		CHECK(IN6_ARE_ADDR_EQUAL(&p.dst, &h->ip6_dst), "dst");
	}

	/* Truncated (plen larger than buffer). */
	h->ip6_plen = htons(100);
	CHECK(drcom_icmp6_parse_ipv6(pkt, sizeof(pkt), &p) < 0, "truncated accepted");
	/* Short buffer. */
	CHECK(drcom_icmp6_parse_ipv6(pkt, 20, &p) < 0, "short buffer accepted");
	/* Jumbogram. */
	h->ip6_plen = htons(0);
	CHECK(drcom_icmp6_parse_ipv6(pkt, sizeof(pkt), &p) < 0, "jumbogram accepted");
}

static void test_malformed(void)
{
	drcom_icmp6_ra_info_t ra;

	CHECK(drcom_icmp6_parse_ra(ra_golden, 15, &ra) < 0, "short RA accepted");
	CHECK(drcom_icmp6_parse_ra(ra_golden, sizeof(ra_golden), NULL) < 0,
		  "NULL out accepted");

	/* PIO claiming 32 octets but truncated 4 bytes into the option. */
	uint8_t bad[16 + 8 + 4];
	memcpy(bad, ra_golden, sizeof(bad));
	CHECK(drcom_icmp6_parse_ra(bad, sizeof(bad), &ra) < 0, "cut option chain accepted");

	/* Zero-length option: invalid per RFC 4861 4.6. */
	uint8_t zero_len[24];
	memset(zero_len, 0, sizeof(zero_len));
	zero_len[0] = DRCOM_ICMP6_ROUTER_ADVERT;
	CHECK(drcom_icmp6_parse_ra(zero_len, sizeof(zero_len), &ra) < 0,
		  "zero-length option accepted");

	/* Wrong type code. */
	uint8_t wrong[16];
	memcpy(wrong, ra_golden, 16);
	wrong[0] = 136;
	CHECK(drcom_icmp6_parse_ra(wrong, 16, &ra) < 0, "wrong type accepted");

	/* NA length 23 must fail. */
	uint8_t na[24];
	memset(na, 0, sizeof(na));
	na[0] = DRCOM_ICMP6_NEIGHBOR_ADVERT;
	CHECK(drcom_icmp6_parse_na(na, 23, &(struct in6_addr){0}, &(uint8_t){0}, NULL) < 0,
		  "short NA accepted");
}

int main(void)
{
	test_parse_ra();
	test_build_ra();
	test_build_ra_managed_flags();
	test_build_ra_extra_prefixes();
	test_parse_rs_ns_na();
	test_build_ns_na_rs();
	test_solicited_node();
	test_parse_ipv6();
	test_malformed();

	if (failures == 0) {
		printf("test_icmp6: PASS\n");
		return 0;
	}
	printf("test_icmp6: %d FAILURES\n", failures);
	return 1;
}
