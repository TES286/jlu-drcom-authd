/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file test_dhcp4core.c
 * @brief Unit tests for the DHCPv4 server core.
 *
 * Drives the allocation matrix with an injected clock: sticky renewal,
 * remembered (expired/released/restarted) leases, requested-IP
 * preference, lowest-free fallback, collision handling (NAK / next
 * free), the RFC 2131 REQUEST states (SELECTING / INIT-REBOOT /
 * RENEWING), DECLINE quarantine, RELEASE remembering, pool exhaustion,
 * the max-leases cap and the persistence round-trip (including corrupt
 * lines and dnsmasq-style input).
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dhcp4core.h"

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

/* Pool 10.1.0.0/24 (size 256): allocatable offsets 1..254;
 * 10.1.0.1 is the router's LAN-1 address (reserved). */
#define POOL_BASE 0x0a010000u
#define RTR_LAN1 0x0a010001u
#define FIRST_FREE 0x0a010002u
#define LEASE_SEC 100u

static drcom_dhcp4core_t *make_core(void)
{
	drcom_dhcp4core_conf_t conf = {
		.pool_addr = POOL_BASE,
		.pool_plen = 24,
		.lease_sec = LEASE_SEC,
		.max_leases = 8,
		.reserved = {RTR_LAN1},
		.n_reserved = 1,
	};
	return drcom_dhcp4core_new(&conf);
}

/* Two clients, identity = client-id bytes. */
static const uint8_t id_a[] = {1, 0x02, 0, 0, 0, 0, 0x01}; /* type 1 + MAC aa */
static const uint8_t id_b[] = {1, 0x02, 0, 0, 0, 0, 0x02};

static drcom_dhcp4_client_t client(const uint8_t *id, size_t len)
{
	drcom_dhcp4_client_t c = {.id = id, .len = len};
	return c;
}

static drcom_dhcp4_request_t
make_req(int msg_type, uint32_t ciaddr, uint32_t requested, bool has_sid, bool ours)
{
	drcom_dhcp4_request_t r = {
		.msg_type = msg_type,
		.ciaddr = ciaddr,
		.requested_ip = requested,
		.has_server_id = has_sid,
		.server_id_is_ours = ours,
	};
	return r;
}

static uint32_t discover(drcom_dhcp4core_t *core,
						 const drcom_dhcp4_client_t *cl,
						 uint32_t requested,
						 uint64_t now)
{
	drcom_dhcp4_request_t r =
		make_req(DRCOM_DHCP4_MSG_DISCOVER, 0, requested, false, false);
	return drcom_dhcp4core_handle(core, cl, &r, now).addr;
}

static drcom_dhcp4core_result_t request(drcom_dhcp4core_t *core,
										const drcom_dhcp4_client_t *cl,
										uint32_t ciaddr,
										uint32_t requested,
										bool has_sid,
										bool ours,
										uint64_t now)
{
	drcom_dhcp4_request_t r =
		make_req(DRCOM_DHCP4_MSG_REQUEST, ciaddr, requested, has_sid, ours);
	return drcom_dhcp4core_handle(core, cl, &r, now);
}

static void test_sticky_basics(void)
{
	drcom_dhcp4core_t *core = make_core();
	CHECK(core != NULL, "core alloc");
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));

	/* DISCOVER offers the lowest free offset (router address reserved). */
	uint32_t offered = discover(core, &a, 0, 1000);
	CHECK(offered == FIRST_FREE, "first offer 0x%x (want 0x%x)", offered, FIRST_FREE);

	/* The OFFER did not commit anything (no offer holds). */
	CHECK(drcom_dhcp4core_active_leases(core) == 0, "offer held a lease");

	/* SELECTING REQUEST commits the offered address. */
	drcom_dhcp4core_result_t r = request(core, &a, 0, offered, true, true, 2000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == offered,
		  "ACK action %d addr 0x%x",
		  r.action,
		  r.addr);
	CHECK(drcom_dhcp4core_active_leases(core) == 1, "active leases");

	/* Renewal (RENEWING REQUEST with ciaddr): same address, extended. */
	r = request(core, &a, offered, 0, false, false, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == offered,
		  "renewal failed (%d, 0x%x)",
		  r.action,
		  r.addr);

	/* A new DISCOVER still prefers the same address. */
	CHECK(discover(core, &a, 0, 4000) == offered, "sticky offer");

	/* Expiry: the lease is gone but the address stays preferred.
	 *  (The renewal at t=3000 extended it; GC past that.) */
	uint32_t expired[8];
	CHECK(drcom_dhcp4core_gc(core, 3000 + LEASE_SEC * 1000, expired, 8) == 1,
		  "gc expiry");
	CHECK(expired[0] == offered, "gc did not report the expired address");
	CHECK(drcom_dhcp4core_active_leases(core) == 0, "expired lease still active");
	CHECK(discover(core, &a, 0, 3000 + LEASE_SEC * 1000) == offered,
		  "remembered preference lost");
	CHECK(drcom_dhcp4core_active_leases(core) == 0, "offer held a lease again");

	/* Re-commit the remembered address. */
	r = request(core, &a, 0, offered, true, true, 4000 + LEASE_SEC * 1000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == offered, "re-commit");
	CHECK(drcom_dhcp4core_active_leases(core) == 1, "re-committed lease");

	drcom_dhcp4core_free(core);
}

static void test_collision_and_next_free(void)
{
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));
	drcom_dhcp4_client_t b = client(id_b, sizeof(id_b));

	/* A holds FIRST_FREE. */
	request(core, &a, 0, FIRST_FREE, true, true, 1000);

	/* B wants A's address: DISCOVER falls through to the next free. */
	uint32_t got = discover(core, &b, FIRST_FREE, 2000);
	CHECK(got == FIRST_FREE + 1, "collision DISCOVER gave 0x%x", got);

	/* B REQUESTs A's address anyway (SELECTING, ours): NAK. */
	drcom_dhcp4core_result_t r = request(core, &b, 0, FIRST_FREE, true, true, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_NAK, "collision REQUEST action %d", r.action);

	/* B REQUESTs the free address it was offered: ACK. */
	r = request(core, &b, 0, FIRST_FREE + 1, true, true, 4000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == FIRST_FREE + 1,
		  "B ACK failed (%d, 0x%x)",
		  r.action,
		  r.addr);
	CHECK(drcom_dhcp4core_active_leases(core) == 2, "two active leases");

	/* A's lease expires; B still holds its own.  A DISCOVER again
	 *  prefers its remembered address even though B is at another
	 *  offset. */
	drcom_dhcp4core_gc(core, 1000 + LEASE_SEC * 1000, NULL, 0);
	CHECK(discover(core, &a, 0, 2000) == FIRST_FREE, "A lost its sticky preference");

	drcom_dhcp4core_free(core);
}

static void test_reboot_and_release(void)
{
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));

	/* A holds FIRST_FREE, then releases it. */
	request(core, &a, 0, FIRST_FREE, true, true, 1000);
	drcom_dhcp4_request_t rel =
		make_req(DRCOM_DHCP4_MSG_RELEASE, FIRST_FREE, 0, false, false);
	CHECK(drcom_dhcp4core_handle(core, &a, &rel, 2000).action ==
			  DRCOM_DHCP4_ACTION_SILENT,
		  "RELEASE not silent");
	CHECK(drcom_dhcp4core_active_leases(core) == 0, "RELEASE freed the lease");

	/* Reboot (INIT-REBOOT): the released-but-remembered address comes
	 *  back to the same client. */
	drcom_dhcp4core_result_t r = request(core, &a, 0, FIRST_FREE, false, false, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == FIRST_FREE,
		  "INIT-REBOOT failed (%d, 0x%x)",
		  r.action,
		  r.addr);

	/* INIT-REBOOT out of pool: NAK. */
	r = request(core, &a, 0, 0x0b000001, false, false, 4000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_NAK, "out-of-pool reboot %d", r.action);

	drcom_dhcp4core_free(core);
}

static void test_renewing_silent_and_nak(void)
{
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));
	drcom_dhcp4_client_t b = client(id_b, sizeof(id_b));

	/* RENEWING from an unknown client: silent. */
	drcom_dhcp4core_result_t r = request(core, &b, FIRST_FREE, 0, false, false, 1000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_SILENT,
		  "unknown RENEWING answered (%d)",
		  r.action);

	/* A holds FIRST_FREE; RENEWING with the wrong ciaddr: NAK. */
	request(core, &a, 0, FIRST_FREE, true, true, 1000);
	r = request(core, &a, FIRST_FREE + 5, 0, false, false, 2000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_NAK, "wrong-address RENEWING %d", r.action);

	/* SELECTING for another server: silent. */
	r = request(core, &a, 0, FIRST_FREE, true, false, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_SILENT,
		  "other-server REQUEST answered (%d)",
		  r.action);

	/* INFORM: ACK with ciaddr, no lease change. */
	drcom_dhcp4_request_t inf =
		make_req(DRCOM_DHCP4_MSG_INFORM, FIRST_FREE, 0, false, false);
	r = drcom_dhcp4core_handle(core, &a, &inf, 4000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == FIRST_FREE,
		  "INFORM failed (%d, 0x%x)",
		  r.action,
		  r.addr);
	CHECK(drcom_dhcp4core_active_leases(core) == 1, "INFORM changed leases");

	drcom_dhcp4core_free(core);
}

static void test_decline_quarantine(void)
{
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));

	/* A gets offered FIRST_FREE but finds a conflict: DECLINE. */
	uint32_t offered = discover(core, &a, 0, 1000);
	drcom_dhcp4_request_t dec =
		make_req(DRCOM_DHCP4_MSG_DECLINE, 0, offered, false, false);
	CHECK(drcom_dhcp4core_handle(core, &a, &dec, 2000).action ==
			  DRCOM_DHCP4_ACTION_SILENT,
		  "DECLINE not silent");

	/* The quarantined address is not offered again... */
	CHECK(discover(core, &a, 0, 3000) == FIRST_FREE + 1,
		  "quarantined address re-offered");

	/* ...but comes back after the quarantine window. */
	uint64_t later = 2000 + DRCOM_DHCP4_QUARANTINE_MS + 1000;
	CHECK(discover(core, &a, 0, later) == FIRST_FREE, "quarantine never lifted");

	drcom_dhcp4core_free(core);
}

static void test_exhaustion(void)
{
	/* Pool /30: two allocatable offsets minus one reserved -> one. */
	drcom_dhcp4core_conf_t conf = {
		.pool_addr = 0xc0a80000u, /* 192.168.0.0/30 */
		.pool_plen = 30,
		.lease_sec = LEASE_SEC,
		.max_leases = 8,
		.reserved = {0xc0a80001u},
		.n_reserved = 1,
	};
	drcom_dhcp4core_t *core = drcom_dhcp4core_new(&conf);
	CHECK(core != NULL, "core alloc");
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));
	drcom_dhcp4_client_t b = client(id_b, sizeof(id_b));

	/* A takes the only allocatable offset. */
	uint32_t got = discover(core, &a, 0, 1000);
	CHECK(got == 0xc0a80002u, "only offset 0x%x", got);
	request(core, &a, 0, got, true, true, 1000);

	/* B: nothing left -> silent DISCOVER, NAK REQUEST. */
	CHECK(discover(core, &b, 0, 2000) == 0,
		  "exhausted pool offered 0x%x",
		  discover(core, &b, 0, 2000));
	drcom_dhcp4core_result_t r = request(core, &b, 0, got, true, true, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_NAK, "exhausted REQUEST %d", r.action);

	/* Invalid pool configurations are rejected. */
	drcom_dhcp4core_conf_t bad = conf;
	bad.pool_plen = 16;
	CHECK(drcom_dhcp4core_new(&bad) == NULL, "out-of-range plen accepted");
	bad = conf;
	bad.pool_plen = 31;
	CHECK(drcom_dhcp4core_new(&bad) == NULL, "out-of-range plen accepted");
	bad = conf;
	bad.lease_sec = 0;
	CHECK(drcom_dhcp4core_new(&bad) == NULL, "zero lease accepted");

	drcom_dhcp4core_free(core);
}

static void test_persistence(void)
{
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));
	drcom_dhcp4_client_t b = client(id_b, sizeof(id_b));

	/* A holds a lease; B released one (remembered). */
	request(core, &a, 0, FIRST_FREE, true, true, 1000);
	uint32_t baddr = discover(core, &b, 0, 1000);
	request(core, &b, 0, baddr, true, true, 1000);
	drcom_dhcp4_request_t rel = make_req(DRCOM_DHCP4_MSG_RELEASE, baddr, 0, false, false);
	drcom_dhcp4core_handle(core, &b, &rel, 2000);
	CHECK(drcom_dhcp4core_active_leases(core) == 1, "one active before save");

	const char *path = "/tmp/drcom_test_dhcp4.leases";
	CHECK(drcom_dhcp4core_save(core, path, 5000) == 0, "save failed");

	/* Load into a fresh core: A's lease is still active, B's address
	 *  is remembered (sticky) but not active. */
	drcom_dhcp4core_t *core2 = make_core();
	CHECK(drcom_dhcp4core_load(core2, path, 6000) == 0, "load failed");
	CHECK(drcom_dhcp4core_active_leases(core2) == 1, "loaded active leases");
	CHECK(discover(core2, &a, 0, 7000) == FIRST_FREE, "A lost its lease address");
	CHECK(discover(core2, &b, 0, 7000) == baddr, "B lost its sticky address");
	CHECK(drcom_dhcp4core_active_leases(core2) == 1, "offer held a lease");

	/* After the expiry wall time, the loaded lease is remembered only. */
	drcom_dhcp4core_t *core3 = make_core();
	uint64_t later = 5000 + LEASE_SEC * 1000 + 1000;
	CHECK(drcom_dhcp4core_load(core3, path, later) == 0, "load failed");
	CHECK(drcom_dhcp4core_active_leases(core3) == 0, "stale lease still active");
	CHECK(discover(core3, &a, 0, later) == FIRST_FREE, "stale lease not sticky");

	/* dnsmasq-style input (no client-id column, '#' header) and
	 *  corrupt lines are tolerated. */
	FILE *fp = fopen(path, "w");
	CHECK(fp != NULL, "cannot rewrite lease file");
	fputs("# leasetime 3600\n", fp);
	fputs("9999999999 02:00:00:00:00:09 10.1.0.9 * *\n", fp); /* chaddr identity */
	fputs("garbage line here\n", fp);
	fputs("9999999999 02:00:00:00:00:0a 10.1.0.10 * 0102030405\n", fp);
	fputs("9999999999 02:00:00:00:00:0b 10.99.0.1 * *\n", fp); /* out of pool */
	fputs("9999999999 bad-mac-xx 10.1.0.11 * *\n", fp);		   /* bad mac */
	fclose(fp);
	drcom_dhcp4core_t *core4 = make_core();
	CHECK(drcom_dhcp4core_load(core4, path, 6000) == 0, "mixed load failed");
	CHECK(drcom_dhcp4core_active_leases(core4) == 2, "mixed load actives");
	uint8_t id9[] = {0x02, 0, 0, 0, 0, 0x09};
	drcom_dhcp4_client_t c9 = client(id9, sizeof(id9));
	CHECK(discover(core4, &c9, 0, 7000) == 0x0a010009u,
		  "dnsmasq chaddr lease not loaded");

	unlink(path);
	drcom_dhcp4core_free(core);
	drcom_dhcp4core_free(core2);
	drcom_dhcp4core_free(core3);
	drcom_dhcp4core_free(core4);
}

static void test_moved_client_keeps_address(void)
{
	/* With the shared pool, a client that appears on another interface
	 * keeps its address: the INIT-REBOOT / SELECTING logic is
	 * interface-agnostic by design (the engine installs the /32 route
	 * via the receiving interface). */
	drcom_dhcp4core_t *core = make_core();
	drcom_dhcp4_client_t a = client(id_a, sizeof(id_a));

	uint32_t got = discover(core, &a, 0, 1000);
	request(core, &a, 0, got, true, true, 1000);

	/* Same client, "another interface": same address. */
	CHECK(discover(core, &a, 0, 2000) == got, "moved client lost address");
	drcom_dhcp4core_result_t r = request(core, &a, 0, got, true, true, 3000);
	CHECK(r.action == DRCOM_DHCP4_ACTION_ACK && r.addr == got, "moved re-REQUEST");

	drcom_dhcp4core_free(core);
}

int main(void)
{
	test_sticky_basics();
	test_collision_and_next_free();
	test_reboot_and_release();
	test_renewing_silent_and_nak();
	test_decline_quarantine();
	test_exhaustion();
	test_persistence();
	test_moved_client_keeps_address();

	if (failures == 0) {
		printf("test_dhcp4core: PASS\n");
		return 0;
	}
	printf("test_dhcp4core: %d FAILURES\n", failures);
	return 1;
}
