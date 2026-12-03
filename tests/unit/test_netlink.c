/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file test_netlink.c
 * @brief Unit tests for the netlink link-state monitoring module.
 *
 * Tests the query function (drcom_netlink_query_link) against well-known
 * interfaces.  The full RTMGRP_LINK notification path requires root
 * privileges to toggle an interface and is exercised by the E2E test
 * suite instead.
 */
#include "netlink.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h> /* if_nametoindex; no linux/if.h here */
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <systemd/sd-event.h>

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

static void test_query_loopback(void)
{
	/* The loopback interface is always UP and has carrier. */
	int r = drcom_netlink_query_link("lo");
	if (r < 0) {
		/* In some sandboxes lo might not be accessible via ioctl;
		 * skip rather than fail. */
		fprintf(stderr, "SKIP: cannot query lo: %s\n", strerror(-r));
		return;
	}
	CHECK(r == 1, "lo should be up, got %d", r);
}

static void test_query_nonexistent(void)
{
	int r = drcom_netlink_query_link("this_iface_does_not_exist");
	CHECK(r < 0, "nonexistent interface should return error, got %d", r);
}

static void test_query_empty_name(void)
{
	int r = drcom_netlink_query_link("");
	CHECK(r < 0, "empty interface name should return error, got %d", r);
	CHECK(r == -EINVAL, "empty name should return -EINVAL, got %d", r);
}

static void test_netlink_new_free(void)
{
	/* Verify that we can create and destroy a netlink monitor without
	 * a real event loop (the IO source is registered but never fires). */
	sd_event *event = NULL;
	if (sd_event_default(&event) < 0 || !event) {
		fprintf(stderr, "SKIP: cannot create sd_event\n");
		return;
	}

	drcom_netlink_t *nl = NULL;
	int r = drcom_netlink_new(&nl, event, NULL, NULL);
	CHECK(r == 0, "drcom_netlink_new failed: %s", strerror(-r));
	if (r == 0) {
		CHECK(nl != NULL, "nl should be non-NULL on success");
		drcom_netlink_free(nl);
	}

	sd_event_unref(event);
}

static void test_get_linklocal(void)
{
	struct in6_addr a;
	/* lo only has ::1, which is not link-local: expect -ENOENT. */
	int r = drcom_netlink_get_linklocal("lo", &a);
	CHECK(r == -ENOENT, "lo link-local: expected -ENOENT, got %d", r);

	r = drcom_netlink_get_linklocal("this_iface_does_not_exist", &a);
	CHECK(r == -ENODEV, "bad iface: expected -ENODEV, got %d", r);
	CHECK(drcom_netlink_get_linklocal("", &a) == -EINVAL, "empty name accepted");
	CHECK(drcom_netlink_get_linklocal(NULL, &a) == -EINVAL, "NULL name accepted");
	CHECK(drcom_netlink_get_linklocal("lo", NULL) == -EINVAL, "NULL out accepted");
}

static void count_cb(int ifindex,
					 const struct in6_addr *addr,
					 bool is_proxy,
					 int state,
					 bool removed,
					 void *userdata)
{
	(void)ifindex;
	(void)addr;
	(void)is_proxy;
	(void)state;
	(void)removed;
	*(int *)userdata += 1;
}

static void test_dump_neigh(void)
{
	/* Dump must succeed without root; entries (if any) are counted. */
	static int count;
	count = 0;
	int r = drcom_netlink_dump_neigh(0, count_cb, &count);
	CHECK(r == 0, "dump_neigh failed: %d (%s)", r, strerror(-r));
	CHECK(drcom_netlink_dump_neigh(0, NULL, NULL) == -EINVAL, "NULL cb accepted");
	printf("dumped %d neighbor entries\n", count);
}

static void test_neigh_proxy_route_host(void)
{
	if (geteuid() != 0) {
		fprintf(stderr,
				"SKIP: proxy neigh/route tests need CAP_NET_ADMIN (E2E covers them)\n");
		return;
	}
	int lo = (int)if_nametoindex("lo");
	struct in6_addr a;
	inet_pton(AF_INET6, "fe80::54321", &a);

	int r = drcom_netlink_neigh_proxy(lo, &a, true);
	CHECK(r == 0, "neigh_proxy add failed: %d (%s)", r, strerror(-r));
	r = drcom_netlink_neigh_proxy(lo, &a, true);
	CHECK(r == 0, "neigh_proxy idempotent add failed: %d", r);
	r = drcom_netlink_neigh_proxy(lo, &a, false);
	CHECK(r == 0, "neigh_proxy del failed: %d", r);
	r = drcom_netlink_neigh_proxy(lo, &a, false);
	CHECK(r == 0, "neigh_proxy del of missing entry failed: %d", r);

	r = drcom_netlink_route_host(lo, &a, true);
	CHECK(r == 0, "route_host add failed: %d (%s)", r, strerror(-r));
	r = drcom_netlink_route_host(lo, &a, false);
	CHECK(r == 0, "route_host del failed: %d", r);
	r = drcom_netlink_route_host(lo, &a, false);
	CHECK(r == 0, "route_host del of missing entry failed: %d", r);
}

int main(void)
{
	test_query_loopback();
	test_query_nonexistent();
	test_query_empty_name();
	test_netlink_new_free();
	test_get_linklocal();
	test_dump_neigh();
	test_neigh_proxy_route_host();

	if (failures == 0) {
		printf("test_netlink: PASS\n");
		return 0;
	}
	printf("test_netlink: %d FAILURES\n", failures);
	return 1;
}
