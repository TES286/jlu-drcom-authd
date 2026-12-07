/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file test_appconf.c
 * @brief Unit tests for the appconf (config) parser.
 */
#include "appconf.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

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

static void write_tmp(const char *path, const char *content)
{
	FILE *fp = fopen(path, "w");
	CHECK(fp != NULL, "could not write %s", path);
	if (fp) {
		fputs(content, fp);
		fclose(fp);
	}
}

static void test_defaults(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	CHECK(c.port == 61440, "default port should be 61440, got %u", (unsigned)c.port);
	CHECK(c.keepalive_sec == 20, "default keepalive should be 20");
	CHECK(c.recv_timeout_ms == 5000, "default recv timeout should be 5000");
	CHECK(c.restart_backoff_sec == 5, "default restart backoff should be 5");
	CHECK(c.max_keepalive_fails == 5, "default max_keepalive_fails should be 5");
	CHECK(strcmp(c.server, "auth.jlu.edu.cn") == 0, "default server wrong: %s", c.server);
	CHECK(c.log_level == DRCOM_LOG_LEVEL_INFO, "default log level should be INFO");
}

static void test_parse_basic(void)
{
	const char *path = "/tmp/drcom_test_basic.conf";
	write_tmp(path,
			  "# Comment line\n"
			  "[Authentication]\n"
			  "Username = alice\n"
			  "Password = secret\n"
			  "\n"
			  "[Network]\n"
			  "Server = 10.100.61.3\n"
			  "Port = 61440\n"
			  "MAC = aa:bb:cc:dd:ee:ff\n"
			  "Hostname = myhost\n"
			  "\n"
			  "[Daemon]\n"
			  "KeepAliveSec = 30\n"
			  "LogLevel = debug\n"
			  "Foreground = true\n");

	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(strcmp(c.username, "alice") == 0, "username wrong: %s", c.username);
	CHECK(strcmp(c.password, "secret") == 0, "password wrong");
	CHECK(strcmp(c.server, "10.100.61.3") == 0, "server wrong: %s", c.server);
	CHECK(c.port == 61440, "port wrong");
	CHECK(c.mac[0] == 0xaa && c.mac[5] == 0xff, "mac not parsed");
	CHECK(strcmp(c.hostname, "myhost") == 0, "hostname wrong: %s", c.hostname);
	CHECK(c.keepalive_sec == 30, "keepalive wrong");
	CHECK(c.log_level == DRCOM_LOG_LEVEL_DEBUG, "log level wrong");
	CHECK(c.foreground == 1, "foreground should be true");
	unlink(path);
}

static void test_parse_dashed_mac(void)
{
	const char *path = "/tmp/drcom_test_dash.conf";
	write_tmp(path,
			  "[Network]\n"
			  "MAC = aa-bb-cc-dd-ee-ff\n");
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(c.mac[0] == 0xaa && c.mac[5] == 0xff, "dashed mac not parsed");
	unlink(path);
}

static void test_parse_invalid_port(void)
{
	const char *path = "/tmp/drcom_test_inv.conf";
	write_tmp(path,
			  "[Network]\n"
			  "Port = 99999\n");
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r < 0, "invalid port should fail");
	unlink(path);
}

static void test_parse_quoted_value(void)
{
	const char *path = "/tmp/drcom_test_quoted.conf";
	write_tmp(path,
			  "[Authentication]\n"
			  "Username = \"bob\"\n"
			  "Password = 'p@ss with spaces'\n");
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(strcmp(c.username, "bob") == 0, "quoted username wrong: %s", c.username);
	CHECK(strcmp(c.password, "p@ss with spaces") == 0,
		  "quoted password wrong: %s",
		  c.password);
	unlink(path);
}

static void test_password_file(void)
{
	const char *pwfile = "/tmp/drcom_test_pw.txt";
	const char *cfgpath = "/tmp/drcom_test_pw.conf";
	write_tmp(pwfile, "filepassword\n");
	write_tmp(cfgpath,
			  "[Authentication]\n"
			  "Username = carol\n"
			  "PasswordFile = /tmp/drcom_test_pw.txt\n");
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, cfgpath, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(c.password[0] == 0, "password should not be set yet");
	r = drcom_appconf_resolve_password(&c, err, sizeof(err));
	CHECK(r == 0, "resolve_password failed: %s", err);
	CHECK(strcmp(c.password, "filepassword") == 0,
		  "password not loaded from file: %s",
		  c.password);
	unlink(pwfile);
	unlink(cfgpath);
}

static void test_unknown_keys_ignored(void)
{
	const char *path = "/tmp/drcom_test_unk.conf";
	write_tmp(path,
			  "[Authentication]\n"
			  "Username = dave\n"
			  "UnknownKey = whatever\n"
			  "[UnknownSection]\n"
			  "Foo = bar\n");
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "unknown keys should be ignored, got error: %s", err);
	CHECK(strcmp(c.username, "dave") == 0, "username should still be parsed");
	unlink(path);
}

/* ---- drcom_appconf_validate() tests ---- */

static void test_validate_missing_username(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	/* Set password but not username. */
	strncat(c.password, "secret", sizeof(c.password) - 1);
	char err[256] = "";
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "validate should fail with missing username");
	CHECK(strstr(err, "Username") != NULL, "error should mention Username: %s", err);
}

static void test_validate_missing_password(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	/* No password, no password_file. */
	char err[256] = "";
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "validate should fail with missing password");
	CHECK(strstr(err, "Password") != NULL, "error should mention Password: %s", err);
}

static void test_validate_bad_interface(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	strncat(c.interface, "nonexistent_iface_xyz", sizeof(c.interface) - 1);
	char err[256] = "";
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "validate should fail with non-existent interface");
	CHECK(strstr(err, "Interface") != NULL, "error should mention Interface: %s", err);
}

static void test_validate_max_keepalive_fails(void)
{
	/* max_keepalive_fails == 0 is allowed (means "never exit"). */
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	/* Provide a MAC so interface detection is skipped. */
	c.mac[0] = 0xaa;
	c.mac[5] = 0xff;
	c.interface[0] = 0; /* no interface, use explicit MAC */
	c.max_keepalive_fails = 0;
	char err[256] = "";
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r == 0, "max_keepalive_fails=0 should be valid: %s", err);
}

static void test_validate_timing_zero(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.interface[0] = 0;
	c.keepalive_sec = 0;
	char err[256] = "";
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "validate should fail with keepalive_sec=0");
	CHECK(strstr(err, "KeepAliveSec") != NULL,
		  "error should mention KeepAliveSec: %s",
		  err);
}

static void test_validate_credential_limits(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	memset(c.username, 'u', 36);
	memset(c.password, 'p', 16);
	c.mac[0] = 1;
	char err[256];
	CHECK(drcom_appconf_validate(&c, err, sizeof(err)) == 0,
		  "maximum ASCII credentials should validate: %s",
		  err);
	c.password[16] = 'p';
	CHECK(drcom_appconf_validate(&c, err, sizeof(err)) < 0,
		  "17-byte password should be rejected instead of truncated");
	c.password[16] = 0;
	c.username[36] = 'u';
	CHECK(drcom_appconf_validate(&c, err, sizeof(err)) < 0,
		  "37-byte username should be rejected instead of truncated");
	c.username[36] = 0;
	c.password[0] = (char)0xc3;
	CHECK(drcom_appconf_validate(&c, err, sizeof(err)) < 0,
		  "non-ASCII credentials should be rejected");
}

static void test_ipv6_relay_defaults(void)
{
	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	CHECK(c.ipv6_relay_enabled == 0, "relay should default to disabled");
	CHECK(c.ra_max_interval_sec == 600, "MaxRtrAdvIntervalSec default 600");
	CHECK(c.router_lifetime_sec == 0, "RouterLifetimeSec default 0");
	CHECK(c.address_ttl_sec == 3600, "AddressTtlSec default 3600");
	CHECK(c.max_addresses == 4096, "MaxAddresses default 4096");
	CHECK(c.relay_mtu == 1, "RelayMtu default true");
	CHECK(c.ipv6_upstream_iface[0] == 0 && c.n_ipv6_downstream_ifaces == 0,
		  "relay interfaces default empty");
	CHECK(c.n_extra_prefixes == 0, "no extra prefixes by default");
	CHECK(c.extra_prefix_valid_sec == 86400, "ExtraPrefixValidSec default 86400");
	CHECK(c.extra_prefix_preferred_sec == 14400, "ExtraPrefixPreferredSec default 14400");
}

static void test_ipv6_relay_parse(void)
{
	const char *path = "/tmp/drcom_test_relay.conf";
	write_tmp(path,
			  "[IPv6Relay]\n"
			  "Enabled = true\n"
			  "UpstreamIface = eth0\n"
			  "DownstreamIface = br0\n"
			  "MaxRtrAdvIntervalSec = 300\n"
			  "RouterLifetimeSec = 900\n"
			  "AddressTtlSec = 7200\n"
			  "MaxAddresses = 1024\n"
			  "RelayMtu = false\n");

	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(c.ipv6_relay_enabled == 1, "relay not enabled");
	CHECK(strcmp(c.ipv6_upstream_iface, "eth0") == 0,
		  "upstream wrong: %s",
		  c.ipv6_upstream_iface);
	CHECK(c.n_ipv6_downstream_ifaces == 1 &&
			  strcmp(c.ipv6_downstream_ifaces[0], "br0") == 0,
		  "downstream wrong: %u/%s",
		  c.n_ipv6_downstream_ifaces,
		  c.ipv6_downstream_ifaces[0]);
	CHECK(c.ra_max_interval_sec == 300, "max interval wrong");
	CHECK(c.router_lifetime_sec == 900, "router lifetime wrong");
	CHECK(c.address_ttl_sec == 7200, "address ttl wrong");
	CHECK(c.max_addresses == 1024, "max addresses wrong");
	CHECK(c.relay_mtu == 0, "relay_mtu should be false");
	unlink(path);
}

static void test_ipv6_relay_invalid_values(void)
{
	drcom_appconf_t c;
	char err[256];

	static const struct {
		const char *key;
		const char *val;
		const char *want;
	} bad[] = {
		{"MaxRtrAdvIntervalSec", "2", "4..1800"},
		{"MaxRtrAdvIntervalSec", "1801", "4..1800"},
		{"RouterLifetimeSec", "9001", "0..9000"},
		{"AddressTtlSec", "30", ">= 60"},
		{"MaxAddresses", "8", ">= 16"},
		{"Enabled", "maybe", "invalid Enabled"},
		{"RelayMtu", "perhaps", "invalid RelayMtu"},
		{"ExtraPrefixValidSec", "30", "60..604800"},
		{"ExtraPrefixPreferredSec", "30", "60..604800"},
		{"ExtraPrefix", "2001:db8::/64/64", "1..128"},
		{"ExtraPrefix", "2001:db8::", "addr/plen"},
		{"ExtraPrefix", "not-an-address/64", "not an IPv6 address"},
		{"ExtraPrefix", "fe80::/64", "unicast"},
		{"ExtraPrefix", "ff02::1:ff00:1/128", "unicast"},
		{"ExtraPrefix", "::1/128", "unicast"},
		{"ExtraPrefix", "::/64", "unicast"},
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		drcom_appconf_defaults(&c);
		int r =
			drcom_appconf_set(&c, "IPv6Relay", bad[i].key, bad[i].val, err, sizeof(err));
		CHECK(r < 0, "%s = %s should be rejected", bad[i].key, bad[i].val);
		CHECK(err[0] != 0 && strstr(err, bad[i].want) != NULL,
			  "error should mention %s: %s",
			  bad[i].want,
			  err);
	}
}

static void test_ipv6_relay_validate(void)
{
	drcom_appconf_t c;
	char err[256];

	/* Enabled without DownstreamIface is rejected. */
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.ipv6_relay_enabled = 1;
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "enabled relay without DownstreamIface should fail");
	CHECK(strstr(err, "DownstreamIface") != NULL,
		  "error mentions DownstreamIface: %s",
		  err);

	/* Disabled relay skips all checks. */
	c.ipv6_relay_enabled = 0;
	CHECK(drcom_appconf_validate(&c, err, sizeof(err)) == 0,
		  "disabled relay with no DownstreamIface should pass");

	/* Same effective interface both sides is rejected. */
	c.ipv6_relay_enabled = 1;
	strncat(c.ipv6_downstream_ifaces[0], "lo", DRCOM_IFACE_MAX - 1);
	c.n_ipv6_downstream_ifaces = 1;
	strncat(c.interface, "lo", sizeof(c.interface) - 1);
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "upstream == downstream should fail");
	CHECK(strstr(err, "differ") != NULL, "error mentions must differ: %s", err);

	/* RouterLifetimeSec below MaxRtrAdvIntervalSec is rejected. */
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.ipv6_relay_enabled = 1;
	strncat(c.ipv6_downstream_ifaces[0], "lo", DRCOM_IFACE_MAX - 1);
	c.n_ipv6_downstream_ifaces = 1;
	c.router_lifetime_sec = 100;
	c.ra_max_interval_sec = 300;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "RouterLifetimeSec < MaxRtrAdvIntervalSec should fail");
	CHECK(strstr(err, "RouterLifetimeSec") != NULL,
		  "error mentions RouterLifetimeSec: %s",
		  err);
}

static void test_ipv6_relay_multi_downstream_parse(void)
{
	const char *path = "/tmp/drcom_test_multi.conf";
	write_tmp(path,
			  "[IPv6Relay]\n"
			  "Enabled = true\n"
			  "DownstreamIface = br0, lan1,lan2 , lan3\n");

	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(c.n_ipv6_downstream_ifaces == 4,
		  "want 4 entries, got %u",
		  c.n_ipv6_downstream_ifaces);
	CHECK(strcmp(c.ipv6_downstream_ifaces[0], "br0") == 0,
		  "entry 0 wrong: %s",
		  c.ipv6_downstream_ifaces[0]);
	CHECK(strcmp(c.ipv6_downstream_ifaces[1], "lan1") == 0,
		  "entry 1 wrong: %s",
		  c.ipv6_downstream_ifaces[1]);
	CHECK(strcmp(c.ipv6_downstream_ifaces[2], "lan2") == 0,
		  "entry 2 wrong: %s",
		  c.ipv6_downstream_ifaces[2]);
	CHECK(strcmp(c.ipv6_downstream_ifaces[3], "lan3") == 0,
		  "entry 3 wrong: %s",
		  c.ipv6_downstream_ifaces[3]);
	unlink(path);

	/* Duplicates and empty entries are rejected. */
	drcom_appconf_t d;
	drcom_appconf_defaults(&d);
	r = drcom_appconf_set(
		&d, "IPv6Relay", "DownstreamIface", "br0, br0", err, sizeof(err));
	CHECK(r < 0, "duplicate entries should be rejected");
	CHECK(strstr(err, "duplicate") != NULL, "error mentions duplicate: %s", err);
	drcom_appconf_defaults(&d);
	r = drcom_appconf_set(&d, "IPv6Relay", "DownstreamIface", ",", err, sizeof(err));
	CHECK(r < 0, "empty list should be rejected");
	CHECK(strstr(err, "at least one") != NULL, "error mentions at least one: %s", err);

	/* More than DRCOM_IPV6_MAX_DOWNSTREAM entries are rejected. */
	drcom_appconf_defaults(&d);
	r = drcom_appconf_set(&d,
						  "IPv6Relay",
						  "DownstreamIface",
						  "a1, a2, a3, a4, a5, a6, a7, a8, a9",
						  err,
						  sizeof(err));
	CHECK(r < 0, "9 entries should be rejected");
	CHECK(strstr(err, "too many") != NULL, "error mentions too many: %s", err);

	/* Entry names must fit IFNAMSIZ. */
	drcom_appconf_defaults(&d);
	r = drcom_appconf_set(
		&d, "IPv6Relay", "DownstreamIface", "waytoolonginterfacename0", err, sizeof(err));
	CHECK(r < 0, "overlong interface name should be rejected");
}

static void test_ipv6_relay_extra_prefix_parse(void)
{
	drcom_appconf_t c;
	char err[256];

	/* Repeatable ExtraPrefix lines append in order. */
	drcom_appconf_defaults(&c);
	int r = drcom_appconf_set(
		&c, "IPv6Relay", "ExtraPrefix", "2001:db8:aa::/64", err, sizeof(err));
	CHECK(r == 0, "first ExtraPrefix rejected: %s", err);
	r = drcom_appconf_set(
		&c, "IPv6Relay", "ExtraPrefix", "fd12:3456:789a::/64", err, sizeof(err));
	CHECK(r == 0, "second ExtraPrefix rejected: %s", err);
	CHECK(c.n_extra_prefixes == 2, "want 2 extras, got %u", c.n_extra_prefixes);

	struct in6_addr want;
	inet_pton(AF_INET6, "2001:db8:aa::", &want);
	CHECK(memcmp(&c.extra_prefixes[0], &want, sizeof(want)) == 0,
		  "extra 0 address wrong");
	CHECK(c.extra_prefix_lens[0] == 64,
		  "extra 0 plen wrong: %u",
		  (unsigned)c.extra_prefix_lens[0]);
	inet_pton(AF_INET6, "fd12:3456:789a::", &want);
	CHECK(memcmp(&c.extra_prefixes[1], &want, sizeof(want)) == 0,
		  "extra 1 address wrong");
	CHECK(c.extra_prefix_lens[1] == 64,
		  "extra 1 plen wrong: %u",
		  (unsigned)c.extra_prefix_lens[1]);

	/* Duplicate and overlapping entries are rejected. */
	r = drcom_appconf_set(
		&c, "IPv6Relay", "ExtraPrefix", "2001:db8:aa::/64", err, sizeof(err));
	CHECK(r < 0, "duplicate ExtraPrefix should be rejected");
	CHECK(strstr(err, "overlaps") != NULL, "error mentions overlaps: %s", err);
	r = drcom_appconf_set(
		&c, "IPv6Relay", "ExtraPrefix", "2001:db8:aa::/48", err, sizeof(err));
	CHECK(r < 0, "overlapping ExtraPrefix should be rejected");

	/* A second distinct ULA /64 coexists. */
	r = drcom_appconf_set(
		&c, "IPv6Relay", "ExtraPrefix", "fd12:3456:789b::/64", err, sizeof(err));
	CHECK(r == 0, "distinct ULA /64 should not overlap: %s", err);

	/* The 9th entry is rejected (max 8). */
	drcom_appconf_defaults(&c);
	char v[64];
	unsigned i;
	for (i = 0; i < 8; i++) {
		snprintf(v, sizeof(v), "2001:db8:%x::/64", (unsigned)(0x100 + i));
		r = drcom_appconf_set(&c, "IPv6Relay", "ExtraPrefix", v, err, sizeof(err));
		CHECK(r == 0, "ExtraPrefix %u rejected: %s", i, err);
	}
	snprintf(v, sizeof(v), "2001:db8:%x::/64", (unsigned)(0x100 + i));
	r = drcom_appconf_set(&c, "IPv6Relay", "ExtraPrefix", v, err, sizeof(err));
	CHECK(r < 0, "9th ExtraPrefix should be rejected");
	CHECK(strstr(err, "too many") != NULL, "error mentions too many: %s", err);
}

static void test_ipv6_relay_extra_prefix_validate(void)
{
	drcom_appconf_t c;
	char err[256];

	/* preferred > valid is a cross-key error. */
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.n_extra_prefixes = 1;
	c.extra_prefix_valid_sec = 3600;
	c.extra_prefix_preferred_sec = 7200;
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "preferred > valid should fail");
	CHECK(strstr(err, "ExtraPrefixPreferredSec") != NULL,
		  "error mentions ExtraPrefixPreferredSec: %s",
		  err);

	/* Equal lifetimes are fine. */
	c.extra_prefix_preferred_sec = 3600;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r == 0, "preferred == valid should pass: %s", err);

	/* Multi-entry downstream validation: one missing interface fails. */
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.ipv6_relay_enabled = 1;
	strncat(c.ipv6_downstream_ifaces[0], "lo", DRCOM_IFACE_MAX - 1);
	strncat(c.ipv6_downstream_ifaces[1], "no_such_lan", DRCOM_IFACE_MAX - 1);
	c.n_ipv6_downstream_ifaces = 2;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "one missing downstream interface should fail");
	CHECK(strstr(err, "no_such_lan") != NULL,
		  "error mentions the missing interface: %s",
		  err);

	/* Upstream may not appear anywhere in the downstream list. */
	c.ipv6_downstream_ifaces[1][0] = 0;
	strncat(c.ipv6_downstream_ifaces[1], "lo", DRCOM_IFACE_MAX - 1);
	strncat(c.ipv6_upstream_iface, "lo", sizeof(c.ipv6_upstream_iface) - 1);
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "upstream in downstream list should fail");
	CHECK(strstr(err, "differ") != NULL, "error mentions differ: %s", err);
}

static void test_dhcp4_parse(void)
{
	const char *path = "/tmp/drcom_test_dhcp4.conf";
	write_tmp(path,
			  "[Dhcp4]\n"
			  "Enabled = true\n"
			  "Interfaces = br0, lan1\n"
			  "Pool = 10.1.0.0/24\n"
			  "LeaseTimeSec = 3600\n"
			  "RenewalTimeSec = 1200\n"
			  "RebindingTimeSec = 1500\n"
			  "Router = 10.1.0.1\n"
			  "Dns = 10.10.10.10, 10.10.10.11\n"
			  "DomainName = example.org\n"
			  "MaxLeases = 128\n"
			  "LeaseFile = /tmp/dhcp4.leases\n");

	drcom_appconf_t c;
	drcom_appconf_defaults(&c);
	char err[256] = "";
	int r = drcom_appconf_load(&c, path, err, sizeof(err));
	CHECK(r == 0, "load failed: %s", err);
	CHECK(c.dhcp4_enabled == 1, "dhcp4 not enabled");
	CHECK(c.n_dhcp4_ifaces == 2 && strcmp(c.dhcp4_ifaces[0], "br0") == 0 &&
			  strcmp(c.dhcp4_ifaces[1], "lan1") == 0,
		  "interfaces wrong: %u/%s/%s",
		  c.n_dhcp4_ifaces,
		  c.dhcp4_ifaces[0],
		  c.dhcp4_ifaces[1]);
	CHECK(c.dhcp4_pool_set && c.dhcp4_pool_addr == 0x0a010000u && c.dhcp4_pool_plen == 24,
		  "pool wrong: 0x%x/%u",
		  c.dhcp4_pool_addr,
		  (unsigned)c.dhcp4_pool_plen);
	CHECK(c.dhcp4_lease_sec == 3600, "lease time wrong");
	CHECK(c.dhcp4_renewal_sec == 1200 && c.dhcp4_rebinding_sec == 1500, "T1/T2 wrong");
	CHECK(c.dhcp4_router_set && c.dhcp4_router == 0x0a010001u, "router wrong");
	CHECK(c.n_dhcp4_dns == 2 && c.dhcp4_dns[0] == 0x0a0a0a0au &&
			  c.dhcp4_dns[1] == 0x0a0a0a0bu,
		  "dns wrong");
	CHECK(strcmp(c.dhcp4_domain_name, "example.org") == 0,
		  "domain wrong: %s",
		  c.dhcp4_domain_name);
	CHECK(c.dhcp4_max_leases == 128, "max leases wrong");
	CHECK(strcmp(c.dhcp4_lease_file, "/tmp/dhcp4.leases") == 0,
		  "lease file wrong: %s",
		  c.dhcp4_lease_file);
	unlink(path);
}

static void test_dhcp4_invalid_values(void)
{
	drcom_appconf_t c;
	char err[256];

	static const struct {
		const char *key;
		const char *val;
		const char *want;
	} bad[] = {
		{"Interfaces", "a1, a2, a3, a4, a5, a6, a7, a8, a9", "too many"},
		{"Interfaces", ",", "at least one"},
		{"Interfaces", "br0, br0", "duplicate"},
		{"Pool", "10.1.0.0", "a.b.c.d/plen"},
		{"Pool", "10.1.0.0/16", "20..30"},
		{"Pool", "10.1.0.0/31", "20..30"},
		{"Pool", "not-an-ip/24", "not an IPv4"},
		{"LeaseTimeSec", "30", "60..2147483647"},
		{"Router", "10.1", "not an IPv4"},
		{"Dns", "10.1.2.3, nope", "not an IPv4"},
		{"MaxLeases", "4", ">= 8"},
		{"Enabled", "maybe", "invalid Enabled"},
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		drcom_appconf_defaults(&c);
		int r = drcom_appconf_set(&c, "Dhcp4", bad[i].key, bad[i].val, err, sizeof(err));
		CHECK(r < 0, "%s = %s should be rejected", bad[i].key, bad[i].val);
		CHECK(err[0] != 0 && strstr(err, bad[i].want) != NULL,
			  "error should mention %s: %s",
			  bad[i].want,
			  err);
	}

	/* Cross-field rules. */
	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.dhcp4_enabled = 1;
	int r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "enabled Dhcp4 without Interfaces should fail");
	CHECK(strstr(err, "Interfaces") != NULL, "error mentions Interfaces: %s", err);

	drcom_appconf_defaults(&c);
	strncat(c.username, "user", sizeof(c.username) - 1);
	strncat(c.password, "pass", sizeof(c.password) - 1);
	c.mac[0] = 0xaa;
	c.dhcp4_enabled = 1;
	strncat(c.dhcp4_ifaces[0], "lo", DRCOM_IFACE_MAX - 1);
	c.n_dhcp4_ifaces = 1;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "enabled Dhcp4 without Pool should fail");
	CHECK(strstr(err, "Pool") != NULL, "error mentions Pool: %s", err);

	c.dhcp4_pool_set = 1;
	c.dhcp4_pool_addr = 0x0a010000u;
	c.dhcp4_pool_plen = 24;
	c.dhcp4_lease_sec = 1000;
	c.dhcp4_renewal_sec = 2000;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "RenewalTimeSec >= LeaseTimeSec should fail");
	CHECK(
		strstr(err, "RenewalTimeSec") != NULL, "error mentions RenewalTimeSec: %s", err);

	c.dhcp4_renewal_sec = 500;
	c.dhcp4_rebinding_sec = 400;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r < 0, "RebindingTimeSec <= RenewalTimeSec should fail");
	CHECK(strstr(err, "RebindingTimeSec") != NULL,
		  "error mentions RebindingTimeSec: %s",
		  err);

	c.dhcp4_rebinding_sec = 600;
	r = drcom_appconf_validate(&c, err, sizeof(err));
	CHECK(r == 0, "valid Dhcp4 config rejected: %s", err);
}

int main(void)
{
	test_defaults();
	test_parse_basic();
	test_parse_dashed_mac();
	test_parse_invalid_port();
	test_parse_quoted_value();
	test_password_file();
	test_unknown_keys_ignored();
	test_validate_missing_username();
	test_validate_missing_password();
	test_validate_bad_interface();
	test_validate_max_keepalive_fails();
	test_validate_timing_zero();
	test_validate_credential_limits();
	test_ipv6_relay_defaults();
	test_ipv6_relay_parse();
	test_ipv6_relay_invalid_values();
	test_ipv6_relay_validate();
	test_ipv6_relay_multi_downstream_parse();
	test_ipv6_relay_extra_prefix_parse();
	test_ipv6_relay_extra_prefix_validate();
	test_dhcp4_parse();
	test_dhcp4_invalid_values();

	if (failures == 0) {
		printf("test_appconf: PASS\n");
		return 0;
	}
	printf("test_appconf: %d FAILURES\n", failures);
	return 1;
}
