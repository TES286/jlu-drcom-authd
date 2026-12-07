/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file appconf.c
 * @brief INI-style configuration parser.
 *
 * The grammar is intentionally a subset of systemd's .conf format; it is
 * small enough to fit in one file and avoids any external dependency.
 */
#include "appconf.h"
#include "protocol.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DRCOM_ERRBUF_SIZE 256

static int set_err(char *errbuf, size_t sz, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

static int set_err(char *errbuf, size_t sz, const char *fmt, ...)
{
	if (errbuf && sz > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(errbuf, sz, fmt, ap);
		va_end(ap);
	}
	return -EINVAL;
}

static char *trim(char *s)
{
	while (*s && isspace((unsigned char)*s))
		s++;
	if (*s == 0)
		return s;
	char *end = s + strlen(s) - 1;
	while (end > s && isspace((unsigned char)*end)) {
		*end-- = 0;
	}
	return s;
}

static int parse_uint(const char *v, unsigned *out)
{
	if (!*v)
		return -EINVAL;
	char *end;
	errno = 0;
	unsigned long x = strtoul(v, &end, 10);
	if (errno != 0 || *end != 0 || x > 0xffffffffu)
		return -EINVAL;
	*out = (unsigned)x;
	return 0;
}

static int parse_mac(const char *v, uint8_t out[6])
{
	/* Accept xx:xx:xx:xx:xx:xx or xx-xx-xx-xx-xx-xx (case-insensitive). */
	unsigned int t[6];
	int n = sscanf(v, "%x:%x:%x:%x:%x:%x", &t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
	if (n != 6) {
		n = sscanf(v, "%x-%x-%x-%x-%x-%x", &t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
	}
	if (n != 6)
		return -EINVAL;
	for (int i = 0; i < 6; i++) {
		if (t[i] > 0xff)
			return -EINVAL;
		out[i] = (uint8_t)t[i];
	}
	return 0;
}

/** Parse true/false/yes/no/1/0 (systemd-style booleans). */
static int parse_bool(const char *v, int *out)
{
	if (strcmp(v, "true") == 0 || strcmp(v, "yes") == 0 || strcmp(v, "1") == 0)
		*out = 1;
	else if (strcmp(v, "false") == 0 || strcmp(v, "no") == 0 || strcmp(v, "0") == 0)
		*out = 0;
	else
		return -EINVAL;
	return 0;
}

/** Copy one trimmed entry out of a comma-separated interface list.
 *  @p *pos advances past the entry; returns 0 when an entry was copied,
 *  1 at end of list, negative errno on a malformed entry. */
static int iface_list_next(const char **pos, char *out, size_t cap)
{
	const char *p = *pos;
	while (*p == ',' || isspace((unsigned char)*p))
		p++;
	if (*p == 0) {
		*pos = p;
		return 1;
	}
	const char *start = p;
	while (*p && *p != ',' && !isspace((unsigned char)*p))
		p++;
	size_t n = (size_t)(p - start);
	if (n == 0)
		return -EINVAL;
	if (n >= cap)
		return -ENAMETOOLONG;
	__builtin_memcpy(out, start, n);
	out[n] = 0;
	*pos = p;
	return 0;
}

/** True when @p a/ @p plen_a covers the same or an overlapping range of
 *  addresses as @p b/ @p plen_b (either direction). */
static bool prefix_overlaps(const struct in6_addr *a,
							uint8_t plen_a,
							const struct in6_addr *b,
							uint8_t plen_b)
{
	if (plen_a > 128 || plen_b > 128)
		return false;
	uint8_t plen = plen_a < plen_b ? plen_a : plen_b;
	unsigned full = plen / 8;
	unsigned rem = plen % 8;
	if (memcmp(a->s6_addr, b->s6_addr, full) != 0)
		return false;
	if (rem == 0)
		return true;
	uint8_t mask = (uint8_t)(0xffu << (8 - rem));
	return (a->s6_addr[full] & mask) == (b->s6_addr[full] & mask);
}

/** Parse 'addr/plen' (ExtraPrefix).  Rejects non-unicast ranges
 *  (link-local, multicast, loopback, unspecified), plen 0 and > 128,
 *  and duplicates/overlaps of previously parsed extras. */
static int
parse_extra_prefix(drcom_appconf_t *c, const char *value, char *errbuf, size_t errbuf_sz)
{
	char buf[64];
	if (strlen(value) >= sizeof(buf))
		return set_err(errbuf, errbuf_sz, "ExtraPrefix too long: %s", value);
	__builtin_memcpy(buf, value, strlen(value) + 1);

	char *slash = strchr(buf, '/');
	if (!slash)
		return set_err(errbuf, errbuf_sz, "ExtraPrefix must be addr/plen: %s", value);
	*slash = 0;
	char *end = NULL;
	errno = 0;
	unsigned long plen = strtoul(slash + 1, &end, 10);
	if (errno != 0 || end == slash + 1 || *end != 0 || plen == 0 || plen > 128)
		return set_err(errbuf, errbuf_sz, "ExtraPrefix length must be 1..128: %s", value);

	struct in6_addr addr;
	if (*buf == 0 || inet_pton(AF_INET6, buf, &addr) != 1)
		return set_err(
			errbuf, errbuf_sz, "ExtraPrefix is not an IPv6 address: %s", value);

	/* Reject non-unicast ranges (per RFC 4291 scoping). */
	if (IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_MULTICAST(&addr) ||
		IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr))
		return set_err(errbuf,
					   errbuf_sz,
					   "ExtraPrefix must be unicast (not "
					   "link-local/multicast/loopback/unspecified): %s",
					   value);

	if (c->n_extra_prefixes >= DRCOM_IPV6_MAX_EXTRA_PREFIXES)
		return set_err(errbuf,
					   errbuf_sz,
					   "too many ExtraPrefix entries (max %d)",
					   DRCOM_IPV6_MAX_EXTRA_PREFIXES);

	for (unsigned i = 0; i < c->n_extra_prefixes; i++) {
		if (prefix_overlaps(
				&c->extra_prefixes[i], c->extra_prefix_lens[i], &addr, (uint8_t)plen))
			return set_err(
				errbuf, errbuf_sz, "ExtraPrefix %s overlaps entry %u", value, i);
	}

	c->extra_prefixes[c->n_extra_prefixes] = addr;
	c->extra_prefix_lens[c->n_extra_prefixes] = (uint8_t)plen;
	c->n_extra_prefixes++;
	return 0;
}

/** Parse the DownstreamIface list: comma-separated, 1..MAX entries. */
static int parse_downstream_list(drcom_appconf_t *c,
								 const char *value,
								 char *errbuf,
								 size_t errbuf_sz)
{
	char entries[DRCOM_IPV6_MAX_DOWNSTREAM][DRCOM_IFACE_MAX];
	unsigned n = 0;
	const char *pos = value;

	for (;;) {
		if (n >= DRCOM_IPV6_MAX_DOWNSTREAM)
			return set_err(errbuf,
						   errbuf_sz,
						   "too many DownstreamIface entries (max %d)",
						   DRCOM_IPV6_MAX_DOWNSTREAM);
		int r = iface_list_next(&pos, entries[n], sizeof(entries[n]));
		if (r == 1)
			break;
		if (r < 0)
			return set_err(errbuf,
						   errbuf_sz,
						   "invalid DownstreamIface entry near '%s': %s",
						   pos,
						   strerror(-r));
		for (unsigned i = 0; i < n; i++) {
			if (strcmp(entries[i], entries[n]) == 0)
				return set_err(
					errbuf, errbuf_sz, "duplicate DownstreamIface entry: %s", entries[n]);
		}
		n++;
	}
	if (n == 0)
		return set_err(
			errbuf, errbuf_sz, "DownstreamIface must list at least one interface");

	for (unsigned i = 0; i < n; i++) {
		__builtin_memcpy(
			c->ipv6_downstream_ifaces[i], entries[i], strlen(entries[i]) + 1);
	}
	c->n_ipv6_downstream_ifaces = n;
	return 0;
}

/** Parse one IPv4 address ('a.b.c.d') into host order. */
static int parse_ipv4(const char *v, uint32_t *out)
{
	struct in_addr a;
	if (!*v || inet_pton(AF_INET, v, &a) != 1)
		return -EINVAL;
	*out = ntohl(a.s_addr);
	return 0;
}

/** Parse the [Dhcp4] Interfaces list: comma-separated, 1..MAX names. */
static int
parse_dhcp4_ifaces(drcom_appconf_t *c, const char *value, char *errbuf, size_t errbuf_sz)
{
	char entries[DRCOM_DHCP4_MAX_IFACES][DRCOM_IFACE_MAX];
	unsigned n = 0;
	const char *pos = value;

	for (;;) {
		if (n >= DRCOM_DHCP4_MAX_IFACES)
			return set_err(errbuf,
						   errbuf_sz,
						   "too many Dhcp4 Interfaces entries (max %d)",
						   DRCOM_DHCP4_MAX_IFACES);
		int r = iface_list_next(&pos, entries[n], sizeof(entries[n]));
		if (r == 1)
			break;
		if (r < 0)
			return set_err(errbuf,
						   errbuf_sz,
						   "invalid Dhcp4 Interfaces entry near '%s': %s",
						   pos,
						   strerror(-r));
		for (unsigned i = 0; i < n; i++) {
			if (strcmp(entries[i], entries[n]) == 0)
				return set_err(errbuf,
							   errbuf_sz,
							   "duplicate Dhcp4 Interfaces entry: %s",
							   entries[n]);
		}
		n++;
	}
	if (n == 0)
		return set_err(
			errbuf, errbuf_sz, "Dhcp4 Interfaces must list at least one interface");

	for (unsigned i = 0; i < n; i++)
		__builtin_memcpy(c->dhcp4_ifaces[i], entries[i], strlen(entries[i]) + 1);
	c->n_dhcp4_ifaces = n;
	return 0;
}

/** Parse the [Dhcp4] Pool (a.b.c.d/plen, plen 20..30). */
static int
parse_dhcp4_pool(drcom_appconf_t *c, const char *value, char *errbuf, size_t errbuf_sz)
{
	char buf[64];
	if (strlen(value) >= sizeof(buf))
		return set_err(errbuf, errbuf_sz, "Pool too long: %s", value);
	__builtin_memcpy(buf, value, strlen(value) + 1);

	char *slash = strchr(buf, '/');
	if (!slash)
		return set_err(errbuf, errbuf_sz, "Pool must be a.b.c.d/plen: %s", value);
	*slash = 0;
	char *end = NULL;
	errno = 0;
	unsigned long plen = strtoul(slash + 1, &end, 10);
	if (errno != 0 || end == slash + 1 || *end != 0 || plen < 20 || plen > 30)
		return set_err(errbuf, errbuf_sz, "Pool plen must be 20..30: %s", value);

	uint32_t addr;
	if (parse_ipv4(buf, &addr) != 0)
		return set_err(errbuf, errbuf_sz, "Pool is not an IPv4 address: %s", value);

	c->dhcp4_pool_addr = addr;
	c->dhcp4_pool_plen = (uint8_t)plen;
	c->dhcp4_pool_set = 1;
	return 0;
}

/** Parse the [Dhcp4] Dns list: comma-separated IPv4 addresses. */
static int
parse_dhcp4_dns(drcom_appconf_t *c, const char *value, char *errbuf, size_t errbuf_sz)
{
	uint32_t addrs[DRCOM_DHCP4_MAX_DNS];
	unsigned n = 0;
	const char *pos = value;

	for (;;) {
		char entry[64];
		int r = iface_list_next(&pos, entry, sizeof(entry));
		if (r == 1)
			break;
		if (r < 0)
			return set_err(
				errbuf, errbuf_sz, "invalid Dns entry near '%s': %s", pos, strerror(-r));
		if (n >= DRCOM_DHCP4_MAX_DNS)
			return set_err(
				errbuf, errbuf_sz, "too many Dns entries (max %d)", DRCOM_DHCP4_MAX_DNS);
		if (parse_ipv4(entry, &addrs[n]) != 0)
			return set_err(errbuf, errbuf_sz, "Dns is not an IPv4 address: %s", entry);
		n++;
	}
	for (unsigned i = 0; i < n; i++)
		c->dhcp4_dns[i] = addrs[i];
	c->n_dhcp4_dns = n;
	return 0;
}

void drcom_appconf_defaults(drcom_appconf_t *c)
{
	*c = (drcom_appconf_t){0};
	c->port = DRCOM_PORT;
	c->keepalive_sec = DRCOM_KEEPALIVE_SEC;
	c->recv_timeout_ms = DRCOM_RECV_TIMEOUT_MS;
	c->restart_backoff_sec = 5;
	c->max_keepalive_fails = 5;
	c->log_level = DRCOM_LOG_LEVEL_INFO;
	c->foreground = 0;
	/* [IPv6Relay] defaults (feature disabled by default). */
	c->ipv6_relay_enabled = 0;
	c->n_ipv6_downstream_ifaces = 0;
	c->n_extra_prefixes = 0;
	c->extra_prefix_valid_sec = 86400;	   /* 24 h */
	c->extra_prefix_preferred_sec = 14400; /* 4 h */
	c->ra_max_interval_sec = 600;		   /* RFC 4861 MaxRtrAdvInterval default */
	c->router_lifetime_sec = 0;			   /* copy upstream, capped at 9000 */
	c->address_ttl_sec = 3600;
	c->max_addresses = 4096;
	c->relay_mtu = 1;
	/* [Dhcp4] defaults (feature disabled by default). */
	c->dhcp4_enabled = 0;
	c->n_dhcp4_ifaces = 0;
	c->dhcp4_pool_set = 0;
	c->dhcp4_pool_plen = 24;
	c->dhcp4_lease_sec = 43200;
	c->dhcp4_renewal_sec = 0;
	c->dhcp4_rebinding_sec = 0;
	c->dhcp4_router = 0;
	c->dhcp4_router_set = 0;
	c->n_dhcp4_dns = 0;
	c->dhcp4_domain_name[0] = 0;
	c->dhcp4_max_leases = 0;
	strncat(c->dhcp4_lease_file,
			"/var/lib/jlu-drcom-authd/dhcp4.leases",
			sizeof(c->dhcp4_lease_file) - 1);
	strncat(c->server, "auth.jlu.edu.cn", sizeof(c->server) - 1);
	/* hostname stays empty: resolved from uname() at runtime. */
}

static int copy_str(char *dst, size_t cap, const char *src)
{
	if (src == NULL)
		return -EINVAL;
	size_t n = strlen(src);
	if (n >= cap)
		return -ENAMETOOLONG;
	__builtin_memcpy(dst, src, n);
	dst[n] = 0;
	return 0;
}

int drcom_appconf_set(drcom_appconf_t *c,
					  const char *section,
					  const char *key,
					  const char *value,
					  char *errbuf,
					  size_t errbuf_sz)
{
	if (strcmp(section, "Authentication") == 0) {
		if (strcmp(key, "Username") == 0)
			return copy_str(c->username, sizeof(c->username), value)
					   ? set_err(errbuf, errbuf_sz, "username too long")
					   : 0;
		if (strcmp(key, "Password") == 0)
			return copy_str(c->password, sizeof(c->password), value)
					   ? set_err(errbuf, errbuf_sz, "password too long")
					   : 0;
		if (strcmp(key, "PasswordFile") == 0)
			return copy_str(c->password_file, sizeof(c->password_file), value)
					   ? set_err(errbuf, errbuf_sz, "password file path too long")
					   : 0;
	} else if (strcmp(section, "Network") == 0) {
		if (strcmp(key, "Server") == 0)
			return copy_str(c->server, sizeof(c->server), value)
					   ? set_err(errbuf, errbuf_sz, "server too long")
					   : 0;
		if (strcmp(key, "Port") == 0) {
			unsigned p;
			int r = parse_uint(value, &p);
			if (r < 0 || p == 0 || p > 65535)
				return set_err(errbuf, errbuf_sz, "invalid Port: %s", value);
			c->port = (uint16_t)p;
			return 0;
		}
		if (strcmp(key, "Interface") == 0)
			return copy_str(c->interface, sizeof(c->interface), value)
					   ? set_err(errbuf, errbuf_sz, "interface name too long")
					   : 0;
		if (strcmp(key, "MAC") == 0) {
			int r = parse_mac(value, c->mac);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid MAC: %s", value);
			return 0;
		}
		if (strcmp(key, "Hostname") == 0)
			return copy_str(c->hostname, sizeof(c->hostname), value)
					   ? set_err(errbuf, errbuf_sz, "hostname too long")
					   : 0;
		if (strcmp(key, "DnsServer") == 0)
			return copy_str(c->dns_server, sizeof(c->dns_server), value)
					   ? set_err(errbuf, errbuf_sz, "dns server too long")
					   : 0;
	} else if (strcmp(section, "Daemon") == 0) {
		if (strcmp(key, "KeepAliveSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v == 0)
				return set_err(errbuf, errbuf_sz, "invalid KeepAliveSec: %s", value);
			c->keepalive_sec = v;
			return 0;
		}
		if (strcmp(key, "RecvTimeoutMs") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid RecvTimeoutMs: %s", value);
			c->recv_timeout_ms = v;
			return 0;
		}
		if (strcmp(key, "RestartBackoffSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid RestartBackoffSec: %s", value);
			c->restart_backoff_sec = v;
			return 0;
		}
		if (strcmp(key, "MaxKeepaliveFails") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid MaxKeepaliveFails: %s", value);
			c->max_keepalive_fails = v;
			return 0;
		}
		if (strcmp(key, "LogLevel") == 0) {
			if (strcmp(value, "emerg") == 0)
				c->log_level = DRCOM_LOG_LEVEL_EMERG;
			else if (strcmp(value, "alert") == 0)
				c->log_level = DRCOM_LOG_LEVEL_ALERT;
			else if (strcmp(value, "crit") == 0)
				c->log_level = DRCOM_LOG_LEVEL_CRIT;
			else if (strcmp(value, "err") == 0)
				c->log_level = DRCOM_LOG_LEVEL_ERR;
			else if (strcmp(value, "warning") == 0)
				c->log_level = DRCOM_LOG_LEVEL_WARN;
			else if (strcmp(value, "notice") == 0)
				c->log_level = DRCOM_LOG_LEVEL_NOTICE;
			else if (strcmp(value, "info") == 0)
				c->log_level = DRCOM_LOG_LEVEL_INFO;
			else if (strcmp(value, "debug") == 0)
				c->log_level = DRCOM_LOG_LEVEL_DEBUG;
			else
				return set_err(errbuf, errbuf_sz, "invalid LogLevel: %s", value);
			return 0;
		}
		if (strcmp(key, "Foreground") == 0) {
			if (strcmp(value, "true") == 0 || strcmp(value, "yes") == 0 ||
				strcmp(value, "1") == 0)
				c->foreground = 1;
			else if (strcmp(value, "false") == 0 || strcmp(value, "no") == 0 ||
					 strcmp(value, "0") == 0)
				c->foreground = 0;
			else
				return set_err(errbuf, errbuf_sz, "invalid Foreground: %s", value);
			return 0;
		}
	} else if (strcmp(section, "IPv6Relay") == 0) {
		if (strcmp(key, "Enabled") == 0) {
			int v;
			int r = parse_bool(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid Enabled: %s", value);
			c->ipv6_relay_enabled = v;
			return 0;
		}
		if (strcmp(key, "UpstreamIface") == 0)
			return copy_str(c->ipv6_upstream_iface, sizeof(c->ipv6_upstream_iface), value)
					   ? set_err(errbuf, errbuf_sz, "upstream interface name too long")
					   : 0;
		if (strcmp(key, "DownstreamIface") == 0)
			return parse_downstream_list(c, value, errbuf, errbuf_sz);
		if (strcmp(key, "ExtraPrefix") == 0)
			return parse_extra_prefix(c, value, errbuf, errbuf_sz);
		if (strcmp(key, "ExtraPrefixValidSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 60 || v > 604800)
				return set_err(errbuf,
							   errbuf_sz,
							   "ExtraPrefixValidSec must be 60..604800: %s",
							   value);
			c->extra_prefix_valid_sec = v;
			return 0;
		}
		if (strcmp(key, "ExtraPrefixPreferredSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 60 || v > 604800)
				return set_err(errbuf,
							   errbuf_sz,
							   "ExtraPrefixPreferredSec must be 60..604800: %s",
							   value);
			c->extra_prefix_preferred_sec = v;
			return 0;
		}
		if (strcmp(key, "MaxRtrAdvIntervalSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 4 || v > 1800)
				return set_err(
					errbuf, errbuf_sz, "MaxRtrAdvIntervalSec must be 4..1800: %s", value);
			c->ra_max_interval_sec = v;
			return 0;
		}
		if (strcmp(key, "RouterLifetimeSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v > 9000)
				return set_err(
					errbuf, errbuf_sz, "RouterLifetimeSec must be 0..9000: %s", value);
			c->router_lifetime_sec = v;
			return 0;
		}
		if (strcmp(key, "AddressTtlSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 60)
				return set_err(
					errbuf, errbuf_sz, "AddressTtlSec must be >= 60: %s", value);
			c->address_ttl_sec = v;
			return 0;
		}
		if (strcmp(key, "MaxAddresses") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 16)
				return set_err(
					errbuf, errbuf_sz, "MaxAddresses must be >= 16: %s", value);
			c->max_addresses = v;
			return 0;
		}
		if (strcmp(key, "RelayMtu") == 0) {
			int v;
			int r = parse_bool(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid RelayMtu: %s", value);
			c->relay_mtu = v;
			return 0;
		}
	} else if (strcmp(section, "Dhcp4") == 0) {
		if (strcmp(key, "Enabled") == 0) {
			int v;
			int r = parse_bool(value, &v);
			if (r < 0)
				return set_err(errbuf, errbuf_sz, "invalid Enabled: %s", value);
			c->dhcp4_enabled = v;
			return 0;
		}
		if (strcmp(key, "Interfaces") == 0)
			return parse_dhcp4_ifaces(c, value, errbuf, errbuf_sz);
		if (strcmp(key, "Pool") == 0)
			return parse_dhcp4_pool(c, value, errbuf, errbuf_sz);
		if (strcmp(key, "LeaseTimeSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v < 60 || v > 0x7fffffffu)
				return set_err(
					errbuf, errbuf_sz, "LeaseTimeSec must be 60..2147483647: %s", value);
			c->dhcp4_lease_sec = v;
			return 0;
		}
		if (strcmp(key, "RenewalTimeSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v > 0x7fffffffu)
				return set_err(errbuf, errbuf_sz, "invalid RenewalTimeSec: %s", value);
			c->dhcp4_renewal_sec = v;
			return 0;
		}
		if (strcmp(key, "RebindingTimeSec") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || v > 0x7fffffffu)
				return set_err(errbuf, errbuf_sz, "invalid RebindingTimeSec: %s", value);
			c->dhcp4_rebinding_sec = v;
			return 0;
		}
		if (strcmp(key, "Router") == 0) {
			uint32_t v;
			if (parse_ipv4(value, &v) != 0)
				return set_err(
					errbuf, errbuf_sz, "Router is not an IPv4 address: %s", value);
			c->dhcp4_router = v;
			c->dhcp4_router_set = 1;
			return 0;
		}
		if (strcmp(key, "Dns") == 0)
			return parse_dhcp4_dns(c, value, errbuf, errbuf_sz);
		if (strcmp(key, "DomainName") == 0)
			return copy_str(c->dhcp4_domain_name, sizeof(c->dhcp4_domain_name), value)
					   ? set_err(errbuf, errbuf_sz, "DomainName too long")
					   : 0;
		if (strcmp(key, "MaxLeases") == 0) {
			unsigned v;
			int r = parse_uint(value, &v);
			if (r < 0 || (v != 0 && v < 8))
				return set_err(
					errbuf, errbuf_sz, "MaxLeases must be 0 or >= 8: %s", value);
			c->dhcp4_max_leases = v;
			return 0;
		}
		if (strcmp(key, "LeaseFile") == 0)
			return copy_str(c->dhcp4_lease_file, sizeof(c->dhcp4_lease_file), value)
					   ? set_err(errbuf, errbuf_sz, "lease file path too long")
					   : 0;
	}
	/* Unknown keys are silently ignored to allow forward compatibility. */
	return 0;
}

int drcom_appconf_load(drcom_appconf_t *c,
					   const char *path,
					   char *errbuf,
					   size_t errbuf_sz)
{
	FILE *fp = (strcmp(path, "-") == 0) ? stdin : fopen(path, "r");
	if (!fp) {
		return set_err(errbuf, errbuf_sz, "cannot open %s: %s", path, strerror(errno));
	}

	char line[512];
	char section[64] = "";
	int lineno = 0;
	int rc = 0;

	while (fgets(line, sizeof(line), fp) != NULL) {
		lineno++;
		/* Strip trailing newline. */
		size_t n = strlen(line);
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
			line[--n] = 0;
		}
		char *s = trim(line);
		if (*s == 0 || *s == '#' || *s == ';')
			continue;
		if (*s == '[') {
			char *end = strchr(s, ']');
			if (!end) {
				rc = set_err(errbuf,
							 errbuf_sz,
							 "%s:%d: missing ] in section header",
							 path,
							 lineno);
				break;
			}
			*end = 0;
			char *name = trim(s + 1);
			if (strlen(name) >= sizeof(section)) {
				rc = set_err(
					errbuf, errbuf_sz, "%s:%d: section name too long", path, lineno);
				break;
			}
			size_t sn = strlen(name);
			__builtin_memcpy(section, name, sn);
			section[sn] = 0;
			continue;
		}
		char *eq = strchr(s, '=');
		if (!eq) {
			rc = set_err(errbuf, errbuf_sz, "%s:%d: missing '='", path, lineno);
			break;
		}
		*eq = 0;
		char *key = trim(s);
		char *val = trim(eq + 1);
		/* Strip optional surrounding quotes. */
		size_t vn = strlen(val);
		if (vn >= 2 && ((val[0] == '"' && val[vn - 1] == '"') ||
						(val[0] == '\'' && val[vn - 1] == '\''))) {
			val[vn - 1] = 0;
			val++;
		}
		rc = drcom_appconf_set(c, section, key, val, errbuf, errbuf_sz);
		if (rc < 0) {
			char buf2[DRCOM_ERRBUF_SIZE] = "";
			if (errbuf && errbuf_sz > 0) {
				snprintf(buf2, sizeof(buf2), "%s", errbuf);
			}
			rc = set_err(errbuf, errbuf_sz, "%s:%d: %s", path, lineno, buf2);
			break;
		}
	}

	if (fp != stdin)
		fclose(fp);
	return rc;
}

void drcom_appconf_apply_env(drcom_appconf_t *c)
{
	const char *e;
	if ((e = getenv("DRCOM_USERNAME")) != NULL)
		(void)copy_str(c->username, sizeof(c->username), e);
	if ((e = getenv("DRCOM_PASSWORD")) != NULL)
		(void)copy_str(c->password, sizeof(c->password), e);
	if ((e = getenv("DRCOM_SERVER")) != NULL)
		(void)copy_str(c->server, sizeof(c->server), e);
	if ((e = getenv("DRCOM_INTERFACE")) != NULL)
		(void)copy_str(c->interface, sizeof(c->interface), e);
	if ((e = getenv("DRCOM_FOREGROUND")) != NULL) {
		c->foreground =
			(strcmp(e, "1") == 0 || strcmp(e, "true") == 0 || strcmp(e, "yes") == 0);
	}
}

int drcom_appconf_resolve_password(drcom_appconf_t *c, char *errbuf, size_t errbuf_sz)
{
	if (c->password_file[0] == 0) {
		return 0;
	}
	FILE *fp = fopen(c->password_file, "r");
	if (!fp) {
		return set_err(errbuf,
					   errbuf_sz,
					   "cannot open password file %s: %s",
					   c->password_file,
					   strerror(errno));
	}
	char buf[DRCOM_PASSWORD_MAX];
	size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	/* Strip a single trailing newline if present. */
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
		n--;
	}
	buf[n] = 0;
	if (n == 0) {
		return set_err(errbuf, errbuf_sz, "password file %s is empty", c->password_file);
	}
	__builtin_memcpy(c->password, buf, n + 1);
	return 0;
}

static bool mac_is_zero(const uint8_t mac[6])
{
	for (int i = 0; i < 6; i++) {
		if (mac[i] != 0)
			return false;
	}
	return true;
}

int drcom_appconf_validate(const drcom_appconf_t *c, char *errbuf, size_t errbuf_sz)
{
	/* Authentication. */
	if (c->username[0] == 0)
		return set_err(errbuf, errbuf_sz, "Username is not set");
	if (c->password[0] == 0)
		return set_err(
			errbuf, errbuf_sz, "Password is not set (and no PasswordFile resolved)");
	/* These are byte limits, matching the Java reference's ASCII credentials.
	 * Reject unsupported input instead of silently truncating authentication. */
	if (strlen(c->username) > 36 || strlen(c->password) > 16)
		return set_err(
			errbuf, errbuf_sz, "Username must be <= 36 bytes and Password <= 16 bytes");
	const char *credentials[] = {c->username, c->password};
	for (size_t i = 0; i < 2; i++) {
		for (const unsigned char *p = (const unsigned char *)credentials[i]; *p; p++) {
			if (*p > 0x7f)
				return set_err(errbuf, errbuf_sz, "Username and Password must be ASCII");
		}
	}

	/* Network. */
	if (c->server[0] == 0)
		return set_err(errbuf, errbuf_sz, "Server is not set");
	if (c->port == 0)
		return set_err(errbuf, errbuf_sz, "Port is 0");
	if (c->interface[0]) {
		/* Interface must exist and have a MAC. */
		uint8_t mac[6];
		int r = drcom_get_mac(c->interface, mac);
		if (r < 0) {
			return set_err(errbuf,
						   errbuf_sz,
						   "Interface '%s' not found or has no MAC: %s",
						   c->interface,
						   strerror(-r));
		}
		/* If the user also set an explicit MAC, that's fine —
		 * we don't check that it matches; the authd state machine
		 * will use whichever is set. */
	} else if (mac_is_zero(c->mac)) {
		/* No interface and no explicit MAC: must be able to
		 * auto-detect an interface. */
		char ifn[DRCOM_IFACE_MAX];
		uint8_t mac[6];
		int r = drcom_detect_interface(ifn, sizeof(ifn), mac);
		if (r < 0) {
			return set_err(
				errbuf,
				errbuf_sz,
				"no Interface or MAC configured, and auto-detection failed: %s",
				strerror(-r));
		}
	}

	/* Hostname: if set, must fit the protocol field.  The wire field
	 * is 32 bytes; we allow up to DRCOM_HOSTNAME_MAX-1 but warn if
	 * it exceeds the wire field. */
	if (c->hostname[0] && strlen(c->hostname) > DRCOM_HOSTNAME_MAX - 1)
		return set_err(errbuf,
					   errbuf_sz,
					   "Hostname '%s' is too long (max %d bytes)",
					   c->hostname,
					   DRCOM_HOSTNAME_MAX - 1);

	/* Daemon timing parameters. */
	if (c->keepalive_sec == 0)
		return set_err(errbuf, errbuf_sz, "KeepAliveSec must be > 0");
	if (c->recv_timeout_ms == 0)
		return set_err(errbuf, errbuf_sz, "RecvTimeoutMs must be > 0");
	if (c->restart_backoff_sec == 0)
		return set_err(errbuf, errbuf_sz, "RestartBackoffSec must be > 0");
	/* max_keepalive_fails == 0 means "never exit" — allowed. */

	/* IPv6Relay. */
	if (c->ipv6_relay_enabled) {
		if (c->n_ipv6_downstream_ifaces == 0)
			return set_err(
				errbuf, errbuf_sz, "IPv6Relay.Enabled requires DownstreamIface");
		for (unsigned i = 0; i < c->n_ipv6_downstream_ifaces; i++) {
			const char *ds = c->ipv6_downstream_ifaces[i];
			uint8_t mac[6];
			if (drcom_get_mac(ds, mac) < 0)
				return set_err(errbuf,
							   errbuf_sz,
							   "DownstreamIface '%s' not found or has no MAC",
							   ds);
		}
		const char *upstream =
			c->ipv6_upstream_iface[0] ? c->ipv6_upstream_iface : c->interface;
		if (upstream[0]) {
			for (unsigned i = 0; i < c->n_ipv6_downstream_ifaces; i++) {
				if (strcmp(upstream, c->ipv6_downstream_ifaces[i]) == 0)
					return set_err(errbuf,
								   errbuf_sz,
								   "UpstreamIface and DownstreamIface must differ");
			}
		}
		if (c->router_lifetime_sec != 0 &&
			(c->router_lifetime_sec < c->ra_max_interval_sec ||
			 c->router_lifetime_sec > 9000))
			return set_err(errbuf,
						   errbuf_sz,
						   "RouterLifetimeSec must be 0 or MaxRtrAdvIntervalSec..9000");
	}
	if (c->n_extra_prefixes > 0 &&
		c->extra_prefix_preferred_sec > c->extra_prefix_valid_sec)
		return set_err(
			errbuf, errbuf_sz, "ExtraPrefixPreferredSec must be <= ExtraPrefixValidSec");

	/* Dhcp4. */
	if (c->dhcp4_enabled) {
		if (c->n_dhcp4_ifaces == 0)
			return set_err(errbuf, errbuf_sz, "Dhcp4.Enabled requires Interfaces");
		for (unsigned i = 0; i < c->n_dhcp4_ifaces; i++) {
			const char *ifn = c->dhcp4_ifaces[i];
			uint8_t mac[6];
			if (drcom_get_mac(ifn, mac) < 0)
				return set_err(errbuf,
							   errbuf_sz,
							   "Dhcp4 interface '%s' not found or has no MAC",
							   ifn);
		}
		if (!c->dhcp4_pool_set)
			return set_err(errbuf, errbuf_sz, "Dhcp4.Enabled requires Pool");
		if (c->dhcp4_renewal_sec != 0 && c->dhcp4_renewal_sec >= c->dhcp4_lease_sec)
			return set_err(errbuf, errbuf_sz, "RenewalTimeSec must be < LeaseTimeSec");
		if (c->dhcp4_rebinding_sec != 0 &&
			(c->dhcp4_rebinding_sec <= c->dhcp4_renewal_sec ||
			 c->dhcp4_rebinding_sec >= c->dhcp4_lease_sec))
			return set_err(errbuf,
						   errbuf_sz,
						   "RebindingTimeSec must be RenewalTimeSec..LeaseTimeSec");
	}

	return 0;
}
