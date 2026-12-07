/* SPDX-License-Identifier: AGPL-3.0-or-later */
/**
 * @file dhcp4core.c
 * @brief DHCPv4 server core: shared pool, sticky leases, RFC 2131 table.
 *
 * Pure state with an injected clock, so the unit tests can drive lease
 * expiry, restart persistence and the whole allocation matrix without
 * sockets or sleeps.
 *
 * Data structures (fixed buffers, no steady-state heap traffic):
 *   - an allocation bitmap over the pool offsets;
 *   - a per-offset quarantine deadline (DECLINE handling);
 *   - an open-addressing hash of leases keyed by client identity
 *     (FNV-1a, power-of-two capacity, ndp.c address-table style):
 *     O(1) lookup by client, O(1) commit, O(1) release.
 *
 * Leases are either ACTIVE (hold their offset) or REMEMBERED (sticky
 * preference after expiry, RELEASE or daemon restart — "same device,
 * same address, unless it cannot be achieved").
 */
#include "dhcp4core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum lease_state {
	LEASE_EMPTY = 0,
	LEASE_ACTIVE,
	LEASE_REMEMBERED,
	LEASE_TOMBSTONE,
};

struct dhcp4_lease {
	uint8_t state; /* enum lease_state */
	uint8_t id[DRCOM_DHCP4_CLIENT_ID_MAX];
	uint8_t id_len;
	int off;			 /**< assigned/preferred pool offset, -1 = none */
	uint8_t mac[6];		 /**< display bookkeeping (lease file, logs) */
	uint64_t expires_ms; /**< LEASE_ACTIVE only */
};

struct drcom_dhcp4core {
	uint32_t base; /**< host order, network address */
	uint32_t size; /**< pool size (2^(32-plen)) */
	uint32_t lease_sec;
	unsigned max_leases;

	uint8_t *inuse; /**< allocation bitmap, size bits */
	uint64_t *quar; /**< per-offset quarantine deadline, 0 = none */
	unsigned n_active;

	struct dhcp4_lease *leases; /**< open-addressing hash table */
	size_t cap;					/**< power of two */
	size_t count;				/**< ACTIVE + REMEMBERED entries */
};

/* ---- pool helpers ---- */

static uint32_t pool_size_for(uint8_t plen)
{
	/* 2^(32-plen) without UB for plen >= 32 (guarded earlier anyway). */
	return UINT32_C(1) << (32 - plen);
}

static size_t off_of(const drcom_dhcp4core_t *c, uint32_t addr)
{
	return (size_t)(addr - c->base);
}

static uint32_t addr_of(const drcom_dhcp4core_t *c, size_t off)
{
	return c->base + (uint32_t)off;
}

static bool bit_test(const uint8_t *map, size_t i)
{
	return (map[i / 8] & (uint8_t)(1u << (i % 8))) != 0;
}

static void bit_set(uint8_t *map, size_t i)
{
	map[i / 8] |= (uint8_t)(1u << (i % 8));
}

static void bit_clear(uint8_t *map, size_t i)
{
	map[i / 8] &= (uint8_t) ~(1u << (i % 8));
}

/** True when @p off is allocatable right now: not reserved, not
 *  in use, not quarantined. */
static bool off_free(const drcom_dhcp4core_t *c, size_t off, uint64_t now_ms)
{
	if (bit_test(c->inuse, off))
		return false;
	if (c->quar[off] != 0 && c->quar[off] > now_ms)
		return false;
	return true;
}

/* ---- lease hash ---- */

static uint64_t id_hash(const uint8_t *id, size_t len)
{
	uint64_t h = UINT64_C(0xcbf29ce484222325);
	for (size_t i = 0; i < len; i++) {
		h ^= id[i];
		h *= UINT64_C(0x100000001b3);
	}
	return h;
}

static struct dhcp4_lease *
lease_find_slot(drcom_dhcp4core_t *c, const uint8_t *id, size_t len)
{
	size_t mask = c->cap - 1;
	size_t i = (size_t)(id_hash(id, len) & (uint64_t)mask);
	for (size_t k = 0; k < c->cap; k++) {
		struct dhcp4_lease *l = &c->leases[(i + k) & mask];
		if (l->state == LEASE_EMPTY)
			return NULL;
		if (l->state == LEASE_TOMBSTONE)
			continue;
		if (l->id_len == len && memcmp(l->id, id, len) == 0)
			return l;
	}
	return NULL;
}

/** The client's live entry, or NULL. */
static struct dhcp4_lease *lease_find(drcom_dhcp4core_t *c,
									  const drcom_dhcp4_client_t *cl)
{
	if (!cl->id || cl->len == 0 || cl->len > DRCOM_DHCP4_CLIENT_ID_MAX)
		return NULL;
	return lease_find_slot(c, cl->id, cl->len);
}

/** Insert (or reuse) a REMEMBERED/ACTIVE entry for the client. */
static struct dhcp4_lease *
lease_insert(drcom_dhcp4core_t *c, const drcom_dhcp4_client_t *cl, const uint8_t mac[6])
{
	struct dhcp4_lease *l = lease_find(c, cl);
	if (l)
		return l;

	size_t mask = c->cap - 1;
	size_t i = (size_t)(id_hash(cl->id, cl->len) & (uint64_t)mask);
	for (size_t k = 0; k < c->cap; k++) {
		struct dhcp4_lease *slot = &c->leases[(i + k) & mask];
		if (slot->state == LEASE_EMPTY || slot->state == LEASE_TOMBSTONE) {
			memset(slot, 0, sizeof(*slot));
			slot->state = LEASE_REMEMBERED;
			slot->off = -1;
			memcpy(slot->id, cl->id, cl->len);
			slot->id_len = (uint8_t)cl->len;
			if (mac)
				memcpy(slot->mac, mac, 6);
			c->count++;
			return slot;
		}
	}

	/* Table full: evict the oldest REMEMBERED entry and retry. */
	for (size_t k = 0; k < c->cap; k++) {
		struct dhcp4_lease *slot = &c->leases[k];
		if (slot->state == LEASE_REMEMBERED) {
			slot->state = LEASE_TOMBSTONE;
			c->count--;
			return lease_insert(c, cl, mac);
		}
	}
	return NULL;
}

/** Release @p l's hold on its offset (if any), keep the entry as a
 *  remembered preference. */
static void lease_release_offset(drcom_dhcp4core_t *c, struct dhcp4_lease *l)
{
	if (l->off < 0)
		return;
	if (l->state == LEASE_ACTIVE) {
		bit_clear(c->inuse, (size_t)l->off);
		c->n_active--;
		l->state = LEASE_REMEMBERED;
	}
}

/** Commit @p off to @p l: drop any old offset, mark in use, extend. */
static void
lease_commit(drcom_dhcp4core_t *c, struct dhcp4_lease *l, int off, uint64_t now_ms)
{
	if (l->state == LEASE_ACTIVE && l->off != off) {
		bit_clear(c->inuse, (size_t)l->off);
		c->n_active--;
	}
	if (l->state != LEASE_ACTIVE)
		c->n_active++;
	l->state = LEASE_ACTIVE;
	l->off = off;
	l->expires_ms = now_ms + (uint64_t)c->lease_sec * 1000u;
	bit_set(c->inuse, (size_t)off);
}

/* ---- sticky allocation ---- */

/**
 * The preferred offset for @p client, honoring the sticky policy:
 *  1. the client's current lease (renewal);
 *  2. the client's remembered lease (expired / released / restarted);
 *  3. the requested address when its offset is free;
 *  4. the lowest free offset.
 * "Unless it cannot be achieved": an offset actively leased or
 * quarantined is skipped, and the next preference applies.
 */
static int alloc_preferred(drcom_dhcp4core_t *c,
						   const drcom_dhcp4_client_t *cl,
						   uint32_t requested_ip,
						   uint64_t now_ms)
{
	struct dhcp4_lease *l = lease_find(c, cl);
	if (l && l->off >= 0) {
		if (l->state == LEASE_ACTIVE)
			return l->off; /* renewal: same address */
		if (off_free(c, (size_t)l->off, now_ms))
			return l->off; /* remembered: same address back */
	}

	if (requested_ip != 0 && drcom_dhcp4core_in_pool(c, requested_ip)) {
		size_t off = off_of(c, requested_ip);
		if (off_free(c, off, now_ms))
			return (int)off;
	}

	for (size_t off = 1; off < c->size - 1; off++) {
		if (off_free(c, off, now_ms))
			return (int)off;
	}
	return -1;
}

/** True when @p off may be committed for @p l's client: free, already
 *  the client's, or remembered by the same client. */
static bool off_commit_ok(const drcom_dhcp4core_t *c,
						  const struct dhcp4_lease *l,
						  size_t off,
						  uint64_t now_ms)
{
	if (!drcom_dhcp4core_in_pool(c, addr_of(c, off)))
		return false;
	if (l && l->off == (int)off && l->state == LEASE_ACTIVE)
		return true; /* renewal of the same address */
	if (!bit_test(c->inuse, off)) {
		/* A remembered preference pointing here is fine — the
		 * new commit takes the offset over. */
		if (c->quar[off] != 0 && c->quar[off] > now_ms)
			return false;
		return true;
	}
	return false; /* actively held by someone else */
}

/* ---- lifecycle ---- */

drcom_dhcp4core_t *drcom_dhcp4core_new(const drcom_dhcp4core_conf_t *conf)
{
	if (!conf)
		return NULL;
	if (conf->pool_plen < DRCOM_DHCP4_POOL_PLEN_MIN ||
		conf->pool_plen > DRCOM_DHCP4_POOL_PLEN_MAX)
		return NULL;
	if (conf->lease_sec == 0 || conf->max_leases < 8)
		return NULL;
	if (conf->n_reserved > DRCOM_DHCP4_RESERVED_MAX)
		return NULL;

	drcom_dhcp4core_t *c = calloc(1, sizeof(*c));
	if (!c)
		return NULL;
	c->base = conf->pool_addr;
	c->size = pool_size_for(conf->pool_plen);
	c->lease_sec = conf->lease_sec;
	c->max_leases = conf->max_leases;

	c->inuse = calloc((c->size + 7) / 8, 1);
	c->quar = calloc(c->size, sizeof(uint64_t));
	if (!c->inuse || !c->quar)
		goto fail;

	/* Reserve network, broadcast and the configured addresses. */
	bit_set(c->inuse, 0);
	bit_set(c->inuse, c->size - 1);
	for (unsigned i = 0; i < conf->n_reserved; i++) {
		if (drcom_dhcp4core_in_pool(c, conf->reserved[i]))
			bit_set(c->inuse, off_of(c, conf->reserved[i]));
	}

	size_t cap = 64;
	while (cap < (size_t)conf->max_leases * 4)
		cap *= 2;
	c->leases = calloc(cap, sizeof(*c->leases));
	if (!c->leases)
		goto fail;
	c->cap = cap;
	return c;

fail:
	free(c->inuse);
	free(c->quar);
	free(c->leases);
	free(c);
	return NULL;
}

void drcom_dhcp4core_free(drcom_dhcp4core_t *c)
{
	if (!c)
		return;
	free(c->inuse);
	free(c->quar);
	free(c->leases);
	free(c);
}

bool drcom_dhcp4core_in_pool(const drcom_dhcp4core_t *c, uint32_t addr)
{
	return c && addr >= c->base && addr < c->base + c->size;
}

/* ---- the RFC 2131 4.3 decision table ---- */

static drcom_dhcp4core_result_t result(drcom_dhcp4core_action_t a, uint32_t addr)
{
	drcom_dhcp4core_result_t r = {a, addr};
	return r;
}

/** Commit @p off for the client (or renew).  Returns 0 on success. */
static int try_commit(drcom_dhcp4core_t *c,
					  const drcom_dhcp4_client_t *cl,
					  const drcom_dhcp4_request_t *req,
					  int off,
					  uint64_t now_ms)
{
	struct dhcp4_lease *l = lease_find(c, cl);
	if (!off_commit_ok(c, l, (size_t)off, now_ms))
		return -1;

	if (!l) {
		if (c->n_active >= c->max_leases)
			return -1;
		l = lease_insert(c, cl, req->chaddr);
		if (!l)
			return -1;
	}
	if (l->state != LEASE_ACTIVE && c->n_active >= c->max_leases)
		return -1;
	lease_commit(c, l, off, now_ms);
	return 0;
}

drcom_dhcp4core_result_t drcom_dhcp4core_handle(drcom_dhcp4core_t *c,
												const drcom_dhcp4_client_t *cl,
												const drcom_dhcp4_request_t *req,
												uint64_t now_ms)
{
	if (!c || !cl || !cl->id || cl->len == 0 || cl->len > DRCOM_DHCP4_CLIENT_ID_MAX ||
		!req)
		return result(DRCOM_DHCP4_ACTION_SILENT, 0);

	switch (req->msg_type) {
	case DRCOM_DHCP4_MSG_DISCOVER: {
		int off = alloc_preferred(c, cl, req->requested_ip, now_ms);
		if (off < 0)
			return result(DRCOM_DHCP4_ACTION_SILENT, 0);
		return result(DRCOM_DHCP4_ACTION_OFFER, addr_of(c, (size_t)off));
	}

	case DRCOM_DHCP4_MSG_REQUEST:
		if (req->has_server_id) {
			/* SELECTING */
			if (!req->server_id_is_ours)
				return result(DRCOM_DHCP4_ACTION_SILENT, 0);
			uint32_t target = req->requested_ip;
			if (target == 0) {
				int off = alloc_preferred(c, cl, 0, now_ms);
				if (off < 0)
					return result(DRCOM_DHCP4_ACTION_NAK, 0);
				target = addr_of(c, (size_t)off);
			}
			if (!drcom_dhcp4core_in_pool(c, target))
				return result(DRCOM_DHCP4_ACTION_NAK, 0);
			if (try_commit(c, cl, req, (int)off_of(c, target), now_ms) < 0)
				return result(DRCOM_DHCP4_ACTION_NAK, 0);
			return result(DRCOM_DHCP4_ACTION_ACK, target);
		}
		if (req->requested_ip != 0) {
			/* INIT-REBOOT */
			if (!drcom_dhcp4core_in_pool(c, req->requested_ip))
				return result(DRCOM_DHCP4_ACTION_NAK, 0);
			if (try_commit(c, cl, req, (int)off_of(c, req->requested_ip), now_ms) < 0)
				return result(DRCOM_DHCP4_ACTION_NAK, 0);
			return result(DRCOM_DHCP4_ACTION_ACK, req->requested_ip);
		}
		if (req->ciaddr != 0) {
			/* RENEWING / REBINDING: silent for unknown clients */
			struct dhcp4_lease *l = lease_find(c, cl);
			if (!l || l->state != LEASE_ACTIVE)
				return result(DRCOM_DHCP4_ACTION_SILENT, 0);
			if (l->off < 0 || addr_of(c, (size_t)l->off) != req->ciaddr)
				return result(DRCOM_DHCP4_ACTION_NAK, 0);
			lease_commit(c, l, l->off, now_ms);
			return result(DRCOM_DHCP4_ACTION_ACK, req->ciaddr);
		}
		return result(DRCOM_DHCP4_ACTION_SILENT, 0);

	case DRCOM_DHCP4_MSG_DECLINE: {
		/* The client found a conflict on the offered/leased address:
		 * quarantine it and forget the client's preference. */
		uint32_t bad = req->requested_ip ? req->requested_ip : req->ciaddr;
		if (drcom_dhcp4core_in_pool(c, bad)) {
			size_t off = off_of(c, bad);
			c->quar[off] = now_ms + DRCOM_DHCP4_QUARANTINE_MS;
		}
		struct dhcp4_lease *l = lease_find(c, cl);
		if (l) {
			lease_release_offset(c, l);
			l->off = -1;
		}
		return result(DRCOM_DHCP4_ACTION_SILENT, 0);
	}

	case DRCOM_DHCP4_MSG_RELEASE: {
		struct dhcp4_lease *l = lease_find(c, cl);
		if (l)
			lease_release_offset(c, l); /* offset freed, remembered */
		return result(DRCOM_DHCP4_ACTION_SILENT, 0);
	}

	case DRCOM_DHCP4_MSG_INFORM:
		if (req->ciaddr == 0)
			return result(DRCOM_DHCP4_ACTION_SILENT, 0);
		return result(DRCOM_DHCP4_ACTION_ACK, req->ciaddr);

	default:
		return result(DRCOM_DHCP4_ACTION_SILENT, 0);
	}
}

unsigned
drcom_dhcp4core_gc(drcom_dhcp4core_t *c, uint64_t now_ms, uint32_t *expired, size_t cap)
{
	if (!c)
		return 0;
	unsigned n = 0;
	for (size_t i = 0; i < c->cap; i++) {
		struct dhcp4_lease *l = &c->leases[i];
		if (l->state != LEASE_ACTIVE)
			continue;
		if (now_ms < l->expires_ms)
			continue;
		if (expired && cap > 0 && l->off >= 0)
			expired[n < cap ? n : cap - 1] = addr_of(c, (size_t)l->off);
		lease_release_offset(c, l);
		n++;
	}
	return n;
}

unsigned drcom_dhcp4core_active_leases(const drcom_dhcp4core_t *c)
{
	return c ? c->n_active : 0;
}

/* ---- lease file (dnsmasq-compatible text) ---- */

static void mac_to_str(const uint8_t mac[6], char *out, size_t cap)
{
	snprintf(out,
			 cap,
			 "%02x:%02x:%02x:%02x:%02x:%02x",
			 mac[0],
			 mac[1],
			 mac[2],
			 mac[3],
			 mac[4],
			 mac[5]);
}

static void id_to_hex(const uint8_t *id, size_t len, char *out, size_t cap)
{
	size_t n = 0;
	for (size_t i = 0; i < len && n + 2 < cap; i++) {
		snprintf(out + n, cap - n, "%02x", id[i]);
		n += 2;
	}
	out[n < cap ? n : cap - 1] = 0;
}

int drcom_dhcp4core_save(const drcom_dhcp4core_t *c, const char *path, uint64_t now_ms)
{
	if (!c || !path)
		return -EINVAL;

	char tmp[512];
	int r = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (r < 0 || (size_t)r >= sizeof(tmp))
		return -ENAMETOOLONG;

	FILE *fp = fopen(tmp, "w");
	if (!fp)
		return -errno;

	for (size_t i = 0; i < c->cap; i++) {
		const struct dhcp4_lease *l = &c->leases[i];
		if (l->state != LEASE_ACTIVE && l->state != LEASE_REMEMBERED)
			continue;
		if (l->off < 0)
			continue;
		uint32_t expiry = 1; /* remembered: past for any loader */
		if (l->state == LEASE_ACTIVE)
			expiry = (uint32_t)(l->expires_ms / 1000);
		char mac[18], idhex[DRCOM_DHCP4_CLIENT_ID_MAX * 2 + 1];
		mac_to_str(l->mac, mac, sizeof(mac));
		id_to_hex(l->id, l->id_len, idhex, sizeof(idhex));
		struct in_addr a = {.s_addr = htonl(addr_of(c, (size_t)l->off))};
		fprintf(fp, "%u %s %s * %s\n", expiry, mac, inet_ntoa(a), idhex);
	}

	if (fclose(fp) != 0)
		return -errno;
	if (rename(tmp, path) < 0)
		return -errno;
	return 0;
}

/** Parse one lease line: "<expiry> <mac> <ip> <hostname> <clientid>". */
static int load_line(drcom_dhcp4core_t *c, const char *line, uint64_t now_ms)
{
	unsigned long expiry = 0;
	char mac[32], ip[64], host[256], cid[DRCOM_DHCP4_CLIENT_ID_MAX * 2 + 4];

	int n = sscanf(line, "%lu %31s %63s %255s %70s", &expiry, mac, ip, host, cid);
	if (n < 3)
		return -1;

	struct in_addr a;
	if (inet_pton(AF_INET, ip, &a) != 1)
		return -1;
	uint32_t addr = ntohl(a.s_addr);
	if (!drcom_dhcp4core_in_pool(c, addr))
		return -1;
	size_t off = off_of(c, addr);

	/* The MAC column is display bookkeeping for the lease entry;
	 *  an unparseable MAC makes the line corrupt (a dnsmasq lease
	 *  file always carries one). */
	uint8_t macb[6];
	unsigned m[6];
	if (sscanf(mac, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		macb[i] = (uint8_t)m[i];

	/* Identity: the clientid column when it is not "*", else the MAC
	 *  column (chaddr-identified clients). */
	uint8_t id[DRCOM_DHCP4_CLIENT_ID_MAX];
	size_t id_len;
	if (n >= 5 && strcmp(cid, "*") != 0) {
		id_len = 0;
		for (size_t i = 0; cid[i] && id_len < sizeof(id); i += 2) {
			unsigned v;
			if (sscanf(cid + i, "%2x", &v) != 1)
				return -1;
			id[id_len++] = (uint8_t)v;
		}
	} else {
		memcpy(id, macb, 6);
		id_len = 6;
	}
	if (id_len == 0)
		return -1;

	bool active = (uint64_t)expiry * 1000u > now_ms;

	/* The loaded entry becomes an active or remembered preference for
	 *  its client; a conflicting offset keeps the first claim. */
	drcom_dhcp4_client_t cl = {.id = id, .len = id_len};
	struct dhcp4_lease *l = lease_find(c, &cl);
	if (!l) {
		l = lease_insert(c, &cl, macb);
		if (!l)
			return -1;
	}
	if (l->off >= 0)
		return 0; /* keep the first preference */

	if (active && !bit_test(c->inuse, off) && c->n_active < c->max_leases) {
		l->state = LEASE_ACTIVE;
		l->off = (int)off;
		l->expires_ms = (uint64_t)expiry * 1000u; /* wall clock ms */
		bit_set(c->inuse, off);
		c->n_active++;
	} else {
		l->off = (int)off; /* remembered preference */
	}
	return 0;
}

int drcom_dhcp4core_load(drcom_dhcp4core_t *c, const char *path, uint64_t now_ms)
{
	if (!c || !path)
		return -EINVAL;

	FILE *fp = fopen(path, "r");
	if (!fp)
		return errno == ENOENT ? 0 : -errno;

	char line[512];
	while (fgets(line, sizeof(line), fp)) {
		if (line[0] == '#')
			continue;					  /* dnsmasq writes DUID header lines */
		(void)load_line(c, line, now_ms); /* corrupt lines skipped */
	}
	fclose(fp);
	return 0;
}
