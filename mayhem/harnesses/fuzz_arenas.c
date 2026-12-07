/*
 * fuzz_arenas — explicit arenas and thread caches: arenas.create,
 * arena.<i>.reset/destroy/purge/decay, tcache.create/flush/destroy,
 * thread.arena, and allocation through MALLOCX_ARENA / MALLOCX_TCACHE flags
 * (arena reset/destroy, tcache + cache_bin flush paths, decay, extent
 * merge/split, base.c).  2-byte-header records: [op] [a] [b] [c].
 * The harness follows jemalloc's documented contract (jemalloc(3)): explicit
 * tcaches are flushed before an arena reset/destroy, and pointers owned by a
 * reset/destroyed arena (found with arenas.lookup) are dropped, not freed.
 * At the end every pointer is freed, every tcache destroyed, every created
 * arena destroyed and thread.arena restored, so inputs do not leak state.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jemalloc/jemalloc.h>

#define NA 8
#define NT 8
#define NS 64
static unsigned arenas[NA]; static int narenas_live[NA];
static unsigned tcaches[NT]; static int tc_live[NT];
static struct { void *p; unsigned arena; size_t size; } slots[NS];

static unsigned lookup(void *p) {
	unsigned a = ~0u; size_t l = sizeof(a);
	if (je_mallctl("arenas.lookup", &a, &l, &p, sizeof(p)) != 0) abort();
	return a;
}

static void flush_tcaches(void) {
	for (int t = 0; t < NT; t++)
		if (tc_live[t]) je_mallctl("tcache.flush", NULL, NULL, &tcaches[t], sizeof(unsigned));
	je_mallctl("thread.tcache.flush", NULL, NULL, NULL, 0);
}

static void drop_arena_ptrs(unsigned a) {
	for (int i = 0; i < NS; i++)
		if (slots[i].p && slots[i].arena == a) slots[i].p = NULL;
}

static int tflag(uint8_t b) {
	int t = b % (NT + 1);
	if (t == NT || !tc_live[t]) return (b & 0x80) ? MALLOCX_TCACHE_NONE : 0;
	return MALLOCX_TCACHE(tcaches[t]);
}

static int aflag(uint8_t b) {
	int a = b % (NA + 1);
	if (a == NA || !narenas_live[a]) return 0;
	return MALLOCX_ARENA(arenas[a]);
}

static void arena_ctl(unsigned a, const char *what) {
	char name[64];
	snprintf(name, sizeof(name), "arena.%u.%s", a, what);
	je_mallctl(name, NULL, NULL, NULL, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	unsigned orig_arena; size_t l = sizeof(orig_arena);
	je_mallctl("thread.arena", &orig_arena, &l, NULL, 0);
	for (size_t off = 0; off + 4 <= size; off += 4) {
		uint8_t op = data[off], a = data[off + 1], b = data[off + 2], c = data[off + 3];
		int ai = a % NA, ti = a % NT, si = b % NS;
		switch (op % 12) {
		case 0: /* arenas.create */
			if (!narenas_live[ai]) {
				l = sizeof(unsigned);
				if (je_mallctl("arenas.create", &arenas[ai], &l, NULL, 0) == 0)
					narenas_live[ai] = 1;
			}
			break;
		case 1: /* arena.<i>.destroy */
		case 2: /* arena.<i>.reset */
			if (narenas_live[ai]) {
				unsigned cur; l = sizeof(cur);
				je_mallctl("thread.arena", &cur, &l, NULL, 0);
				if (cur == arenas[ai])
					je_mallctl("thread.arena", NULL, NULL, &orig_arena, sizeof(orig_arena));
				flush_tcaches();
				drop_arena_ptrs(arenas[ai]);
				arena_ctl(arenas[ai], op % 12 == 1 ? "destroy" : "reset");
				if (op % 12 == 1) narenas_live[ai] = 0;
			}
			break;
		case 3:
			arena_ctl(narenas_live[ai] ? arenas[ai] : 0, (b & 1) ? "purge" : "decay");
			break;
		case 4: /* tcache.create */
			if (!tc_live[ti]) {
				l = sizeof(unsigned);
				if (je_mallctl("tcache.create", &tcaches[ti], &l, NULL, 0) == 0)
					tc_live[ti] = 1;
			}
			break;
		case 5:
			if (tc_live[ti]) je_mallctl("tcache.flush", NULL, NULL, &tcaches[ti], sizeof(unsigned));
			break;
		case 6:
			if (tc_live[ti]) {
				je_mallctl("tcache.destroy", NULL, NULL, &tcaches[ti], sizeof(unsigned));
				tc_live[ti] = 0;
			}
			break;
		case 7: { /* allocate */
			if (slots[si].p) break;
			size_t sz = ((size_t)c + 1) << (op >> 4);
			void *p = je_mallocx(sz, aflag(a) | tflag(c) | ((op & 0x10) ? MALLOCX_ZERO : 0));
			if (p) {
				memset(p, 0x5a, sz < 64 ? sz : 64);
				slots[si].p = p; slots[si].size = sz; slots[si].arena = lookup(p);
			}
			break;
		}
		case 8: /* free through a tcache */
			if (slots[si].p) {
				if (op & 0x10) je_sdallocx(slots[si].p, slots[si].size, tflag(c));
				else je_dallocx(slots[si].p, tflag(c));
				slots[si].p = NULL;
			}
			break;
		case 9: /* rallocx, possibly into another arena */
			if (slots[si].p) {
				size_t sz = ((size_t)c + 1) << (op >> 4);
				void *q = je_rallocx(slots[si].p, sz, aflag(a) | tflag(c));
				if (q) {
					if (((unsigned char *)q)[0] != 0x5a) abort();
					memset(q, 0x5a, sz < 64 ? sz : 64);
					slots[si].p = q; slots[si].size = sz; slots[si].arena = lookup(q);
				}
			}
			break;
		case 10: /* thread.arena */
			if (narenas_live[ai])
				je_mallctl("thread.arena", NULL, NULL, &arenas[ai], sizeof(unsigned));
			else
				je_mallctl("thread.arena", NULL, NULL, &orig_arena, sizeof(orig_arena));
			break;
		default: { /* stats of a created arena */
			uint64_t e = 1;
			je_mallctl("epoch", NULL, NULL, &e, sizeof(e));
			char name[64]; size_t v = 0; l = sizeof(v);
			snprintf(name, sizeof(name), "stats.arenas.%u.pactive",
			    narenas_live[ai] ? arenas[ai] : 0);
			je_mallctl(name, &v, &l, NULL, 0);
			break;
		}
		}
	}
	je_mallctl("thread.arena", NULL, NULL, &orig_arena, sizeof(orig_arena));
	for (int i = 0; i < NS; i++)
		if (slots[i].p) { je_dallocx(slots[i].p, 0); slots[i].p = NULL; }
	for (int t = 0; t < NT; t++)
		if (tc_live[t]) {
			je_mallctl("tcache.destroy", NULL, NULL, &tcaches[t], sizeof(unsigned));
			tc_live[t] = 0;
		}
	je_mallctl("thread.tcache.flush", NULL, NULL, NULL, 0);
	for (int i = 0; i < NA; i++)
		if (narenas_live[i]) { arena_ctl(arenas[i], "destroy"); narenas_live[i] = 0; }
	return 0;
}
