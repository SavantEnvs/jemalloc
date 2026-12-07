/*
 * fuzz_mallctl — the mallctl namespace (src/ctl.c): name parsing and MIB
 * translation, indexed nodes, read handlers and an allow-list of writable
 * nodes.  Records:
 *   op%4 == 0: [len] [name bytes]  -> je_mallctlnametomib (lookup only; no
 *              node executes, so arbitrary names are safe)
 *   op%4 == 1: [idx] [i]           -> read table node idx (with "%" = i) via
 *              nametomib + mallctlbymib, and via je_mallctl by name
 *   op%4 == 2: [idx] [i] [len] [value bytes] -> write an allow-listed node
 *   op%4 == 3: [slot] [size]       -> allocate/free so stats have content
 * Nodes whose value is a caller pointer (hooks, extent_hooks, utilization
 * queries, arenas.create with hooks, prof dumps) are never executed: a fuzzed
 * pointer there is a harness bug, not a finding.  Every write is undone
 * (old value restored) before the input returns, and all allocations freed,
 * so each input starts from the same allocator settings.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jemalloc/jemalloc.h>

static const char *const rd[] = {
	"version", "epoch", "config.cache_oblivious", "config.debug", "config.fill",
	"config.lazy_lock", "config.malloc_conf", "config.opt_safety_checks",
	"config.prof", "config.stats", "config.utrace", "config.xmalloc",
	"opt.abort", "opt.abort_conf", "opt.cache_oblivious", "opt.confirm_conf",
	"opt.metadata_thp", "opt.retain", "opt.dss", "opt.narenas",
	"opt.percpu_arena", "opt.oversize_threshold", "opt.background_thread",
	"opt.dirty_decay_ms", "opt.muzzy_decay_ms", "opt.stats_print_opts",
	"opt.junk", "opt.zero", "opt.tcache", "opt.tcache_max", "opt.thp",
	"opt.hpa", "opt.hpa_slab_max_alloc", "opt.hpa_dirty_mult",
	"opt.hpa_sec_nshards", "opt.lg_extent_max_active_fit", "opt.zero_realloc",
	"opt.malloc_conf.symlink", "opt.malloc_conf.env_var",
	"opt.malloc_conf.global_var", "opt.mutex_max_spin",
	"thread.arena", "thread.allocated", "thread.deallocated",
	"thread.tcache.enabled", "thread.tcache.max", "thread.peak.read",
	"arena.%.initialized", "arena.%.dss", "arena.%.dirty_decay_ms",
	"arena.%.muzzy_decay_ms", "arena.%.oversize_threshold",
	"arena.%.retain_grow_limit",
	"arenas.narenas", "arenas.dirty_decay_ms", "arenas.muzzy_decay_ms",
	"arenas.quantum", "arenas.page", "arenas.hugepage", "arenas.tcache_max",
	"arenas.nbins", "arenas.nhbins", "arenas.bin.%.size", "arenas.bin.%.nregs",
	"arenas.bin.%.slab_size", "arenas.bin.%.nshards", "arenas.nlextents",
	"arenas.lextent.%.size",
	"stats.allocated", "stats.active", "stats.metadata", "stats.metadata_edata",
	"stats.metadata_rtree", "stats.metadata_thp", "stats.resident",
	"stats.mapped", "stats.retained", "stats.zero_reallocs",
	"stats.background_thread.num_threads", "stats.mutexes.ctl.num_ops",
	"stats.arenas.%.nthreads", "stats.arenas.%.uptime", "stats.arenas.%.dss",
	"stats.arenas.%.dirty_decay_ms", "stats.arenas.%.pactive",
	"stats.arenas.%.pdirty", "stats.arenas.%.pmuzzy", "stats.arenas.%.mapped",
	"stats.arenas.%.retained", "stats.arenas.%.extent_avail",
	"stats.arenas.%.dirty_npurge", "stats.arenas.%.base",
	"stats.arenas.%.internal", "stats.arenas.%.resident",
	"stats.arenas.%.tcache_bytes", "stats.arenas.%.small.allocated",
	"stats.arenas.%.small.nmalloc", "stats.arenas.%.large.allocated",
	"stats.arenas.%.large.nrequests", "stats.arenas.%.bins.%.nmalloc",
	"stats.arenas.%.bins.%.curregs", "stats.arenas.%.bins.%.nslabs",
	"stats.arenas.%.bins.%.mutex.num_ops", "stats.arenas.%.lextents.%.nmalloc",
	"stats.arenas.%.lextents.%.curlextents", "stats.arenas.%.extents.%.ndirty",
	"stats.arenas.%.extents.%.dirty_bytes", "stats.arenas.%.hpa_shard.npurges",
	"stats.arenas.%.hpa_shard.nhugifies",
	"stats.arenas.%.hpa_shard.slabs.npageslabs_huge",
	"stats.arenas.%.hpa_shard.full_slabs.nactive_huge",
	"stats.arenas.%.mutexes.large.num_ops",
	"experimental.hpa_shard_sets.nhpa_shard_sets",
};
#define NRD (sizeof(rd) / sizeof(rd[0]))

/* Writable allow-list.  kind: 0 void action, else the value size; 's' string. */
struct wr { const char *name; int kind; };
static const struct wr wr[] = {
	{"epoch", 8}, {"arena.%.purge", 0}, {"arena.%.decay", 0},
	{"arena.%.dirty_decay_ms", (int)sizeof(ssize_t)},
	{"arena.%.muzzy_decay_ms", (int)sizeof(ssize_t)},
	{"arena.%.oversize_threshold", (int)sizeof(size_t)},
	{"arena.%.retain_grow_limit", (int)sizeof(size_t)},
	{"arena.%.dss", 's'},
	{"arenas.dirty_decay_ms", (int)sizeof(ssize_t)},
	{"arenas.muzzy_decay_ms", (int)sizeof(ssize_t)},
	{"thread.tcache.enabled", 1}, {"thread.tcache.max", (int)sizeof(size_t)},
	{"thread.tcache.flush", 0}, {"thread.idle", 0}, {"thread.peak.reset", 0},
	{"thread.arena", (int)sizeof(unsigned)},
};
#define NWR (sizeof(wr) / sizeof(wr[0]))

struct undo { char name[96]; int kind; unsigned char old[64]; size_t len; };
static struct undo undo[64];
static int nundo;
static char strbuf[64][64];

static void subst(char *out, size_t outsz, const char *pat, unsigned i, unsigned j) {
	size_t o = 0; int k = 0;
	for (const char *c = pat; *c && o + 12 < outsz; c++) {
		if (*c == '%') o += (size_t)snprintf(out + o, outsz - o, "%u", k++ ? j : i);
		else out[o++] = *c;
	}
	out[o] = '\0';
}

static unsigned pick_index(uint8_t b) {
	switch (b >> 6) {
	case 0: return b & 3;
	case 1: return 4096 + (b & 1); /* MALLCTL_ARENAS_ALL / _DESTROYED */
	default: return b & 0x3f;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	void *slots[16] = {0};
	unsigned char oldv[64];
	size_t off = 0;
	nundo = 0;
	while (off < size) {
		uint8_t op = data[off++];
		if (op % 4 == 0) {
			if (off >= size) break;
			size_t n = data[off++] % 80;
			if (n > size - off) n = size - off;
			char name[96];
			memcpy(name, data + off, n);
			name[n] = '\0';
			off += n;
			size_t mib[16], miblen = (op >> 2) % 17;
			je_mallctlnametomib(name, mib, &miblen);
		} else if (op % 4 == 1) {
			if (off + 2 > size) break;
			char name[128];
			const char *pat = rd[data[off] % NRD];
			subst(name, sizeof(name), pat, pick_index(data[off + 1]),
			    data[off + 1] % 40);
			/* MIB position of the first indexed component, if any. */
			const char *pc = strchr(pat, '%');
			size_t ipos = 0;
			for (const char *c = pat; pc && c < pc; c++) ipos += (*c == '.');
			off += 2;
			size_t len = (op & 0x80) ? (op >> 2) % 16 : sizeof(oldv);
			je_mallctl(name, oldv, &len, NULL, 0);
			size_t mib[16], miblen = 16;
			if (je_mallctlnametomib(name, mib, &miblen) == 0) {
				len = sizeof(oldv);
				je_mallctlbymib(mib, miblen, oldv, &len, NULL, 0);
				/* Re-index the first indexed component through the MIB. */
				if (pc != NULL && ipos < miblen) {
					mib[ipos] = op >> 3;
					len = sizeof(oldv);
					je_mallctlbymib(mib, miblen, oldv, &len, NULL, 0);
				}
			}
		} else if (op % 4 == 2) {
			if (off + 3 > size) break;
			const struct wr *w = &wr[data[off] % NWR];
			char name[96];
			subst(name, sizeof(name), w->name, pick_index(data[off + 1]), 0);
			size_t vlen = data[off + 2] % 17;
			off += 3;
			if (vlen > size - off) vlen = size - off;
			unsigned char val[64] = {0};
			memcpy(val, data + off, vlen);
			off += vlen;
			if (w->kind == 0) {
				je_mallctl(name, NULL, NULL, NULL, 0);
			} else if (w->kind == 's') {
				if (nundo >= 64) continue;
				char *sb = strbuf[nundo];
				memcpy(sb, val, vlen);
				sb[vlen] = '\0';
				const char *oldp = NULL; size_t ol = sizeof(oldp);
				const char *newp = sb;
				if (je_mallctl(name, (void *)&oldp, &ol, (void *)&newp, sizeof(newp)) == 0
				    && strcmp(w->name, "arena.%.dss") == 0) {
					struct undo *u = &undo[nundo++];
					snprintf(u->name, sizeof(u->name), "%s", name);
					u->kind = 's'; memcpy(u->old, &oldp, sizeof(oldp)); u->len = sizeof(oldp);
				}
			} else {
				/* Correct size unless the high op bit asks for a wrong one. */
				size_t nl = (op & 0x80) ? vlen : (size_t)w->kind;
				size_t ol = (size_t)w->kind;
				if (strcmp(name, "epoch") == 0) {
					je_mallctl(name, oldv, &ol, val, nl);
				} else if (nundo < 64 &&
				    je_mallctl(name, oldv, &ol, NULL, 0) == 0 &&
				    je_mallctl(name, NULL, NULL, val, nl) == 0) {
					struct undo *u = &undo[nundo++];
					snprintf(u->name, sizeof(u->name), "%s", name);
					u->kind = w->kind; memcpy(u->old, oldv, ol); u->len = ol;
				}
			}
		} else {
			if (off + 2 > size) break;
			void **s = &slots[data[off] % 16];
			if (*s) { je_free(*s); *s = NULL; }
			else *s = je_malloc(((size_t)data[off + 1] + 1) << (data[off] >> 4));
			off += 2;
		}
	}
	while (nundo > 0) {
		struct undo *u = &undo[--nundo];
		je_mallctl(u->name, NULL, NULL, u->old, u->len);
	}
	for (int i = 0; i < 16; i++) if (slots[i]) je_free(slots[i]);
	return 0;
}
