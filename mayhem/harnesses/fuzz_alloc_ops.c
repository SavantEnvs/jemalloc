/*
 * fuzz_alloc_ops — drives jemalloc's public allocation API (je_ prefix) with a
 * sequence of 8-byte records:
 *   [0] op  [1] slot  [2] lg_align/shift  [3] flag bits  [4..7] size (LE u32)
 * 64 slots track the size and the flags each live allocation was made with, so
 * sized deallocation (sdallocx) gets exactly what the API contract demands.
 * Every allocation is filled with a per-slot pattern and checked on realloc /
 * free, so silent corruption inside jemalloc's own heap (which ASan cannot see)
 * becomes an abort.  All slots are freed at the end of each input.
 *
 * Built twice: plain (default options) and with -DFUZZ_HPA, which compiles in
 * a fixed je_malloc_conf enabling the hugepage allocator (src/hpa.c, psset.c,
 * sec.c) and adds purge/decay/epoch ops.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <jemalloc/jemalloc.h>

#ifdef FUZZ_HPA
/* Fixed options for this target, applied at jemalloc init (src/conf.c). */
const char *je_malloc_conf =
    "hpa:true,hpa_dirty_mult:0.25,hpa_hugification_threshold_ratio:0.5,"
    "hpa_hugify_delay_ms:0,hpa_min_purge_interval_ms:0,hpa_sec_nshards:1,"
    "background_thread:false,dirty_decay_ms:0,muzzy_decay_ms:0";
#define MAX_REAL (4u << 20)
#else
#define MAX_REAL (16u << 20)
#endif

#define NSLOTS 64
struct slot {
	unsigned char *p;
	size_t size;  /* requested size, valid for sdallocx */
	int flags;    /* alignment flags it was allocated with */
	unsigned char pat;
};
static struct slot slots[NSLOTS];

static void fill(struct slot *s) {
	size_t n = s->size < 256 ? s->size : 256;
	memset(s->p, s->pat, n);
	if (s->size > 256) {
		memset(s->p + s->size - 64, s->pat, 64);
	}
}

static void check(const struct slot *s, size_t n) {
	if (n > s->size) n = s->size;
	size_t m = n < 256 ? n : 256;
	for (size_t i = 0; i < m; i++) {
		if (s->p[i] != s->pat) abort(); /* allocator corrupted user data */
	}
}

static void release(struct slot *s, int how) {
	if (s->p == NULL) return;
	check(s, s->size);
	if (s->size > 256) {
		for (size_t i = s->size - 64; i < s->size; i++)
			if (s->p[i] != s->pat) abort();
	}
	if (s->size == 0) how = 1;
	switch (how % 3) {
	case 0: je_sdallocx(s->p, s->size, s->flags); break;
	case 1: je_dallocx(s->p, s->flags); break;
	default: je_free(s->p); break;
	}
	s->p = NULL;
}

static void set(struct slot *s, void *p, size_t size, int flags, unsigned char pat) {
	s->p = p; s->size = size; s->flags = flags; s->pat = pat;
	if (p != NULL && size > 0) fill(s);
	if (p != NULL && size == 0) s->size = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	for (size_t off = 0; off + 8 <= size; off += 8) {
		const uint8_t *r = data + off;
		uint8_t op = r[0];
		struct slot *s = &slots[r[1] % NSLOTS];
		unsigned lg = r[2] % 16;          /* up to 32 KiB alignment */
		uint32_t v = (uint32_t)r[4] | ((uint32_t)r[5] << 8) |
		    ((uint32_t)r[6] << 16) | ((uint32_t)r[7] << 24);
		size_t real = (v % MAX_REAL) + ((r[3] & 0x80) ? 0 : 1);
		int aflags = lg ? MALLOCX_LG_ALIGN(lg) : 0;
		int zflag = (r[3] & 1) ? MALLOCX_ZERO : 0;
		unsigned char pat = (unsigned char)(r[1] | 1);

#ifdef FUZZ_HPA
		/* Bias toward page..hugepage sized requests, where the HPA works. */
		if (r[3] & 0x40) real = ((size_t)(v % 512) + 1) << 12;
		switch (op % 15) {
		case 12: je_mallctl("arena.0.purge", NULL, NULL, NULL, 0); continue;
		case 13: je_mallctl("arena.0.decay", NULL, NULL, NULL, 0); continue;
		case 14: {
			uint64_t e = 1;
			je_mallctl("epoch", NULL, NULL, &e, sizeof(e));
			continue;
		}
		default: break;
		}
#endif
		switch (op % 12) {
		case 0: /* mallocx */
			release(s, r[3] >> 1);
			if (real == 0) break;
			set(s, je_mallocx(real, aflags | zflag), real, aflags, pat);
			break;
		case 1: /* rallocx */
			if (s->p == NULL || real == 0) break;
			{
				void *q = je_rallocx(s->p, real, aflags | zflag);
				if (q == NULL) break;
				s->p = q;
				check(s, real);
				s->size = real; s->flags = aflags;
				fill(s);
			}
			break;
		case 2: /* xallocx: in-place resize; returns the new usable size */
			if (s->p == NULL || real == 0) break;
			{
				size_t extra = (size_t)(r[3] & 0x3e) << 8;
				size_t usz = je_xallocx(s->p, real, extra, s->flags | zflag);
				if (usz < s->size && usz < real) abort();
				check(s, usz);
				s->size = usz;
				fill(s);
			}
			break;
		case 3: /* sized / unsized free */
			release(s, r[3]);
			break;
		case 4: { /* nallocx with unbounded size: size-class overflow checks */
			size_t big = (size_t)v << (r[3] & 0x3f);
			if ((r[3] & 0x3f) >= 32) big = ~(size_t)0 - v;
			size_t n = je_nallocx(big ? big : 1, aflags);
			if (n != 0 && n < big) abort(); /* usable size below request */
			if (big > ((size_t)1 << 62) || (n == 0 && big != 0)) {
				/* must fail cleanly */
				void *q = je_mallocx(big ? big : 1, aflags);
				if (q != NULL && (n == 0 || n < big)) abort();
				if (q != NULL) je_dallocx(q, aflags);
			}
			break;
		}
		case 5: { /* posix_memalign */
			release(s, 0);
			void *q = NULL;
			size_t al = (size_t)1 << (lg + 3);
			if (je_posix_memalign(&q, al, real) == 0) {
				if (((uintptr_t)q & (al - 1)) != 0) abort();
				set(s, q, real, MALLOCX_ALIGN(al), pat);
			}
			break;
		}
		case 6: { /* aligned_alloc */
			release(s, 1);
			size_t al = (size_t)1 << lg;
			void *q = je_aligned_alloc(al, real);
			if (q && ((uintptr_t)q & (al - 1)) != 0) abort();
			set(s, q, real, q ? MALLOCX_ALIGN(al) : 0, pat);
			break;
		}
		case 7: { /* calloc */
			release(s, 2);
			size_t nm = (r[3] & 0x1f) + 1;
			size_t each = real / nm;
			unsigned char *q = je_calloc(nm, each);
			if (q) {
				for (size_t i = 0; i < nm * each && i < 4096; i++)
					if (q[i]) abort();
			}
			set(s, q, nm * each, 0, pat);
			break;
		}
		case 8: /* realloc (drops alignment flags) */
			if (s->p == NULL) {
				set(s, je_realloc(NULL, real), real, 0, pat);
			} else if (real > 0) {
				void *q = je_realloc(s->p, real);
				if (q == NULL) break;
				s->p = q;
				check(s, real);
				s->size = real; s->flags = 0;
				fill(s);
			}
			break;
		case 9: /* usable size queries */
			if (s->p) {
				size_t u1 = je_malloc_usable_size(s->p);
				size_t u2 = je_sallocx(s->p, 0);
				if (u1 != u2 || u1 < s->size) abort();
				if (je_nallocx(s->size ? s->size : 1, s->flags) != u1 && s->size) abort();
			}
			break;
		case 10: /* malloc / free */
			release(s, 2);
			set(s, je_malloc(real), real, 0, pat);
			break;
		default: { /* huge aligned requests must fail without corrupting state */
			/* >= 2^50 bytes: can never be backed, so only the size and
			 * alignment arithmetic (sz.h) runs. */
			size_t al = (size_t)1 << (r[2] % 63);
			size_t big = ((size_t)1 << (50 + (r[3] % 14))) - v;
			void *q = je_mallocx(big, MALLOCX_ALIGN(al));
			if (q) je_dallocx(q, MALLOCX_ALIGN(al));
			break;
		}
		}
	}
	for (int i = 0; i < NSLOTS; i++) release(&slots[i], i);
	return 0;
}
