/*
 * fuzz_stats_print — je_malloc_stats_print(write_cb, cbopaque, opts): the text
 * and JSON emitters (src/stats.c, emitter.h), malloc_vsnprintf, and the ctl
 * stats refresh.  Byte 0 picks a few allocations so arenas/bins/extents have
 * content; the rest of the input is the opts string (NUL-terminated copy).
 * Everything allocated is freed before returning.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <jemalloc/jemalloc.h>

static size_t sink;

static void write_cb(void *opaque, const char *s) {
	(void)opaque;
	size_t n = strlen(s); /* reads every byte it is given */
	for (size_t i = 0; i < n; i++) sink += (unsigned char)s[i];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > 4096) return -1;
	void *p[16] = {0};
	uint8_t sel = data[0];
	for (int i = 0; i < 16; i++) {
		if (sel & (1u << (i % 8))) p[i] = je_mallocx((size_t)8 << i, 0);
	}
	char *opts = malloc(size);
	memcpy(opts, data + 1, size - 1);
	opts[size - 1] = '\0';
	je_malloc_stats_print(write_cb, NULL, opts);
	free(opts);
	for (int i = 0; i < 16; i++)
		if (p[i]) je_dallocx(p[i], 0);
	return 0;
}
