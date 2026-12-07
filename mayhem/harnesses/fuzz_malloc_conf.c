/*
 * fuzz_malloc_conf — the malloc_conf option string (src/conf.c, sc.c, HPA
 * option validation, then arena/tcache/HPA init with those options).
 *
 * jemalloc parses its options exactly once, at initialization, and its library
 * constructor (src/jemalloc_init.c: jemalloc_constructor) initializes before
 * main() runs.  So this is a file-input program, one input per process: a
 * constructor with a higher priority than jemalloc's reads the input file named
 * by argv[1] with read(2) (no je_ call) and points je_malloc_conf at it.  The
 * documented later conf source je_malloc_conf_2_conf_harder forces
 * abort_conf:false,abort:false, so options that are invalid by design report
 * an error instead of aborting.  main() then runs a fixed workload.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <jemalloc/jemalloc.h>

static char conf_buf[1 << 16];
const char *je_malloc_conf = "";
const char *je_malloc_conf_2_conf_harder = "abort_conf:false,abort:false";

__attribute__((constructor(101))) static void
load_conf(int argc, char **argv, char **envp) {
	(void)envp;
	if (argc < 2) return;
	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) return;
	ssize_t n = read(fd, conf_buf, sizeof(conf_buf) - 1);
	close(fd);
	if (n < 0) n = 0;
	conf_buf[n] = '\0';
	je_malloc_conf = conf_buf;
}

int main(int argc, char **argv) {
	(void)argc; (void)argv;
	void *p[32];
	for (int i = 0; i < 32; i++) {
		size_t sz = (size_t)1 << (i % 22);
		p[i] = je_mallocx(sz + i, (i & 3) ? MALLOCX_LG_ALIGN(i & 7) : 0);
		if (p[i]) memset(p[i], 0xa5, sz + i);
	}
	for (int i = 0; i < 32; i += 2) {
		if (p[i]) p[i] = je_rallocx(p[i], ((size_t)1 << ((i + 5) % 22)) + 1, 0);
	}
	for (int i = 0; i < 32; i++) {
		if (p[i]) je_dallocx(p[i], 0);
	}
	uint64_t e = 1;
	je_mallctl("epoch", NULL, NULL, &e, sizeof(e));
	je_mallctl("arena.0.purge", NULL, NULL, NULL, 0);
	je_mallctl("arena.0.decay", NULL, NULL, NULL, 0);
	je_mallctl("thread.tcache.flush", NULL, NULL, NULL, 0);
	size_t allocated = 0, len = sizeof(allocated);
	je_mallctl("stats.allocated", &allocated, &len, NULL, 0);
	printf("allocated=%zu\n", allocated);
	return 0;
}
