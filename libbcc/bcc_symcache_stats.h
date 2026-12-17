#ifndef LIBBCC_SYMCACHE_STATS_H
#define LIBBCC_SYMCACHE_STATS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct bcc_symcache_stats {
  /* Entries owned by the queried cache. */
  uint64_t symbol_count;
  /* Heap bytes requested and still owned by the queried cache. */
  uint64_t allocated_bytes;
};

/*
 * Query the process resolver returned by bcc_symcache_new(pid, ...).
 * Returns 0 on success and -1 for invalid arguments or a PID mismatch.
 * The caller must prevent concurrent resolve, refresh, and free calls on
 * this resolver. This query includes private entries such as perf maps.
 */
int bcc_symcache_get_stats(const void *resolver, int pid,
                          struct bcc_symcache_stats *stats);

/* Query the shared ELF symbol tables once per agent sample. Returns -1
 * if a shared table is being loaded or the output pointer is invalid. */
int bcc_symcache_get_shared_stats(struct bcc_symcache_stats *stats);

#ifdef __cplusplus
}
#endif

#endif
