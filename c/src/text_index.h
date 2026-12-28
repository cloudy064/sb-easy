#ifndef SB_TEXT_INDEX_H
#define SB_TEXT_INDEX_H

#include "sb/util.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Request-local, append-only index. Keys are borrowed until the job finishes.
 * Values are counts or 1-based array offsets, so a realloc of that array is safe.
 * Unlike a sorted JSON object, inserting a name never shifts other names. */
typedef struct {
    const char *key;
    size_t len, value;
} sb_text_slot;

typedef struct {
    sb_text_slot *slots;
    size_t mask;
} sb_text_index;

/* Callers already hold arrays containing at most 'limit' entries in total.
 * Keep at least half the slots empty, including for a single empty string. */
static inline sb_text_index sb_text_index_new(size_t limit) {
    size_t size = 8;
    while (size / 2 < limit) {
        if (size > SIZE_MAX / 2) abort();
        size *= 2;
    }
    return (sb_text_index){sb_xcalloc(size, sizeof(sb_text_slot)), size - 1};
}

static inline size_t *sb_text_index_slot(sb_text_index index, const char *key, size_t len) {
    uint64_t hash = 1469598103934665603ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= (unsigned char)key[i];
        hash *= 1099511628211ULL;
    }
    size_t i = hash & index.mask;
    while (index.slots[i].key) {
        sb_text_slot *slot = &index.slots[i];
        if (slot->len == len && !memcmp(slot->key, key, len)) return &slot->value;
        i = (i + 1) & index.mask;
    }
    index.slots[i].key = key;
    index.slots[i].len = len;
    return &index.slots[i].value;
}

#endif
