#ifndef NFCHAIN_TABLES_H
#define NFCHAIN_TABLES_H

#include <stddef.h>
#include <stdint.h>

#ifndef NFCHAIN_TABLE_CAPACITY
#define NFCHAIN_TABLE_CAPACITY 64
#endif

#if NFCHAIN_TABLE_CAPACITY == 64
typedef uint8_t nfchain_row_index;
#elif NFCHAIN_TABLE_CAPACITY == 4096
typedef uint16_t nfchain_row_index;
#else
#error "unsupported NFChain table capacity"
#endif

typedef nfchain_row_index nfchain_index_entry;

enum {
    NFCHAIN_TABLES = 9,
    NFCHAIN_CAPACITY = NFCHAIN_TABLE_CAPACITY,
    NFCHAIN_DIRECTORY_SLOTS = NFCHAIN_CAPACITY,
    NFCHAIN_FIELDS = 8,
    NFCHAIN_MAX_VALUE = 40,
    NFCHAIN_LOOKUP_SLOTS = 16,
    NFCHAIN_MIN_FRAME = 134,
    NFCHAIN_MAX_FRAME = 1514
};

/* logical values are unsigned fields, widths describe generated packed structs */
extern const unsigned nfchain_widths[NFCHAIN_TABLES][NFCHAIN_FIELDS];
extern const unsigned nfchain_fields[NFCHAIN_TABLES];
struct nfchain_entry {
    uint32_t key;
    uint64_t value[NFCHAIN_FIELDS];
};
struct nfchain_table {
    unsigned count;
    struct nfchain_entry entries[NFCHAIN_CAPACITY];
};
struct nfchain_keys {
    uint32_t fid, source;
    uint16_t port;
};

/* dst is disjoint private scratch and may change on rejection. Owners commit it
 * only after this succeeds, so configuration may alias their current tables */
int nfchain_tables_canonicalize(struct nfchain_table dst[NFCHAIN_TABLES],
                                const struct nfchain_table src[NFCHAIN_TABLES]);
void nfchain_tables_index(const struct nfchain_table[NFCHAIN_TABLES],
                          nfchain_index_entry index[NFCHAIN_TABLES][NFCHAIN_DIRECTORY_SLOTS]);
/* tables, keys and index stay immutable during execution, only row values vary */
unsigned nfchain_entry_index(const struct nfchain_table[NFCHAIN_TABLES],
                             const nfchain_index_entry index[NFCHAIN_TABLES][NFCHAIN_DIRECTORY_SLOTS], unsigned table,
                             uint32_t key);
/* check the fixed wire layout without reading table values or changing input
 * keys is disjoint private output and remains unchanged on rejection */
int nfchain_decode_keys(const uint8_t *input, size_t length, struct nfchain_keys *keys);

static inline uint16_t nfchain_wire16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t nfchain_wire32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
/* width is one of the schema's 2/4/8-byte fields, packed storage may be unaligned */
void nfchain_native_store(uint8_t *p, unsigned width, uint64_t value);
uint64_t nfchain_native_load(const uint8_t *p, unsigned width);

#endif
