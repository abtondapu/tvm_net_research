/* shared fixed-format table/key operations, adapters own lifecycle and routing */
#include "tables.h"
#include <string.h>

_Static_assert((uintmax_t)(nfchain_row_index)(NFCHAIN_CAPACITY - 1) == NFCHAIN_CAPACITY - 1,
               "NFChain row directory width");

const unsigned nfchain_widths[NFCHAIN_TABLES][NFCHAIN_FIELDS] = {
    {4, 4, 4, 4, 4}, {4, 4, 4, 4, 4},          {4, 4},   {4, 4}, {4, 4, 4}, {4, 4, 4},
    {4, 4, 4},       {8, 8, 4, 4, 2, 2, 4, 8}, {8, 8, 4}};
const unsigned nfchain_fields[NFCHAIN_TABLES] = {5, 5, 2, 2, 3, 3, 3, 8, 3};


int nfchain_tables_canonicalize(struct nfchain_table dst[NFCHAIN_TABLES],
                                const struct nfchain_table src[NFCHAIN_TABLES]) {
    if (!dst || !src)
        return -1;
    memset(dst, 0, sizeof(struct nfchain_table) * NFCHAIN_TABLES);
    for (unsigned t = 0; t < NFCHAIN_TABLES; ++t) {
        unsigned count = src[t].count;
        if (!count || count > NFCHAIN_CAPACITY)
            return -1;
        dst[t].count = count;
        for (unsigned i = 0; i < count; ++i) {
            const struct nfchain_entry *entry = &src[t].entries[i];
            if (t == 7 && entry->key > UINT16_MAX)
                return -1;
            for (unsigned j = 0; j < i; ++j)
                if (entry->key == src[t].entries[j].key)
                    return -1;
            dst[t].entries[i].key = entry->key;
            for (unsigned f = 0; f < nfchain_fields[t]; ++f) {
                unsigned width = nfchain_widths[t][f];
                uint64_t value = entry->value[f];
                if ((width < 8 && value >= (UINT64_C(1) << (8 * width))) ||
                    (t < 2 && f == 4 && value > 1))
                    return -1;
                dst[t].entries[i].value[f] = value;
            }
        }
    }
    return 0;
}


void nfchain_tables_index(const struct nfchain_table tables[NFCHAIN_TABLES],
                          nfchain_index_entry index[NFCHAIN_TABLES][NFCHAIN_DIRECTORY_SLOTS]) {
    memset(index, 0, NFCHAIN_TABLES * sizeof(*index));
    for (unsigned t = 0; t < NFCHAIN_TABLES; ++t)
        for (unsigned i = 0; i < tables[t].count; ++i) {
            unsigned position = i;
            while (position &&
                   tables[t].entries[index[t][position - 1]].key > tables[t].entries[i].key) {
                index[t][position] = index[t][position - 1];
                --position;
            }
            index[t][position] = (nfchain_row_index)i;
        }
}

unsigned nfchain_entry_index(const struct nfchain_table tables[NFCHAIN_TABLES],
                             const nfchain_index_entry index[NFCHAIN_TABLES][NFCHAIN_DIRECTORY_SLOTS], unsigned table,
                             uint32_t key) {
    unsigned low = 0, high = tables[table].count;
    while (low < high) {
        unsigned middle = low + (high - low) / 2;
        unsigned row = index[table][middle];
        uint32_t found = tables[table].entries[row].key;
        if (found < key)
            low = middle + 1;
        else if (found > key)
            high = middle;
        else
            return row;
    }
    return tables[table].count;
}

int nfchain_decode_keys(const uint8_t *input, size_t length, struct nfchain_keys *keys) {
    if (!input || !keys || length < NFCHAIN_MIN_FRAME || length > NFCHAIN_MAX_FRAME ||
        nfchain_wire16(input + 12) != 0x0800 || nfchain_wire16(input + 14) != 0x4600 ||
        nfchain_wire16(input + 16) != length - 14 ||
        (nfchain_wire16(input + 20) != 0 && nfchain_wire16(input + 20) != 0x4000) ||
        nfchain_wire16(input + 22) != 0x4006 || nfchain_wire32(input + 34) != 0 ||
        input[50] != 0x50)
        return -1;
    uint32_t source = nfchain_wire32(input + 26);
    uint16_t port = nfchain_wire16(input + 38);
    *keys = (struct nfchain_keys){source + nfchain_wire32(input + 30) + (uint32_t)port +
                                      (uint32_t)nfchain_wire16(input + 40),
                                  source, port};
    return 0;
}

void nfchain_native_store(uint8_t *p, unsigned width, uint64_t value) {
    if (width == 2) {
        uint16_t v = (uint16_t)value;
        memcpy(p, &v, 2);
    } else if (width == 4) {
        uint32_t v = (uint32_t)value;
        memcpy(p, &v, 4);
    } else
        memcpy(p, &value, 8);
}

uint64_t nfchain_native_load(const uint8_t *p, unsigned width) {
    if (width == 2) {
        uint16_t v;
        memcpy(&v, p, 2);
        return v;
    }
    if (width == 4) {
        uint32_t v;
        memcpy(&v, p, 4);
        return v;
    }
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}
