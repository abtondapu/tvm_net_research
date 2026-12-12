/* packet-owned, absolute payload read used by generated NFChain stages */
#include "runtime.h"
#include "payload_signature_table.h"

enum { PAYLOAD_SIGNATURE_OFFSET = 150 };

uint32_t __rt_nfchain_payload_signature(const struct nfchain_buffer *packet) {
    if (!packet || !packet->data || packet->size <= PAYLOAD_SIGNATURE_OFFSET || packet->size > NFCHAIN_MAX_FRAME)
        return 0;
    const uint8_t *byte = packet->data + PAYLOAD_SIGNATURE_OFFSET;
    const uint8_t *end = packet->data + packet->size;
    unsigned state = 0, mask = 0;
    while (byte != end) {
        state = transitions[state][alphabet[*byte++]];
        mask |= outputs[state];
        if (mask == UINT8_MAX)
            break;
    }
    return mask;
}
