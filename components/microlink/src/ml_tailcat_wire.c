/**
 * @file ml_tailcat_wire.c
 * @brief The bytes of tailcat: address and greeting
 */

#include "ml_tailcat_wire.h"
#include <string.h>

static const uint8_t MAGIC[4] = { 'm', 'e', 'o', 'w' };

enum {
    GREETING_CLIENT = 1,    /* node key, disco key */
    GREETING_ANSWER = 2,
};

static size_t put_key(uint8_t *out, char name, const uint8_t key[32]) {
    out[0] = 0x61;          /* text, 1 byte */
    out[1] = (uint8_t)name;
    out[2] = 0x58;          /* bytes, length follows */
    out[3] = 32;
    memcpy(out + 4, key, 32);
    return 36;
}

static bool base64_url(const uint8_t *in, size_t len, char *out, size_t out_len) {
    static const char DIGITS[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (out_len < (len * 4 + 2) / 3 + 1) return false;
    uint32_t bits = 0;
    int count = 0;
    for (size_t i = 0; i < len; i++) {
        bits = bits << 8 | in[i];
        for (count += 8; count >= 6; count -= 6) *out++ = DIGITS[bits >> (count - 6) & 63];
    }
    if (count) *out++ = DIGITS[bits << (6 - count) & 63];
    *out = '\0';
    return true;
}

bool ml_tailcat_address(const uint8_t node_public[32], const uint8_t disco_public[32],
                        const uint8_t shared[32], uint16_t region, char *out, size_t out_len) {
    /* CBOR: a map of four */
    uint8_t cbor[1 + 3 * 36 + 7];
    size_t n = 0;
    cbor[n++] = 0xA4;
    n += put_key(cbor + n, 'p', node_public);
    n += put_key(cbor + n, 'k', disco_public);
    n += put_key(cbor + n, 'q', shared);
    const uint8_t tail[7] = { 0x61, 'i', 0x1A, 0, 0, (uint8_t)(region >> 8), (uint8_t)region };
    memcpy(cbor + n, tail, sizeof(tail));
    n += sizeof(tail);
    if (out_len < 3) return false;
    out[0] = 't';
    out[1] = 'c';
    return base64_url(cbor, n, out + 2, out_len - 2);
}

void ml_tailcat_ip6(const uint8_t node_public[32], uint8_t out[16]) {
    static const uint8_t PREFIX[6] = { 0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0 };
    memcpy(out, PREFIX, sizeof(PREFIX));
    memcpy(out + sizeof(PREFIX), node_public, 10);
}

bool ml_tailcat_is_greeting(const uint8_t *data, size_t len) {
    return len > sizeof(MAGIC) && memcmp(data, MAGIC, sizeof(MAGIC)) == 0;
}

static bool is_zero(const uint8_t key[32]) {
    uint8_t any = 0;
    for (int i = 0; i < 32; i++) any |= key[i];
    return any == 0;
}

bool ml_tailcat_read_greeting(const uint8_t *data, size_t len,
                              const uint8_t **node_public, const uint8_t **disco_public) {
    if (!ml_tailcat_is_greeting(data, len) || len < 5 + 2 * 32 || data[4] != GREETING_CLIENT) return false;
    *node_public = data + 5;
    *disco_public = data + 5 + 32;
    return !is_zero(*node_public) && !is_zero(*disco_public);
}

void ml_tailcat_greeting_answer(uint8_t out[ML_TAILCAT_GREETING_ANSWER_LEN]) {
    memcpy(out, MAGIC, sizeof(MAGIC));
    out[4] = GREETING_ANSWER;
}

bool ml_tailcat_packet_allowed(const uint8_t *packet, size_t len, const uint16_t *ports, size_t port_count) {
    /* TCP must follow the IPv6 header at once: what has other headers in between is not from tailcat */
    if (len < 40 + 20 || packet[0] >> 4 != 6 || packet[6] != 6) return false;
    uint16_t port = (uint16_t)(packet[42] << 8 | packet[43]);
    for (size_t i = 0; i < port_count; i++) {
        if (ports[i] != 0 && ports[i] == port) return true;
    }
    return false;
}
