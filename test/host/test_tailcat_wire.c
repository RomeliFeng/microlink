/* Host tests for ml_tailcat_wire: the bytes are written by hand after
 * tailcat/wire.go and tailcat/disco.go. */
#include <stdio.h>
#include <string.h>
#include "ml_tailcat_wire.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void key(uint8_t out[32], uint8_t first) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(first + i);
}

static void address(void) {
    /* a4 61 70 58 20 00 .. and .. 5f 61 69 1a 00 00 01 2e */
    uint8_t node[32], disco[32], shared[32];
    key(node, 0);
    key(disco, 0x20);
    key(shared, 0x40);
    char text[160];
    CHECK(ml_tailcat_address(node, disco, shared, 302, text, sizeof(text)));
    static const char START[] = "tcpGFwWCAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2FrWCAg";
    CHECK(strncmp(text, START, strlen(START)) == 0);
    size_t len = strlen(text);
    CHECK(len == 157 && strcmp(text + len - 11, "X2FpGgAAAS4") == 0);
    CHECK(ml_tailcat_address(node, disco, shared, 302, text, 158));
    CHECK(!ml_tailcat_address(node, disco, shared, 302, text, 157));
    CHECK(!ml_tailcat_address(node, disco, shared, 302, text, 2));

    uint8_t ip6[16];
    key(node, 1);
    ml_tailcat_ip6(node, ip6);
    static const uint8_t WANT[16] = { 0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    CHECK(memcmp(ip6, WANT, 16) == 0);
}

static void greeting(void) {
    uint8_t packet[80] = { 'm', 'e', 'o', 'w', 1 };
    key(packet + 5, 1);
    key(packet + 37, 50);
    const uint8_t *node, *disco;
    CHECK(ml_tailcat_read_greeting(packet, 69, &node, &disco) && node == packet + 5 && disco == packet + 37);
    CHECK(ml_tailcat_read_greeting(packet, 80, &node, &disco));     /* later versions may say more */
    CHECK(!ml_tailcat_read_greeting(packet, 68, &node, &disco));
    CHECK(ml_tailcat_is_greeting(packet, 5) && !ml_tailcat_is_greeting(packet, 4));
    memset(packet + 37, 0, 32);
    CHECK(!ml_tailcat_read_greeting(packet, 69, &node, &disco));    /* no disco key */

    uint8_t answer[80] = { 0 };
    ml_tailcat_greeting_answer(answer);
    CHECK(memcmp(answer, "meow\x02", 5) == 0 && ml_tailcat_is_greeting(answer, 5));
    memset(answer + 5, 1, 64);
    CHECK(!ml_tailcat_read_greeting(answer, 69, &node, &disco));
}

static void ports(void) {
    static const uint16_t OPEN[4] = { 443, 80, 0, 0 };
    uint8_t packet[60] = { 0x60, [6] = 6, [40] = 0x12, 0x34, 443 >> 8, 443 & 0xFF };
    CHECK(ml_tailcat_packet_allowed(packet, 60, OPEN, 4));
    CHECK(!ml_tailcat_packet_allowed(packet, 59, OPEN, 4));
    CHECK(!ml_tailcat_packet_allowed(packet, 60, OPEN + 1, 3));
    packet[42] = packet[43] = 0;                                    /* 0 means unused, not port 0 */
    CHECK(!ml_tailcat_packet_allowed(packet, 60, OPEN, 4));
    packet[43] = 80;
    CHECK(ml_tailcat_packet_allowed(packet, 60, OPEN, 4));
    packet[6] = 17;                                                 /* UDP */
    CHECK(!ml_tailcat_packet_allowed(packet, 60, OPEN, 4));
    packet[6] = 6;
    packet[0] = 0x45;                                               /* IPv4 */
    CHECK(!ml_tailcat_packet_allowed(packet, 60, OPEN, 4));
}

int main(void) {
    address();
    greeting();
    ports();
    if (failures == 0) printf("tailcat_wire: all tests passed\n");
    return failures != 0;
}
