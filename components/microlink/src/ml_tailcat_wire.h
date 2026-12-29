/**
 * @file ml_tailcat_wire.h
 * @brief The bytes of tailcat: address and greeting. No hardware, host-tested.
 *
 * Reference: tailcat/wire.go, tailcat/disco.go
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ML_TAILCAT_GREETING_ANSWER_LEN 5

/** Writes the address with the NUL. False: out is too small. */
bool ml_tailcat_address(const uint8_t node_public[32], const uint8_t disco_public[32],
                        const uint8_t shared[32], uint16_t region, char *out, size_t out_len);

/** Inside the tunnel everybody has the IPv6 address that follows from the public key. */
void ml_tailcat_ip6(const uint8_t node_public[32], uint8_t out[16]);

/** Any message of the greeting, answers included. */
bool ml_tailcat_is_greeting(const uint8_t *data, size_t len);

/** A client introduces itself. False for everything else. */
bool ml_tailcat_read_greeting(const uint8_t *data, size_t len,
                              const uint8_t **node_public, const uint8_t **disco_public);

void ml_tailcat_greeting_answer(uint8_t out[ML_TAILCAT_GREETING_ANSWER_LEN]);

/** Whether a decrypted packet is IPv6 TCP to one of the ports (0: unused). */
bool ml_tailcat_packet_allowed(const uint8_t *packet, size_t len, const uint16_t *ports, size_t port_count);
