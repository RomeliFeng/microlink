/**
 * @file tailcat.h
 * @brief Remote access with an address instead of an account (tailcat)
 *
 * The device makes an address ("tc..."). Whoever has it can reach the chosen
 * TCP ports of the device with Tailscale's open-source tool
 * (https://github.com/tailscale/tailcat), e.g.
 *
 *     tailcat forward tc... 8443:443
 *
 * No tailnet, no control server, no login: the tool introduces itself through
 * a DERP relay, then the traffic goes over WireGuard, directly where that is
 * possible. The other entry point of this component, microlink.h, joins a
 * tailnet instead. Both share the transport; one of them can run at a time.
 *
 * Written after tailcat v0.8. Its wire format is not declared stable: test
 * with the version of the tool that you hand out.
 */

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TAILCAT_ADDRESS_MAX     160     /* with the NUL */
#define TAILCAT_MAX_CLIENTS     4       /* or CONFIG_ML_MAX_PEERS, if that is lower */
#define TAILCAT_MAX_PORTS       4

/**
 * Everything the address is made of. Keep it to keep the address, e.g. over a
 * restart; make a new one to take the access away from everybody who has the
 * old address. SECRET: it holds the private keys.
 */
typedef struct {
    uint8_t node_key[32];       /* private */
    uint8_t disco_key[32];      /* private */
    uint8_t shared_key[32];     /* a part of the address, WireGuard's PSK */
    uint16_t region;            /* of the relay. 0: not chosen yet */
} tailcat_identity_t;

typedef struct {
    tailcat_identity_t identity;
    uint16_t ports[TAILCAT_MAX_PORTS];  /* TCP ports the clients may reach, 0: unused */
    /** List of relays, NULL: tailcat's own. Not copied. */
    const char *relay_map_url;
    /** Measure the relays although the identity has a region, and take another
     *  one if it is a lot faster. The address changes with the region. */
    bool measure;
} tailcat_config_t;

typedef enum {
    TAILCAT_CONNECTING = 0,     /* chooses the relay or connects to it */
    TAILCAT_READY,
} tailcat_state_t;

typedef struct {
    tailcat_state_t state;
    uint16_t region;            /* 0: not chosen yet. Save it in the identity */
    char region_name[24];
    uint32_t latency_ms;        /* round trip to the relay, 0: not measured yet */
    char address[TAILCAT_ADDRESS_MAX];  /* empty until the region is chosen. SECRET */
    int clients;                /* with a WireGuard session */
    int direct;                 /* of them, without the relay in between */
} tailcat_status_t;

typedef struct microlink_s tailcat_t;

/** New random keys, no region. */
void tailcat_new_identity(tailcat_identity_t *identity);

/**
 * Starts. The network should be up. Without a region the relay that answers
 * first is chosen; the choice is in the status.
 * NULL: out of memory, or a tailnet or tailcat instance exists already.
 */
tailcat_t *tailcat_start(const tailcat_config_t *config);

/** Can take some seconds. The handle is invalid afterwards. */
void tailcat_stop(tailcat_t *tc);

void tailcat_get_status(tailcat_t *tc, tailcat_status_t *status);

#ifdef __cplusplus
}
#endif
