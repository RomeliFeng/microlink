/**
 * @file ml_netcheck.c
 * @brief Which DERP region is the nearest one?
 *
 * Every region runs a STUN server next to its relay. Ask all of them a few
 * times and take the shortest round trip, like tailscaled.
 *
 * Reference: tailscale/net/netcheck/netcheck.go
 */

#include "microlink_internal.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include <string.h>

static const char *TAG = "ml_netcheck";

#define ROUNDS              3
#define ROUND_US            (700 * 1000)
#define STUN_DEFAULT_PORT   3478

typedef struct {
    struct sockaddr_in server;      /* sin_port 0: no server */
    uint8_t txid[12];
    int64_t best_us;
} probe_t;

static const ml_derp_node_t *stun_node(const ml_derp_region_t *r) {
    for (int i = 0; i < r->node_count; i++) {
        if (r->nodes[i].hostname[0]) return &r->nodes[i];
    }
    return NULL;
}

static bool find_server(const ml_derp_region_t *r, struct sockaddr_in *out) {
    const ml_derp_node_t *node = r->avoid ? NULL : stun_node(r);
    if (!node) return false;
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    if (inet_pton(AF_INET, node->ipv4, &out->sin_addr) != 1) {
        struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM };
        struct addrinfo *res = NULL;
        if (ml_getaddrinfo(node->hostname, NULL, &hints, &res) != 0 || !res) return false;
        out->sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
        ml_freeaddrinfo(res);
    }
    out->sin_port = htons(node->stun_port ? node->stun_port : STUN_DEFAULT_PORT);
    return true;
}

static void collect(int sock, probe_t *probes, int count, int64_t sent_us) {
    int64_t left;
    while ((left = sent_us + ROUND_US - esp_timer_get_time()) > 0) {
        struct timeval tv = { .tv_usec = left < 1000 ? 1000 : left };
        ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint8_t packet[256];
        int n = ml_recv(sock, packet, sizeof(packet), 0);
        int64_t took = esp_timer_get_time() - sent_us;
        if (n < 20 || packet[0] != 0x01 || packet[1] != 0x01) continue;
        for (int i = 0; i < count; i++) {
            if (probes[i].server.sin_port && memcmp(packet + 8, probes[i].txid, 12) == 0 &&
                took < probes[i].best_us) {
                probes[i].best_us = took;
            }
        }
    }
}

uint16_t ml_netcheck_nearest(microlink_t *ml, uint16_t current) {
    int count = ml->derp_region_count;
    if (count == 0) return 0;
    probe_t *probes = ml_psram_calloc(count, sizeof(probe_t));
    int sock = ml_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    uint16_t nearest = 0;
    if (!probes || sock < 0) goto out;

    for (int i = 0; i < count; i++) {
        probes[i].best_us = INT64_MAX;
        find_server(&ml->derp_regions[i], &probes[i].server);
    }
    for (int round = 0; round < ROUNDS && !ml_shutdown_requested(ml); round++) {
        int64_t start = esp_timer_get_time();
        for (int i = 0; i < count; i++) {
            if (!probes[i].server.sin_port) continue;
            uint8_t request[ML_STUN_REQUEST_SIZE];
            size_t len = ml_stun_build_request(request, probes[i].txid);
            ml_sendto(sock, request, len, 0, (struct sockaddr *)&probes[i].server, sizeof(probes[i].server));
        }
        collect(sock, probes, count, start);
    }

    int64_t best = INT64_MAX, current_us = INT64_MAX;
    int answered = 0;
    for (int i = 0; i < count; i++) {
        const ml_derp_region_t *r = &ml->derp_regions[i];
        if (probes[i].best_us == INT64_MAX) continue;
        ESP_LOGI(TAG, "Region %u (%s): %d ms", r->region_id, r->code, (int)(probes[i].best_us / 1000));
        ml->derp_latency[answered].region = r->region_id;
        ml->derp_latency[answered].us = (uint32_t)probes[i].best_us;
        answered++;
        if (r->region_id == current) current_us = probes[i].best_us;
        if (probes[i].best_us < best) {
            best = probes[i].best_us;
            nearest = r->region_id;
        }
    }
    if (answered) ml->derp_latency_count = answered;
    if (nearest) {
        ESP_LOGI(TAG, "Nearest region: %u", nearest);
        /* No answer from the current one is no reason to leave it: whether
         * its relay works shows on the connection itself. */
        if (current && (current_us == INT64_MAX || !ml_netcheck_worth_it(best, current_us))) nearest = current;
    } else {
        ESP_LOGW(TAG, "No region answered (UDP blocked?)");
    }

out:
    if (sock >= 0) ml_close_sock(sock);
    free(probes);
    return nearest;
}
