/**
 * @file ml_tailcat.c
 * @brief Remote access with an address instead of an account
 *
 * Takes the place of the coord task. A tailnet member learns its peers and
 * the relays from the control plane; here the relays come from a list on the
 * web, and the clients introduce themselves through the relay (the wg_mgr
 * task, which owns the peers, takes them in: see tailcat_* in ml_wg_mgr.c).
 *
 * Reference: tailcat/tailcat.go, tailcat/pickregion.go
 */

#include "ml_tailcat.h"
#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/platform_util.h"
#include "x25519.h"
#include <stdlib.h>
#include <string.h>

static const char *TAG = "tailcat";

#define DEFAULT_RELAY_MAP   "https://tailcat.dev/derpmap.json"
#define MAX_RELAY_MAP       (64 * 1024)
#define MAP_TIMEOUT_MS      10000
#define RETRY_MIN_MS        2000
#define RETRY_MAX_MS        60000
#define STUN_PORT           3478

/* ============================================================================
 * Relay
 * ========================================================================== */

static cJSON *fetch_json(const char *url) {
    esp_http_client_config_t config = {
        .url = url,
        .timeout_ms = MAP_TIMEOUT_MS,
#if CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
        .crt_bundle_attach = esp_crt_bundle_attach,
#endif
        .tls_version = ESP_HTTP_CLIENT_TLS_VER_TLS_1_2,     /* see ml_derp_connect() */
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) return NULL;
    cJSON *json = NULL;
    char *text = ml_psram_malloc(MAX_RELAY_MAP);
    if (text && esp_http_client_open(client, 0) == ESP_OK) {
        esp_http_client_fetch_headers(client);
        int len = esp_http_client_read_response(client, text, MAX_RELAY_MAP);
        if (len > 0 && esp_http_client_get_status_code(client) == 200) json = cJSON_ParseWithLength(text, len);
    }
    free(text);
    esp_http_client_cleanup(client);
    return json;
}

static const ml_derp_region_t *find_region(const microlink_t *ml, uint16_t id) {
    for (int i = 0; id != 0 && i < ml->derp_region_count; i++) {
        const ml_derp_region_t *r = &ml->derp_regions[i];
        if (r->region_id == id && r->node_count > 0) return r;
    }
    return NULL;
}

/* False: try again later. */
static bool choose_relay(microlink_t *ml) {
    struct ml_tailcat *tc = ml->tailcat;
    cJSON *map = fetch_json(tc->config.relay_map_url ? tc->config.relay_map_url : DEFAULT_RELAY_MAP);
    if (!map) {
        ESP_LOGW(TAG, "Cannot get the list of relays");
        return false;
    }
    ml_derp_map_parse(ml, map);
    cJSON_Delete(map);

    uint16_t id = tc->config.identity.region;
    const ml_derp_region_t *region = find_region(ml, id);
    if (id != 0 && !region) {
        /* The clients would not find it either: the address is lost. */
        ESP_LOGW(TAG, "Relay %u is gone, choosing another one: the address changes", id);
    }
    if (region && tc->config.measure) {
        const ml_derp_region_t *faster = find_region(ml, ml_netcheck_nearest(ml, id));
        if (faster) region = faster;
    }
    if (!region) {
        region = find_region(ml, ml_netcheck_nearest(ml, 0));
        /* Without any answer (UDP is blocked) the first one: relays work over HTTPS. */
        for (int i = 0; !region && i < ml->derp_region_count; i++) {
            if (!ml->derp_regions[i].avoid) region = find_region(ml, ml->derp_regions[i].region_id);
        }
    }
    if (!region || ml_shutdown_requested(ml)) return false;

    ml->derp_home_region = region->region_id;
    struct in_addr address;
    ml->stun_primary_ip = inet_pton(AF_INET, region->nodes[0].ipv4, &address) == 1 ? ntohl(address.s_addr) : 0;
    strlcpy(tc->region_name, region->name[0] ? region->name : region->code, sizeof(tc->region_name));
    if (!ml_tailcat_address(ml->wg_public_key, ml->disco_public_key, tc->config.identity.shared_key,
                            region->region_id, tc->address, sizeof(tc->address))) {
        return false;
    }
    __atomic_store_n(&tc->region, region->region_id, __ATOMIC_RELEASE);
    ESP_LOGI(TAG, "Relay: %u (%s)", region->region_id, tc->region_name);
    return true;
}

/* ============================================================================
 * Our address as others see it, for the direct path
 * ========================================================================== */

static uint16_t stun_port(const microlink_t *ml) {
    const ml_derp_region_t *r = find_region(ml, ml->derp_home_region);
    return r && r->nodes[0].stun_port ? r->nodes[0].stun_port : STUN_PORT;
}

static void take_stun_answer(microlink_t *ml, const ml_rx_packet_t *pkt) {
    uint32_t ip;
    uint16_t port;
    if (!ml_stun_parse_response(pkt->data, pkt->len, &ip, &port)) return;
    if (ip == ml->stun_public_ip && port == ml->stun_public_port) return;
    bool first = ml->stun_public_ip == 0;
    ml->stun_public_port = port;
    ml->stun_public_ip = ip;
    /* wg_mgr tells the clients by itself the first time */
    if (!first) ml_wg_mgr_post_request(ml, ML_PEER_REQ_CMM_ALL, 0);
}

/* ============================================================================
 * Task
 * ========================================================================== */

/* False: stop was requested. */
static bool wait_ms(microlink_t *ml, uint32_t ms) {
    return !(xEventGroupWaitBits(ml->events, ML_EVT_SHUTDOWN_REQUEST, pdFALSE, pdFALSE, pdMS_TO_TICKS(ms)) &
             ML_EVT_SHUTDOWN_REQUEST);
}

void ml_tailcat_task(void *arg) {
    microlink_t *ml = arg;
    ml->state = ML_STATE_CONNECTING;

    uint32_t retry_ms = RETRY_MIN_MS;
    while (!ml_shutdown_requested(ml) && !choose_relay(ml)) {
        if (!wait_ms(ml, retry_ms)) break;
        retry_ms = retry_ms * 2 > RETRY_MAX_MS ? RETRY_MAX_MS : retry_ms * 2;
    }

    if (!ml_shutdown_requested(ml)) {
        xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED | ML_EVT_DERP_CONNECT_REQ);
        /* The DERP task keeps the connection from here on. */
        uint64_t probed_ms = 0;
        while (!ml_shutdown_requested(ml)) {
            ml->state = ml->derp.connected ? ML_STATE_CONNECTED : ML_STATE_RECONNECTING;
            uint64_t now = ml_get_time_ms();
            /* Keeps the mapping in the router open, too */
            if (ml->stun_primary_ip && (probed_ms == 0 || now - probed_ms >= ml->t_stun_interval_ms)) {
                probed_ms = now;
                ml_stun_send_probe_to(ml, ml->stun_primary_ip, stun_port(ml));
            }
            ml_rx_packet_t pkt;
            if (xQueueReceive(ml->stun_rx_queue, &pkt, pdMS_TO_TICKS(500)) == pdTRUE) {
                take_stun_answer(ml, &pkt);
                free(pkt.data);
            }
        }
    }
    ESP_LOGI(TAG, "Task exiting");
    ml_task_exit(ml, ML_TASK_BIT_COORD);
}

/* ============================================================================
 * Public API
 * ========================================================================== */

void tailcat_new_identity(tailcat_identity_t *identity) {
    memset(identity, 0, sizeof(*identity));
    uint8_t *keys[] = { identity->node_key, identity->disco_key };
    for (int i = 0; i < 2; i++) {
        esp_fill_random(keys[i], 32);
        keys[i][0] &= 248;
        keys[i][31] = (keys[i][31] & 127) | 64;
    }
    esp_fill_random(identity->shared_key, sizeof(identity->shared_key));
}

tailcat_t *tailcat_start(const tailcat_config_t *config) {
    if (!config) return NULL;
    struct ml_tailcat *tc = ml_psram_calloc(1, sizeof(*tc));
    if (!tc) return NULL;
    tc->config = *config;
    microlink_t *ml = ml_context_create_tailcat(tc);
    if (!ml) {
        mbedtls_platform_zeroize(tc, sizeof(*tc));
        free(tc);
        return NULL;
    }
    ml_tailcat_ip6(ml->wg_public_key, tc->ip6);
    if (microlink_start(ml) != ESP_OK) {
        microlink_destroy(ml);
        return NULL;
    }
    return ml;
}

void tailcat_stop(tailcat_t *tc) {
    microlink_destroy(tc);
}

void tailcat_get_status(tailcat_t *ml, tailcat_status_t *status) {
    memset(status, 0, sizeof(*status));
    if (!ml || !ml->tailcat) return;
    const struct ml_tailcat *tc = ml->tailcat;
    status->state = ml->derp.connected ? TAILCAT_READY : TAILCAT_CONNECTING;
    status->region = __atomic_load_n(&tc->region, __ATOMIC_ACQUIRE);
    if (status->region) {
        strlcpy(status->region_name, tc->region_name, sizeof(status->region_name));
        strlcpy(status->address, tc->address, sizeof(status->address));
    }
    status->latency_ms = ml->derp.connected ? ml->derp.rtt_ms : 0;
    status->clients = __atomic_load_n(&tc->clients, __ATOMIC_RELAXED);
    status->direct = __atomic_load_n(&tc->direct, __ATOMIC_RELAXED);
}
