/**
 * @file ml_tailcat.h
 * @brief Tailcat inside the shared transport (internal)
 */

#pragma once

#include "microlink_internal.h"
#include "ml_tailcat_wire.h"
#include "tailcat.h"

struct ml_tailcat {
    tailcat_config_t config;
    uint8_t ip6[16];                /* ours, inside the tunnel */
    /* Written by the task, read by tailcat_get_status() */
    char address[TAILCAT_ADDRESS_MAX];
    char region_name[24];
    uint16_t region;                /* set last: the two above are valid then */
    /* Written by wg_mgr */
    int clients;
    int direct;
};

/** Runs in place of ml_coord_task: chooses the relay, then keeps STUN going. */
void ml_tailcat_task(void *arg);
