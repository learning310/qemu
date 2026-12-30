/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (c) 2013 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 * Written by Peter Crosthwaite <peter.crosthwaite@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */
#ifndef REMOTE_PORT_GPIO_H
#define REMOTE_PORT_GPIO_H

#include "qemu/thread.h"

#define TYPE_REMOTE_PORT_GPIO "remote-port-gpio"
#define REMOTE_PORT_GPIO(obj) \
        OBJECT_CHECK(RemotePortGPIO, (obj), TYPE_REMOTE_PORT_GPIO)

#define MAX_GPIOS 960

typedef struct RemotePortGPIO {
    /* private */
    SysBusDevice parent;
    /* public */

    QemuMutex cache_lock;
    int8_t cache[MAX_GPIOS];
    int8_t desired[MAX_GPIOS];
    bool tx_active[MAX_GPIOS];
    uint64_t cache_gen[MAX_GPIOS];
    uint32_t num_gpios;
    int32_t irq_base;
    qemu_irq *gpio_out;

    bool posted_updates;
    bool realized;
    bool ever_realized;
    uint32_t rp_dev;
    struct RemotePort *rp;
    struct rp_peer_state *peer;
} RemotePortGPIO;
#endif
