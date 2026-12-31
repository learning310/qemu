/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (c) 2013 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 * Written by Peter Crosthwaite <peter.crosthwaite@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */

#include "qemu/osdep.h"
#include "hw/core/sysbus.h"
#include "system/system.h"
#include "system/dma.h"
#include "qemu/log.h"
#include "qapi/qmp/qerror.h"
#include "qapi/error.h"
#include "migration/vmstate.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/irq.h"
#include "trace.h"

#include "hw/core/remote-port.h"
#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port-gpio.h"

#define CACHE_INVALID -1

static void rp_gpio_handler(void *opaque, int irq, int level)
{
    RemotePortGPIO *s = opaque;
    int val = level ? 1 : 0;

    if (!qatomic_read(&s->realized) || irq < 0 || irq >= s->num_gpios) {
        return;
    }

    if (!qatomic_load_acquire(&s->rp->reset_done) ||
        qatomic_read(&s->rp->finalizing) ||
        qatomic_read(&s->rp->peer_disconnected)) {
        return;
    }

    /* If idle and we hit the cache, return early.  */
    qemu_mutex_lock(&s->cache_lock);
    if (!s->tx_active[irq] && s->cache[irq] == val) {
        qemu_mutex_unlock(&s->cache_lock);
        return;
    }
    qemu_mutex_unlock(&s->cache_lock);

    if (!rp_wait_hello(s->rp)) {
        return;
    }

    /*
     * Never hold cache_lock across rp_write() or rp_dev_wait_slot():
     * rp_write_backoff() can synchronously invoke rp_process() under BQL or
     * yield in coroutine context, which would self-deadlock if cache_lock were
     * held. Instead, serialize per-line transmissions with tx_active[irq] +
     * desired[irq] while keeping cache_lock strictly as a leaf lock.
     */
    qemu_mutex_lock(&s->cache_lock);
    if (!qatomic_load_acquire(&s->realized) ||
        !qatomic_load_acquire(&s->rp->reset_done) ||
        !qatomic_load_acquire(&s->rp->hello_received) ||
        qatomic_read(&s->rp->finalizing) ||
        qatomic_read(&s->rp->peer_disconnected)) {
        qemu_mutex_unlock(&s->cache_lock);
        return;
    }
    if (s->tx_active[irq]) {
        s->desired[irq] = val;
        qemu_mutex_unlock(&s->cache_lock);
        return;
    }
    if (s->cache[irq] == val) {
        qemu_mutex_unlock(&s->cache_lock);
        return;
    }
    s->tx_active[irq] = true;
    s->desired[irq] = val;

    while (true) {
        struct rp_pkt pkt;
        size_t len;
        int64_t clk;
        uint32_t id;
        bool wait_resp;
        uint32_t flags;
        RemotePortRespSlot *rsp_slot = NULL;
        int send_val;
        uint64_t gen;

        if (!qatomic_load_acquire(&s->realized) ||
            !qatomic_load_acquire(&s->rp->reset_done) ||
            !qatomic_load_acquire(&s->rp->hello_received) ||
            qatomic_read(&s->rp->finalizing) ||
            qatomic_read(&s->rp->peer_disconnected)) {
            s->tx_active[irq] = false;
            qemu_mutex_unlock(&s->cache_lock);
            return;
        }

        send_val = s->desired[irq];
        if (send_val == CACHE_INVALID || s->cache[irq] == send_val) {
            s->tx_active[irq] = false;
            qemu_mutex_unlock(&s->cache_lock);
            return;
        }
        gen = ++s->cache_gen[irq];
        qemu_mutex_unlock(&s->cache_lock);

        id = rp_new_id(s->rp);
        if (!qatomic_load_acquire(&s->rp->hello_received)) {
            qemu_mutex_lock(&s->cache_lock);
            s->tx_active[irq] = false;
            qemu_mutex_unlock(&s->cache_lock);
            return;
        }
        wait_resp = s->peer->caps.wire_posted_updates && !s->posted_updates;
        flags = wait_resp ? 0 : RP_PKT_FLAGS_posted;

        clk = rp_normalized_vmclk(s->rp);
        len = rp_encode_interrupt_f(id, s->rp_dev, &pkt.interrupt, clk,
                                    irq, 0, send_val, flags);

        trace_remote_port_gpio_tx_interrupt(id, flags, s->rp_dev, 0, irq,
                                            send_val);

        uint64_t slot_gen = 0;

        if (wait_resp) {
            rp_rsp_mutex_lock(s->rp);
            rsp_slot = rp_dev_alloc_slot(s->rp, s->rp_dev, id);
            if (rsp_slot) {
                slot_gen = rsp_slot->session_gen;
            }
            rp_rsp_mutex_unlock(s->rp);
            if (!rsp_slot) {
                qemu_mutex_lock(&s->cache_lock);
                s->tx_active[irq] = false;
                qemu_mutex_unlock(&s->cache_lock);
                return;
            }
        }

        if (rp_write(s->rp, (void *)&pkt, len) < 0) {
            if (wait_resp) {
                rp_rsp_mutex_lock(s->rp);
                rp_resp_slot_done(s->rp, rsp_slot, slot_gen);
                rp_rsp_mutex_unlock(s->rp);
            }
            qemu_mutex_lock(&s->cache_lock);
            s->tx_active[irq] = false;
            qemu_mutex_unlock(&s->cache_lock);
            return;
        }

        /*
         * If peer supports posted updates it will respect our flag and
         * not respond. In synchronous mode, update the cache only after a
         * valid RP_CMD_interrupt response is confirmed.
         */
        if (wait_resp) {
            struct rp_pkt_interrupt *intr;
            bool acked = false;

            rp_rsp_mutex_lock(s->rp);
            rsp_slot = rp_dev_wait_slot(s->rp, rsp_slot, slot_gen);
            if (rsp_slot) {
                if (rsp_slot->valid && rp_dpkt_is_valid(&rsp_slot->rsp)) {
                    assert(rsp_slot->rsp.pkt->hdr.id == id);

                    if (rsp_slot->rsp.pkt->hdr.cmd != RP_CMD_interrupt) {
                        qemu_log_mask(LOG_GUEST_ERROR,
                                      "%s: Unexpected response cmd=%u "
                                      "(expected %u) id=%u\n",
                                      TYPE_REMOTE_PORT_GPIO,
                                      rsp_slot->rsp.pkt->hdr.cmd,
                                      RP_CMD_interrupt, id);
                    } else {
                        intr = &rsp_slot->rsp.pkt->interrupt;
                        trace_remote_port_gpio_rx_interrupt(intr->hdr.id,
                            intr->hdr.flags, intr->hdr.dev, intr->vector,
                            intr->line, intr->val);
                        acked = true;
                    }
                }

                rp_resp_slot_done(s->rp, rsp_slot, slot_gen);
            }
            rp_rsp_mutex_unlock(s->rp);

            qemu_mutex_lock(&s->cache_lock);
            if (acked && s->cache_gen[irq] == gen) {
                s->cache[irq] = send_val;
            }
            if (!acked && s->cache_gen[irq] == gen && s->desired[irq] == send_val) {
                s->tx_active[irq] = false;
                qemu_mutex_unlock(&s->cache_lock);
                return;
            }
        } else {
            qemu_mutex_lock(&s->cache_lock);
            if (s->cache_gen[irq] == gen &&
                qatomic_load_acquire(&s->rp->hello_received)) {
                s->cache[irq] = send_val;
            }
        }
    }
}

static void rp_gpio_interrupt(RemotePortDevice *rpdev, struct rp_pkt *pkt)
{
    RemotePortGPIO *s = REMOTE_PORT_GPIO(rpdev);

    trace_remote_port_gpio_rx_interrupt(pkt->hdr.id, pkt->hdr.flags,
        pkt->hdr.dev, pkt->interrupt.vector, pkt->interrupt.line,
        pkt->interrupt.val);

    if (pkt->interrupt.line < s->num_gpios) {
        qemu_set_irq(s->gpio_out[pkt->interrupt.line], pkt->interrupt.val != 0);
    } else {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: interrupt line %" PRIu32 " out of range "
                      "(num-gpios=%" PRIu32 ")\n",
                      TYPE_REMOTE_PORT_GPIO, pkt->interrupt.line,
                      s->num_gpios);
    }

    if (qatomic_load_acquire(&s->rp->hello_received) &&
        s->peer->caps.wire_posted_updates &&
        !(pkt->hdr.flags & RP_PKT_FLAGS_posted)) {
        struct rp_pkt_interrupt rsp;
        size_t len;

        /* Need to reply.  */
        len = rp_encode_interrupt_f(pkt->hdr.id, pkt->hdr.dev,
                                    &rsp,
                                    pkt->interrupt.timestamp,
                                    pkt->interrupt.line,
                                    pkt->interrupt.vector,
                                    pkt->interrupt.val,
                                    pkt->hdr.flags | RP_PKT_FLAGS_response);

        trace_remote_port_gpio_tx_interrupt(pkt->hdr.id,
            pkt->hdr.flags | RP_PKT_FLAGS_response, pkt->hdr.dev,
            pkt->interrupt.vector, pkt->interrupt.line, pkt->interrupt.val);

        rp_write(s->rp, (void *)&rsp, len);
    }
}

static void rp_gpio_session_reset(RemotePortDevice *rpdev)
{
    RemotePortGPIO *s = REMOTE_PORT_GPIO(rpdev);
    unsigned int i;

    /* Mark as invalid.  */
    qemu_mutex_lock(&s->cache_lock);
    for (i = 0; i < s->num_gpios; i++) {
        s->cache_gen[i]++;
        s->cache[i] = CACHE_INVALID;
        s->desired[i] = CACHE_INVALID;
    }
    qemu_mutex_unlock(&s->cache_lock);
    if (s->gpio_out) {
        for (i = 0; i < s->num_gpios; i++) {
            qemu_set_irq(s->gpio_out[i], 0);
        }
    }
}

static void rp_gpio_reset(Object *obj, ResetType type)
{
    rp_gpio_session_reset(REMOTE_PORT_DEVICE(obj));
}

static void rp_gpio_realize(DeviceState *dev, Error **errp)
{
    RemotePortGPIO *s = REMOTE_PORT_GPIO(dev);
    RemotePortDevice *rpd = REMOTE_PORT_DEVICE(dev);
    unsigned int i;

    if (s->ever_realized) {
        error_setg(errp, "%s: device cannot be re-realized",
                   TYPE_REMOTE_PORT_GPIO);
        return;
    }

    if (s->num_gpios > MAX_GPIOS) {
        error_setg(errp, "%s: num-gpios (%" PRIu32 ") exceeds MAX_GPIOS (%d)",
                   TYPE_REMOTE_PORT_GPIO, s->num_gpios, MAX_GPIOS);
        return;
    }

    if (s->irq_base < -1) {
        error_setg(errp, "%s: irq-base (%" PRId32 ") must be >= -1",
                   TYPE_REMOTE_PORT_GPIO, s->irq_base);
        return;
    }

    if (!s->rp) {
        error_setg(errp, "'rp-adaptor0' property not set");
        return;
    }

    if (!rp_register_dev(s->rp, rpd, s->rp_dev, errp)) {
        return;
    }

    s->peer = rp_get_peer(s->rp);
    memset(s->cache, CACHE_INVALID, s->num_gpios);
    memset(s->desired, CACHE_INVALID, s->num_gpios);
    memset(s->tx_active, 0, s->num_gpios * sizeof(s->tx_active[0]));

    s->gpio_out = g_new0(qemu_irq, s->num_gpios);
    qdev_init_gpio_out(dev, s->gpio_out, s->num_gpios);
    qdev_init_gpio_in(dev, rp_gpio_handler, s->num_gpios);

    for (i = 0; i < s->num_gpios; i++) {
        sysbus_init_irq(SYS_BUS_DEVICE(s), &s->gpio_out[i]);
    }
    s->ever_realized = true;
    qatomic_set(&s->realized, true);
}

static void rp_gpio_init(Object *obj)
{
    RemotePortGPIO *rpms = REMOTE_PORT_GPIO(obj);

    qemu_mutex_init(&rpms->cache_lock);
    object_property_add_link(obj, "rp-adaptor0", "remote-port",
                             (Object **)&rpms->rp,
                             qdev_prop_allow_set_link_before_realize,
                             OBJ_PROP_LINK_STRONG);
}

static Property rp_properties[] = {
    DEFINE_PROP_UINT32("rp-chan0", RemotePortGPIO, rp_dev, 0),
    DEFINE_PROP_UINT32("num-gpios", RemotePortGPIO, num_gpios, 16),
    DEFINE_PROP_INT32("irq-base", RemotePortGPIO, irq_base, -1),
    DEFINE_PROP_BOOL("posted-updates", RemotePortGPIO, posted_updates, true),
};

static void rp_gpio_unrealize(DeviceState *dev)
{
    RemotePortGPIO *s = REMOTE_PORT_GPIO(dev);

    qatomic_set(&s->realized, false);
    if (s->rp) {
        rp_unregister_dev(s->rp, REMOTE_PORT_DEVICE(dev), s->rp_dev);
    }
    rp_gpio_session_reset(REMOTE_PORT_DEVICE(dev));
}

static void rp_gpio_finalize(Object *obj)
{
    RemotePortGPIO *s = REMOTE_PORT_GPIO(obj);

    g_free(s->gpio_out);
    s->gpio_out = NULL;
    qemu_mutex_destroy(&s->cache_lock);
}

static void rp_gpio_class_init(ObjectClass *oc, const void *data)
{
    RemotePortDeviceClass *rpdc = REMOTE_PORT_DEVICE_CLASS(oc);
    DeviceClass *dc = DEVICE_CLASS(oc);
    ResettableClass *rc = RESETTABLE_CLASS(oc);

    rpdc->ops[RP_CMD_interrupt] = rp_gpio_interrupt;
    rpdc->session_reset = rp_gpio_session_reset;
    rc->phases.hold = rp_gpio_reset;
    dc->realize = rp_gpio_realize;
    dc->unrealize = rp_gpio_unrealize;
    device_class_set_props_n(dc, rp_properties, ARRAY_SIZE(rp_properties));
}

static const TypeInfo rp_info = {
    .name          = TYPE_REMOTE_PORT_GPIO,
    .parent        = TYPE_DYNAMIC_SYS_BUS_DEVICE,
    .instance_size = sizeof(RemotePortGPIO),
    .instance_init = rp_gpio_init,
    .instance_finalize = rp_gpio_finalize,
    .class_init    = rp_gpio_class_init,
    .interfaces    = (InterfaceInfo[]) {
        { TYPE_REMOTE_PORT_DEVICE },
        { },
    },
};

static void rp_register_types(void)
{
    type_register_static(&rp_info);
}

type_init(rp_register_types)
