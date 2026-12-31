/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * QEMU remote port memory master.
 *
 * Copyright (c) 2014 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */

#include "qemu/osdep.h"
#include "system/system.h"
#include "qemu/main-loop.h"
#include "qemu/log.h"
#include "qapi/qmp/qerror.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "migration/vmstate.h"
#include "hw/core/qdev-properties.h"
#include "trace.h"

#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port.h"
#include "hw/core/remote-port-memory-master.h"

#define REMOTE_PORT_MEMORY_MASTER_PARENT_CLASS \
    object_class_get_parent( \
            object_class_by_name(TYPE_REMOTE_PORT_MEMORY_MASTER))

#define RP_MAX_ACCESS_SIZE 8

MemTxResult rp_mm_access_with_def_attr(RemotePort *rp, uint32_t rp_dev,
                                       struct rp_peer_state *peer,
                                       RPMemoryTransaction *tr,
                                       bool relative, uint64_t offset,
                                       uint32_t def_attr)
{
    uint64_t addr = tr->addr;
    RemotePortRespSlot *rsp_slot;
    RemotePortDynPkt *rsp;
    struct  {
        struct rp_pkt_busaccess_ext_base pkt;
        uint8_t reserved[RP_MAX_ACCESS_SIZE];
    } pay;
    uint8_t *data;
    struct rp_encode_busaccess_in in = {0};
    int i;
    int len;
    bool posted = tr->rw && tr->posted;
    MemTxResult ret;

    /*
     * Wait for the peer's hello so peer->caps is finalized before computing
     * the payload offset and encoding the busaccess header.
     */
    if (!rp_wait_hello(rp)) {
        return MEMTX_ERROR;
    }
    if (qatomic_read(&rp->finalizing) || qatomic_read(&rp->peer_disconnected)) {
        return MEMTX_ERROR;
    }

    if (posted) {
        /*
         * Pump any queued peer requests (e.g., DMA reads) before issuing
         * posted writes so tight vCPU posted-write bursts holding BQL cannot
         * starve rp_process() or deadlock when the socket send buffer fills.
         * Do this before allocating the packet ID, sampling vmclk, encoding,
         * and tracing so peer responses emitted during rp_process() keep
         * wire-order IDs and monotonic timestamps.
         */
        if (bql_locked() && qatomic_read(&rp->rx_queue.process_depth) == 0 &&
            rp_has_work(rp)) {
            rp_process(rp);
        }
        if (qatomic_read(&rp->finalizing) ||
            qatomic_read(&rp->peer_disconnected)) {
            return MEMTX_ERROR;
        }
    }

    data = rp_busaccess_tx_dataptr_ext(peer, &pay.pkt, def_attr);

    if (tr->rw) {
        assert(tr->size <= 8);

        for (i = 0; i < tr->size; i++) {
            data[i] = tr->data.u64 >> (i * 8);
        }
    }

    addr += relative ? 0 : offset;

    in.cmd = tr->rw ? RP_CMD_write : RP_CMD_read;
    in.id = rp_new_id(rp);
    in.flags = posted ? RP_PKT_FLAGS_posted : 0;
    in.dev = rp_dev;
    in.clk = rp_normalized_vmclk(rp);
    in.master_id = tr->attr.requester_id;
    in.addr = addr;
    in.attr = def_attr;
    in.attr |= tr->attr.secure ? RP_BUS_ATTR_SECURE : 0;
    in.size = tr->size;
    in.stream_width = tr->size;
    len = rp_encode_busaccess(peer, &pay.pkt, &in);
    len += tr->rw ? tr->size : 0;

    trace_remote_port_memory_master_tx_busaccess(rp_cmd_to_string(in.cmd),
        in.id, in.flags, in.dev, in.addr, in.size, in.attr);

    if (posted) {
        if (rp_write(rp, (void *)&pay, len) < 0) {
            return MEMTX_ERROR;
        }
        return MEMTX_OK;
    }

    uint64_t slot_gen = 0;

    rp_rsp_mutex_lock(rp);
    rsp_slot = rp_dev_alloc_slot(rp, in.dev, in.id);
    if (rsp_slot) {
        slot_gen = rsp_slot->session_gen;
    }
    rp_rsp_mutex_unlock(rp);
    if (!rsp_slot) {
        return MEMTX_ERROR;
    }

    if (rp_write(rp, (void *) &pay, len) < 0) {
        rp_rsp_mutex_lock(rp);
        rp_resp_slot_done(rp, rsp_slot, slot_gen);
        rp_rsp_mutex_unlock(rp);
        return MEMTX_ERROR;
    }

    rp_rsp_mutex_lock(rp);
    rsp_slot = rp_dev_wait_slot(rp, rsp_slot, slot_gen);
    if (!rsp_slot) {
        rp_rsp_mutex_unlock(rp);
        return MEMTX_ERROR;
    }

    rsp = &rsp_slot->rsp;

    if (!rsp_slot->valid || !rp_dpkt_is_valid(rsp)) {
        rp_resp_slot_done(rp, rsp_slot, slot_gen);
        rp_rsp_mutex_unlock(rp);
        return MEMTX_ERROR;
    }

    /* We dont support out of order answers yet.  */
    assert(rsp->pkt->hdr.id == in.id);

    if (rsp->pkt->hdr.cmd != in.cmd) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Unexpected response cmd=%u (expected %u) id=%u\n",
                      TYPE_REMOTE_PORT_MEMORY_MASTER,
                      rsp->pkt->hdr.cmd, in.cmd, in.id);
        rp_resp_slot_done(rp, rsp_slot, slot_gen);
        rp_rsp_mutex_unlock(rp);
        return MEMTX_ERROR;
    }

    switch (rp_get_busaccess_response(rsp->pkt)) {
    case RP_RESP_OK:
        ret = MEMTX_OK;
        break;
    case RP_RESP_ADDR_ERROR:
        ret = MEMTX_DECODE_ERROR;
        break;
    default:
        ret = MEMTX_ERROR;
        break;
    }

    if (ret == MEMTX_OK && !tr->rw) {
        if (rsp->pkt->busaccess.len < tr->size) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: Short read response len=%u (expected %u)\n",
                          TYPE_REMOTE_PORT_MEMORY_MASTER,
                          rsp->pkt->busaccess.len, tr->size);
            ret = MEMTX_ERROR;
        } else {
            data = rp_busaccess_rx_dataptr(peer, &rsp->pkt->busaccess_ext_base);
            if (!data) {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: Invalid read response data_offset=%u len=%u\n",
                              TYPE_REMOTE_PORT_MEMORY_MASTER,
                              rsp->pkt->busaccess_ext_base.data_offset,
                              rsp->pkt->busaccess.len);
                ret = MEMTX_ERROR;
            } else {
                assert(tr->size <= 8);
                tr->data.u64 = 0;

                for (i = 0; i < tr->size; i++) {
                    tr->data.u64 |= ((uint64_t) data[i]) << (i * 8);
                }
            }
        }
    }

    trace_remote_port_memory_master_rx_busaccess(
        rp_cmd_to_string(rsp->pkt->hdr.cmd), rsp->pkt->hdr.id,
        rsp->pkt->hdr.flags, rsp->pkt->hdr.dev, rsp->pkt->busaccess.addr,
        rsp->pkt->busaccess.len, rsp->pkt->busaccess.attributes);


    rp_resp_slot_done(rp, rsp_slot, slot_gen);

    rp_rsp_mutex_unlock(rp);

    /*
     * For strongly ordered or transactions that don't allow Early Acking,
     * we need to drain the pending RP processing queue here. This is
     * because RP handles responses in parallel with normal requests so
     * they may get reordered. This becomes visible for example with reads
     * to read-to-clear registers that clear interrupts. Even though the
     * lowering of the interrupt-wires arrives to us before the read-resp,
     * we may handle the response before the wire update, resulting in
     * spurious interrupts.
     *
     * This has some room for optimization but for now we use the big hammer
     * and drain the entire qeueue.
     */
    if (bql_locked() && qatomic_read(&rp->rx_queue.process_depth) == 0 &&
        rp_has_work(rp)) {
        rp_process(rp);
    }

    /* Reads are sync-points, roll the sync timer.  */
    rp_restart_sync_timer(rp);
    return ret;
}

MemTxResult rp_mm_access(RemotePort *rp, uint32_t rp_dev,
                         struct rp_peer_state *peer,
                         RPMemoryTransaction *tr,
                         bool relative, uint64_t offset)
{
    return rp_mm_access_with_def_attr(rp, rp_dev, peer, tr, relative, offset,
                                      0);
}

static MemTxResult rp_mm_read(void *opaque, hwaddr addr, uint64_t *data,
                                 unsigned size, MemTxAttrs attrs)
{
    MemTxResult ret;
    RemotePortMap *map = opaque;
    RemotePortMemoryMaster *s = map->parent;

    RPMemoryTransaction tr = {};

    tr.opaque = map;
    tr.rw = false;
    tr.addr = addr;
    tr.size = size;
    tr.attr = attrs;

    ret = rp_mm_access(s->rp, s->rp_dev, s->peer, &tr, s->relative,
                map->offset);

    if (ret == MEMTX_OK) {
        *data = tr.data.u64;
    } else {
        *data = ~0ULL;
    }

    return ret;
}

static MemTxResult rp_mm_write(void *opaque, hwaddr addr, uint64_t data,
                                  unsigned size, MemTxAttrs attrs)
{
    RemotePortMap *map = opaque;
    RemotePortMemoryMaster *s = map->parent;

    RPMemoryTransaction tr = {};

    tr.opaque = map;
    tr.rw = true;
    tr.posted = s->posted_writes;
    tr.addr = addr;
    tr.size = size;
    tr.attr = attrs;
    tr.data.u64 = data;

    return rp_mm_access(s->rp, s->rp_dev, s->peer, &tr, s->relative,
                    map->offset);
}

static const MemoryRegionOps rp_ops_template = {
    .read_with_attrs = rp_mm_read,
    .write_with_attrs = rp_mm_write,
    .valid.max_access_size = RP_MAX_ACCESS_SIZE,
    .valid.unaligned = true,
    .impl.max_access_size = RP_MAX_ACCESS_SIZE,
    .impl.unaligned = false,
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static void rp_memory_master_realize(DeviceState *dev, Error **errp)
{
    RemotePortMemoryMaster *s = REMOTE_PORT_MEMORY_MASTER(dev);
    RemotePortDevice *rpd = REMOTE_PORT_DEVICE(dev);
    int i;

    if (s->ever_realized) {
        error_setg(errp, "%s: device cannot be re-realized",
                   TYPE_REMOTE_PORT_MEMORY_MASTER);
        return;
    }

    /* Sanity check max access size.  */
    if (s->max_access_size > RP_MAX_ACCESS_SIZE) {
        error_setg(errp, "%s: max-access-size %d too large! MAX is %d",
                   TYPE_REMOTE_PORT_MEMORY_MASTER, s->max_access_size,
                   RP_MAX_ACCESS_SIZE);
        return;
    }

    if (s->max_access_size < 4) {
        error_setg(errp, "%s: max-access-size %d too small! MIN is 4",
                   TYPE_REMOTE_PORT_MEMORY_MASTER, s->max_access_size);
        return;
    }

    if (!is_power_of_2(s->max_access_size)) {
        error_setg(errp, "%s: max-access-size %u must be a power of 2",
                   TYPE_REMOTE_PORT_MEMORY_MASTER, s->max_access_size);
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

    if (s->map_num > QDEV_MAX_MMIO) {
        error_setg(errp, "%s: map-num (%" PRIu32 ") exceeds QDEV_MAX_MMIO (%d)",
                   TYPE_REMOTE_PORT_MEMORY_MASTER, s->map_num, QDEV_MAX_MMIO);
        rp_unregister_dev(s->rp, rpd, s->rp_dev);
        return;
    }

    /* Create a single static region if configuration says so.  */
    if (s->map_num) {
        if (!s->map_size) {
            error_setg(errp, "%s: map-size must be non-zero when map-num > 0",
                       TYPE_REMOTE_PORT_MEMORY_MASTER);
            rp_unregister_dev(s->rp, rpd, s->rp_dev);
            return;
        }
        if (s->map_size > UINT64_MAX / s->map_num ||
            s->map_offset > UINT64_MAX - (uint64_t)s->map_num * s->map_size) {
            error_setg(errp, "%s: map-offset + map-num * map-size overflows",
                       TYPE_REMOTE_PORT_MEMORY_MASTER);
            rp_unregister_dev(s->rp, rpd, s->rp_dev);
            return;
        }
        /* Initialize rp_ops from template.  */
        s->rp_ops = g_malloc(sizeof *s->rp_ops);
        memcpy(s->rp_ops, &rp_ops_template, sizeof *s->rp_ops);
        s->rp_ops->valid.max_access_size = s->max_access_size;
        s->rp_ops->impl.max_access_size = s->max_access_size;

        s->mmaps = g_new0(typeof(*s->mmaps), s->map_num);
        for (i = 0; i < s->map_num; ++i) {
            char *name = g_strdup_printf("rp-%d", i);

            s->mmaps[i].offset = s->map_offset + (uint64_t)i * s->map_size;
            memory_region_init_io(&s->mmaps[i].iomem, OBJECT(dev), s->rp_ops,
                                  &s->mmaps[i], name, s->map_size);
            sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->mmaps[i].iomem);
            s->mmaps[i].parent = s;
            g_free(name);
        }
    }
    s->ever_realized = true;
}

static void rp_memory_master_init(Object *obj)
{
    RemotePortMemoryMaster *rpms = REMOTE_PORT_MEMORY_MASTER(obj);
    object_property_add_link(obj, "rp-adaptor0", "remote-port",
                             (Object **)&rpms->rp,
                             qdev_prop_allow_set_link_before_realize,
                             OBJ_PROP_LINK_STRONG);
}

static Property rp_properties[] = {
    DEFINE_PROP_UINT32("map-num", RemotePortMemoryMaster, map_num, 0),
    DEFINE_PROP_UINT64("map-offset", RemotePortMemoryMaster, map_offset, 0),
    DEFINE_PROP_UINT64("map-size", RemotePortMemoryMaster, map_size, 0),
    DEFINE_PROP_UINT32("rp-chan0", RemotePortMemoryMaster, rp_dev, 0),
    DEFINE_PROP_BOOL("relative", RemotePortMemoryMaster, relative, false),
    DEFINE_PROP_BOOL("posted-writes", RemotePortMemoryMaster,
                     posted_writes, false),
    DEFINE_PROP_UINT32("max-access-size", RemotePortMemoryMaster,
                       max_access_size, RP_MAX_ACCESS_SIZE),
};

static void rp_memory_master_unrealize(DeviceState *dev)
{
    RemotePortMemoryMaster *s = REMOTE_PORT_MEMORY_MASTER(dev);
    uint32_t i;

    if (s->rp) {
        rp_unregister_dev(s->rp, REMOTE_PORT_DEVICE(dev), s->rp_dev);
    }
    if (s->mmaps) {
        for (i = 0; i < s->map_num; i++) {
            if (s->mmaps[i].iomem.container) {
                memory_region_del_subregion(s->mmaps[i].iomem.container,
                                            &s->mmaps[i].iomem);
            }
        }
    }
}

static void rp_memory_master_finalize(Object *obj)
{
    RemotePortMemoryMaster *s = REMOTE_PORT_MEMORY_MASTER(obj);

    g_free(s->mmaps);
    s->mmaps = NULL;
    g_free(s->rp_ops);
    s->rp_ops = NULL;
}

static void rp_memory_master_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    device_class_set_props_n(dc, rp_properties, ARRAY_SIZE(rp_properties));
    dc->realize = rp_memory_master_realize;
    dc->unrealize = rp_memory_master_unrealize;
}

static const TypeInfo rp_info = {
    .name          = TYPE_REMOTE_PORT_MEMORY_MASTER,
    .parent        = TYPE_DYNAMIC_SYS_BUS_DEVICE,
    .instance_size = sizeof(RemotePortMemoryMaster),
    .instance_init = rp_memory_master_init,
    .instance_finalize = rp_memory_master_finalize,
    .class_init    = rp_memory_master_class_init,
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
