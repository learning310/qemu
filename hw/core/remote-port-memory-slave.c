/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * QEMU remote port memory slave. Read and write transactions
 * recieved from the remote port are translated into an address space.
 *
 * Copyright (c) 2013 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 * Written by Peter Crosthwaite <peter.crosthwaite@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */

#include "qemu/osdep.h"
#include "system/system.h"
#include "system/dma.h"
#include "qemu/log.h"
#include "qapi/qmp/qerror.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "migration/vmstate.h"
#include "hw/core/qdev-properties.h"
#include "qemu/error-report.h"
#include "trace.h"
#include "qemu/cutils.h"
#include "qemu/rcu.h"

#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port-memory-slave.h"

/* Slow path dealing with odd stuff like byte-enables.  */
static MemTxResult process_data_slow(AddressSpace *as,
                                     struct rp_pkt *pkt,
                                     DMADirection dir,
                                     uint8_t *data, uint8_t *byte_en,
                                     MemTxAttrs attrs,
                                     const char *dev_name)
{
    unsigned int i;
    unsigned int len = pkt->busaccess.len;
    unsigned int byte_en_len = byte_en ? pkt->busaccess_ext_base.byte_enable_len : 0;
    unsigned int sw = pkt->busaccess.stream_width;
    MemTxResult ret = MEMTX_OK;

    if (!len) {
        return MEMTX_OK;
    }

    if (!sw) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: DMA transfer with len=%u and stream_width=0\n",
                      dev_name, len);
        return MEMTX_ERROR;
    }

    if (sw >= len) {
        /* Incremental DMA: coalesce contiguous enabled byte runs.  */
        i = 0;
        while (i < len) {
            unsigned int start;

            if (byte_en && !byte_en[i % byte_en_len]) {
                i++;
                continue;
            }
            start = i;
            i++;
            while (i < len && (!byte_en || byte_en[i % byte_en_len])) {
                i++;
            }
            ret = dma_memory_rw(as, pkt->busaccess.addr + start,
                                data + start, i - start, dir, attrs);
            if (ret != MEMTX_OK) {
                break;
            }
        }
        return ret;
    }

    /* Streaming DMA: coalesce contiguous enabled byte runs within each beat. */
    i = 0;
    while (i < len) {
        unsigned int start;
        unsigned int beat_end;

        if (byte_en && !byte_en[i % byte_en_len]) {
            i++;
            continue;
        }
        start = i;
        beat_end = MIN(len, i + (sw - (i % sw)));
        i++;
        while (i < beat_end && (!byte_en || byte_en[i % byte_en_len])) {
            i++;
        }
        ret = dma_memory_rw(as, pkt->busaccess.addr + (start % sw),
                            data + start, i - start, dir, attrs);
        if (ret != MEMTX_OK) {
            break;
        }
    }

    return ret;
}

MemTxResult rp_memory_slave_dma_rw(RemotePort *rp, struct rp_peer_state *peer,
                                   AddressSpace *as, struct rp_pkt *pkt,
                                   DMADirection dir, MemTxAttrs attrs,
                                   const char *dev_name, bool force_decode_err)
{
    size_t pktlen = sizeof(struct rp_pkt_busaccess_ext_base);
    struct rp_encode_busaccess_in in = {0};
    RemotePortDynPkt rsp = {0};
    size_t enclen;
    int64_t delay;
    uint8_t *data = NULL;
    uint8_t *byte_en;
    MemTxResult ret = MEMTX_OK;

    byte_en = rp_busaccess_byte_en_ptr(peer, &pkt->busaccess_ext_base);

    if (dir == DMA_DIRECTION_TO_DEVICE) {
        size_t max_data = RP_MAX_PKT_LEN -
                          sizeof(struct rp_pkt_busaccess_ext_base);
        if (pkt->busaccess.len > max_data) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: DMA read len=%u exceeds max %zu\n",
                          dev_name, pkt->busaccess.len, max_data);
            rp_dpkt_alloc(&rsp, pktlen);
            rp_encode_busaccess_in_rsp_init(&in, pkt);
            in.clk = pkt->busaccess.timestamp;
            in.size = 0;
            in.attr |= RP_RESP_BUS_GENERIC_ERROR << RP_BUS_RESP_SHIFT;
            enclen = rp_encode_busaccess(peer,
                                         &rsp.pkt->busaccess_ext_base, &in);
            rp_write(rp, (void *)rsp.pkt, enclen);
            ret = MEMTX_ERROR;
            goto out;
        }
        pktlen += pkt->busaccess.len;
    } else {
        data = rp_busaccess_rx_dataptr(peer, &pkt->busaccess_ext_base);
    }

    assert(!(pkt->hdr.flags & RP_PKT_FLAGS_response));

    rp_dpkt_alloc(&rsp, pktlen);
    if (dir == DMA_DIRECTION_TO_DEVICE) {
        data = rp_busaccess_tx_dataptr_ext(peer,
                                           &rsp.pkt->busaccess_ext_base,
                                           pkt->busaccess.attributes);
        if (byte_en && pkt->busaccess.len) {
            memset(data, 0, pkt->busaccess.len);
        }
    }

    trace_remote_port_memory_slave_rx_busaccess(rp_cmd_to_string(pkt->hdr.cmd),
        pkt->hdr.id, pkt->hdr.flags, pkt->hdr.dev, pkt->busaccess.addr,
        pkt->busaccess.len, pkt->busaccess.attributes);

    if (force_decode_err) {
        ret = MEMTX_DECODE_ERROR;
    } else if (dir == DMA_DIRECTION_FROM_DEVICE && !data &&
               pkt->busaccess.len) {
        if (pkt->busaccess.attributes & RP_BUS_ATTR_EXT_BASE) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: Invalid DMA write data_offset=%u len=%u\n",
                          dev_name, pkt->busaccess_ext_base.data_offset,
                          pkt->busaccess.len);
        } else {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: Invalid DMA write pkt_len=%u len=%u\n",
                          dev_name, pkt->hdr.len, pkt->busaccess.len);
        }
        ret = MEMTX_ERROR;
    } else if (pkt->busaccess.width != 0) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Unsupported non-zero busaccess width=%u\n",
                      dev_name, pkt->busaccess.width);
        ret = MEMTX_ERROR;
    } else if (byte_en || pkt->busaccess.stream_width < pkt->busaccess.len) {
        ret = process_data_slow(as, pkt, dir, data, byte_en, attrs, dev_name);
    } else {
        ret = dma_memory_rw(as, pkt->busaccess.addr, data,
                            pkt->busaccess.len, dir, attrs);
    }

    if (dir == DMA_DIRECTION_TO_DEVICE && ret != MEMTX_OK &&
        pkt->busaccess.len) {
        memset(data, 0, pkt->busaccess.len);
    }

    /* Posted writes do not require a response.  */
    if (dir == DMA_DIRECTION_FROM_DEVICE &&
        (pkt->hdr.flags & RP_PKT_FLAGS_posted)) {
        goto out;
    }

    /*
     * delay here could be set to the annotated cost of doing issuing
     * these accesses. QEMU doesn't support this kind of annotations
     * at the moment. So we just clear the delay.
     */
    delay = 0;

    rp_encode_busaccess_in_rsp_init(&in, pkt);
    in.clk = pkt->busaccess.timestamp + delay;

    if (ret != MEMTX_OK) {
        if (ret == MEMTX_DECODE_ERROR) {
            in.attr |= RP_RESP_ADDR_ERROR << RP_BUS_RESP_SHIFT;
        } else {
            /*
             * MemTxResult is a bitmask (MEMTX_ERROR, MEMTX_DECODE_ERROR,
             * MEMTX_ACCESS_ERROR, or bitwise-OR combinations across split
             * transactions); never report any non-OK result as RP_RESP_OK.
             */
            in.attr |= RP_RESP_BUS_GENERIC_ERROR << RP_BUS_RESP_SHIFT;
        }
    }

    enclen = rp_encode_busaccess(peer, &rsp.pkt->busaccess_ext_base,
                                 &in);
    assert(enclen <= pktlen);

    trace_remote_port_memory_slave_tx_busaccess(rp_cmd_to_string(in.cmd),
        in.id, in.flags, in.dev, in.addr, in.size, in.attr);

    rp_write(rp, (void *)rsp.pkt, enclen);

out:
    rp_dpkt_free(&rsp);
    return ret;
}

static void rp_cmd_rw(RemotePortMemorySlave *s, struct rp_pkt *pkt,
                      DMADirection dir)
{
    MemTxAttrs attrs = {
        .unspecified = false,
        .secure = !!(pkt->busaccess.attributes & RP_BUS_ATTR_SECURE),
        .requester_id = rp_busaccess_master_id(pkt),
        .address_type = !!(pkt->busaccess.attributes & RP_BUS_ATTR_PHYS_ADDR),
    };

    rp_memory_slave_dma_rw(s->rp, s->peer, &s->as, pkt, dir, attrs,
                           TYPE_REMOTE_PORT_MEMORY_SLAVE, false);
}

static void rp_memory_slave_realize(DeviceState *dev, Error **errp)
{
    RemotePortMemorySlave *s = REMOTE_PORT_MEMORY_SLAVE(dev);

    if (!s->rp) {
        error_setg(errp, "'rp-adaptor0' property not set");
        return;
    }

    if (!rp_register_dev(s->rp, REMOTE_PORT_DEVICE(dev), s->rp_dev, errp)) {
        return;
    }

    s->peer = rp_get_peer(s->rp);
    address_space_init(&s->as, s->mr ? s->mr : get_system_memory(), "dma");
}

static void rp_memory_slave_write(RemotePortDevice *s, struct rp_pkt *pkt)
{
    return rp_cmd_rw(REMOTE_PORT_MEMORY_SLAVE(s), pkt,
                     DMA_DIRECTION_FROM_DEVICE);
}

static void rp_memory_slave_read(RemotePortDevice *s, struct rp_pkt *pkt)
{
    return rp_cmd_rw(REMOTE_PORT_MEMORY_SLAVE(s), pkt,
                     DMA_DIRECTION_TO_DEVICE);
}

static void rp_memory_slave_init(Object *obj)
{
    RemotePortMemorySlave *rpms = REMOTE_PORT_MEMORY_SLAVE(obj);

    object_property_add_link(obj, "rp-adaptor0", "remote-port",
                             (Object **)&rpms->rp,
                             qdev_prop_allow_set_link_before_realize,
                             OBJ_PROP_LINK_STRONG);
    object_property_add_link(obj, "mr", TYPE_MEMORY_REGION,
                             (Object **)&rpms->mr,
                             qdev_prop_allow_set_link_before_realize,
                             OBJ_PROP_LINK_STRONG);
}

static void rp_memory_slave_unrealize(DeviceState *dev)
{
    RemotePortMemorySlave *s = REMOTE_PORT_MEMORY_SLAVE(dev);

    if (s->rp) {
        rp_unregister_dev(s->rp, REMOTE_PORT_DEVICE(dev), s->rp_dev);
    }
    address_space_destroy(&s->as);
    drain_call_rcu();
}

static Property rp_properties[] = {
    DEFINE_PROP_UINT32("rp-chan0", RemotePortMemorySlave, rp_dev, 0),
};

static void rp_memory_slave_class_init(ObjectClass *oc, const void *data)
{
    RemotePortDeviceClass *rpdc = REMOTE_PORT_DEVICE_CLASS(oc);
    DeviceClass *dc = DEVICE_CLASS(oc);

    rpdc->ops[RP_CMD_write] = rp_memory_slave_write;
    rpdc->ops[RP_CMD_read] = rp_memory_slave_read;
    dc->realize = rp_memory_slave_realize;
    dc->unrealize = rp_memory_slave_unrealize;

    device_class_set_props_n(dc, rp_properties, ARRAY_SIZE(rp_properties));
}

static const TypeInfo rp_info = {
    .name          = TYPE_REMOTE_PORT_MEMORY_SLAVE,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(RemotePortMemorySlave),
    .instance_init = rp_memory_slave_init,
    .class_init    = rp_memory_slave_class_init,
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
