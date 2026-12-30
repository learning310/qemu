/*
 * Unit tests for remote-port-memory-master
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "hw/core/qdev.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/sysbus.h"
#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port.h"
#include "hw/core/remote-port-memory-master.h"

static uint8_t tx_buf[256];
static size_t tx_len;
static RemotePortRespSlot *active_slot;
static struct rp_peer_state *active_peer;
static bool corrupt_read_rsp_data_offset;

void memory_region_init_io(MemoryRegion *mr,
                           Object *owner,
                           const MemoryRegionOps *ops,
                           void *opaque,
                           const char *name,
                           uint64_t size)
{
    memset(mr, 0, sizeof(*mr));
    mr->owner = owner;
    mr->ops = ops;
    mr->opaque = opaque;
    mr->name = g_strdup(name);
    mr->size = int128_make64(size);
}

void memory_region_del_subregion(MemoryRegion *mr,
                                 MemoryRegion *subregion)
{
}

void sysbus_init_mmio(SysBusDevice *dev, MemoryRegion *memory)
{
    g_assert_cmpint(dev->num_mmio, <, QDEV_MAX_MMIO);
    dev->mmio[dev->num_mmio].addr = (hwaddr)-1;
    dev->mmio[dev->num_mmio].memory = memory;
    dev->num_mmio++;
}

bool rp_register_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan,
                     Error **errp)
{
    if (chan >= REMOTE_PORT_MAX_DEVS) {
        error_setg(errp, "channel out of range");
        return false;
    }
    s->devs[chan] = dev;
    return true;
}

void rp_unregister_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan)
{
    if (chan < REMOTE_PORT_MAX_DEVS && s->devs[chan] == dev) {
        s->devs[chan] = NULL;
    }
}

void rp_rsp_mutex_lock(RemotePort *s)
{
}

void rp_rsp_mutex_unlock(RemotePort *s)
{
}

RemotePortRespSlot *rp_dev_alloc_slot(RemotePort *s, uint32_t dev, uint32_t id)
{
    RemotePortRespSlot *slot = &s->dev_state[dev].rsp_queue[0];

    rp_dpkt_alloc(&slot->rsp, sizeof(slot->rsp.pkt->busaccess_ext_base) + 64);
    slot->id = id;
    slot->used = true;
    slot->valid = false;
    active_slot = slot;
    return slot;
}

RemotePortRespSlot *rp_dev_wait_slot(RemotePort *s, RemotePortRespSlot *slot)
{
    return slot;
}

void rp_restart_sync_timer(RemotePort *s)
{
}

bool rp_wait_hello(RemotePort *s)
{
    return true;
}

int64_t rp_normalized_vmclk(RemotePort *s)
{
    return 0;
}

void rp_process(RemotePort *s)
{
}

struct rp_peer_state *rp_get_peer(RemotePort *s)
{
    return active_peer ? active_peer : &s->peer;
}

uint32_t rp_new_id(RemotePort *s)
{
    return ++s->current_id;
}

ssize_t rp_write(RemotePort *s, const void *buf, size_t count)
{
    g_assert_cmpuint(count, <=, sizeof(tx_buf));
    memcpy(tx_buf, buf, count);
    tx_len = count;

    if (active_slot) {
        struct rp_pkt req;
        struct rp_encode_busaccess_in in = {0};
        struct rp_peer_state *peer = rp_get_peer(s);

        memcpy(&req, buf, MIN(count, sizeof(req)));
        rp_decode_hdr(&req);
        rp_decode_payload(&req);

        in.cmd = req.hdr.cmd;
        in.id = req.hdr.id;
        in.dev = req.hdr.dev;
        in.flags = RP_PKT_FLAGS_response;
        in.clk = req.busaccess.timestamp;
        in.addr = req.busaccess.addr;
        in.attr = req.busaccess.attributes & RP_BUS_ATTR_EXT_BASE;
        in.size = corrupt_read_rsp_data_offset ? req.busaccess.len : 0;

        rp_encode_busaccess(peer, &active_slot->rsp.pkt->busaccess_ext_base,
                            &in);
        rp_decode_hdr(active_slot->rsp.pkt);
        rp_decode_payload(active_slot->rsp.pkt);
        if (corrupt_read_rsp_data_offset) {
            active_slot->rsp.pkt->busaccess_ext_base.data_offset = 0xffffffffU;
        }
        active_slot->valid = true;
    }

    return count;
}

static const TypeInfo dummy_sysbus_info = {
    .name = TYPE_SYS_BUS_DEVICE,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(SysBusDevice),
    .class_size = sizeof(SysBusDeviceClass),
};

static const TypeInfo dummy_dyn_sysbus_info = {
    .name = TYPE_DYNAMIC_SYS_BUS_DEVICE,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(SysBusDevice),
    .class_size = sizeof(SysBusDeviceClass),
};

static const TypeInfo dummy_rp_device_info = {
    .name = TYPE_REMOTE_PORT_DEVICE,
    .parent = TYPE_INTERFACE,
    .class_size = sizeof(RemotePortDeviceClass),
};

static const TypeInfo dummy_rp_info = {
    .name = TYPE_REMOTE_PORT,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(RemotePort),
};

static void register_dummy_types(void)
{
    type_register_static(&dummy_sysbus_info);
    type_register_static(&dummy_dyn_sysbus_info);
    type_register_static(&dummy_rp_device_info);
    type_register_static(&dummy_rp_info);
}

static void test_multimap_offset(void)
{
    const uint64_t base = 0x100000;
    const uint64_t size = 0x1000;
    const uint32_t num = 3;
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *mm_obj = object_new(TYPE_REMOTE_PORT_MEMORY_MASTER);
    RemotePortMemoryMaster *s = REMOTE_PORT_MEMORY_MASTER(mm_obj);
    uint32_t i;

    active_peer = NULL;
    object_property_add_child(object_get_root(), "rp0", rp_obj);
    object_property_set_link(mm_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(mm_obj, "rp-chan0", 0, &error_abort);
    object_property_set_uint(mm_obj, "map-num", num, &error_abort);
    object_property_set_uint(mm_obj, "map-offset", base, &error_abort);
    object_property_set_uint(mm_obj, "map-size", size, &error_abort);
    object_property_set_bool(mm_obj, "relative", false, &error_abort);

    DEVICE_GET_CLASS(mm_obj)->realize(DEVICE(mm_obj), &error_abort);

    for (i = 0; i < num; i++) {
        uint64_t expected_offset = base + (uint64_t)i * size;
        struct rp_pkt pkt = {0};
        MemTxResult ret;

        g_assert_cmpuint(s->mmaps[i].offset, ==, expected_offset);

        tx_len = 0;
        ret = s->mmaps[i].iomem.ops->write_with_attrs(&s->mmaps[i], 0x20,
                                                      0xdeadbeef, 4,
                                                      MEMTXATTRS_UNSPECIFIED);
        g_assert_cmpint(ret, ==, MEMTX_OK);
        g_assert_cmpuint(tx_len, >=, sizeof(struct rp_pkt_busaccess));
        memcpy(&pkt, tx_buf, MIN(tx_len, sizeof(pkt)));
        rp_decode_hdr(&pkt);
        rp_decode_payload(&pkt);
        g_assert_cmpuint(pkt.busaccess.addr, ==, expected_offset + 0x20);
    }

    DEVICE_GET_CLASS(mm_obj)->unrealize(DEVICE(mm_obj));
    for (i = 0; i < num; i++) {
        g_free((char *)s->mmaps[i].iomem.name);
    }
    object_unref(mm_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_def_attr_ext_base_write(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    struct rp_peer_state peer = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x11223344,
    };
    struct rp_pkt *pkt;
    const uint8_t expected[4] = { 0x44, 0x33, 0x22, 0x11 };
    uint8_t *data;
    MemTxResult ret;

    peer.caps.busaccess_ext_base = false;
    active_peer = &peer;
    tx_len = 0;

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0,
                                     RP_BUS_ATTR_EXT_BASE);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(tx_len, ==,
                     sizeof(struct rp_pkt_busaccess_ext_base) + 4);

    pkt = (struct rp_pkt *)tx_buf;
    rp_decode_hdr(pkt);
    rp_decode_payload(pkt);
    g_assert_true(pkt->busaccess.attributes & RP_BUS_ATTR_EXT_BASE);
    g_assert_cmpuint(pkt->busaccess_ext_base.data_offset, ==,
                     sizeof(struct rp_pkt_busaccess_ext_base));

    data = rp_busaccess_rx_dataptr(&peer, &pkt->busaccess_ext_base);
    g_assert_cmpmem(data, 4, expected, 4);

    active_peer = NULL;
    g_free(rp->dev_state[0].rsp_queue[0].rsp.pkt);
    object_unref(rp_obj);
}

static void test_process_caps_reentrant(void)
{
    struct rp_peer_state peer = {0};
    uint32_t first_caps[] = {
        CAP_BUSACCESS_EXT_BASE,
        CAP_BUSACCESS_EXT_BYTE_EN,
    };
    uint32_t second_caps[] = {
        CAP_WIRE_POSTED_UPDATES,
    };

    rp_process_caps(&peer, first_caps, ARRAY_SIZE(first_caps));
    g_assert_true(peer.caps.busaccess_ext_base);
    g_assert_true(peer.caps.busaccess_ext_byte_en);
    g_assert_false(peer.caps.wire_posted_updates);

    /* Calling rp_process_caps() again must reset old caps without aborting. */
    rp_process_caps(&peer, second_caps, ARRAY_SIZE(second_caps));
    g_assert_false(peer.caps.busaccess_ext_base);
    g_assert_false(peer.caps.busaccess_ext_byte_en);
    g_assert_true(peer.caps.wire_posted_updates);
}


static void test_zero_len_invalid_data_offset(void)
{
    struct rp_peer_state peer = { .caps.busaccess_ext_base = true };
    struct rp_pkt pkt = {0};
    struct rp_encode_busaccess_in in = {
        .cmd = RP_CMD_write,
        .id = 1,
        .dev = 0,
        .addr = 0x1000,
        .size = 0,
        .attr = RP_BUS_ATTR_EXT_BASE,
    };

    /* Valid zero-length write must decode and yield in-bounds dataptr. */
    rp_encode_busaccess(&peer, &pkt.busaccess_ext_base, &in);
    rp_decode_hdr(&pkt);
    g_assert_cmpuint(rp_decode_payload(&pkt), >, 0);
    g_assert_true(rp_busaccess_rx_dataptr(&peer, &pkt.busaccess_ext_base) ==
                  (unsigned char *)&pkt + sizeof(pkt.busaccess_ext_base));

    /* Zero-length write with out-of-bounds data_offset must be rejected. */
    memset(&pkt, 0, sizeof(pkt));
    rp_encode_busaccess(&peer, &pkt.busaccess_ext_base, &in);
    pkt.busaccess_ext_base.data_offset = cpu_to_be32(0xffffffffU);
    rp_decode_hdr(&pkt);
    g_assert_cmpuint(rp_decode_payload(&pkt), ==, 0);
    g_assert_null(rp_busaccess_rx_dataptr(&peer, &pkt.busaccess_ext_base));
}


static void test_dpkt_shrink_after_large_alloc(void)
{
    RemotePortDynPkt dpkt = {0};

    /* Grow to 1 MiB, then reuse for a small packet; buffer must shrink. */
    rp_dpkt_alloc(&dpkt, 1024 * 1024);
    g_assert_cmpuint(dpkt.size, >=, 1024 * 1024);

    rp_dpkt_alloc(&dpkt, 1024);
    g_assert_cmpuint(dpkt.size, <=, 64 * 1024);

    /* Grow to 1 MiB, mark valid, and invalidate; buffer must also shrink. */
    rp_dpkt_alloc(&dpkt, 1024 * 1024);
    g_assert_cmpuint(dpkt.size, >=, 1024 * 1024);
    dpkt.pkt->hdr.len = 64;
    rp_dpkt_invalidate(&dpkt);
    g_assert_false(rp_dpkt_is_valid(&dpkt));
    g_assert_cmpuint(dpkt.size, <=, 64 * 1024);

    rp_dpkt_free(&dpkt);
    g_assert_null(dpkt.pkt);
    g_assert_cmpuint(dpkt.size, ==, 0);
    /* Calling rp_dpkt_free() again on a freed dpkt must be a safe no-op. */
    rp_dpkt_free(&dpkt);
    g_assert_null(dpkt.pkt);
    g_assert_cmpuint(dpkt.size, ==, 0);
}


static void test_read_resp_invalid_data_offset_returns_error(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    struct rp_peer_state peer = { .caps.busaccess_ext_base = true };
    RPMemoryTransaction tr = {
        .rw = false,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
    };
    MemTxResult ret;

    active_peer = &peer;
    corrupt_read_rsp_data_offset = true;
    ret = rp_mm_access(rp, 0, &peer, &tr, true, 0);
    corrupt_read_rsp_data_offset = false;
    active_peer = NULL;

    g_assert_cmpint(ret, ==, MEMTX_ERROR);
    g_free(rp->dev_state[0].rsp_queue[0].rsp.pkt);
    object_unref(rp_obj);
}


static void test_zero_map_num_rejects_re_realize(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *mm_obj = object_new(TYPE_REMOTE_PORT_MEMORY_MASTER);
    Error *err = NULL;

    object_property_add_child(object_get_root(), "rp-zero", rp_obj);
    object_property_set_link(mm_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(mm_obj, "rp-chan0", 0, &error_abort);
    object_property_set_uint(mm_obj, "map-num", 0, &error_abort);

    DEVICE_GET_CLASS(mm_obj)->realize(DEVICE(mm_obj), &error_abort);
    DEVICE_GET_CLASS(mm_obj)->unrealize(DEVICE(mm_obj));

    DEVICE_GET_CLASS(mm_obj)->realize(DEVICE(mm_obj), &err);
    g_assert_nonnull(err);
    error_free(err);

    object_unref(mm_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_cmd_to_string_out_of_range(void)
{
    g_assert_cmpstr(rp_cmd_to_string(RP_CMD_nop), ==, "nop");
    g_assert_cmpstr(rp_cmd_to_string(RP_CMD_sync), ==, "sync");
    g_assert_cmpstr(rp_cmd_to_string((enum rp_cmd)(RP_CMD_max + 1)), ==,
                    "unknown");
    g_assert_cmpstr(rp_cmd_to_string((enum rp_cmd)-1), ==, "unknown");
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    module_call_init(MODULE_INIT_QOM);
    register_dummy_types();

    g_test_add_func("/remote-port/memory-master/multimap-offset",
                    test_multimap_offset);
    g_test_add_func("/remote-port/memory-master/def-attr-ext-base-write",
                    test_def_attr_ext_base_write);
    g_test_add_func("/remote-port/memory-master/read-resp-invalid-data-offset",
                    test_read_resp_invalid_data_offset_returns_error);
    g_test_add_func("/remote-port/memory-master/zero-map-num-rejects-re-realize",
                    test_zero_map_num_rejects_re_realize);
    g_test_add_func("/remote-port/proto/process-caps-reentrant",
                    test_process_caps_reentrant);
    g_test_add_func("/remote-port/proto/zero-len-invalid-data-offset",
                    test_zero_len_invalid_data_offset);
    g_test_add_func("/remote-port/proto/dpkt-shrink-after-large-alloc",
                    test_dpkt_shrink_after_large_alloc);
    g_test_add_func("/remote-port/proto/cmd-to-string-out-of-range",
                    test_cmd_to_string_out_of_range);

    return g_test_run();
}
