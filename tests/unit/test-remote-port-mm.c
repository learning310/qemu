/*
 * Unit tests for remote-port-memory-master
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "qemu/main-loop.h"
#include "hw/core/qdev.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/sysbus.h"
#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port.h"
#include "hw/core/irq.h"
#include "hw/core/remote-port-memory-master.h"
#include "hw/core/remote-port-gpio.h"

static uint8_t tx_buf[256];
static size_t tx_len;
static unsigned int alloc_slot_calls;
static unsigned int restart_sync_calls;
static RemotePortRespSlot *active_slot;
static struct rp_peer_state *active_peer;
static bool corrupt_read_rsp_data_offset;
static unsigned int tx_calls;
static bool gpio_drop_sync_resp;
static bool rp_write_fail_once;
static void (*wait_slot_hook)(RemotePort *s, RemotePortRespSlot *slot);
static void (*wait_hello_hook)(RemotePort *s);
static void (*new_id_hook)(RemotePort *s);
static void (*rp_write_hook)(RemotePort *s, const void *buf, size_t count);
static void (*rp_process_hook)(RemotePort *s);
static int64_t mock_vmclk;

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

void sysbus_init_irq(SysBusDevice *dev, qemu_irq *p)
{
    qdev_init_gpio_out_named(DEVICE(dev), p, SYSBUS_DEVICE_GPIO_IRQ, 1);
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
    RemotePortRespSlot *slot = NULL;

    alloc_slot_calls++;
    if (!s->dev_state[dev]) {
        s->dev_state[dev] = g_new0(RemotePortDevState, 1);
    }
    for (unsigned int i = 0; i < ARRAY_SIZE(s->dev_state[dev]->rsp_queue); i++) {
        if (!s->dev_state[dev]->rsp_queue[i].used) {
            slot = &s->dev_state[dev]->rsp_queue[i];
            break;
        }
    }
    g_assert_nonnull(slot);

    rp_dpkt_alloc(&slot->rsp, sizeof(slot->rsp.pkt->busaccess_ext_base) + 64);
    slot->session_gen = s->rsp_session_gen;
    slot->id = id;
    slot->used = true;
    slot->valid = false;
    active_slot = slot;
    return slot;
}

RemotePortRespSlot *rp_dev_wait_slot(RemotePort *s, RemotePortRespSlot *slot,
                                     uint64_t session_gen)
{
    if (wait_slot_hook) {
        void (*hook)(RemotePort *s, RemotePortRespSlot *slot) = wait_slot_hook;
        wait_slot_hook = NULL;
        hook(s, slot);
    }
    if (!slot || s->rsp_session_gen != session_gen ||
        slot->session_gen != session_gen) {
        return NULL;
    }
    return slot;
}

void rp_restart_sync_timer(RemotePort *s)
{
    restart_sync_calls++;
}

bool rp_wait_hello(RemotePort *s)
{
    if (wait_hello_hook) {
        void (*hook)(RemotePort *s) = wait_hello_hook;
        wait_hello_hook = NULL;
        hook(s);
    }
    return true;
}

int64_t rp_normalized_vmclk(RemotePort *s)
{
    return mock_vmclk;
}

void rp_process(RemotePort *s)
{
    if (rp_process_hook) {
        rp_process_hook(s);
    }
}

struct rp_peer_state *rp_get_peer(RemotePort *s)
{
    return active_peer ? active_peer : &s->peer;
}

uint32_t rp_new_id(RemotePort *s)
{
    if (new_id_hook) {
        void (*hook)(RemotePort *s) = new_id_hook;
        new_id_hook = NULL;
        hook(s);
    }
    return ++s->current_id;
}

ssize_t rp_write(RemotePort *s, const void *buf, size_t count)
{
    if (rp_write_hook) {
        rp_write_hook(s, buf, count);
    }
    if (rp_write_fail_once) {
        rp_write_fail_once = false;
        return -1;
    }

    g_assert_cmpuint(count, <=, sizeof(tx_buf));
    memcpy(tx_buf, buf, count);
    tx_len = count;
    tx_calls++;

    if (active_slot) {
        struct rp_pkt req;
        struct rp_encode_busaccess_in in = {0};
        struct rp_peer_state *peer = rp_get_peer(s);

        memcpy(&req, buf, MIN(count, sizeof(req)));
        rp_decode_hdr(&req);
        rp_decode_payload(&req);

        if (req.hdr.cmd == RP_CMD_interrupt) {
            if (!gpio_drop_sync_resp) {
                rp_encode_interrupt_f(req.hdr.id, req.hdr.dev,
                                      &active_slot->rsp.pkt->interrupt,
                                      req.interrupt.timestamp,
                                      req.interrupt.line,
                                      req.interrupt.vector,
                                      req.interrupt.val,
                                      RP_PKT_FLAGS_response);
                rp_decode_hdr(active_slot->rsp.pkt);
                rp_decode_payload(active_slot->rsp.pkt);
                active_slot->valid = true;
            }
            return count;
        }

        in.cmd = req.hdr.cmd;
        in.id = req.hdr.id;
        in.dev = req.hdr.dev;
        in.flags = RP_PKT_FLAGS_response;
        in.clk = req.busaccess.timestamp;
        in.addr = req.busaccess.addr;
        in.attr = req.busaccess.attributes & RP_BUS_ATTR_EXT_BASE;
        in.size = (req.hdr.cmd == RP_CMD_read ||
                   corrupt_read_rsp_data_offset) ? req.busaccess.len : 0;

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
    active_slot = NULL;
    if (rp->dev_state[0]) {
        g_free(rp->dev_state[0]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[0]);
        rp->dev_state[0] = NULL;
    }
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
    active_slot = NULL;
    if (rp->dev_state[0]) {
        g_free(rp->dev_state[0]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[0]);
        rp->dev_state[0] = NULL;
    }
    object_unref(rp_obj);
}

static void test_posted_writes_memory_master(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    Object *mm_obj = object_new(TYPE_REMOTE_PORT_MEMORY_MASTER);
    RemotePortMemoryMaster *s = REMOTE_PORT_MEMORY_MASTER(mm_obj);
    struct rp_pkt pkt = {0};
    uint64_t val = 0;
    MemTxResult ret;

    active_peer = NULL;
    active_slot = NULL;
    object_property_add_child(object_get_root(), "rp-posted", rp_obj);
    object_property_set_link(mm_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(mm_obj, "rp-chan0", 0, &error_abort);
    object_property_set_uint(mm_obj, "map-num", 1, &error_abort);
    object_property_set_uint(mm_obj, "map-offset", 0x200000, &error_abort);
    object_property_set_uint(mm_obj, "map-size", 0x1000, &error_abort);
    object_property_set_bool(mm_obj, "relative", true, &error_abort);
    object_property_set_bool(mm_obj, "posted-writes", true, &error_abort);

    DEVICE_GET_CLASS(mm_obj)->realize(DEVICE(mm_obj), &error_abort);

    /* Posted write must set RP_PKT_FLAGS_posted and skip slot/sync timer. */
    alloc_slot_calls = 0;
    restart_sync_calls = 0;
    tx_len = 0;
    ret = s->mmaps[0].iomem.ops->write_with_attrs(&s->mmaps[0], 0x10,
                                                  0x12345678, 4,
                                                  MEMTXATTRS_UNSPECIFIED);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(alloc_slot_calls, ==, 0);
    g_assert_cmpuint(restart_sync_calls, ==, 0);
    memcpy(&pkt, tx_buf, MIN(tx_len, sizeof(pkt)));
    rp_decode_hdr(&pkt);
    g_assert_cmpuint(pkt.hdr.cmd, ==, RP_CMD_write);
    g_assert_true(pkt.hdr.flags & RP_PKT_FLAGS_posted);

    /* Read must still be non-posted, allocate a slot, and roll sync timer. */
    alloc_slot_calls = 0;
    restart_sync_calls = 0;
    tx_len = 0;
    ret = s->mmaps[0].iomem.ops->read_with_attrs(&s->mmaps[0], 0x10, &val, 4,
                                                 MEMTXATTRS_UNSPECIFIED);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(alloc_slot_calls, ==, 1);
    g_assert_cmpuint(restart_sync_calls, ==, 1);
    memcpy(&pkt, tx_buf, MIN(tx_len, sizeof(pkt)));
    rp_decode_hdr(&pkt);
    g_assert_cmpuint(pkt.hdr.cmd, ==, RP_CMD_read);
    g_assert_false(pkt.hdr.flags & RP_PKT_FLAGS_posted);

    DEVICE_GET_CLASS(mm_obj)->unrealize(DEVICE(mm_obj));
    g_free((char *)s->mmaps[0].iomem.name);
    active_slot = NULL;
    if (rp->dev_state[0]) {
        g_free(rp->dev_state[0]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[0]);
        rp->dev_state[0] = NULL;
    }
    object_unref(mm_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_dpkt_shrink_explicit(void)
{
    RemotePortDynPkt dpkt = {0};

    /* Small dpkt stays untouched. */
    rp_dpkt_alloc(&dpkt, 1024);
    g_assert_cmpuint(dpkt.size, ==, 1024);
    rp_dpkt_shrink(&dpkt);
    g_assert_cmpuint(dpkt.size, ==, 1024);

    /* Oversized dpkt shrinks down to the 4 KiB baseline. */
    rp_dpkt_alloc(&dpkt, 256 * 1024);
    g_assert_cmpuint(dpkt.size, ==, 256 * 1024);
    rp_dpkt_shrink(&dpkt);
    g_assert_cmpuint(dpkt.size, ==, 4 * 1024);

    rp_dpkt_free(&dpkt);

    /* rp_dpkt_reserve() grows without zero-filling payload and keeps header valid. */
    rp_dpkt_reserve(&dpkt, 16);
    g_assert_cmpuint(dpkt.size, >=, sizeof(*dpkt.pkt));
    g_assert_false(rp_dpkt_is_valid(&dpkt));
    rp_dpkt_reserve(&dpkt, 128 * 1024);
    g_assert_cmpuint(dpkt.size, ==, 128 * 1024);
    rp_dpkt_shrink(&dpkt);
    g_assert_cmpuint(dpkt.size, ==, 4 * 1024);

    rp_dpkt_free(&dpkt);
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

static void gpio_sink_handler(void *opaque, int n, int level)
{
    int *sink_level = opaque;
    *sink_level = level;
}

static void test_gpio_unrealize_deasserts_outputs(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePortDeviceClass *rpdc = REMOTE_PORT_DEVICE_GET_CLASS(gpio_obj);
    int sink_level = 0;
    qemu_irq sink_irq = qemu_allocate_irq(gpio_sink_handler, &sink_level, 0);
    struct rp_pkt pkt = {0};

    object_property_add_child(object_get_root(), "rp-gpio-test", rp_obj);
    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 1, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);

    object_property_add_child(object_get_root(), "gpio-sink-irq",
                              OBJECT(sink_irq));
    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);
    qdev_connect_gpio_out(DEVICE(gpio_obj), 0, sink_irq);

    /* Peer drives output line 0 high. */
    pkt.hdr.cmd = RP_CMD_interrupt;
    pkt.hdr.id = 1;
    pkt.hdr.dev = 1;
    pkt.hdr.flags = RP_PKT_FLAGS_posted;
    pkt.interrupt.line = 0;
    pkt.interrupt.val = 1;
    rpdc->ops[RP_CMD_interrupt](REMOTE_PORT_DEVICE(gpio_obj), &pkt);
    g_assert_cmpint(sink_level, ==, 1);

    /* Unrealizing must deassert output lines so downstream IRQs do not stick. */
    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    g_assert_cmpint(sink_level, ==, 0);

    qdev_connect_gpio_out(DEVICE(gpio_obj), 0, NULL);
    object_unref(gpio_obj);
    object_unparent(OBJECT(sink_irq));
    qemu_free_irq(sink_irq);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_gpio_sync_failed_resp_does_not_cache(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);

    active_peer = NULL;
    active_slot = NULL;
    tx_calls = 0;
    gpio_drop_sync_resp = true;

    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;

    object_property_add_child(object_get_root(), "rp-gpio-sync-test", rp_obj);
    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 2, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", false, &error_abort);

    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);

    /* First synchronous update gets an invalid/dropped response. */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 1);

    /* Retrying the same level must NOT be suppressed by a stale cache entry. */
    gpio_drop_sync_resp = false;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 2);

    /* Once a valid response is received, identical level hits the cache. */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 2);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    if (rp->dev_state[2]) {
        rp_dpkt_free(&rp->dev_state[2]->rsp_queue[0].rsp);
        g_free(rp->dev_state[2]);
        rp->dev_state[2] = NULL;
    }
    active_slot = NULL;
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static Object *reentrant_gpio_obj;

static void gpio_reentrant_set_low_hook(RemotePort *s, RemotePortRespSlot *slot)
{
    qemu_set_irq(qdev_get_gpio_in(DEVICE(reentrant_gpio_obj), 0), 0);
}

static void gpio_session_reset_hook(RemotePort *s, RemotePortRespSlot *slot)
{
    RemotePortDeviceClass *rpdc =
        REMOTE_PORT_DEVICE_GET_CLASS(reentrant_gpio_obj);
    rpdc->session_reset(REMOTE_PORT_DEVICE(reentrant_gpio_obj));
}

static void test_gpio_sync_reentrant_and_reset_do_not_overwrite_cache(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);

    active_peer = NULL;
    active_slot = NULL;
    tx_calls = 0;
    gpio_drop_sync_resp = false;
    wait_slot_hook = NULL;
    reentrant_gpio_obj = gpio_obj;

    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;

    object_property_add_child(object_get_root(), "rp-gpio-reent-test", rp_obj);
    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 3, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", false, &error_abort);

    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);

    /*
     * Case 1: While outer call waits for ACK of level=1, a re-entrant call
     * transitions the same line to level=0 and updates cache[0] = 0.
     * When outer call finishes, it must NOT overwrite cache[0] with stale 1.
     */
    wait_slot_hook = gpio_reentrant_set_low_hook;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 2);

    /* Driving line 0 back to 1 must NOT be suppressed by a stale cache entry. */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 3);

    /*
     * Case 2: Session reset occurs while outer call waits for ACK of level=0.
     * Outer call must NOT repopulate cache[0] = 0 after reset invalidated it.
     */
    wait_slot_hook = gpio_session_reset_hook;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 0);
    g_assert_cmpuint(tx_calls, ==, 4);

    /* Driving line 0 to 0 in the new session must NOT be suppressed. */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 0);
    g_assert_cmpuint(tx_calls, ==, 5);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    if (rp->dev_state[3]) {
        for (unsigned int i = 0; i < ARRAY_SIZE(rp->dev_state[3]->rsp_queue); i++) {
            rp_dpkt_free(&rp->dev_state[3]->rsp_queue[i].rsp);
        }
        g_free(rp->dev_state[3]);
        rp->dev_state[3] = NULL;
    }
    active_slot = NULL;
    reentrant_gpio_obj = NULL;
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void gpio_wait_hello_disconnect_hook(RemotePort *s)
{
    qatomic_store_release(&s->peer_disconnected, true);
}

static void gpio_wait_hello_reentrant_set1_hook(RemotePort *s)
{
    qemu_set_irq(qdev_get_gpio_in(DEVICE(reentrant_gpio_obj), 0), 1);
}

static void test_gpio_recheck_state_after_wait_hello(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePort *rp = REMOTE_PORT(rp_obj);

    object_property_add_child(object_get_root(), "rp-gpio-hello-toctou", rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;
    gpio_drop_sync_resp = false;
    wait_slot_hook = NULL;
    wait_hello_hook = NULL;
    tx_calls = 0;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 4, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 2, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", true, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);
    reentrant_gpio_obj = gpio_obj;

    /*
     * Case 1: peer_disconnected becomes true while waiting in rp_wait_hello().
     * rp_gpio_handler() must re-check state and NOT call rp_write().
     */
    wait_hello_hook = gpio_wait_hello_disconnect_hook;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 0);

    /*
     * Case 2: Re-entrant update sets line 0 = 1 while outer call waits in
     * rp_wait_hello(). Outer call must re-check cache and NOT send a duplicate.
     */
    qatomic_store_release(&rp->peer_disconnected, false);
    wait_hello_hook = gpio_wait_hello_reentrant_set1_hook;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
    g_assert_cmpuint(tx_calls, ==, 1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    reentrant_gpio_obj = NULL;
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

typedef struct GpioConcurrentState {
    Object *gpio_obj;
    QemuMutex lock;
    QemuCond cond;
    bool t1_in_write;
    bool t2_wrote;
    int last_wire_val;
    int wire_count;
} GpioConcurrentState;

static GpioConcurrentState *gpio_conc_state;

static void gpio_concurrent_write_hook(RemotePort *s, const void *buf,
                                       size_t count)
{
    GpioConcurrentState *st = gpio_conc_state;
    struct rp_pkt req;

    if (!st) {
        return;
    }

    memcpy(&req, buf, MIN(count, sizeof(req)));
    rp_decode_hdr(&req);
    rp_decode_payload(&req);
    if (req.hdr.cmd != RP_CMD_interrupt) {
        return;
    }

    qemu_mutex_lock(&st->lock);
    if (req.interrupt.val == 1 && !st->t1_in_write) {
        st->t1_in_write = true;
        qemu_cond_broadcast(&st->cond);
        /*
         * Wait briefly to let thread 2 overtake rp_write() if rp_gpio_handler()
         * does not serialize cache_gen updates with rp_write().
         */
        int64_t deadline = g_get_monotonic_time() + 50 * G_TIME_SPAN_MILLISECOND;
        while (!st->t2_wrote) {
            int64_t now = g_get_monotonic_time();
            if (now >= deadline) {
                break;
            }
            qemu_cond_timedwait(&st->cond, &st->lock,
                                (int)((deadline - now + 999) / 1000));
        }
    } else if (req.interrupt.val == 0) {
        st->t2_wrote = true;
        qemu_cond_broadcast(&st->cond);
    }
    st->last_wire_val = req.interrupt.val != 0;
    st->wire_count++;
    qemu_mutex_unlock(&st->lock);
}

static void *gpio_concurrent_t1(void *opaque)
{
    GpioConcurrentState *st = opaque;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(st->gpio_obj), 0), 1);
    return NULL;
}

static void *gpio_concurrent_t2(void *opaque)
{
    GpioConcurrentState *st = opaque;

    /* Wait until thread 1 has entered rp_write() before driving the opposite level. */
    qemu_mutex_lock(&st->lock);
    while (!st->t1_in_write) {
        qemu_cond_wait(&st->cond, &st->lock);
    }
    qemu_mutex_unlock(&st->lock);

    qemu_set_irq(qdev_get_gpio_in(DEVICE(st->gpio_obj), 0), 0);
    return NULL;
}

static void test_gpio_concurrent_cache_matches_wire(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    RemotePortGPIO *rpg = REMOTE_PORT_GPIO(gpio_obj);
    GpioConcurrentState st = {
        .gpio_obj = gpio_obj,
        .last_wire_val = -1,
    };
    QemuThread t1, t2;
    int before_count;
    int final_wire;

    qemu_mutex_init(&st.lock);
    qemu_cond_init(&st.cond);

    object_property_add_child(object_get_root(), "rp-gpio-conc", rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;
    gpio_drop_sync_resp = false;
    wait_slot_hook = NULL;
    wait_hello_hook = NULL;
    tx_calls = 0;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 5, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 2, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", true, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);

    gpio_conc_state = &st;
    rp_write_hook = gpio_concurrent_write_hook;

    qemu_thread_create(&t1, "gpio-t1", gpio_concurrent_t1, &st,
                       QEMU_THREAD_JOINABLE);
    qemu_thread_create(&t2, "gpio-t2", gpio_concurrent_t2, &st,
                       QEMU_THREAD_JOINABLE);
    qemu_thread_join(&t1);
    qemu_thread_join(&t2);

    rp_write_hook = NULL;
    gpio_conc_state = NULL;

    final_wire = st.last_wire_val;
    g_assert_cmpint(st.wire_count, ==, 2);
    g_assert_cmpint(qatomic_read(&rpg->cache[0]), ==, final_wire);

    /* Driving the opposite of the final wire level must NOT be dropped by cache. */
    before_count = tx_calls;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), !final_wire);
    g_assert_cmpint(tx_calls, ==, before_count + 1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    qemu_cond_destroy(&st.cond);
    qemu_mutex_destroy(&st.lock);
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

typedef struct GpioReentrantWriteState {
    Object *gpio_obj;
    bool injected;
    int reenter_irq;
    int reenter_val;
    int wire_count;
    int wire_irqs[4];
    int wire_vals[4];
} GpioReentrantWriteState;

static GpioReentrantWriteState *gpio_reent_write_state;

static void gpio_reentrant_write_hook(RemotePort *s, const void *buf,
                                      size_t count)
{
    GpioReentrantWriteState *st = gpio_reent_write_state;
    struct rp_pkt req;

    if (!st) {
        return;
    }

    memcpy(&req, buf, MIN(count, sizeof(req)));
    rp_decode_hdr(&req);
    rp_decode_payload(&req);
    if (req.hdr.cmd != RP_CMD_interrupt) {
        return;
    }

    if (st->wire_count < (int)ARRAY_SIZE(st->wire_vals)) {
        st->wire_irqs[st->wire_count] = req.interrupt.line;
        st->wire_vals[st->wire_count] = req.interrupt.val != 0;
    }
    st->wire_count++;

    /*
     * Simulate rp_write() -> rp_write_backoff() -> rp_event_read_and_process()
     * -> rp_process() synchronously re-entering rp_gpio_handler() on the same
     * thread while the outer rp_write() is still in flight.
     */
    if (!st->injected) {
        st->injected = true;
        qemu_set_irq(qdev_get_gpio_in(DEVICE(st->gpio_obj), st->reenter_irq),
                     st->reenter_val);
    }
}

static void test_gpio_reentrant_write_does_not_deadlock(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    RemotePortGPIO *rpg = REMOTE_PORT_GPIO(gpio_obj);
    GpioReentrantWriteState st;

    object_property_add_child(object_get_root(), "rp-gpio-reent-write", rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;
    gpio_drop_sync_resp = false;
    wait_slot_hook = NULL;
    wait_hello_hook = NULL;
    tx_calls = 0;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 6, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", true, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);

    /* Case 1: Same-line re-entrancy during rp_write() must not self-deadlock. */
    memset(&st, 0, sizeof(st));
    st.gpio_obj = gpio_obj;
    st.reenter_irq = 0;
    st.reenter_val = 0;
    gpio_reent_write_state = &st;
    rp_write_hook = gpio_reentrant_write_hook;

    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);

    rp_write_hook = NULL;
    gpio_reent_write_state = NULL;
    g_assert_cmpint(st.wire_count, ==, 2);
    g_assert_cmpint(st.wire_irqs[0], ==, 0);
    g_assert_cmpint(st.wire_vals[0], ==, 1);
    g_assert_cmpint(st.wire_irqs[1], ==, 0);
    g_assert_cmpint(st.wire_vals[1], ==, 0);
    g_assert_cmpint(qatomic_read(&rpg->cache[0]), ==, 0);

    /* Case 2: Cross-line re-entrancy during rp_write() must not self-deadlock. */
    memset(&st, 0, sizeof(st));
    st.gpio_obj = gpio_obj;
    st.reenter_irq = 1;
    st.reenter_val = 1;
    gpio_reent_write_state = &st;
    rp_write_hook = gpio_reentrant_write_hook;

    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);

    rp_write_hook = NULL;
    gpio_reent_write_state = NULL;
    g_assert_cmpint(st.wire_count, ==, 2);
    g_assert_cmpint(qatomic_read(&rpg->cache[0]), ==, 1);
    g_assert_cmpint(qatomic_read(&rpg->cache[1]), ==, 1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

typedef struct PostedPumpState {
    unsigned int process_calls;
    uint32_t peer_id;
    bool disconnect_peer;
} PostedPumpState;

static PostedPumpState *posted_pump_state;

static void posted_pump_process_hook(RemotePort *s)
{
    PostedPumpState *st = posted_pump_state;

    g_assert_nonnull(st);
    st->process_calls++;
    qatomic_store_release(&s->rx_queue.rpos,
                          qatomic_load_acquire(&s->rx_queue.wpos));
    if (st->disconnect_peer) {
        qatomic_set(&s->peer_disconnected, true);
        return;
    }
    st->peer_id = rp_new_id(s);
    mock_vmclk = 200;
}

static void test_posted_writes_pump_ordering(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    struct rp_peer_state peer = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .posted = true,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x11223344,
    };
    PostedPumpState st = {0};
    struct rp_pkt pkt = {0};
    MemTxResult ret;

    active_peer = &peer;
    active_slot = NULL;
    posted_pump_state = &st;
    rp_process_hook = posted_pump_process_hook;

    /* Case 1: Without BQL held, posted write must not call rp_process(). */
    g_assert_false(bql_locked());
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 1);
    mock_vmclk = 100;
    tx_calls = 0;
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 0);
    g_assert_cmpuint(tx_calls, ==, 1);

    /*
     * Case 2: With BQL held and queued peer work, rp_process() must run before
     * allocating the posted write's packet id and sampling vmclk.
     */
    rust_bql_mock_lock();
    g_assert_true(bql_locked());
    memset(&st, 0, sizeof(st));
    rp->current_id = 0;
    mock_vmclk = 100;
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 1);
    tx_len = 0;
    tx_calls = 0;

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 1);
    g_assert_cmpuint(tx_calls, ==, 1);
    memcpy(&pkt, tx_buf, MIN(tx_len, sizeof(pkt)));
    rp_decode_hdr(&pkt);
    rp_decode_payload(&pkt);
    g_assert_cmpuint(st.peer_id, ==, 1);
    g_assert_cmpuint(pkt.hdr.id, ==, 2);
    g_assert_cmpuint(pkt.busaccess.timestamp, ==, 200);

    /*
     * Case 3: If rp_process() observes peer disconnect, posted write must
     * abort instead of writing to the disconnected channel.
     */
    memset(&st, 0, sizeof(st));
    st.disconnect_peer = true;
    qatomic_store_release(&rp->rx_queue.rpos, 1);
    qatomic_store_release(&rp->rx_queue.wpos, 2);
    tx_calls = 0;

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_ERROR);
    g_assert_cmpuint(st.process_calls, ==, 1);
    g_assert_cmpuint(tx_calls, ==, 0);

    rp_process_hook = NULL;
    posted_pump_state = NULL;
    mock_vmclk = 0;
    active_peer = NULL;
    object_unref(rp_obj);
}

static void test_non_posted_bql_guard(void)
{
    Object *rp_obj;
    RemotePort *rp;
    struct rp_peer_state peer = {0};
    RemotePortRespSlot slot = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .posted = false,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x11223344,
    };
    PostedPumpState st = {0};
    MemTxResult ret;

    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 0, 0);
        g_test_trap_assert_passed();
        return;
    }

    rp_obj = object_new(TYPE_REMOTE_PORT);
    rp = REMOTE_PORT(rp_obj);
    active_peer = &peer;
    active_slot = &slot;
    posted_pump_state = &st;
    rp_process_hook = posted_pump_process_hook;

    /* Without BQL held, non-posted access must not call rp_process(). */
    g_assert_false(bql_locked());
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 1);
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 0);

    /* With BQL held, non-posted access drains queued peer work via rp_process(). */
    rust_bql_mock_lock();
    g_assert_true(bql_locked());
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 1);
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 1);

    rp_process_hook = NULL;
    posted_pump_state = NULL;
    active_slot = NULL;
    active_peer = NULL;
    rp_dpkt_free(&slot.rsp);
    object_unref(rp_obj);
}

static void test_posted_writes_nested_no_reorder(void)
{
    Object *rp_obj;
    RemotePort *rp;
    struct rp_peer_state peer = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .posted = true,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x55667788,
    };
    PostedPumpState st = {0};
    MemTxResult ret;

    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 0, 0);
        g_test_trap_assert_passed();
        return;
    }

    rp_obj = object_new(TYPE_REMOTE_PORT);
    rp = REMOTE_PORT(rp_obj);
    active_peer = &peer;
    active_slot = NULL;
    posted_pump_state = &st;
    rp_process_hook = posted_pump_process_hook;

    rust_bql_mock_lock();
    g_assert_true(bql_locked());

    /*
     * When already executing inside rp_process() (process_depth > 0), a nested
     * posted write must NOT pump subsequent queued peer packets ahead of itself.
     */
    qatomic_set(&rp->rx_queue.process_depth, 1);
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 2);
    tx_calls = 0;

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 0);
    g_assert_cmpuint(tx_calls, ==, 1);

    /* Outside rp_process() (process_depth == 0), pumping still occurs. */
    qatomic_set(&rp->rx_queue.process_depth, 0);
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 1);
    g_assert_cmpuint(tx_calls, ==, 2);

    rp_process_hook = NULL;
    posted_pump_state = NULL;
    active_peer = NULL;
    object_unref(rp_obj);
}

static void gpio_clear_hello_hook(RemotePort *s)
{
    qatomic_store_release(&s->hello_received, false);
}

static void test_gpio_no_send_or_cache_before_hello(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePortGPIO *gpio = REMOTE_PORT_GPIO(gpio_obj);
    DeviceState *dev = DEVICE(gpio_obj);

    object_property_add_child(object_get_root(), "rp-gpio-no-hello", rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 1, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(dev, &error_abort);

    /*
     * Simulate a reconnect clearing hello_received between rp_wait_hello()
     * returning and the send loop checking session state.
     */
    wait_hello_hook = gpio_clear_hello_hook;
    tx_calls = 0;
    qemu_set_irq(qdev_get_gpio_in(dev, 0), 1);
    wait_hello_hook = NULL;

    g_assert_cmpuint(tx_calls, ==, 0);
    g_assert_cmpint(gpio->cache[0], ==, -1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(dev);
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_gpio_no_posted_send_on_hello_clear_after_unlock(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePortGPIO *gpio = REMOTE_PORT_GPIO(gpio_obj);
    DeviceState *dev = DEVICE(gpio_obj);

    object_property_add_child(object_get_root(), "rp-gpio-toctou-hello", rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 1, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 4, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(dev, &error_abort);

    /*
     * Simulate a concurrent reconnect clearing hello_received right after
     * rp_gpio_handler() releases cache_lock and before wait_resp is evaluated.
     */
    new_id_hook = gpio_clear_hello_hook;
    tx_calls = 0;
    qemu_set_irq(qdev_get_gpio_in(dev, 0), 1);
    new_id_hook = NULL;

    g_assert_cmpuint(tx_calls, ==, 0);
    g_assert_cmpint(gpio->cache[0], ==, -1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(dev);
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
}

static void test_non_posted_nested_no_reorder(void)
{
    Object *rp_obj;
    RemotePort *rp;
    struct rp_peer_state peer = {0};
    RemotePortRespSlot slot = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .posted = false,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x11223344,
    };
    PostedPumpState st = {0};
    MemTxResult ret;

    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 0, 0);
        g_test_trap_assert_passed();
        return;
    }

    rp_obj = object_new(TYPE_REMOTE_PORT);
    rp = REMOTE_PORT(rp_obj);
    active_peer = &peer;
    active_slot = &slot;
    posted_pump_state = &st;
    rp_process_hook = posted_pump_process_hook;

    rust_bql_mock_lock();
    g_assert_true(bql_locked());

    /*
     * When already executing inside rp_process() (process_depth > 0), a nested
     * non-posted access must NOT re-enter rp_process() and drain subsequent
     * queued peer packets before the outer handler returns.
     */
    qatomic_set(&rp->rx_queue.process_depth, 1);
    qatomic_store_release(&rp->rx_queue.rpos, 0);
    qatomic_store_release(&rp->rx_queue.wpos, 2);

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 0);

    /* Outside rp_process() (process_depth == 0), draining still occurs. */
    qatomic_set(&rp->rx_queue.process_depth, 0);
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_OK);
    g_assert_cmpuint(st.process_calls, ==, 1);

    rp_process_hook = NULL;
    posted_pump_state = NULL;
    active_slot = NULL;
    active_peer = NULL;
    rp_dpkt_free(&slot.rsp);
    object_unref(rp_obj);
}

static void test_proto_dpkt_is_valid_min_hdr_size(void)
{
    RemotePortDynPkt dpkt = {0};

    rp_dpkt_alloc(&dpkt, sizeof(struct rp_pkt));
    dpkt.pkt->hdr.len = 16;
    g_assert_true(rp_dpkt_is_valid(&dpkt));

    /* A buffer smaller than struct rp_pkt_hdr must be treated as invalid. */
    dpkt.size = sizeof(struct rp_pkt_hdr) - 1;
    g_assert_false(rp_dpkt_is_valid(&dpkt));

    dpkt.size = sizeof(struct rp_pkt_hdr);
    g_assert_true(rp_dpkt_is_valid(&dpkt));

    rp_dpkt_free(&dpkt);
}

static RemotePortRespSlot *reused_slot_after_reconnect;

static void reconnect_reuse_slot_write_hook(RemotePort *s,
                                            const void *buf, size_t count)
{
    RemotePortRespSlot *slot0 = &s->dev_state[0]->rsp_queue[0];

    /* Simulate rp_reset_session_for_reconnect() advancing gen and clearing slot 0 */
    s->rsp_session_gen++;
    slot0->used = false;
    slot0->valid = false;

    /* Simulate a new-session transaction reusing slot 0 with id=0x777 */
    reused_slot_after_reconnect = rp_dev_alloc_slot(s, 0, 0x777);
    g_assert_true(reused_slot_after_reconnect == slot0);
    rp_write_fail_once = true;
}

static void test_reconnect_stale_slot_done_does_not_clobber_reused_slot(void)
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
    MemTxResult ret;

    active_peer = &peer;
    reused_slot_after_reconnect = NULL;
    rp_write_hook = reconnect_reuse_slot_write_hook;

    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_ERROR);
    g_assert_nonnull(reused_slot_after_reconnect);

    /* Stale caller's rp_resp_slot_done() must NOT clobber the new session's slot. */
    g_assert_true(reused_slot_after_reconnect->used);
    g_assert_cmpuint(reused_slot_after_reconnect->id, ==, 0x777);

    rp_write_hook = NULL;
    active_peer = NULL;
    active_slot = NULL;
    if (rp->dev_state[0]) {
        g_free(rp->dev_state[0]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[0]);
        rp->dev_state[0] = NULL;
    }
    object_unref(rp_obj);
}

static void reconnect_reuse_slot_wait_hook(RemotePort *s,
                                           RemotePortRespSlot *slot)
{
    struct rp_encode_busaccess_in in = {
        .cmd = RP_CMD_write,
        .id = 0x888,
        .dev = 0,
        .flags = RP_PKT_FLAGS_response,
    };

    /* Simulate rp_reset_session_for_reconnect() advancing gen and clearing slot 0 */
    s->rsp_session_gen++;
    slot->used = false;
    slot->valid = false;

    /* Simulate a new-session transaction reusing slot 0 and receiving a response */
    reused_slot_after_reconnect = rp_dev_alloc_slot(s, 0, 0x888);
    g_assert_true(reused_slot_after_reconnect == slot);
    rp_encode_busaccess(rp_get_peer(s),
                        &reused_slot_after_reconnect->rsp.pkt->busaccess_ext_base,
                        &in);
    rp_decode_hdr(reused_slot_after_reconnect->rsp.pkt);
    rp_decode_payload(reused_slot_after_reconnect->rsp.pkt);
    reused_slot_after_reconnect->valid = true;
}

static void test_reconnect_stale_wait_slot_rejects_reused_slot(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    struct rp_peer_state peer = {0};
    RPMemoryTransaction tr = {
        .rw = true,
        .addr = 0x40,
        .size = 4,
        .attr = MEMTXATTRS_UNSPECIFIED,
        .data.u64 = 0x55667788,
    };
    MemTxResult ret;

    active_peer = &peer;
    reused_slot_after_reconnect = NULL;
    wait_slot_hook = reconnect_reuse_slot_wait_hook;

    /*
     * Old caller's rp_dev_wait_slot() must reject the stale session_gen
     * instead of tripping assert(rsp->pkt->hdr.id == in.id) or clobbering
     * the new session's active slot.
     */
    ret = rp_mm_access_with_def_attr(rp, 0, &peer, &tr, true, 0, 0);
    g_assert_cmpint(ret, ==, MEMTX_ERROR);
    g_assert_nonnull(reused_slot_after_reconnect);
    g_assert_true(reused_slot_after_reconnect->used);
    g_assert_true(reused_slot_after_reconnect->valid);
    g_assert_cmpuint(reused_slot_after_reconnect->id, ==, 0x888);

    wait_slot_hook = NULL;
    active_peer = NULL;
    active_slot = NULL;
    if (rp->dev_state[0]) {
        g_free(rp->dev_state[0]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[0]);
        rp->dev_state[0] = NULL;
    }
    object_unref(rp_obj);
}


static Object *gpio_reset_race_obj;

static void gpio_reset_and_redrive_same_val_hook(RemotePort *s,
                                                 RemotePortRespSlot *slot)
{
    Object *gpio_obj = gpio_reset_race_obj;

    g_assert_nonnull(gpio_obj);

    /*
     * Simulate session 1 disconnect + session 2 reconnect while the first
     * non-posted GPIO send is blocked in rp_dev_wait_slot().
     */
    s->rsp_session_gen++;
    slot->used = false;
    slot->valid = false;
    REMOTE_PORT_DEVICE_GET_CLASS(gpio_obj)->session_reset(
        REMOTE_PORT_DEVICE(gpio_obj));

    /*
     * Simulate a post-reconnect caller driving the same level (1) before the
     * unblocked thread re-acquires cache_lock. Because tx_active[0] is still
     * true, this caller records desired[0] = 1 and relies on the active sender
     * to transmit it to session 2.
     */
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);
}

static void test_gpio_non_posted_reset_does_not_drop_same_val(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    Object *gpio_obj = object_new(TYPE_REMOTE_PORT_GPIO);
    RemotePort *rp = REMOTE_PORT(rp_obj);
    RemotePortGPIO *rpg = REMOTE_PORT_GPIO(gpio_obj);

    object_property_add_child(object_get_root(), "rp-gpio-reset-same-val",
                              rp_obj);
    qatomic_store_release(&rp->reset_done, true);
    qatomic_store_release(&rp->hello_received, true);
    rp->peer.caps.wire_posted_updates = true;
    active_peer = NULL;
    active_slot = NULL;
    gpio_drop_sync_resp = false;
    rp_write_hook = NULL;
    wait_hello_hook = NULL;
    new_id_hook = NULL;
    tx_calls = 0;

    object_property_set_link(gpio_obj, "rp-adaptor0", rp_obj, &error_abort);
    object_property_set_uint(gpio_obj, "rp-chan0", 7, &error_abort);
    object_property_set_uint(gpio_obj, "num-gpios", 1, &error_abort);
    object_property_set_bool(gpio_obj, "posted-updates", false, &error_abort);
    DEVICE_GET_CLASS(gpio_obj)->realize(DEVICE(gpio_obj), &error_abort);

    gpio_reset_race_obj = gpio_obj;
    wait_slot_hook = gpio_reset_and_redrive_same_val_hook;

    qemu_set_irq(qdev_get_gpio_in(DEVICE(gpio_obj), 0), 1);

    wait_slot_hook = NULL;
    gpio_reset_race_obj = NULL;

    /*
     * Both the initial session-1 attempt and the post-reset session-2 update
     * must be transmitted, and cache[0] must reflect the acked session-2 level.
     */
    g_assert_cmpuint(tx_calls, ==, 2);
    g_assert_cmpint(qatomic_read(&rpg->cache[0]), ==, 1);

    DEVICE_GET_CLASS(gpio_obj)->unrealize(DEVICE(gpio_obj));
    if (rp->dev_state[7]) {
        g_free(rp->dev_state[7]->rsp_queue[0].rsp.pkt);
        g_free(rp->dev_state[7]);
        rp->dev_state[7] = NULL;
    }
    object_unref(gpio_obj);
    object_unparent(rp_obj);
    object_unref(rp_obj);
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
    g_test_add_func("/remote-port/memory-master/posted-writes",
                    test_posted_writes_memory_master);
    g_test_add_func("/remote-port/proto/process-caps-reentrant",
                    test_process_caps_reentrant);
    g_test_add_func("/remote-port/proto/zero-len-invalid-data-offset",
                    test_zero_len_invalid_data_offset);
    g_test_add_func("/remote-port/proto/dpkt-shrink-after-large-alloc",
                    test_dpkt_shrink_after_large_alloc);
    g_test_add_func("/remote-port/proto/dpkt-shrink-explicit",
                    test_dpkt_shrink_explicit);
    g_test_add_func("/remote-port/proto/dpkt-is-valid-min-hdr-size",
                    test_proto_dpkt_is_valid_min_hdr_size);
    g_test_add_func("/remote-port/proto/cmd-to-string-out-of-range",
                    test_cmd_to_string_out_of_range);
    g_test_add_func("/remote-port/gpio/unrealize-deasserts-outputs",
                    test_gpio_unrealize_deasserts_outputs);
    g_test_add_func("/remote-port/gpio/sync-failed-resp-does-not-cache",
                    test_gpio_sync_failed_resp_does_not_cache);
    g_test_add_func("/remote-port/gpio/sync-reentrant-and-reset-cache",
                    test_gpio_sync_reentrant_and_reset_do_not_overwrite_cache);
    g_test_add_func("/remote-port/gpio/recheck-state-after-wait-hello",
                    test_gpio_recheck_state_after_wait_hello);
    g_test_add_func("/remote-port/gpio/concurrent-cache-matches-wire",
                    test_gpio_concurrent_cache_matches_wire);
    g_test_add_func("/remote-port/gpio/reentrant-write-does-not-deadlock",
                    test_gpio_reentrant_write_does_not_deadlock);
    g_test_add_func("/remote-port/gpio/no-send-or-cache-before-hello",
                    test_gpio_no_send_or_cache_before_hello);
    g_test_add_func("/remote-port/gpio/no-posted-send-on-hello-clear-after-unlock",
                    test_gpio_no_posted_send_on_hello_clear_after_unlock);
    g_test_add_func("/remote-port/memory-master/posted-writes-pump-ordering",
                    test_posted_writes_pump_ordering);
    g_test_add_func("/remote-port/memory-master/non-posted-bql-guard",
                    test_non_posted_bql_guard);
    g_test_add_func("/remote-port/memory-master/non-posted-nested-no-reorder",
                    test_non_posted_nested_no_reorder);
    g_test_add_func("/remote-port/memory-master/posted-writes-nested-no-reorder",
                    test_posted_writes_nested_no_reorder);

    g_test_add_func("/remote-port/memory-master/reconnect-stale-slot-done",
                    test_reconnect_stale_slot_done_does_not_clobber_reused_slot);
    g_test_add_func("/remote-port/memory-master/reconnect-stale-wait-slot",
                    test_reconnect_stale_wait_slot_rejects_reused_slot);
    g_test_add_func("/remote-port/gpio/non-posted-reset-same-val-not-dropped",
                    test_gpio_non_posted_reset_does_not_drop_same_val);

    return g_test_run();
}
