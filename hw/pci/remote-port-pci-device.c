// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * QEMU Remote Port PCI Device
 *
 * Exposes a configurable PCI endpoint in QEMU whose BAR accesses (I/O and
 * MMIO), legacy INTx / MSI-X interrupts, and DMA bus-master transactions are
 * bridged over Remote Port to a SystemC/TLM-2.0 / Verilator RTL endpoint
 * (compatible with libsystemctlm-soc's remoteport_tlm_pci_ep).
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/bitops.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/resettable.h"
#include "hw/pci/msi.h"
#include "hw/pci/msix.h"
#include "hw/pci/pci.h"
#include "hw/pci/pci_device.h"
#include "migration/vmstate.h"
#include "hw/pci/pcie.h"
#include "hw/pci/remote-port-pci-device.h"
#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port-memory-slave.h"
#include "trace.h"

#define RP_PCI_MAX_ACCESS_SIZE 8

static MemTxResult rp_pci_bar_read(void *opaque, hwaddr addr, uint64_t *data,
                                   unsigned size, MemTxAttrs attrs)
{
    RemotePortMap *map = opaque;
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(map->parent);
    bool is_io = (map->rp_dev - (s->rp_dev + RP_PCI_DEV_BAR_BASE)) <
                 s->nr_io_bars;
    RPMemoryTransaction tr = {
        .rw = false,
        .addr = addr,
        .size = size,
        .attr = attrs,
        .opaque = map,
    };
    MemTxResult ret;

    ret = rp_mm_access_with_def_attr(s->rp, map->rp_dev, s->peer, &tr, true, 0,
                                     is_io ? RP_BUS_ATTR_IO_ACCESS : 0);
    if (ret == MEMTX_OK) {
        *data = tr.data.u64;
    } else {
        *data = ~0ULL;
    }
    trace_rp_pci_bar_read(map->rp_dev, addr, size, *data, ret);
    return ret;
}

static MemTxResult rp_pci_bar_write(void *opaque, hwaddr addr, uint64_t data,
                                    unsigned size, MemTxAttrs attrs)
{
    RemotePortMap *map = opaque;
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(map->parent);
    bool is_io = (map->rp_dev - (s->rp_dev + RP_PCI_DEV_BAR_BASE)) <
                 s->nr_io_bars;
    RPMemoryTransaction tr = {
        .rw = true,
        .addr = addr,
        .size = size,
        .attr = attrs,
        .opaque = map,
    };
    MemTxResult ret;

    tr.data.u64 = data;
    ret = rp_mm_access_with_def_attr(s->rp, map->rp_dev, s->peer, &tr, true, 0,
                                     is_io ? RP_BUS_ATTR_IO_ACCESS : 0);
    trace_rp_pci_bar_write(map->rp_dev, addr, size, data, ret);
    return ret;
}

static const MemoryRegionOps rp_pci_bar_ops = {
    .read_with_attrs = rp_pci_bar_read,
    .write_with_attrs = rp_pci_bar_write,
    .valid.min_access_size = 1,
    .valid.max_access_size = RP_PCI_MAX_ACCESS_SIZE,
    .valid.unaligned = true,
    .impl.min_access_size = 1,
    .impl.max_access_size = RP_PCI_MAX_ACCESS_SIZE,
    .impl.unaligned = false,
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static void rp_pci_interrupt(RemotePortDevice *rpdev, struct rp_pkt *pkt)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(rpdev);
    PCIDevice *pci_dev = PCI_DEVICE(s);
    uint32_t line = pkt->interrupt.line;
    bool level = pkt->interrupt.val != 0;

    trace_rp_pci_interrupt(pkt->hdr.dev, line, pkt->interrupt.val);

    if (pkt->hdr.dev == s->rp_dev + RP_PCI_DEV_IRQ) {
        if (msix_enabled(pci_dev)) {
            if (!level && line < RP_PCI_MAX_MSIX_VECTORS) {
                clear_bit(line, s->irq_levels);
            }
            if (line < s->msix_vectors) {
                if (level) {
                    trace_rp_pci_msix_notify(pkt->hdr.dev, line);
                    msix_notify(pci_dev, line);
                }
            } else {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: MSI-X vector %u out of range (max %u)\n",
                              TYPE_REMOTE_PORT_PCI_DEVICE, line,
                              s->msix_vectors);
            }
        } else if (msi_enabled(pci_dev)) {
            unsigned int msi_vecs = msi_nr_vectors_allocated(pci_dev);

            if (!level && line < RP_PCI_MAX_MSIX_VECTORS) {
                clear_bit(line, s->irq_levels);
            }
            if (line < msi_vecs) {
                if (level) {
                    trace_rp_pci_msi_notify(pkt->hdr.dev, line);
                    msi_notify(pci_dev, line);
                }
            } else {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: MSI vector %u out of range (allocated %u)\n",
                              TYPE_REMOTE_PORT_PCI_DEVICE, line, msi_vecs);
            }
        } else if (pci_intx(pci_dev) >= 0) {
            if (line < RP_PCI_MAX_MSIX_VECTORS) {
                if (level) {
                    set_bit(line, s->irq_levels);
                } else {
                    clear_bit(line, s->irq_levels);
                }
                pci_set_irq(pci_dev,
                            !bitmap_empty(s->irq_levels,
                                          RP_PCI_MAX_MSIX_VECTORS));
            } else {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: INTx line %u out of range (max %u)\n",
                              TYPE_REMOTE_PORT_PCI_DEVICE, line,
                              RP_PCI_MAX_MSIX_VECTORS);
            }
        }
    }

    if (qatomic_load_acquire(&s->rp->hello_received) &&
        s->peer->caps.wire_posted_updates &&
        !(pkt->hdr.flags & RP_PKT_FLAGS_posted)) {
        struct rp_pkt_interrupt rsp;
        size_t len;

        len = rp_encode_interrupt_f(pkt->hdr.id, pkt->hdr.dev,
                                    &rsp,
                                    pkt->interrupt.timestamp,
                                    pkt->interrupt.line,
                                    pkt->interrupt.vector,
                                    pkt->interrupt.val,
                                    pkt->hdr.flags | RP_PKT_FLAGS_response);
        rp_write(s->rp, (void *)&rsp, len);
    }
}

static void rp_pci_dma_rw(RemotePortPCIDevice *s, struct rp_pkt *pkt,
                          DMADirection dir)
{
    uint16_t rp_rid = s->use_rp_requester_id ?
                      (uint16_t)rp_busaccess_master_id(pkt) : 0;
    MemTxAttrs attrs = {
        .unspecified = false,
        .secure = !!(pkt->busaccess.attributes & RP_BUS_ATTR_SECURE),
        .requester_id = rp_rid ? rp_rid : pci_requester_id(PCI_DEVICE(s)),
        .address_type = (pkt->busaccess.attributes & RP_BUS_ATTR_PHYS_ADDR) ?
                        PCI_AT_TRANSLATED : PCI_AT_UNTRANSLATED,
    };
    bool force_decode_err = (pkt->hdr.dev != s->rp_dev + RP_PCI_DEV_DMA);
    MemTxResult ret;

    ret = rp_memory_slave_dma_rw(s->rp, s->peer,
                                 pci_get_address_space(PCI_DEVICE(s)),
                                 pkt, dir, attrs, TYPE_REMOTE_PORT_PCI_DEVICE,
                                 force_decode_err);
    trace_rp_pci_dma_rw(pkt->hdr.dev, dir, pkt->busaccess.addr,
                        pkt->busaccess.len, ret);
}

static void rp_pci_dma_read(RemotePortDevice *rpdev, struct rp_pkt *pkt)
{
    rp_pci_dma_rw(REMOTE_PORT_PCI_DEVICE(rpdev), pkt, DMA_DIRECTION_TO_DEVICE);
}

static void rp_pci_dma_write(RemotePortDevice *rpdev, struct rp_pkt *pkt)
{
    rp_pci_dma_rw(REMOTE_PORT_PCI_DEVICE(rpdev), pkt,
                  DMA_DIRECTION_FROM_DEVICE);
}

static void rp_pci_write_config(PCIDevice *pci_dev, uint32_t addr,
                                uint32_t val, int len)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(pci_dev);
    bool was_msi_or_msix = msix_enabled(pci_dev) || msi_enabled(pci_dev);

    pci_default_write_config(pci_dev, addr, val, len);

    if (was_msi_or_msix && !msix_enabled(pci_dev) &&
        !msi_enabled(pci_dev) && pci_intx(pci_dev) >= 0) {
        pci_set_irq(pci_dev,
                    !bitmap_empty(s->irq_levels, RP_PCI_MAX_MSIX_VECTORS));
    }
}

static void rp_pci_send_reset_wire(RemotePortPCIDevice *s, uint8_t val,
                                   int64_t ts)
{
    struct rp_pkt_interrupt pkt;
    size_t len;

    if (!s->rp || RP_PCI_DEV_MSG >= s->nr_devs ||
        !qatomic_load_acquire(&s->rp->hello_received) ||
        qatomic_read(&s->rp->finalizing) ||
        qatomic_read(&s->rp->peer_disconnected)) {
        return;
    }

    trace_rp_pci_reset_wire(s->rp_dev + RP_PCI_DEV_MSG, val);
    len = rp_encode_interrupt_f(rp_new_id(s->rp), s->rp_dev + RP_PCI_DEV_MSG,
                                &pkt, ts,
                                RP_PCI_MSG_RESET_LINE, 0, val,
                                RP_PKT_FLAGS_posted);
    rp_write(s->rp, &pkt, len);
}

static void rp_pci_reset_hold(Object *obj, ResetType type)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(obj);

    bitmap_zero(s->irq_levels, RP_PCI_MAX_MSIX_VECTORS);
    if (pci_intx(PCI_DEVICE(s)) >= 0) {
        pci_set_irq(PCI_DEVICE(s), 0);
    }
    msi_reset(PCI_DEVICE(s));
    msix_reset(PCI_DEVICE(s));

    if (s->boot_reset_done && s->rp && RP_PCI_DEV_MSG < s->nr_devs &&
        qatomic_load_acquire(&s->rp->hello_received) &&
        !qatomic_read(&s->rp->finalizing) &&
        !qatomic_read(&s->rp->peer_disconnected)) {
        int64_t ts = rp_normalized_vmclk(s->rp);

        s->reset_asserted = true;
        s->reset_assert_clk = ts;
        rp_pci_send_reset_wire(s, 1, ts);
    }
}

static void rp_pci_reset_exit(Object *obj, ResetType type)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(obj);

    s->boot_reset_done = true;
    if (s->reset_asserted) {
        int64_t ts = s->rp ? rp_normalized_vmclk(s->rp) : 0;

        if (s->reset_hold_ns > 0) {
            int64_t max_add = INT64_MAX - MAX(s->reset_assert_clk, (int64_t)0);
            int64_t min_ts = s->reset_assert_clk +
                             (int64_t)MIN(s->reset_hold_ns, (uint64_t)max_add);
            if (ts < min_ts) {
                ts = min_ts;
                if (s->rp) {
                    rp_advance_min_clk(s->rp, ts);
                }
            }
        }
        s->reset_asserted = false;
        rp_pci_send_reset_wire(s, 0, ts);
    }
}

static void rp_pci_realize(PCIDevice *pci_dev, Error **errp)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(pci_dev);
    RemotePortDevice *rpd = REMOTE_PORT_DEVICE(pci_dev);
    uint32_t total_bars;
    uint8_t bar_used_mask = 0;
    int msix_bar_nr = -1;
    int region_num = 0;
    uint32_t i;

    if (!s->rp) {
        error_setg(errp, "%s: Missing rp-adaptor0 property",
                   TYPE_REMOTE_PORT_PCI_DEVICE);
        return;
    }

    if (!s->nr_devs || s->nr_devs > RP_PCI_NR_DEVS) {
        error_setg(errp, "%s: nr-devs (%u) must be between 1 and %d",
                   TYPE_REMOTE_PORT_PCI_DEVICE, s->nr_devs, RP_PCI_NR_DEVS);
        return;
    }

    if (s->irq_pin > PCI_NUM_PINS) {
        error_setg(errp, "%s: irq-pin (%u) must be between 0 and %d",
                   TYPE_REMOTE_PORT_PCI_DEVICE, s->irq_pin, PCI_NUM_PINS);
        return;
    }

    if (s->nr_io_bars > RP_PCI_MAX_BARS ||
        s->nr_mm_bars > RP_PCI_MAX_BARS ||
        s->nr_io_bars + s->nr_mm_bars > RP_PCI_MAX_BARS) {
        error_setg(errp, "%s: Too many BARs (%u IO + %u MMIO > %d)",
                   TYPE_REMOTE_PORT_PCI_DEVICE,
                   s->nr_io_bars, s->nr_mm_bars, RP_PCI_MAX_BARS);
        return;
    }
    total_bars = s->nr_io_bars + s->nr_mm_bars;

    /* Validate BAR configuration before claiming Remote Port channels. */
    for (i = 0; i < total_bars; i++) {
        bool is_io = (i < s->nr_io_bars);
        uint64_t size = s->bar_size[i];

        if (!size || !is_power_of_2(size)) {
            error_setg(errp, "%s: bar-size%u (0x%" PRIx64
                       ") must be a non-zero power of 2",
                       TYPE_REMOTE_PORT_PCI_DEVICE, i, size);
            return;
        }
        if (is_io && (size < 4 || size > 0x10000)) {
            error_setg(errp, "%s: I/O bar-size%u (0x%" PRIx64
                       ") must be between 0x4 and 0x10000",
                       TYPE_REMOTE_PORT_PCI_DEVICE, i, size);
            return;
        }
        if (!is_io && (size < 16 ||
                       size > (s->bar_64bit ? (1ULL << 62) : (1ULL << 31)))) {
            error_setg(errp, "%s: MMIO bar-size%u (0x%" PRIx64
                       ") is out of range for %s-bit BAR",
                       TYPE_REMOTE_PORT_PCI_DEVICE, i, size,
                       s->bar_64bit ? "64" : "32");
            return;
        }
        if (region_num >= RP_PCI_MAX_BARS ||
            (!is_io && s->bar_64bit && region_num + 1 >= RP_PCI_MAX_BARS)) {
            error_setg(errp, "%s: BAR %u exceeds available PCI BAR slots",
                       TYPE_REMOTE_PORT_PCI_DEVICE, i);
            return;
        }
        if (RP_PCI_DEV_BAR_BASE + i >= s->nr_devs) {
            error_setg(errp, "%s: BAR %u requires channel offset %u >= nr-devs (%u)",
                       TYPE_REMOTE_PORT_PCI_DEVICE, i,
                       RP_PCI_DEV_BAR_BASE + i, s->nr_devs);
            return;
        }
        bar_used_mask |= 1U << region_num;
        if (!is_io && s->bar_64bit) {
            bar_used_mask |= 1U << (region_num + 1);
        }
        region_num += (!is_io && s->bar_64bit) ? 2 : 1;
    }

    if ((s->irq_pin > 0 || s->msi_vectors > 0 || s->msix_vectors > 0) &&
        RP_PCI_DEV_IRQ >= s->nr_devs) {
        error_setg(errp,
                   "%s: IRQ support requires channel offset %u >= nr-devs (%u)",
                   TYPE_REMOTE_PORT_PCI_DEVICE, RP_PCI_DEV_IRQ, s->nr_devs);
        return;
    }

    if (s->msi_vectors > 0 &&
        (s->msi_vectors > RP_PCI_MAX_MSI_VECTORS ||
         !is_power_of_2(s->msi_vectors))) {
        error_setg(errp,
                   "%s: msi-vectors (%u) must be 0 or a power of 2 up to %u",
                   TYPE_REMOTE_PORT_PCI_DEVICE, s->msi_vectors,
                   RP_PCI_MAX_MSI_VECTORS);
        return;
    }

    if (s->msix_vectors > 0) {
        if (s->msix_vectors > RP_PCI_MAX_MSIX_VECTORS) {
            error_setg(errp, "%s: msix-vectors (%u) must be between 0 and %u",
                       TYPE_REMOTE_PORT_PCI_DEVICE, s->msix_vectors,
                       RP_PCI_MAX_MSIX_VECTORS);
            return;
        }
        if (s->msix_bar == -1) {
            if (region_num >= RP_PCI_MAX_BARS) {
                error_setg(errp,
                           "%s: No free PCI BAR slot available for MSI-X",
                           TYPE_REMOTE_PORT_PCI_DEVICE);
                return;
            }
            msix_bar_nr = region_num;
        } else {
            if (s->msix_bar < 0 || s->msix_bar >= RP_PCI_MAX_BARS) {
                error_setg(errp,
                           "%s: msix-bar (%d) must be between 0 and %d",
                           TYPE_REMOTE_PORT_PCI_DEVICE, s->msix_bar,
                           RP_PCI_MAX_BARS - 1);
                return;
            }
            if (bar_used_mask & (1U << s->msix_bar)) {
                error_setg(errp,
                           "%s: msix-bar (%d) collides with configured BARs",
                           TYPE_REMOTE_PORT_PCI_DEVICE, s->msix_bar);
                return;
            }
            msix_bar_nr = s->msix_bar;
        }
    }

    for (i = 0; i < s->nr_devs; i++) {
        if (!rp_register_dev(s->rp, rpd, s->rp_dev + i, errp)) {
            while (i-- > 0) {
                rp_unregister_dev(s->rp, rpd, s->rp_dev + i);
            }
            return;
        }
    }

    s->peer = rp_get_peer(s->rp);

    pci_config_set_vendor_id(pci_dev->config, s->vendor_id);
    pci_config_set_device_id(pci_dev->config, s->device_id);
    pci_config_set_revision(pci_dev->config, s->revision);
    pci_config_set_class(pci_dev->config, s->class_id);
    pci_config_set_prog_interface(pci_dev->config, s->prog_if);
    if (s->subsys_vendor_id) {
        pci_set_word(pci_dev->config + PCI_SUBSYSTEM_VENDOR_ID,
                     s->subsys_vendor_id);
    }
    if (s->subsys_id) {
        pci_set_word(pci_dev->config + PCI_SUBSYSTEM_ID, s->subsys_id);
    }
    pci_config_set_interrupt_pin(pci_dev->config, s->irq_pin);

    if (pci_bus_is_express(pci_get_bus(pci_dev))) {
        if (pcie_endpoint_cap_init(pci_dev, 0) < 0) {
            error_setg(errp,
                       "%s: Failed to initialize PCIe endpoint capability",
                       TYPE_REMOTE_PORT_PCI_DEVICE);
            goto err_unregister;
        }
    } else {
        pci_dev->cap_present &= ~QEMU_PCI_CAP_EXPRESS;
    }

    if (s->msi_vectors > 0) {
        if (msi_init(pci_dev, 0, s->msi_vectors, true, true, errp) < 0) {
            goto err_pcie;
        }
    }

    region_num = 0;
    for (i = 0; i < total_bars; i++) {
        bool is_io = (i < s->nr_io_bars);
        uint64_t size = s->bar_size[i];
        uint8_t attr;
        char *name;

        if (is_io) {
            attr = PCI_BASE_ADDRESS_SPACE_IO;
        } else {
            attr = PCI_BASE_ADDRESS_SPACE_MEMORY;
            if (s->bar_64bit) {
                attr |= PCI_BASE_ADDRESS_MEM_TYPE_64;
            }
        }

        s->bars[i].parent = s;
        s->bars[i].rp_dev = s->rp_dev + RP_PCI_DEV_BAR_BASE + i;
        s->bars[i].offset = 0;

        name = g_strdup_printf("rp-pci-%s-bar%u", is_io ? "io" : "mmio", i);
        memory_region_init_io(&s->bars[i].iomem, OBJECT(pci_dev),
                              &rp_pci_bar_ops, &s->bars[i], name, size);
        g_free(name);

        pci_register_bar(pci_dev, region_num, attr, &s->bars[i].iomem);
        region_num += (!is_io && s->bar_64bit) ? 2 : 1;
    }

    if (s->msix_vectors > 0) {
        if (msix_init_exclusive_bar(pci_dev, s->msix_vectors,
                                    msix_bar_nr, errp) < 0) {
            goto err_msi;
        }
        for (i = 0; i < s->msix_vectors; i++) {
            msix_vector_use(pci_dev, i);
        }
    }
    return;

err_msi:
    msi_uninit(pci_dev);
err_pcie:
    if (pci_is_express(pci_dev) && pci_dev->exp.exp_cap) {
        pcie_cap_exit(pci_dev);
    }
err_unregister:
    for (i = 0; i < s->nr_devs; i++) {
        rp_unregister_dev(s->rp, rpd, s->rp_dev + i);
    }
}

static void rp_pci_exit(PCIDevice *pci_dev)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(pci_dev);
    RemotePortDevice *rpd = REMOTE_PORT_DEVICE(pci_dev);
    uint32_t i;

    msix_uninit_exclusive_bar(pci_dev);
    msi_uninit(pci_dev);
    if (pci_is_express(pci_dev) && pci_dev->exp.exp_cap) {
        pcie_cap_exit(pci_dev);
    }
    for (i = 0; i < s->nr_devs; i++) {
        rp_unregister_dev(s->rp, rpd, s->rp_dev + i);
    }
}

static void rp_pci_init(Object *obj)
{
    RemotePortPCIDevice *s = REMOTE_PORT_PCI_DEVICE(obj);

    PCI_DEVICE(obj)->cap_present |= QEMU_PCI_CAP_EXPRESS;
    object_property_add_link(obj, "rp-adaptor0", TYPE_REMOTE_PORT,
                             (Object **)&s->rp,
                             qdev_prop_allow_set_link_before_realize,
                             OBJ_PROP_LINK_STRONG);
}

static const Property rp_pci_properties[] = {
    DEFINE_PROP_UINT32("rp-chan0", RemotePortPCIDevice, rp_dev, 0),
    DEFINE_PROP_UINT32("nr-devs", RemotePortPCIDevice, nr_devs, RP_PCI_NR_DEVS),
    DEFINE_PROP_UINT16("vendor-id", RemotePortPCIDevice, vendor_id,
                       PCI_VENDOR_ID_REDHAT),
    DEFINE_PROP_UINT16("device-id", RemotePortPCIDevice, device_id,
                       PCI_DEVICE_ID_REDHAT_SERIAL),
    DEFINE_PROP_UINT8("revision", RemotePortPCIDevice, revision, 1),
    DEFINE_PROP_UINT16("class-id", RemotePortPCIDevice, class_id,
                       PCI_CLASS_COMMUNICATION_SERIAL),
    DEFINE_PROP_UINT8("prog-if", RemotePortPCIDevice, prog_if, 0x02),
    DEFINE_PROP_UINT16("subsys-vendor-id", RemotePortPCIDevice,
                       subsys_vendor_id, 0),
    DEFINE_PROP_UINT16("subsys-id", RemotePortPCIDevice, subsys_id, 0),
    DEFINE_PROP_UINT8("irq-pin", RemotePortPCIDevice, irq_pin, 1),
    DEFINE_PROP_UINT32("nr-io-bars", RemotePortPCIDevice, nr_io_bars, 0),
    DEFINE_PROP_UINT32("nr-mm-bars", RemotePortPCIDevice, nr_mm_bars, 1),
    DEFINE_PROP_BOOL("bar-64bit", RemotePortPCIDevice, bar_64bit, false),
    DEFINE_PROP_UINT64("bar-size0", RemotePortPCIDevice, bar_size[0], 0x1000),
    DEFINE_PROP_UINT64("bar-size1", RemotePortPCIDevice, bar_size[1], 0),
    DEFINE_PROP_UINT64("bar-size2", RemotePortPCIDevice, bar_size[2], 0),
    DEFINE_PROP_UINT64("bar-size3", RemotePortPCIDevice, bar_size[3], 0),
    DEFINE_PROP_UINT64("bar-size4", RemotePortPCIDevice, bar_size[4], 0),
    DEFINE_PROP_UINT64("bar-size5", RemotePortPCIDevice, bar_size[5], 0),
    DEFINE_PROP_UINT32("msi-vectors", RemotePortPCIDevice, msi_vectors, 0),
    DEFINE_PROP_UINT32("msix-vectors", RemotePortPCIDevice, msix_vectors, 0),
    DEFINE_PROP_INT32("msix-bar", RemotePortPCIDevice, msix_bar, -1),
    DEFINE_PROP_BOOL("use-rp-requester-id", RemotePortPCIDevice,
                     use_rp_requester_id, false),
    DEFINE_PROP_UINT64("reset-hold-ns", RemotePortPCIDevice, reset_hold_ns, 100),
};

static const VMStateDescription vmstate_rp_pci = {
    .name = TYPE_REMOTE_PORT_PCI_DEVICE,
    .unmigratable = 1,
};

static void rp_pci_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(klass);
    RemotePortDeviceClass *rpdc = REMOTE_PORT_DEVICE_CLASS(klass);
    ResettableClass *rc = RESETTABLE_CLASS(klass);

    pc->realize = rp_pci_realize;
    pc->exit = rp_pci_exit;
    pc->config_write = rp_pci_write_config;

    rc->phases.hold = rp_pci_reset_hold;
    rc->phases.exit = rp_pci_reset_exit;
    dc->user_creatable = true;
    dc->vmsd = &vmstate_rp_pci;
    device_class_set_props(dc, rp_pci_properties);

    rpdc->ops[RP_CMD_interrupt] = rp_pci_interrupt;
    rpdc->ops[RP_CMD_read] = rp_pci_dma_read;
    rpdc->ops[RP_CMD_write] = rp_pci_dma_write;
}

static const TypeInfo rp_pci_info = {
    .name          = TYPE_REMOTE_PORT_PCI_DEVICE,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(RemotePortPCIDevice),
    .instance_init = rp_pci_init,
    .class_init    = rp_pci_class_init,
    .interfaces    = (const InterfaceInfo[]) {
        { TYPE_REMOTE_PORT_DEVICE },
        { INTERFACE_PCIE_DEVICE },
        { INTERFACE_CONVENTIONAL_PCI_DEVICE },
        { },
    },
};

static void rp_pci_register_types(void)
{
    type_register_static(&rp_pci_info);
}

type_init(rp_pci_register_types)
