// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * QEMU Remote Port PCI Device
 *
 * Bridges a QEMU PCI device (BARs, legacy INTx IRQ, and DMA bus-mastering)
 * to an external SystemC/TLM-2.0 or RTL endpoint using the Remote Port
 * protocol, matching Xilinx libsystemctlm-soc's remoteport_tlm_pci_ep
 * channel allocation:
 *   base + 0      : PCI Config Space
 *   base + 1      : Legacy IRQ (INTx) / MSI-X vectors (0..msix-vectors-1)
 *   base + 2      : Reserved for Messages
 *   base + 3      : DMA from EP towards host
 *   base + 10..15 : IO BARs followed by MMIO BARs (up to 6)
 *   base + 21     : ATS
 */

#ifndef HW_PCI_REMOTE_PORT_PCI_DEVICE_H
#define HW_PCI_REMOTE_PORT_PCI_DEVICE_H

#include "qemu/bitmap.h"
#include "hw/core/sysbus.h"
#include "hw/pci/pci_device.h"
#include "hw/core/remote-port.h"
#include "hw/core/remote-port-memory-master.h"

#define TYPE_REMOTE_PORT_PCI_DEVICE "remote-port-pci-device"
OBJECT_DECLARE_SIMPLE_TYPE(RemotePortPCIDevice, REMOTE_PORT_PCI_DEVICE)

#define RP_PCI_MAX_BARS         6
#define RP_PCI_MAX_MSI_VECTORS  32
#define RP_PCI_MAX_MSIX_VECTORS (PCI_MSIX_FLAGS_QSIZE + 1)

#define RP_PCI_DEV_CONFIG   0
#define RP_PCI_DEV_IRQ      1
#define RP_PCI_DEV_MSG      2
#define RP_PCI_DEV_DMA      3
#define RP_PCI_DEV_BAR_BASE 10
#define RP_PCI_DEV_ATS      21
#define RP_PCI_NR_DEVS      22
#define RP_PCI_MSG_RESET_LINE 0

struct RemotePortPCIDevice {
    PCIDevice parent_obj;

    RemotePort *rp;
    struct rp_peer_state *peer;

    uint32_t rp_dev;
    uint32_t nr_devs;

    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t revision;
    uint16_t class_id;
    uint8_t prog_if;
    uint16_t subsys_vendor_id;
    uint16_t subsys_id;
    uint8_t irq_pin;

    uint32_t nr_io_bars;
    uint32_t nr_mm_bars;
    bool bar_64bit;
    uint64_t bar_size[RP_PCI_MAX_BARS];

    uint32_t msi_vectors;
    uint32_t msix_vectors;
    int32_t msix_bar;
    DECLARE_BITMAP(irq_levels, RP_PCI_MAX_MSIX_VECTORS);

    bool remote_config;
    bool snoop_config;
    bool posted_writes;
    bool use_rp_requester_id;
    bool reset_asserted;
    bool boot_reset_done;
    uint64_t reset_hold_ns;
    int64_t reset_assert_clk;
    uint8_t *emulated_config_bits;
    uint8_t local_cap_tail;
    DECLARE_BITMAP(local_cap_ids, 256);
    bool remote_cap_cached;
    uint8_t remote_cap_head;
    uint8_t remote_cap_next[PCI_CONFIG_SPACE_SIZE];
    DECLARE_BITMAP(remote_cap_present, PCI_CONFIG_SPACE_SIZE);

    RemotePortMap bars[RP_PCI_MAX_BARS];
};

#endif
