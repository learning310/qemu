/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * QEMU remote port.
 *
 * Copyright (c) 2013 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */
#ifndef REMOTE_PORT_H__
#define REMOTE_PORT_H__

#include <stdbool.h>
#include "hw/core/remote-port-proto.h"
#include "chardev/char.h"
#include "chardev/char-fe.h"
#include "qobject/qdict.h"
#include "qemu/event_notifier.h"
#include "qemu/queue.h"
#include "qemu/timer.h"
#include "system/runstate.h"

#define TYPE_REMOTE_PORT_DEVICE "remote-port-device"

#define REMOTE_PORT_DEVICE_CLASS(klass) \
     OBJECT_CLASS_CHECK(RemotePortDeviceClass, (klass), TYPE_REMOTE_PORT_DEVICE)
#define REMOTE_PORT_DEVICE_GET_CLASS(obj) \
    OBJECT_GET_CLASS(RemotePortDeviceClass, (obj), TYPE_REMOTE_PORT_DEVICE)
#define REMOTE_PORT_DEVICE(obj) \
     INTERFACE_CHECK(RemotePortDevice, (obj), TYPE_REMOTE_PORT_DEVICE)

typedef struct RemotePort RemotePort;

typedef struct RemotePortDevice {
    /*< private >*/
    Object parent_obj;
} RemotePortDevice;

typedef struct RemotePortDeviceClass {
    /*< private >*/
    InterfaceClass parent_class;

    /*< public >*/
    /**
     * ops - operations to perform when remote port packets are recieved for
     * this device. Function N will be called for a remote port packet with
     * cmd == N in the header.
     *
     * @obj - Remote port device to recieve packet
     * @pkt - remote port packets
     */

    void (*ops[RP_CMD_max + 1])(RemotePortDevice *obj, struct rp_pkt *pkt);

    /**
     * session_reset - optional callback invoked when the remote-port adaptor
     * resets session state for a reconnecting peer (exit-on-disconnect=false).
     *
     * @obj - Remote port device to reset session state on
     */
    void (*session_reset)(RemotePortDevice *obj);

} RemotePortDeviceClass;

#define TYPE_REMOTE_PORT "remote-port"
#define REMOTE_PORT(obj) OBJECT_CHECK(RemotePort, (obj), TYPE_REMOTE_PORT)

#define REMOTE_PORT_MAX_DEVS 1024
#define RP_MAX_OUTSTANDING_TRANSACTIONS 32
#define RP_MAX_PENDING_PEER_SYNCS 64
#define RP_RX_BUF_SIZE (64 * 1024)
#define RP_RX_POOL_SIZE 4
#define RP_RX_POOL_MAX_BUF (4 * 1024 * 1024)
#define RP_RX_POOL_IDLE_PKTS 64

typedef struct RemotePortRespSlot {
    RemotePortDynPkt rsp;
    QemuCond cond;
    uint64_t session_gen;
    uint32_t id;
    bool used;
    bool valid;
} RemotePortRespSlot;

typedef struct RemotePortDevState {
    RemotePortRespSlot rsp_queue[RP_MAX_OUTSTANDING_TRANSACTIONS];
} RemotePortDevState;

typedef struct RemotePortPendingSync {
    RemotePort *rp;
    QEMUTimer *timer;
    uint32_t id;
    uint32_t dev;
    int64_t target_ns;
    QTAILQ_ENTRY(RemotePortPendingSync) next;
} RemotePortPendingSync;

struct RemotePort {
    DeviceState parent;

    QemuThread thread;
    bool thread_started;
    EventNotifier event_notifier;
    Chardev *chrdev;
    CharFrontend chr;
    bool do_sync;
    bool doing_sync;
    bool hello_received;
    bool finalizing;
    bool peer_disconnected;
    bool exit_on_disconnect;
    QEMUBH *disconnect_bh;
    /* To serialize writes to fd.  */
    QemuMutex write_mutex;
    /* Remaining bytes from partial or backpressured writes (under write_mutex). */
    struct {
        uint8_t *buf;
        size_t pos;
        size_t len;
        size_t cap;
        QEMUTimer *timer;
    } pending_tx;

    /* Buffered stream reader for rp_protocol_thread().  */
    struct {
        uint8_t *buf;
        size_t pos;
        size_t len;
    } rx_buf;

    char *chrdev_id;
    struct rp_peer_state peer;
    int64_t min_clk;

    struct {
        QEMUTimer *timer;
        QEMUBH *pause_bh;
        QemuCond cond;
        int64_t last_sync_ns;
        bool in_flight;
        bool async_in_flight;
        bool async_done;
        bool barrier_paused;
        bool pause_pending;
        bool aborted;
        uint32_t id;
        uint64_t quantum;
    } sync;

    VMChangeStateEntry *vm_state_entry;

    QTAILQ_HEAD(, RemotePortPendingSync) pending_peer_syncs;
    unsigned int pending_peer_sync_count;
    unsigned int wait_depth;

    QemuMutex rsp_mutex;
    QemuCond hello_cond;
    QemuCond *rx_wait_cond;
    uint64_t rsp_session_gen;

#define RX_QUEUE_SIZE 1024
    struct {
        /* This array must be sized minimum 2 and always a power of 2.  */
        RemotePortDynPkt pkt[RX_QUEUE_SIZE];
        bool inuse[RX_QUEUE_SIZE];
        QemuMutex consume_mutex;
        QemuMutex space_mutex;
        QemuCond space_cond;
        bool producer_waiting;
        unsigned int wpos;
        unsigned int rpos;
        unsigned int in_flight;
        unsigned int process_depth;
        uint64_t session_gen;
    } rx_queue;

    /* Bounded cache of oversized RX dpkt buffers to avoid mmap/munmap churn. */
    struct {
        QemuMutex lock;
        RemotePortDynPkt buf[RP_RX_POOL_SIZE];
        unsigned int count;
        unsigned int small_streak;
    } rx_pool;

    /*
     * rspqueue holds received responses from the remote side.
     * Only one for the moment but it might grow.
     * Used by the master.
     */
    RemotePortDynPkt rspqueue;

    char *prefix;

    uint32_t current_id;
    bool reset_done;

    RemotePortDevState *dev_state[REMOTE_PORT_MAX_DEVS];

    RemotePortDevice *devs[REMOTE_PORT_MAX_DEVS];
};

bool rp_register_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan,
                     Error **errp);
void rp_unregister_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan);

void rp_rsp_mutex_lock(RemotePort *s);
void rp_rsp_mutex_unlock(RemotePort *s);

RemotePortDynPkt *rp_wait_resp(RemotePort *s);

RemotePortRespSlot *rp_dev_alloc_slot(RemotePort *s, uint32_t dev, uint32_t id);
RemotePortRespSlot *rp_dev_timed_wait_slot(RemotePort *s,
                                           RemotePortRespSlot *slot,
                                           uint64_t session_gen,
                                           int timems);
RemotePortRespSlot *rp_dev_wait_slot(RemotePort *s, RemotePortRespSlot *slot,
                                     uint64_t session_gen);
void rp_restart_sync_timer(RemotePort *s);
bool rp_wait_hello(RemotePort *s);

int64_t rp_normalized_vmclk(RemotePort *s);
void rp_advance_min_clk(RemotePort *s, int64_t ts);

void rp_process(RemotePort *s);

ssize_t rp_write(RemotePort *s, const void *buf, size_t count);
ssize_t rp_writev(RemotePort *s, const struct iovec *iov, size_t niov);
void rp_write_hdr_and_zeros(RemotePort *s, const void *hdr,
                            size_t hdr_len, size_t zero_len);

static inline bool rp_has_work(RemotePort *s)
{
    return qatomic_load_acquire(&s->rx_queue.wpos) !=
           qatomic_load_acquire(&s->rx_queue.rpos);
}

struct rp_peer_state *rp_get_peer(RemotePort *s);

uint32_t rp_new_id(RemotePort *s);

static inline void rp_resp_slot_done(RemotePort *s,
                                     RemotePortRespSlot *rsp_slot,
                                     uint64_t session_gen)
{
    if (!rsp_slot || s->rsp_session_gen != session_gen ||
        rsp_slot->session_gen != session_gen) {
        return;
    }
    if (rp_dpkt_is_valid(&rsp_slot->rsp)) {
        rp_dpkt_invalidate(&rsp_slot->rsp);
    } else {
        rp_dpkt_shrink(&rsp_slot->rsp);
    }
    rsp_slot->id = ~0;
    rsp_slot->used = false;
    rsp_slot->valid = false;
}

#endif
