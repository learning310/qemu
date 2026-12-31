/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * QEMU remote attach
 *
 * Copyright (c) 2013 Xilinx Inc
 * Written by Edgar E. Iglesias <edgar.iglesias@xilinx.com>
 *
 * This code is licensed under the GNU GPL.
 */

#include "qemu/osdep.h"
#include "qemu/coroutine.h"
#include "qemu/iov.h"
#include "system/system.h"
#include "system/qtest.h"
#include "chardev/char.h"
#include "system/cpus.h"
#include "system/cpu-timers.h"
#include "exec/icount.h"
#include "hw/core/cpu.h"
#include "system/reset.h"
#include "system/runstate.h"
#include "hw/core/resettable.h"
#include "qemu/main-loop.h"
#include "hw/core/sysbus.h"
#include "hw/core/hw-error.h"
#include "qemu/thread.h"
#include "qemu/log.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "migration/vmstate.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "qemu/cutils.h"
#include "trace.h"

#include "hw/core/remote-port-proto.h"
#include "hw/core/remote-port.h"

#define REMOTE_PORT_CLASS(klass)    \
     OBJECT_CLASS_CHECK(RemotePortClass, (klass), TYPE_REMOTE_PORT)

static void rp_event_read_and_process(RemotePort *s);
static void rp_pending_tx_reset_locked(RemotePort *s);

static void sync_timer_hit(void *opaque);

/* Refcount of RemotePort adaptors holding a vCPU/clock quantum sync barrier. */
static unsigned int rp_sync_pause_count;
/* True while rp_sync_pause_bh() is inside pause_all_vcpus() (BQL dropped). */
static bool rp_sync_pausing;

static void rp_sync_barrier_pause_begin(RemotePort *s)
{
    CPUState *cpu;

    if (s->sync.barrier_paused || !runstate_is_running()) {
        return;
    }

    s->sync.barrier_paused = true;
    s->sync.pause_pending = true;
    if (rp_sync_pause_count++ == 0) {
        /*
         * Immediately freeze virtual ticks (blocking TCG/KVM clock drift and
         * icount warp) and kick all vCPUs before sync_timer_hit() returns;
         * rp_sync_pause_bh() completes pause_all_vcpus() on the main loop
         * outside timerlist_run_timers().
         */
        cpu_disable_ticks();
        CPU_FOREACH(cpu) {
            cpu->stop = true;
            cpu_exit(cpu);
        }
    }
    if (s->sync.pause_bh) {
        qemu_bh_schedule(s->sync.pause_bh);
    }
}

static void rp_sync_pause_bh(void *opaque)
{
    RemotePort *s = REMOTE_PORT(opaque);

    if (!s->sync.pause_pending) {
        return;
    }
    s->sync.pause_pending = false;

    if (!s->sync.barrier_paused || !runstate_is_running()) {
        return;
    }

    rp_sync_pausing = true;
    pause_all_vcpus();
    rp_sync_pausing = false;

    /*
     * pause_all_vcpus() temporarily drops BQL while waiting for vCPUs to
     * stop. If the sync completed or disconnected in the meantime and
     * released the last barrier hold, resume now that all vCPUs have paused.
     */
    if (rp_sync_pause_count == 0 && runstate_is_running()) {
        cpu_enable_ticks();
        resume_all_vcpus();
    }
}

static void rp_sync_barrier_resume(RemotePort *s)
{
    s->sync.pause_pending = false;
    if (!s->sync.barrier_paused) {
        return;
    }

    s->sync.barrier_paused = false;
    assert(rp_sync_pause_count > 0);
    if (--rp_sync_pause_count == 0 && !rp_sync_pausing &&
        runstate_is_running()) {
        /*
         * Defer resume_all_vcpus() while rp_sync_pause_bh() is inside
         * pause_all_vcpus(): calling resume_all_vcpus() here would clear
         * cpu->stop on running vCPUs and deadlock pause_all_vcpus() forever.
         * rp_sync_pause_bh() will resume immediately once pause_all_vcpus()
         * returns.
         */
        cpu_enable_ticks();
        resume_all_vcpus();
    }
}

static void rp_vm_state_change(void *opaque, bool running, RunState state)
{
    RemotePort *s = REMOTE_PORT(opaque);

    if (!running) {
        s->sync.pause_pending = false;
        if (s->sync.barrier_paused) {
            s->sync.barrier_paused = false;
            assert(rp_sync_pause_count > 0);
            rp_sync_pause_count--;
        }
    } else {
        bool need_pause;

        qemu_mutex_lock(&s->rsp_mutex);
        need_pause = s->sync.async_in_flight &&
                     !qatomic_load_acquire(&s->sync.async_done) &&
                     !qatomic_read(&s->finalizing) &&
                     !qatomic_read(&s->peer_disconnected);
        qemu_mutex_unlock(&s->rsp_mutex);
        if (need_pause) {
            rp_sync_barrier_pause_begin(s);
        }
    }
}

uint32_t rp_new_id(RemotePort *s)
{
    return qatomic_fetch_inc(&s->current_id);
}

void rp_rsp_mutex_lock(RemotePort *s)
{
    qemu_mutex_lock(&s->rsp_mutex);
}

void rp_rsp_mutex_unlock(RemotePort *s)
{
    qemu_mutex_unlock(&s->rsp_mutex);
}

int64_t rp_normalized_vmclk(RemotePort *s)
{
    int64_t clk;
    int64_t min_clk;

    clk = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    clk -= s->peer.clk_base;
    min_clk = qatomic_read(&s->min_clk);
    return MAX(clk, min_clk);
}

void rp_advance_min_clk(RemotePort *s, int64_t ts)
{
    int64_t cur = qatomic_read(&s->min_clk);

    while (ts > cur) {
        int64_t old = qatomic_cmpxchg(&s->min_clk, cur, ts);
        if (old == cur) {
            break;
        }
        cur = old;
    }
}

static void rp_arm_sync_timer(RemotePort *s, int64_t base_ns)
{
    int64_t deadline;
    uint64_t q;

    if (!s->sync.timer || !s->do_sync || !s->sync.quantum ||
        qatomic_read(&s->finalizing) ||
        qatomic_read(&s->peer_disconnected)) {
        return;
    }

    q = MIN(s->sync.quantum, (uint64_t)INT64_MAX);
    if (base_ns > INT64_MAX - (int64_t)q) {
        deadline = INT64_MAX;
    } else {
        deadline = base_ns + (int64_t)q;
    }
    timer_mod_ns(s->sync.timer, deadline);
}

void rp_restart_sync_timer(RemotePort *s)
{
    if (!s->do_sync || !s->sync.quantum || qatomic_read(&s->doing_sync) ||
        qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return;
    }
    qatomic_set(&s->sync.last_sync_ns, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
}

static RemotePortDevState *rp_dev_state_new(void)
{
    RemotePortDevState *ds = g_new0(RemotePortDevState, 1);
    int i;

    for (i = 0; i < RP_MAX_OUTSTANDING_TRANSACTIONS; i++) {
        qemu_cond_init(&ds->rsp_queue[i].cond);
    }
    return ds;
}

static void rp_dev_state_free(RemotePortDevState *ds)
{
    int i;

    if (!ds) {
        return;
    }
    for (i = 0; i < RP_MAX_OUTSTANDING_TRANSACTIONS; i++) {
        rp_dpkt_free(&ds->rsp_queue[i].rsp);
        qemu_cond_destroy(&ds->rsp_queue[i].cond);
    }
    g_free(ds);
}

bool rp_register_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan,
                     Error **errp)
{
    if (chan >= REMOTE_PORT_MAX_DEVS) {
        error_setg(errp, "channel number %" PRIu32 " is out of range",
                   chan);
        return false;
    }

    if (s->devs[chan] == dev) {
        return true;
    }

    if (s->devs[chan]) {
        error_setg(errp, "channel %" PRIu32 " is already in use", chan);
        return false;
    }

    if (!s->dev_state[chan]) {
        RemotePortDevState *ds = rp_dev_state_new();
        qatomic_store_release(&s->dev_state[chan], ds);
    }
    qatomic_store_release(&s->devs[chan], dev);
    return true;
}

void rp_unregister_dev(RemotePort *s, RemotePortDevice *dev, uint32_t chan)
{
    if (chan < REMOTE_PORT_MAX_DEVS && s->devs[chan] == dev) {
        qatomic_set(&s->devs[chan], NULL);
    }
}

static void rp_cancel_pending_peer_syncs(RemotePort *s);

static void rp_reset_child_sessions(RemotePort *s)
{
    g_autoptr(GHashTable) reset_devs = g_hash_table_new(NULL, NULL);
    int i;

    for (i = 0; i < REMOTE_PORT_MAX_DEVS; i++) {
        RemotePortDevice *dev = qatomic_read(&s->devs[i]);

        if (dev && !g_hash_table_contains(reset_devs, dev)) {
            RemotePortDeviceClass *rpdc = REMOTE_PORT_DEVICE_GET_CLASS(dev);

            g_hash_table_add(reset_devs, dev);
            if (rpdc->session_reset) {
                rpdc->session_reset(dev);
            }
        }
    }
}

/* Caller must hold s->rsp_mutex.  */
static void rp_wake_all_waiters_locked(RemotePort *s)
{
    int i;
    int t;

    qemu_cond_broadcast(&s->hello_cond);
    qemu_cond_broadcast(&s->sync.cond);
    if (s->rx_wait_cond) {
        qemu_cond_broadcast(s->rx_wait_cond);
    }
    for (i = 0; i < REMOTE_PORT_MAX_DEVS; i++) {
        RemotePortDevState *ds = qatomic_load_acquire(&s->dev_state[i]);

        if (!ds) {
            continue;
        }
        for (t = 0; t < RP_MAX_OUTSTANDING_TRANSACTIONS; t++) {
            if (ds->rsp_queue[t].used) {
                qemu_cond_broadcast(&ds->rsp_queue[t].cond);
            }
        }
    }
    qemu_mutex_lock(&s->rx_queue.space_mutex);
    qemu_cond_broadcast(&s->rx_queue.space_cond);
    qemu_mutex_unlock(&s->rx_queue.space_mutex);
}

static void rp_wake_rx_waiter(RemotePort *s)
{
    if (unlikely(qatomic_load_acquire(&s->rx_wait_cond) != NULL)) {
        qemu_mutex_lock(&s->rsp_mutex);
        if (s->rx_wait_cond) {
            qemu_cond_signal(s->rx_wait_cond);
        }
        qemu_mutex_unlock(&s->rsp_mutex);
    }
}

static void rp_rx_pool_drain(RemotePort *s)
{
    unsigned int i;

    qemu_mutex_lock(&s->rx_pool.lock);
    for (i = 0; i < s->rx_pool.count; i++) {
        rp_dpkt_free(&s->rx_pool.buf[i]);
    }
    qatomic_set(&s->rx_pool.count, 0);
    s->rx_pool.small_streak = 0;
    qemu_mutex_unlock(&s->rx_pool.lock);
}

static bool rp_rx_pool_take(RemotePort *s, size_t need, RemotePortDynPkt *out)
{
    unsigned int i;
    unsigned int best = UINT_MAX;

    if (need > RP_RX_POOL_MAX_BUF || !qatomic_read(&s->rx_pool.count)) {
        return false;
    }

    qemu_mutex_lock(&s->rx_pool.lock);
    for (i = 0; i < s->rx_pool.count; i++) {
        if (s->rx_pool.buf[i].size >= need &&
            (best == UINT_MAX ||
             s->rx_pool.buf[i].size < s->rx_pool.buf[best].size)) {
            best = i;
        }
    }
    if (best != UINT_MAX) {
        *out = s->rx_pool.buf[best];
        qatomic_set(&s->rx_pool.count, s->rx_pool.count - 1);
        s->rx_pool.buf[best] = s->rx_pool.buf[s->rx_pool.count];
        s->rx_pool.buf[s->rx_pool.count].pkt = NULL;
        s->rx_pool.buf[s->rx_pool.count].size = 0;
        s->rx_pool.small_streak = 0;
        qemu_mutex_unlock(&s->rx_pool.lock);
        return true;
    }
    qemu_mutex_unlock(&s->rx_pool.lock);
    return false;
}

static void rp_rx_pool_put_or_shrink(RemotePort *s, RemotePortDynPkt *dpkt)
{
    if (dpkt->size <= RP_DPKT_SHRINK_THRESHOLD) {
        if (unlikely(qatomic_read(&s->rx_pool.count) > 0)) {
            unsigned int i;

            qemu_mutex_lock(&s->rx_pool.lock);
            if (s->rx_pool.count > 0 &&
                ++s->rx_pool.small_streak >= RP_RX_POOL_IDLE_PKTS) {
                for (i = 0; i < s->rx_pool.count; i++) {
                    rp_dpkt_free(&s->rx_pool.buf[i]);
                }
                qatomic_set(&s->rx_pool.count, 0);
                s->rx_pool.small_streak = 0;
            }
            qemu_mutex_unlock(&s->rx_pool.lock);
        }
        return;
    }

    if (dpkt->size <= RP_RX_POOL_MAX_BUF) {
        qemu_mutex_lock(&s->rx_pool.lock);
        s->rx_pool.small_streak = 0;
        if (s->rx_pool.count < RP_RX_POOL_SIZE) {
            s->rx_pool.buf[s->rx_pool.count] = *dpkt;
            qatomic_set(&s->rx_pool.count, s->rx_pool.count + 1);
            dpkt->pkt = NULL;
            dpkt->size = 0;
            qemu_mutex_unlock(&s->rx_pool.lock);
            return;
        } else {
            unsigned int smallest = 0;
            unsigned int i;

            for (i = 1; i < s->rx_pool.count; i++) {
                if (s->rx_pool.buf[i].size < s->rx_pool.buf[smallest].size) {
                    smallest = i;
                }
            }
            if (s->rx_pool.buf[smallest].size < dpkt->size) {
                rp_dpkt_free(&s->rx_pool.buf[smallest]);
                s->rx_pool.buf[smallest] = *dpkt;
                dpkt->pkt = NULL;
                dpkt->size = 0;
                qemu_mutex_unlock(&s->rx_pool.lock);
                return;
            }
        }
        qemu_mutex_unlock(&s->rx_pool.lock);
    }

    rp_dpkt_shrink(dpkt);
}

static void rp_disconnect_bh(void *opaque)
{
    RemotePort *s = REMOTE_PORT(opaque);

    if (!qatomic_read(&s->peer_disconnected)) {
        return;
    }

    if (s->sync.timer) {
        timer_del(s->sync.timer);
    }
    rp_sync_barrier_resume(s);
    rp_cancel_pending_peer_syncs(s);

    if (!qatomic_read(&s->finalizing)) {
        if (s->exit_on_disconnect) {
            qemu_system_shutdown_request_with_code(SHUTDOWN_CAUSE_HOST_ERROR,
                                                   EXIT_FAILURE);
        } else {
            qemu_chr_fe_shutdown(&s->chr);
            if (qatomic_load_acquire(&s->thread_started)) {
                qemu_thread_join(&s->thread);
                qatomic_store_release(&s->thread_started, false);
            }
            event_notifier_test_and_clear(&s->event_notifier);
            s->rx_buf.pos = 0;
            s->rx_buf.len = 0;
            qemu_mutex_lock(&s->rx_queue.consume_mutex);
            qemu_mutex_lock(&s->rsp_mutex);
            qatomic_store_release(&s->hello_received, false);
            qatomic_store_release(&s->doing_sync, false);
            s->sync.in_flight = false;
            s->sync.async_in_flight = false;
            qatomic_store_release(&s->sync.async_done, false);
            s->sync.aborted = false;
            qatomic_store_release(&s->rx_queue.rpos, 0);
            qatomic_store_release(&s->rx_queue.wpos, 0);
            qatomic_store_release(&s->rx_queue.in_flight, 0);
            s->rx_queue.session_gen++;
            memset(s->rx_queue.inuse, 0, sizeof(s->rx_queue.inuse));
            for (unsigned int i = 0; i < ARRAY_SIZE(s->rx_queue.pkt); i++) {
                rp_dpkt_shrink(&s->rx_queue.pkt[i]);
            }
            rp_rx_pool_drain(s);
            if (rp_dpkt_is_valid(&s->rspqueue)) {
                rp_dpkt_invalidate(&s->rspqueue);
            }
            qemu_mutex_unlock(&s->rsp_mutex);
            qemu_mutex_unlock(&s->rx_queue.consume_mutex);
            qemu_mutex_lock(&s->write_mutex);
            rp_pending_tx_reset_locked(s);
            qemu_mutex_unlock(&s->write_mutex);
            if (s->pending_tx.timer) {
                timer_del(s->pending_tx.timer);
            }
            qemu_chr_fe_disconnect(&s->chr);
            rp_reset_child_sessions(s);
        }
    }
}

/* Caller must hold s->rsp_mutex.  */
static void rp_handle_disconnect_locked(RemotePort *s, const char *reason)
{
    if (qatomic_read(&s->finalizing)) {
        return;
    }

    if (!qatomic_xchg(&s->peer_disconnected, true)) {
        int64_t clk = rp_normalized_vmclk(s);

        error_report("%s: %s clk=%" PRId64 " ns", s->prefix, reason, clk);
        fflush(stderr);
        if (s->disconnect_bh) {
            qemu_bh_schedule(s->disconnect_bh);
        }
    }

    rp_wake_all_waiters_locked(s);
}

static void rp_handle_disconnect(RemotePort *s, const char *reason)
{
    qemu_mutex_lock(&s->rsp_mutex);
    rp_handle_disconnect_locked(s, reason);
    qemu_mutex_unlock(&s->rsp_mutex);
}

static ssize_t rp_recv(RemotePort *s, void *buf, size_t count)
{
    uint8_t *dst = buf;
    size_t rem = count;

    if (!count) {
        return 0;
    }

    /* Drain any bytes already buffered in rx_buf. */
    if (s->rx_buf.pos < s->rx_buf.len) {
        size_t avail = s->rx_buf.len - s->rx_buf.pos;
        size_t take = MIN(avail, rem);

        memcpy(dst, s->rx_buf.buf + s->rx_buf.pos, take);
        s->rx_buf.pos += take;
        if (s->rx_buf.pos == s->rx_buf.len) {
            s->rx_buf.pos = 0;
            s->rx_buf.len = 0;
        }
        dst += take;
        rem -= take;
        if (!rem) {
            return count;
        }
    }

    /* Large reads bypass rx_buf directly into the destination packet buffer. */
    if (rem >= RP_RX_BUF_SIZE) {
        while (rem > 0) {
            int r = qemu_chr_fe_read_some(&s->chr, dst,
                                          (int)MIN(rem, (size_t)INT_MAX));
            if (r == 0) {
                if (rem == count) {
                    return 0;
                }
                if (!qatomic_read(&s->finalizing) &&
                    !qatomic_read(&s->peer_disconnected)) {
                    error_report("%s: Bad read, expected %zu but got %zu",
                                 s->prefix, count, count - rem);
                    rp_handle_disconnect(s, "Bad read");
                }
                return -1;
            }
            if (r < 0) {
                return r;
            }
            dst += r;
            rem -= r;
        }
        return count;
    }

    /* Refill rx_buf in chunks to amortize read syscalls across packets. */
    while (rem > 0) {
        int r = qemu_chr_fe_read_some(&s->chr, s->rx_buf.buf, RP_RX_BUF_SIZE);
        size_t take;

        if (r == 0) {
            if (rem == count) {
                return 0;
            }
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                error_report("%s: Bad read, expected %zu but got %zu",
                             s->prefix, count, count - rem);
                rp_handle_disconnect(s, "Bad read");
            }
            return -1;
        }
        if (r < 0) {
            return r;
        }
        take = MIN((size_t)r, rem);
        memcpy(dst, s->rx_buf.buf, take);
        dst += take;
        rem -= take;
        if (take < (size_t)r) {
            s->rx_buf.pos = take;
            s->rx_buf.len = (size_t)r;
        }
    }

    return count;
}

/* Caller must hold s->write_mutex (or thread must be stopped).  */
static void rp_pending_tx_reset_locked(RemotePort *s)
{
    g_clear_pointer(&s->pending_tx.buf, g_free);
    s->pending_tx.pos = 0;
    s->pending_tx.cap = 0;
    qatomic_store_release(&s->pending_tx.len, 0);
}

/* Cap buffered backpressured TX to avoid unbounded host RAM growth (OOM). */
#define RP_PENDING_TX_MAX_BYTES (2 * (size_t)RP_MAX_PKT_LEN)

static void rp_handle_pending_tx_overflow(RemotePort *s, size_t cur_len,
                                          size_t extra)
{
    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return;
    }
    error_report("%s: Pending TX buffer overflow (queued=%zu extra=%zu max=%zu)",
                 s->prefix, cur_len, extra, RP_PENDING_TX_MAX_BYTES);
    rp_handle_disconnect(s, "Pending TX overflow");
}

/* Caller must hold s->write_mutex.  */
static bool rp_pending_tx_reserve_locked(RemotePort *s, size_t extra)
{
    size_t len = s->pending_tx.len;
    size_t needed;

    if (extra > RP_PENDING_TX_MAX_BYTES ||
        len > RP_PENDING_TX_MAX_BYTES - extra) {
        return false;
    }

    if (!len) {
        s->pending_tx.pos = 0;
    } else if (s->pending_tx.pos > 0 &&
               (extra > s->pending_tx.cap ||
                s->pending_tx.pos + len > s->pending_tx.cap - extra)) {
        memmove(s->pending_tx.buf, s->pending_tx.buf + s->pending_tx.pos, len);
        s->pending_tx.pos = 0;
    }

    needed = s->pending_tx.pos + len + extra;
    if (needed > s->pending_tx.cap) {
        size_t new_cap = s->pending_tx.cap ? s->pending_tx.cap * 2 : 4096;

        if (new_cap < needed) {
            new_cap = needed;
        }
        if (new_cap > RP_PENDING_TX_MAX_BYTES) {
            new_cap = RP_PENDING_TX_MAX_BYTES;
        }
        s->pending_tx.buf = g_realloc(s->pending_tx.buf, new_cap);
        s->pending_tx.cap = new_cap;
    }
    return true;
}

/* Caller must hold s->write_mutex.  */
static bool rp_pending_tx_append_locked(RemotePort *s, const void *buf,
                                        size_t count)
{
    size_t len = s->pending_tx.len;

    if (!count) {
        return true;
    }
    if (!rp_pending_tx_reserve_locked(s, count)) {
        return false;
    }
    memcpy(s->pending_tx.buf + s->pending_tx.pos + len, buf, count);
    qatomic_store_release(&s->pending_tx.len, len + count);
    return true;
}

/* Caller must hold s->write_mutex.  */
static bool rp_pending_tx_append_iov_locked(RemotePort *s,
                                            const struct iovec *iov,
                                            size_t niov, size_t skip)
{
    size_t total = iov_size(iov, niov);
    size_t rem;

    if (skip >= total) {
        return true;
    }
    rem = total - skip;
    if (!rp_pending_tx_reserve_locked(s, rem)) {
        return false;
    }
    iov_to_buf(iov, niov, skip,
               s->pending_tx.buf + s->pending_tx.pos + s->pending_tx.len, rem);
    qatomic_store_release(&s->pending_tx.len, s->pending_tx.len + rem);
    return true;
}

/* Caller must hold s->write_mutex.  */
static bool rp_pending_tx_append_zeros_locked(RemotePort *s, size_t zero_len)
{
    size_t len = s->pending_tx.len;

    if (!zero_len) {
        return true;
    }
    if (!rp_pending_tx_reserve_locked(s, zero_len)) {
        return false;
    }
    memset(s->pending_tx.buf + s->pending_tx.pos + len, 0, zero_len);
    qatomic_store_release(&s->pending_tx.len, len + zero_len);
    return true;
}

static bool rp_in_rx_process(RemotePort *s)
{
    return bql_locked() && qatomic_read(&s->rx_queue.process_depth) > 0;
}

/*
 * Caller must hold s->write_mutex.
 * Returns 0 when pending_tx is empty, 1 when backpressured (EAGAIN),
 * or -1 on fatal error / disconnect.
 */
static int rp_flush_pending_tx_nb_locked(RemotePort *s)
{
    while (s->pending_tx.len > 0) {
        ssize_t r;

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }

        r = qemu_chr_fe_write(&s->chr, s->pending_tx.buf + s->pending_tx.pos,
                              s->pending_tx.len);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 1;
        }
        if (r <= 0) {
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                error_report("%s: Short pending write r=%zd expected=%zu",
                             s->prefix, r, s->pending_tx.len);
            }
            rp_pending_tx_reset_locked(s);
            return -1;
        }

        s->pending_tx.pos += (size_t)r;
        qatomic_store_release(&s->pending_tx.len,
                              s->pending_tx.len - (size_t)r);
        if (s->pending_tx.len == 0) {
            s->pending_tx.pos = 0;
            if (s->pending_tx.cap > 65536) {
                g_clear_pointer(&s->pending_tx.buf, g_free);
                s->pending_tx.cap = 0;
            }
        }
    }
    return 0;
}

static int rp_flush_pending_tx(RemotePort *s)
{
    int ret;

    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return -1;
    }
    if (!qatomic_load_acquire(&s->pending_tx.len)) {
        return 0;
    }

    qemu_mutex_lock(&s->write_mutex);
    ret = rp_flush_pending_tx_nb_locked(s);
    qemu_mutex_unlock(&s->write_mutex);
    if (ret < 0 &&
        !qatomic_read(&s->finalizing) &&
        !qatomic_read(&s->peer_disconnected)) {
        rp_handle_disconnect(s, "Short write");
    }
    return ret;
}

static void rp_write_backoff(RemotePort *s)
{
    if (bql_locked() && qatomic_read(&s->rx_queue.process_depth) == 0) {
        if (rp_has_work(s) || qatomic_load_acquire(&s->sync.async_done)) {
            rp_event_read_and_process(s);
            return;
        }
        if (qatomic_load_acquire(&s->pending_tx.len) > 0 &&
            rp_flush_pending_tx(s) <= 0) {
            return;
        }
    }

    if (qemu_in_coroutine()) {
        qemu_co_sleep_ns(QEMU_CLOCK_REALTIME, 100000);
    } else {
        g_usleep(100);
    }
}

static int rp_wait_flush_pending_tx(RemotePort *s)
{
    while (true) {
        int ret;

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }

        qemu_mutex_lock(&s->write_mutex);
        ret = rp_flush_pending_tx_nb_locked(s);
        qemu_mutex_unlock(&s->write_mutex);
        if (ret == 0) {
            return 0;
        }
        if (ret < 0) {
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                rp_handle_disconnect(s, "Short write");
            }
            return -1;
        }
        rp_write_backoff(s);
    }
}

static ssize_t rp_write_common(RemotePort *s, const void *buf, size_t count,
                               bool nonblocking)
{
    ssize_t r;

    if (!count) {
        return 0;
    }

    while (true) {
        int flush_ret;
        bool defer_tx = nonblocking || rp_in_rx_process(s);

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }

        qemu_mutex_lock(&s->write_mutex);
        flush_ret = rp_flush_pending_tx_nb_locked(s);
        if (flush_ret < 0) {
            qemu_mutex_unlock(&s->write_mutex);
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                rp_handle_disconnect(s, "Short write");
            }
            return -1;
        }
        if (flush_ret > 0) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_append_locked(s, buf, count);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (defer_tx) {
                    rp_handle_pending_tx_overflow(s, cur_len, count);
                    return -1;
                }
                rp_write_backoff(s);
                continue;
            }
            if (defer_tx) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return count;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)count;
        }

        r = qemu_chr_fe_write(&s->chr, buf, count);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_append_locked(s, buf, count);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (defer_tx) {
                    rp_handle_pending_tx_overflow(s, cur_len, count);
                    return -1;
                }
                rp_write_backoff(s);
                continue;
            }
            if (defer_tx) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return count;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)count;
        }
        if (r > 0 && (size_t)r < count) {
            size_t cur_len = s->pending_tx.len;
            size_t rem = count - (size_t)r;
            bool ok = rp_pending_tx_append_locked(s, (const uint8_t *)buf + r,
                                                  rem);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                rp_handle_pending_tx_overflow(s, cur_len, rem);
                return -1;
            }
            if (defer_tx) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return count;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)count;
        }
        qemu_mutex_unlock(&s->write_mutex);
        break;
    }

    if (r <= 0) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Disconnected r=%zd buf=%p count=%zd",
                     s->prefix, r, buf, count);
        rp_handle_disconnect(s, "Bad write");
        return -1;
    }
    if (r != count) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Short write r=%zd expected=%zd",
                     s->prefix, r, count);
        rp_handle_disconnect(s, "Short write");
        return -1;
    }
    return r;
}

ssize_t rp_write(RemotePort *s, const void *buf, size_t count)
{
    return rp_write_common(s, buf, count, false);
}

static ssize_t rp_write_nonblocking(RemotePort *s, const void *buf,
                                    size_t count)
{
    return rp_write_common(s, buf, count, true);
}

ssize_t rp_writev(RemotePort *s, const struct iovec *iov, size_t niov)
{
    size_t total;
    ssize_t r;

    total = iov_size(iov, niov);
    if (!total) {
        return 0;
    }

    while (true) {
        int flush_ret;

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }

        qemu_mutex_lock(&s->write_mutex);
        flush_ret = rp_flush_pending_tx_nb_locked(s);
        if (flush_ret < 0) {
            qemu_mutex_unlock(&s->write_mutex);
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                rp_handle_disconnect(s, "Short write");
            }
            return -1;
        }
        if (flush_ret > 0) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_append_iov_locked(s, iov, niov, 0);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (rp_in_rx_process(s)) {
                    rp_handle_pending_tx_overflow(s, cur_len, total);
                    return -1;
                }
                rp_write_backoff(s);
                continue;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return total;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)total;
        }

        r = qemu_chr_fe_writev(&s->chr, iov, niov);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_append_iov_locked(s, iov, niov, 0);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (rp_in_rx_process(s)) {
                    rp_handle_pending_tx_overflow(s, cur_len, total);
                    return -1;
                }
                rp_write_backoff(s);
                continue;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return total;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)total;
        }
        if (r > 0 && (size_t)r < total) {
            size_t cur_len = s->pending_tx.len;
            size_t rem = total - (size_t)r;
            bool ok = rp_pending_tx_append_iov_locked(s, iov, niov, (size_t)r);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                rp_handle_pending_tx_overflow(s, cur_len, rem);
                return -1;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return total;
            }
            return rp_wait_flush_pending_tx(s) < 0 ? -1 : (ssize_t)total;
        }
        qemu_mutex_unlock(&s->write_mutex);
        break;
    }

    if (r <= 0) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Disconnected r=%zd niov=%zu total=%zu",
                     s->prefix, r, niov, total);
        rp_handle_disconnect(s, "Bad write");
        return -1;
    }
    if (r != (ssize_t)total) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Short write r=%zd expected=%zu",
                     s->prefix, r, total);
        rp_handle_disconnect(s, "Short write");
        return -1;
    }
    return r;
}

/*
 * Attempt a non-blocking write from the protocol thread to avoid deadlocking
 * the RX path when write_mutex is contended or the socket send buffer is full.
 * Returns > 0 on full write, 0 if writing would block, or -1 on error.
 */
static ssize_t rp_try_write(RemotePort *s, const void *buf, size_t count)
{
    ssize_t r;

    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return -1;
    }

    if (qemu_mutex_trylock(&s->write_mutex) != 0) {
        return 0;
    }

    if (qatomic_load_acquire(&s->pending_tx.len) > 0) {
        qemu_mutex_unlock(&s->write_mutex);
        return 0;
    }

    r = qemu_chr_fe_write(&s->chr, buf, count);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        qemu_mutex_unlock(&s->write_mutex);
        return 0;
    }
    if (r > 0 && (size_t)r < count) {
        size_t rem = count - (size_t)r;

        size_t cur_len = s->pending_tx.len;
        bool ok = rp_pending_tx_append_locked(s, (const uint8_t *)buf + r, rem);
        qemu_mutex_unlock(&s->write_mutex);
        if (!ok) {
            rp_handle_pending_tx_overflow(s, cur_len, rem);
            return -1;
        }
        smp_mb();
        event_notifier_set(&s->event_notifier);
        rp_wake_rx_waiter(s);
        return count;
    }
    qemu_mutex_unlock(&s->write_mutex);

    if (r <= 0) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Disconnected r=%zd buf=%p count=%zd",
                     s->prefix, r, buf, count);
        rp_handle_disconnect(s, "Bad write");
        return -1;
    }
    if (r != count) {
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return -1;
        }
        error_report("%s: Short write r=%zd expected=%zd",
                     s->prefix, r, count);
        rp_handle_disconnect(s, "Short write");
        return -1;
    }
    return r;
}

/* Response handling.  Caller must hold s->rsp_mutex.  */
RemotePortRespSlot *rp_dev_alloc_slot(RemotePort *s, uint32_t dev, uint32_t id)
{
    RemotePortDevState *ds;
    int i;

    if (dev >= ARRAY_SIZE(s->devs) || !qatomic_read(&s->devs[dev])) {
        return NULL;
    }

    ds = qatomic_load_acquire(&s->dev_state[dev]);
    if (!ds) {
        return NULL;
    }

    /* Find a free slot.  */
    for (i = 0; i < ARRAY_SIZE(ds->rsp_queue); i++) {
        if (ds->rsp_queue[i].used == false) {
            break;
        }
    }

    if (i == ARRAY_SIZE(ds->rsp_queue) || ds->rsp_queue[i].used == true) {
        error_report("Number of outstanding transactions exceeded! %d",
                      RP_MAX_OUTSTANDING_TRANSACTIONS);
        rp_handle_disconnect_locked(s, "Internal error");
        return NULL;
    }

    /* Got a slot, fill it in.  */
    rp_dpkt_alloc(&ds->rsp_queue[i].rsp,
                  sizeof(ds->rsp_queue[i].rsp.pkt->busaccess) + 1024);
    ds->rsp_queue[i].session_gen = s->rsp_session_gen;
    ds->rsp_queue[i].id = id;
    ds->rsp_queue[i].valid = false;
    ds->rsp_queue[i].used = true;
    return &ds->rsp_queue[i];
}

static void rp_flush_pending_peer_syncs_locked(RemotePort *s);

RemotePortRespSlot *rp_dev_timed_wait_slot(RemotePort *s,
                                           RemotePortRespSlot *slot,
                                           uint64_t session_gen,
                                           int timems)
{
    int64_t deadline_us = 0;
    QemuCond *prev_rx_wait = NULL;
    bool in_bql = bql_locked();

    if (!slot || s->rsp_session_gen != session_gen ||
        slot->session_gen != session_gen) {
        return NULL;
    }

    if (timems > 0) {
        deadline_us = g_get_monotonic_time() + (int64_t)timems * 1000;
    }

    if (in_bql) {
        prev_rx_wait = s->rx_wait_cond;
        qatomic_store_release(&s->rx_wait_cond, &slot->cond);
        smp_mb();
        if (++s->wait_depth == 1) {
            rp_flush_pending_peer_syncs_locked(s);
        }
    }
    while (!slot->valid && !qatomic_read(&s->finalizing) &&
           !qatomic_read(&s->peer_disconnected) &&
           s->rsp_session_gen == session_gen &&
           slot->session_gen == session_gen) {
        bool pending_tx_blocked = false;

        if (in_bql &&
            (rp_has_work(s) ||
             qatomic_load_acquire(&s->pending_tx.len) > 0 ||
             qatomic_load_acquire(&s->sync.async_done))) {
            rp_rsp_mutex_unlock(s);
            rp_event_read_and_process(s);
            rp_rsp_mutex_lock(s);
            if (s->rsp_session_gen != session_gen ||
                slot->session_gen != session_gen ||
                slot->valid || qatomic_read(&s->finalizing) ||
                qatomic_read(&s->peer_disconnected) ||
                rp_has_work(s) ||
                qatomic_load_acquire(&s->sync.async_done)) {
                continue;
            }
            if (qatomic_load_acquire(&s->pending_tx.len) > 0) {
                pending_tx_blocked = true;
            } else {
                continue;
            }
        }
        if (timems > 0) {
            int64_t rem_us = deadline_us - g_get_monotonic_time();
            int rem_ms;
            int wait_ms;

            if (rem_us <= 0) {
                break;
            }
            rem_ms = (int)MIN((rem_us + 999) / 1000, (int64_t)INT_MAX);
            wait_ms = pending_tx_blocked ? MIN(rem_ms, 1) : rem_ms;
            if (!qemu_cond_timedwait(&slot->cond, &s->rsp_mutex, wait_ms) &&
                !pending_tx_blocked) {
                /*
                 * TimeOut!
                 */
                break;
            }
        } else if (pending_tx_blocked) {
            qemu_cond_timedwait(&slot->cond, &s->rsp_mutex, 1);
        } else {
            qemu_cond_wait(&slot->cond, &s->rsp_mutex);
        }
    }
    if (in_bql) {
        s->wait_depth--;
        qatomic_store_release(&s->rx_wait_cond, prev_rx_wait);
    }
    if (s->rsp_session_gen != session_gen ||
        slot->session_gen != session_gen) {
        return NULL;
    }
    return slot;
}

RemotePortRespSlot *rp_dev_wait_slot(RemotePort *s, RemotePortRespSlot *slot,
                                     uint64_t session_gen)
{
    return rp_dev_timed_wait_slot(s, slot, session_gen, 0);
}

RemotePortDynPkt *rp_wait_resp(RemotePort *s)
{
    QemuCond *prev_rx_wait = NULL;
    bool in_bql = bql_locked();

    if (in_bql) {
        prev_rx_wait = s->rx_wait_cond;
        qatomic_store_release(&s->rx_wait_cond, &s->sync.cond);
        smp_mb();
        if (++s->wait_depth == 1) {
            rp_flush_pending_peer_syncs_locked(s);
        }
    }
    while (!rp_dpkt_is_valid(&s->rspqueue) && !s->sync.aborted &&
           !qatomic_read(&s->finalizing) &&
           !qatomic_read(&s->peer_disconnected)) {
        bool pending_tx_blocked = false;

        if (in_bql &&
            (rp_has_work(s) ||
             qatomic_load_acquire(&s->pending_tx.len) > 0 ||
             qatomic_load_acquire(&s->sync.async_done))) {
            rp_rsp_mutex_unlock(s);
            rp_event_read_and_process(s);
            rp_rsp_mutex_lock(s);
            if (rp_dpkt_is_valid(&s->rspqueue) || s->sync.aborted ||
                qatomic_read(&s->finalizing) ||
                qatomic_read(&s->peer_disconnected) ||
                rp_has_work(s) ||
                qatomic_load_acquire(&s->sync.async_done)) {
                continue;
            }
            if (qatomic_load_acquire(&s->pending_tx.len) > 0) {
                pending_tx_blocked = true;
            } else {
                continue;
            }
        }
        trace_rp_wait_resp(s->prefix);
        if (pending_tx_blocked) {
            qemu_cond_timedwait(&s->sync.cond, &s->rsp_mutex, 1);
        } else {
            qemu_cond_wait(&s->sync.cond, &s->rsp_mutex);
        }
    }
    s->sync.aborted = false;
    if (in_bql) {
        s->wait_depth--;
        qatomic_store_release(&s->rx_wait_cond, prev_rx_wait);
    }
    return &s->rspqueue;
}

static void rp_cmd_hello(RemotePort *s, struct rp_pkt *pkt)
{
    if (qatomic_read(&s->hello_received)) {
        return;
    }

    s->peer.version = pkt->hello.version;
    if (pkt->hello.version.major != RP_VERSION_MAJOR) {
        error_report("remote-port version missmatch remote=%d.%d local=%d.%d",
                      pkt->hello.version.major, pkt->hello.version.minor,
                      RP_VERSION_MAJOR, RP_VERSION_MINOR);
        rp_handle_disconnect(s, "Bad version");
        return;
    }

    if (pkt->hello.caps.len) {
        void *caps = (char *) pkt + pkt->hello.caps.offset;

        rp_process_caps(&s->peer, caps, pkt->hello.caps.len);
    }

    qemu_mutex_lock(&s->rsp_mutex);
    qatomic_store_release(&s->hello_received, true);
    qemu_cond_broadcast(&s->hello_cond);
    qemu_mutex_unlock(&s->rsp_mutex);
}

bool rp_wait_hello(RemotePort *s)
{
    bool ok;

    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return false;
    }

    if (qatomic_load_acquire(&s->hello_received)) {
        return true;
    }

    if (!qatomic_load_acquire(&s->reset_done) ||
        !qatomic_load_acquire(&s->thread_started)) {
        return false;
    }

    qemu_mutex_lock(&s->rsp_mutex);
    while (!s->hello_received && !qatomic_read(&s->finalizing) &&
           !qatomic_read(&s->peer_disconnected)) {
        qemu_cond_wait(&s->hello_cond, &s->rsp_mutex);
    }
    ok = s->hello_received && !qatomic_read(&s->finalizing) &&
         !qatomic_read(&s->peer_disconnected);
    qemu_mutex_unlock(&s->rsp_mutex);
    return ok;
}

static void rp_peer_sync_timer_cb(void *opaque)
{
    RemotePortPendingSync *req = opaque;
    RemotePort *s = req->rp;

    QTAILQ_REMOVE(&s->pending_peer_syncs, req, next);
    timer_free(req->timer);

    if (!qatomic_read(&s->finalizing) && !qatomic_read(&s->peer_disconnected)) {
        struct rp_pkt_sync rsp;
        int64_t clk = rp_normalized_vmclk(s);
        size_t enclen = rp_encode_sync_resp(req->id, req->dev, &rsp, clk);

        assert(enclen == sizeof(rsp));
        rp_write_nonblocking(s, &rsp, enclen);
    }

    assert(qatomic_load_acquire(&s->pending_peer_sync_count) > 0);
    qatomic_fetch_dec(&s->pending_peer_sync_count);

    g_free(req);
}

static void rp_cancel_pending_peer_syncs(RemotePort *s)
{
    RemotePortPendingSync *req, *tmp;
    unsigned int removed = 0;

    QTAILQ_FOREACH_SAFE(req, &s->pending_peer_syncs, next, tmp) {
        QTAILQ_REMOVE(&s->pending_peer_syncs, req, next);
        timer_free(req->timer);
        g_free(req);
        removed++;
    }
    if (removed) {
        assert(qatomic_load_acquire(&s->pending_peer_sync_count) >= removed);
        qatomic_fetch_sub(&s->pending_peer_sync_count, removed);
    }
}

/* Caller must hold s->rsp_mutex and BQL.  */
static void rp_flush_pending_peer_syncs_locked(RemotePort *s)
{
    QTAILQ_HEAD(, RemotePortPendingSync) flushed =
        QTAILQ_HEAD_INITIALIZER(flushed);
    RemotePortPendingSync *req, *tmp;
    unsigned int count = 0;

    if (QTAILQ_EMPTY(&s->pending_peer_syncs)) {
        return;
    }

    QTAILQ_FOREACH_SAFE(req, &s->pending_peer_syncs, next, tmp) {
        QTAILQ_REMOVE(&s->pending_peer_syncs, req, next);
        timer_free(req->timer);
        req->timer = NULL;
        QTAILQ_INSERT_TAIL(&flushed, req, next);
        count++;
    }

    rp_rsp_mutex_unlock(s);
    QTAILQ_FOREACH_SAFE(req, &flushed, next, tmp) {
        QTAILQ_REMOVE(&flushed, req, next);
        if (!qatomic_read(&s->finalizing) &&
            !qatomic_read(&s->peer_disconnected)) {
            struct rp_pkt_sync rsp;
            int64_t clk = rp_normalized_vmclk(s);
            size_t enclen = rp_encode_sync_resp(req->id, req->dev, &rsp, clk);

            assert(enclen == sizeof(rsp));
            rp_write_nonblocking(s, &rsp, enclen);
        }
        g_free(req);
    }
    rp_rsp_mutex_lock(s);
    assert(qatomic_load_acquire(&s->pending_peer_sync_count) >= count);
    qatomic_fetch_sub(&s->pending_peer_sync_count, count);
}

static void rp_cmd_sync(RemotePort *s, struct rp_pkt *pkt)
{
    struct rp_pkt_sync rsp;
    int64_t clk = rp_normalized_vmclk(s);
    int64_t base_clk = MAX(clk, 0);
    size_t enclen;

    assert(!(pkt->hdr.flags & RP_PKT_FLAGS_response));

    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return;
    }

    if (use_icount && !qatomic_read(&s->wait_depth) &&
        !qatomic_load_acquire(&s->doing_sync) &&
        (pkt->sync.timestamp > (uint64_t)base_clk ||
         !QTAILQ_EMPTY(&s->pending_peer_syncs))) {
        unsigned int pending = qatomic_load_acquire(&s->pending_peer_sync_count);

        if (pending >= RP_MAX_PENDING_PEER_SYNCS) {
            RemotePortPendingSync *oldest = QTAILQ_FIRST(&s->pending_peer_syncs);

            if (oldest) {
                QTAILQ_REMOVE(&s->pending_peer_syncs, oldest, next);
                timer_free(oldest->timer);
                assert(qatomic_load_acquire(&s->pending_peer_sync_count) > 0);
                qatomic_fetch_dec(&s->pending_peer_sync_count);

                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: Too many pending peer syncs (%u >= %u), "
                              "replying immediately to oldest queued id=%u\n",
                              s->prefix, pending, RP_MAX_PENDING_PEER_SYNCS,
                              oldest->id);

                enclen = rp_encode_sync_resp(oldest->id, oldest->dev,
                                             &rsp, clk);
                assert(enclen == sizeof(rsp));
                rp_write(s, &rsp, enclen);
                g_free(oldest);

                if (qatomic_read(&s->finalizing) ||
                    qatomic_read(&s->peer_disconnected)) {
                    return;
                }
            } else {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: Too many pending peer syncs (%u >= %u), "
                              "replying immediately to id=%u\n",
                              s->prefix, pending, RP_MAX_PENDING_PEER_SYNCS,
                              pkt->hdr.id);
                enclen = rp_encode_sync_resp(pkt->hdr.id, pkt->hdr.dev,
                                             &rsp, clk);
                assert(enclen == sizeof(rsp));
                rp_write(s, &rsp, enclen);
                return;
            }
        }
        {
            RemotePortPendingSync *req = g_new0(RemotePortPendingSync, 1);
            RemotePortPendingSync *last = QTAILQ_LAST(&s->pending_peer_syncs);
            int64_t target_ns;

            if (pkt->sync.timestamp <=
                (uint64_t)(INT64_MAX - s->peer.clk_base)) {
                target_ns = s->peer.clk_base + (int64_t)pkt->sync.timestamp;
            } else {
                target_ns = INT64_MAX;
            }
            if (last && target_ns < last->target_ns) {
                target_ns = last->target_ns;
            }

            req->rp = s;
            req->id = pkt->hdr.id;
            req->dev = pkt->hdr.dev;
            req->target_ns = target_ns;
            req->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                      rp_peer_sync_timer_cb, req);
            QTAILQ_INSERT_TAIL(&s->pending_peer_syncs, req, next);
            qatomic_fetch_inc(&s->pending_peer_sync_count);
            timer_mod_ns(req->timer, target_ns);
            return;
        }
    }

    enclen = rp_encode_sync_resp(pkt->hdr.id, pkt->hdr.dev, &rsp, clk);
    assert(enclen == sizeof(rsp));
    rp_write(s, &rsp, enclen);
}

static void rp_say_hello(RemotePort *s)
{
    uint32_t caps[] = {
        CAP_BUSACCESS_EXT_BASE,
        CAP_BUSACCESS_EXT_BYTE_EN,
        CAP_WIRE_POSTED_UPDATES,
    };
    uint32_t caps_out[ARRAY_SIZE(caps)];
    struct rp_pkt_hello pkt = {0};
    struct iovec iov[2];
    size_t len;

    len = rp_encode_hello_caps(rp_new_id(s), 0, &pkt, RP_VERSION_MAJOR,
                               RP_VERSION_MINOR,
                               caps, caps_out, ARRAY_SIZE(caps));
    iov[0].iov_base = &pkt;
    iov[0].iov_len = len;
    iov[1].iov_base = caps_out;
    iov[1].iov_len = sizeof(caps_out);
    rp_writev(s, iov, ARRAY_SIZE(iov));
}

static const uint8_t rp_zero_buf[64 * 1024];

void rp_write_hdr_and_zeros(RemotePort *s, const void *hdr,
                                   size_t hdr_len, size_t zero_len)
{
    struct iovec iov[16];
    size_t rem = zero_len;
    size_t expected = hdr_len + zero_len;
    size_t written = 0;
    ssize_t r;

    if (zero_len <= sizeof(rp_zero_buf)) {
        iov[0].iov_base = (void *)hdr;
        iov[0].iov_len = hdr_len;
        iov[1].iov_base = (void *)rp_zero_buf;
        iov[1].iov_len = zero_len;
        rp_writev(s, iov, 2);
        return;
    }

    while (true) {
        unsigned int niov = 0;
        size_t batch_len = 0;

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            return;
        }

        int flush_ret;

        qemu_mutex_lock(&s->write_mutex);
        flush_ret = rp_flush_pending_tx_nb_locked(s);
        if (flush_ret < 0) {
            qemu_mutex_unlock(&s->write_mutex);
            if (!qatomic_read(&s->finalizing) &&
                !qatomic_read(&s->peer_disconnected)) {
                rp_handle_disconnect(s, "Short write");
            }
            return;
        }
        if (flush_ret > 0) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_reserve_locked(s, hdr_len + zero_len) &&
                      rp_pending_tx_append_locked(s, hdr, hdr_len) &&
                      rp_pending_tx_append_zeros_locked(s, zero_len);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (rp_in_rx_process(s)) {
                    rp_handle_pending_tx_overflow(s, cur_len,
                                                  hdr_len + zero_len);
                    return;
                }
                rp_write_backoff(s);
                continue;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return;
            }
            rp_wait_flush_pending_tx(s);
            return;
        }

        iov[niov].iov_base = (void *)hdr;
        iov[niov].iov_len = hdr_len;
        batch_len += hdr_len;
        niov++;
        while (niov < ARRAY_SIZE(iov) && rem > 0) {
            size_t chunk = MIN(rem, sizeof(rp_zero_buf));

            iov[niov].iov_base = (void *)rp_zero_buf;
            iov[niov].iov_len = chunk;
            batch_len += chunk;
            rem -= chunk;
            niov++;
        }

        r = qemu_chr_fe_writev(&s->chr, iov, niov);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            size_t cur_len = s->pending_tx.len;
            bool ok = rp_pending_tx_reserve_locked(s, hdr_len + zero_len) &&
                      rp_pending_tx_append_locked(s, hdr, hdr_len) &&
                      rp_pending_tx_append_zeros_locked(s, zero_len);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                if (rp_in_rx_process(s)) {
                    rp_handle_pending_tx_overflow(s, cur_len,
                                                  hdr_len + zero_len);
                    return;
                }
                rem = zero_len;
                rp_write_backoff(s);
                continue;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return;
            }
            rp_wait_flush_pending_tx(s);
            return;
        }
        if (r > 0 && (size_t)r < batch_len) {
            size_t cur_len = s->pending_tx.len;
            size_t extra = (batch_len - (size_t)r) + rem;
            bool ok = rp_pending_tx_reserve_locked(s, extra) &&
                      rp_pending_tx_append_iov_locked(s, iov, niov, (size_t)r) &&
                      rp_pending_tx_append_zeros_locked(s, rem);
            qemu_mutex_unlock(&s->write_mutex);
            if (!ok) {
                rp_handle_pending_tx_overflow(s, cur_len, extra);
                return;
            }
            if (rp_in_rx_process(s)) {
                smp_mb();
                event_notifier_set(&s->event_notifier);
                rp_wake_rx_waiter(s);
                return;
            }
            rp_wait_flush_pending_tx(s);
            return;
        }
        if (r <= 0 || (size_t)r != batch_len) {
            qemu_mutex_unlock(&s->write_mutex);
            goto err_out;
        }
        written += (size_t)r;

        while (rem > 0) {
            niov = 0;
            batch_len = 0;
            while (niov < ARRAY_SIZE(iov) && rem > 0) {
                size_t chunk = MIN(rem, sizeof(rp_zero_buf));

                iov[niov].iov_base = (void *)rp_zero_buf;
                iov[niov].iov_len = chunk;
                batch_len += chunk;
                rem -= chunk;
                niov++;
            }
            r = qemu_chr_fe_writev(&s->chr, iov, niov);
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                size_t cur_len = s->pending_tx.len;
                size_t extra = batch_len + rem;
                bool ok = rp_pending_tx_append_zeros_locked(s, extra);
                qemu_mutex_unlock(&s->write_mutex);
                if (!ok) {
                    rp_handle_pending_tx_overflow(s, cur_len, extra);
                    return;
                }
                if (rp_in_rx_process(s)) {
                    smp_mb();
                    event_notifier_set(&s->event_notifier);
                    rp_wake_rx_waiter(s);
                    return;
                }
                rp_wait_flush_pending_tx(s);
                return;
            }
            if (r > 0 && (size_t)r < batch_len) {
                size_t cur_len = s->pending_tx.len;
                size_t extra = (batch_len - (size_t)r) + rem;
                bool ok = rp_pending_tx_append_zeros_locked(s, extra);
                qemu_mutex_unlock(&s->write_mutex);
                if (!ok) {
                    rp_handle_pending_tx_overflow(s, cur_len, extra);
                    return;
                }
                if (rp_in_rx_process(s)) {
                    smp_mb();
                    event_notifier_set(&s->event_notifier);
                    rp_wake_rx_waiter(s);
                    return;
                }
                rp_wait_flush_pending_tx(s);
                return;
            }
            if (r <= 0 || (size_t)r != batch_len) {
                qemu_mutex_unlock(&s->write_mutex);
                goto err_out;
            }
            written += (size_t)r;
        }

        qemu_mutex_unlock(&s->write_mutex);
        return;
    }

err_out:
    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return;
    }
    if (r <= 0) {
        error_report("%s: Disconnected r=%zd written=%zu expected=%zu",
                     s->prefix, r, written, expected);
        rp_handle_disconnect(s, "Bad write");
    } else {
        error_report("%s: Short write written=%zu expected=%zu",
                     s->prefix, written, expected);
        rp_handle_disconnect(s, "Short write");
    }
}

static void rp_send_error_resp(RemotePort *s, struct rp_pkt *pkt)
{
    if (pkt->hdr.flags & (RP_PKT_FLAGS_response | RP_PKT_FLAGS_posted)) {
        return;
    }

    switch (pkt->hdr.cmd) {
    case RP_CMD_read:
    case RP_CMD_write: {
        struct rp_encode_busaccess_in in;
        struct rp_pkt_busaccess_ext_base rsp = {0};
        size_t data_len = 0;
        size_t enclen;

        rp_encode_busaccess_in_rsp_init(&in, pkt);
        in.clk = pkt->busaccess.timestamp;
        in.attr |= pkt->busaccess.attributes & RP_BUS_ATTR_EXT_BASE;
        in.attr |= RP_RESP_ADDR_ERROR << RP_BUS_RESP_SHIFT;
        if (pkt->hdr.cmd == RP_CMD_read) {
            size_t max_data = RP_MAX_PKT_LEN -
                              sizeof(struct rp_pkt_busaccess_ext_base);
            if (pkt->busaccess.len <= max_data) {
                data_len = pkt->busaccess.len;
            } else {
                in.size = 0;
            }
        }
        enclen = rp_encode_busaccess(&s->peer, &rsp, &in);
        if (data_len) {
            rp_write_hdr_and_zeros(s, &rsp, enclen - data_len, data_len);
        } else {
            rp_write(s, &rsp, enclen);
        }
        break;
    }
    case RP_CMD_interrupt:
        if (s->peer.caps.wire_posted_updates) {
            struct rp_pkt_interrupt rsp;
            size_t enclen;

            enclen = rp_encode_interrupt_f(pkt->hdr.id, pkt->hdr.dev, &rsp,
                                           pkt->interrupt.timestamp,
                                           pkt->interrupt.line,
                                           pkt->interrupt.vector,
                                           pkt->interrupt.val,
                                           pkt->hdr.flags |
                                           RP_PKT_FLAGS_response);
            rp_write(s, &rsp, enclen);
        }
        break;
    default:
        break;
    }
}

static void rp_say_sync(RemotePort *s, uint32_t id, int64_t clk,
                        bool nonblocking)
{
    struct rp_pkt_sync pkt;
    size_t len;

    len = rp_encode_sync(id, 0, &pkt, clk);
    if (nonblocking) {
        rp_write_nonblocking(s, (void *) &pkt, len);
    } else {
        rp_write(s, (void *) &pkt, len);
    }
}

static void rp_complete_async_sync(RemotePort *s)
{
    int64_t now;

    if (!qatomic_load_acquire(&s->sync.async_done)) {
        return;
    }

    qemu_mutex_lock(&s->rsp_mutex);
    if (!qatomic_load_acquire(&s->sync.async_done)) {
        qemu_mutex_unlock(&s->rsp_mutex);
        return;
    }
    qatomic_store_release(&s->sync.async_done, false);
    qemu_mutex_unlock(&s->rsp_mutex);

    qatomic_store_release(&s->doing_sync, false);
    rp_sync_barrier_resume(s);
    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected)) {
        return;
    }

    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    qatomic_set(&s->sync.last_sync_ns, now);
    rp_arm_sync_timer(s, now);
}

static void sync_timer_hit(void *opaque)
{
    RemotePort *s = REMOTE_PORT(opaque);
    int64_t now;
    int64_t last_sync;
    int64_t clk;
    bool async_sync;
    RemotePortDynPkt *rsp;

    if (qatomic_read(&s->finalizing) || qatomic_read(&s->peer_disconnected) ||
        !s->do_sync || !s->sync.quantum) {
        return;
    }

    if (qatomic_load_acquire(&s->doing_sync)) {
        return;
    }

    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    if (!qatomic_load_acquire(&s->hello_received)) {
        qatomic_set(&s->sync.last_sync_ns, now);
        rp_arm_sync_timer(s, now);
        return;
    }

    last_sync = qatomic_read(&s->sync.last_sync_ns);
    if (now >= last_sync && (uint64_t)(now - last_sync) < s->sync.quantum) {
        rp_arm_sync_timer(s, last_sync);
        return;
    }

    clk = rp_normalized_vmclk(s);

    /* Sync.  */
    uint32_t id = rp_new_id(s);
    async_sync = !qtest_enabled();

    qatomic_store_release(&s->doing_sync, true);
    qemu_mutex_lock(&s->rsp_mutex);
    s->sync.in_flight = true;
    s->sync.async_in_flight = async_sync;
    qatomic_store_release(&s->sync.async_done, false);
    s->sync.aborted = false;
    s->sync.id = id;
    if (async_sync && use_icount && bql_locked()) {
        rp_flush_pending_peer_syncs_locked(s);
    }
    qemu_mutex_unlock(&s->rsp_mutex);

    /* Send the sync without holding rsp_mutex to avoid socket deadlock.  */
    rp_say_sync(s, id, clk, async_sync);

    if (async_sync) {
        /*
         * Pause vCPUs and freeze QEMU_CLOCK_VIRTUAL without blocking the main
         * event loop (QMP, GDB, serial, aio) while the peer simulates the
         * quantum in both icount and non-icount modes. rp_complete_async_sync()
         * resumes vCPUs/clock and re-arms the timer once the response arrives.
         */
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected)) {
            qemu_mutex_lock(&s->rsp_mutex);
            s->sync.in_flight = false;
            s->sync.async_in_flight = false;
            qatomic_store_release(&s->sync.async_done, false);
            s->sync.aborted = false;
            qemu_mutex_unlock(&s->rsp_mutex);
            qatomic_store_release(&s->doing_sync, false);
            rp_sync_barrier_resume(s);
        } else {
            bool need_pause;

            qemu_mutex_lock(&s->rsp_mutex);
            need_pause = s->sync.async_in_flight &&
                         !qatomic_load_acquire(&s->sync.async_done) &&
                         !qatomic_read(&s->finalizing) &&
                         !qatomic_read(&s->peer_disconnected);
            qemu_mutex_unlock(&s->rsp_mutex);
            if (need_pause) {
                rp_sync_barrier_pause_begin(s);
            }
        }
        return;
    }

    qemu_mutex_lock(&s->rsp_mutex);
    rsp = rp_wait_resp(s);
    s->sync.in_flight = false;
    if (rp_dpkt_is_valid(rsp)) {
        rp_dpkt_invalidate(rsp);
    }
    qemu_mutex_unlock(&s->rsp_mutex);
    qatomic_store_release(&s->doing_sync, false);

    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    qatomic_set(&s->sync.last_sync_ns, now);
    rp_arm_sync_timer(s, now);
}

void rp_process(RemotePort *s)
{
    while (true) {
        RemotePortDynPkt local_dpkt;
        struct rp_pkt *pkt;
        unsigned int rpos;
        uint64_t session_gen;
        bool actioned = false;
        RemotePortDevice *dev;
        RemotePortDeviceClass *rpdc;

        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected) ||
            !rp_has_work(s)) {
            break;
        }

        qemu_mutex_lock(&s->rx_queue.consume_mutex);
        if (qatomic_read(&s->finalizing) ||
            qatomic_read(&s->peer_disconnected) ||
            !rp_has_work(s)) {
            qemu_mutex_unlock(&s->rx_queue.consume_mutex);
            break;
        }
        rpos = qatomic_read(&s->rx_queue.rpos);
        session_gen = s->rx_queue.session_gen;

        /*
         * Detach the packet buffer from the ring slot before dropping
         * consume_mutex so a re-entrant rp_disconnect_bh() or rapid reconnect
         * inside a nested aio_poll() cannot shrink, free, or overwrite pkt
         * while this callback is still reading it.
         */
        local_dpkt = s->rx_queue.pkt[rpos];
        s->rx_queue.pkt[rpos].pkt = NULL;
        s->rx_queue.pkt[rpos].size = 0;
        pkt = local_dpkt.pkt;
        trace_rp_process(s->prefix, rpos, qatomic_read(&s->rx_queue.wpos),
                         pkt->hdr.cmd, pkt->hdr.dev);

        /*
         * To handle recursiveness, we need to advance the index
         * before processing the packet.
         */
        qatomic_store_release(&s->rx_queue.rpos,
                              (rpos + 1) & (RX_QUEUE_SIZE - 1));
        qemu_mutex_unlock(&s->rx_queue.consume_mutex);

        qatomic_fetch_inc(&s->rx_queue.process_depth);
        if (pkt->hdr.dev >= ARRAY_SIZE(s->devs)) {
            rp_send_error_resp(s, pkt);
        } else {
            if (pkt->hdr.cmd <= RP_CMD_max) {
                dev = qatomic_load_acquire(&s->devs[pkt->hdr.dev]);
                if (dev) {
                    rpdc = REMOTE_PORT_DEVICE_GET_CLASS(dev);
                    if (rpdc->ops[pkt->hdr.cmd]) {
                        rpdc->ops[pkt->hdr.cmd](dev, pkt);
                        actioned = true;
                    }
                }
            }

            switch (pkt->hdr.cmd) {
            case RP_CMD_sync:
                rp_cmd_sync(s, pkt);
                break;
            default:
                if (!actioned) {
                    qemu_log_mask(LOG_GUEST_ERROR,
                                  "%s: Unhandled packet cmd=%u dev=%u id=%u\n",
                                  s->prefix, pkt->hdr.cmd, pkt->hdr.dev,
                                  pkt->hdr.id);
                    rp_send_error_resp(s, pkt);
                }
                break;
            }
        }
        qatomic_fetch_dec(&s->rx_queue.process_depth);

        qemu_mutex_lock(&s->rx_queue.consume_mutex);
        if (s->rx_queue.session_gen == session_gen) {
            rp_rx_pool_put_or_shrink(s, &local_dpkt);
            s->rx_queue.pkt[rpos] = local_dpkt;
            qatomic_store_release(&s->rx_queue.inuse[rpos], false);
            assert(qatomic_read(&s->rx_queue.in_flight) > 0);
            qatomic_fetch_dec(&s->rx_queue.in_flight);
            smp_mb();
            if (unlikely(qatomic_load_acquire(&s->rx_queue.producer_waiting))) {
                qemu_mutex_lock(&s->rx_queue.space_mutex);
                qemu_cond_signal(&s->rx_queue.space_cond);
                qemu_mutex_unlock(&s->rx_queue.space_mutex);
            }
            qemu_mutex_unlock(&s->rx_queue.consume_mutex);
        } else {
            /*
             * Session was disconnected or reconnected re-entrantly; free our
             * detached buffer without touching the ring slot.
             */
            qemu_mutex_unlock(&s->rx_queue.consume_mutex);
            rp_dpkt_free(&local_dpkt);
            break;
        }
    }
}

static void rp_event_read_and_process(RemotePort *s)
{
    event_notifier_test_and_clear(&s->event_notifier);

    rp_complete_async_sync(s);
    rp_flush_pending_tx(s);
    rp_process(s);
    if (rp_flush_pending_tx(s) > 0) {
        if (s->pending_tx.timer && !qatomic_read(&s->finalizing) &&
            !qatomic_read(&s->peer_disconnected)) {
            timer_mod(s->pending_tx.timer,
                      qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 1);
        }
    } else if (s->pending_tx.timer) {
        timer_del(s->pending_tx.timer);
    }
}

static void rp_pending_tx_timer_cb(void *opaque)
{
    RemotePort *s = opaque;

    rp_event_read_and_process(s);
}

static void rp_event_read_cb(EventNotifier *n)
{
    RemotePort *s = container_of(n, RemotePort, event_notifier);

    rp_event_read_and_process(s);
}

static void rp_event_notify(RemotePort *s)
{
    event_notifier_set(&s->event_notifier);
}

/* Handover a pkt to CPU or IO-thread context (SPSC lock-free fast path).  */
static void rp_pt_handover_pkt(RemotePort *s, RemotePortDynPkt *dpkt)
{
    unsigned int cur_wpos = qatomic_read(&s->rx_queue.wpos);
    unsigned int next_wpos = (cur_wpos + 1) & (RX_QUEUE_SIZE - 1);

    while ((next_wpos == qatomic_load_acquire(&s->rx_queue.rpos) ||
            qatomic_load_acquire(&s->rx_queue.inuse[next_wpos])) &&
           !qatomic_read(&s->finalizing) &&
           !qatomic_read(&s->peer_disconnected)) {
        trace_rp_pt_rx_queue_full(s->prefix,
                                  qatomic_read(&s->rx_queue.rpos),
                                  cur_wpos);
        rp_event_notify(s);
        rp_wake_rx_waiter(s);

        qemu_mutex_lock(&s->rx_queue.space_mutex);
        qatomic_store_release(&s->rx_queue.producer_waiting, true);
        smp_mb();
        if ((next_wpos == qatomic_load_acquire(&s->rx_queue.rpos) ||
             qatomic_load_acquire(&s->rx_queue.inuse[next_wpos])) &&
            !qatomic_read(&s->finalizing) &&
            !qatomic_read(&s->peer_disconnected)) {
            qemu_cond_wait(&s->rx_queue.space_cond, &s->rx_queue.space_mutex);
        }
        qatomic_store_release(&s->rx_queue.producer_waiting, false);
        qemu_mutex_unlock(&s->rx_queue.space_mutex);
    }

    if (!qatomic_read(&s->finalizing) && !qatomic_read(&s->peer_disconnected)) {
        qatomic_fetch_inc(&s->rx_queue.in_flight);
        qatomic_store_release(&s->rx_queue.wpos, next_wpos);
        /*
         * Ensure rx_queue index update is visible to consumer
         * before signaling event, to prevent lost wakeup.
         */
        smp_mb();
        rp_event_notify(s);
        rp_wake_rx_waiter(s);
    } else {
        qatomic_store_release(&s->rx_queue.inuse[cur_wpos], false);
    }
}

static bool rp_pt_cmd_sync(RemotePort *s, struct rp_pkt *pkt)
{
    size_t enclen;
    int64_t clk;
    struct rp_pkt rsp;
    bool busy;

    assert(!(pkt->hdr.flags & RP_PKT_FLAGS_response));

    /*
     * Preserve strict wire-order semantics: if earlier packets are still
     * queued or executing in rp_process(), defer this SYNC to rx_queue so
     * its response cannot overtake prior DMA/interrupt processing.
     */
    busy = rp_has_work(s) ||
           qatomic_load_acquire(&s->rx_queue.in_flight) > 0 ||
           qatomic_load_acquire(&s->pending_peer_sync_count) > 0;
    if (busy) {
        return false;
    }

    clk = rp_normalized_vmclk(s);
    if (use_icount) {
        int64_t base_clk = MAX(clk, 0);

        if (pkt->sync.timestamp > (uint64_t)base_clk &&
            pkt->sync.timestamp - (uint64_t)base_clk >= s->sync.quantum) {
            /* We need IO or CPU thread sync.  */
            return false;
        }
    }

    enclen = rp_encode_sync_resp(pkt->hdr.id, pkt->hdr.dev, &rsp.sync, clk);
    assert(enclen == sizeof rsp.sync);
    if (rp_try_write(s, (void *) &rsp, enclen) == 0) {
        return false;
    }
    return true;
}

static bool rp_pt_process_pkt(RemotePort *s, RemotePortDynPkt *dpkt)
{
    struct rp_pkt *pkt = dpkt->pkt;

    trace_rp_pt_process_pkt(s->prefix, pkt->hdr.cmd, pkt->hdr.id, pkt->hdr.dev,
                            pkt->hdr.flags & RP_PKT_FLAGS_response);

    if (!qatomic_load_acquire(&s->hello_received) &&
        (pkt->hdr.cmd != RP_CMD_hello ||
         (pkt->hdr.flags & RP_PKT_FLAGS_response))) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Ignoring packet cmd=%u dev=%u id=%u before HELLO\n",
                      s->prefix, pkt->hdr.cmd, pkt->hdr.dev, pkt->hdr.id);
        return true;
    }

    if (pkt->hdr.dev >= ARRAY_SIZE(s->devs)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Packet dev=%u out of range (max=%zu) cmd=%u id=%u\n",
                      s->prefix, pkt->hdr.dev, ARRAY_SIZE(s->devs),
                      pkt->hdr.cmd, pkt->hdr.id);
        if (pkt->hdr.flags & (RP_PKT_FLAGS_response | RP_PKT_FLAGS_posted)) {
            return true;
        }
        /* Hand off error response to rp_process() to avoid blocking RX thread. */
        rp_pt_handover_pkt(s, dpkt);
        return false;
    }

    if (pkt->hdr.flags & RP_PKT_FLAGS_response) {
        uint32_t dev = pkt->hdr.dev;
        uint32_t id = pkt->hdr.id;
        RemotePortDevState *ds;
        int i = RP_MAX_OUTSTANDING_TRANSACTIONS;

        if (pkt->hdr.flags & RP_PKT_FLAGS_posted) {
            return true;
        }

        qemu_mutex_lock(&s->rsp_mutex);

        ds = qatomic_load_acquire(&s->dev_state[dev]);
        if (ds && qatomic_load_acquire(&s->devs[dev])) {
            for (i = 0; i < ARRAY_SIZE(ds->rsp_queue); i++) {
                if (ds->rsp_queue[i].used && ds->rsp_queue[i].id == id) {
                    break;
                }
            }
        }

        if (ds && i < ARRAY_SIZE(ds->rsp_queue)) {
            if (ds->rsp_queue[i].valid) {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: Duplicate response dev=%u id=%u\n",
                              s->prefix, dev, id);
            } else {
                rp_dpkt_swap(&ds->rsp_queue[i].rsp, dpkt);
                ds->rsp_queue[i].valid = true;
                qemu_cond_signal(&ds->rsp_queue[i].cond);
            }
        } else if (pkt->hdr.cmd == RP_CMD_sync) {
            if (!s->sync.in_flight || id != s->sync.id ||
                rp_dpkt_is_valid(&s->rspqueue)) {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "%s: Unexpected sync response id=%u\n",
                              s->prefix, id);
            } else if (s->sync.async_in_flight) {
                s->sync.in_flight = false;
                s->sync.async_in_flight = false;
                qatomic_store_release(&s->sync.async_done, true);
                qemu_mutex_unlock(&s->rsp_mutex);
                smp_mb();
                rp_event_notify(s);
                rp_wake_rx_waiter(s);
                return true;
            } else {
                rp_dpkt_swap(&s->rspqueue, dpkt);
                qemu_cond_signal(&s->sync.cond);
            }
        } else {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: Unexpected response cmd=%u dev=%u id=%u\n",
                          s->prefix, pkt->hdr.cmd, dev, id);
        }

        qemu_mutex_unlock(&s->rsp_mutex);
        return true;
    }

    switch (pkt->hdr.cmd) {
    case RP_CMD_hello:
        rp_cmd_hello(s, pkt);
        return true;
    case RP_CMD_sync:
        if (rp_pt_cmd_sync(s, pkt)) {
            return true;
        }
        /* Fall-through.  */
    case RP_CMD_read:
    case RP_CMD_write:
    case RP_CMD_interrupt:
        rp_pt_handover_pkt(s, dpkt);
        break;
    default:
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Unsupported packet cmd=%u dev=%u id=%u\n",
                      s->prefix, pkt->hdr.cmd, pkt->hdr.dev, pkt->hdr.id);
        return true;
    }
    return false;
}

static bool rp_cmd_requires_payload(uint32_t cmd)
{
    switch (cmd) {
    case RP_CMD_hello:
    case RP_CMD_read:
    case RP_CMD_write:
    case RP_CMD_interrupt:
    case RP_CMD_sync:
        return true;
    default:
        return false;
    }
}

static void rp_pt_abort_malformed_resp(RemotePort *s, struct rp_pkt *pkt)
{
    uint32_t dev = pkt->hdr.dev;
    uint32_t id = pkt->hdr.id;
    int i;

    if (!(pkt->hdr.flags & RP_PKT_FLAGS_response) ||
        (pkt->hdr.flags & RP_PKT_FLAGS_posted)) {
        return;
    }

    qemu_mutex_lock(&s->rsp_mutex);
    if (dev < REMOTE_PORT_MAX_DEVS) {
        RemotePortDevState *ds = qatomic_load_acquire(&s->dev_state[dev]);

        if (ds) {
            for (i = 0; i < ARRAY_SIZE(ds->rsp_queue); i++) {
                if (ds->rsp_queue[i].used &&
                    ds->rsp_queue[i].id == id &&
                    !ds->rsp_queue[i].valid) {
                    if (rp_dpkt_is_valid(&ds->rsp_queue[i].rsp)) {
                        rp_dpkt_invalidate(&ds->rsp_queue[i].rsp);
                    }
                    ds->rsp_queue[i].valid = true;
                    qemu_cond_signal(&ds->rsp_queue[i].cond);
                    qemu_mutex_unlock(&s->rsp_mutex);
                    return;
                }
            }
        }
    }
    if (pkt->hdr.cmd == RP_CMD_sync && s->sync.in_flight &&
        id == s->sync.id) {
        if (s->sync.async_in_flight) {
            s->sync.in_flight = false;
            s->sync.async_in_flight = false;
            qatomic_store_release(&s->sync.async_done, true);
            qemu_mutex_unlock(&s->rsp_mutex);
            smp_mb();
            rp_event_notify(s);
            rp_wake_rx_waiter(s);
            return;
        }
        s->sync.aborted = true;
        qemu_cond_signal(&s->sync.cond);
    }
    qemu_mutex_unlock(&s->rsp_mutex);
}

static int rp_read_pkt(RemotePort *s, RemotePortDynPkt *dpkt, bool *valid)
{
    struct rp_pkt hdr_pkt;
    struct rp_pkt *pkt;
    size_t need;
    int used;
    int r;

    *valid = true;
    r = rp_recv(s, &hdr_pkt.hdr, sizeof(hdr_pkt.hdr));
    if (r <= 0) {
        return r;
    }
    used = rp_decode_hdr(&hdr_pkt);
    assert(used == sizeof(hdr_pkt.hdr));

    if (hdr_pkt.hdr.len > RP_MAX_PKT_LEN) {
        error_report("%s: Packet length %" PRIu32 " exceeds max %u",
                     s->prefix, hdr_pkt.hdr.len, RP_MAX_PKT_LEN);
        rp_handle_disconnect(s, "Packet length too large");
        return -1;
    }

    need = sizeof(hdr_pkt.hdr) + (size_t)hdr_pkt.hdr.len;
    if (need > RP_DPKT_SHRINK_THRESHOLD) {
        if (dpkt->size < need) {
            RemotePortDynPkt pooled = {0};

            if (rp_rx_pool_take(s, need, &pooled)) {
                rp_dpkt_free(dpkt);
                *dpkt = pooled;
            } else {
                rp_dpkt_reserve(dpkt, need);
            }
        }
    } else {
        if (dpkt->size > RP_DPKT_SHRINK_THRESHOLD) {
            rp_dpkt_shrink(dpkt);
        }
        rp_dpkt_reserve(dpkt, MAX(need, sizeof(dpkt->pkt->busaccess) + 1024));
    }

    pkt = dpkt->pkt;
    pkt->hdr = hdr_pkt.hdr;
    r = 0;

    if (pkt->hdr.len) {
        r = rp_recv(s, &pkt->hdr + 1, pkt->hdr.len);
        if (r <= 0) {
            return r;
        }
        if (rp_decode_payload(pkt) == 0 &&
            rp_cmd_requires_payload(pkt->hdr.cmd)) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "%s: Malformed packet payload cmd=%u len=%u dev=%u id=%u\n",
                          s->prefix, pkt->hdr.cmd, pkt->hdr.len,
                          pkt->hdr.dev, pkt->hdr.id);
            *valid = false;
        }
    } else if (rp_cmd_requires_payload(pkt->hdr.cmd)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "%s: Empty payload for cmd=%u dev=%u id=%u\n",
                      s->prefix, pkt->hdr.cmd, pkt->hdr.dev, pkt->hdr.id);
        *valid = false;
    }

    return used + r;
}

static void *rp_protocol_thread(void *arg)
{
    RemotePort *s = REMOTE_PORT(arg);
    unsigned int i;
    int r;

    /* Make sure we have a decent bufsize for sync responses.  */
    qemu_mutex_lock(&s->rsp_mutex);
    rp_dpkt_alloc(&s->rspqueue, sizeof s->rspqueue.pkt->busaccess + 1024);
    qemu_mutex_unlock(&s->rsp_mutex);
    for (i = 0; i < ARRAY_SIZE(s->rx_queue.pkt); i++) {
        qatomic_store_release(&s->rx_queue.inuse[i], false);
    }

    while (!qatomic_read(&s->finalizing) && !qatomic_read(&s->peer_disconnected)) {
        RemotePortDynPkt *dpkt;
        unsigned int wpos = qatomic_read(&s->rx_queue.wpos);
        bool handled;
        bool valid;

        dpkt = &s->rx_queue.pkt[wpos];
        qatomic_store_release(&s->rx_queue.inuse[wpos], true);

        r = rp_read_pkt(s, dpkt, &valid);
        if (r <= 0) {
            /* Disconnected.  */
            rp_dpkt_shrink(dpkt);
            qatomic_store_release(&s->rx_queue.inuse[wpos], false);
            smp_mb();
            if (unlikely(qatomic_load_acquire(&s->rx_queue.producer_waiting))) {
                qemu_mutex_lock(&s->rx_queue.space_mutex);
                qemu_cond_signal(&s->rx_queue.space_cond);
                qemu_mutex_unlock(&s->rx_queue.space_mutex);
            }
            break;
        }
        if (valid) {
            handled = rp_pt_process_pkt(s, dpkt);
        } else {
            if (dpkt->pkt->hdr.cmd == RP_CMD_hello &&
                !qatomic_read(&s->hello_received)) {
                rp_handle_disconnect(s, "Malformed hello");
            } else {
                rp_pt_abort_malformed_resp(s, dpkt->pkt);
            }
            handled = true;
        }
        if (handled) {
            rp_rx_pool_put_or_shrink(s, dpkt);
            qatomic_store_release(&s->rx_queue.inuse[wpos], false);
        }
    }

    if (!qatomic_read(&s->finalizing) && !qatomic_read(&s->peer_disconnected)) {
        rp_handle_disconnect(s, "Disconnected");
    }
    return NULL;
}

static void rp_start_session(RemotePort *s)
{
    int64_t now;

    if (qatomic_load_acquire(&s->thread_started) ||
        qatomic_read(&s->finalizing) ||
        qatomic_read(&s->peer_disconnected)) {
        return;
    }

    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->peer.clk_base = now;
    qatomic_set(&s->min_clk, 0);
    qatomic_set(&s->sync.last_sync_ns, now);
    s->rx_buf.pos = 0;
    s->rx_buf.len = 0;

    rp_say_hello(s);
    if (!qatomic_read(&s->peer_disconnected)) {
        qemu_thread_create(&s->thread, "remote-port", rp_protocol_thread, s,
                           QEMU_THREAD_JOINABLE);
        qatomic_store_release(&s->thread_started, true);
        rp_arm_sync_timer(s, now);
    }
}

static void rp_reset_session_for_reconnect(RemotePort *s)
{
    int i;
    int t;

    if (s->sync.timer) {
        timer_del(s->sync.timer);
    }
    rp_sync_barrier_resume(s);
    rp_cancel_pending_peer_syncs(s);

    if (qatomic_load_acquire(&s->thread_started)) {
        qemu_thread_join(&s->thread);
        qatomic_store_release(&s->thread_started, false);
    }
    event_notifier_test_and_clear(&s->event_notifier);
    s->rx_buf.pos = 0;
    s->rx_buf.len = 0;

    s->peer.clk_base = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    qatomic_set(&s->min_clk, 0);
    qatomic_set(&s->sync.last_sync_ns, s->peer.clk_base);
    s->sync.in_flight = false;
    s->sync.async_in_flight = false;
    qatomic_store_release(&s->sync.async_done, false);
    s->sync.aborted = false;
    s->sync.quantum = s->peer.local_cfg.quantum;
    memset(&s->peer.caps, 0, sizeof(s->peer.caps));
    memset(&s->peer.version, 0, sizeof(s->peer.version));

    qemu_mutex_lock(&s->rx_queue.consume_mutex);
    qemu_mutex_lock(&s->rsp_mutex);
    qatomic_store_release(&s->hello_received, false);
    qatomic_store_release(&s->doing_sync, false);
    qatomic_store_release(&s->rx_queue.rpos, 0);
    qatomic_store_release(&s->rx_queue.wpos, 0);
    qatomic_store_release(&s->rx_queue.in_flight, 0);
    s->rx_queue.session_gen++;
    s->rsp_session_gen++;
    memset(s->rx_queue.inuse, 0, sizeof(s->rx_queue.inuse));
    for (i = 0; i < ARRAY_SIZE(s->rx_queue.pkt); i++) {
        rp_dpkt_shrink(&s->rx_queue.pkt[i]);
    }
    rp_rx_pool_drain(s);
    if (rp_dpkt_is_valid(&s->rspqueue)) {
        rp_dpkt_invalidate(&s->rspqueue);
    }
    for (i = 0; i < REMOTE_PORT_MAX_DEVS; i++) {
        RemotePortDevState *ds = qatomic_load_acquire(&s->dev_state[i]);

        if (!ds) {
            continue;
        }
        for (t = 0; t < RP_MAX_OUTSTANDING_TRANSACTIONS; t++) {
            if (rp_dpkt_is_valid(&ds->rsp_queue[t].rsp)) {
                rp_dpkt_invalidate(&ds->rsp_queue[t].rsp);
            } else {
                rp_dpkt_shrink(&ds->rsp_queue[t].rsp);
            }
            ds->rsp_queue[t].used = false;
            ds->rsp_queue[t].valid = false;
            qemu_cond_broadcast(&ds->rsp_queue[t].cond);
        }
    }
    qatomic_set(&s->peer_disconnected, false);
    qemu_mutex_unlock(&s->rsp_mutex);
    qemu_mutex_unlock(&s->rx_queue.consume_mutex);
    qemu_mutex_lock(&s->write_mutex);
    rp_pending_tx_reset_locked(s);
    qemu_mutex_unlock(&s->write_mutex);
    if (s->pending_tx.timer) {
        timer_del(s->pending_tx.timer);
    }
    rp_reset_child_sessions(s);
}

static void rp_chr_event(void *opaque, QEMUChrEvent event)
{
    RemotePort *s = REMOTE_PORT(opaque);

    if (event == CHR_EVENT_CLOSED &&
        qatomic_load_acquire(&s->thread_started) &&
        !qatomic_read(&s->finalizing)) {
        rp_handle_disconnect(s, "Disconnected");
        return;
    }

    if (event == CHR_EVENT_OPENED && qatomic_load_acquire(&s->reset_done) &&
        !qatomic_read(&s->finalizing)) {
        if (qatomic_read(&s->peer_disconnected) && !s->exit_on_disconnect) {
            rp_reset_session_for_reconnect(s);
        }
        rp_start_session(s);
    }
}

static void rp_reset_hold(Object *obj, ResetType type)
{
    RemotePort *s = REMOTE_PORT(obj);

    if (qatomic_load_acquire(&s->reset_done)) {
        return;
    }

    qatomic_store_release(&s->reset_done, true);
    if (qemu_chr_fe_backend_open(&s->chr)) {
        rp_start_session(s);
    }
}

static void rp_realize(DeviceState *dev, Error **errp)
{
    RemotePort *s = REMOTE_PORT(dev);
    Chardev *chr = NULL;

    s->peer.clk_base = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    qatomic_set(&s->min_clk, 0);

    qemu_mutex_init(&s->write_mutex);
    qemu_mutex_init(&s->rsp_mutex);
    qemu_cond_init(&s->hello_cond);
    qemu_cond_init(&s->sync.cond);
    qemu_mutex_init(&s->rx_queue.consume_mutex);
    qemu_mutex_init(&s->rx_queue.space_mutex);
    qemu_cond_init(&s->rx_queue.space_cond);
    qemu_mutex_init(&s->rx_pool.lock);
    s->rx_pool.count = 0;
    s->rx_pool.small_streak = 0;
    s->rx_wait_cond = NULL;

    s->prefix = object_get_canonical_path(OBJECT(dev));

    if (s->chrdev_id) {
        chr = qemu_chr_find(s->chrdev_id);
    }

    if (!chr) {
        error_setg(errp, "Unable to connect to remote-port channel");
        goto err_init;
    }

    if (!CHARDEV_GET_CLASS(chr)->chr_sync_read ||
        !CHARDEV_GET_CLASS(chr)->chr_shutdown) {
        error_setg(errp,
                   "Remote-port requires a chardev supporting synchronous "
                   "read and shutdown (e.g., socket)");
        goto err_init;
    }

    if (!qemu_chr_fe_init(&s->chr, chr, errp)) {
        goto err_init;
    }

    s->chrdev = chr;
    qemu_chr_fe_set_handlers(&s->chr, NULL, NULL, rp_chr_event, NULL,
                             s, NULL, true);

    if (event_notifier_init(&s->event_notifier, 0) < 0) {
        error_setg(errp,
                   "Unable to initialize event notifier for remote port");
        qemu_chr_fe_set_handlers(&s->chr, NULL, NULL, NULL, NULL,
                                 NULL, NULL, false);
        qemu_chr_fe_deinit(&s->chr, false);
        goto err_init;
    }

    aio_set_event_notifier(qemu_get_aio_context(), &s->event_notifier,
                           rp_event_read_cb,
                           NULL, NULL);

    /*
     * Pick up the quantum from the local property setup.
     * After config negotiation with the peer, sync.quantum value might
     * change.
     */
    s->sync.quantum = s->peer.local_cfg.quantum;
    qatomic_set(&s->sync.last_sync_ns, s->peer.clk_base);
    s->sync.timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, sync_timer_hit, s);
    s->pending_tx.timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                       rp_pending_tx_timer_cb, s);
    s->sync.pause_bh = qemu_bh_new(rp_sync_pause_bh, s);
    s->vm_state_entry = qemu_add_vm_change_state_handler(rp_vm_state_change, s);

    s->rx_buf.buf = g_malloc(RP_RX_BUF_SIZE);
    s->rx_buf.pos = 0;
    s->rx_buf.len = 0;

    s->disconnect_bh = qemu_bh_new(rp_disconnect_bh, s);
    QTAILQ_INIT(&s->pending_peer_syncs);
    s->rx_queue.rpos = 0;
    s->rx_queue.wpos = 0;
    s->rx_queue.in_flight = 0;
    s->rx_queue.producer_waiting = false;
    memset(s->rx_queue.inuse, 0, sizeof(s->rx_queue.inuse));
    qatomic_set(&s->finalizing, false);
    qatomic_set(&s->peer_disconnected, false);

    qemu_register_resettable(OBJECT(dev));
    return;

err_init:
    g_free(s->prefix);
    s->prefix = NULL;
    qemu_mutex_destroy(&s->rx_pool.lock);
    qemu_cond_destroy(&s->rx_queue.space_cond);
    qemu_mutex_destroy(&s->rx_queue.space_mutex);
    qemu_mutex_destroy(&s->rx_queue.consume_mutex);
    qemu_cond_destroy(&s->sync.cond);
    qemu_cond_destroy(&s->hello_cond);
    qemu_mutex_destroy(&s->rsp_mutex);
    qemu_mutex_destroy(&s->write_mutex);
}

static void rp_unrealize(DeviceState *dev)
{
    RemotePort *s = REMOTE_PORT(dev);
    int i;
    int t;

    qemu_mutex_lock(&s->rsp_mutex);
    qatomic_set(&s->finalizing, true);
    rp_wake_all_waiters_locked(s);
    qemu_mutex_unlock(&s->rsp_mutex);

    qemu_unregister_resettable(OBJECT(dev));

    if (s->vm_state_entry) {
        qemu_del_vm_change_state_handler(s->vm_state_entry);
        s->vm_state_entry = NULL;
    }

    if (s->sync.pause_bh) {
        qemu_bh_delete(s->sync.pause_bh);
        s->sync.pause_bh = NULL;
    }
    rp_sync_barrier_resume(s);

    if (s->disconnect_bh) {
        qemu_bh_delete(s->disconnect_bh);
        s->disconnect_bh = NULL;
    }

    aio_set_event_notifier(qemu_get_aio_context(), &s->event_notifier,
                            NULL, NULL, NULL);

    if (s->pending_tx.timer) {
        timer_free(s->pending_tx.timer);
        s->pending_tx.timer = NULL;
    }
    if (s->sync.timer) {
        timer_free(s->sync.timer);
        s->sync.timer = NULL;
    }
    rp_cancel_pending_peer_syncs(s);

    info_report("%s: Wait for remote-port to disconnect", s->prefix);
    qemu_chr_fe_shutdown(&s->chr);
    if (qatomic_load_acquire(&s->thread_started)) {
        qemu_thread_join(&s->thread);
        qatomic_store_release(&s->thread_started, false);
    }
    qatomic_store_release(&s->reset_done, false);
    qatomic_store_release(&s->hello_received, false);
    qatomic_set(&s->peer_disconnected, false);
    qatomic_store_release(&s->doing_sync, false);
    qemu_mutex_lock(&s->write_mutex);
    rp_pending_tx_reset_locked(s);
    qemu_mutex_unlock(&s->write_mutex);
    qatomic_set(&s->min_clk, 0);
    s->sync.in_flight = false;
    s->sync.async_in_flight = false;
    qatomic_store_release(&s->sync.async_done, false);
    s->sync.aborted = false;
    s->rx_wait_cond = NULL;
    memset(&s->peer.caps, 0, sizeof(s->peer.caps));
    qatomic_store_release(&s->rx_queue.rpos, 0);
    qatomic_store_release(&s->rx_queue.wpos, 0);
    qatomic_store_release(&s->rx_queue.in_flight, 0);
    s->rx_queue.producer_waiting = false;
    memset(s->rx_queue.inuse, 0, sizeof(s->rx_queue.inuse));
    g_clear_pointer(&s->rx_buf.buf, g_free);
    s->rx_buf.pos = 0;
    s->rx_buf.len = 0;
    qemu_chr_fe_set_handlers(&s->chr, NULL, NULL, NULL, NULL,
                             NULL, NULL, false);
    qemu_chr_fe_disconnect(&s->chr);
    qemu_chr_fe_deinit(&s->chr, false);

    event_notifier_cleanup(&s->event_notifier);


    rp_dpkt_free(&s->rspqueue);
    rp_rx_pool_drain(s);
    for (i = 0; i < ARRAY_SIZE(s->rx_queue.pkt); i++) {
        rp_dpkt_free(&s->rx_queue.pkt[i]);
    }
    for (i = 0; i < REMOTE_PORT_MAX_DEVS; i++) {
        RemotePortDevState *ds = s->dev_state[i];

        if (!ds) {
            continue;
        }
        if (!s->devs[i]) {
            rp_dev_state_free(ds);
            s->dev_state[i] = NULL;
        } else {
            for (t = 0; t < RP_MAX_OUTSTANDING_TRANSACTIONS; t++) {
                rp_dpkt_free(&ds->rsp_queue[t].rsp);
                ds->rsp_queue[t].used = false;
                ds->rsp_queue[t].valid = false;
            }
        }
    }

    qemu_mutex_destroy(&s->rx_pool.lock);
    qemu_cond_destroy(&s->rx_queue.space_cond);
    qemu_mutex_destroy(&s->rx_queue.space_mutex);
    qemu_mutex_destroy(&s->rx_queue.consume_mutex);
    qemu_cond_destroy(&s->sync.cond);
    qemu_cond_destroy(&s->hello_cond);
    qemu_mutex_destroy(&s->rsp_mutex);
    qemu_mutex_destroy(&s->write_mutex);

    g_free(s->prefix);
    s->prefix = NULL;
}

static void rp_finalize(Object *obj)
{
    RemotePort *s = REMOTE_PORT(obj);
    int i;

    for (i = 0; i < REMOTE_PORT_MAX_DEVS; i++) {
        rp_dev_state_free(s->dev_state[i]);
        s->dev_state[i] = NULL;
    }
}

static const VMStateDescription vmstate_rp = {
    .name = TYPE_REMOTE_PORT,
    .version_id = 1,
    .minimum_version_id = 1,
    .unmigratable = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_END_OF_LIST(),
    }
};

static Property rp_properties[] = {
    DEFINE_PROP_STRING("chrdev-id", RemotePort, chrdev_id),
    DEFINE_PROP_BOOL("sync", RemotePort, do_sync, false),
    DEFINE_PROP_UINT64("sync-quantum", RemotePort, peer.local_cfg.quantum,
                       1000000),
    DEFINE_PROP_BOOL("exit-on-disconnect", RemotePort, exit_on_disconnect,
                     true),
};

static void rp_init(Object *obj)
{
}

struct rp_peer_state *rp_get_peer(RemotePort *s)
{
    return &s->peer;
}

static void rp_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    ResettableClass *rc = RESETTABLE_CLASS(klass);

    rc->phases.hold = rp_reset_hold;
    dc->realize = rp_realize;
    dc->unrealize = rp_unrealize;
    dc->vmsd = &vmstate_rp;
    device_class_set_props_n(dc, rp_properties, ARRAY_SIZE(rp_properties));
}

static const TypeInfo rp_info = {
    .name          = TYPE_REMOTE_PORT,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(RemotePort),
    .instance_init = rp_init,
    .instance_finalize = rp_finalize,
    .class_init    = rp_class_init,
    .interfaces    = (InterfaceInfo[]) {
        { },
    },
};

static const TypeInfo rp_device_info = {
    .name          = TYPE_REMOTE_PORT_DEVICE,
    .parent        = TYPE_INTERFACE,
    .class_size    = sizeof(RemotePortDeviceClass),
};

static void rp_register_types(void)
{
    type_register_static(&rp_info);
    type_register_static(&rp_device_info);
}

type_init(rp_register_types)
