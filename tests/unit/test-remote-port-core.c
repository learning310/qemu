/*
 * Unit tests for core remote-port session lifecycle
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qapi/error.h"

#include "../../hw/core/remote-port.c"

/* Minimal stubs for standalone linking of hw/core/remote-port.c */
void cpu_disable_ticks(void)
{
}

void cpu_enable_ticks(void)
{
}

void cpu_exit(CPUState *cpu)
{
}

void pause_all_vcpus(void)
{
}

void resume_all_vcpus(void)
{
}

bool runstate_is_running(void)
{
    return false;
}

void qemu_register_resettable(Object *obj)
{
}

void qemu_unregister_resettable(Object *obj)
{
}

void qemu_system_shutdown_request_with_code(ShutdownCause reason, int exit_code)
{
}

#define TYPE_DUMMY_RP_DEV "dummy-rp-dev"

static const TypeInfo dummy_rp_dev_info = {
    .name = TYPE_DUMMY_RP_DEV,
    .parent = TYPE_OBJECT,
    .interfaces = (InterfaceInfo[]) {
        { TYPE_REMOTE_PORT_DEVICE },
        { },
    },
};

static void test_reconnect_reset_advances_rsp_session_gen(void)
{
    Object *rp_obj = object_new(TYPE_REMOTE_PORT);
    RemotePort *s = REMOTE_PORT(rp_obj);
    Object *dummy = object_new(TYPE_DUMMY_RP_DEV);
    RemotePortRespSlot *old_slot;
    RemotePortRespSlot *new_slot;
    RemotePortRespSlot *waited;
    uint64_t old_gen;

    qemu_mutex_init(&s->write_mutex);
    qemu_mutex_init(&s->rsp_mutex);
    qemu_cond_init(&s->hello_cond);
    qemu_cond_init(&s->sync.cond);
    qemu_mutex_init(&s->rx_queue.consume_mutex);
    qemu_mutex_init(&s->rx_queue.space_mutex);
    qemu_cond_init(&s->rx_queue.space_cond);
    qemu_mutex_init(&s->rx_pool.lock);
    QTAILQ_INIT(&s->pending_peer_syncs);
    s->exit_on_disconnect = false;
    s->devs[0] = REMOTE_PORT_DEVICE(dummy);
    s->dev_state[0] = rp_dev_state_new();

    /* Session 0: allocate slot 0 and record its session_gen. */
    qemu_mutex_lock(&s->rsp_mutex);
    old_slot = rp_dev_alloc_slot(s, 0, 0x100);
    g_assert_nonnull(old_slot);
    old_gen = old_slot->session_gen;
    qemu_mutex_unlock(&s->rsp_mutex);

    /*
     * Simulate fast disconnect + reconnect where CHR_EVENT_OPENED runs
     * rp_reset_session_for_reconnect() before rp_disconnect_bh() executes.
     */
    qatomic_set(&s->peer_disconnected, true);
    rp_reset_session_for_reconnect(s);

    /* Subsequent rp_disconnect_bh() returns early because peer_disconnected is false. */
    rp_disconnect_bh(s);

    qemu_mutex_lock(&s->rsp_mutex);
    g_assert_cmpuint(s->rsp_session_gen, ==, old_gen + 1);

    /* New session reuses slot 0 with a new transaction id. */
    new_slot = rp_dev_alloc_slot(s, 0, 0x200);
    g_assert_true(new_slot == old_slot);
    g_assert_cmpuint(new_slot->session_gen, ==, old_gen + 1);
    new_slot->valid = true;

    /*
     * Stale caller from old_gen must not wait on or clobber the new session's
     * reused slot.
     */
    waited = rp_dev_timed_wait_slot(s, old_slot, old_gen, 0);
    g_assert_null(waited);

    rp_resp_slot_done(s, old_slot, old_gen);
    g_assert_true(new_slot->used);
    g_assert_true(new_slot->valid);
    g_assert_cmpuint(new_slot->id, ==, 0x200);

    rp_resp_slot_done(s, new_slot, new_slot->session_gen);
    g_assert_false(new_slot->used);
    qemu_mutex_unlock(&s->rsp_mutex);

    object_unref(dummy);
    qemu_mutex_destroy(&s->rx_pool.lock);
    qemu_cond_destroy(&s->rx_queue.space_cond);
    qemu_mutex_destroy(&s->rx_queue.space_mutex);
    qemu_mutex_destroy(&s->rx_queue.consume_mutex);
    qemu_cond_destroy(&s->sync.cond);
    qemu_cond_destroy(&s->hello_cond);
    qemu_mutex_destroy(&s->rsp_mutex);
    qemu_mutex_destroy(&s->write_mutex);
    object_unref(rp_obj);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    module_call_init(MODULE_INIT_QOM);
    type_register_static(&dummy_rp_dev_info);
    qemu_init_clocks(NULL);

    g_test_add_func("/remote-port/core/reconnect-reset-advances-rsp-session-gen",
                    test_reconnect_reset_advances_rsp_session_gen);

    return g_test_run();
}
