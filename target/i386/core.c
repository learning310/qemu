/*
 * x86 CPU core
 *
 * Copyright (C) 2024 Intel Corporation.
 *
 * Author: Zhao Liu <zhao1.liu@intel.com>
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * later.  See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/core/boards.h"
#include "qapi/error.h"
#include "core.h"

static void x86_cpu_core_realize(DeviceState *dev, Error **errp)
{
    ERRP_GUARD();
    CPUCore *core = CPU_CORE(dev);
    X86CPUCoreClass *xcc = X86_CPU_CORE_GET_CLASS(dev);

    xcc->parent_realize(dev, errp);
    if (*errp) {
        return;
    }

    if (!xcc->smt_supported && core->nr_threads > 1) {
        error_setg(errp, "%s does not support SMT (nr-threads=%d)",
                   object_get_typename(OBJECT(dev)), core->nr_threads);
        return;
    }

    if (current_machine) {
        int max_threads = get_max_topo_by_level(current_machine,
                                                CPU_TOPOLOGY_LEVEL_THREAD);
        if (core->nr_threads < 1 || core->nr_threads > max_threads) {
            error_setg(errp, "Invalid nr-threads (%d): must be in range 1:%d",
                       core->nr_threads, max_threads);
            return;
        }
    }
}

static void x86_common_core_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    X86CPUCoreClass *cc = X86_CPU_CORE_CLASS(oc);

    device_class_set_parent_realize(dc, x86_cpu_core_realize,
                                    &cc->parent_realize);
    cc->core_type = COMMON_CORE;
    cc->smt_supported = true;
}

static void x86_intel_atom_instance_init(Object *obj)
{
    CPUCore *core = CPU_CORE(obj);

    core->nr_threads = 1;
}

static void x86_intel_atom_class_init(ObjectClass *oc, const void *data)
{
    X86CPUCoreClass *cc = X86_CPU_CORE_CLASS(oc);

    cc->core_type = INTEL_ATOM;
    cc->smt_supported = false;
}

static void x86_intel_core_class_init(ObjectClass *oc, const void *data)
{
    X86CPUCoreClass *cc = X86_CPU_CORE_CLASS(oc);

    cc->core_type = INTEL_CORE;
    cc->smt_supported = true;
}

static const TypeInfo x86_cpu_core_infos[] = {
    {
        .name = TYPE_X86_CPU_CORE,
        .parent = TYPE_CPU_CORE,
        .class_size = sizeof(X86CPUCoreClass),
        .class_init = x86_common_core_class_init,
        .instance_size = sizeof(X86CPUCore),
    },
    {
        .parent = TYPE_X86_CPU_CORE,
        .name = X86_CPU_CORE_TYPE_NAME("intel-atom"),
        .instance_init = x86_intel_atom_instance_init,
        .class_init = x86_intel_atom_class_init,
    },
    {
        .parent = TYPE_X86_CPU_CORE,
        .name = X86_CPU_CORE_TYPE_NAME("intel-core"),
        .class_init = x86_intel_core_class_init,
    },
};

DEFINE_TYPES(x86_cpu_core_infos)
