/*
 * QEMU Machine core (related to -smp parsing)
 *
 * Copyright (c) 2021 Huawei Technologies Co., Ltd
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License,
 * or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "hw/core/boards.h"
#include "qapi/error.h"
#include "qemu/error-report.h"


/*
 * Report information of a machine's supported CPU topology hierarchy.
 * Topology members will be ordered from the largest to the smallest
 * in the string.
 */
static char *cpu_hierarchy_to_string(MachineState *ms)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    GString *s = g_string_new(NULL);

    if (mc->smp_props.drawers_supported) {
        g_string_append_printf(s, "drawers (%u) * ", ms->smp.drawers);
    }

    if (mc->smp_props.books_supported) {
        g_string_append_printf(s, "books (%u) * ", ms->smp.books);
    }

    g_string_append_printf(s, "sockets (%u)", ms->smp.sockets);

    if (mc->smp_props.dies_supported) {
        g_string_append_printf(s, " * dies (%u)", ms->smp.dies);
    }

    if (mc->smp_props.clusters_supported) {
        g_string_append_printf(s, " * clusters (%u)", ms->smp.clusters);
    }

    if (mc->smp_props.modules_supported) {
        g_string_append_printf(s, " * modules (%u)", ms->smp.modules);
    }

    g_string_append_printf(s, " * cores (%u)", ms->smp.cores);
    g_string_append_printf(s, " * threads (%u)", ms->smp.threads);

    return g_string_free(s, false);
}

/*
 * machine_parse_smp_config: Generic function used to parse the given
 *                           SMP configuration
 *
 * Any missing parameter in "cpus/maxcpus/sockets/cores/threads" will be
 * automatically computed based on the provided ones.
 *
 * In the calculation of omitted sockets/cores/threads: we prefer sockets
 * over cores over threads before 6.2, while preferring cores over sockets
 * over threads since 6.2.
 *
 * In the calculation of cpus/maxcpus: When both maxcpus and cpus are omitted,
 * maxcpus will be computed from the given parameters and cpus will be set
 * equal to maxcpus. When only one of maxcpus and cpus is given then the
 * omitted one will be set to its given counterpart's value. Both maxcpus and
 * cpus may be specified, but maxcpus must be equal to or greater than cpus.
 *
 * For compatibility, apart from the parameters that will be computed, newly
 * introduced topology members which are likely to be target specific should
 * be directly set as 1 if they are omitted (e.g. dies for PC since 4.1).
 */
void machine_parse_smp_config(MachineState *ms,
                              const SMPConfiguration *config, Error **errp)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    unsigned cpus    = config->has_cpus ? config->cpus : 0;
    unsigned drawers = config->has_drawers ? config->drawers : 0;
    unsigned books   = config->has_books ? config->books : 0;
    unsigned sockets = config->has_sockets ? config->sockets : 0;
    unsigned dies    = config->has_dies ? config->dies : 0;
    unsigned clusters = config->has_clusters ? config->clusters : 0;
    unsigned modules = config->has_modules ? config->modules : 0;
    unsigned cores   = config->has_cores ? config->cores : 0;
    unsigned threads = config->has_threads ? config->threads : 0;
    unsigned maxcpus = config->has_maxcpus ? config->maxcpus : 0;
    unsigned total_cpus;

    /*
     * Specified CPU topology parameters must be greater than zero,
     * explicit configuration like "cpus=0" is not allowed.
     */
    if ((config->has_cpus && config->cpus == 0) ||
        (config->has_drawers && config->drawers == 0) ||
        (config->has_books && config->books == 0) ||
        (config->has_sockets && config->sockets == 0) ||
        (config->has_dies && config->dies == 0) ||
        (config->has_clusters && config->clusters == 0) ||
        (config->has_modules && config->modules == 0) ||
        (config->has_cores && config->cores == 0) ||
        (config->has_threads && config->threads == 0) ||
        (config->has_maxcpus && config->maxcpus == 0)) {
        error_setg(errp, "Invalid CPU topology: "
                   "CPU topology parameters must be greater than zero");
        return;
    }

    /*
     * If not supported by the machine, a topology parameter must
     * not be set to a value greater than 1.
     */
    if (!mc->smp_props.modules_supported &&
        config->has_modules && config->modules > 1) {
        error_setg(errp,
                   "modules > 1 not supported by this machine's CPU topology");
        return;
    }
    modules = modules > 0 ? modules : 1;

    if (!mc->smp_props.clusters_supported &&
        config->has_clusters && config->clusters > 1) {
        error_setg(errp,
                   "clusters > 1 not supported by this machine's CPU topology");
        return;
    }
    clusters = clusters > 0 ? clusters : 1;

    if (!mc->smp_props.dies_supported &&
        config->has_dies && config->dies > 1) {
        error_setg(errp,
                   "dies > 1 not supported by this machine's CPU topology");
        return;
    }
    dies = dies > 0 ? dies : 1;

    if (!mc->smp_props.books_supported &&
        config->has_books && config->books > 1) {
        error_setg(errp,
                   "books > 1 not supported by this machine's CPU topology");
        return;
    }
    books = books > 0 ? books : 1;

    if (!mc->smp_props.drawers_supported &&
        config->has_drawers && config->drawers > 1) {
        error_setg(errp,
                   "drawers > 1 not supported by this machine's CPU topology");
        return;
    }
    drawers = drawers > 0 ? drawers : 1;

    /* compute missing values based on the provided ones */
    if ((cpus == 0 && maxcpus == 0) || (ms->hybrid_cpu && maxcpus == 0)) {
        sockets = sockets > 0 ? sockets : 1;
        cores = cores > 0 ? cores : 1;
        threads = threads > 0 ? threads : 1;
    } else if (ms->hybrid_cpu) {
        unsigned int denom;

        /*
         * In hybrid mode, explicit maxcpus may match either the actual slot
         * count (not necessarily a multiple of the stride grid) or the full
         * grid.  Only infer an omitted dimension when maxcpus divides evenly;
         * otherwise default it to 1 and let machine_finalize_hybrid_cpu()
         * validate against the built slots.
         */
        if (mc->smp_props.prefer_sockets) {
            if (sockets == 0) {
                cores = cores > 0 ? cores : 1;
                threads = threads > 0 ? threads : 1;
                denom = drawers * books * dies * clusters *
                        modules * cores * threads;
                sockets = (maxcpus % denom == 0) ? maxcpus / denom : 1;
            } else if (cores == 0) {
                threads = threads > 0 ? threads : 1;
                denom = drawers * books * sockets * dies *
                        clusters * modules * threads;
                cores = (maxcpus % denom == 0) ? maxcpus / denom : 1;
            }
        } else {
            if (cores == 0) {
                sockets = sockets > 0 ? sockets : 1;
                threads = threads > 0 ? threads : 1;
                denom = drawers * books * sockets * dies *
                        clusters * modules * threads;
                cores = (maxcpus % denom == 0) ? maxcpus / denom : 1;
            } else if (sockets == 0) {
                threads = threads > 0 ? threads : 1;
                denom = drawers * books * dies * clusters *
                        modules * cores * threads;
                sockets = (maxcpus % denom == 0) ? maxcpus / denom : 1;
            }
        }

        if (threads == 0) {
            denom = drawers * books * sockets * dies *
                    clusters * modules * cores;
            threads = (maxcpus % denom == 0) ? maxcpus / denom : 1;
        }
    } else {
        maxcpus = maxcpus > 0 ? maxcpus : cpus;

        if (mc->smp_props.prefer_sockets) {
            /* prefer sockets over cores before 6.2 */
            if (sockets == 0) {
                cores = cores > 0 ? cores : 1;
                threads = threads > 0 ? threads : 1;
                sockets = maxcpus /
                          (drawers * books * dies * clusters *
                           modules * cores * threads);
            } else if (cores == 0) {
                threads = threads > 0 ? threads : 1;
                cores = maxcpus /
                        (drawers * books * sockets * dies *
                         clusters * modules * threads);
            }
        } else {
            /* prefer cores over sockets since 6.2 */
            if (cores == 0) {
                sockets = sockets > 0 ? sockets : 1;
                threads = threads > 0 ? threads : 1;
                cores = maxcpus /
                        (drawers * books * sockets * dies *
                         clusters * modules * threads);
            } else if (sockets == 0) {
                threads = threads > 0 ? threads : 1;
                sockets = maxcpus /
                          (drawers * books * dies * clusters *
                           modules * cores * threads);
            }
        }

        /* try to calculate omitted threads at last */
        if (threads == 0) {
            threads = maxcpus /
                      (drawers * books * sockets * dies *
                       clusters * modules * cores);
        }
    }

    total_cpus = drawers * books * sockets * dies *
                 clusters * modules * cores * threads;
    if (!ms->hybrid_cpu) {
        maxcpus = maxcpus > 0 ? maxcpus : total_cpus;
        cpus = cpus > 0 ? cpus : maxcpus;
    }

    ms->smp.cpus = cpus;
    ms->smp.drawers = drawers;
    ms->smp.books = books;
    ms->smp.sockets = sockets;
    ms->smp.dies = dies;
    ms->smp.clusters = clusters;
    ms->smp.modules = modules;
    ms->smp.cores = cores;
    ms->smp.threads = threads;
    ms->smp.max_cpus = maxcpus;

    mc->smp_props.has_clusters = config->has_clusters;

    if (ms->hybrid_cpu) {
        if (maxcpus > 0 && maxcpus < cpus) {
            g_autofree char *topo_msg = cpu_hierarchy_to_string(ms);
            error_setg(errp, "Invalid CPU topology: "
                       "maxcpus must be equal to or greater than smp: "
                       "%s, maxcpus (%u) < smp_cpus (%u)",
                       topo_msg, maxcpus, cpus);
        }
        return;
    }

    /* sanity-check of the computed topology */
    if (total_cpus != maxcpus) {
        g_autofree char *topo_msg = cpu_hierarchy_to_string(ms);
        error_setg(errp, "Invalid CPU topology: "
                   "product of the hierarchy must match maxcpus: "
                   "%s != maxcpus (%u)",
                   topo_msg, maxcpus);
        return;
    }

    if (maxcpus < cpus) {
        g_autofree char *topo_msg = cpu_hierarchy_to_string(ms);
        error_setg(errp, "Invalid CPU topology: "
                   "maxcpus must be equal to or greater than smp: "
                   "%s == maxcpus (%u) < smp_cpus (%u)",
                   topo_msg, maxcpus, cpus);
        return;
    }

    if (ms->smp.cpus < mc->min_cpus) {
        error_setg(errp, "Invalid SMP CPUs %d. The min CPUs "
                   "supported by machine '%s' is %d",
                   ms->smp.cpus,
                   mc->name, mc->min_cpus);
        return;
    }

    if (ms->smp.max_cpus > mc->max_cpus) {
        error_setg(errp, "Invalid SMP CPUs %d. The max CPUs "
                   "supported by machine '%s' is %d",
                   ms->smp.max_cpus,
                   mc->name, mc->max_cpus);
        return;
    }
}

static bool machine_check_topo_support(MachineState *ms,
                                       CpuTopologyLevel topo,
                                       Error **errp)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);

    if ((topo == CPU_TOPOLOGY_LEVEL_MODULE && !mc->smp_props.modules_supported) ||
        (topo == CPU_TOPOLOGY_LEVEL_CLUSTER && !mc->smp_props.clusters_supported) ||
        (topo == CPU_TOPOLOGY_LEVEL_DIE && !mc->smp_props.dies_supported) ||
        (topo == CPU_TOPOLOGY_LEVEL_BOOK && !mc->smp_props.books_supported) ||
        (topo == CPU_TOPOLOGY_LEVEL_DRAWER && !mc->smp_props.drawers_supported)) {
        error_setg(errp,
                   "Invalid topology level: %s. "
                   "The topology level is not supported by this machine",
                   CpuTopologyLevel_str(topo));
        return false;
    }

    return true;
}

bool machine_parse_smp_cache(MachineState *ms,
                             const SmpCachePropertiesList *caches,
                             Error **errp)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    const SmpCachePropertiesList *node;
    DECLARE_BITMAP(caches_bitmap, CACHE_LEVEL_AND_TYPE__MAX);

    bitmap_zero(caches_bitmap, CACHE_LEVEL_AND_TYPE__MAX);
    for (node = caches; node; node = node->next) {
        /* Prohibit users from repeating settings. */
        if (test_bit(node->value->cache, caches_bitmap)) {
            error_setg(errp,
                       "Invalid cache properties: %s. "
                       "The cache properties are duplicated",
                       CacheLevelAndType_str(node->value->cache));
            return false;
        }

        machine_set_cache_topo_level(ms, node->value->cache,
                                     node->value->topology);
        set_bit(node->value->cache, caches_bitmap);
    }

    for (int i = 0; i < CACHE_LEVEL_AND_TYPE__MAX; i++) {
        const SmpCacheProperties *props = &ms->smp_cache.props[i];

        /*
         * Reject non "default" topology level if the cache isn't
         * supported by the machine.
         */
        if (props->topology != CPU_TOPOLOGY_LEVEL_DEFAULT &&
            !mc->smp_props.cache_supported[props->cache]) {
            error_setg(errp,
                       "%s cache topology not supported by this machine",
                       CacheLevelAndType_str(props->cache));
            return false;
        }

        if (props->topology == CPU_TOPOLOGY_LEVEL_THREAD) {
            error_setg(errp,
                       "%s level cache not supported by this machine",
                       CpuTopologyLevel_str(props->topology));
            return false;
        }

        if (!machine_check_topo_support(ms, props->topology, errp)) {
            return false;
        }
    }

    mc->smp_props.has_caches = true;
    return true;
}

unsigned int machine_topo_get_cores_per_socket(const MachineState *ms)
{
    return ms->smp.cores * ms->smp.modules * ms->smp.clusters * ms->smp.dies;
}

unsigned int machine_topo_get_threads_per_socket(const MachineState *ms)
{
    return ms->smp.threads * machine_topo_get_cores_per_socket(ms);
}

void machine_topo_get_socket_counts(const MachineState *ms,
                                    unsigned int socket_id,
                                    unsigned int *cores,
                                    unsigned int *threads)
{
    unsigned int core_count = 0;
    unsigned int thread_count = 0;
    bool have_prev = false;
    int64_t prev_die = 0;
    int64_t prev_module = 0;
    int64_t prev_core = 0;
    int i;

    if (!ms->hybrid_cpu || !ms->possible_cpus) {
        *cores = machine_topo_get_cores_per_socket(ms);
        *threads = machine_topo_get_threads_per_socket(ms);
        return;
    }

    /*
     * Slots in hybrid mode are sorted in topology order (socket > die >
     * module > core > thread), so identical (die, module, core) tuples
     * appear contiguously.
     */
    for (i = 0; i < ms->possible_cpus->len; i++) {
        const CPUArchId *slot = &ms->possible_cpus->cpus[i];
        int64_t die_id = slot->props.has_die_id ? slot->props.die_id : 0;
        int64_t module_id = slot->props.has_module_id ?
                            slot->props.module_id : 0;
        int64_t core_id = slot->props.has_core_id ? slot->props.core_id : 0;

        if (!slot->props.has_socket_id ||
            slot->props.socket_id != socket_id) {
            continue;
        }
        if (slot->topo_threads[CPU_TOPOLOGY_LEVEL_SOCKET] > 0) {
            if (thread_count == 0) {
                thread_count = slot->topo_threads[CPU_TOPOLOGY_LEVEL_SOCKET];
            }
        } else {
            thread_count++;
        }
        if (!have_prev || die_id != prev_die ||
            module_id != prev_module || core_id != prev_core) {
            core_count++;
            prev_die = die_id;
            prev_module = module_id;
            prev_core = core_id;
            have_prev = true;
        }
    }

    *cores = core_count;
    *threads = thread_count;
}

CpuTopologyLevel machine_get_cache_topo_level(const MachineState *ms,
                                              CacheLevelAndType cache)
{
    return ms->smp_cache.props[cache].topology;
}

void machine_set_cache_topo_level(MachineState *ms, CacheLevelAndType cache,
                                  CpuTopologyLevel level)
{
    ms->smp_cache.props[cache].topology = level;
}

/*
 * When both cache1 and cache2 are configured with specific topology levels
 * (not default level), is cache1's topology level higher than cache2?
 */
static bool smp_cache_topo_cmp(const SmpCache *smp_cache,
                               CacheLevelAndType cache1,
                               CacheLevelAndType cache2)
{
    /*
     * Before comparing, the "default" topology level should be replaced
     * with the specific level.
     */
    assert(smp_cache->props[cache1].topology != CPU_TOPOLOGY_LEVEL_DEFAULT);

    return smp_cache->props[cache1].topology > smp_cache->props[cache2].topology;
}

/*
 * Currently, we have no way to expose the arch-specific default cache model
 * because the cache model is sometimes related to the CPU model (e.g., i386).
 *
 * We can only check the correctness of the cache topology after the arch loads
 * the user-configured cache model from MachineState and consumes the special
 * "default" level by replacing it with the specific level.
 */
bool machine_check_smp_cache(const MachineState *ms, Error **errp)
{
    if (smp_cache_topo_cmp(&ms->smp_cache, CACHE_LEVEL_AND_TYPE_L1D,
                           CACHE_LEVEL_AND_TYPE_L2) ||
        smp_cache_topo_cmp(&ms->smp_cache, CACHE_LEVEL_AND_TYPE_L1I,
                           CACHE_LEVEL_AND_TYPE_L2)) {
        error_setg(errp,
                   "Invalid smp cache topology. "
                   "L2 cache topology level shouldn't be lower than L1 cache");
        return false;
    }

    if (smp_cache_topo_cmp(&ms->smp_cache, CACHE_LEVEL_AND_TYPE_L2,
                           CACHE_LEVEL_AND_TYPE_L3)) {
        error_setg(errp,
                   "Invalid smp cache topology. "
                   "L3 cache topology level shouldn't be lower than L2 cache");
        return false;
    }

    return true;
}

bool machine_has_hybrid_caches(const MachineState *ms)
{
    int ct, c;

    for (ct = 0; ct < CPU_CORE_TYPE__MAX; ct++) {
        for (c = 0; c < CACHE_LEVEL_AND_TYPE__MAX; c++) {
            if (ms->hybrid_caches[ct][c]) {
                return true;
            }
        }
    }
    return false;
}

bool machine_set_hybrid_caches(MachineState *ms, GPtrArray *caches,
                               Error **errp)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    bool seen[CPU_CORE_TYPE__MAX][CACHE_LEVEL_AND_TYPE__MAX] = {};
    guint i;

    if (!mc->smp_props.hybrid_supported) {
        error_setg(errp, "hybrid-cache is not supported by this machine");
        return false;
    }

    if (ms->possible_cpus) {
        error_setg(errp, "hybrid-cache cannot be changed after CPU slots "
                   "have been initialized");
        return false;
    }

    if (!caches || !caches->len) {
        error_setg(errp, "hybrid-cache requires at least one cache override");
        return false;
    }

    for (i = 0; i < caches->len; i++) {
        const HybridCacheProperties *prop = g_ptr_array_index(caches, i);
        bool has_topo_override = prop->has_topology &&
                                 prop->topology != CPU_TOPOLOGY_LEVEL_DEFAULT;
        bool has_geom_override = prop->has_size || prop->has_line_size ||
                                 prop->has_associativity ||
                                 prop->has_partitions || prop->has_sets;

        if (seen[prop->core_type][prop->cache] ||
            ms->hybrid_caches[prop->core_type][prop->cache]) {
            error_setg(errp, "Duplicate hybrid-cache entry for core-type '%s' "
                       "and cache '%s'",
                       CpuCoreType_str(prop->core_type),
                       CacheLevelAndType_str(prop->cache));
            return false;
        }

        if (!has_topo_override && !has_geom_override) {
            error_setg(errp, "hybrid-cache entry for core-type '%s' and "
                       "cache '%s' must specify at least one parameter",
                       CpuCoreType_str(prop->core_type),
                       CacheLevelAndType_str(prop->cache));
            return false;
        }

        if (has_topo_override) {
            if (!mc->smp_props.cache_supported[prop->cache]) {
                error_setg(errp,
                           "%s cache topology not supported by this machine",
                           CacheLevelAndType_str(prop->cache));
                return false;
            }
            if (prop->topology == CPU_TOPOLOGY_LEVEL_THREAD) {
                error_setg(errp,
                           "%s level cache not supported by this machine",
                           CpuTopologyLevel_str(prop->topology));
                return false;
            }
            if (!machine_check_topo_support(ms, prop->topology, errp)) {
                return false;
            }
        }

        if (prop->has_size && (prop->size == 0 || prop->size > UINT32_MAX)) {
            error_setg(errp, "Invalid hybrid-cache size: %" PRIu64
                       " (must be in range 1:%u)", prop->size, UINT32_MAX);
            return false;
        }
        if (prop->has_line_size &&
            (prop->line_size == 0 || prop->line_size > 4096)) {
            error_setg(errp, "Invalid hybrid-cache line-size: %u "
                       "(must be in range 1:4096)", prop->line_size);
            return false;
        }
        if (prop->has_associativity && prop->associativity == 0) {
            error_setg(errp, "Invalid hybrid-cache associativity: 0 "
                       "(must be >= 1)");
            return false;
        }
        if (prop->has_partitions && prop->partitions == 0) {
            error_setg(errp, "Invalid hybrid-cache partitions: 0 "
                       "(must be >= 1)");
            return false;
        }
        if (prop->has_sets && prop->sets == 0) {
            error_setg(errp, "Invalid hybrid-cache sets: 0 (must be >= 1)");
            return false;
        }

        seen[prop->core_type][prop->cache] = true;
    }

    for (i = 0; i < caches->len; i++) {
        HybridCacheProperties *prop = g_ptr_array_index(caches, i);

        ms->hybrid_caches[prop->core_type][prop->cache] = prop;
        g_ptr_array_index(caches, i) = NULL;
    }
    g_ptr_array_unref(caches);
    return true;
}

/*
 * This function assumes L3 and L2 have unified cache and L1 is split L1d and
 * L1i.
 */
bool machine_find_lowest_level_cache_at_topo_level(const MachineState *ms,
                                                   int *lowest_cache_level,
                                                   CpuTopologyLevel topo_level)
{
    enum CacheLevelAndType cache_level;
    enum CpuTopologyLevel t;

    for (cache_level = CACHE_LEVEL_AND_TYPE_L1D;
         cache_level < CACHE_LEVEL_AND_TYPE__MAX; cache_level++) {
        t = machine_get_cache_topo_level(ms, cache_level);
        if (t == topo_level) {
            /* Assume L1 is split into L1d and L1i caches. */
            if (cache_level == CACHE_LEVEL_AND_TYPE_L1D ||
                cache_level == CACHE_LEVEL_AND_TYPE_L1I) {
                *lowest_cache_level = 1; /* L1 */
            } else {
                /* Assume the other caches are unified. */
                *lowest_cache_level = cache_level;
            }

            return true;
        }
    }

    return false;
}

/*
 * Check if there are caches defined at a particular level. It supports only
 * L1, L2 and L3 caches, but this can be extended to more levels as needed.
 *
 * Return True on success, False otherwise.
 */
bool machine_defines_cache_at_topo_level(const MachineState *ms,
                                         CpuTopologyLevel topology)
{
    enum CacheLevelAndType cache_level;

    for (cache_level = CACHE_LEVEL_AND_TYPE_L1D;
         cache_level < CACHE_LEVEL_AND_TYPE__MAX; cache_level++) {
        if (machine_get_cache_topo_level(ms, cache_level) == topology) {
            return true;
        }
    }

    return false;
}
