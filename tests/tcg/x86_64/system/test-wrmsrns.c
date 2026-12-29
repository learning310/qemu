/*
 * Test WRMSRNS (0F 01 C6) instruction behavior in 64-bit mode
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CPUID_7_1_EAX_WRMSRNS   (1U << 19)

#define MSR_IA32_PKRS           0x000006e1U
#define MSR_KERNELGSBASE        0xc0000102U

static int ring3_wrmsrns_vec;
static uint64_t ring3_wrmsrns_err;

static int wrmsrns_safe(uint32_t msr, uint64_t val, uint64_t *err_out)
{
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);

    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        ".byte 0x0f, 0x01, 0xc6\n" /* wrmsrns */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "c"(msr), "a"(lo), "d"(hi) : "rsi", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static void ring3_wrmsrns_entry(void)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        ".byte 0x0f, 0x01, 0xc6\n" /* wrmsrns */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "c"(MSR_KERNELGSBASE), "a"(0U), "d"(0U) : "rsi", "memory");
    ring3_wrmsrns_vec = last_excp_vec;
    ring3_wrmsrns_err = last_excp_err;

    asm volatile("int $0x80");
    for (;;) {
    }
}

int main(void)
{
    uint32_t max_subleaf7 = 0, feat_7_1_eax = 0;
    uint32_t ebx, ecx, edx;
    uint64_t val = 0, err = 0;
    bool has_wrmsrns;
    int vec;

    setup_tables();

    cpuid(7, 0, &max_subleaf7, &ebx, &ecx, &edx);
    if (max_subleaf7 >= 1) {
        cpuid(7, 1, &feat_7_1_eax, &ebx, &ecx, &edx);
    }
    has_wrmsrns = !!(feat_7_1_eax & CPUID_7_1_EAX_WRMSRNS);
    ml_printf("test-wrmsrns: wrmsrns=%d\n", has_wrmsrns);

    if (!has_wrmsrns) {
        vec = wrmsrns_safe(MSR_KERNELGSBASE, 0x1234ULL, &err);
        check(vec == VEC_UD, "WRMSRNS without CPUID -> #UD");
    } else {
        /* Valid non-serializing MSR write */
        vec = wrmsrns_safe(MSR_KERNELGSBASE, 0x0000123456789abcULL, &err);
        check(vec == -1, "WRMSRNS KERNELGSBASE succeeds");
        vec = rdmsr_safe(MSR_KERNELGSBASE, &val, &err);
        check(vec == -1 && val == 0x0000123456789abcULL,
              "RDMSR reads back WRMSRNS value");

        /* Invalid value for MSR must raise #GP(0) */
        vec = wrmsrns_safe(MSR_IA32_PKRS, 1ULL << 32, &err);
        check(vec == VEC_GP && err == 0,
              "WRMSRNS reserved MSR bits -> #GP(0)");

        /* Disallowed prefixes: 66, F2, F3, LOCK -> #UD */
        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0x66, 0x0f, 0x01, 0xc6\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "c"(MSR_KERNELGSBASE), "a"(0U), "d"(0U) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "66 WRMSRNS -> #UD");

        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0xf2, 0x0f, 0x01, 0xc6\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "c"(MSR_KERNELGSBASE), "a"(0U), "d"(0U) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "F2 WRMSRNS -> #UD");

        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0xf3, 0x0f, 0x01, 0xc6\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "c"(MSR_KERNELGSBASE), "a"(0U), "d"(0U) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "F3 WRMSRNS -> #UD");

        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0xf0, 0x0f, 0x01, 0xc6\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "c"(MSR_KERNELGSBASE), "a"(0U), "d"(0U) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "LOCK WRMSRNS -> #UD");

        /* CPL > 0 must raise #GP(0) */
        run_in_ring3(ring3_wrmsrns_entry);
        check(ring3_wrmsrns_vec == VEC_GP && ring3_wrmsrns_err == 0,
              "Ring-3 WRMSRNS -> #GP(0)");
    }

    if (test_failures) {
        ml_printf("test-wrmsrns: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-wrmsrns: PASS\n");
    return 0;
}
