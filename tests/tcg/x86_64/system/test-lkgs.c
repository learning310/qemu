/*
 * Test LKGS (F2 0F 00 /6) instruction behavior in 64-bit mode
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CPUID_7_1_EAX_LKGS  (1U << 18)

#define MSR_GSBASE          0xc0000101U
#define MSR_KERNELGSBASE    0xc0000102U

static int ring3_lkgs_vec;

static int lkgs_reg_safe(uint16_t sel, uint64_t *err_out)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        ".byte 0xf2, 0x0f, 0x00, 0xf7\n" /* lkgs %di */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "D"(sel) : "rsi", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static int lkgs_mem_safe(const uint16_t *sel_ptr, uint64_t *err_out)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        ".byte 0xf2, 0x0f, 0x00, 0x36\n" /* lkgs (%rsi) */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "S"(sel_ptr) : "rdx", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static uint16_t read_gs_sel(void)
{
    uint16_t sel;

    asm volatile("mov %%gs, %0" : "=r"(sel));
    return sel;
}

static void ring3_lkgs_entry(void)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        ".byte 0xf2, 0x0f, 0x00, 0xf7\n" /* lkgs %di */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "D"((uint16_t)0) : "rsi", "memory");
    ring3_lkgs_vec = last_excp_vec;

    asm volatile("int $0x80");
    for (;;) {
    }
}

int main(void)
{
    const uint64_t saved_gsbase = 0xffff888811112222ULL;
    uint32_t max_subleaf7 = 0, feat_7_1_eax = 0;
    uint32_t ebx, ecx, edx;
    uint64_t val = 0, err = 0;
    uint16_t mem_sel = SEL_DATA32_LO | 3;
    bool has_lkgs;
    int vec;

    setup_tables();

    cpuid(7, 0, &max_subleaf7, &ebx, &ecx, &edx);
    if (max_subleaf7 >= 1) {
        cpuid(7, 1, &feat_7_1_eax, &ebx, &ecx, &edx);
    }
    has_lkgs = !!(feat_7_1_eax & CPUID_7_1_EAX_LKGS);
    ml_printf("test-lkgs: lkgs=%d\n", has_lkgs);

    if (!has_lkgs) {
        vec = lkgs_reg_safe(0, &err);
        check(vec == VEC_UD, "LKGS without CPUID -> #UD");
    } else {
        check(wrmsr_safe(MSR_GSBASE, saved_gsbase, &err) == -1,
              "Set GSBASE");
        check(wrmsr_safe(MSR_KERNELGSBASE, 0xdeadbeefcafebabeULL, &err) == -1,
              "Set KERNELGSBASE");

        /* Register operand: base with bit 31 set must zero-extend to 64-bit */
        check((test_gdt[3] & (1ULL << 40)) == 0,
              "GDT[3] Accessed initially 0");
        vec = lkgs_reg_safe(SEL_DATA32_HI | 3, &err);
        check(vec == -1, "LKGS reg valid selector succeeds");
        check(rdmsr_safe(MSR_GSBASE, &val, &err) == -1 &&
              val == saved_gsbase,
              "LKGS preserves GS.base");
        check(rdmsr_safe(MSR_KERNELGSBASE, &val, &err) == -1 &&
              val == 0x0000000087654321ULL,
              "LKGS zero-extends 32-bit base into IA32_KERNEL_GS_BASE");
        check(read_gs_sel() == (SEL_DATA32_HI | 3),
              "LKGS updates GS selector");
        check((test_gdt[3] & (1ULL << 40)) != 0,
              "LKGS sets Accessed bit in GDT descriptor");

        /* Memory operand: lkgs (%rsi) */
        check(wrmsr_safe(MSR_KERNELGSBASE, 0xffffffffffffffffULL, &err) == -1,
              "Seed KERNELGSBASE high bits");
        vec = lkgs_mem_safe(&mem_sel, &err);
        check(vec == -1, "LKGS mem valid selector succeeds");
        check(rdmsr_safe(MSR_GSBASE, &val, &err) == -1 &&
              val == saved_gsbase,
              "LKGS mem preserves GS.base");
        check(rdmsr_safe(MSR_KERNELGSBASE, &val, &err) == -1 &&
              val == 0x0000000012345678ULL,
              "LKGS mem loads base into IA32_KERNEL_GS_BASE");
        check(read_gs_sel() == (SEL_DATA32_LO | 3),
              "LKGS mem updates GS selector");

        /* Null selector: preserves GS.base and zeroes IA32_KERNEL_GS_BASE */
        vec = lkgs_reg_safe(0x0003, &err);
        check(vec == -1, "LKGS null selector 0x0003 succeeds");
        check(rdmsr_safe(MSR_GSBASE, &val, &err) == -1 &&
              val == saved_gsbase,
              "LKGS null preserves GS.base");
        check(rdmsr_safe(MSR_KERNELGSBASE, &val, &err) == -1 && val == 0,
              "LKGS null zeroes IA32_KERNEL_GS_BASE");
        check(read_gs_sel() == 0x0003, "LKGS null updates GS selector");

        /* Descriptor validation fault cases */
        vec = lkgs_reg_safe(0x100, &err);
        check(vec == VEC_GP && err == 0x100, "LKGS out-of-limit -> #GP(sel)");

        vec = lkgs_reg_safe(SEL_DATA_NP | 3, &err);
        check(vec == VEC_NP && err == SEL_DATA_NP,
              "LKGS non-present -> #NP(sel)");

        vec = lkgs_reg_safe(SEL_SYS | 3, &err);
        check(vec == VEC_GP && err == SEL_SYS,
              "LKGS system segment -> #GP(sel)");

        vec = lkgs_reg_safe(SEL_CODE_XO | 3, &err);
        check(vec == VEC_GP && err == SEL_CODE_XO,
              "LKGS execute-only code -> #GP(sel)");

        vec = lkgs_reg_safe(SEL_DATA_DPL0 | 3, &err);
        check(vec == VEC_GP && err == SEL_DATA_DPL0,
              "LKGS DPL<RPL -> #GP(sel)");

        /* Disallowed prefixes -> #UD */
        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0x0f, 0x00, 0xf7\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "D"((uint16_t)0) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "0F 00 /6 without F2 -> #UD");

        /*
         * 66H is a legacy operand-size prefix and does not cause #UD with the
         * mandatory F2H refining prefix (Intel FRED Spec Rev 9.0 Section 9).
         */
        check(wrmsr_safe(MSR_KERNELGSBASE, 0xffffffffffffffffULL, &err) == -1,
              "Seed KERNELGSBASE before 66 F2 LKGS");
        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0x66, 0xf2, 0x0f, 0x00, 0xf7\n" /* 66 lkgs %di */
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "D"((uint16_t)(SEL_DATA32_HI | 3)) : "rsi", "memory");
        check(last_excp_vec == -1, "66 F2 0F 00 /6 succeeds without #UD");
        check(rdmsr_safe(MSR_GSBASE, &val, &err) == -1 &&
              val == saved_gsbase,
              "66 F2 LKGS preserves GS.base");
        check(rdmsr_safe(MSR_KERNELGSBASE, &val, &err) == -1 &&
              val == 0x0000000087654321ULL,
              "66 F2 LKGS loads IA32_KERNEL_GS_BASE");
        check(read_gs_sel() == (SEL_DATA32_HI | 3),
              "66 F2 LKGS updates GS selector");

        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0xf3, 0x0f, 0x00, 0xf7\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "D"((uint16_t)0) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "F3 0F 00 /6 -> #UD");

        last_excp_vec = -1;
        asm volatile(
            "leaq 1f(%%rip), %%rsi\n"
            "movq %%rsi, excp_fixup_rip(%%rip)\n"
            ".byte 0xf0, 0xf2, 0x0f, 0x00, 0xf7\n"
            "1:\n"
            "movq $0, excp_fixup_rip(%%rip)\n"
            : : "D"((uint16_t)0) : "rsi", "memory");
        check(last_excp_vec == VEC_UD, "LOCK F2 0F 00 /6 -> #UD");

        /* CPL > 0 must raise #UD per Intel FRED Specification Section 9 */
        run_in_ring3(ring3_lkgs_entry);
        check(ring3_lkgs_vec == VEC_UD, "Ring-3 LKGS -> #UD");
    }

    if (test_failures) {
        ml_printf("test-lkgs: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-lkgs: PASS\n");
    return 0;
}
