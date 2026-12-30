/*
 * Test CR4.FRED and FRED MSRs (RSP0..3, STKLVLS, SSP0..3, CONFIG)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CPUID_7_1_EAX_FRED      (1U << 17)

#define CR0_PE                  (1ULL << 0)
#define CR0_PG                  (1ULL << 31)
#define CR4_PAE                 (1ULL << 5)
#define CR4_FRED                (1ULL << 32)

#define MSR_EFER                0xc0000080U
#define MSR_EFER_LME            (1ULL << 8)

#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_RSP1      0x000001cdU
#define MSR_IA32_FRED_RSP2      0x000001ceU
#define MSR_IA32_FRED_RSP3      0x000001cfU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_SSP1      0x000001d1U
#define MSR_IA32_FRED_SSP2      0x000001d2U
#define MSR_IA32_FRED_SSP3      0x000001d3U
#define MSR_IA32_FRED_CONFIG    0x000001d4U
#define MSR_IA32_PL0_SSP        0x000006a4U

static uint64_t __attribute__((used)) fred_tmp_rax;

asm(
    ".balign 4096\n"
    "fred_entry_minimal:\n"
    "    hlt\n"
    ".balign 256\n"
    "    movq %rax, fred_tmp_rax(%rip)\n"
    "    movq 0(%rsp), %rax\n"      /* error code */
    "    movq %rax, last_excp_err(%rip)\n"
    "    movq 40(%rsp), %rax\n"     /* fred_ss */
    "    shrq $32, %rax\n"
    "    andq $0xff, %rax\n"
    "    movl %eax, last_excp_vec(%rip)\n"
    "    movq excp_fixup_rip(%rip), %rax\n"
    "    movq $0, excp_fixup_rip(%rip)\n"
    "    movq 32(%rsp), %rsp\n"     /* restore old RSP */
    "    pushq %rax\n"
    "    movq fred_tmp_rax(%rip), %rax\n"
    "    ret\n"
);

static inline uint64_t get_fred_entry_minimal(void)
{
    uint64_t addr;

    asm("leaq fred_entry_minimal(%%rip), %0" : "=r"(addr));
    return addr;
}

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

static void test_cr4_fred(bool has_fred)
{
    uint64_t orig_cr4 = read_cr4();
    uint64_t orig_cr0 = read_cr0();
    uint64_t orig_efer = 0;
    uint64_t err = 0;
    int vec;

    if (!has_fred) {
        vec = write_cr4_safe(orig_cr4 | CR4_FRED, &err);
        check(vec == VEC_GP && err == 0,
              "MOV CR4.FRED=1 without CPUID.FRED -> #GP(0)");
        return;
    }

    vec = wrmsr_safe(MSR_IA32_FRED_CONFIG, get_fred_entry_minimal(), &err);
    check(vec == -1, "WRMSR FRED_CONFIG before enabling CR4.FRED");

    vec = write_cr4_safe(orig_cr4 | CR4_FRED, &err);
    check(vec == -1, "MOV CR4.FRED=1 succeeds in 64-bit mode");
    check((read_cr4() & CR4_FRED) == CR4_FRED,
          "CR4.FRED bit 32 preserved across cpu_x86_update_cr4");

    /* Clearing CR0.PG, CR0.PE, CR4.PAE, or EFER.LME with CR4.FRED=1 -> #GP */
    vec = write_cr0_safe(orig_cr0 & ~CR0_PG, &err);
    check(vec == VEC_GP && err == 0,
          "Clearing CR0.PG with CR4.FRED=1 -> #GP(0)");
    check((read_cr0() & CR0_PG) == CR0_PG, "CR0.PG still set");

    vec = write_cr0_safe(orig_cr0 & ~CR0_PE, &err);
    check(vec == VEC_GP && err == 0,
          "Clearing CR0.PE (with PG=1) under CR4.FRED=1 -> #GP(0)");
    check((read_cr0() & CR0_PE) == CR0_PE, "CR0.PE still set");

    vec = write_cr4_safe((orig_cr4 | CR4_FRED) & ~CR4_PAE, &err);
    check(vec == VEC_GP && err == 0,
          "Clearing CR4.PAE with CR4.FRED=1 -> #GP(0)");

    check(rdmsr_safe(MSR_EFER, &orig_efer, &err) == -1, "RDMSR IA32_EFER");
    vec = wrmsr_safe(MSR_EFER, orig_efer & ~MSR_EFER_LME, &err);
    check(vec == VEC_GP && err == 0,
          "Clearing IA32_EFER.LME with CR4.FRED=1 -> #GP(0)");

    vec = write_cr4_safe(orig_cr4 & ~CR4_FRED, &err);
    check(vec == -1, "Clearing CR4.FRED=0 succeeds");
    check((read_cr4() & CR4_FRED) == 0, "CR4.FRED bit 32 cleared");

    vec = wrmsr_safe(MSR_IA32_FRED_CONFIG, 0, &err);
    check(vec == -1, "Restore FRED_CONFIG to 0");
}

static void test_fred_msrs(bool has_fred, uint32_t vaddr_bits)
{
    static const uint32_t rsp_msrs[4] = {
        MSR_IA32_FRED_RSP0, MSR_IA32_FRED_RSP1,
        MSR_IA32_FRED_RSP2, MSR_IA32_FRED_RSP3
    };
    static const uint32_t ssp_msrs[3] = {
        MSR_IA32_FRED_SSP1, MSR_IA32_FRED_SSP2, MSR_IA32_FRED_SSP3
    };
    static const uint64_t rsvd_cfg_bits[4] = {
        1ULL << 2, 1ULL << 4, 1ULL << 5, 1ULL << 11
    };
    uint64_t canon_lo = (1ULL << (vaddr_bits - 1)) - 0x1000ULL;
    uint64_t canon_hi = (~0ULL << (vaddr_bits - 1)) | 0x1000ULL;
    uint64_t noncanon_lo = 1ULL << (vaddr_bits - 1);
    uint64_t noncanon_hi = (~0ULL << vaddr_bits) | 0x1000ULL;
    uint64_t val = 0, err = 0;
    int vec;

    if (!has_fred) {
        for (int i = 0; i < 4; i++) {
            vec = rdmsr_safe(rsp_msrs[i], &val, &err);
            check(vec == VEC_GP && err == 0, "RDMSR FRED_RSPx w/o FRED -> #GP");
            vec = wrmsr_safe(rsp_msrs[i], 0, &err);
            check(vec == VEC_GP && err == 0, "WRMSR FRED_RSPx w/o FRED -> #GP");
        }
        vec = rdmsr_safe(MSR_IA32_FRED_STKLVLS, &val, &err);
        check(vec == VEC_GP && err == 0, "RDMSR FRED_STKLVLS w/o FRED -> #GP");
        vec = wrmsr_safe(MSR_IA32_FRED_STKLVLS, 0, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_STKLVLS w/o FRED -> #GP");
        for (int i = 0; i < 3; i++) {
            vec = rdmsr_safe(ssp_msrs[i], &val, &err);
            check(vec == VEC_GP && err == 0, "RDMSR FRED_SSPx w/o FRED -> #GP");
            vec = wrmsr_safe(ssp_msrs[i], 0, &err);
            check(vec == VEC_GP && err == 0, "WRMSR FRED_SSPx w/o FRED -> #GP");
        }
        vec = rdmsr_safe(MSR_IA32_PL0_SSP, &val, &err);
        check(vec == VEC_GP && err == 0, "RDMSR PL0_SSP w/o FRED/CET -> #GP");
        vec = wrmsr_safe(MSR_IA32_PL0_SSP, 0, &err);
        check(vec == VEC_GP && err == 0, "WRMSR PL0_SSP w/o FRED/CET -> #GP");
        vec = rdmsr_safe(MSR_IA32_FRED_CONFIG, &val, &err);
        check(vec == VEC_GP && err == 0, "RDMSR FRED_CONFIG w/o FRED -> #GP");
        vec = wrmsr_safe(MSR_IA32_FRED_CONFIG, 0, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_CONFIG w/o FRED -> #GP");
        return;
    }

    /* FRED_RSP0..3 (64-byte aligned, canonical relative to max width) */
    for (int i = 0; i < 4; i++) {
        uint64_t valid_a = (canon_hi + (uint64_t)i * 0x40ULL) & ~0x3fULL;
        uint64_t valid_b = (canon_lo - (uint64_t)i * 0x40ULL) & ~0x3fULL;

        vec = rdmsr_safe(rsp_msrs[i], &val, &err);
        check(vec == -1 && val == 0, "FRED_RSPx reset value is 0");

        vec = wrmsr_safe(rsp_msrs[i], valid_a, &err);
        check(vec == -1, "WRMSR FRED_RSPx valid canonical high");
        vec = rdmsr_safe(rsp_msrs[i], &val, &err);
        check(vec == -1 && val == valid_a, "RDMSR FRED_RSPx matches high");

        vec = wrmsrns_safe(rsp_msrs[i], valid_b, &err);
        check(vec == -1, "WRMSRNS FRED_RSPx valid canonical low");
        vec = rdmsr_safe(rsp_msrs[i], &val, &err);
        check(vec == -1 && val == valid_b, "RDMSR FRED_RSPx matches low");

        vec = wrmsr_safe(rsp_msrs[i], valid_a | 0x20ULL, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_RSPx unaligned -> #GP(0)");
        vec = wrmsrns_safe(rsp_msrs[i], valid_a | 0x01ULL, &err);
        check(vec == VEC_GP && err == 0, "WRMSRNS FRED_RSPx bit0 -> #GP(0)");

        vec = wrmsr_safe(rsp_msrs[i], noncanon_lo, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_RSPx noncanon lo -> #GP");
        vec = wrmsr_safe(rsp_msrs[i], noncanon_hi, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_RSPx noncanon hi -> #GP");

        vec = rdmsr_safe(rsp_msrs[i], &val, &err);
        check(vec == -1 && val == valid_b, "FRED_RSPx preserved after #GP");
    }

    /* FRED_STKLVLS */
    vec = rdmsr_safe(MSR_IA32_FRED_STKLVLS, &val, &err);
    check(vec == -1 && val == 0, "FRED_STKLVLS reset value is 0");
    vec = wrmsr_safe(MSR_IA32_FRED_STKLVLS, 0xdeadbeefcafebabeULL, &err);
    check(vec == -1, "WRMSR FRED_STKLVLS");
    vec = rdmsr_safe(MSR_IA32_FRED_STKLVLS, &val, &err);
    check(vec == -1 && val == 0xdeadbeefcafebabeULL, "RDMSR FRED_STKLVLS");

    /* FRED_SSP1..3 (8-byte aligned) */
    for (int i = 0; i < 3; i++) {
        uint64_t valid = canon_hi + 0x100ULL + (uint64_t)i * 8ULL;

        vec = rdmsr_safe(ssp_msrs[i], &val, &err);
        check(vec == -1 && val == 0, "FRED_SSPx reset value is 0");

        vec = wrmsr_safe(ssp_msrs[i], valid, &err);
        check(vec == -1, "WRMSR FRED_SSPx valid 8B aligned");
        vec = rdmsr_safe(ssp_msrs[i], &val, &err);
        check(vec == -1 && val == valid, "RDMSR FRED_SSPx matches");

        vec = wrmsr_safe(ssp_msrs[i], valid | 0x4ULL, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_SSPx 4B-only -> #GP(0)");
        vec = wrmsr_safe(ssp_msrs[i], noncanon_lo, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_SSPx noncanon -> #GP(0)");
    }

    /* IA32_PL0_SSP / FRED_SSP0 (4-byte aligned per FRED spec Section 4.3) */
    vec = rdmsr_safe(MSR_IA32_PL0_SSP, &val, &err);
    check(vec == -1 && val == 0, "PL0_SSP reset value is 0");
    vec = wrmsr_safe(MSR_IA32_PL0_SSP, canon_hi | 0x4ULL, &err);
    check(vec == -1, "WRMSR PL0_SSP 4B aligned succeeds");
    vec = rdmsr_safe(MSR_IA32_PL0_SSP, &val, &err);
    check(vec == -1 && val == (canon_hi | 0x4ULL), "RDMSR PL0_SSP matches");
    vec = wrmsr_safe(MSR_IA32_PL0_SSP, canon_hi | 0x2ULL, &err);
    check(vec == VEC_GP && err == 0, "WRMSR PL0_SSP bit 1 -> #GP(0)");
    vec = wrmsr_safe(MSR_IA32_PL0_SSP, canon_hi | 0x1ULL, &err);
    check(vec == VEC_GP && err == 0, "WRMSR PL0_SSP bit 0 -> #GP(0)");
    vec = wrmsr_safe(MSR_IA32_PL0_SSP, noncanon_lo, &err);
    check(vec == VEC_GP && err == 0, "WRMSR PL0_SSP noncanon -> #GP(0)");

    /* FRED_CONFIG (reserved bits: 2, 5:4, 11 -> 0x834) */
    vec = rdmsr_safe(MSR_IA32_FRED_CONFIG, &val, &err);
    check(vec == -1 && val == 0, "FRED_CONFIG reset value is 0");
    {
        uint64_t valid_cfg = (canon_hi & ~0xfffULL) | 0x7cbULL;

        vec = wrmsr_safe(MSR_IA32_FRED_CONFIG, valid_cfg, &err);
        check(vec == -1, "WRMSR FRED_CONFIG valid");
        vec = rdmsr_safe(MSR_IA32_FRED_CONFIG, &val, &err);
        check(vec == -1 && val == valid_cfg, "RDMSR FRED_CONFIG matches");

        for (int i = 0; i < 4; i++) {
            vec = wrmsr_safe(MSR_IA32_FRED_CONFIG,
                             (canon_hi & ~0xfffULL) | rsvd_cfg_bits[i], &err);
            check(vec == VEC_GP && err == 0,
                  "WRMSR FRED_CONFIG reserved bit -> #GP(0)");
        }
        vec = wrmsr_safe(MSR_IA32_FRED_CONFIG, noncanon_lo & ~0xfffULL, &err);
        check(vec == VEC_GP && err == 0, "WRMSR FRED_CONFIG noncanon -> #GP");
        vec = rdmsr_safe(MSR_IA32_FRED_CONFIG, &val, &err);
        check(vec == -1 && val == valid_cfg, "FRED_CONFIG preserved after #GP");
    }
}

int main(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t max_subleaf7 = 0, feat_7_1_eax = 0;
    uint32_t vaddr_bits = 48;
    bool has_fred;

    setup_tables();

    cpuid(7, 0, &max_subleaf7, &ebx, &ecx, &edx);
    if (max_subleaf7 >= 1) {
        cpuid(7, 1, &feat_7_1_eax, &ebx, &ecx, &edx);
    }
    cpuid(0x80000008U, 0, &eax, &ebx, &ecx, &edx);
    vaddr_bits = (eax >> 8) & 0xffU;

    has_fred = !!(feat_7_1_eax & CPUID_7_1_EAX_FRED);
    ml_printf("test-fred-msrs: fred=%d vaddr_bits=%u\n", has_fred, vaddr_bits);

    check(vaddr_bits == 48 || vaddr_bits == 57,
          "CPUID(0x80000008) virtual address width is 48 or 57");

    test_cr4_fred(has_fred);
    test_fred_msrs(has_fred, vaddr_bits);

    if (test_failures) {
        ml_printf("test-fred-msrs: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-msrs: PASS\n");
    return 0;
}
