/*
 * Test SYSCALL and SYSENTER behavior under CR4.FRED = 1 across 64-bit,
 * compatibility, Ring 0, Ring 3, and both AMD and Intel CPU vendors
 * (Intel FRED Specification, Section 8.4).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_IA32_SYSENTER_CS    0x00000174U
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U
#define MSR_EFER                0xc0000080U
#define MSR_STAR                0xc0000081U
#define MSR_GS_BASE             0xc0000101U
#define MSR_KERNEL_GS_BASE      0xc0000102U

#define EFER_SCE                (1ULL << 0)

#define FRED_EVENT_TYPE_HWEXC   3
#define FRED_EVENT_TYPE_OTHER   7
#define FRED_VEC_SYSCALL        1
#define FRED_VEC_SYSENTER       2

#define FRED_SS_SWEVENT         (1ULL << 17)
#define FRED_SS_L               (1ULL << 57)

#define RFLAGS_TF               (1ULL << 8)

/* STAR user selectors */
#define SEL_STAR_CS32           0x1b /* STAR[63:48] */
#define SEL_STAR_SS             0x23 /* STAR[63:48] + 8 */
#define SEL_STAR_CS64           0x2b /* STAR[63:48] + 16 */

struct fred_frame {
    uint64_t err;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
    uint64_t edata;
    uint64_t resv;
};

static uint8_t fred_stack0[4096] __attribute__((aligned(64)));
static uint8_t user_stack[4096] __attribute__((aligned(64)));

static struct fred_frame last_r0_frame;
static struct fred_frame last_r3_frame;
static int r0_event_count;
static int r3_event_count;
static uint64_t r0_resume_rsp;
static uint64_t r0_resume_rip;
static uint64_t r3_gs_in_kernel;
static uint64_t r3_kgs_in_kernel;
static uint64_t r3_rax_in_kernel;
static bool r3_roundtrip_return;
static uint64_t r3_user_seen_rax;

static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;

    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

static inline void wrmsr(uint32_t msr, uint64_t val)
{
    asm volatile("wrmsr"
                 :
                 : "c"(msr), "a"((uint32_t)val), "d"((uint32_t)(val >> 32)));
}

static inline uint32_t fred_ss_vector(uint64_t ss)
{
    return (uint32_t)((ss >> 32) & 0xffULL);
}

static inline uint32_t fred_ss_type(uint64_t ss)
{
    return (uint32_t)((ss >> 48) & 0xfULL);
}

static inline uint32_t fred_ss_insnlen(uint64_t ss)
{
    return (uint32_t)((ss >> 60) & 0xfULL);
}

static void __attribute__((used))
fred_r0_handler(struct fred_frame *f)
{
    last_r0_frame = *f;
    r0_event_count++;
}

static uint64_t __attribute__((used))
fred_r3_handler(struct fred_frame *f, uint64_t user_rax)
{
    last_r3_frame = *f;
    r3_event_count++;
    r3_gs_in_kernel = rdmsr(MSR_GS_BASE);
    r3_kgs_in_kernel = rdmsr(MSR_KERNEL_GS_BASE);
    r3_rax_in_kernel = user_rax;

    if (r3_roundtrip_return &&
        fred_ss_type(f->ss) == FRED_EVENT_TYPE_OTHER &&
        fred_ss_vector(f->ss) == FRED_VEC_SYSCALL) {
        r3_roundtrip_return = false;
        return 0x123456789abcdef0ULL;
    }

    asm volatile(
        "movq %0, %%rsp\n"
        "jmp *%1\n"
        :
        : "r"(r0_resume_rsp), "r"(r0_resume_rip)
        : "memory");
    __builtin_unreachable();
}

asm(
    ".balign 4096\n"
    "fred_syscall_entry:\n"
    "    movq %rsp, %rdi\n"
    "    movq %rax, %rsi\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8; pushq %r9; pushq %r10; pushq %r11\n"
    "    call fred_r3_handler\n"
    "    movq %rax, 64(%rsp)\n" /* return value into saved %rax */
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
    ".balign 256\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8; pushq %r9; pushq %r10; pushq %r11\n"
    "    leaq 72(%rsp), %rdi\n"
    "    call fred_r0_handler\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_syscall_entry(%%rip), %0" : "=r"(addr));
    return addr;
}

static void run_user_via_eretu(uint64_t rip, uint16_t cs, uint64_t rflags)
{
    struct fred_frame f = {
        .rip = rip,
        .cs = cs,
        .rflags = rflags,
        .rsp = (uint64_t)(user_stack + sizeof(user_stack) - 16),
        .ss = SEL_STAR_SS,
    };

    r3_event_count = 0;
    last_r3_frame = (struct fred_frame){ 0 };

    asm volatile(
        "pushq %%rbx; pushq %%rbp; pushq %%r12\n"
        "pushq %%r13; pushq %%r14; pushq %%r15\n"
        "movq %%rsp, r0_resume_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_resume_rip(%%rip)\n"
        "movq %0, %%rsp\n"
        ".byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
        "1:\n"
        "popq %%r15; popq %%r14; popq %%r13\n"
        "popq %%r12; popq %%rbp; popq %%rbx\n"
        :
        : "r"(&f)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
}

/* Ring-3 instruction snippets */
asm(
    "r3_syscall_64:\n"
    "    movq $0x42, %rax\n"
    "r3_syscall_insn:\n"
    "    syscall\n"
    "    movq %rax, r3_user_seen_rax(%rip)\n"
    "    int $0x80\n"

    "r3_syscall_prefixed:\n"
    "    .byte 0x66, 0x0f, 0x05\n" /* 3-byte prefixed syscall */

    "r3_syscall_compat:\n"
    "    .byte 0x0f, 0x05\n" /* syscall in compat mode -> #UD */

    "r3_sysenter_insn:\n"
    "    .byte 0x0f, 0x34\n" /* sysenter (valid in 64-bit & compat) */

    "r3_sysenter_prefixed:\n"
    "    .byte 0x66, 0x0f, 0x34\n" /* 3-byte prefixed sysenter */
);

static inline uint64_t sym_r3_syscall_64(void)
{
    uint64_t a;
    asm("leaq r3_syscall_64(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_syscall_insn(void)
{
    uint64_t a;
    asm("leaq r3_syscall_insn(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_syscall_prefixed(void)
{
    uint64_t a;
    asm("leaq r3_syscall_prefixed(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_syscall_compat(void)
{
    uint64_t a;
    asm("leaq r3_syscall_compat(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_sysenter_insn(void)
{
    uint64_t a;
    asm("leaq r3_sysenter_insn(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_sysenter_prefixed(void)
{
    uint64_t a;
    asm("leaq r3_sysenter_prefixed(%%rip), %0" : "=r"(a));
    return a;
}

static bool is_intel_vendor(void)
{
    uint32_t eax, ebx, ecx, edx;

    cpuid(0, 0, &eax, &ebx, &ecx, &edx);
    return ebx == 0x756e6547U && edx == 0x49656e69U && ecx == 0x6c65746eU;
}

int main(void)
{
    const uint64_t kgs_val = 0x1122334455667788ULL;
    const uint64_t ugs_val = 0xaabbccddeeff0011ULL;
    uint64_t orig_cr4, orig_efer, err = 0;
    bool intel;

    setup_tables();
    orig_cr4 = read_cr4();
    orig_efer = rdmsr(MSR_EFER);
    intel = is_intel_vendor();

    /* Ensure EFER.SCE = 0 and IA32_SYSENTER_CS = 0 before enabling FRED */
    wrmsr(MSR_EFER, orig_efer & ~EFER_SCE);
    wrmsr(MSR_IA32_SYSENTER_CS, 0);

    /* Legacy CR4.FRED = 0 regression checks */
    last_excp_vec = -1;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        "syscall\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_excp_vec == VEC_UD,
          "CR4.FRED=0: SYSCALL with EFER.SCE=0 -> #UD");

    last_excp_vec = -1;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        ".byte 0x0f, 0x34\n" /* sysenter */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_excp_vec == (intel ? VEC_GP : VEC_UD),
          "CR4.FRED=0: 64-bit SYSENTER with SYSENTER_CS=0 matches vendor");

    /* Enable CR4.FRED with EFER.SCE still 0 and SYSENTER_CS still 0 */
    wrmsr(MSR_STAR, ((uint64_t)SEL_STAR_CS32 << 48) |
                    ((uint64_t)SEL_KCODE << 32));
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry() & ~0xfffULL);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    /* 1) Ring-3 64-bit SYSCALL + ERETU roundtrip (EFER.SCE = 0!) */
    wrmsr(MSR_GS_BASE, kgs_val);
    wrmsr(MSR_KERNEL_GS_BASE, ugs_val);
    r3_user_seen_rax = 0;
    r3_roundtrip_return = true;
    run_user_via_eretu(sym_r3_syscall_64(), SEL_STAR_CS64, 0x2ULL);
    /*
     * First event was SYSCALL (handled + returned via ERETU with new RAX),
     * second event was INT 0x80 after user stored RAX.
     */
    check(r3_event_count == 2 &&
          r3_user_seen_rax == 0x123456789abcdef0ULL,
          "Ring-3 64-bit SYSCALL + ERETU roundtrip with EFER.SCE=0");

    /* Inspect single SYSCALL frame directly */
    wrmsr(MSR_GS_BASE, kgs_val);
    wrmsr(MSR_KERNEL_GS_BASE, ugs_val);
    r3_roundtrip_return = false;
    run_user_via_eretu(sym_r3_syscall_64(), SEL_STAR_CS64, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSCALL &&
          (last_r3_frame.ss & FRED_SS_SWEVENT) != 0 &&
          (last_r3_frame.ss & FRED_SS_L) != 0 &&
          fred_ss_insnlen(last_r3_frame.ss) == 2 &&
          last_r3_frame.rip == sym_r3_syscall_insn() + 2 &&
          last_r3_frame.err == 0 &&
          last_r3_frame.edata == 0 &&
          r3_rax_in_kernel == 0x42 &&
          r3_gs_in_kernel == kgs_val &&
          r3_kgs_in_kernel == ugs_val,
          "Ring-3 64-bit SYSCALL FRED frame fields & GS swap");

    /* 2) Ring-3 64-bit SYSCALL with TF=1 must NOT pend #DB in kernel */
    run_user_via_eretu(sym_r3_syscall_insn(), SEL_STAR_CS64,
                       0x2ULL | RFLAGS_TF);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSCALL &&
          (last_r3_frame.rflags & RFLAGS_TF) != 0,
          "Ring-3 SYSCALL with TF=1 delivers SYSCALL cleanly without #DB");

    /* 3) Prefixed 64-bit SYSCALL records insnlen=3 */
    run_user_via_eretu(sym_r3_syscall_prefixed(), SEL_STAR_CS64, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSCALL &&
          fred_ss_insnlen(last_r3_frame.ss) == 3 &&
          last_r3_frame.rip == sym_r3_syscall_prefixed() + 3,
          "Prefixed 64-bit SYSCALL records insnlen=3");

    /* 4) Ring-0 64-bit SYSCALL -> Ring-0 FRED entry (+256) + ERETS */
    {
        uint64_t next_rip = 0;

        r0_event_count = 0;
        last_r0_frame = (struct fred_frame){ 0 };
        asm volatile(
            "leaq 1f(%%rip), %0\n"
            "syscall\n"
            "1:\n"
            : "=r"(next_rip)
            :
            : "memory");
        check(r0_event_count == 1 &&
              fred_ss_type(last_r0_frame.ss) == FRED_EVENT_TYPE_OTHER &&
              fred_ss_vector(last_r0_frame.ss) == FRED_VEC_SYSCALL &&
              (last_r0_frame.ss & FRED_SS_SWEVENT) != 0 &&
              (last_r0_frame.ss & FRED_SS_L) != 0 &&
              fred_ss_insnlen(last_r0_frame.ss) == 2 &&
              last_r0_frame.rip == next_rip,
              "Ring-0 64-bit SYSCALL delivers FRED OTHER(1) and returns ERETS");
    }

    /* 5) Compat-mode Ring-3 SYSCALL -> #UD (Intel FRED Spec Rev 9.0 8.4) */
    run_user_via_eretu(sym_r3_syscall_compat(), SEL_STAR_CS32, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r3_frame.ss) == VEC_UD &&
          (last_r3_frame.ss & FRED_SS_L) == 0,
          "Compat-mode Ring-3 SYSCALL with CR4.FRED=1 -> #UD");

    /* 6) Ring-3 64-bit SYSENTER with SYSENTER_CS=0 (both AMD and Intel) */
    run_user_via_eretu(sym_r3_sysenter_insn(), SEL_STAR_CS64, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSENTER &&
          (last_r3_frame.ss & FRED_SS_SWEVENT) != 0 &&
          (last_r3_frame.ss & FRED_SS_L) != 0 &&
          fred_ss_insnlen(last_r3_frame.ss) == 2 &&
          last_r3_frame.rip == sym_r3_sysenter_insn() + 2,
          "Ring-3 64-bit SYSENTER delivers FRED OTHER(2) with SYSENTER_CS=0");

    /* 7) Ring-3 compat-mode SYSENTER with SYSENTER_CS=0 */
    run_user_via_eretu(sym_r3_sysenter_insn(), SEL_STAR_CS32, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSENTER &&
          (last_r3_frame.ss & FRED_SS_SWEVENT) != 0 &&
          (last_r3_frame.ss & FRED_SS_L) == 0 &&
          fred_ss_insnlen(last_r3_frame.ss) == 2 &&
          last_r3_frame.rip == sym_r3_sysenter_insn() + 2,
          "Ring-3 compat SYSENTER delivers FRED OTHER(2) with L=0");

    /* 8) Prefixed compat SYSENTER records insnlen=3 */
    run_user_via_eretu(sym_r3_sysenter_prefixed(), SEL_STAR_CS32, 0x2ULL);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_OTHER &&
          fred_ss_vector(last_r3_frame.ss) == FRED_VEC_SYSENTER &&
          fred_ss_insnlen(last_r3_frame.ss) == 3 &&
          last_r3_frame.rip == sym_r3_sysenter_prefixed() + 3,
          "Prefixed compat SYSENTER records insnlen=3");

    /* 9) Ring-0 64-bit SYSENTER -> Ring-0 FRED entry (+256) + ERETS */
    {
        uint64_t next_rip = 0;

        r0_event_count = 0;
        last_r0_frame = (struct fred_frame){ 0 };
        asm volatile(
            "leaq 1f(%%rip), %0\n"
            ".byte 0x0f, 0x34\n" /* sysenter */
            "1:\n"
            : "=r"(next_rip)
            :
            : "memory");
        check(r0_event_count == 1 &&
              fred_ss_type(last_r0_frame.ss) == FRED_EVENT_TYPE_OTHER &&
              fred_ss_vector(last_r0_frame.ss) == FRED_VEC_SYSENTER &&
              (last_r0_frame.ss & FRED_SS_SWEVENT) != 0 &&
              (last_r0_frame.ss & FRED_SS_L) != 0 &&
              fred_ss_insnlen(last_r0_frame.ss) == 2 &&
              last_r0_frame.rip == next_rip,
              "Ring-0 64-bit SYSENTER delivers FRED OTHER(2) & returns ERETS");
    }

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");
    wrmsr(MSR_EFER, orig_efer);

    if (test_failures) {
        ml_printf("test-fred-syscall: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-syscall: PASS\n");
    return 0;
}
