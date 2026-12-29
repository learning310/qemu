/*
 * Test ERETS (Event Return to Supervisor) instruction and CLAC prefix checks.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_STAR                0xc0000081U
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_RSP2      0x000001ceU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define FRED_EVENT_HWEXC        3
#define FRED_EVENT_SWINT        4
#define FRED_EVENT_PRIV_SWEXC   5
#define FRED_EVENT_SWEXC        6

#define FRED_SS_STI             (1ULL << 16)
#define FRED_SS_SWEVENT         (1ULL << 17)
#define FRED_SS_NMI             (1ULL << 18)

#define RFLAGS_CF               (1ULL << 0)
#define RFLAGS_TF               (1ULL << 8)
#define RFLAGS_IF               (1ULL << 9)
#define RFLAGS_DF               (1ULL << 10)
#define RFLAGS_RF               (1ULL << 16)
#define RFLAGS_VM               (1ULL << 17)

#define DR6_BS                  (1ULL << 14)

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
static uint8_t fred_stack2[4096] __attribute__((aligned(64)));
static uint8_t synth_stack[4096] __attribute__((aligned(64)));

static struct fred_frame last_frame;
static int last_from_user;
static uint64_t last_entry_csl;
static uint64_t fred_fixup_rip;
static uint64_t ring3_resume_rsp;
static uint64_t ring3_resume_rip;
static bool ring0_use_erets;
static uint64_t ud2_skip_len;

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

static inline uint64_t fred_ss_vector(uint64_t ss)
{
    return (ss >> 32) & 0xffULL;
}

static inline uint64_t fred_ss_type(uint64_t ss)
{
    return (ss >> 48) & 0xfULL;
}

static void __attribute__((used))
fred_handle_kernel(struct fred_frame *f)
{
    last_from_user = 0;
    last_frame = *f;
    last_entry_csl = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;

    if (fred_fixup_rip) {
        f->rip = fred_fixup_rip;
        /* Clear TF on fixup so returning to test code doesn't re-trap */
        f->rflags &= ~RFLAGS_TF;
        fred_fixup_rip = 0;
        return;
    }

    if (ring0_use_erets && ud2_skip_len) {
        f->rip += ud2_skip_len;
        ud2_skip_len = 0;
        return;
    }

    /* For trap/swint/db round-trip tests, just return via ERETS */
    if (ring0_use_erets) {
        f->rflags &= ~RFLAGS_TF;
        return;
    }

    ml_printf("UNEXPECTED FRED KERNEL EVENT vec=%lu err=0x%lx rip=0x%lx\n",
              (unsigned long)fred_ss_vector(f->ss),
              (unsigned long)f->err, (unsigned long)f->rip);
    asm volatile("out %0, $0xf4" : : "a"((uint16_t)1));
    for (;;) {
        asm volatile("hlt");
    }
}

static void __attribute__((used))
fred_handle_user(struct fred_frame *f)
{
    last_from_user = 1;
    last_frame = *f;
    last_entry_csl = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;

    asm volatile(
        "movq %0, %%rsp\n"
        "jmp *%1\n"
        :
        : "r"(ring3_resume_rsp), "r"(ring3_resume_rip)
        : "memory");
    __builtin_unreachable();
}

asm(
    ".balign 4096\n"
    "fred_erets_entry:\n"
    "    movq %rsp, %rdi\n"
    "    call fred_handle_user\n"
    ".balign 256\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8; pushq %r9; pushq %r10; pushq %r11\n"
    "    leaq 72(%rsp), %rdi\n"
    "    call fred_handle_kernel\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_erets_entry(%%rip), %0" : "=r"(addr));
    return addr;
}

static void set_fred_csl(uint64_t csl)
{
    uint64_t cfg = (get_fred_entry() & ~0xfffULL) | (csl & 3ULL);
    wrmsr(MSR_IA32_FRED_CONFIG, cfg);
}

static int exec_synthetic_erets(const struct fred_frame *frame,
                                bool set_sti_before, bool set_tf_before,
                                uint64_t *post_rflags_out,
                                uint64_t *post_csl_out)
{
    struct fred_frame *local =
        (struct fred_frame *)(synth_stack + sizeof(synth_stack) -
                              sizeof(struct fred_frame));
    uint64_t fault_rsp = 0;
    uint64_t target_rsp = (uint64_t)local;
    uint64_t saved_rsp = 0;
    int faulted = 0;

    *local = *frame;
    last_frame.ss = 0;
    last_frame.err = 0;
    last_frame.rsp = 0;

    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %%rsp, %3\n"
        "leaq 2f(%%rip), %%rax\n"
        "movq %%rax, fred_fixup_rip(%%rip)\n"
        "movq %4, %%rsp\n"
        "testb %5, %5\n"
        "jz 10f\n"
        "cli\n"
        "sti\n"
        "10:\n"
        "testb %6, %6\n"
        "jz 11f\n"
        "pushfq\n"
        "orq $0x100, (%%rsp)\n"
        "popfq\n"
        "11:\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "2:\n"
        "movl $1, %0\n"
        "movq %%rsp, %1\n"
        "movq %3, %%rsp\n"
        "jmp 3f\n"
        "1:\n"
        "movq $0, fred_fixup_rip(%%rip)\n"
        "pushfq\n"
        "popq %2\n"
        "movq %3, %%rsp\n"
        "3:\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        : "+m"(faulted), "=m"(fault_rsp), "=m"(*post_rflags_out),
          "=m"(saved_rsp)
        : "r"(target_rsp), "r"(set_sti_before), "r"(set_tf_before)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    if (post_csl_out) {
        *post_csl_out = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;
    }
    if (faulted) {
        check(fault_rsp == target_rsp,
              "Faulting ERETS leaves RSP unmodified");
    }
    return faulted;
}

static void test_erets_decode_and_priv(void)
{
    uint64_t err = 0;

    /* With CR4.FRED = 0, ERETS must #UD (delivered via IDT) */
    last_excp_vec = -1;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_excp_vec == VEC_UD, "ERETS with CR4.FRED=0 -> #UD");

    /* CLAC with 66 prefix must #UD */
    last_excp_vec = -1;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        ".byte 0x66, 0x0f, 0x01, 0xca\n" /* 66 clac */
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_excp_vec == VEC_UD, "66-prefixed CLAC -> #UD");

    /* Enable CR4.FRED */
    set_fred_csl(0);
    wrmsr(MSR_STAR, (uint64_t)SEL_KCODE << 32);
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    check(write_cr4_safe(read_cr4() | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    /* 66 + F2 0F 01 CA -> #UD */
    last_frame.ss = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, fred_fixup_rip(%%rip)\n"
        ".byte 0x66, 0xf2, 0x0f, 0x01, 0xca\n"
        "1:\n"
        "movq $0, fred_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(fred_ss_vector(last_frame.ss) == VEC_UD, "66-prefixed ERETS -> #UD");

    /* LOCK + F2 0F 01 CA -> #UD */
    last_frame.ss = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, fred_fixup_rip(%%rip)\n"
        ".byte 0xf0, 0xf2, 0x0f, 0x01, 0xca\n"
        "1:\n"
        "movq $0, fred_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(fred_ss_vector(last_frame.ss) == VEC_UD,
          "LOCK-prefixed ERETS -> #UD");

    /* ERETS in Ring 3 with CR4.FRED=1 -> #UD (FRED Spec Section 6.1) */
    {
        uint64_t r3_rsp = (uint64_t)(ring3_stack + sizeof(ring3_stack) - 16);
        uint64_t r3_rip;

        asm("leaq ring3_erets(%%rip), %0" : "=r"(r3_rip));
        last_from_user = 0;
        last_frame.ss = 0;
        set_fred_csl(0);

        asm volatile(
            "pushq %%rbx; pushq %%rbp; pushq %%r12\n"
            "pushq %%r13; pushq %%r14; pushq %%r15\n"
            "movq %%rsp, ring3_resume_rsp(%%rip)\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, ring3_resume_rip(%%rip)\n"
            "pushq %2\n"
            "pushq %0\n"
            "pushq $0x2\n"
            "pushq %3\n"
            "pushq %1\n"
            "pushq $0\n"
            ".byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
            "1:\n"
            "popq %%r15; popq %%r14; popq %%r13\n"
            "popq %%r12; popq %%rbp; popq %%rbx\n"
            :
            : "r"(r3_rsp), "r"(r3_rip), "i"(SEL_UDATA), "i"(SEL_UCODE)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");

        check(last_from_user == 1 && fred_ss_vector(last_frame.ss) == VEC_UD,
              "ERETS in Ring 3 with CR4.FRED=1 -> #UD");
    }
}

asm(
    "ring3_erets:\n"
    "    .byte 0xf2, 0x0f, 0x01, 0xca\n"
);

static void test_erets_roundtrip_and_csl(void)
{
    uint64_t rsp2 = (uint64_t)(fred_stack2 + sizeof(fred_stack2));
    uint64_t rflags_after = 0;
    uint64_t csl_after = 0;

    wrmsr(MSR_IA32_FRED_RSP2, rsp2);
    wrmsr(MSR_IA32_FRED_STKLVLS, (2ULL << (2 * VEC_UD)));
    set_fred_csl(0);
    ring0_use_erets = true;

    /* #UD switches CSL 0->2, handler skips ud2 and ERETS restores CSL=0 */
    ud2_skip_len = 2;
    asm volatile(
        "std\n"
        "stc\n"
        "ud2\n"
        "pushfq\n"
        "popq %0\n"
        "cld\n"
        : "=r"(rflags_after)
        :
        : "cc", "memory");
    csl_after = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;
    check(last_entry_csl == 2, "#UD entered at CSL 2");
    check(csl_after == 0, "ERETS restored CSL 2 -> 0");
    check((rflags_after & (RFLAGS_DF | RFLAGS_CF)) == (RFLAGS_DF | RFLAGS_CF),
          "ERETS restored RFLAGS (DF and CF preserved)");

    /* INT $0x55 round-trip via ERETS */
    last_frame.ss = 0;
    asm volatile("int $0x55" : : : "memory");
    check(fred_ss_type(last_frame.ss) == FRED_EVENT_SWINT &&
          fred_ss_vector(last_frame.ss) == 0x55,
          "INT 0x55 returned cleanly via ERETS");

    /* INT3 round-trip via ERETS */
    last_frame.ss = 0;
    asm volatile(".byte 0xcc" : : : "memory");
    check(fred_ss_type(last_frame.ss) == FRED_EVENT_SWEXC &&
          fred_ss_vector(last_frame.ss) == 3,
          "INT3 returned cleanly via ERETS");

    /* INT1 round-trip via ERETS */
    last_frame.ss = 0;
    asm volatile(".byte 0xf1" : : : "memory");
    check(fred_ss_type(last_frame.ss) == FRED_EVENT_PRIV_SWEXC &&
          fred_ss_vector(last_frame.ss) == 1,
          "INT1 returned cleanly via ERETS");

    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    ring0_use_erets = false;
}

static void test_erets_validation_and_csl_clamp(void)
{
    uint64_t post_rflags = 0;
    uint64_t post_csl = 0;
    struct fred_frame f;
    static const uint64_t bad_rflags[] = {
        0x0ULL,                  /* bit 1 clear */
        0x2ULL | RFLAGS_VM,      /* VM=1 */
        0x2ULL | (1ULL << 3),    /* reserved bit 3 */
        0x2ULL | (1ULL << 5),    /* reserved bit 5 */
        0x2ULL | (1ULL << 15),   /* reserved bit 15 */
        0x2ULL | (1ULL << 22),   /* reserved bit 22 */
        0x2ULL | (1ULL << 63),   /* reserved bit 63 */
    };

    /* Build a valid base frame */
    f = (struct fred_frame){ 0 };
    f.cs = SEL_KCODE;
    f.rflags = 0x2ULL | RFLAGS_CF | RFLAGS_RF;
    f.ss = SEL_KDATA | (0xdeadbeefULL << 32); /* upper 32 bits ignored */

    /*
     * Test CSL clamping (min(CSL, tempCS[17:16])) and upper SS ignore,
     * plus RF=1 restoration via a direct inline-asm ERETS to a known label.
     */
    {
        uint64_t csl_after = 99;
        uint64_t rf_seen = 0;
        struct fred_frame valid = f;
        uint64_t saved_rsp = 0;

        /* CSL=1 with tempCS.SL=3 -> min(1, 3) == 1 */
        set_fred_csl(1);
        valid.cs = SEL_KCODE | (3ULL << 16);
        asm volatile(
            "movq %%rsp, %2\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, 8(%3)\n"
            "movq %%rsp, 32(%3)\n"
            "movq %3, %%rsp\n"
            ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
            "1:\n"
            "pushfq\n"
            "popq %0\n"
            "movq %2, %%rsp\n"
            : "=r"(rf_seen), "=r"(csl_after), "+m"(saved_rsp)
            : "r"(&valid)
            : "rax", "cc", "memory");
        csl_after = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;
        check(csl_after == 1,
              "ERETS clamps CSL via min(CSL=1, tempCS.SL=3) == 1");
        /* Note: pushfq executes with RF=1, then RF clears after pushfq */
        check((rf_seen & RFLAGS_CF) != 0,
              "ERETS ignores tempSS[63:32] and restores RFLAGS");

        /* CSL=2 with tempCS.SL=1 -> min(2, 1) == 1 */
        set_fred_csl(2);
        valid.cs = SEL_KCODE | (1ULL << 16);
        asm volatile(
            "movq %%rsp, %1\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, 8(%2)\n"
            "movq %%rsp, 32(%2)\n"
            "movq %2, %%rsp\n"
            ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
            "1:\n"
            "movq %1, %%rsp\n"
            : "=r"(csl_after), "+m"(saved_rsp)
            : "r"(&valid)
            : "rax", "cc", "memory");
        csl_after = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;
        check(csl_after == 1, "ERETS lowers CSL 2 -> 1");
        set_fred_csl(0);
    }

    /* Faulting validation cases: must #GP(0) and leave RSP and CSL intact */
    set_fred_csl(2);

    /* Non-canonical RIP */
    f = (struct fred_frame){ 0 };
    f.rip = 0x0000800000000000ULL;
    f.cs = SEL_KCODE;
    f.rflags = 0x2;
    f.ss = SEL_KDATA;
    check(exec_synthetic_erets(&f, false, false, &post_rflags, &post_csl) == 1,
          "ERETS non-canonical RIP faults");
    check(fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0 &&
          post_csl == 2,
          "ERETS non-canonical RIP -> #GP(0) preserving CSL");

    /* CS selector mismatch */
    f.rip = get_fred_entry();
    f.cs = SEL_UCODE;
    check(exec_synthetic_erets(&f, false, false,
                               &post_rflags, &post_csl) == 1 &&
          fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0 &&
          post_csl == 2,
          "ERETS CS mismatch -> #GP(0)");

    /* tempCS reserved bit 19 set */
    f.cs = SEL_KCODE | (1ULL << 19);
    check(exec_synthetic_erets(&f, false, false,
                               &post_rflags, &post_csl) == 1 &&
          fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0,
          "ERETS tempCS[19]=1 -> #GP(0)");

    /* SS selector mismatch */
    f.cs = SEL_KCODE;
    f.ss = SEL_UDATA;
    check(exec_synthetic_erets(&f, false, false,
                               &post_rflags, &post_csl) == 1 &&
          fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0,
          "ERETS SS mismatch -> #GP(0)");

    /* tempSS reserved bit 19 set */
    f.ss = SEL_KDATA | (1ULL << 19);
    check(exec_synthetic_erets(&f, false, false,
                               &post_rflags, &post_csl) == 1 &&
          fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0,
          "ERETS tempSS[19]=1 -> #GP(0)");

    /* Invalid RFLAGS values */
    f.ss = SEL_KDATA;
    for (unsigned i = 0; i < sizeof(bad_rflags) / sizeof(bad_rflags[0]); i++) {
        f.rflags = bad_rflags[i];
        check(exec_synthetic_erets(&f, false, false, &post_rflags,
                                   &post_csl) == 1 &&
              fred_ss_vector(last_frame.ss) == VEC_GP && last_frame.err == 0,
              "ERETS invalid RFLAGS -> #GP(0)");
    }

    set_fred_csl(0);
}

static void test_erets_sti_and_single_step(void)
{
    struct fred_frame f;
    uint64_t saved_rsp = 0;
    uint64_t ud2_addr = 0;
    uint64_t nop_addr = 0;

    set_fred_csl(0);
    ring0_use_erets = true;

    /* 1) STI_block=1, IF=1, no prior STI -> next instruction has STI shadow */
    f = (struct fred_frame){ 0 };
    f.cs = SEL_KCODE;
    f.rflags = 0x2ULL | RFLAGS_IF;
    f.ss = SEL_KDATA | FRED_SS_STI;
    last_frame.ss = 0;
    ud2_skip_len = 2;
    asm volatile(
        "cli\n"
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %1\n"
        "movq %%rax, 8(%2)\n"
        "movq %%rsp, 32(%2)\n"
        "movq %2, %%rsp\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "ud2\n"
        "cli\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp), "=m"(ud2_addr)
        : "r"(&f)
        : "rax", "cc", "memory");
    check(fred_ss_vector(last_frame.ss) == VEC_UD &&
          (last_frame.ss & FRED_SS_STI) != 0,
          "ERETS with STI=1 and IF=1 establishes STI shadow");

    /* 2) STI_block=1, IF=0 -> no STI shadow */
    f.rflags = 0x2ULL;
    f.ss = SEL_KDATA | FRED_SS_STI;
    last_frame.ss = 0;
    ud2_skip_len = 2;
    asm volatile(
        "cli\n"
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, 8(%1)\n"
        "movq %%rsp, 32(%1)\n"
        "movq %1, %%rsp\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "ud2\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp)
        : "r"(&f)
        : "rax", "cc", "memory");
    check(fred_ss_vector(last_frame.ss) == VEC_UD &&
          (last_frame.ss & FRED_SS_STI) == 0,
          "ERETS with STI=1 and IF=0 does not establish STI shadow");

    /* 3) STI_block=1, IF=1, but STI shadow already active prior to ERETS */
    f.rflags = 0x2ULL | RFLAGS_IF;
    f.ss = SEL_KDATA | FRED_SS_STI;
    last_frame.ss = 0;
    ud2_skip_len = 2;
    asm volatile(
        "cli\n"
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, 8(%1)\n"
        "movq %%rsp, 32(%1)\n"
        "movq %1, %%rsp\n"
        "sti\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "ud2\n"
        "cli\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp)
        : "r"(&f)
        : "rax", "cc", "memory");
    check(fred_ss_vector(last_frame.ss) == VEC_UD &&
          (last_frame.ss & FRED_SS_STI) == 0,
          "ERETS does not re-establish STI shadow when already in STI shadow");

    /* 4) swevent=1 and newRFLAGS.TF=1 -> immediate #DB at target RIP */
    f.rflags = 0x2ULL | RFLAGS_TF;
    f.ss = SEL_KDATA | FRED_SS_SWEVENT;
    last_frame.ss = 0;
    last_frame.rip = 0;
    last_frame.edata = 0;
    ud2_skip_len = 0;
    asm volatile(
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %1\n"
        "movq %%rax, 8(%2)\n"
        "movq %%rsp, 32(%2)\n"
        "movq %2, %%rsp\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "nop\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp), "=m"(nop_addr)
        : "r"(&f)
        : "rax", "cc", "memory");
    check(fred_ss_vector(last_frame.ss) == 1 &&
          last_frame.edata == DR6_BS &&
          last_frame.rip == nop_addr,
          "ERETS with swevent=1 and TF=1 pends #DB at target RIP");

    /* 5) swevent=0 and newRFLAGS.TF=1 -> #DB AFTER target nop (nop_addr + 1) */
    f.rflags = 0x2ULL | RFLAGS_TF;
    f.ss = SEL_KDATA;
    last_frame.ss = 0;
    last_frame.rip = 0;
    last_frame.edata = 0;
    asm volatile(
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %1\n"
        "movq %%rax, 8(%2)\n"
        "movq %%rsp, 32(%2)\n"
        "movq %2, %%rsp\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "nop\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp), "=m"(nop_addr)
        : "r"(&f)
        : "rax", "cc", "memory");
    check(fred_ss_vector(last_frame.ss) == 1 &&
          last_frame.edata == DR6_BS &&
          last_frame.rip == nop_addr + 1,
          "ERETS with swevent=0 and TF=1 traps after first target insn");

    ring0_use_erets = false;
}

static void test_erets_old_tf(void)
{
    struct {
        uint64_t scratch;
        struct fred_frame f;
    } frame_buf;
    uint64_t saved_rsp = 0;
    uint64_t nop_addr = 0;

    set_fred_csl(0);
    ring0_use_erets = true;

    frame_buf.scratch = 0;
    frame_buf.f = (struct fred_frame){ 0 };
    frame_buf.f.cs = SEL_KCODE;
    frame_buf.f.rflags = 0x2ULL; /* new TF = 0 */
    frame_buf.f.ss = SEL_KDATA;  /* swevent = 0 */
    last_frame.ss = 0;
    last_frame.rip = 0;
    last_frame.edata = 0;
    ud2_skip_len = 0;

    /*
     * Switch to &frame_buf.f, push RFLAGS|TF into frame_buf.scratch just below
     * frame_buf.f, popfq (restoring RSP to &frame_buf.f with TF=1 for the
     * immediately following ERETS), then ERETS.
     */
    asm volatile(
        "movq %%rsp, %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %1\n"
        "movq %%rax, 8(%2)\n"
        "movq %%rsp, 32(%2)\n"
        "pushfq\n"
        "popq %%rcx\n"
        "orq $0x100, %%rcx\n"
        "movq %2, %%rsp\n"
        "pushq %%rcx\n"
        "popfq\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "nop\n"
        "movq %0, %%rsp\n"
        : "+m"(saved_rsp), "=m"(nop_addr)
        : "r"(&frame_buf.f)
        : "rax", "rcx", "cc", "memory");

    check(fred_ss_vector(last_frame.ss) == 1 &&
          last_frame.edata == DR6_BS &&
          last_frame.rip == nop_addr,
          "ERETS executed with TF=1 pends #DB at target RIP");
    check(saved_rsp == frame_buf.f.rsp,
          "ERETS old-TF test preserves saved_rsp");

    /*
     * ERETS single-step must run check_hw_breakpoints():
     * 1) Stale DR6[3:0] bits are cleared when no breakpoint matched.
     * 2) A DR0 data watchpoint hit on [RSP+8] merges B0 with DR6_BS.
     */
    frame_buf.f = (struct fred_frame){ 0 };
    frame_buf.f.cs = SEL_KCODE;
    frame_buf.f.rflags = 0x2ULL | RFLAGS_TF;
    frame_buf.f.ss = SEL_KDATA | FRED_SS_SWEVENT;
    last_frame.ss = 0;
    last_frame.edata = 0;
    {
        uint64_t dr6_val = 0xffff0ff0ULL | 0xfULL;

        asm volatile("movq %0, %%dr6" : : "r"(dr6_val) : "memory");
        asm volatile(
            "movq %%rsp, %0\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, 8(%1)\n"
            "movq %%rsp, 32(%1)\n"
            "movq %1, %%rsp\n"
            ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
            "1:\n"
            "nop\n"
            "movq %0, %%rsp\n"
            : "+m"(saved_rsp)
            : "r"(&frame_buf.f)
            : "rax", "cc", "memory");
        asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
        check(fred_ss_vector(last_frame.ss) == 1 &&
              last_frame.edata == DR6_BS &&
              (dr6_val & 0xfULL) == 0,
              "ERETS single-step clears stale DR6[3:0]");

        /* Watchpoint DR0 (4-byte RW) on &frame_buf.f.rip ([RSP+8]) */
        last_frame.ss = 0;
        last_frame.edata = 0;
        asm volatile(
            "movq %0, %%dr0\n"
            "movq $0x000f0002, %%rax\n"
            "movq %%rax, %%dr7\n"
            :
            : "r"((uint64_t)&frame_buf.f.rip)
            : "rax", "memory");
        asm volatile(
            "movq %%rsp, %0\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, 8(%1)\n"
            "movq %%rsp, 32(%1)\n"
            "movq %1, %%rsp\n"
            ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
            "1:\n"
            "nop\n"
            "movq %0, %%rsp\n"
            : "+m"(saved_rsp)
            : "r"(&frame_buf.f)
            : "rax", "cc", "memory");
        asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
        asm volatile("xorq %%rax, %%rax; movq %%rax, %%dr7" : : : "rax");
        check(fred_ss_vector(last_frame.ss) == 1 &&
              last_frame.edata == (DR6_BS | 1ULL) &&
              (dr6_val & (DR6_BS | 1ULL)) == (DR6_BS | 1ULL),
              "ERETS single-step merges DR0 watchpoint hit with BS");

    }

    /*
     * Per-qword canonical check order: [RSP+8] is canonical & unmapped while
     * [RSP+40] crosses into non-canonical space -> #PF on [RSP+8], not #SS(0).
     */
    ring0_use_erets = false;
    {
        uint64_t split_rsp = 0x00007fffffffffe8ULL;
        uint64_t fault_rsp = 0;

        wrmsr(MSR_IA32_FRED_RSP2,
              (uint64_t)(fred_stack2 + sizeof(fred_stack2)));
        wrmsr(MSR_IA32_FRED_STKLVLS,
              (2ULL << (2 * 12)) | (2ULL << (2 * 14)));
        set_fred_csl(0);

        last_frame = (struct fred_frame){ 0 };
        asm volatile(
            "movq %%rsp, %0\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, fred_fixup_rip(%%rip)\n"
            "movq %2, %%rsp\n"
            ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
            "1:\n"
            "movq %%rsp, %1\n"
            "movq %0, %%rsp\n"
            "movq $0, fred_fixup_rip(%%rip)\n"
            : "+m"(saved_rsp), "=m"(fault_rsp)
            : "r"(split_rsp)
            : "rax", "memory");
        wrmsr(MSR_IA32_FRED_STKLVLS, 0);
        set_fred_csl(0);
        check(fred_ss_vector(last_frame.ss) == 14 &&
              last_frame.edata == split_rsp + 8 &&
              fault_rsp == split_rsp,
              "ERETS unmapped [RSP+8] before non-canonical [RSP+40] -> #PF");
    }
}


static void test_erets_single_step_inst_bp(void)
{
    struct fred_frame f = { 0 };
    uint64_t saved_rsp = 0;
    uint64_t dr6_val = 0;

    set_fred_csl(0);
    ring0_use_erets = true;
    ud2_skip_len = 0;

    /*
     * Instruction breakpoint (DR7_TYPE_BP_INST) on new_rip must not be
     * merged into the single-step #DB raised by ERETS.
     */
    f.cs = SEL_KCODE;
    f.rflags = 0x2ULL | RFLAGS_TF | (1ULL << 16); /* TF | RF */
    f.ss = SEL_KDATA | FRED_SS_SWEVENT;
    last_frame.ss = 0;
    last_frame.edata = 0;
    asm volatile(
        "movq %%rsp, %0\n"
        "leaq 2f(%%rip), %%rax\n"
        "movq %%rax, fred_fixup_rip(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %%dr0\n"
        "xorq %%rcx, %%rcx\n"
        "movq %%rcx, %%dr6\n"
        "movq $0x2, %%rcx\n"
        "movq %%rcx, %%dr7\n"
        "movq %%rax, 8(%1)\n"
        "movq %%rsp, 32(%1)\n"
        "movq %1, %%rsp\n"
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
        "1:\n"
        "nop\n"
        "2:\n"
        "movq %0, %%rsp\n"
        "movq $0, fred_fixup_rip(%%rip)\n"
        : "+m"(saved_rsp)
        : "r"(&f)
        : "rax", "rcx", "cc", "memory");
    asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
    asm volatile("xorq %%rax, %%rax; movq %%rax, %%dr7" : : : "rax");
    ring0_use_erets = false;
    check(fred_ss_vector(last_frame.ss) == 1 &&
          last_frame.edata == DR6_BS &&
          (dr6_val & 0xfULL) == 0,
          "ERETS single-step does not merge inst BP at new_rip");
}

int main(void)
{
    uint64_t orig_cr4;
    uint64_t err = 0;

    setup_tables();
    orig_cr4 = read_cr4();

    test_erets_decode_and_priv();
    test_erets_roundtrip_and_csl();
    test_erets_validation_and_csl_clamp();
    test_erets_sti_and_single_step();
    test_erets_old_tf();
    test_erets_single_step_inst_bp();

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-erets: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-erets: PASS\n");
    return 0;
}
