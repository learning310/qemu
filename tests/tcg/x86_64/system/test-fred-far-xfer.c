/*
 * Test FRED restrictions on IRET, far RET, far CALL, and far JMP
 * (Intel FRED Specification, Section 8.2).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_STAR                0xc0000081U
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define FRED_EVENT_TYPE_SWINT   4
#define FRED_SS_L               (1ULL << 57)

/* Custom GDT selectors */
#define FGDT_KCODE64            0x08 /* idx 1: 64-bit Ring-0 code */
#define FGDT_KDATA              0x10 /* idx 2: Ring-0 data */
#define FGDT_KCODE32            0x18 /* idx 3: 32-bit compat Ring-0 code */
#define FGDT_KCODE32_NP         0x20 /* idx 4: non-present compat R0 code */
#define FGDT_UCODE32            0x2b /* idx 5, RPL=3: compat Ring-3 code */
#define FGDT_UDATA              0x33 /* idx 6, RPL=3: Ring-3 data */
#define FGDT_UCODE64            0x3b /* idx 7, RPL=3: 64-bit Ring-3 code */
#define FGDT_CALLGATE           0x40 /* idx 8..9: 64-bit call gate (DPL=3) */
#define FGDT_TSS                0x50 /* idx 10..11: 64-bit TSS */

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

struct far_ptr64 {
    uint64_t off;
    uint16_t sel;
} __attribute__((packed));

static uint64_t fred_gdt[12] __attribute__((aligned(16)));
static uint8_t fred_stack0[4096] __attribute__((aligned(64)));
static uint8_t user_stack[4096] __attribute__((aligned(64)));

static struct fred_frame last_r0_frame;
static struct fred_frame last_r3_frame;
static int r0_event_count;
static int r3_event_count;
static uint64_t r0_fixup_rip;
static uint64_t r0_fixup_rsp;
static uint64_t r0_resume_rsp;
static uint64_t r0_resume_rip;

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

static void __attribute__((used))
fred_r0_handler(struct fred_frame *f)
{
    last_r0_frame = *f;
    r0_event_count++;
    if (r0_fixup_rip) {
        f->rip = r0_fixup_rip;
        if (r0_fixup_rsp) {
            f->rsp = r0_fixup_rsp;
            r0_fixup_rsp = 0;
        }
        r0_fixup_rip = 0;
        return;
    }
    ml_printf("UNEXPECTED R0 FRED EVENT vec=%u err=0x%lx\n",
              fred_ss_vector(f->ss), (unsigned long)f->err);
    asm volatile("out %0, $0xf4" : : "a"((uint16_t)1));
    for (;;) {
        asm volatile("hlt");
    }
}

static void __attribute__((used))
fred_r3_handler(struct fred_frame *f)
{
    last_r3_frame = *f;
    r3_event_count++;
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
    "fred_far_entry:\n"
    "    movq %rsp, %rdi\n"
    "    call fred_r3_handler\n"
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
    uint64_t a;

    asm("leaq fred_far_entry(%%rip), %0" : "=r"(a));
    return a;
}

static void callgate_target(void)
{
    asm volatile("ud2");
}

static void setup_far_gdt(void)
{
    uint64_t tss_base = (uint64_t)&test_tss;
    uint32_t tss_limit = sizeof(test_tss) - 1;
    uint64_t cg_off = (uint64_t)callgate_target;
    struct desc_ptr gdtr;

    fred_gdt[0] = 0;
    /* 0x08: 64-bit Ring-0 code (L=1, D=0, DPL=0) */
    fred_gdt[1] = make_seg_desc(0, 0xfffff, 0x9b, 0xa);
    /* 0x10: Ring-0 data */
    fred_gdt[2] = make_seg_desc(0, 0xfffff, 0x93, 0xc);
    /* 0x18: 32-bit compat Ring-0 code (L=0, D=1, DPL=0) */
    fred_gdt[3] = make_seg_desc(0, 0xfffff, 0x9b, 0xc);
    /* 0x20: Non-present compat Ring-0 code (L=0, P=0, DPL=0) */
    fred_gdt[4] = make_seg_desc(0, 0xfffff, 0x1b, 0xc);
    /* 0x2b: 32-bit compat Ring-3 code (L=0, D=1, DPL=3) */
    fred_gdt[5] = make_seg_desc(0, 0xfffff, 0xfb, 0xc);
    /* 0x33: Ring-3 data */
    fred_gdt[6] = make_seg_desc(0, 0xfffff, 0xf3, 0xc);
    /* 0x3b: 64-bit Ring-3 code (L=1, D=0, DPL=3) */
    fred_gdt[7] = make_seg_desc(0, 0xfffff, 0xfb, 0xa);
    /* 0x40: 64-bit Call Gate (type=12, S=0, DPL=3, P=1 -> 0xec) */
    fred_gdt[8] = (cg_off & 0xffffULL) |
                  ((uint64_t)FGDT_KCODE64 << 16) |
                  (0xecULL << 40) |
                  (((cg_off >> 16) & 0xffffULL) << 48);
    fred_gdt[9] = cg_off >> 32;
    /* 0x50: 64-bit TSS */
    fred_gdt[10] = make_seg_desc((uint32_t)tss_base, tss_limit, 0x89, 0x0);
    fred_gdt[11] = tss_base >> 32;

    gdtr.limit = sizeof(fred_gdt) - 1;
    gdtr.base = (uint64_t)fred_gdt;
    asm volatile("lgdt %0" : : "m"(gdtr));
    asm volatile(
        "pushq %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "lretq\n"
        "1:\n"
        "movw %1, %%ax\n"
        "movw %%ax, %%ds\n"
        "movw %%ax, %%es\n"
        "movw %%ax, %%ss\n"
        : : "i"(FGDT_KCODE64), "i"(FGDT_KDATA) : "rax", "memory");
    asm volatile("ltr %0" : : "r"((uint16_t)FGDT_TSS));
}

static void run_user_via_eretu(uint64_t rip, uint16_t cs)
{
    struct fred_frame f = {
        .rip = rip,
        .cs = cs,
        .rflags = 0x2ULL,
        .rsp = (uint64_t)(user_stack + sizeof(user_stack) - 16),
        .ss = FGDT_UDATA,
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

static struct far_ptr64 r3_cg_ptr __attribute__((used)) = {
    .off = 0,
    .sel = FGDT_CALLGATE | 3,
};

/* Ring-3 test snippets */
asm(
    /* Ring 3 64-bit -> compat via lretq (allowed by FRED Spec Section 8.2) */
    "r3_lret_to_compat:\n"
    "    pushq $0x2b\n" /* FGDT_UCODE32 */
    "    leaq r3_compat_int(%rip), %rax\n"
    "    pushq %rax\n"
    "    lretq\n"
    "r3_compat_int:\n"
    "    int $0x55\n"

    /* Ring 3 64-bit -> compat via iretq (allowed by FRED Spec Section 8.2) */
    "r3_iret_to_compat:\n"
    "    movq %rsp, %rax\n"
    "    pushq $0x33\n" /* FGDT_UDATA */
    "    pushq %rax\n"
    "    pushq $0x2\n"
    "    pushq $0x2b\n" /* FGDT_UCODE32 */
    "    leaq r3_compat_int(%rip), %rax\n"
    "    pushq %rax\n"
    "    iretq\n"

    /* Ring 3 call gate -> #GP(FGDT_CALLGATE) */
    "r3_lcall_gate:\n"
    "    rex64 lcall *r3_cg_ptr(%rip)\n"
);

static inline uint64_t sym_r3_lret_to_compat(void)
{
    uint64_t a;
    asm("leaq r3_lret_to_compat(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_iret_to_compat(void)
{
    uint64_t a;
    asm("leaq r3_iret_to_compat(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_lcall_gate(void)
{
    uint64_t a;
    asm("leaq r3_lcall_gate(%%rip), %0" : "=r"(a));
    return a;
}

static void test_ring0_allowed_same_cpl_64bit(void)
{
    /* 1) Ring-0 iretq to self (like Linux sync_core()) must still work */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, %%rax\n"
        "pushq %0\n"
        "pushq %%rax\n"
        "pushfq\n"
        "pushq %1\n"
        "leaq 1f(%%rip), %%rdx\n"
        "pushq %%rdx\n"
        "iretq\n"
        "1:\n"
        :
        : "i"(FGDT_KDATA), "i"(FGDT_KCODE64)
        : "rax", "rdx", "cc", "memory");
    check(r0_event_count == 0,
          "Ring-0 iretq staying in Ring-0 64-bit succeeds under CR4.FRED=1");

    /* 2) Ring-0 lretq staying in Ring-0 64-bit succeeds */
    r0_event_count = 0;
    asm volatile(
        "pushq %0\n"
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "lretq\n"
        "1:\n"
        :
        : "i"(FGDT_KCODE64)
        : "rax", "memory");
    check(r0_event_count == 0,
          "Ring-0 lretq staying in Ring-0 64-bit succeeds under CR4.FRED=1");
}

static void test_ring0_disallowed_transfers(void)
{
    struct far_ptr64 ptr;
    uint64_t dummy_rip = (uint64_t)callgate_target;
    uint64_t ustack = (uint64_t)(user_stack + sizeof(user_stack) - 16);

    /* 1) Ring-0 iretq to Ring 3 (rpl > cpl) -> #GP(sel & ~3) */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "pushq %0\n"
        "pushq %1\n"
        "pushq $0x2\n"
        "pushq %2\n"
        "pushq %3\n"
        "iretq\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_UDATA), "r"(ustack), "i"(FGDT_UCODE64), "r"(dummy_rip)
        : "rax", "cc", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == (FGDT_UCODE64 & 0xfffc),
          "Ring-0 iretq to Ring 3 -> #GP(UCODE64 & ~3)");

    /* 2) Ring-0 lretq to Ring 3 (rpl > cpl) -> #GP(sel & ~3) */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "pushq %0\n"
        "pushq %1\n"
        "pushq %2\n"
        "pushq %3\n"
        "lretq\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_UDATA), "r"(ustack), "i"(FGDT_UCODE64), "r"(dummy_rip)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == (FGDT_UCODE64 & 0xfffc),
          "Ring-0 lretq to Ring 3 -> #GP(UCODE64 & ~3)");

    /* 3) Ring-0 iretq to Ring-0 compat (L=0) -> #GP(KCODE32) */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "movq %%rsp, %%rdx\n"
        "pushq %0\n"
        "pushq %%rdx\n"
        "pushq $0x2\n"
        "pushq %1\n"
        "pushq %2\n"
        "iretq\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_KDATA), "i"(FGDT_KCODE32), "r"(dummy_rip)
        : "rax", "rdx", "cc", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_KCODE32,
          "Ring-0 iretq to Ring-0 compat CS -> #GP(KCODE32)");

    /* 4) Ring-0 lretq to non-present compat CS -> #GP before #NP */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "pushq %0\n"
        "pushq %1\n"
        "lretq\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_KCODE32_NP), "r"(dummy_rip)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_KCODE32_NP,
          "Ring-0 lretq to non-present compat CS -> #GP before #NP");

    /* 5) Ring-0 far JMP to compat CS (L=0) -> #GP(KCODE32) */
    ptr.off = dummy_rip;
    ptr.sel = FGDT_KCODE32;
    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "rex64 ljmp *(%0)\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "r"(&ptr)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_KCODE32,
          "Ring-0 far JMP to compat CS -> #GP(KCODE32)");

    /* 6) Ring-0 far CALL to compat CS (L=0) -> #GP(KCODE32) */
    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "rex64 lcall *(%0)\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "r"(&ptr)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_KCODE32,
          "Ring-0 far CALL to compat CS -> #GP(KCODE32)");

    /* 7) Ring-0 far CALL and far JMP via call gate -> #GP(CALLGATE) */
    ptr.off = 0;
    ptr.sel = FGDT_CALLGATE;
    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "rex64 lcall *(%0)\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "r"(&ptr)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_CALLGATE,
          "Ring-0 far CALL via call gate -> #GP(CALLGATE)");

    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "rex64 ljmp *(%0)\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "r"(&ptr)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_CALLGATE,
          "Ring-0 far JMP via call gate -> #GP(CALLGATE)");

    /*
     * 8) Ring-0 32-bit IRETD (0xcf, no REX.W) with EFLAGS.VM=1 must ignore
     * VM in IA-32e mode and enforce FRED checks (not escape to VM86/CPL=3).
     */
    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "subq $12, %%rsp\n"
        "movl %%eax, 0(%%rsp)\n"
        "movl %0, 4(%%rsp)\n"
        "movl $0x20002, 8(%%rsp)\n" /* EFLAGS.VM=1 */
        ".byte 0xcf\n"              /* 32-bit iretd */
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_UCODE32)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == (FGDT_UCODE32 & 0xfffc),
          "Ring-0 32-bit IRETD with VM=1 & Ring-3 CS -> #GP (no VM86 escape)");

    r0_event_count = 0;
    asm volatile(
        "movq %%rsp, r0_fixup_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "subq $12, %%rsp\n"
        "movl %%eax, 0(%%rsp)\n"
        "movl %0, 4(%%rsp)\n"
        "movl $0x20002, 8(%%rsp)\n" /* EFLAGS.VM=1 */
        ".byte 0xcf\n"              /* 32-bit iretd */
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        :
        : "i"(FGDT_KCODE32)
        : "rax", "memory");
    check(r0_event_count == 1 &&
          fred_ss_vector(last_r0_frame.ss) == VEC_GP &&
          last_r0_frame.err == FGDT_KCODE32,
          "Ring-0 32-bit IRETD with VM=1 & compat CS -> #GP(KCODE32)");
}

static void test_ring3_transfers(void)
{
    /* 1) Ring-3 lretq from 64-bit to compat mode is allowed */
    run_user_via_eretu(sym_r3_lret_to_compat(), FGDT_UCODE64);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_SWINT &&
          fred_ss_vector(last_r3_frame.ss) == 0x55 &&
          (last_r3_frame.ss & FRED_SS_L) == 0 &&
          (last_r3_frame.cs & 0xffff) == FGDT_UCODE32,
          "Ring-3 lretq to compat mode succeeds under CR4.FRED=1");

    /* 2) Ring-3 iretq from 64-bit to compat mode is allowed */
    run_user_via_eretu(sym_r3_iret_to_compat(), FGDT_UCODE64);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_SWINT &&
          fred_ss_vector(last_r3_frame.ss) == 0x55 &&
          (last_r3_frame.ss & FRED_SS_L) == 0 &&
          (last_r3_frame.cs & 0xffff) == FGDT_UCODE32,
          "Ring-3 iretq to compat mode succeeds under CR4.FRED=1");

    /* 3) Ring-3 far CALL via call gate -> #GP(CALLGATE) */
    run_user_via_eretu(sym_r3_lcall_gate(), FGDT_UCODE64);
    check(r3_event_count == 1 &&
          fred_ss_vector(last_r3_frame.ss) == VEC_GP &&
          last_r3_frame.err == FGDT_CALLGATE,
          "Ring-3 far CALL via call gate -> #GP(CALLGATE)");
}

int main(void)
{
    uint64_t orig_cr4, err = 0;

    setup_tables();
    setup_far_gdt();
    orig_cr4 = read_cr4();

    wrmsr(MSR_STAR, ((uint64_t)FGDT_UCODE32 << 48) |
                    ((uint64_t)FGDT_KCODE64 << 32));
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry() & ~0xfffULL);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    test_ring0_allowed_same_cpl_64bit();
    test_ring0_disallowed_transfers();
    test_ring3_transfers();

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-fred-far-xfer: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-far-xfer: PASS\n");
    return 0;
}
