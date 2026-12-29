/*
 * Test SYSRET and SYSEXIT raise #UD when CR4.FRED = 1 regardless of privilege
 * level, mode, EFER.SCE, IA32_SYSENTER_CS, or CPU vendor
 * (Intel FRED Specification, Section 8.1).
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

#define EFER_SCE                (1ULL << 0)

#define FRED_EVENT_TYPE_HWEXC   3

#define SEL_STAR_CS32           0x1b
#define SEL_STAR_SS             0x23
#define SEL_STAR_CS64           0x2b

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
static uint64_t r0_fixup_rip;
static uint64_t r0_resume_rsp;
static uint64_t r0_resume_rip;
static int r3_idt_vec;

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

static void __attribute__((used))
fred_r0_handler(struct fred_frame *f)
{
    last_r0_frame = *f;
    r0_event_count++;
    if (r0_fixup_rip) {
        f->rip = r0_fixup_rip;
        r0_fixup_rip = 0;
        return;
    }
    ml_printf("UNEXPECTED R0 FRED EVENT vec=%u\n", fred_ss_vector(f->ss));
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
    "fred_sysret_entry:\n"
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

    asm("leaq fred_sysret_entry(%%rip), %0" : "=r"(a));
    return a;
}

static void run_user_via_eretu(uint64_t rip, uint16_t cs)
{
    struct fred_frame f = {
        .rip = rip,
        .cs = cs,
        .rflags = 0x2ULL,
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

static void ring3_sysret_idt(void)
{
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        "sysretq\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    r3_idt_vec = last_excp_vec;
    asm volatile("int $0x80" : : : "memory");
}

asm(
    "r3_sysretq:\n"
    "    .byte 0x48, 0x0f, 0x07\n"
    "r3_sysretl:\n"
    "    .byte 0x0f, 0x07\n"
    "r3_sysexitq:\n"
    "    .byte 0x48, 0x0f, 0x35\n"
    "r3_sysexitl:\n"
    "    .byte 0x0f, 0x35\n"
);

static inline uint64_t sym_r3_sysretq(void)
{
    uint64_t a;
    asm("leaq r3_sysretq(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_sysretl(void)
{
    uint64_t a;
    asm("leaq r3_sysretl(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_sysexitq(void)
{
    uint64_t a;
    asm("leaq r3_sysexitq(%%rip), %0" : "=r"(a));
    return a;
}

static inline uint64_t sym_r3_sysexitl(void)
{
    uint64_t a;
    asm("leaq r3_sysexitl(%%rip), %0" : "=r"(a));
    return a;
}

int main(void)
{
    uint64_t orig_cr4, orig_efer, err = 0;

    setup_tables();
    orig_cr4 = read_cr4();
    orig_efer = rdmsr(MSR_EFER);

    /* Enable EFER.SCE and set valid IA32_SYSENTER_CS to ensure #UD is FRED */
    wrmsr(MSR_EFER, orig_efer | EFER_SCE);
    wrmsr(MSR_IA32_SYSENTER_CS, SEL_KCODE);

    /* CR4.FRED = 0: Ring-3 SYSRET raises #GP(0) (privileged check) */
    last_excp_vec = -1;
    r3_idt_vec = -1;
    run_in_ring3(ring3_sysret_idt);
    check(r3_idt_vec == VEC_GP,
          "CR4.FRED=0: Ring-3 SYSRETQ -> #GP(0)");

    /* Enable CR4.FRED */
    wrmsr(MSR_STAR, ((uint64_t)SEL_STAR_CS32 << 48) |
                    ((uint64_t)SEL_KCODE << 32));
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry() & ~0xfffULL);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    /* Ring 0: SYSRETQ, SYSRETL, SYSEXITQ, SYSEXITL -> #UD */
    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0x48, 0x0f, 0x07\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 &&
          fred_ss_type(last_r0_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-0 SYSRETQ -> #UD");

    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0x0f, 0x07\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 && fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-0 SYSRETL -> #UD");

    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0x48, 0x0f, 0x35\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 && fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-0 SYSEXITQ -> #UD");

    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0x0f, 0x35\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 && fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-0 SYSEXITL -> #UD");

    /* Ring 3 (64-bit and compat): SYSRET & SYSEXIT -> #UD (not #GP) */
    run_user_via_eretu(sym_r3_sysretq(), SEL_STAR_CS64);
    check(r3_event_count == 1 && fred_ss_vector(last_r3_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-3 64-bit SYSRETQ -> #UD");

    run_user_via_eretu(sym_r3_sysretl(), SEL_STAR_CS32);
    check(r3_event_count == 1 && fred_ss_vector(last_r3_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-3 compat SYSRETL -> #UD");

    run_user_via_eretu(sym_r3_sysexitq(), SEL_STAR_CS64);
    check(r3_event_count == 1 && fred_ss_vector(last_r3_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-3 64-bit SYSEXITQ -> #UD");

    run_user_via_eretu(sym_r3_sysexitl(), SEL_STAR_CS32);
    check(r3_event_count == 1 && fred_ss_vector(last_r3_frame.ss) == VEC_UD,
          "CR4.FRED=1: Ring-3 compat SYSEXITL -> #UD");

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");
    wrmsr(MSR_EFER, orig_efer);
    wrmsr(MSR_IA32_SYSENTER_CS, 0);

    if (test_failures) {
        ml_printf("test-fred-sysret: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-sysret: PASS\n");
    return 0;
}
