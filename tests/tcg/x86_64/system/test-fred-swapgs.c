/*
 * Test SWAPGS behavior with CR4.FRED disabled vs enabled (Intel FRED Spec 8.1).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_STAR                0xc0000081U
#define MSR_GS_BASE             0xc0000101U
#define MSR_KERNEL_GS_BASE      0xc0000102U
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_CONFIG    0x000001d4U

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

static uint64_t last_fred_vec;
static int last_fred_from_user;
static uint64_t fred_fixup_rip;
static uint64_t ring3_resume_rsp;
static uint64_t ring3_resume_rip;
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

static void __attribute__((used))
fred_kernel_handler(struct fred_frame *f)
{
    last_fred_from_user = 0;
    last_fred_vec = (f->ss >> 32) & 0xffULL;
    f->rip = fred_fixup_rip;
    fred_fixup_rip = 0;
}

static void __attribute__((used))
fred_user_handler(struct fred_frame *f)
{
    last_fred_from_user = 1;
    last_fred_vec = (f->ss >> 32) & 0xffULL;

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
    "fred_swapgs_entry:\n"
    "    movq %rsp, %rdi\n"
    "    call fred_user_handler\n"
    ".balign 256\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8; pushq %r9; pushq %r10; pushq %r11\n"
    "    leaq 72(%rsp), %rdi\n"
    "    call fred_kernel_handler\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_swapgs_entry(%%rip), %0" : "=r"(addr));
    return addr;
}

static void ring3_swapgs_idt(void)
{
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        "swapgs\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    r3_idt_vec = last_excp_vec;
    asm volatile("int $0x80" : : : "memory");
}

asm(
    "ring3_swapgs_fred:\n"
    "    swapgs\n"
);

int main(void)
{
    const uint64_t gs_a = 0x1122334455667788ULL;
    const uint64_t gs_b = 0x8877665544332211ULL;
    uint64_t orig_cr4, err = 0;

    setup_tables();
    orig_cr4 = read_cr4();

    /* CR4.FRED = 0: SWAPGS works in Ring 0 */
    wrmsr(MSR_GS_BASE, gs_a);
    wrmsr(MSR_KERNEL_GS_BASE, gs_b);
    asm volatile("swapgs" : : : "memory");
    check(rdmsr(MSR_GS_BASE) == gs_b && rdmsr(MSR_KERNEL_GS_BASE) == gs_a,
          "SWAPGS swaps GS bases when CR4.FRED=0 in Ring 0");

    /* CR4.FRED = 0: SWAPGS in Ring 3 raises #GP(0) */
    last_excp_vec = -1;
    r3_idt_vec = -1;
    run_in_ring3(ring3_swapgs_idt);
    check(r3_idt_vec == VEC_GP,
          "SWAPGS in Ring 3 with CR4.FRED=0 -> #GP(0)");

    /* Enable CR4.FRED */
    wrmsr(MSR_STAR, (uint64_t)SEL_KCODE << 32);
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry() & ~0xfffULL);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    /* CR4.FRED = 1: SWAPGS in Ring 0 raises #UD and leaves GS bases intact */
    wrmsr(MSR_GS_BASE, gs_a);
    wrmsr(MSR_KERNEL_GS_BASE, gs_b);
    last_fred_vec = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, fred_fixup_rip(%%rip)\n"
        "swapgs\n"
        "1:\n"
        "movq $0, fred_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_fred_from_user == 0 && last_fred_vec == VEC_UD,
          "SWAPGS in Ring 0 with CR4.FRED=1 -> #UD");
    check(rdmsr(MSR_GS_BASE) == gs_a && rdmsr(MSR_KERNEL_GS_BASE) == gs_b,
          "Ring-0 faulting SWAPGS leaves GS bases unmodified");

    /* CR4.FRED = 1: SWAPGS in Ring 3 raises #UD (not #GP) */
    {
        uint64_t r3_rsp = (uint64_t)(ring3_stack + sizeof(ring3_stack) - 16);
        uint64_t r3_rip;

        asm("leaq ring3_swapgs_fred(%%rip), %0" : "=r"(r3_rip));
        last_fred_from_user = 0;
        last_fred_vec = 0;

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

        check(last_fred_from_user == 1 && last_fred_vec == VEC_UD,
              "SWAPGS in Ring 3 with CR4.FRED=1 -> #UD");
        /* ERETU swapped GS entering R3, FRED entry swapped back on #UD */
        check(rdmsr(MSR_GS_BASE) == gs_a && rdmsr(MSR_KERNEL_GS_BASE) == gs_b,
              "Ring-3 faulting SWAPGS did not perform extra GS swap");
    }

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-fred-swapgs: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-swapgs: PASS\n");
    return 0;
}
