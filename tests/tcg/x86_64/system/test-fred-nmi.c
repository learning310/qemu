/*
 * Test FRED NMI blocking/unblocking across nested exceptions, ERETS, ERETU,
 * and Ring-0 same-privilege IRET.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_IA32_APIC_BASE      0x0000001bU
#define MSR_STAR                0xc0000081U
#define MSR_GS_BASE             0xc0000101U
#define MSR_KERNEL_GS_BASE      0xc0000102U

#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_RSP1      0x000001cdU
#define MSR_IA32_FRED_RSP2      0x000001ceU
#define MSR_IA32_FRED_RSP3      0x000001cfU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define APIC_BASE_ADDR          0xfee00000ULL
#define APIC_BASE_ENABLE        (1ULL << 11)
#define APIC_SVR                0x0f0U
#define APIC_ICR_LOW            0x300U
#define APIC_ICR_HIGH           0x310U
#define APIC_ICR_DM_NMI         0x00000400U
#define APIC_ICR_SELF           0x00040000U

#define FRED_EVENT_NMI          2
#define FRED_EVENT_HWEXC        3
#define FRED_EVENT_SWEXC        6
#define FRED_EVENT_SWINT        4

#define FRED_SS_STI             (1ULL << 16)
#define FRED_SS_NMI             (1ULL << 18)
#define RFLAGS_IF               (1ULL << 9)

struct fred_frame_raw {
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
static uint8_t fred_stack1[4096] __attribute__((aligned(64)));
static uint8_t fred_stack2[4096] __attribute__((aligned(64)));
static uint8_t fred_stack3[4096] __attribute__((aligned(64)));
static uint8_t ring3_stack[4096] __attribute__((aligned(64)));

static int nmi_count;
static int nested_bp_count;
static int saw_bp_inside_nmi;
static int saw_nmi2_during_nested;
static int saw_nmi2_after_bp_erets;
static int nmi1_from_user;
static int nmi2_from_user;
static uint64_t nmi1_csl;
static uint64_t nmi1_ss;
static uint64_t bp_ss;
static uint64_t nmi2_ss;
static uint64_t nmi1_rsp;
static uint64_t nmi2_rsp;
static int ring3_nmi_mode;
static int sti_nmi_mode;
static int sti_ud2_seen;
static uint64_t sti_ud2_ss;
static uint64_t resume_rsp;
static uint64_t resume_rip;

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

static inline uint32_t fred_ss_type(uint64_t ss)
{
    return (ss >> 48) & 0xfU;
}

static inline uint32_t fred_ss_vector(uint64_t ss)
{
    return (ss >> 32) & 0xffU;
}

static inline void apic_write(uint32_t reg, uint32_t val)
{
    /* MMIO write to local APIC register */
    *(volatile uint32_t *)(APIC_BASE_ADDR + reg) = val;
}

static inline uint32_t apic_read(uint32_t reg)
{
    /* MMIO read from local APIC register */
    return *(volatile uint32_t *)(APIC_BASE_ADDR + reg);
}

static void send_self_nmi(void)
{
    apic_write(APIC_ICR_HIGH, 0);
    apic_write(APIC_ICR_LOW, APIC_ICR_SELF | APIC_ICR_DM_NMI);
}

static uint64_t __attribute__((used))
fred_dispatch(int from_user, uint64_t entry_rsp)
{
    struct fred_frame_raw *f = (struct fred_frame_raw *)entry_rsp;
    uint32_t type = fred_ss_type(f->ss);
    uint32_t vec = fred_ss_vector(f->ss);

    if (type == FRED_EVENT_NMI && vec == 2) {
        nmi_count++;
        if (nmi_count == 1) {
            nmi1_from_user = from_user;
            nmi1_csl = rdmsr(MSR_IA32_FRED_CONFIG) & 3ULL;
            nmi1_ss = f->ss;
            nmi1_rsp = entry_rsp;

            /* Queue a second NMI while NMI delivery is blocked */
            send_self_nmi();
            asm volatile("nop; nop; nop; nop" : : : "memory");

            if (nmi_count != 1) {
                return entry_rsp;
            }

            if (sti_nmi_mode) {
                /*
                 * Return from NMI1 with IF=1, STI=1, NMI=1 so ERETS
                 * unblocks the queued NMI2 while establishing STI shadow.
                 * NMI2 must then observe FRED_SS_STI == 1.
                 */
                f->rflags |= RFLAGS_IF;
                f->ss |= FRED_SS_STI;
                return entry_rsp;
            }

            if (!ring3_nmi_mode) {
                /*
                 * Trigger nested #BP inside NMI handler; ERETS(nmi=0) must
                 * not unblock the queued NMI.
                 */
                asm volatile("int3" : : : "memory");
                if (nmi_count > 1) {
                    saw_nmi2_after_bp_erets = 1;
                }
                asm volatile("nop; nop; nop; nop" : : : "memory");
                if (nmi_count > 1) {
                    saw_nmi2_after_bp_erets = 1;
                }
            }
        } else if (nmi_count == 2) {
            nmi2_from_user = from_user;
            nmi2_ss = f->ss;
            nmi2_rsp = entry_rsp;
            if (nested_bp_count > 0 && !saw_bp_inside_nmi) {
                saw_nmi2_during_nested = 1;
            }
        }
        return entry_rsp;
    }

    if (type == FRED_EVENT_HWEXC && vec == VEC_UD && sti_nmi_mode) {
        sti_ud2_seen = 1;
        sti_ud2_ss = f->ss;
        f->rip += 2; /* skip 2-byte ud2 */
        return entry_rsp;
    }

    if (type == FRED_EVENT_SWEXC && vec == 3) {
        nested_bp_count++;
        bp_ss = f->ss;
        if (nmi_count == 1) {
            saw_bp_inside_nmi = 1;
        }
        return entry_rsp;
    }

    if (from_user && type == FRED_EVENT_SWINT && vec == 0x80) {
        wrmsr(MSR_IA32_FRED_CONFIG, rdmsr(MSR_IA32_FRED_CONFIG) & ~3ULL);
        asm volatile(
            "movq %0, %%rsp\n"
            "jmp *%1\n"
            :
            : "r"(resume_rsp), "r"(resume_rip)
            : "memory");
        __builtin_unreachable();
    }

    ml_printf("UNEXPECTED FRED event: user=%d type=%u vec=%u "
              "ss=0x%llx rip=0x%llx\n",
              from_user, type, vec, (unsigned long long)f->ss,
              (unsigned long long)f->rip);
    test_failures++;
    return entry_rsp;
}

asm(
    ".balign 4096\n"
    "fred_nmi_entry_user:\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8;  pushq %r9;  pushq %r10; pushq %r11\n"
    "    movl $1, %edi\n"
    "    leaq 72(%rsp), %rsi\n"
    "    call fred_dispatch\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
    ".balign 256\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8;  pushq %r9;  pushq %r10; pushq %r11\n"
    "    movl $0, %edi\n"
    "    leaq 72(%rsp), %rsi\n"
    "    call fred_dispatch\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    .byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets */
);

asm(
    "ring3_wait_and_exit:\n"
    "    movq $0xfee00310, %rax\n"
    "    movl $0, (%rax)\n"
    "    movq $0xfee00300, %rax\n"
    "    movl $0x40400, (%rax)\n"
    "    nop\n"
    "    nop\n"
    "    nop\n"
    "    nop\n"
    "    int $0x80\n"
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_nmi_entry_user(%%rip), %0" : "=r"(addr));
    return addr;
}

static inline uint64_t get_ring3_fn(void)
{
    uint64_t addr;

    asm("leaq ring3_wait_and_exit(%%rip), %0" : "=r"(addr));
    return addr;
}

static void reset_counters(void)
{
    nmi_count = 0;
    nested_bp_count = 0;
    saw_bp_inside_nmi = 0;
    saw_nmi2_during_nested = 0;
    saw_nmi2_after_bp_erets = 0;
    nmi1_from_user = -1;
    nmi2_from_user = -1;
    nmi1_csl = 0;
    nmi1_ss = 0;
    bp_ss = 0;
    nmi2_ss = 0;
    nmi1_rsp = 0;
    nmi2_rsp = 0;
    sti_nmi_mode = 0;
    sti_ud2_seen = 0;
    sti_ud2_ss = 0;
}

static void test_nmi_in_sti_shadow(void)
{
    reset_counters();
    ring3_nmi_mode = 0;
    sti_nmi_mode = 1;
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    asm volatile("cli" : : : "memory");
    /*
     * Send NMI1; inside NMI1 we queue NMI2 and return via ERETS with
     * IF=1, STI=1, NMI=1.  NMI2 fires at the instruction boundary right
     * before ud2 while STI blocking is active, so NMI2 must record
     * FRED_SS_STI=1 and NMI2's ERETS must restore STI blocking for ud2.
     */
    asm volatile(
        "movq $0xfee00310, %%rax\n"
        "movl $0, (%%rax)\n"
        "movq $0xfee00300, %%rax\n"
        "movl $0x40400, (%%rax)\n"
        "ud2\n"
        "cli\n"
        :
        :
        : "rax", "memory");

    sti_nmi_mode = 0;

    check(nmi_count == 2, "Queued NMI delivered in STI shadow after ERETS");
    check((nmi2_ss & FRED_SS_NMI) != 0, "NMI2 in STI shadow has nmi=1");
    check((nmi2_ss & FRED_SS_STI) != 0,
          "NMI in STI shadow preserves fred_ss.sti=1");
    check(sti_ud2_seen == 1 && (sti_ud2_ss & FRED_SS_STI) != 0,
          "ERETS from NMI restores STI shadow for interrupted ud2");
}

static void test_nmi_ring0_nested_erets(void)
{
    uint64_t rsp2 = (uint64_t)(fred_stack2 + sizeof(fred_stack2));
    int i;

    reset_counters();
    ring3_nmi_mode = 0;
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    send_self_nmi();
    for (i = 0; i < 64 && nmi_count < 2; i++) {
        asm volatile("pause" : : : "memory");
    }

    check(nmi_count == 2, "Ring-0 queued NMI delivered after ERETS(nmi=1)");
    check(nmi1_from_user == 0, "First NMI entered ring-0 entrypoint");
    check(nmi1_csl == 2, "First NMI switched CSL to level 2");
    check(nmi1_rsp == rsp2 - 64, "First NMI switched to FRED_RSP2");
    check((nmi1_ss & FRED_SS_NMI) != 0, "First NMI frame has nmi=1");
    check(nested_bp_count == 1 && saw_bp_inside_nmi == 1,
          "Nested #BP ran inside NMI handler");
    check((bp_ss & FRED_SS_NMI) == 0, "Nested #BP frame has nmi=0");
    check(saw_nmi2_during_nested == 0,
          "Queued NMI did not preempt nested #BP");
    check(saw_nmi2_after_bp_erets == 0,
          "ERETS(nmi=0) from nested #BP did not unblock queued NMI");
    check(nmi2_from_user == 0 && (nmi2_ss & FRED_SS_NMI) != 0,
          "Second NMI delivered cleanly with nmi=1 after outer ERETS");
    check(nmi2_rsp == rsp2 - 64, "Second NMI used FRED_RSP2");
}

static void test_nmi_eretu_unblock(void)
{
    uint64_t r3_rsp = (uint64_t)(ring3_stack + sizeof(ring3_stack) - 16);
    uint64_t r3_rip = get_ring3_fn();
    uint64_t orig_stklvls = rdmsr(MSR_IA32_FRED_STKLVLS);

    reset_counters();
    ring3_nmi_mode = 1;
    /* Set NMI stack level to 0 so Ring-3 NMI handler can return via ERETU */
    wrmsr(MSR_IA32_FRED_STKLVLS, orig_stklvls & ~(3ULL << (2 * 2)));
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %%rsp, resume_rsp(%%rip)\n"
        "leaq 99f(%%rip), %%rax\n"
        "movq %%rax, resume_rip(%%rip)\n"
        "pushq %2\n"
        "pushq %0\n"
        "pushq $0x2\n"
        "pushq %3\n"
        "pushq %1\n"
        "pushq $0\n"
        ".byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
        "99:\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"(r3_rsp), "r"(r3_rip),
          "i"(SEL_UDATA),
          "i"(SEL_UCODE)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    wrmsr(MSR_IA32_FRED_STKLVLS, orig_stklvls);

    check(nmi_count == 2,
          "ERETU(nmi=1) unblocked queued NMI in Ring 3");
    check(nmi1_from_user == 1 && (nmi1_ss & FRED_SS_NMI) != 0,
          "First Ring-3 NMI entered ring-3 entrypoint with nmi=1");
    check(nmi2_from_user == 1 && (nmi2_ss & FRED_SS_NMI) != 0,
          "Second queued NMI fired in Ring 3 after ERETU(nmi=1)");
}

static void test_ring0_iret_to_self(void)
{
    uint64_t ok = 0;

    asm volatile(
        "mov %%ss, %%eax\n"
        "pushq %%rax\n"
        "pushq %%rsp\n"
        "addq $8, (%%rsp)\n"
        "pushfq\n"
        "mov %%cs, %%eax\n"
        "pushq %%rax\n"
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "iretq\n"
        "1:\n"
        "movq $1, %0\n"
        : "=r"(ok)
        :
        : "rax", "cc", "memory");
    check(ok == 1, "Ring-0 same-privilege 64-bit iretq succeeds under FRED");
}

int main(void)
{
    uint64_t orig_cr4, apic_base, err = 0;

    setup_tables();
    apic_base = rdmsr(MSR_IA32_APIC_BASE);
    wrmsr(MSR_IA32_APIC_BASE, apic_base | APIC_BASE_ENABLE);
    apic_write(APIC_SVR, apic_read(APIC_SVR) | 0x1ff);

    wrmsr(MSR_STAR, ((uint64_t)SEL_KCODE << 32) |
                    ((uint64_t)(SEL_UDATA - 16) << 48));
    wrmsr(MSR_GS_BASE, 0xaaaa000011110000ULL);
    wrmsr(MSR_KERNEL_GS_BASE, 0xbbbb000022220000ULL);
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_RSP1, (uint64_t)(fred_stack1 + sizeof(fred_stack1)));
    wrmsr(MSR_IA32_FRED_RSP2, (uint64_t)(fred_stack2 + sizeof(fred_stack2)));
    wrmsr(MSR_IA32_FRED_RSP3, (uint64_t)(fred_stack3 + sizeof(fred_stack3)));
    wrmsr(MSR_IA32_FRED_STKLVLS,
          (2ULL << (2 * 2)) |  /* NMI -> level 2 */
          (3ULL << (2 * 8)));  /* #DF -> level 3 */
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    orig_cr4 = read_cr4();
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1, "Enable CR4.FRED");

    test_nmi_ring0_nested_erets();
    test_nmi_in_sti_shadow();
    test_nmi_eretu_unblock();
    test_ring0_iret_to_self();

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1, "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-fred-nmi: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-nmi: PASS\n");
    return 0;
}
