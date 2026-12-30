/*
 * Test FRED 64-bit event delivery (frame layout, event types, stack levels,
 * event data, STI shadow, Ring 3 -> Ring 0 transition, nested faults and #DF).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_STAR                0xc0000081U
#define MSR_GS_BASE             0xc0000101U
#define MSR_KERNEL_GS_BASE      0xc0000102U

#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_RSP1      0x000001cdU
#define MSR_IA32_FRED_RSP2      0x000001ceU
#define MSR_IA32_FRED_RSP3      0x000001cfU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define FRED_EVENT_EXTINT       0
#define FRED_EVENT_NMI          2
#define FRED_EVENT_HWEXC        3
#define FRED_EVENT_SWINT        4
#define FRED_EVENT_PRIV_SWEXC   5
#define FRED_EVENT_SWEXC        6
#define FRED_EVENT_OTHER        7

#define FRED_SS_STI             (1ULL << 16)
#define FRED_SS_SWEVENT         (1ULL << 17)
#define FRED_SS_NMI             (1ULL << 18)
#define FRED_SS_L               (1ULL << 57)
#define FRED_SS_NESTED          (1ULL << 58)

#define RFLAGS_CF               (1ULL << 0)
#define RFLAGS_ZF               (1ULL << 6)
#define RFLAGS_TF               (1ULL << 8)
#define RFLAGS_IF               (1ULL << 9)
#define RFLAGS_DF               (1ULL << 10)
#define RFLAGS_RF               (1ULL << 16)

#define DR6_B0                  (1ULL << 0)
#define DR6_BD                  (1ULL << 13)
#define DR6_BS                  (1ULL << 14)
#define DR7_GD                  (1ULL << 13)

#define UNMAPPED_ADDR           0x100000000ULL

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

struct fred_capture {
    int from_user;
    uint64_t entry_rsp;
    uint64_t entry_rflags;
    uint64_t entry_config;
    uint16_t entry_cs;
    uint16_t entry_ss;
    uint64_t entry_gs_base;
    uint64_t entry_kernel_gs_base;
    struct fred_frame_raw frame;
};

static uint8_t fred_stack0[4096] __attribute__((aligned(64)));
static uint8_t fred_stack1[4096] __attribute__((aligned(64)));
static uint8_t fred_stack2[4096] __attribute__((aligned(64)));
static uint8_t fred_stack3[4096] __attribute__((aligned(64)));
static uint8_t scratch_stack[4096] __attribute__((aligned(64), used));

static struct fred_capture cap;
static uint64_t resume_rsp;
static uint64_t resume_rip;

static inline uint64_t fred_ss_vector(uint64_t ss)
{
    return (ss >> 32) & 0xffULL;
}

static inline uint64_t fred_ss_type(uint64_t ss)
{
    return (ss >> 48) & 0xfULL;
}

static inline uint64_t fred_ss_insnlen(uint64_t ss)
{
    return (ss >> 60) & 0xfULL;
}

static inline uint64_t fred_cs_sl(uint64_t cs)
{
    return (cs >> 16) & 0x3ULL;
}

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
fred_record_and_resume(int from_user, uint64_t entry_rsp, uint64_t entry_rflags)
{
    const struct fred_frame_raw *f = (const struct fred_frame_raw *)entry_rsp;
    uint16_t cs_sel, ss_sel;

    asm volatile("movw %%cs, %0" : "=r"(cs_sel));
    asm volatile("movw %%ss, %0" : "=r"(ss_sel));

    cap.from_user = from_user;
    cap.entry_rsp = entry_rsp;
    cap.entry_rflags = entry_rflags;
    cap.entry_config = rdmsr(MSR_IA32_FRED_CONFIG);
    cap.entry_cs = cs_sel;
    cap.entry_ss = ss_sel;
    cap.entry_gs_base = rdmsr(MSR_GS_BASE);
    cap.entry_kernel_gs_base = rdmsr(MSR_KERNEL_GS_BASE);
    cap.frame = *f;

    /* Reset CSL to 0 before returning to test harness */
    wrmsr(MSR_IA32_FRED_CONFIG, cap.entry_config & ~3ULL);

    asm volatile(
        "movq %0, %%rsp\n"
        "jmp *%1\n"
        :
        : "r"(resume_rsp), "r"(resume_rip)
        : "memory");
    __builtin_unreachable();
}

asm(
    ".balign 4096\n"
    "fred_entry_user:\n"
    "    movq %rsp, %rsi\n"
    "    pushfq\n"
    "    popq %rdx\n"
    "    movl $1, %edi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
    ".balign 256\n"
    "    movq %rsp, %rsi\n"
    "    pushfq\n"
    "    popq %rdx\n"
    "    movl $0, %edi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
);

static inline uint64_t get_fred_entry_user(void)
{
    uint64_t addr;

    asm("leaq fred_entry_user(%%rip), %0" : "=r"(addr));
    return addr;
}

#define RUN_FRED_EVENT(body, ...)                                           \
    do {                                                                    \
        asm volatile(                                                       \
            "pushq %%rbx\n"                                                 \
            "pushq %%rbp\n"                                                 \
            "pushq %%r12\n"                                                 \
            "pushq %%r13\n"                                                 \
            "pushq %%r14\n"                                                 \
            "pushq %%r15\n"                                                 \
            "movq %%rsp, resume_rsp(%%rip)\n"                               \
            "leaq 99f(%%rip), %%rax\n"                                      \
            "movq %%rax, resume_rip(%%rip)\n"                               \
            body                                                            \
            "99:\n"                                                         \
            "popq %%r15\n"                                                  \
            "popq %%r14\n"                                                  \
            "popq %%r13\n"                                                  \
            "popq %%r12\n"                                                  \
            "popq %%rbp\n"                                                  \
            "popq %%rbx\n"                                                  \
            __VA_ARGS__);                                                   \
    } while (0)

static void set_fred_config(uint64_t redzone_lines, uint64_t int_stklvl,
                            uint64_t csl)
{
    uint64_t cfg = (get_fred_entry_user() & ~0xfffULL) |
                   ((redzone_lines & 7ULL) << 6) |
                   ((int_stklvl & 3ULL) << 9) |
                   (csl & 3ULL);
    wrmsr(MSR_IA32_FRED_CONFIG, cfg);
}

static void test_ring0_hwexc(void)
{
    uint64_t ud2_rip = 0;
    uint64_t pre_rsp = 0;

    set_fred_config(0, 0, 0);
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);

    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "movq %%rsp, %1\n"
        "std\n"
        "stc\n"
        "1:\n"
        "ud2\n",
        : "=m"(ud2_rip), "=m"(pre_rsp)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(cap.from_user == 0, "Ring-0 #UD enters ring-0 entrypoint (+256)");
    check(cap.entry_rflags == 0x2, "FRED entry clears RFLAGS to 0x2 (incl DF)");
    check((cap.entry_config & 3ULL) == 0, "CSL remains 0");
    check(cap.entry_rsp == (pre_rsp & ~0x3fULL) - 64,
          "Ring-0 entry RSP aligned down to 64B minus 64B frame");
    check(cap.frame.err == 0, "#UD error code is 0");
    check(cap.frame.rip == ud2_rip, "#UD saved RIP points to ud2");
    check(cap.frame.cs == SEL_KCODE && fred_cs_sl(cap.frame.cs) == 0,
          "#UD saved CS == SEL_KCODE and SL == 0");
    check((cap.frame.rflags & (RFLAGS_RF | RFLAGS_DF | RFLAGS_CF)) ==
          (RFLAGS_RF | RFLAGS_DF | RFLAGS_CF),
          "#UD saved RFLAGS has RF=1, DF=1, CF=1");
    check(cap.frame.rsp == pre_rsp, "#UD saved RSP matches pre-fault RSP");
    check((cap.frame.ss & 0xffffULL) == SEL_KDATA, "#UD saved SS == SEL_KDATA");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "#UD event type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == VEC_UD, "#UD vector == 6");
    check((cap.frame.ss & FRED_SS_L) != 0, "#UD L bit == 1");
    check((cap.frame.ss & (FRED_SS_STI | FRED_SS_SWEVENT | FRED_SS_NMI |
                           FRED_SS_NESTED)) == 0,
          "#UD aux SS flags clear");
    check(fred_ss_insnlen(cap.frame.ss) == 0, "#UD insnlen == 0");
    check(cap.frame.edata == 0 && cap.frame.resv == 0,
          "#UD edata and reserved are 0");
}

static void test_redzone_and_align(void)
{
    uint64_t pre_rsp = 0;

    set_fred_config(1, 0, 0); /* 64B redzone */
    RUN_FRED_EVENT(
        "subq $24, %%rsp\n"
        "movq %%rsp, %0\n"
        "ud2\n",
        : "=m"(pre_rsp)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(cap.entry_rsp == ((pre_rsp - 64) & ~0x3fULL) - 64,
          "REDZONE=1 subtracts 64B before 64B alignment");

    set_fred_config(2, 0, 0); /* 128B redzone */
    RUN_FRED_EVENT(
        "subq $40, %%rsp\n"
        "movq %%rsp, %0\n"
        "ud2\n",
        : "=m"(pre_rsp)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(cap.entry_rsp == ((pre_rsp - 128) & ~0x3fULL) - 64,
          "REDZONE=2 subtracts 128B before 64B alignment");

    set_fred_config(0, 0, 0);
}

static void test_pf_event_data(void)
{
    uint64_t fault_addr = UNMAPPED_ADDR + 0x348ULL;

    RUN_FRED_EVENT(
        "movq (%0), %%rax\n",
        :
        : "r"(fault_addr)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "#PF event type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 14, "#PF vector == 14");
    check(cap.frame.edata == fault_addr, "#PF event data == faulting address");
    check(cap.frame.err == 0, "#PF read non-present error code == 0");
    check((cap.frame.rflags & RFLAGS_RF) != 0, "#PF sets RF=1");
}

static void test_sw_events(void)
{
    uint64_t next_rip = 0;

    /* INT $0x55 -> SWINT (4), swevent=1, insnlen=2 */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "int $0x55\n"
        "1:\n",
        : "=m"(next_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWINT,
          "INT 0x55 type == SWINT");
    check(fred_ss_vector(cap.frame.ss) == 0x55, "INT 0x55 vector == 0x55");
    check((cap.frame.ss & FRED_SS_SWEVENT) != 0, "INT 0x55 swevent == 1");
    check(fred_ss_insnlen(cap.frame.ss) == 2, "INT 0x55 insnlen == 2");
    check(cap.frame.rip == next_rip, "INT 0x55 saved RIP == next insn");
    check((cap.frame.rflags & RFLAGS_RF) == 0, "INT 0x55 RF == 0");
    check(cap.frame.edata == 0 && cap.frame.err == 0,
          "INT 0x55 edata and err == 0");

    /* CD 03 (INT $3) -> SWINT (4), swevent=1, insnlen=2 */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        ".byte 0xcd, 0x03\n"
        "1:\n",
        : "=m"(next_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWINT,
          "CD 03 type == SWINT");
    check(fred_ss_vector(cap.frame.ss) == 3, "CD 03 vector == 3");
    check((cap.frame.ss & FRED_SS_SWEVENT) != 0, "CD 03 swevent == 1");
    check(fred_ss_insnlen(cap.frame.ss) == 2, "CD 03 insnlen == 2");
    check(cap.frame.rip == next_rip, "CD 03 saved RIP == next insn");

    /* CC (INT3) -> SWEXC (6), swevent=0, insnlen=1 */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        ".byte 0xcc\n"
        "1:\n",
        : "=m"(next_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWEXC,
          "INT3 (CC) type == SWEXC");
    check(fred_ss_vector(cap.frame.ss) == 3, "INT3 vector == 3");
    check((cap.frame.ss & FRED_SS_SWEVENT) == 0, "INT3 swevent == 0");
    check(fred_ss_insnlen(cap.frame.ss) == 1, "INT3 insnlen == 1");
    check(cap.frame.rip == next_rip, "INT3 saved RIP == next insn");

    /* F1 (INT1 / ICEBP) -> PRIV_SWEXC (5), swevent=0, insnlen=1 */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        ".byte 0xf1\n"
        "1:\n",
        : "=m"(next_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_PRIV_SWEXC,
          "INT1 (F1) type == PRIV_SWEXC");
    check(fred_ss_vector(cap.frame.ss) == 1, "INT1 vector == 1");
    check((cap.frame.ss & FRED_SS_SWEVENT) == 0, "INT1 swevent == 0");
    check(fred_ss_insnlen(cap.frame.ss) == 1, "INT1 insnlen == 1");
    check(cap.frame.rip == next_rip, "INT1 saved RIP == next insn");
    check(cap.frame.edata == 0, "INT1 edata == 0");

    /* 66 F1 (prefixed INT1) -> PRIV_SWEXC (5), insnlen=2 */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        ".byte 0x66, 0xf1\n"
        "1:\n",
        : "=m"(next_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_PRIV_SWEXC,
          "Prefixed INT1 type == PRIV_SWEXC");
    check(fred_ss_insnlen(cap.frame.ss) == 2, "Prefixed INT1 insnlen == 2");
    check(cap.frame.rip == next_rip, "Prefixed INT1 saved RIP == next insn");

    /*
     * INT3 and INT n must clear RFLAGS.RF on completion rather than leaking
     * RF=1 into the FRED frame when entered with RF=1 (e.g. via ERETS).
     */
    set_fred_config(0, 0, 0);
    RUN_FRED_EVENT(
        "leaq 2f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "movq %%rsp, %%rcx\n"
        "pushq %1\n"                 /* ss */
        "pushq %%rcx\n"              /* rsp */
        "pushq $0x10002\n"           /* rflags with RF=1 */
        "pushq %2\n"                 /* cs */
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"              /* rip -> int3 */
        "pushq $0\n"                 /* err */
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets with RF=1 */
        "1:\n"
        ".byte 0xcc\n"
        "2:\n",
        : "=m"(next_rip)
        : "i"(SEL_KDATA), "i"(SEL_KCODE)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWEXC &&
          fred_ss_vector(cap.frame.ss) == 3 &&
          cap.frame.rip == next_rip &&
          (cap.frame.rflags & RFLAGS_RF) == 0,
          "INT3 entered with RF=1 clears RF in FRED frame");

    RUN_FRED_EVENT(
        "leaq 2f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "movq %%rsp, %%rcx\n"
        "pushq %1\n"                 /* ss */
        "pushq %%rcx\n"              /* rsp */
        "pushq $0x10002\n"           /* rflags with RF=1 */
        "pushq %2\n"                 /* cs */
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"              /* rip -> int $0x80 */
        "pushq $0\n"                 /* err */
        ".byte 0xf2, 0x0f, 0x01, 0xca\n" /* erets with RF=1 */
        "1:\n"
        "int $0x80\n"
        "2:\n",
        : "=m"(next_rip)
        : "i"(SEL_KDATA), "i"(SEL_KCODE)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWINT &&
          fred_ss_vector(cap.frame.ss) == 0x80 &&
          cap.frame.rip == next_rip &&
          (cap.frame.rflags & RFLAGS_RF) == 0,
          "INT n entered with RF=1 clears RF in FRED frame");
}

static void test_db_event_data(void)
{
    uint64_t target_rip = 0;

    /* Single-step #DB: positive polarity BS bit only (no DR6_FIXED_1 bits) */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "pushfq\n"
        "orq $0x100, (%%rsp)\n"
        "popfq\n"
        "nop\n"
        "1:\n",
        : "=m"(target_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "Single-step #DB type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 1, "Single-step #DB vector == 1");
    check(cap.frame.edata == DR6_BS,
          "Single-step #DB edata == DR6_BS (positive polarity)");
    check(cap.frame.rip == target_rip,
          "Single-step #DB saved RIP == after nop");
    check((cap.frame.rflags & RFLAGS_RF) == 0, "Single-step #DB RF == 0");

    /* DR7.GD access #DB -> positive polarity BD bit */
    RUN_FRED_EVENT(
        "movq %0, %%rax\n"
        "movq %%rax, %%dr7\n"
        "movq %%dr0, %%rax\n",
        :
        : "r"((uint64_t)DR7_GD)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "DR7.GD #DB type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 1, "DR7.GD #DB vector == 1");
    check(cap.frame.edata == DR6_BD, "DR7.GD #DB edata == DR6_BD");
    check((cap.frame.rflags & RFLAGS_RF) != 0,
          "DR7.GD fault-class #DB sets RF=1");

    /* Hardware instruction breakpoint DR0 -> positive polarity B0 bit */
    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "movq %%rax, %%dr0\n"
        "movq $0x2, %%rax\n"
        "movq %%rax, %%dr7\n"
        "1:\n"
        "nop\n",
        : "=m"(target_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    asm volatile("xorq %%rax, %%rax; movq %%rax, %%dr7" : : : "rax");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "HW BP #DB type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 1, "HW BP #DB vector == 1");
    check(cap.frame.edata == DR6_B0, "HW BP #DB edata == B0");
    check(cap.frame.rip == target_rip, "HW BP #DB saved RIP == bp addr");
    check((cap.frame.rflags & RFLAGS_RF) == 0,
          "Instruction breakpoint #DB does not set RF=1");
}

static void test_stack_levels(void)
{
    uint64_t rsp1 = (uint64_t)(fred_stack1 + sizeof(fred_stack1));
    uint64_t rsp2 = (uint64_t)(fred_stack2 + sizeof(fred_stack2));
    uint64_t rsp3 = (uint64_t)(fred_stack3 + sizeof(fred_stack3));
    uint64_t stklvls = (1ULL << (2 * 1)) |  /* #DB / INT1 -> level 1 */
                       (2ULL << (2 * 6)) |  /* #UD -> level 2 */
                       (3ULL << (2 * 8));   /* #DF -> level 3 */
    uint64_t pre_rsp = 0;

    wrmsr(MSR_IA32_FRED_RSP1, rsp1);
    wrmsr(MSR_IA32_FRED_RSP2, rsp2);
    wrmsr(MSR_IA32_FRED_RSP3, rsp3);
    wrmsr(MSR_IA32_FRED_STKLVLS, stklvls);

    /* CSL 0 -> INT1 (level 1) switches to FRED_RSP1 */
    set_fred_config(0, 0, 0);
    RUN_FRED_EVENT(
        ".byte 0xf1\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(cap.entry_rsp == rsp1 - 64, "CSL 0->1 switches to FRED_RSP1");
    check((cap.entry_config & 3ULL) == 1, "CSL updated to 1");
    check(fred_cs_sl(cap.frame.cs) == 0, "Saved old SL == 0");

    /* CSL 1 -> #UD (level 2) switches to FRED_RSP2 */
    set_fred_config(0, 0, 1);
    RUN_FRED_EVENT(
        "ud2\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(cap.entry_rsp == rsp2 - 64, "CSL 1->2 switches to FRED_RSP2");
    check((cap.entry_config & 3ULL) == 2, "CSL updated to 2");
    check(fred_cs_sl(cap.frame.cs) == 1, "Saved old SL == 1");

    /* CSL 2 -> INT1 (level 1 < CSL 2): no stack switch, CSL stays 2 */
    set_fred_config(0, 0, 2);
    RUN_FRED_EVENT(
        "movq %%rsp, %0\n"
        ".byte 0xf1\n",
        : "=m"(pre_rsp)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(cap.entry_rsp == (pre_rsp & ~0x3fULL) - 64,
          "Event SL < CSL does not switch stacks");
    check((cap.entry_config & 3ULL) == 2, "CSL stays 2");
    check(fred_cs_sl(cap.frame.cs) == 2, "Saved old SL == 2");

    set_fred_config(0, 0, 0);
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
}

static void test_sti_shadow(void)
{
    set_fred_config(0, 0, 0);

    /* CLI; STI; UD2 -> fred_ss.sti == 1 */
    RUN_FRED_EVENT(
        "cli\n"
        "sti\n"
        "ud2\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) != 0,
          "HWEXC after CLI;STI has fred_ss.sti == 1");

    /* STI when IF was already 1 -> fred_ss.sti == 0 */
    RUN_FRED_EVENT(
        "sti\n"
        "nop\n"
        "sti\n"
        "ud2\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) == 0,
          "HWEXC after STI with IF already 1 has fred_ss.sti == 0");

    /* MOV SS; UD2 -> fred_ss.sti == 0 (MOV SS shadow != STI shadow) */
    RUN_FRED_EVENT(
        "cli\n"
        "movw %0, %%ax\n"
        "movw %%ax, %%ss\n"
        "ud2\n",
        :
        : "i"(SEL_KDATA)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) == 0,
          "HWEXC after MOV SS has fred_ss.sti == 0");

    /*
     * CLI; MOV SS; STI; UD2 -> STI executes with IF == 0 inside MOV SS shadow
     * and must still establish an STI shadow for the following instruction
     * (Intel FRED Spec Section 5.2.1 footnote 1 & Appendix A.1).
     */
    RUN_FRED_EVENT(
        "cli\n"
        "movw %0, %%ax\n"
        "movw %%ax, %%ss\n"
        "sti\n"
        "ud2\n",
        :
        : "i"(SEL_KDATA)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) != 0,
          "HWEXC after CLI;MOV SS;STI has fred_ss.sti == 1");

    /* CLI; STI; STI; UD2 -> second STI sees IF == 1 and clears STI shadow */
    RUN_FRED_EVENT(
        "cli\n"
        "sti\n"
        "sti\n"
        "ud2\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) == 0,
          "HWEXC after CLI;STI;STI has fred_ss.sti == 0");

    /* CLI; STI; INT $0x55 -> fred_ss.sti == 0 (software event clears STI) */
    RUN_FRED_EVENT(
        "cli\n"
        "sti\n"
        "int $0x55\n",
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check((cap.frame.ss & FRED_SS_STI) == 0,
          "SWINT after CLI;STI has fred_ss.sti == 0");
}

asm(
    "ring3_trigger_int80:\n"
    "    int $0x80\n"
);

static inline uint64_t get_ring3_trigger_int80(void)
{
    uint64_t addr;

    asm("leaq ring3_trigger_int80(%%rip), %0" : "=r"(addr));
    return addr;
}

static void test_ring3_entry(void)
{
    uint64_t rsp0 = (uint64_t)(fred_stack0 + sizeof(fred_stack0));
    uint64_t r3_rsp = (uint64_t)(ring3_stack + sizeof(ring3_stack) - 16);
    uint64_t r3_rip = get_ring3_trigger_int80();
    const uint64_t user_gs = 0x1111222233334444ULL;
    const uint64_t kern_gs = 0x5555666677778888ULL;

    wrmsr(MSR_STAR, ((uint64_t)SEL_KCODE << 32));
    wrmsr(MSR_IA32_FRED_RSP0, rsp0);
    /*
     * ERETU swaps GS.base <-> IA32_KERNEL_GS_BASE on entry to Ring 3, and
     * FRED Ring-3 event delivery swaps them back on entry to Ring 0.
     */
    wrmsr(MSR_GS_BASE, kern_gs);
    wrmsr(MSR_KERNEL_GS_BASE, user_gs);
    set_fred_config(0, 0, 0);

    RUN_FRED_EVENT(
        "pushq %2\n"
        "pushq %0\n"
        "pushq $0x2\n"
        "pushq %3\n"
        "pushq %1\n"
        "pushq $0\n"
        ".byte 0xf3, 0x0f, 0x01, 0xca\n", /* eretu */
        :
        : "r"(r3_rsp), "r"(r3_rip), "i"(SEL_UDATA), "i"(SEL_UCODE)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(cap.from_user == 1, "Ring-3 event enters ring-3 entrypoint (+0)");
    check(cap.entry_rsp == rsp0 - 64, "Ring-3 entry switches to FRED_RSP0");
    check(cap.entry_cs == SEL_KCODE, "Ring-3 entry loads CS from STAR[47:32]");
    check(cap.entry_ss == SEL_KDATA, "Ring-3 entry loads SS = CS + 8");
    check((cap.entry_config & 3ULL) == 0, "Ring-3 entry sets CSL = 0");
    check(cap.entry_gs_base == kern_gs,
          "Ring-3 entry swaps IA32_KERNEL_GS_BASE into GS.base");
    check(cap.entry_kernel_gs_base == user_gs,
          "Ring-3 entry saves old GS.base into IA32_KERNEL_GS_BASE");
    check(cap.frame.cs == SEL_UCODE && fred_cs_sl(cap.frame.cs) == 0,
          "Ring-3 frame saves user CS and SL == 0");
    check((cap.frame.ss & 0xffffULL) == SEL_UDATA,
          "Ring-3 frame saves user SS");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWINT,
          "Ring-3 INT 0x80 type == SWINT");
    check(fred_ss_vector(cap.frame.ss) == 0x80, "Ring-3 INT 0x80 vec == 0x80");
    check((cap.frame.ss & FRED_SS_SWEVENT) != 0, "Ring-3 INT 0x80 swevent=1");
    check((cap.frame.ss & FRED_SS_L) != 0, "Ring-3 64-bit mode L == 1");
    check(fred_ss_insnlen(cap.frame.ss) == 2, "Ring-3 INT 0x80 insnlen == 2");
    check(cap.frame.rsp == r3_rsp, "Ring-3 frame saves user RSP");
}

static void test_nested_and_df(void)
{
    uint64_t rsp2 = (uint64_t)(fred_stack2 + sizeof(fred_stack2));
    uint64_t rsp3 = (uint64_t)(fred_stack3 + sizeof(fred_stack3));
    uint64_t stklvls = (2ULL << (2 * 14)) | /* #PF -> level 2 */
                       (3ULL << (2 * 8));   /* #DF -> level 3 */
    uint64_t bad_rsp = UNMAPPED_ADDR + 0x1000ULL;
    uint64_t int_rip = 0;

    /* Nested #PF during INT $0x55 delivery switches to level 2 with nested=1 */
    wrmsr(MSR_IA32_FRED_RSP2, rsp2);
    wrmsr(MSR_IA32_FRED_RSP3, rsp3);
    wrmsr(MSR_IA32_FRED_STKLVLS, stklvls);
    set_fred_config(0, 0, 0);

    RUN_FRED_EVENT(
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, %0\n"
        "movq %1, %%rsp\n"
        "1:\n"
        "int $0x55\n",
        : "=m"(int_rip)
        : "r"(bad_rsp)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(cap.entry_rsp == rsp2 - 64, "Nested #PF switches to FRED_RSP2");
    check((cap.entry_config & 3ULL) == 2, "Nested #PF updates CSL to 2");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "Nested #PF type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 14, "Nested #PF vector == 14");
    check((cap.frame.ss & FRED_SS_NESTED) != 0, "Nested #PF sets nested=1");
    check(fred_ss_insnlen(cap.frame.ss) == 0,
          "Nested #PF does not leak outer SWINT insnlen");
    check((cap.frame.ss & FRED_SS_SWEVENT) == 0,
          "Nested #PF clears swevent");
    check(cap.frame.rip == int_rip,
          "Nested #PF saved RIP references original INT insn");
    check(cap.frame.rsp == bad_rsp,
          "Nested #PF restores pre-delivery RSP");
    check(cap.frame.edata == bad_rsp - 8,
          "Nested #PF edata matches faulting stack push address");

    /* Double fault when nested #PF also faults on unmapped FRED_RSP2 */
    wrmsr(MSR_IA32_FRED_RSP2, UNMAPPED_ADDR + 0x2000ULL);
    set_fred_config(0, 0, 0);

    RUN_FRED_EVENT(
        "movq %0, %%rsp\n"
        "int $0x55\n",
        :
        : "r"(bad_rsp)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(cap.entry_rsp == rsp3 - 64, "#DF switches to FRED_RSP3");
    check((cap.entry_config & 3ULL) == 3, "#DF updates CSL to 3");
    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "#DF type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 8, "#DF vector == 8");
    check((cap.frame.ss & FRED_SS_NESTED) == 0, "#DF has nested == 0");
    check(cap.frame.err == 0, "#DF error code == 0");
    check(cap.frame.edata == 0, "#DF edata == 0");
}

static volatile uint64_t watched_zero;

static void test_pending_db_dropped(void)
{
    uint64_t dr7 = (1ULL << 1) |    /* G0 = 1 */
                   (3ULL << 16) |   /* R/W0 = 11b (data read/write) */
                   (2ULL << 18);    /* LEN0 = 10b (8 bytes) */
    uint64_t div_rip = 0;

    /*
     * Intel FRED Spec Section 5.3: FRED event delivery drops any debug traps
     * pending at the time the original event occurred. A `divq` reading a
     * watched zero memory operand triggers both a data breakpoint (BP_CPU)
     * and #DE; delivering #DE via FRED must drop the pending #DB rather than
     * firing a spurious #DB at the first instruction of the FRED handler.
     */
    watched_zero = 0;
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    set_fred_config(0, 0, 0);

    asm volatile("mov %0, %%dr0" : : "r"((uint64_t)&watched_zero) : "memory");
    asm volatile("mov %0, %%dr6" : : "r"(0ULL) : "memory");
    asm volatile("mov %0, %%dr7" : : "r"(dr7) : "memory");

    RUN_FRED_EVENT(
        "xorl %%edx, %%edx\n"
        "movq $1, %%rax\n"
        "leaq 1f(%%rip), %%rcx\n"
        "movq %%rcx, %0\n"
        "1:\n"
        "divq watched_zero(%%rip)\n",
        : "=m"(div_rip)
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    asm volatile("mov %0, %%dr7" : : "r"(0ULL) : "memory");
    asm volatile("mov %0, %%dr6" : : "r"(0ULL) : "memory");

    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_HWEXC,
          "Pending #DB dropped on #DE: type == HWEXC");
    check(fred_ss_vector(cap.frame.ss) == 0,
          "Pending #DB dropped on #DE: vector == 0 (#DE, not spurious #DB)");
    check(cap.frame.rip == div_rip,
          "Pending #DB dropped on #DE: saved RIP == divq");
}


static void test_inst_bp_survives_fred_delivery(void)
{
    /*
     * Regression test for union type confusion in do_interrupt64_fred():
     * env->cpu_breakpoint[i] and env->cpu_watchpoint[i] share a union.
     * Clearing BP_WATCHPOINT_HIT through env->cpu_watchpoint[i] when DR0..DR3
     * hold instruction breakpoints (DR7_TYPE_BP_INST) performs a 4-byte
     * out-of-bounds read-modify-write at offset 32 past the 32-byte
     * CPUBreakpoint allocation.
     */
    uint64_t dr7 = (1ULL << 1) | (1ULL << 3) | (1ULL << 5) | (1ULL << 7);
    uint64_t dummy_base = (uint64_t)&watched_zero + 0x1000;

    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    set_fred_config(0, 0, 0);

    for (int round = 0; round < 8; round++) {
        asm volatile("mov %0, %%dr0" : : "r"(dummy_base + round * 16 + 0) : "memory");
        asm volatile("mov %0, %%dr1" : : "r"(dummy_base + round * 16 + 4) : "memory");
        asm volatile("mov %0, %%dr2" : : "r"(dummy_base + round * 16 + 8) : "memory");
        asm volatile("mov %0, %%dr3" : : "r"(dummy_base + round * 16 + 12) : "memory");
        asm volatile("mov %0, %%dr6" : : "r"(0ULL) : "memory");
        asm volatile("mov %0, %%dr7" : : "r"(dr7) : "memory");

        RUN_FRED_EVENT(
            "int $0x80\n",
            :
            :
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");

        /* Remove all 4 instruction breakpoints via QTAILQ_REMOVE */
        asm volatile("mov %0, %%dr7" : : "r"(0ULL) : "memory");
        asm volatile("mov %0, %%dr6" : : "r"(0ULL) : "memory");
    }

    check(fred_ss_type(cap.frame.ss) == FRED_EVENT_SWINT &&
          fred_ss_vector(cap.frame.ss) == 0x80,
          "Instruction breakpoints in DR0..DR3 survive FRED event delivery");
}

int main(void)
{
    uint64_t orig_cr4;
    uint64_t err = 0;

    setup_tables();
    orig_cr4 = read_cr4();

    set_fred_config(0, 0, 0);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    test_ring0_hwexc();
    test_redzone_and_align();
    test_pf_event_data();
    test_sw_events();
    test_db_event_data();
    test_stack_levels();
    test_sti_shadow();
    test_ring3_entry();
    test_nested_and_df();
    test_pending_db_dropped();
    test_inst_bp_survives_fred_delivery();

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-fred-delivery: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-delivery: PASS\n");
    return 0;
}
