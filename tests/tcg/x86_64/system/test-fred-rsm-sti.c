/*
 * Test that STI interrupt-shadow state inside SMM does not leak across RSM:
 *   1) SMM executing `sti; rsm` back to Ring 0 must not set FRED_SS_STI on
 *      the first Ring-0 FRED event after RSM.
 *   2) SMM executing `sti; rsm` back to valid Ring 3 (CPL=3, IOPL=0,
 *      CR4.FRED=1) must not falsely trigger FRED RSM shutdown.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_IA32_APIC_BASE      0x0000001bU
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define APIC_BASE_ADDR          0xfee00000ULL
#define APIC_BASE_ENABLE        (1ULL << 11)
#define APIC_SVR                0x0f0U
#define APIC_ICR_LOW            0x300U
#define APIC_ICR_HIGH           0x310U
#define APIC_ICR_DM_SMI         0x00000200U
#define APIC_ICR_SELF           0x00040000U

#define SMBASE_DEFAULT          0x30000ULL
#define SMM_ENTRY_ADDR          (SMBASE_DEFAULT + 0x8000ULL)

#define FRED_EVENT_HWEXC        3
#define FRED_SS_STI             (1ULL << 16)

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
static uint8_t scratch_stack[4096] __attribute__((aligned(64), used));

static int captured_from_user;
static struct fred_frame_raw captured_frame;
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

static inline void apic_write(uint32_t reg, uint32_t val)
{
    *(volatile uint32_t *)(APIC_BASE_ADDR + reg) = val;
}

static inline uint32_t apic_read(uint32_t reg)
{
    return *(volatile uint32_t *)(APIC_BASE_ADDR + reg);
}

static void install_smm_handler(const uint8_t *code, unsigned int len)
{
    volatile uint8_t *dst = (volatile uint8_t *)SMM_ENTRY_ADDR;

    for (unsigned int i = 0; i < len; i++) {
        dst[i] = code[i];
    }
}

static void __attribute__((used))
fred_record_and_resume(int from_user, uint64_t entry_rsp)
{
    const struct fred_frame_raw *f = (const struct fred_frame_raw *)entry_rsp;

    captured_from_user = from_user;
    captured_frame = *f;
    wrmsr(MSR_IA32_FRED_CONFIG, rdmsr(MSR_IA32_FRED_CONFIG) & ~3ULL);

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
    "fred_rsm_sti_entry:\n"
    "    movq %rsp, %rsi\n"
    "    movl $1, %edi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
    ".balign 256\n"
    "    movq %rsp, %rsi\n"
    "    movl $0, %edi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
);

extern char fred_rsm_sti_entry[];

static void trigger_smi_then_ud2(void)
{
    uint64_t icr_low = APIC_BASE_ADDR + APIC_ICR_LOW;
    uint32_t icr_val = APIC_ICR_SELF | APIC_ICR_DM_SMI;

    apic_write(APIC_ICR_HIGH, 0);

    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %%rsp, resume_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, resume_rip(%%rip)\n"
        "movl %1, (%0)\n"
        "ud2\n"
        "1:\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"(icr_low), "r"(icr_val)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
}

int main(void)
{
    uint64_t orig_cr4, apic_base, err = 0;

    /* 16-bit SMM handler 1: sti; rsm (returns to Ring 0) */
    static const uint8_t smm_sti_rsm_ring0[] = {
        0xfb,       /* sti */
        0x0f, 0xaa, /* rsm */
    };

    /*
     * 16-bit SMM handler 2: modify 64-bit SMRAM saved state to valid Ring 3
     * (CS=0x4b/DPL=3, SS=0x53/DPL=3, RFLAGS.IOPL=0), then execute `sti; rsm`.
     */
    static const uint8_t smm_sti_rsm_ring3[] = {
        0x2e, 0xc7, 0x06, 0x10, 0xfe, 0x4b, 0x00, /* movw $0x004b, %cs:0xfe10 */
        0x2e, 0x81, 0x0e, 0x12, 0xfe, 0x60, 0x00, /* orw  $0x0060, %cs:0xfe12 */
        0x2e, 0xc7, 0x06, 0x20, 0xfe, 0x53, 0x00, /* movw $0x0053, %cs:0xfe20 */
        0x2e, 0x81, 0x0e, 0x22, 0xfe, 0x60, 0x00, /* orw  $0x0060, %cs:0xfe22 */
        0x2e, 0x81, 0x26, 0x70, 0xff, 0xff, 0xcf, /* andw $0xcfff, %cs:0xff70 */
        0xfb,                                     /* sti */
        0x0f, 0xaa,                               /* rsm */
    };

    setup_tables();
    apic_base = rdmsr(MSR_IA32_APIC_BASE);
    wrmsr(MSR_IA32_APIC_BASE, apic_base | APIC_BASE_ENABLE);
    apic_write(APIC_SVR, apic_read(APIC_SVR) | 0x1ff);

    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, (uint64_t)fred_rsm_sti_entry);

    orig_cr4 = read_cr4();
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1, "Enable CR4.FRED");

    /* Case 1: SMM `sti; rsm` -> Ring 0 must not leak STI shadow */
    install_smm_handler(smm_sti_rsm_ring0, sizeof(smm_sti_rsm_ring0));
    trigger_smi_then_ud2();

    check(captured_from_user == 0, "Ring-0 post-RSM #UD entered ring-0 entry");
    check(fred_ss_type(captured_frame.ss) == FRED_EVENT_HWEXC,
          "Ring-0 post-RSM #UD type == HWEXC");
    check(fred_ss_vector(captured_frame.ss) == 6,
          "Ring-0 post-RSM #UD vector == 6");
    check((captured_frame.ss & FRED_SS_STI) == 0,
          "Ring-0 post-RSM #UD has STI == 0 (SMM STI shadow not leaked)");

    /* Case 2: SMM `sti; rsm` -> valid Ring 3 must not trigger FRED shutdown */
    install_smm_handler(smm_sti_rsm_ring3, sizeof(smm_sti_rsm_ring3));
    trigger_smi_then_ud2();

    check(captured_from_user == 1,
          "Ring-3 post-RSM #UD entered ring-3 entry without shutdown");
    check(fred_ss_type(captured_frame.ss) == FRED_EVENT_HWEXC,
          "Ring-3 post-RSM #UD type == HWEXC");
    check(fred_ss_vector(captured_frame.ss) == 6,
          "Ring-3 post-RSM #UD vector == 6");
    check((captured_frame.ss & FRED_SS_STI) == 0,
          "Ring-3 post-RSM #UD has STI == 0");

    if (test_failures) {
        ml_printf("test-fred-rsm-sti: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-rsm-sti: PASS\n");
    return 0;
}
