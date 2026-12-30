/*
 * Test RSM 64-bit CR4.FRED preservation and Intel FRED Spec Section 12
 * shutdown on restoring invalid state with CR4.FRED=1:
 *   1) CPL=0 compatibility mode (CS.L=0)
 *   2) IA32_EFER.LMA=0
 *   3) CPL=1 (ring 1/2 disallowed under FRED)
 *   4) CPL=3 with IOPL!=0
 *
 * Select which shutdown case to run via -DFRED_RSM_CASE=<1..4>.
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

#define FRED_RSM_CASE_CPL0_COMPAT   1
#define FRED_RSM_CASE_LMA0          2
#define FRED_RSM_CASE_CPL1          3
#define FRED_RSM_CASE_CPL3_IOPL     4

#ifndef FRED_RSM_CASE
#define FRED_RSM_CASE FRED_RSM_CASE_CPL0_COMPAT
#endif

static uint8_t fred_stack0[4096] __attribute__((aligned(64)));

asm(
    ".balign 4096\n"
    "fred_rsm_entry:\n"
    "    hlt\n"
    ".balign 256\n"
    "    hlt\n"
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_rsm_entry(%%rip), %0" : "=r"(addr));
    return addr;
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
    /* MMIO write to local APIC register */
    *(volatile uint32_t *)(APIC_BASE_ADDR + reg) = val;
}

static inline uint32_t apic_read(uint32_t reg)
{
    /* MMIO read from local APIC register */
    return *(volatile uint32_t *)(APIC_BASE_ADDR + reg);
}

static void send_self_smi(void)
{
    apic_write(APIC_ICR_HIGH, 0);
    apic_write(APIC_ICR_LOW, APIC_ICR_SELF | APIC_ICR_DM_SMI);
    asm volatile("nop; nop; nop; nop" : : : "memory");
}

static void install_smm_handler(const uint8_t *code, unsigned int len)
{
    /* Write directly to physical SMRAM entry address */
    volatile uint8_t *dst = (volatile uint8_t *)SMM_ENTRY_ADDR;

    for (unsigned int i = 0; i < len; i++) {
        dst[i] = code[i];
    }
}

int main(void)
{
    uint64_t orig_cr4, apic_base, err = 0;

    /*
     * 16-bit real-mode SMM handler 1: plain RSM (0f aa).
     * Verifies SMI -> RSM preserves 64-bit CR4.FRED=1 when state is valid.
     */
    static const uint8_t smm_valid_rsm[] = {
        0x0f, 0xaa, /* rsm */
    };

    /*
     * 16-bit real-mode SMM handler 2: corrupt one Section 12 invariant in
     * the 64-bit SMRAM state-save map (sm_state = SMBASE + 0x8000, addressed
     * via cs:(0x8000 + offset) since CS.base == SMBASE), then execute RSM.
     */
#if FRED_RSM_CASE == FRED_RSM_CASE_CPL0_COMPAT
    /* Clear CS.L (bit 13 = 0x2000) at sm_state + 0x7e12 (cs:0xfe12) */
    static const char case_name[] = "cpl0-compat";
    static const uint8_t smm_invalid_fred_rsm[] = {
        0x2e, 0x81, 0x26, 0x12, 0xfe, 0xff, 0xdf, /* andw $0xdfff, %cs:0xfe12 */
        0x0f, 0xaa,                               /* rsm */
    };
#elif FRED_RSM_CASE == FRED_RSM_CASE_LMA0
    /* Clear EFER.LMA|LME (0x0500) at sm_state + 0x7ed0 (cs:0xfed0) */
    static const char case_name[] = "lma0";
    static const uint8_t smm_invalid_fred_rsm[] = {
        0x2e, 0x81, 0x26, 0xd0, 0xfe, 0xff, 0xfa, /* andw $0xfaff, %cs:0xfed0 */
        0x0f, 0xaa,                               /* rsm */
    };
#elif FRED_RSM_CASE == FRED_RSM_CASE_CPL1
    /* Set SS.DPL = 1 (0x0020) at sm_state + 0x7e22 (cs:0xfe22) -> CPL=1 */
    static const char case_name[] = "cpl1";
    static const uint8_t smm_invalid_fred_rsm[] = {
        0x2e, 0x81, 0x0e, 0x22, 0xfe, 0x20, 0x00, /* orw $0x0020, %cs:0xfe22 */
        0x0f, 0xaa,                               /* rsm */
    };
#elif FRED_RSM_CASE == FRED_RSM_CASE_CPL3_IOPL
    /* Set SS/CS DPL = 3 (0x0060) and EFLAGS.IOPL = 3 (0x3000 at cs:0xff70) */
    static const char case_name[] = "cpl3-iopl";
    static const uint8_t smm_invalid_fred_rsm[] = {
        0x2e, 0x81, 0x0e, 0x22, 0xfe, 0x60, 0x00, /* orw $0x0060, %cs:0xfe22 */
        0x2e, 0x81, 0x0e, 0x12, 0xfe, 0x60, 0x00, /* orw $0x0060, %cs:0xfe12 */
        0x2e, 0x81, 0x0e, 0x70, 0xff, 0x00, 0x30, /* orw $0x3000, %cs:0xff70 */
        0x0f, 0xaa,                               /* rsm */
    };
#else
#error "Unknown FRED_RSM_CASE"
#endif

    setup_tables();
    apic_base = rdmsr(MSR_IA32_APIC_BASE);
    wrmsr(MSR_IA32_APIC_BASE, apic_base | APIC_BASE_ENABLE);
    apic_write(APIC_SVR, apic_read(APIC_SVR) | 0x1ff);

    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    orig_cr4 = read_cr4();
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1, "Enable CR4.FRED");

    install_smm_handler(smm_valid_rsm, sizeof(smm_valid_rsm));
    send_self_smi();
    check((read_cr4() & CR4_FRED) == CR4_FRED,
          "Valid SMI/RSM roundtrip preserves 64-bit CR4.FRED=1");

    if (test_failures) {
        ml_printf("test-fred-rsm (%s): FAILED before shutdown (%d)\n",
                  case_name, test_failures);
        return 1;
    }

    ml_printf("test-fred-rsm (%s): valid RSM ok, triggering shutdown\n",
              case_name);
    install_smm_handler(smm_invalid_fred_rsm, sizeof(smm_invalid_fred_rsm));
    send_self_smi();

    /* Should not reach here: invalid RSM must trigger shutdown */
    ml_printf("test-fred-rsm (%s): UNEXPECTED return from invalid RSM\n",
              case_name);
    return 1;
}
