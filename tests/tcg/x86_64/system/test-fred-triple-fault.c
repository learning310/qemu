/*
 * Test that a fault during FRED #DF delivery triggers a triple fault reset.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_RSP2      0x000001ceU
#define MSR_IA32_FRED_RSP3      0x000001cfU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define UNMAPPED_ADDR           0x100000000ULL

static uint8_t fred_stack0[4096] __attribute__((aligned(64)));

static inline void wrmsr(uint32_t msr, uint64_t val)
{
    asm volatile("wrmsr"
                 :
                 : "c"(msr), "a"((uint32_t)val), "d"((uint32_t)(val >> 32)));
}

asm(
    ".balign 4096\n"
    "fred_tf_entry:\n"
    "    hlt\n"
    ".balign 256\n"
    "    hlt\n"
);

static inline uint64_t get_fred_entry(void)
{
    uint64_t addr;

    asm("leaq fred_tf_entry(%%rip), %0" : "=r"(addr));
    return addr;
}

int main(void)
{
    uint64_t orig_cr4, err = 0;

    orig_cr4 = read_cr4();
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_RSP2, UNMAPPED_ADDR + 0x2000ULL);
    wrmsr(MSR_IA32_FRED_RSP3, UNMAPPED_ADDR + 0x3000ULL);
    wrmsr(MSR_IA32_FRED_STKLVLS,
          (2ULL << (2 * 14)) | /* #PF -> level 2 (unmapped) */
          (3ULL << (2 * 8)));  /* #DF -> level 3 (unmapped) */
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry());

    if (write_cr4_safe(orig_cr4 | CR4_FRED, &err) != -1) {
        ml_printf("test-fred-triple-fault: FAIL enable CR4.FRED\n");
        return 1;
    }

    ml_printf("test-fred-triple-fault: triggering\n");
    asm volatile(
        "movq %0, %%rsp\n"
        "int $0x55\n"
        :
        : "r"(UNMAPPED_ADDR + 0x1000ULL)
        : "memory");

    ml_printf("test-fred-triple-fault: FAIL did not triple fault\n");
    return 1;
}
