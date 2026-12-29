/*
 * Test CR4 reserved-bit #GP(0) handling and valid bit updates in 64-bit mode
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_DE      (1ULL << 3)

int main(void)
{
    uint64_t orig_cr4;
    uint64_t err = 0;
    int vec;

    setup_tables();
    orig_cr4 = read_cr4();

    /* Writing reserved upper CR4 bits outside SVM guest mode must raise #GP */
    vec = write_cr4_safe(orig_cr4 | (1ULL << 33), &err);
    check(vec == VEC_GP && err == 0, "MOV CR4 bit 33 -> #GP(0)");
    check(read_cr4() == orig_cr4, "CR4 unchanged after bit 33 #GP");

    vec = write_cr4_safe(orig_cr4 | (1ULL << 63), &err);
    check(vec == VEC_GP && err == 0, "MOV CR4 bit 63 -> #GP(0)");
    check(read_cr4() == orig_cr4, "CR4 unchanged after bit 63 #GP");

    /* Valid CR4 update should succeed and read back accurately */
    vec = write_cr4_safe(orig_cr4 | CR4_DE, &err);
    check(vec == -1, "MOV CR4.DE=1 succeeds");
    check((read_cr4() & CR4_DE) == CR4_DE, "CR4.DE set");

    vec = write_cr4_safe(orig_cr4, &err);
    check(vec == -1, "Restore CR4 succeeds");
    check(read_cr4() == orig_cr4, "CR4 restored");

    if (test_failures) {
        ml_printf("test-cr4: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-cr4: PASS\n");
    return 0;
}
