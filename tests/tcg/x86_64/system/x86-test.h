/*
 * Shared helpers for x86_64 bare-metal system TCG tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef X86_TEST_H
#define X86_TEST_H

#include <stdint.h>
#include <stdbool.h>
#include <minilib.h>

#define VEC_UD          6
#define VEC_NP          11
#define VEC_GP          13

#define SEL_KCODE       0x08
#define SEL_KDATA       0x10
#define SEL_DATA32_HI   0x18 /* base = 0x87654321, DPL=3, P=1, A=0 */
#define SEL_DATA_NP     0x20 /* P=0 */
#define SEL_SYS         0x28 /* S=0 */
#define SEL_CODE_XO     0x30 /* S=1, CS=1, R=0 */
#define SEL_DATA_DPL0   0x38 /* DPL=0, P=1 */
#define SEL_DATA32_LO   0x40 /* base = 0x12345678, DPL=3, P=1, A=0 */
#define SEL_UCODE       0x4b /* GDT 9, RPL=3 */
#define SEL_UDATA       0x53 /* GDT 10, RPL=3 */
#define SEL_TSS         0x58 /* GDT 11..12 (16-byte 64-bit TSS) */

static int test_failures;

static inline void check(bool cond, const char *msg)
{
    if (!cond) {
        ml_printf("FAIL: %s\n", msg);
        test_failures++;
    }
}

struct idt_entry {
    uint16_t off_low;
    uint16_t sel;
    uint8_t ist;
    uint8_t type_attr;
    uint16_t off_mid;
    uint32_t off_high;
    uint32_t zero;
} __attribute__((packed));

struct desc_ptr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

struct tss64 {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} __attribute__((packed));

struct excp_frame {
    uint64_t vec;
    uint64_t err;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
};

static uint64_t test_gdt[13] __attribute__((aligned(16)));
static struct idt_entry test_idt[256] __attribute__((aligned(16)));
static struct tss64 test_tss __attribute__((aligned(16)));
static uint8_t ring0_excp_stack[8192] __attribute__((aligned(16)));
static uint8_t ring3_stack[4096] __attribute__((aligned(16)));

static int last_excp_vec;
static uint64_t last_excp_err;
static uint64_t excp_fixup_rip;

static uint64_t ring0_saved_rsp __attribute__((used));
static uint64_t ring0_resume_rip __attribute__((used));

static inline uint64_t make_seg_desc(uint32_t base, uint32_t limit,
                                     uint8_t access, uint8_t flags)
{
    uint64_t d = 0;

    d |= (uint64_t)(limit & 0xffff);
    d |= (uint64_t)(base & 0xffffff) << 16;
    d |= (uint64_t)access << 40;
    d |= (uint64_t)((limit >> 16) & 0xf) << 48;
    d |= (uint64_t)(flags & 0xf) << 52;
    d |= (uint64_t)((base >> 24) & 0xff) << 56;
    return d;
}

static inline void set_idt_gate(int vec, void (*handler)(void),
                                uint8_t type_attr)
{
    uint64_t addr = (uint64_t)handler;

    test_idt[vec].off_low = addr & 0xffff;
    test_idt[vec].sel = SEL_KCODE;
    test_idt[vec].ist = 0;
    test_idt[vec].type_attr = type_attr;
    test_idt[vec].off_mid = (addr >> 16) & 0xffff;
    test_idt[vec].off_high = (addr >> 32) & 0xffffffffU;
    test_idt[vec].zero = 0;
}

void excp_dispatch(struct excp_frame *f);
void excp_dispatch(struct excp_frame *f)
{
    last_excp_vec = (int)f->vec;
    last_excp_err = f->err;
    if (excp_fixup_rip) {
        f->rip = excp_fixup_rip;
        excp_fixup_rip = 0;
        return;
    }
    ml_printf("UNEXPECTED EXCEPTION vec=%d err=0x%lx rip=0x%lx\n",
              (int)f->vec, (unsigned long)f->err, (unsigned long)f->rip);
    asm volatile("out %0, $0xf4" : : "a"((uint16_t)1));
    for (;;) {
        asm volatile("hlt");
    }
}

extern void isr_ud(void);
extern void isr_np(void);
extern void isr_gp(void);
extern void isr_int80(void);

asm(
    ".global isr_ud\n"
    "isr_ud:\n"
    "    pushq $0\n"
    "    pushq $6\n"
    "    jmp excp_common\n"
    ".global isr_np\n"
    "isr_np:\n"
    "    pushq $11\n"
    "    jmp excp_common\n"
    ".global isr_gp\n"
    "isr_gp:\n"
    "    pushq $13\n"
    "    jmp excp_common\n"
    "excp_common:\n"
    "    pushq %rax; pushq %rcx; pushq %rdx; pushq %rsi; pushq %rdi\n"
    "    pushq %r8; pushq %r9; pushq %r10; pushq %r11\n"
    "    leaq 72(%rsp), %rdi\n"
    "    call excp_dispatch\n"
    "    popq %r11; popq %r10; popq %r9; popq %r8\n"
    "    popq %rdi; popq %rsi; popq %rdx; popq %rcx; popq %rax\n"
    "    addq $16, %rsp\n"
    "    iretq\n"
    ".global isr_int80\n"
    "isr_int80:\n"
    "    movq ring0_saved_rsp(%rip), %rsp\n"
    "    jmp *ring0_resume_rip(%rip)\n"
);

static inline void setup_tables(void)
{
    uint64_t tss_base = (uint64_t)&test_tss;
    uint32_t tss_limit = sizeof(test_tss) - 1;
    struct desc_ptr gdtr, idtr;

    test_gdt[0] = 0;
    /* 0x08: 64-bit Ring-0 code */
    test_gdt[1] = make_seg_desc(0, 0xfffff, 0x9b, 0xa);
    /* 0x10: Ring-0 data */
    test_gdt[2] = make_seg_desc(0, 0xfffff, 0x93, 0xc);
    /* 0x18: 32-bit R/W data, base=0x87654321, limit=0x12345, DPL=3, P=1, A=0 */
    test_gdt[3] = make_seg_desc(0x87654321U, 0x12345U, 0xf2, 0x4);
    /* 0x20: Non-present data (P=0, DPL=3) */
    test_gdt[4] = make_seg_desc(0x00100000U, 0xffffU, 0x72, 0x4);
    /* 0x28: System descriptor (S=0, P=1, DPL=3) */
    test_gdt[5] = make_seg_desc(0x00100000U, 0xffffU, 0xe2, 0x0);
    /* 0x30: Execute-only code segment (S=1, CS=1, R=0, P=1, DPL=3) */
    test_gdt[6] = make_seg_desc(0x00100000U, 0xffffU, 0xf8, 0x4);
    /* 0x38: Data segment with DPL=0, P=1 */
    test_gdt[7] = make_seg_desc(0x00200000U, 0xffffU, 0x92, 0x4);
    /* 0x40: 32-bit R/W data, base=0x12345678, DPL=3, P=1, A=0 */
    test_gdt[8] = make_seg_desc(0x12345678U, 0x54321U, 0xf2, 0x4);
    /* 0x48: 64-bit Ring-3 code (DPL=3, L=1, G=1) */
    test_gdt[9] = make_seg_desc(0, 0xfffff, 0xfb, 0xa);
    /* 0x50: Ring-3 data/stack (DPL=3, B=1, G=1) */
    test_gdt[10] = make_seg_desc(0, 0xfffff, 0xf3, 0xc);
    /* 0x58: 64-bit Available TSS (16 bytes across entries 11 and 12) */
    test_gdt[11] = make_seg_desc((uint32_t)tss_base, tss_limit, 0x89, 0x0);
    test_gdt[12] = tss_base >> 32;

    test_tss.rsp0 = (uint64_t)(ring0_excp_stack + sizeof(ring0_excp_stack));
    test_tss.iomap_base = sizeof(test_tss);

    gdtr.limit = sizeof(test_gdt) - 1;
    gdtr.base = (uint64_t)test_gdt;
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
        : : "i"(SEL_KCODE), "i"(SEL_KDATA) : "rax", "memory");
    asm volatile("ltr %0" : : "r"((uint16_t)SEL_TSS));

    set_idt_gate(VEC_UD, isr_ud, 0x8e);
    set_idt_gate(VEC_NP, isr_np, 0x8e);
    set_idt_gate(VEC_GP, isr_gp, 0x8e);
    set_idt_gate(0x80, isr_int80, 0xee);

    idtr.limit = sizeof(test_idt) - 1;
    idtr.base = (uint64_t)test_idt;
    asm volatile("lidt %0" : : "m"(idtr));
}

static inline void cpuid(uint32_t leaf, uint32_t subleaf,
                         uint32_t *eax, uint32_t *ebx,
                         uint32_t *ecx, uint32_t *edx)
{
    asm volatile("cpuid"
                 : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                 : "a"(leaf), "c"(subleaf));
}

static inline uint64_t read_cr0(void)
{
    uint64_t val;

    asm volatile("mov %%cr0, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_cr4(void)
{
    uint64_t val;

    asm volatile("mov %%cr4, %0" : "=r"(val));
    return val;
}

static inline int write_cr0_safe(uint64_t val, uint64_t *err_out)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        "mov %0, %%cr0\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "r"(val) : "rdx", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static inline int write_cr4_safe(uint64_t val, uint64_t *err_out)
{
    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        "mov %0, %%cr4\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "r"(val) : "rdx", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static inline int rdmsr_safe(uint32_t msr, uint64_t *val_out,
                             uint64_t *err_out)
{
    uint32_t lo = 0, hi = 0;

    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        "rdmsr\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : "=a"(lo), "=d"(hi) : "c"(msr) : "rsi", "memory");
    if (val_out) {
        *val_out = ((uint64_t)hi << 32) | lo;
    }
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static inline int wrmsr_safe(uint32_t msr, uint64_t val, uint64_t *err_out)
{
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);

    last_excp_vec = -1;
    last_excp_err = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rsi\n"
        "movq %%rsi, excp_fixup_rip(%%rip)\n"
        "wrmsr\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : "c"(msr), "a"(lo), "d"(hi) : "rsi", "memory");
    if (err_out) {
        *err_out = last_excp_err;
    }
    return last_excp_vec;
}

static inline void run_in_ring3(void (*fn)(void))
{
    uint64_t r3_rsp = (uint64_t)(ring3_stack + sizeof(ring3_stack) - 16);
    uint64_t r3_rip = (uint64_t)fn;

    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %%rsp, ring0_saved_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, ring0_resume_rip(%%rip)\n"
        "pushq %2\n"
        "pushq %0\n"
        "pushfq\n"
        "pushq %3\n"
        "pushq %1\n"
        "iretq\n"
        "1:\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        : "+D"(r3_rsp), "+S"(r3_rip)
        : "i"(SEL_UDATA), "i"(SEL_UCODE)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
}

#endif /* X86_TEST_H */
