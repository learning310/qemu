/*
 * Test ERETU (Event Return to User, F3 0F 01 CA) instruction
 * (Intel FRED Specification, Section 6.2 and Appendix A.3).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)

#define MSR_STAR                0xc0000081U
#define MSR_GS_BASE             0xc0000101U
#define MSR_KERNEL_GS_BASE      0xc0000102U
#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define VEC_DB                  1
#define VEC_SS                  12

#define FRED_EVENT_TYPE_HWEXC   3
#define FRED_EVENT_TYPE_SWINT   4

#define FRED_CS_SL_SHIFT        16

#define FRED_SS_STI             (1ULL << 16)
#define FRED_SS_SWEVENT         (1ULL << 17)
#define FRED_SS_NMI             (1ULL << 18)
#define FRED_SS_L               (1ULL << 57)

#define RFLAGS_TF               (1ULL << 8)
#define RFLAGS_IF               (1ULL << 9)
#define RFLAGS_IOPL_MASK        (3ULL << 12)
#define RFLAGS_RF               (1ULL << 16)
#define RFLAGS_VM               (1ULL << 17)

#define DR6_BS                  (1ULL << 14)

/* Custom extended GDT for STAR fast-path and Case-3 descriptor tests */
#define EGDT_STAR_CS32          0x1b /* idx 3, RPL=3: STAR[63:48] */
#define EGDT_STAR_SS            0x23 /* idx 4, RPL=3: STAR[63:48] + 8 */
#define EGDT_STAR_CS64          0x2b /* idx 5, RPL=3: STAR[63:48] + 16 */
#define EGDT_CUST_CS64          0x33 /* idx 6, RPL=3: 64-bit user code */
#define EGDT_CUST_SS            0x3b /* idx 7, RPL=3: user data/stack */
#define EGDT_CUST_CS32          0x43 /* idx 8, RPL=3: 32-bit compat code */
#define EGDT_CS32_SM_LIM        0x4b /* idx 9, RPL=3: compat CS limit=0xfff */
#define EGDT_CS_NP              0x53 /* idx 10, RPL=3: non-present code */
#define EGDT_SS_NP              0x5b /* idx 11, RPL=3: non-present data */
#define EGDT_CS_DPL0            0x63 /* idx 12, RPL=3: non-conforming DPL=0 */
#define EGDT_SS_DPL0            0x6b /* idx 13, RPL=3: data DPL=0 */
#define EGDT_SS_RO              0x73 /* idx 14, RPL=3: read-only data DPL=3 */
#define EGDT_CS_LD_BAD          0x7b /* idx 15, RPL=3: invalid L=1 & D=1 */
#define EGDT_CS_CONF            0x83 /* idx 16, RPL=3: conforming DPL=0 L=1 */
#define EGDT_TSS                0x88 /* idx 17..18: 64-bit TSS */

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

static uint64_t eretu_gdt[19] __attribute__((aligned(16)));
static uint8_t fred_stack0[4096] __attribute__((aligned(64)));
static uint8_t fred_stack1[4096] __attribute__((aligned(64)));
static uint8_t fred_stack2[4096] __attribute__((aligned(64)));
static uint8_t user_stack[4096] __attribute__((aligned(64)));
static struct fred_frame eretu_frame __attribute__((aligned(64)));
static uint64_t saved_r0_rsp;

static struct fred_frame last_r0_frame;
static struct fred_frame last_r3_frame;
static int r0_event_count;
static int r3_event_count;
static uint64_t r0_fixup_rip;
static uint64_t r0_resume_rsp;
static uint64_t r0_resume_rip;
static uint64_t last_r3_gs_base_in_kernel;
static uint64_t last_r3_kgs_base_in_kernel;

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

static void set_fred_csl(uint32_t csl)
{
    uint64_t cfg = rdmsr(MSR_IA32_FRED_CONFIG);

    cfg = (cfg & ~3ULL) | (csl & 3ULL);
    wrmsr(MSR_IA32_FRED_CONFIG, cfg);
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
    ml_printf("UNEXPECTED R0 FRED EVENT vec=%u type=%u err=0x%lx rip=0x%lx\n",
              fred_ss_vector(f->ss), fred_ss_type(f->ss),
              (unsigned long)f->err, (unsigned long)f->rip);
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
    last_r3_gs_base_in_kernel = rdmsr(MSR_GS_BASE);
    last_r3_kgs_base_in_kernel = rdmsr(MSR_KERNEL_GS_BASE);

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
    "fred_eretu_entry:\n"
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
    uint64_t addr;

    asm("leaq fred_eretu_entry(%%rip), %0" : "=r"(addr));
    return addr;
}

static void setup_eretu_gdt(void)
{
    uint64_t tss_base = (uint64_t)&test_tss;
    uint32_t tss_limit = sizeof(test_tss) - 1;
    struct desc_ptr gdtr;

    eretu_gdt[0] = 0;
    /* 0x08: 64-bit Ring-0 code */
    eretu_gdt[1] = make_seg_desc(0, 0xfffff, 0x9b, 0xa);
    /* 0x10: Ring-0 data */
    eretu_gdt[2] = make_seg_desc(0, 0xfffff, 0x93, 0xc);
    /*
     * Leave STAR user slots (3, 4, 5) intentionally NON-PRESENT so tests
     * prove Case 1 / Case 2 fast paths do not read descriptors from GDT!
     */
    eretu_gdt[3] = 0;
    eretu_gdt[4] = 0;
    eretu_gdt[5] = 0;
    /* 0x33: Custom 64-bit Ring-3 code (DPL=3, P=1, L=1, D=0, G=1) */
    eretu_gdt[6] = make_seg_desc(0, 0xfffff, 0xfb, 0xa);
    /* 0x3b: Custom Ring-3 data/stack (DPL=3, P=1, B=1, G=1) */
    eretu_gdt[7] = make_seg_desc(0, 0xfffff, 0xf3, 0xc);
    /* 0x43: Custom 32-bit compat Ring-3 code (DPL=3, P=1, D=1, L=0, G=1) */
    eretu_gdt[8] = make_seg_desc(0, 0xfffff, 0xfb, 0xc);
    /* 0x4b: Small-limit 32-bit compat Ring-3 code (limit=0xfff, G=0) */
    eretu_gdt[9] = make_seg_desc(0, 0xfff, 0xfb, 0x4);
    /* 0x53: Non-present Ring-3 code (P=0) */
    eretu_gdt[10] = make_seg_desc(0, 0xfffff, 0x7b, 0xa);
    /* 0x5b: Non-present Ring-3 data (P=0) */
    eretu_gdt[11] = make_seg_desc(0, 0xfffff, 0x73, 0xc);
    /* 0x63: Non-conforming code with DPL=0 */
    eretu_gdt[12] = make_seg_desc(0, 0xfffff, 0x9b, 0xa);
    /* 0x6b: Writable data with DPL=0 */
    eretu_gdt[13] = make_seg_desc(0, 0xfffff, 0x93, 0xc);
    /* 0x73: Read-only data with DPL=3 (W=0) */
    eretu_gdt[14] = make_seg_desc(0, 0xfffff, 0xf1, 0xc);
    /* 0x7b: Invalid code descriptor with L=1 and D=1 (flags=0xe) */
    eretu_gdt[15] = make_seg_desc(0, 0xfffff, 0xfb, 0xe);
    /* 0x83: Conforming 64-bit code with DPL=0 (valid for RPL=3) */
    eretu_gdt[16] = make_seg_desc(0, 0xfffff, 0x9f, 0xa);
    /* 0x88: 64-bit TSS */
    eretu_gdt[17] = make_seg_desc((uint32_t)tss_base, tss_limit, 0x89, 0x0);
    eretu_gdt[18] = tss_base >> 32;

    gdtr.limit = sizeof(eretu_gdt) - 1;
    gdtr.base = (uint64_t)eretu_gdt;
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
    asm volatile("ltr %0" : : "r"((uint16_t)EGDT_TSS));
}

/* Helper to attempt ERETU expecting a Ring-0 fault (returns vector) */
static uint32_t try_eretu_expect_fault(struct fred_frame *f, uint64_t *err_out,
                                       uint64_t *rsp_after_fault)
{
    uint64_t got_rsp = 0;

    r0_event_count = 0;
    last_r0_frame = (struct fred_frame){ 0 };

    asm volatile(
        "movq %%rsp, saved_r0_rsp(%%rip)\n"
        "leaq 1f(%%rip), %%rax\n"
        "movq %%rax, r0_fixup_rip(%%rip)\n"
        "movq %1, %%rsp\n"
        ".byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
        "1:\n"
        "movq %%rsp, %0\n"
        "movq saved_r0_rsp(%%rip), %%rsp\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : "=r"(got_rsp)
        : "r"(f)
        : "rax", "cc", "memory");

    if (rsp_after_fault) {
        *rsp_after_fault = got_rsp;
    }
    if (err_out) {
        *err_out = last_r0_frame.err;
    }
    return r0_event_count ? fred_ss_vector(last_r0_frame.ss) : 0;
}

/* Helper to enter Ring 3 via ERETU and return to Ring 0 on first R3 event */
static void run_eretu_to_user(struct fred_frame *f, bool set_old_tf)
{
    r3_event_count = 0;
    last_r3_frame = (struct fred_frame){ 0 };

    if (!set_old_tf) {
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
            : "r"(f)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");
    } else {
        struct {
            uint64_t scratch;
            struct fred_frame f;
        } frame_buf = { .scratch = 0, .f = *f };

        asm volatile(
            "pushq %%rbx; pushq %%rbp; pushq %%r12\n"
            "pushq %%r13; pushq %%r14; pushq %%r15\n"
            "movq %%rsp, r0_resume_rsp(%%rip)\n"
            "leaq 1f(%%rip), %%rax\n"
            "movq %%rax, r0_resume_rip(%%rip)\n"
            "pushfq\n"
            "popq %%rcx\n"
            "orq $0x100, %%rcx\n"
            "movq %0, %%rsp\n"
            "pushq %%rcx\n"
            "popfq\n"
            ".byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu */
            "1:\n"
            "popq %%r15; popq %%r14; popq %%r13\n"
            "popq %%r12; popq %%rbp; popq %%rbx\n"
            :
            : "r"(&frame_buf.f)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");
    }
}

/* Ring-3 payloads (shared 64-bit / 32-bit safe opcodes) */
asm(
    "r3_int42:\n"
    "    int $0x42\n"
    "r3_nop_int42:\n"
    "    nop\n"
    "    int $0x42\n"
    "r3_eretu_attempt:\n"
    "    .byte 0xf3, 0x0f, 0x01, 0xca\n" /* eretu in Ring 3 -> #UD */
);

static inline uint64_t sym_addr_r3_int42(void)
{
    uint64_t addr;

    asm("leaq r3_int42(%%rip), %0" : "=r"(addr));
    return addr;
}

static inline uint64_t sym_addr_r3_nop_int42(void)
{
    uint64_t addr;

    asm("leaq r3_nop_int42(%%rip), %0" : "=r"(addr));
    return addr;
}

static inline uint64_t sym_addr_r3_eretu_attempt(void)
{
    uint64_t addr;

    asm("leaq r3_eretu_attempt(%%rip), %0" : "=r"(addr));
    return addr;
}

static uint64_t r3_read_ds_es_result;
static void r3_check_segs_then_int(void)
{
    uint16_t ds_val, es_val;

    asm volatile("movw %%ds, %0; movw %%es, %1" : "=r"(ds_val), "=r"(es_val));
    r3_read_ds_es_result = ((uint64_t)es_val << 16) | ds_val;
    asm volatile("int $0x42");
}

static void test_eretu_decode_and_priv(uint64_t orig_cr4)
{
    struct fred_frame f;
    uint64_t err = 0;

    /* 1) CR4.FRED = 0: ERETU raises #UD */
    last_excp_vec = -1;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, excp_fixup_rip(%%rip)\n"
        ".byte 0xf3, 0x0f, 0x01, 0xca\n"
        "1:\n"
        "movq $0, excp_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(last_excp_vec == VEC_UD, "ERETU with CR4.FRED=0 -> #UD");

    /* Enable CR4.FRED with dedicated stack levels for #NP/#SS/#GP */
    wrmsr(MSR_STAR, ((uint64_t)EGDT_STAR_CS32 << 48) |
                    ((uint64_t)SEL_KCODE << 32));
    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_RSP0 + 1,
          (uint64_t)(fred_stack1 + sizeof(fred_stack1)));
    wrmsr(MSR_IA32_FRED_RSP0 + 2,
          (uint64_t)(fred_stack2 + sizeof(fred_stack2)));
    /* Route #NP(11), #SS(12), #GP(13), #PF(14) to stack level 2 */
    wrmsr(MSR_IA32_FRED_STKLVLS,
          (2ULL << (2 * VEC_NP)) | (2ULL << (2 * VEC_SS)) |
          (2ULL << (2 * VEC_GP)) | (2ULL << (2 * 14)));
    wrmsr(MSR_IA32_FRED_CONFIG, get_fred_entry() & ~0xfffULL);
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1,
          "Enable CR4.FRED");

    /* 2) Disallowed prefixes: 66H, LOCK -> #UD */
    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0x66, 0xf3, 0x0f, 0x01, 0xca\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 && fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "ERETU with 66H prefix -> #UD");

    r0_event_count = 0;
    asm volatile(
        "leaq 1f(%%rip), %%rdx\n"
        "movq %%rdx, r0_fixup_rip(%%rip)\n"
        ".byte 0xf0, 0xf3, 0x0f, 0x01, 0xca\n"
        "1:\n"
        "movq $0, r0_fixup_rip(%%rip)\n"
        : : : "rdx", "memory");
    check(r0_event_count == 1 && fred_ss_vector(last_r0_frame.ss) == VEC_UD,
          "ERETU with LOCK prefix -> #UD");

    /* 3) ERETU in Ring 3 -> #UD */
    f = (struct fred_frame){
        .rip = sym_addr_r3_eretu_attempt(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL,
        .rsp = (uint64_t)(user_stack + sizeof(user_stack) - 16),
        .ss = EGDT_STAR_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r3_frame.ss) == VEC_UD,
          "ERETU in Ring 3 -> #UD");
}

static void test_eretu_fast_paths(void)
{
    const uint64_t kgs_val = 0x1122334455667788ULL;
    const uint64_t ugs_val = 0x99aabbccddeeff00ULL;
    uint64_t ustack = (uint64_t)(user_stack + sizeof(user_stack) - 16);
    struct fred_frame f;

    set_fred_csl(0);

    /* Case 1: Standard 64-bit Ring 3 via STAR (GDT slots empty) */
    wrmsr(MSR_GS_BASE, kgs_val);
    wrmsr(MSR_KERNEL_GS_BASE, ugs_val);
    f = (struct fred_frame){
        .rip = sym_addr_r3_int42(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL | RFLAGS_RF,
        .rsp = ustack,
        /* Also test bit 16 (STI) is ignored by ERETU without faulting */
        .ss = EGDT_STAR_SS | FRED_SS_STI | (0xdeadbeefULL << 32),
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_SWINT &&
          fred_ss_vector(last_r3_frame.ss) == 0x42 &&
          (last_r3_frame.ss & FRED_SS_L) != 0 &&
          (last_r3_frame.cs & 0xffff) == EGDT_STAR_CS64 &&
          (last_r3_frame.ss & 0xffff) == EGDT_STAR_SS &&
          last_r3_frame.rsp == ustack &&
          last_r3_frame.rip == sym_addr_r3_int42() + 2,
          "ERETU Case 1: standard 64-bit Ring 3 via STAR");
    /* ERETU swapped kgs<->ugs entering R3, then INT 0x42 swapped back */
    check(last_r3_gs_base_in_kernel == kgs_val &&
          last_r3_kgs_base_in_kernel == ugs_val,
          "ERETU + FRED entry roundtrip swaps GS.base <-> IA32_KERNEL_GS_BASE");

    /* Case 2: Standard 32-bit compatibility Ring 3 via STAR[63:48] / +8 */
    f = (struct fred_frame){
        /* Set upper 32 bits of RIP and RSP to verify ERETU clears them */
        .rip = sym_addr_r3_int42() | (0x12345678ULL << 32),
        .cs = EGDT_STAR_CS32,
        .rflags = 0x2ULL,
        .rsp = ustack | (0xabcdef01ULL << 32),
        .ss = EGDT_STAR_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_SWINT &&
          fred_ss_vector(last_r3_frame.ss) == 0x42 &&
          (last_r3_frame.ss & FRED_SS_L) == 0 &&
          (last_r3_frame.cs & 0xffff) == EGDT_STAR_CS32 &&
          (last_r3_frame.ss & 0xffff) == EGDT_STAR_SS &&
          last_r3_frame.rsp == (ustack & 0xffffffffULL) &&
          last_r3_frame.rip == (sym_addr_r3_int42() + 2),
          "ERETU Case 2: standard compat Ring 3 clears RIP[63:32] & RSP[63:32]");
}

static void test_eretu_descriptor_path_and_segs(void)
{
    uint64_t ustack = (uint64_t)(user_stack + sizeof(user_stack) - 16);
    struct fred_frame f;

    set_fred_csl(0);

    /* Case 3a: Custom 64-bit GDT CS/SS + verify Accessed bit & DS/ES intact */
    {
        uint64_t cs_idx = EGDT_CUST_CS64 >> 3;
        uint64_t ss_idx = EGDT_CUST_SS >> 3;
        const uint64_t desc_a_bit = 1ULL << 40;
        uint64_t err = 0;
        uint32_t vec;

        eretu_gdt[cs_idx] &= ~desc_a_bit;
        eretu_gdt[ss_idx] &= ~desc_a_bit;

        /* Faulting ERETU (non-canonical RIP) must NOT set Accessed bit */
        f = (struct fred_frame){
            .rip = 0x0080000000000000ULL,
            .cs = EGDT_CUST_CS64,
            .rflags = 0x2ULL,
            .rsp = ustack,
            .ss = EGDT_CUST_SS,
        };
        vec = try_eretu_expect_fault(&f, &err, 0);
        check(vec == VEC_GP && err == 0 &&
              (eretu_gdt[cs_idx] & desc_a_bit) == 0 &&
              (eretu_gdt[ss_idx] & desc_a_bit) == 0,
              "Faulting ERETU Case 3 does not set GDT Accessed bits");
    }

    asm volatile(
        "movw %0, %%ax\n"
        "movw %%ax, %%ds\n"
        "movw %%ax, %%es\n"
        : : "i"(SEL_KDATA) : "rax");
    r3_read_ds_es_result = 0;
    f = (struct fred_frame){
        .rip = (uint64_t)r3_check_segs_then_int,
        .cs = EGDT_CUST_CS64,
        .rflags = 0x2ULL,
        .rsp = ustack,
        .ss = EGDT_CUST_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_vector(last_r3_frame.ss) == 0x42 &&
          (last_r3_frame.ss & FRED_SS_L) != 0 &&
          (last_r3_frame.cs & 0xffff) == EGDT_CUST_CS64 &&
          (last_r3_frame.ss & 0xffff) == EGDT_CUST_SS &&
          r3_read_ds_es_result == (((uint64_t)SEL_KDATA << 16) | SEL_KDATA),
          "ERETU Case 3: custom 64-bit GDT CS/SS preserves DS/ES selectors");

    /* Case 3b: Custom 32-bit compat GDT CS/SS */
    f = (struct fred_frame){
        .rip = sym_addr_r3_int42() | (0x55555555ULL << 32),
        .cs = EGDT_CUST_CS32,
        .rflags = 0x2ULL,
        .rsp = ustack | (0x77777777ULL << 32),
        .ss = EGDT_CUST_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_vector(last_r3_frame.ss) == 0x42 &&
          (last_r3_frame.ss & FRED_SS_L) == 0 &&
          (last_r3_frame.cs & 0xffff) == EGDT_CUST_CS32 &&
          last_r3_frame.rsp == (ustack & 0xffffffffULL),
          "ERETU Case 3: custom compat GDT CS/SS");

    /* Case 3c: Conforming 64-bit CS with DPL=0 is valid for RPL=3 */
    f = (struct fred_frame){
        .rip = sym_addr_r3_int42(),
        .cs = EGDT_CS_CONF,
        .rflags = 0x2ULL,
        .rsp = ustack,
        .ss = EGDT_CUST_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_vector(last_r3_frame.ss) == 0x42 &&
          (last_r3_frame.cs & 0xffff) == EGDT_CS_CONF,
          "ERETU Case 3: conforming DPL=0 64-bit CS accepted");
}

static void test_eretu_validation_and_atomicity(void)
{
    const uint64_t kgs_val = 0xaaaa111122223333ULL;
    const uint64_t ugs_val = 0xbbbb444455556666ULL;
    uint64_t ustack = (uint64_t)(user_stack + sizeof(user_stack) - 16);
    struct fred_frame base = {
        .rip = sym_addr_r3_int42(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL,
        .rsp = ustack,
        .ss = EGDT_STAR_SS,
    };
    struct fred_frame f;
    uint64_t err = 0, rsp_after = 0;
    uint32_t vec;

    wrmsr(MSR_GS_BASE, kgs_val);
    wrmsr(MSR_KERNEL_GS_BASE, ugs_val);

    /* 1) CSL > 0 -> #GP(0), RSP & GS intact */
    set_fred_csl(1);
    eretu_frame = base;
    vec = try_eretu_expect_fault(&eretu_frame, &err, &rsp_after);
    check(vec == VEC_GP && err == 0 && rsp_after == (uint64_t)&eretu_frame &&
          rdmsr(MSR_GS_BASE) == kgs_val && rdmsr(MSR_KERNEL_GS_BASE) == ugs_val,
          "ERETU with CSL=1 -> #GP(0) and state intact");
    set_fred_csl(0);

    /* 2) Non-canonical RSP -> #SS(0) */
    vec = try_eretu_expect_fault((struct fred_frame *)0x0080000000000000ULL,
                                 &err, &rsp_after);
    check(vec == VEC_SS && err == 0, "ERETU with non-canonical RSP -> #SS(0)");

    /* 3) tempCS RPL != 3 -> #GP(0) */
    eretu_frame = base;
    eretu_frame.cs = EGDT_STAR_CS64 & ~3ULL;
    vec = try_eretu_expect_fault(&eretu_frame, &err, &rsp_after);
    check(vec == VEC_GP && err == 0 && rsp_after == (uint64_t)&eretu_frame,
          "ERETU with CS RPL!=3 -> #GP(0)");

    /* 4) tempCS[63:16] != 0 (including SL=1) -> #GP(0) */
    f = base;
    f.cs |= (1ULL << FRED_CS_SL_SHIFT);
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with tempCS.SL!=0 -> #GP(0)");

    /* 5) tempSS RPL != 3 -> #GP(0) */
    f = base;
    f.ss = EGDT_STAR_SS & ~3ULL;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with SS RPL!=3 -> #GP(0)");

    /* 6) tempSS[31:19] != 0 -> #GP(0) */
    f = base;
    f.ss |= (1ULL << 19);
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with tempSS[19]!=0 -> #GP(0)");

    /* 7) RFLAGS invalid bits: bit1=0, IOPL!=0, VM=1, bit22=1 -> #GP(0) */
    f = base;
    f.rflags = 0;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with RFLAGS bit1=0 -> #GP(0)");

    f = base;
    f.rflags = 0x2ULL | RFLAGS_IOPL_MASK;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with IOPL!=0 -> #GP(0)");

    f = base;
    f.rflags = 0x2ULL | RFLAGS_VM;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with VM=1 -> #GP(0)");

    f = base;
    f.rflags = 0x2ULL | (1ULL << 22);
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU with RFLAGS[22]=1 -> #GP(0)");

    /* 8) Non-canonical 64-bit RIP -> #GP(0) */
    f = base;
    f.rip = 0x0080000000000000ULL;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0 && rdmsr(MSR_GS_BASE) == kgs_val,
          "ERETU with non-canonical 64-bit RIP -> #GP(0) & GS intact");

    /* 9) Case 3: NULL CS / NULL SS -> #GP(0) */
    f = base;
    f.cs = 0x0003;
    f.ss = EGDT_CUST_SS;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU Case 3 NULL CS -> #GP(0)");

    f = base;
    f.cs = EGDT_CUST_CS64;
    f.ss = 0x0003;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0, "ERETU Case 3 NULL SS -> #GP(0)");

    /* 10) Case 3: Non-present CS -> #NP(sel), Non-present SS -> #SS(sel) */
    f = base;
    f.cs = EGDT_CS_NP;
    f.ss = EGDT_CUST_SS;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_NP && err == (EGDT_CS_NP & 0xfffc),
          "ERETU Case 3 non-present CS -> #NP(sel)");

    f = base;
    f.cs = EGDT_CUST_CS64;
    f.ss = EGDT_SS_NP;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_SS && err == (EGDT_SS_NP & 0xfffc),
          "ERETU Case 3 non-present SS -> #SS(sel)");

    /* 11) Case 3: Bad DPL / read-only SS / L=1&D=1 CS -> #GP(sel) */
    f = base;
    f.cs = EGDT_CS_DPL0;
    f.ss = EGDT_CUST_SS;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == (EGDT_CS_DPL0 & 0xfffc),
          "ERETU Case 3 non-conforming CS DPL=0 -> #GP(sel)");

    f = base;
    f.cs = EGDT_CUST_CS64;
    f.ss = EGDT_SS_DPL0;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == (EGDT_SS_DPL0 & 0xfffc),
          "ERETU Case 3 SS DPL=0 -> #GP(sel)");

    f = base;
    f.cs = EGDT_CUST_CS64;
    f.ss = EGDT_SS_RO;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == (EGDT_SS_RO & 0xfffc),
          "ERETU Case 3 read-only SS -> #GP(sel)");

    f = base;
    f.cs = EGDT_CS_LD_BAD;
    f.ss = EGDT_CUST_SS;
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == (EGDT_CS_LD_BAD & 0xfffc),
          "ERETU Case 3 CS L=1 & D=1 -> #GP(sel)");

    /* 12) Case 3: Compat RIP exceeding CS limit -> #GP(0) */
    f = base;
    f.cs = EGDT_CS32_SM_LIM;
    f.ss = EGDT_CUST_SS;
    f.rip = sym_addr_r3_int42(); /* >= 0x100000 > limit 0xfff */
    vec = try_eretu_expect_fault(&f, &err, &rsp_after);
    check(vec == VEC_GP && err == 0 && rdmsr(MSR_GS_BASE) == kgs_val,
          "ERETU Case 3 compat RIP > CS limit -> #GP(0) & GS intact");

    /* 13) Case 3a succeeded earlier -> GDT Accessed bits must be set */
    check((eretu_gdt[EGDT_CUST_CS64 >> 3] & (1ULL << 40)) != 0 &&
          (eretu_gdt[EGDT_CUST_SS >> 3] & (1ULL << 40)) != 0,
          "ERETU Case 3 sets Accessed bit in CS and SS descriptors");

    /*
     * 14) Per-qword canonical check order: [RSP+8] canonical & unmapped while
     * [RSP+40] crosses into non-canonical space -> #PF on [RSP+8], not #SS(0).
     */
    {
        uint64_t split_rsp = 0x00007fffffffffe8ULL;

        vec = try_eretu_expect_fault((struct fred_frame *)split_rsp,
                                     &err, &rsp_after);
        check(vec == 14 && last_r0_frame.edata == split_rsp + 8 &&
              rsp_after == split_rsp,
              "ERETU unmapped [RSP+8] before non-canonical [RSP+40] -> #PF");
    }
}

static void test_eretu_single_step(void)
{
    uint64_t ustack = (uint64_t)(user_stack + sizeof(user_stack) - 16);
    struct fred_frame f;

    set_fred_csl(0);

    /* 1) swevent=1 & newRFLAGS.TF=1 -> immediate #DB at target RIP */
    f = (struct fred_frame){
        .rip = sym_addr_r3_nop_int42(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL | RFLAGS_TF,
        .rsp = ustack,
        .ss = EGDT_STAR_SS | FRED_SS_SWEVENT,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
          last_r3_frame.edata == DR6_BS &&
          last_r3_frame.rip == sym_addr_r3_nop_int42(),
          "ERETU with swevent=1 & TF=1 pends #DB at target RIP");

    /* 2) swevent=0 & newRFLAGS.TF=1 -> #DB AFTER first target nop */
    f = (struct fred_frame){
        .rip = sym_addr_r3_nop_int42(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL | RFLAGS_TF,
        .rsp = ustack,
        .ss = EGDT_STAR_SS,
    };
    run_eretu_to_user(&f, false);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
          last_r3_frame.edata == DR6_BS &&
          last_r3_frame.rip == sym_addr_r3_nop_int42() + 1,
          "ERETU with swevent=0 & TF=1 traps after first user insn");

    /* 3) ERETU started with old TF=1, new TF=0 -> immediate #DB at target */
    f = (struct fred_frame){
        .rip = sym_addr_r3_nop_int42(),
        .cs = EGDT_STAR_CS64,
        .rflags = 0x2ULL,
        .rsp = ustack,
        .ss = EGDT_STAR_SS,
    };
    run_eretu_to_user(&f, true);
    check(r3_event_count == 1 &&
          fred_ss_type(last_r3_frame.ss) == FRED_EVENT_TYPE_HWEXC &&
          fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
          last_r3_frame.edata == DR6_BS &&
          last_r3_frame.rip == sym_addr_r3_nop_int42(),
          "ERETU executed with old TF=1 pends #DB at target RIP");

    /*
     * 4) ERETU single-step must call check_hw_breakpoints(): clear stale
     * DR6[3:0] and merge any DR0 watchpoint hit on [RSP+8] with DR6_BS.
     */
    {
        uint64_t dr6_val = 0xffff0ff0ULL | 0xfULL;

        f = (struct fred_frame){
            .rip = sym_addr_r3_nop_int42(),
            .cs = EGDT_STAR_CS64,
            .rflags = 0x2ULL | RFLAGS_TF,
            .rsp = ustack,
            .ss = EGDT_STAR_SS | FRED_SS_SWEVENT,
        };
        asm volatile("movq %0, %%dr6" : : "r"(dr6_val) : "memory");
        run_eretu_to_user(&f, false);
        asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
        check(r3_event_count == 1 &&
              fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
              last_r3_frame.edata == DR6_BS &&
              (dr6_val & 0xfULL) == 0,
              "ERETU single-step clears stale DR6[3:0]");

        asm volatile(
            "movq %0, %%dr0\n"
            "movq $0x000f0002, %%rax\n"
            "movq %%rax, %%dr7\n"
            :
            : "r"((uint64_t)&f.rip)
            : "rax", "memory");
        run_eretu_to_user(&f, false);
        asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
        asm volatile("xorq %%rax, %%rax; movq %%rax, %%dr7" : : : "rax");
        check(r3_event_count == 1 &&
              fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
              last_r3_frame.edata == (DR6_BS | 1ULL) &&
              (dr6_val & (DR6_BS | 1ULL)) == (DR6_BS | 1ULL),
              "ERETU single-step merges DR0 watchpoint hit with BS");

        /*
         * 5) An instruction breakpoint (DR7_TYPE_BP_INST) on new_rip must not
         * be merged into the single-step #DB raised by ERETU: new_rip has not
         * been fetched/executed yet, and RF=1 also suppresses inst BPs.
         */
        f = (struct fred_frame){
            .rip = sym_addr_r3_nop_int42(),
            .cs = EGDT_STAR_CS64,
            .rflags = 0x2ULL | RFLAGS_TF | RFLAGS_RF,
            .rsp = ustack,
            .ss = EGDT_STAR_SS | FRED_SS_SWEVENT,
        };
        asm volatile(
            "movq %0, %%dr0\n"
            "xorq %%rax, %%rax\n"
            "movq %%rax, %%dr6\n"
            "movq $0x2, %%rax\n"
            "movq %%rax, %%dr7\n"
            :
            : "r"(sym_addr_r3_nop_int42())
            : "rax", "memory");
        run_eretu_to_user(&f, false);
        asm volatile("movq %%dr6, %0" : "=r"(dr6_val));
        asm volatile("xorq %%rax, %%rax; movq %%rax, %%dr7" : : : "rax");
        check(r3_event_count == 1 &&
              fred_ss_vector(last_r3_frame.ss) == VEC_DB &&
              last_r3_frame.edata == DR6_BS &&
              (dr6_val & 0xfULL) == 0,
              "ERETU single-step does not merge inst BP at new_rip");
    }
}

int main(void)
{
    uint64_t orig_cr4, err = 0;

    setup_tables();
    setup_eretu_gdt();
    orig_cr4 = read_cr4();

    test_eretu_decode_and_priv(orig_cr4);
    test_eretu_fast_paths();
    test_eretu_descriptor_path_and_segs();
    test_eretu_validation_and_atomicity();
    test_eretu_single_step();

    check(write_cr4_safe(orig_cr4 & ~CR4_FRED, &err) == -1,
          "Disable CR4.FRED");

    if (test_failures) {
        ml_printf("test-eretu: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-eretu: PASS\n");
    return 0;
}
