/*
 * Test that FRED delivery state (in_fred_delivery) does not leak across
 * an SVM VMEXIT when a nested exception during L2 FRED event delivery is
 * intercepted by L1.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x86-test.h"

#define CR4_FRED                (1ULL << 32)
#define EFER_SVME               (1ULL << 12)

#define MSR_EFER                0xc0000080U
#define MSR_VM_HSAVE_PA         0xc0010117U

#define MSR_IA32_FRED_RSP0      0x000001ccU
#define MSR_IA32_FRED_STKLVLS   0x000001d0U
#define MSR_IA32_FRED_CONFIG    0x000001d4U

#define FRED_EVENT_HWEXC        3
#define FRED_SS_NESTED          (1ULL << 58)

#define SVM_EXIT_EXCP_GP        0x04dULL
#define SVM_EXIT_EXCP_PF        0x04eULL
#define NONCANON_48_ADDR        0x0001000000000000ULL
#define SVM_INTERCEPT_VMRUN     (1ULL << 32)
#define SVM_INTERCEPT_VMMCALL   (1ULL << 33)
#define SVM_EXIT_VMMCALL        0x081ULL
#define SVM_EXIT_ERR            0xffffffffffffffffULL
#define SVM_EVTINJ_VALID        (1U << 31)
#define SVM_EVTINJ_TYPE_EXEPT   (3U << 8)
#define SVM_EVTINJ_VALID_ERR    (1U << 11)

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

struct vmcb_control_area {
    uint16_t intercept_cr_read;
    uint16_t intercept_cr_write;
    uint16_t intercept_dr_read;
    uint16_t intercept_dr_write;
    uint32_t intercept_exceptions;
    uint64_t intercept;
    uint8_t reserved_1[44];
    uint64_t iopm_base_pa;
    uint64_t msrpm_base_pa;
    uint64_t tsc_offset;
    uint32_t asid;
    uint8_t tlb_ctl;
    uint8_t reserved_2[3];
    uint32_t int_ctl;
    uint32_t int_vector;
    uint32_t int_state;
    uint8_t reserved_3[4];
    uint64_t exit_code;
    uint64_t exit_info_1;
    uint64_t exit_info_2;
    uint32_t exit_int_info;
    uint32_t exit_int_info_err;
    uint64_t nested_ctl;
    uint8_t reserved_4[16];
    uint32_t event_inj;
    uint32_t event_inj_err;
    uint64_t nested_cr3;
    uint64_t lbr_ctl;
    uint8_t reserved_5[832];
} __attribute__((packed));

struct vmcb_seg {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
} __attribute__((packed));

struct vmcb_save_area {
    struct vmcb_seg es;
    struct vmcb_seg cs;
    struct vmcb_seg ss;
    struct vmcb_seg ds;
    struct vmcb_seg fs;
    struct vmcb_seg gs;
    struct vmcb_seg gdtr;
    struct vmcb_seg ldtr;
    struct vmcb_seg idtr;
    struct vmcb_seg tr;
    uint8_t reserved_1[43];
    uint8_t cpl;
    uint8_t reserved_2[4];
    uint64_t efer;
    uint8_t reserved_3[112];
    uint64_t cr4;
    uint64_t cr3;
    uint64_t cr0;
    uint64_t dr7;
    uint64_t dr6;
    uint64_t rflags;
    uint64_t rip;
    uint8_t reserved_4[88];
    uint64_t rsp;
    uint8_t reserved_5[24];
    uint64_t rax;
    uint64_t star;
    uint64_t lstar;
    uint64_t cstar;
    uint64_t sfmask;
    uint64_t kernel_gs_base;
    uint64_t sysenter_cs;
    uint64_t sysenter_esp;
    uint64_t sysenter_eip;
    uint64_t cr2;
    uint8_t reserved_6[32];
    uint64_t g_pat;
    uint64_t dbgctl;
    uint64_t br_from;
    uint64_t br_to;
    uint64_t last_excp_from;
    uint64_t last_excp_to;
} __attribute__((packed));

struct vmcb {
    struct vmcb_control_area control;
    struct vmcb_save_area save;
    uint8_t pad[4096 - sizeof(struct vmcb_control_area) -
                sizeof(struct vmcb_save_area)];
} __attribute__((packed));

static struct vmcb l2_vmcb __attribute__((aligned(4096)));
static uint8_t hsave_area[4096] __attribute__((aligned(4096)));
static uint8_t fred_stack0[4096] __attribute__((aligned(64)));
static uint8_t scratch_stack[4096] __attribute__((aligned(64), used));

static struct fred_frame_raw captured_frame;
static uint64_t resume_rsp;
static uint64_t resume_rip;
static bool l2_exit_on_fred;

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

static inline uint64_t read_cr3(void)
{
    uint64_t val;

    asm volatile("mov %%cr3, %0" : "=r"(val));
    return val;
}

static void __attribute__((used))
fred_record_and_resume(uint64_t entry_rsp)
{
    const struct fred_frame_raw *f = (const struct fred_frame_raw *)entry_rsp;

    captured_frame = *f;
    wrmsr(MSR_IA32_FRED_CONFIG, rdmsr(MSR_IA32_FRED_CONFIG) & ~3ULL);
    if (l2_exit_on_fred) {
        asm volatile("vmmcall");
    }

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
    "fred_svm_entry:\n"
    "    movq %rsp, %rdi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
    ".balign 256\n"
    "    movq %rsp, %rdi\n"
    "    leaq scratch_stack+4096(%rip), %rsp\n"
    "    call fred_record_and_resume\n"
    "l2_guest_code:\n"
    "    ud2\n"
    "    vmmcall\n"
    "l2_guest_int80:\n"
    "    int $0x80\n"
    "    vmmcall\n"
    "l2_guest_cr4_reserved:\n"
    "    movq %cr4, %rax\n"
    "    btsq $63, %rax\n"
    "    movq %rax, %cr4\n"
    "    vmmcall\n"
    "l2_guest_vmmcall:\n"
    "    vmmcall\n"
);

extern char fred_svm_entry[];
extern char l2_guest_code[];
extern char l2_guest_int80[];
extern char l2_guest_cr4_reserved[];
extern char l2_guest_vmmcall[];

int main(void)
{
    uint64_t orig_cr4, efer, err = 0;
    struct desc_ptr gdtr, idtr;
    uint32_t eax, ebx, ecx, edx;

    setup_tables();

    cpuid(0x80000001, 0, &eax, &ebx, &ecx, &edx);
    check((ecx & (1U << 2)) != 0, "CPUID reports SVM support");

    efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | EFER_SVME);
    wrmsr(MSR_VM_HSAVE_PA, (uint64_t)hsave_area);

    wrmsr(MSR_IA32_FRED_RSP0, (uint64_t)(fred_stack0 + sizeof(fred_stack0)));
    wrmsr(MSR_IA32_FRED_STKLVLS, 0);
    wrmsr(MSR_IA32_FRED_CONFIG, (uint64_t)fred_svm_entry);

    orig_cr4 = read_cr4();
    check(write_cr4_safe(orig_cr4 | CR4_FRED, &err) == -1, "Enable CR4.FRED");

    asm volatile("sgdt %0" : "=m"(gdtr));
    asm volatile("sidt %0" : "=m"(idtr));

    /*
     * Configure L2 with CR4.FRED=1 and an unmapped RSP. L2 executes ud2 ->
     * #UD enters do_interrupt64_fred(), sets in_fred_delivery=true, then
     * faults with #PF pushing the FRED frame. L1 intercepts #PF, causing a
     * direct VMEXIT out of L2 FRED delivery.
     */
    l2_vmcb.control.intercept = SVM_INTERCEPT_VMRUN;
    l2_vmcb.control.intercept_exceptions = (1U << 14); /* #PF */
    l2_vmcb.control.asid = 1;

    l2_vmcb.save.cr0 = read_cr0();
    l2_vmcb.save.cr3 = read_cr3();
    l2_vmcb.save.cr4 = read_cr4();
    l2_vmcb.save.efer = rdmsr(MSR_EFER);
    l2_vmcb.save.rflags = 0x2;
    l2_vmcb.save.rip = (uint64_t)l2_guest_code;
    l2_vmcb.save.rsp = UNMAPPED_ADDR + 0x1000ULL;
    l2_vmcb.save.cpl = 0;

    l2_vmcb.save.cs.selector = SEL_KCODE;
    l2_vmcb.save.cs.attrib = 0x0a9b;
    l2_vmcb.save.cs.limit = 0xffffffffU;
    l2_vmcb.save.cs.base = 0;

    l2_vmcb.save.ss.selector = SEL_KDATA;
    l2_vmcb.save.ss.attrib = 0x0c93;
    l2_vmcb.save.ss.limit = 0xffffffffU;
    l2_vmcb.save.ss.base = 0;

    l2_vmcb.save.ds = l2_vmcb.save.ss;
    l2_vmcb.save.es = l2_vmcb.save.ss;

    l2_vmcb.save.gdtr.base = gdtr.base;
    l2_vmcb.save.gdtr.limit = gdtr.limit;
    l2_vmcb.save.idtr.base = idtr.base;
    l2_vmcb.save.idtr.limit = idtr.limit;

    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %0, %%rax\n"
        "vmload %%rax\n"
        "vmrun %%rax\n"
        "vmsave %%rax\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"((uint64_t)&l2_vmcb)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(l2_vmcb.control.exit_code == SVM_EXIT_EXCP_PF,
          "L2 FRED delivery #PF intercepted by L1");

    /*
     * Now trigger a normal Ring-0 #UD in L1. If in_fred_delivery leaked
     * across VMEXIT, this event will falsely report FRED_SS_NESTED=1.
     */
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
        "ud2\n"
        "1:\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        :
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");

    check(fred_ss_type(captured_frame.ss) == FRED_EVENT_HWEXC,
          "L1 post-VMEXIT #UD type == HWEXC");
    check(fred_ss_vector(captured_frame.ss) == 6,
          "L1 post-VMEXIT #UD vector == 6");
    check((captured_frame.ss & FRED_SS_NESTED) == 0,
          "L1 post-VMEXIT #UD has nested == 0 (in_fred_delivery not leaked)");

    /*
     * Intel FRED Spec Section 5.4: a #GP from non-canonical FRED entry RIP
     * must set error code EXT=1 for hardware exceptions and EXT=0 for
     * software interrupts (INT n). Use a 57-bit-canonical but 48-bit-
     * non-canonical address so WRMSR succeeds under -cpu max while 4-level
     * paging rejects new_rip during FRED delivery.
     */
    wrmsr(MSR_IA32_FRED_CONFIG, NONCANON_48_ADDR);
    l2_vmcb.control.intercept_exceptions = (1U << 13); /* #GP */
    l2_vmcb.save.rsp = (uint64_t)(fred_stack0 + sizeof(fred_stack0));

    /* Hardware exception (#UD) -> #GP(1) */
    l2_vmcb.control.exit_code = 0;
    l2_vmcb.control.exit_info_1 = ~0ULL;
    l2_vmcb.save.rip = (uint64_t)l2_guest_code;
    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %0, %%rax\n"
        "vmload %%rax\n"
        "vmrun %%rax\n"
        "vmsave %%rax\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"((uint64_t)&l2_vmcb)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(l2_vmcb.control.exit_code == SVM_EXIT_EXCP_GP &&
          l2_vmcb.control.exit_info_1 == 1,
          "Non-canonical FRED entry RIP on #UD sets #GP EXT=1");

    /* Software interrupt (INT 0x80) -> #GP(0) */
    l2_vmcb.control.exit_code = 0;
    l2_vmcb.control.exit_info_1 = ~0ULL;
    l2_vmcb.save.rip = (uint64_t)l2_guest_int80;
    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %0, %%rax\n"
        "vmload %%rax\n"
        "vmrun %%rax\n"
        "vmsave %%rax\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"((uint64_t)&l2_vmcb)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    wrmsr(MSR_IA32_FRED_CONFIG, (uint64_t)fred_svm_entry);
    check(l2_vmcb.control.exit_code == SVM_EXIT_EXCP_GP &&
          l2_vmcb.control.exit_info_1 == 0,
          "Non-canonical FRED entry RIP on INT 0x80 sets #GP EXT=0");

    /*
     * Intel FRED Spec Rev 9.0 Section 5.2.1: the 64-bit error code slot in
     * the FRED stack frame stores the error code in bits 15:0, with bits
     * 63:16 cleared to zero.
     */
    captured_frame = (struct fred_frame_raw){ 0 };
    l2_exit_on_fred = true;
    l2_vmcb.control.intercept = SVM_INTERCEPT_VMRUN | SVM_INTERCEPT_VMMCALL;
    l2_vmcb.control.intercept_exceptions = 0;
    l2_vmcb.control.event_inj = SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_EXEPT |
                                SVM_EVTINJ_VALID_ERR | 13U;
    l2_vmcb.control.event_inj_err = 0x12345678U;
    l2_vmcb.control.exit_code = 0;
    l2_vmcb.save.rip = (uint64_t)l2_guest_code;
    l2_vmcb.save.rsp = (uint64_t)(fred_stack0 + sizeof(fred_stack0));
    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %0, %%rax\n"
        "vmload %%rax\n"
        "vmrun %%rax\n"
        "vmsave %%rax\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"((uint64_t)&l2_vmcb)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    l2_exit_on_fred = false;
    check(l2_vmcb.control.exit_code == SVM_EXIT_VMMCALL &&
          captured_frame.err == 0x5678ULL,
          "FRED delivery masks exception error code to 16 bits");

    /*
     * Writing a reserved CR4 bit inside an SVM guest must raise #GP(0)
     * in the guest rather than triggering SVM_EXIT_ERR (VMEXIT_INVALID).
     */
    l2_vmcb.control.intercept = SVM_INTERCEPT_VMRUN | SVM_INTERCEPT_VMMCALL;
    l2_vmcb.control.intercept_exceptions = (1U << 13); /* #GP */
    l2_vmcb.control.event_inj = 0;
    l2_vmcb.control.event_inj_err = 0;
    l2_vmcb.control.exit_code = 0;
    l2_vmcb.control.exit_info_1 = ~0ULL;
    l2_vmcb.save.rip = (uint64_t)l2_guest_cr4_reserved;
    l2_vmcb.save.rsp = (uint64_t)(fred_stack0 + sizeof(fred_stack0));
    asm volatile(
        "pushq %%rbx\n"
        "pushq %%rbp\n"
        "pushq %%r12\n"
        "pushq %%r13\n"
        "pushq %%r14\n"
        "pushq %%r15\n"
        "movq %0, %%rax\n"
        "vmload %%rax\n"
        "vmrun %%rax\n"
        "vmsave %%rax\n"
        "popq %%r15\n"
        "popq %%r14\n"
        "popq %%r13\n"
        "popq %%r12\n"
        "popq %%rbp\n"
        "popq %%rbx\n"
        :
        : "r"((uint64_t)&l2_vmcb)
        : "rax", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "cc", "memory");
    check(l2_vmcb.control.exit_code == SVM_EXIT_EXCP_GP &&
          l2_vmcb.control.exit_info_1 == 0,
          "Reserved CR4 write in SVM guest raises #GP(0), not SVM_EXIT_ERR");

    /*
     * VMRUN must reject guest state with CR4.FRED=1 that violates FRED
     * architectural invariants (non-LMA, CPL=0 with CS.L=0, CPL=3 with IOPL!=0).
     */
    {
        uint64_t saved_efer = l2_vmcb.save.efer;
        uint64_t saved_rflags = l2_vmcb.save.rflags;
        struct vmcb_seg saved_cs = l2_vmcb.save.cs;
        struct vmcb_seg saved_ss = l2_vmcb.save.ss;

        l2_vmcb.control.intercept = SVM_INTERCEPT_VMRUN | SVM_INTERCEPT_VMMCALL;
        l2_vmcb.control.intercept_exceptions = 0;
        l2_vmcb.save.rip = (uint64_t)l2_guest_vmmcall;
        l2_vmcb.save.rsp = (uint64_t)(fred_stack0 + sizeof(fred_stack0));

        /* Case 1: CR4.FRED=1 with CPL=0 and CS.L=0 (compat mode) */
        l2_vmcb.control.exit_code = 0;
        l2_vmcb.save.cs.attrib = 0x0c9b; /* D=1, L=0, DPL=0 */
        asm volatile(
            "pushq %%rbx\n"
            "pushq %%rbp\n"
            "pushq %%r12\n"
            "pushq %%r13\n"
            "pushq %%r14\n"
            "pushq %%r15\n"
            "movq %0, %%rax\n"
            "vmload %%rax\n"
            "vmrun %%rax\n"
            "vmsave %%rax\n"
            "popq %%r15\n"
            "popq %%r14\n"
            "popq %%r13\n"
            "popq %%r12\n"
            "popq %%rbp\n"
            "popq %%rbx\n"
            :
            : "r"((uint64_t)&l2_vmcb)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");
        check(l2_vmcb.control.exit_code == SVM_EXIT_ERR,
              "VMRUN rejects CR4.FRED=1 with CPL=0 and CS.L=0");
        l2_vmcb.save.cs = saved_cs;

        /* Case 2: CR4.FRED=1 with CPL=3 and IOPL=3 */
        l2_vmcb.control.exit_code = 0;
        l2_vmcb.save.cpl = 3;
        l2_vmcb.save.cs.selector = SEL_UCODE | 3;
        l2_vmcb.save.cs.attrib = 0x0afb; /* L=1, DPL=3 */
        l2_vmcb.save.ss.selector = SEL_UDATA | 3;
        l2_vmcb.save.ss.attrib = 0x0cf3; /* DPL=3 */
        l2_vmcb.save.rflags = 0x3002; /* IOPL=3 */
        asm volatile(
            "pushq %%rbx\n"
            "pushq %%rbp\n"
            "pushq %%r12\n"
            "pushq %%r13\n"
            "pushq %%r14\n"
            "pushq %%r15\n"
            "movq %0, %%rax\n"
            "vmload %%rax\n"
            "vmrun %%rax\n"
            "vmsave %%rax\n"
            "popq %%r15\n"
            "popq %%r14\n"
            "popq %%r13\n"
            "popq %%r12\n"
            "popq %%rbp\n"
            "popq %%rbx\n"
            :
            : "r"((uint64_t)&l2_vmcb)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");
        check(l2_vmcb.control.exit_code == SVM_EXIT_ERR,
              "VMRUN rejects CR4.FRED=1 with CPL=3 and IOPL!=0");
        l2_vmcb.save.cpl = 0;
        l2_vmcb.save.cs = saved_cs;
        l2_vmcb.save.ss = saved_ss;
        l2_vmcb.save.rflags = saved_rflags;

        /* Case 3: CR4.FRED=1 with EFER.LMA=0 (and EFER.LME=0) */
        l2_vmcb.control.exit_code = 0;
        l2_vmcb.save.efer = EFER_SVME;
        l2_vmcb.save.cs.attrib = 0x0c9b; /* 32-bit protected mode */
        asm volatile(
            "pushq %%rbx\n"
            "pushq %%rbp\n"
            "pushq %%r12\n"
            "pushq %%r13\n"
            "pushq %%r14\n"
            "pushq %%r15\n"
            "movq %0, %%rax\n"
            "vmload %%rax\n"
            "vmrun %%rax\n"
            "vmsave %%rax\n"
            "popq %%r15\n"
            "popq %%r14\n"
            "popq %%r13\n"
            "popq %%r12\n"
            "popq %%rbp\n"
            "popq %%rbx\n"
            :
            : "r"((uint64_t)&l2_vmcb)
            : "rax", "rcx", "rdx", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "cc", "memory");
        check(l2_vmcb.control.exit_code == SVM_EXIT_ERR,
              "VMRUN rejects CR4.FRED=1 with EFER.LMA=0");
        l2_vmcb.save.efer = saved_efer;
        l2_vmcb.save.cs = saved_cs;
    }

    if (test_failures) {
        ml_printf("test-fred-svm: FAILED (%d)\n", test_failures);
        return 1;
    }

    ml_printf("test-fred-svm: PASS\n");
    return 0;
}
