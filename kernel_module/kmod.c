/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * HyperStuff kernel module  -  runs in kernel context (ring 0).
 * Loaded into the kernel data cave by the user-space payload.
 *
 * Provides:
 *   - KEKCALL handler (CHECK + remote syscall nr5)
 *   - sceSblAuthMgrSmIsLoadable2 handler (auth info + cache population)
 *   - sceSblServiceMailbox hook (FSELF + NPDRM dispatch)
 *   - wire_flag handler (memory wiring for /app0/eboot.bin)
 */

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * Inline helpers  -  no libc in kernel context
 * ================================================================ */

static void *km_memcpy(void *dst, const void *src, uint64_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

/* ================================================================
 * Direct kernel memory access (ring 0)
 * ================================================================ */

static inline uint64_t rd64(uint64_t addr) {
    return *(volatile uint64_t *)(uintptr_t)addr;
}
static inline uint32_t rd32(uint64_t addr) {
    return *(volatile uint32_t *)(uintptr_t)addr;
}
static inline uint16_t rd16(uint64_t addr) {
    return *(volatile uint16_t *)(uintptr_t)addr;
}
static inline uint8_t rd8(uint64_t addr) {
    return *(volatile uint8_t *)(uintptr_t)addr;
}
static inline void wr64(uint64_t addr, uint64_t v) {
    *(volatile uint64_t *)(uintptr_t)addr = v;
}
static inline void wr32(uint64_t addr, uint32_t v) {
    *(volatile uint32_t *)(uintptr_t)addr = v;
}
static inline void wr16(uint64_t addr, uint16_t v) {
    *(volatile uint16_t *)(uintptr_t)addr = v;
}
static inline void wr8(uint64_t addr, uint8_t v) {
    *(volatile uint8_t *)(uintptr_t)addr = v;
}

/* ================================================================
 * Constants  -  must match the target firmware's offset header
 * ================================================================ */

/* Process structure */
#define P_LIST_NEXT      0x0
#define P_THREADS_FIRST  0x10
#define P_PID            0xBC
#define P_APPINFO        0x570

/* appinfo */
#define APPINFO_WIRE_FLAG  0x140
#define WIRE_FLAG_BIT      0x100

/* image_params */
#define IMGP_PATH        0x78

/* Thread structure */
#define TD_PROC          0x08
#define TD_RETVAL        0x408
#define TD_FRAME         0x460

/* Trapframe layout (amd64, from amd64_fetch_syscall_args) */
#define TF_RDI           0x00
#define TF_RSI           0x08
#define TF_RDX           0x10
#define TF_RCX           0x18
#define TF_R8            0x20
#define TF_R9            0x28
#define TF_RAX           0x30

/* sysent */
#define SYSENT_SIZE      0x30
#define SYSENT_SY_CALL   0x8

/* Error codes */
#define ENOSYS           78
#define ESRCH            3

/* KEKCALL */
#define KEKCALL_MAGIC    0x4B45
#define SELF_BLOCK_SIZE  16384

/* ================================================================
 * Config block  -  .config section at binary offset 0.
 * Filled by the user-space loader before patching entry points.
 * ================================================================ */

struct kmod_config {
    uint64_t ktext_base;             /* +0x00 */
    uint64_t allproc;                /* +0x08 */
    uint64_t sysent_base;            /* +0x10 */
    uint64_t orig_getppid;           /* +0x18 */
    uint64_t orig_isloadable2;       /* +0x20 */
    uint64_t dmap_base;              /* +0x28 */
    uint64_t mailbox_trampoline;     /* +0x30 */
    uint64_t lr_verify_header;       /* +0x38 */
    uint64_t lr_load_self_segment;   /* +0x40 */
    uint64_t lr_decrypt_self;        /* +0x48 */
    uint64_t lr_decrypt_multi;       /* +0x50 */
    uint64_t lr_npdrm_5;            /* +0x58 */
    uint64_t lr_npdrm_6;            /* +0x60 */
    uint64_t mini_syscore_header;    /* +0x68 */
    uint64_t isloadable2_trampoline; /* +0x70 */
    uint64_t self_header_base;       /* +0x78 = dmap_base + pfn_base */
    uint64_t kern_printf;            /* +0x80 */
    uint8_t  _pad[0x100 - 0x88];
};

typedef int (*printf_fn_t)(const char *fmt, ...);
#ifdef KMOD_DEBUG
#define kprintf(...) do { \
    printf_fn_t _pf = (printf_fn_t)g_config.kern_printf; \
    if (_pf) _pf(__VA_ARGS__); \
} while(0)
#else
#define kprintf(...) ((void)0)
#endif

static volatile struct kmod_config g_config
    __attribute__((section(".config"), aligned(256), used));

/* Trampoline addresses  -  used by entry.S for passthrough */
volatile uint64_t g_mailbox_resume
    __attribute__((section(".data"), used));

volatile uint64_t g_isloadable2_resume
    __attribute__((section(".data"), used));

/* ASLR continuation address  -  used by wire_flag_entry to JMP past randomize code */
volatile uint64_t g_aslr_continuation
    __attribute__((section(".data"), used));



/* ================================================================
 * FSELF auth info tables (preserved 1:1 from kstuff-lite)
 * ================================================================ */

static const uint64_t auth_info_dynlib[17] __attribute__((used)) = {
    0x4900000000000002, 0x0000000000000000, 0x800000000000ff00,
    0x0000000000000000, 0x0000000000000000, 0x7000700080000000,
    0x8000000000000000, 0x0000000000000000, 0xf0000000ffff4000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000
};

static const uint64_t auth_info_exec[17] __attribute__((used)) = {
    0x4400001084c2052d, 0x2000038000000000, 0x000000000000ff00,
    0x0000000000000000, 0x0000000000000000, 0x4000400040000000,
    0x4000000000000000, 0x0080000000000002, 0xf0000000ffff4000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000
};

static const uint64_t auth_info_dynlib_ps4[17] __attribute__((used)) = {
    0x3100000000000002, 0x0000000000000000, 0x000000000000ff00,
    0x0000000000000000, 0x0000000000000000, 0x3000300040000000,
    0x4000000000000000, 0x0080000000000000, 0xf0000000ffff4000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000
};

static const uint64_t auth_info_exec_ps4[17] __attribute__((used)) = {
    0x3100000000000001, 0x2000038000000000, 0x000000000000ff00,
    0x0000000000000000, 0x0000000000000000, 0x4000400040000000,
    0x4000000000000000, 0x0080000000000002, 0xf0000000ffff4000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    0x0000000000000000, 0x0000000000000000
};

/* ================================================================
 * FSELF header parsing
 * ================================================================ */

struct fself_info {
    int      is_fself;
    uint16_t e_type;
    int      is_ps4;
    int      have_authinfo;
    uint64_t authinfo_offset;
    uint64_t authinfo[17];
};

/* Header cache  -  valid for one (header, size) pair */
static volatile struct fself_info s_hdr_info;
static volatile uint64_t s_hdr_addr;
static volatile uint32_t s_hdr_size;
static volatile int s_hdr_valid;

/* Context cache  -  valid for one SELF context pointer.
 * FW 11.40 ctx struct is ~52 bytes; only fields at known offsets are safe. */
static volatile uint64_t s_ctx_addr;
static volatile uint32_t s_ctx_f00;
static volatile uint32_t s_ctx_size;
static volatile uint32_t s_ctx_pfn;
static volatile uint64_t s_ctx_header;
static volatile int s_ctx_valid;

static void parse_header(uint64_t header, uint32_t size, struct fself_info *out)
{
    uint64_t end = header + size;

    out->is_fself = 0;
    out->have_authinfo = 0;
    out->e_type = 0;
    out->is_ps4 = 0;
    out->authinfo_offset = 0;

    if (header + 26 > end) return;
    uint16_t n_entries = rd16(header + 24);

    uint64_t elf_off = 32 + 32 * (uint64_t)n_entries;
    if (header + elf_off + 64 > end) return;

    uint64_t elf[8];
    for (int i = 0; i < 8; i++)
        elf[i] = rd64(header + elf_off + i * 8);

    out->e_type = (uint16_t)elf[2];
    out->is_ps4 = ((uint8_t)elf[1] < 2);

    uint64_t e_phoff = elf[4];
    uint16_t e_phnum = (uint16_t)elf[7];
    uint64_t ex_off = elf_off + e_phoff + 56 * (uint64_t)e_phnum;
    ex_off = ((ex_off - 1) | 15) + 1;

    if (header + ex_off + 16 > end) return;
    uint64_t ex1 = rd64(header + ex_off + 8);
    if (ex1 != 1) return;

    out->is_fself = 1;
    out->authinfo_offset = ex_off + 64 + 48 + (uint64_t)n_entries * 80 + 80;
}

static void load_authinfo(uint64_t header, uint32_t size, struct fself_info *info)
{
    uint64_t end = header + size;
    if (header + info->authinfo_offset + 0x90 > end) return;

    uint64_t sig0 = rd64(header + info->authinfo_offset);
    if (sig0 != 0x88) return;

    for (int i = 0; i < 17; i++)
        info->authinfo[i] = rd64(header + info->authinfo_offset + 8 + i * 8);
    info->have_authinfo = 1;
}

static struct fself_info *get_header_fself(uint64_t header, uint32_t size)
{
    if (!s_hdr_valid || s_hdr_addr != header || s_hdr_size != size) {
        s_hdr_addr = header;
        s_hdr_size = size;
        struct fself_info tmp;
        parse_header(header, size, &tmp);
        /* volatile copy */
        s_hdr_info.is_fself = tmp.is_fself;
        s_hdr_info.e_type = tmp.e_type;
        s_hdr_info.is_ps4 = tmp.is_ps4;
        s_hdr_info.have_authinfo = tmp.have_authinfo;
        s_hdr_info.authinfo_offset = tmp.authinfo_offset;
        s_hdr_valid = 1;
    }
    return (struct fself_info *)&s_hdr_info;
}

static int check_fself(uint64_t header, uint32_t size,
                       uint16_t *e_type, int *is_ps4,
                       uint64_t *authinfo, int *have_authinfo)
{
    struct fself_info *info = get_header_fself(header, size);
    if (!info->is_fself) return 0;

    if ((authinfo || have_authinfo) && !info->have_authinfo)
        load_authinfo(header, size, info);

    if (e_type) *e_type = info->e_type;
    if (is_ps4) *is_ps4 = info->is_ps4;
    if (authinfo) km_memcpy(authinfo, (void *)info->authinfo, 17 * 8);
    if (have_authinfo) *have_authinfo = info->have_authinfo;
    return 1;
}

static int check_context_fself(uint64_t ctx,
                               uint16_t *e_type, int *is_ps4,
                               uint64_t *authinfo, int *have_authinfo)
{
    if (!ctx || ctx < 0xFFFF800000000000ULL) return 0;

    uint32_t f00 = rd32(ctx);
    uint32_t f08 = rd32(ctx + 0x08);
    uint32_t f30 = rd32(ctx + 0x30);

    int same = s_ctx_valid && s_ctx_addr == ctx &&
               s_ctx_f00 == f00 && s_ctx_size == f08 && s_ctx_pfn == f30;
    if (!same) {
        s_hdr_valid = 0;
        s_ctx_addr = ctx;
        s_ctx_f00 = f00;
        s_ctx_size = f08;
        s_ctx_pfn = f30;
        s_ctx_header = g_config.self_header_base +
                       ((uint64_t)(uint32_t)(f30 << 12));
        s_ctx_valid = 1;
    }

    if (s_ctx_header < 0xFFFF800000000000ULL)
        return 0;
    if (!s_ctx_size || s_ctx_size > 0x200000)
        return 0;

    return check_fself(s_ctx_header, s_ctx_size,
                       e_type, is_ps4, authinfo, have_authinfo);
}

/* ================================================================
 * KEKCALL handler
 * ================================================================ */

static uint64_t find_proc(uint32_t pid)
{
    uint64_t proc = rd64(g_config.allproc);
    while (proc) {
        if (rd32(proc + P_PID) == pid)
            return proc;
        proc = rd64(proc + P_LIST_NEXT);
    }
    return 0;
}

static inline void smap_disable(void) { __asm__ volatile("stac" ::: "cc"); }
static inline void smap_enable(void)  { __asm__ volatile("clac" ::: "cc"); }

static int remote_syscall(uint64_t td, uint64_t frame)
{
    uint32_t pid     = (uint32_t)rd64(frame + TF_RDI);
    uint32_t sysc_no = (uint32_t)rd64(frame + TF_RSI);
    uint64_t args_ptr = rd64(frame + TF_RDX);

    uint64_t proc = find_proc(pid);
    if (!proc) return ESRCH;

    uint64_t target_td = rd64(proc + P_THREADS_FIRST);
    if (!target_td) return ESRCH;

    uint64_t sy_call = rd64(g_config.sysent_base +
                            (uint64_t)sysc_no * SYSENT_SIZE + SYSENT_SY_CALL);
    if (!sy_call) return ENOSYS;

    uint64_t fake_uap[6];
    smap_disable();
    for (int i = 0; i < 6; i++)
        fake_uap[i] = *(volatile uint64_t *)(uintptr_t)(args_ptr + (uint64_t)i * 8);
    smap_enable();

    wr64(target_td + TD_RETVAL, 0);

    typedef int (*sy_fn)(uint64_t, void *);
    int err = ((sy_fn)sy_call)(target_td, fake_uap);

    uint64_t retval = rd64(target_td + TD_RETVAL);
    wr64(td + TD_RETVAL, retval);

    return err;
}

static int kekcall_rdmsr(uint64_t td, uint64_t frame)
{
    uint32_t msr_id = (uint32_t)rd64(frame + TF_RDI);
    uint32_t lo, hi;
    __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr_id));
    wr64(td + TD_RETVAL, ((uint64_t)hi << 32) | lo);
    return 0;
}

int kekcall_handler_c(uint64_t td, void *uap)
{
    uint64_t frame = rd64(td + TD_FRAME);
    uint64_t full_rax = rd64(frame + TF_RAX);
    uint32_t cmd = (uint32_t)(full_rax >> 32);

    if (cmd == 0) {
        typedef int (*sy_fn)(uint64_t, void *);
        return ((sy_fn)g_config.orig_getppid)(td, uap);
    }

    if (cmd == 0xFFFFFFFF) {
        wr64(td + TD_RETVAL, 0);
        return 0;
    }

    if (cmd == 1) {
        wr64(td + TD_RETVAL, 0);
        return 0;
    }

    if (cmd == 2) {
        wr64(td + TD_RETVAL, 0);
        return 0;
    }

    if (cmd == 3)
        return kekcall_rdmsr(td, frame);

    if (cmd == 5)
        return remote_syscall(td, frame);

    if (cmd == 6)
        return ENOSYS;

    if (cmd == 7)
        return ENOSYS;

    return ENOSYS;
}

/* ================================================================
 * sceSblAuthMgrSmIsLoadable2 handler
 * ================================================================ */

int isloadable2_handler_c(uint64_t ctx, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t auth_out)
{
    uint16_t e_type;
    int is_ps4, have_authinfo;
    uint64_t authinfo[17];

    kprintf("[HS] il2\n");
    int is_fself = check_context_fself(ctx, &e_type, &is_ps4, authinfo, &have_authinfo);
    kprintf("[HS:il2] ctx=%lx fself=%d etype=0x%x\n", ctx, is_fself, e_type);
    if (!is_fself)
        return 1;

    const uint64_t *src;
    if (have_authinfo)
        src = authinfo;
    else if (is_ps4)
        src = (e_type == 0xfe18) ? auth_info_dynlib_ps4 : auth_info_exec_ps4;
    else
        src = (e_type == 0xfe18) ? auth_info_dynlib : auth_info_exec;

    for (int i = 0; i < 17; i++)
        wr64(auth_out + i * 8, src[i]);
    return 0;
}

/* ================================================================
 * Mailbox hook  -  FSELF operations
 * ================================================================ */

static int handle_load_self_segment(uint64_t request, uint64_t self_ctx)
{
    if (check_context_fself(self_ctx, NULL, NULL, NULL, NULL))
        return 0;
    return -1;
}

static int handle_decrypt_self_block(uint64_t request, uint64_t self_ctx)
{
    if (!check_context_fself(self_ctx, NULL, NULL, NULL, NULL))
        return -1;

    uint64_t out_off = rd64(request + 8);
    uint64_t in_off  = rd64(request + 16);
    uint32_t sz      = (uint32_t)rd64(request + 48);
    uint64_t dmap    = g_config.dmap_base;

    kprintf("[HS:mbox] decBlk out=0x%lx in=0x%lx sz=0x%x\n", out_off, in_off, sz);
    km_memcpy((void *)(uintptr_t)(dmap + out_off),
              (void *)(uintptr_t)(dmap + in_off), sz);
    return 0;
}

static int handle_decrypt_multiple(uint64_t request, uint64_t self_ctx)
{
    if (!check_context_fself(self_ctx, NULL, NULL, NULL, NULL))
        return -1;

    uint64_t src_list = rd64(request + 8);
    uint64_t dst_list = rd64(request + 16);
    uint32_t count    = (uint32_t)rd64(request + 40);
    uint64_t dmap     = g_config.dmap_base;

    kprintf("[HS:mbox] decMulti cnt=%u sl=0x%lx dl=0x%lx\n",
            count, src_list, dst_list);
    for (uint32_t i = 0; i < count; i++) {
        uint64_t s = rd64(dmap + src_list + i * 8);
        uint64_t d = rd64(dmap + dst_list + i * 8);
        if (s != d)
            km_memcpy((void *)(uintptr_t)(dmap + d),
                      (void *)(uintptr_t)(dmap + s), SELF_BLOCK_SIZE);
    }
    return 0;
}

static int handle_verify_header(uint64_t handle, uint64_t orig_arg2,
                                uint64_t request)
{
    typedef int (*mbox_fn)(uint64_t, uint64_t, uint64_t);

    uint8_t saved_req[0x80];
    for (uint32_t i = 0; i < sizeof(saved_req); i++)
        saved_req[i] = rd8(request + i);

    int spu_ret = ((mbox_fn)g_config.mailbox_trampoline)(
        handle, orig_arg2, request);
    int32_t spu_retval = (int32_t)rd32(request + 4);
    if (spu_ret == 0 && spu_retval == 0)
        return 0;

    /* SPU rejected  -  FSELF or dump SELF.  Mini_syscore trick creates
       a valid SPU session that subsequent mailbox ops reference.
       Auth_info comes from isLoadable2, not from SPU. */

    for (uint32_t i = 0; i < sizeof(saved_req); i++)
        wr8(request + i, saved_req[i]);

    uint64_t self_header = g_config.dmap_base + rd64(request + 8);
    uint32_t orig_sz = rd32(request + 16);
    uint64_t mini_hdr = g_config.mini_syscore_header;
    uint32_t hdr_meta = rd32(mini_hdr + 0x0C);
    uint32_t mini_sz = (hdr_meta & 0xFFFF) + (hdr_meta >> 16);
    if (mini_sz > 0x800) mini_sz = 0x800;
    if (orig_sz < mini_sz) mini_sz = orig_sz;

    uint8_t saved[0x800];
    for (uint32_t i = 0; i < mini_sz; i++)
        saved[i] = rd8(self_header + i);

    for (uint32_t i = 0; i < mini_sz; i++)
        wr8(self_header + i, rd8(mini_hdr + i));

    wr32(request + 16, mini_sz);

    int ret = ((mbox_fn)g_config.mailbox_trampoline)(
        handle, orig_arg2, request);

    kprintf("[HS:mbox] mini sz=0x%x ret=%d spuval=%d\n",
            mini_sz, ret, (int32_t)rd32(request + 4));

    for (uint32_t i = 0; i < mini_sz; i++)
        wr8(self_header + i, saved[i]);

    wr32(request + 16, orig_sz);

    return ret;
}

/* ================================================================
 * Mailbox hook  -  NPDRM (full debug RIF handling)
 *
 * RIF struct offsets (from kstuff-lite npdrm.h):
 *   +0x00  magic        (uint32)
 *   +0x04  version      (uint16)
 *   +0x06  unk06        (uint16)
 *   +0x08  psnid        (uint64)
 *   +0x10  startTimestamp (uint64)
 *   +0x18  endTimestamp  (uint64)
 *   +0x20  contentId    (uint8[0x30])
 *   +0x50  type         (uint16)   -  0x2 = debug RIF
 *   +0x52  drmType      (uint16)
 *   +0x54  contentType  (uint16)
 *   +0x56  skuFlag      (uint16)
 *   +0x58  extraFlags   (uint64)
 *   +0x60  unk60        (uint32)
 *   +0x64  unk64        (uint32)
 *   +0x70  unk70        (uint32)
 *   +0x74  unk74        (uint32)
 *   +0x78  unk78        (uint32)
 *   +0x7C  unk7C        (uint32)
 *   +0x80  unk80        (uint8[0x10])
 *   +0x260 rifIv        (uint8[0x10])
 *   +0x270 rifSecret    (uint8[0x90])
 * sizeof(Rif) = 0x400
 *
 * RifOutput offsets (follows Rif in memory at rif_pa + 0x400):
 *   +0x00  version      (uint32, bswap16)
 *   +0x04  unk04        (uint32, bswap16 of rif->unk06)
 *   +0x08  psnid        (uint64, bswap64)
 *   +0x10  startTimestamp (uint64, bswap64)
 *   +0x18  endTimestamp  (uint64, bswap64)
 *   +0x20  extraFlags   (uint64, bswap64)
 *   +0x28  type         (uint32, bswap16)
 *   +0x2C  contentType  (uint32, bswap16)
 *   +0x30  skuFlag      (uint32, bswap16, if 2->1)
 *   +0x34  unk34        (uint32, bswap32 of rif->unk60)
 *   +0x38  unk38        (uint32, bswap32 of rif->unk64)
 *   +0x3C  unk3C=0, +0x40 unk40=0, +0x44 unk44=0
 *   +0x48  contentId    (uint8[0x30], copy)
 *   +0x78  rifIv        (uint8[0x10], copy)
 *   +0x88  unk88        (uint32, bswap32 of rif->unk70)
 *   +0x8C  unk8C        (uint32, bswap32 of rif->unk74)
 *   +0x90  unk90        (uint32, bswap32 of rif->unk78)
 *   +0x94  unk94        (uint32, bswap32 of rif->unk7C)
 *   +0x98  unk98        (uint8[0x10], copy from rif->unk80)
 * ================================================================ */

#define RIF_OFF_VERSION      0x04
#define RIF_OFF_UNK06        0x06
#define RIF_OFF_PSNID        0x08
#define RIF_OFF_START_TS     0x10
#define RIF_OFF_END_TS       0x18
#define RIF_OFF_CONTENTID    0x20
#define RIF_OFF_TYPE         0x50
#define RIF_OFF_CONTENTTYPE  0x54
#define RIF_OFF_SKUFLAG      0x56
#define RIF_OFF_EXTRAFLAGS   0x58
#define RIF_OFF_UNK60        0x60
#define RIF_OFF_UNK64        0x64
#define RIF_OFF_UNK70        0x70
#define RIF_OFF_UNK74        0x74
#define RIF_OFF_UNK78        0x78
#define RIF_OFF_UNK7C        0x7C
#define RIF_OFF_UNK80        0x80
#define RIF_OFF_RIFIV        0x260
#define RIF_OFF_RIFSECRET    0x270
#define RIF_SIZE             0x400

#define RIFOUT_OFF_VERSION      0x00
#define RIFOUT_OFF_UNK04        0x04
#define RIFOUT_OFF_PSNID        0x08
#define RIFOUT_OFF_START_TS     0x10
#define RIFOUT_OFF_END_TS       0x18
#define RIFOUT_OFF_EXTRAFLAGS   0x20
#define RIFOUT_OFF_TYPE         0x28
#define RIFOUT_OFF_CONTENTTYPE  0x2C
#define RIFOUT_OFF_SKUFLAG      0x30
#define RIFOUT_OFF_UNK34        0x34
#define RIFOUT_OFF_UNK38        0x38
#define RIFOUT_OFF_UNK3C        0x3C
#define RIFOUT_OFF_UNK40        0x40
#define RIFOUT_OFF_UNK44        0x44
#define RIFOUT_OFF_CONTENTID    0x48
#define RIFOUT_OFF_RIFIV        0x78
#define RIFOUT_OFF_UNK88        0x88
#define RIFOUT_OFF_UNK8C        0x8C
#define RIFOUT_OFF_UNK90        0x90
#define RIFOUT_OFF_UNK94        0x94
#define RIFOUT_OFF_UNK98        0x98

static const uint8_t rif_debug_key[16] = {
    0x96, 0xC2, 0x26, 0x8D, 0x69, 0x26, 0x1C, 0x8B,
    0x1E, 0x3B, 0x6B, 0xFF, 0x2F, 0xE0, 0x4E, 0x12
};

/* ---- AES-128 software implementation (no FPU/XMM) ---- */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t aes_rcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static void aes128_key_expand(const uint8_t key[16], uint8_t rk[176])
{
    km_memcpy(rk, key, 16);
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4];
        t[0] = rk[i - 4]; t[1] = rk[i - 3];
        t[2] = rk[i - 2]; t[3] = rk[i - 1];
        if ((i & 15) == 0) {
            uint8_t tmp = t[0];
            t[0] = aes_sbox[t[1]] ^ aes_rcon[(i >> 4) - 1];
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[tmp];
        }
        rk[i + 0] = rk[i - 16] ^ t[0];
        rk[i + 1] = rk[i - 15] ^ t[1];
        rk[i + 2] = rk[i - 14] ^ t[2];
        rk[i + 3] = rk[i - 13] ^ t[3];
    }
}

static uint8_t gf_mul2(uint8_t a)
{
    return (uint8_t)((a << 1) ^ ((a >> 7) * 0x1b));
}

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0, t = a;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= t;
        t = gf_mul2(t);
        b >>= 1;
    }
    return r;
}

static void aes128_decrypt_block(const uint8_t rk[176],
                                 const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    km_memcpy(s, in, 16);

    for (int i = 0; i < 16; i++)
        s[i] ^= rk[160 + i];

    for (int round = 9; round >= 1; round--) {
        /* InvShiftRows */
        uint8_t tmp;
        tmp = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = tmp;
        tmp = s[2]; s[2] = s[10]; s[10] = tmp;
        tmp = s[6]; s[6] = s[14]; s[14] = tmp;
        tmp = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = tmp;

        /* InvSubBytes */
        for (int i = 0; i < 16; i++)
            s[i] = aes_inv_sbox[s[i]];

        /* AddRoundKey */
        for (int i = 0; i < 16; i++)
            s[i] ^= rk[round * 16 + i];

        /* InvMixColumns (column-major: col N = s[N*4 .. N*4+3]) */
        for (int col = 0; col < 4; col++) {
            int b = col * 4;
            uint8_t a0 = s[b], a1 = s[b+1], a2 = s[b+2], a3 = s[b+3];
            s[b]   = gf_mul(a0,0x0e) ^ gf_mul(a1,0x0b) ^ gf_mul(a2,0x0d) ^ gf_mul(a3,0x09);
            s[b+1] = gf_mul(a0,0x09) ^ gf_mul(a1,0x0e) ^ gf_mul(a2,0x0b) ^ gf_mul(a3,0x0d);
            s[b+2] = gf_mul(a0,0x0d) ^ gf_mul(a1,0x09) ^ gf_mul(a2,0x0e) ^ gf_mul(a3,0x0b);
            s[b+3] = gf_mul(a0,0x0b) ^ gf_mul(a1,0x0d) ^ gf_mul(a2,0x09) ^ gf_mul(a3,0x0e);
        }
    }

    /* Final round (no InvMixColumns) */
    uint8_t tmp;
    tmp = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = tmp;
    tmp = s[2]; s[2] = s[10]; s[10] = tmp;
    tmp = s[6]; s[6] = s[14]; s[14] = tmp;
    tmp = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = tmp;

    for (int i = 0; i < 16; i++)
        s[i] = aes_inv_sbox[s[i]];

    for (int i = 0; i < 16; i++)
        out[i] = s[i] ^ rk[i];
}

static void aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                               const uint8_t *ct, uint8_t *pt, uint32_t len)
{
    uint8_t rk[176];
    aes128_key_expand(key, rk);

    const uint8_t *prev = iv;
    for (uint32_t off = 0; off + 16 <= len; off += 16) {
        uint8_t dec[16];
        aes128_decrypt_block(rk, ct + off, dec);
        for (int i = 0; i < 16; i++)
            pt[off + i] = dec[i] ^ prev[i];
        prev = ct + off;
    }
}

/* ---- bswap helpers ---- */

static inline uint16_t km_bswap16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}
static inline uint32_t km_bswap32(uint32_t v) {
    return ((v >> 24) & 0xFF) | ((v >> 8) & 0xFF00) |
           ((v << 8) & 0xFF0000) | ((v << 24) & 0xFF000000u);
}
static inline uint64_t km_bswap64(uint64_t v) {
    return ((uint64_t)km_bswap32((uint32_t)v) << 32) |
           km_bswap32((uint32_t)(v >> 32));
}

/* ---- NPDRM handler ---- */

static int handle_npdrm(uint64_t lr, uint64_t request)
{
    uint64_t rif_pa = rd64(request + 8);
    uint64_t rif_va = g_config.dmap_base + rif_pa;

    uint16_t rif_type = rd16(rif_va + RIF_OFF_TYPE);
    kprintf("[HS:npdrm] rif_va=0x%lx type=0x%x\n", rif_va, rif_type);
    if (rif_type != 0x2)
        return -1;

    /* For cmd 6: AES-CBC decrypt rifSecret with debug key */
    if (lr == g_config.lr_npdrm_6) {
        uint8_t ct[0x90], iv[16], pt[0x90];

        for (int i = 0; i < 0x90; i++)
            ct[i] = rd8(rif_va + RIF_OFF_RIFSECRET + i);
        for (int i = 0; i < 16; i++)
            iv[i] = rd8(rif_va + RIF_OFF_RIFIV + i);

        aes128_cbc_decrypt(rif_debug_key, iv, ct, pt, 0x90);

        /* Copy decrypted bytes [0x70..0x90) to request+0x10 (unk10 + unk20) */
        for (int i = 0; i < 0x20; i++)
            wr8(request + 0x10 + i, pt[0x70 + i]);
    }

    /* Build RifOutput at rif_pa + sizeof(Rif) */
    uint64_t out_va = rif_va + RIF_SIZE;

    wr32(out_va + RIFOUT_OFF_VERSION,     (uint32_t)km_bswap16(rd16(rif_va + RIF_OFF_VERSION)));
    wr32(out_va + RIFOUT_OFF_UNK04,       (uint32_t)km_bswap16(rd16(rif_va + RIF_OFF_UNK06)));
    wr64(out_va + RIFOUT_OFF_PSNID,       km_bswap64(rd64(rif_va + RIF_OFF_PSNID)));
    wr64(out_va + RIFOUT_OFF_START_TS,    km_bswap64(rd64(rif_va + RIF_OFF_START_TS)));
    wr64(out_va + RIFOUT_OFF_END_TS,      km_bswap64(rd64(rif_va + RIF_OFF_END_TS)));
    wr64(out_va + RIFOUT_OFF_EXTRAFLAGS,  km_bswap64(rd64(rif_va + RIF_OFF_EXTRAFLAGS)));
    wr32(out_va + RIFOUT_OFF_TYPE,        (uint32_t)km_bswap16(rd16(rif_va + RIF_OFF_TYPE)));
    wr32(out_va + RIFOUT_OFF_CONTENTTYPE, (uint32_t)km_bswap16(rd16(rif_va + RIF_OFF_CONTENTTYPE)));

    uint16_t sku = km_bswap16(rd16(rif_va + RIF_OFF_SKUFLAG));
    if (sku == 2) sku = 1;
    wr32(out_va + RIFOUT_OFF_SKUFLAG, (uint32_t)sku);

    wr32(out_va + RIFOUT_OFF_UNK34,  km_bswap32(rd32(rif_va + RIF_OFF_UNK60)));
    wr32(out_va + RIFOUT_OFF_UNK38,  km_bswap32(rd32(rif_va + RIF_OFF_UNK64)));
    wr32(out_va + RIFOUT_OFF_UNK3C,  0);
    wr32(out_va + RIFOUT_OFF_UNK40,  0);
    wr32(out_va + RIFOUT_OFF_UNK44,  0);

    for (int i = 0; i < 0x30; i++)
        wr8(out_va + RIFOUT_OFF_CONTENTID + i, rd8(rif_va + RIF_OFF_CONTENTID + i));
    for (int i = 0; i < 0x10; i++)
        wr8(out_va + RIFOUT_OFF_RIFIV + i, rd8(rif_va + RIF_OFF_RIFIV + i));

    wr32(out_va + RIFOUT_OFF_UNK88,  km_bswap32(rd32(rif_va + RIF_OFF_UNK70)));
    wr32(out_va + RIFOUT_OFF_UNK8C,  km_bswap32(rd32(rif_va + RIF_OFF_UNK74)));
    wr32(out_va + RIFOUT_OFF_UNK90,  km_bswap32(rd32(rif_va + RIF_OFF_UNK78)));
    wr32(out_va + RIFOUT_OFF_UNK94,  km_bswap32(rd32(rif_va + RIF_OFF_UNK7C)));

    for (int i = 0; i < 0x10; i++)
        wr8(out_va + RIFOUT_OFF_UNK98 + i, rd8(rif_va + RIF_OFF_UNK80 + i));

    /* Set result = 0 (success) */
    wr32(request + 4, 0);
    return 0;
}

/* ================================================================
 * Mailbox dispatcher  -  called from entry.S
 *
 * Returns 0 = handled, nonzero = passthrough to original
 * ================================================================ */

int mailbox_handler_c(uint64_t lr, uint64_t handle, uint64_t request,
                      uint64_t orig_arg2, uint64_t caller_rbx,
                      uint64_t caller_r12, uint64_t caller_rbp)
{
    int ret;

    kprintf("[HS] E 0x%lx\n", lr - g_config.ktext_base);

    if (lr == g_config.lr_load_self_segment) {
        uint64_t self_ctx = 0;
        if (caller_rbp >= 0xFFFF800000000000ULL)
            self_ctx = rd64(caller_rbp - 232);
        ret = handle_load_self_segment(request, self_ctx);
        kprintf("[HS:mbox] loadSelfSeg ctx=0x%lx ret=%d\n", self_ctx, ret);
        if (ret >= 0) return 0;
    }
    else if (lr == g_config.lr_decrypt_self) {
        ret = handle_decrypt_self_block(request, caller_r12);
        if (ret >= 0) return 0;
    }
    else if (lr == g_config.lr_decrypt_multi) {
        uint64_t self_ctx = 0;
        if (caller_rbp >= 0xFFFF800000000000ULL)
            self_ctx = rd64(caller_rbp - 208);
        ret = handle_decrypt_multiple(request, self_ctx);
        if (ret >= 0) return 0;
    }
    else if (lr == g_config.lr_verify_header) {
        ret = handle_verify_header(handle, orig_arg2, request);
        if (ret >= 0) return 0;
    }
    else if (lr == g_config.lr_npdrm_5 || lr == g_config.lr_npdrm_6) {
        kprintf("[HS:mbox] NPDRM cmd=%u rif_pa=0x%lx\n",
                (lr == g_config.lr_npdrm_5) ? 5u : 6u, rd64(request + 8));
        ret = handle_npdrm(lr, request);
        kprintf("[HS:mbox] NPDRM cmd=%u ret=%d\n",
                (lr == g_config.lr_npdrm_5) ? 5u : 6u, ret);
        if (ret >= 0) return 0;
    }
    else {
        kprintf("[HS:mbox] UNHANDLED lr_off=0x%lx\n", lr - g_config.ktext_base);
    }
    return 1;
}

/* ================================================================
 * Wire flag handler  -  called from wire_flag_entry (entry.S)
 * ================================================================ */

static int km_streq(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

void wire_flag_handler_c(uint64_t imgp)
{
    kprintf("[HS] wf\n");
    uint64_t path_ptr = rd64(imgp + IMGP_PATH);
    if (!path_ptr)
        return;

    if (!km_streq((const char *)(uintptr_t)path_ptr, "/app0/eboot.bin"))
        return;

    uint64_t td;
    __asm__ volatile ("movq %%gs:0, %0" : "=r"(td));
    if (!td)
        return;

    uint64_t proc = rd64(td + TD_PROC);
    if (!proc)
        return;

    uint64_t appinfo = rd64(proc + P_APPINFO);
    if (!appinfo)
        return;

    uint16_t flags = rd16(appinfo + APPINFO_WIRE_FLAG);
    if (!(flags & WIRE_FLAG_BIT))
        wr16(appinfo + APPINFO_WIRE_FLAG, flags | WIRE_FLAG_BIT);
}
