/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "offsets/offsets.h"
#include "verify.h"


/*
 * Read PDPTE for a VA via recursive mapping.
 * PDPTE base = pml4pml4i replicated three times in the VA.
 */
static uint64_t read_pdpte(uint64_t va)
{
    uint64_t kbase = KERNEL_ADDRESS_TEXT_BASE;
    uint32_t pml4pml4i = kread32(kbase + OFF_PML4PML4I);
    uint64_t pdpmap = ((uint64_t)pml4pml4i << 39)
                    | ((uint64_t)pml4pml4i << 30)
                    | ((uint64_t)pml4pml4i << 21)
                    | 0xFFFF800000000000ULL;
    uint64_t pdpte_addr = pdpmap + 8 * ((va >> 30) & 0x3FFFFULL);
    return kread64(pdpte_addr);
}

static uint64_t va_to_phys(uint64_t va)
{
    uint64_t kbase = KERNEL_ADDRESS_TEXT_BASE;
    uint32_t pml4pml4i = kread32(kbase + OFF_PML4PML4I);

    /* Check PDPTE first for 1GB pages */
    uint64_t pdpte = read_pdpte(va);
    if (!(pdpte & 1))
        return 0;
    if (pdpte & (1ULL << 7)) {
        /* 1GB page */
        uint64_t phys_base = pdpte & 0x000FFFFFC0000000ULL;
        return phys_base + (va & 0x3FFFFFFFULL);
    }

    /* Walk PDE level */
    uint64_t pdmap = ((uint64_t)pml4pml4i << 39)
                   | ((uint64_t)pml4pml4i << 30)
                   | 0xFFFF800000000000ULL;

    uint64_t pde_addr = pdmap + 8 * ((va >> 21) & 0x7FFFFFFULL);
    uint64_t pde = kread64(pde_addr);

    if (!(pde & 1))
        return 0;

    if (pde & (1ULL << 7)) {
        /* 2MB page */
        uint64_t phys_base = pde & 0x000FFFFFFFE00000ULL;
        return phys_base + (va & 0x1FFFFFULL);
    }

    /* 4KB: walk one more level */
    uint64_t pt_phys = pde & 0x000FFFFFFFFFF000ULL;
    uint64_t dmpml4i = kread32(kbase + OFF_DMPML4I);
    uint64_t dmpdpi  = kread32(kbase + OFF_DMPDPI);
    uint64_t dmap = (dmpml4i << 39) | (dmpdpi << 30) | 0xFFFF800000000000ULL;
    uint64_t pte_addr = dmap + pt_phys + 8 * ((va >> 12) & 0x1FF);
    uint64_t pte = kread64(pte_addr);

    if (!(pte & 1))
        return 0;

    uint64_t phys_base = pte & 0x000FFFFFFFFFF000ULL;
    return phys_base + (va & 0xFFFULL);
}

int verify_hv_defeated(void)
{
    uint64_t cave = kdlsym_data_cave();
    printf("[D] verify: cave=0x%lx\n", (unsigned long)cave);

    /* Check 1: Byepervisor DONE marker */
    uint64_t oracle_done = kread64(cave + OFF_RESUME_ORACLE + 24);
    printf("[D] verify: oracle=0x%lx\n", (unsigned long)oracle_done);
    if (oracle_done != RESUME_MARK_DONE) {
        printf("[!] HV check: Byepervisor DONE marker not found (got 0x%lx)\n",
               (unsigned long)oracle_done);
        notifyf("HyperStuff: Hypervisor still active.\nRun Byepervisor first.");
        return -1;
    }

    /* Check 2: Stash results */
    uint64_t stash = cave + OFF_RESUME_STASH;
    uint64_t ap_error = kread64(stash);
    uint64_t written  = kread64(stash + 0x40);
    uint64_t verified = kread64(stash + 0x48);
    printf("[D] verify: err=%lu w=%lu v=%lu\n",
           (unsigned long)ap_error, (unsigned long)written,
           (unsigned long)verified);

    if (ap_error != 0 || written != 16 || verified != 16) {
        printf("[!] HV check: Byepervisor incomplete (err=%lu w=%lu v=%lu)\n",
               (unsigned long)ap_error, (unsigned long)written,
               (unsigned long)verified);
        notifyf("HyperStuff: Byepervisor incomplete.\nerr=%lu w=%lu v=%lu",
                (unsigned long)ap_error, (unsigned long)written,
                (unsigned long)verified);
        return -1;
    }

    /* Resolve DMAP base */
    uint64_t dmpml4i = kread32(KERNEL_ADDRESS_TEXT_BASE + OFF_DMPML4I);
    uint64_t dmpdpi  = kread32(KERNEL_ADDRESS_TEXT_BASE + OFF_DMPDPI);
    uint64_t dmap_base = (dmpml4i << 39) | (dmpdpi << 30) | 0xFFFF800000000000ULL;
    printf("[D] verify: dmap_base=0x%lx\n", (unsigned long)dmap_base);

    /* Check 2b: Read VMCB at runtime  -  is NPT still disabled? */
    {
        uint64_t self_pa   = kread64(stash + 0x08);
        uint64_t self_ncr3 = kread64(stash + 0x20);
        uint64_t self_asid = kread64(stash + 0x28);
        printf("[D] vmcb: self_pa=0x%lx ncr3=0x%lx asid=%lu\n",
               (unsigned long)self_pa, (unsigned long)self_ncr3,
               (unsigned long)self_asid);

        if (self_pa != 0) {
            uint64_t vmcb = dmap_base + self_pa;
            uint64_t nctl = kread64(vmcb + 0x90);
            uint64_t ncr3 = kread64(vmcb + 0xB0);
            uint32_t clean = kread32(vmcb + 0xC0);
            printf("[D] vmcb NOW: nctl=0x%lx ncr3=0x%lx clean=0x%x\n",
                   (unsigned long)nctl, (unsigned long)ncr3, clean);
            printf("[D] vmcb NPT: %s\n",
                   (nctl & 1) ? "ENABLED (HV re-enabled!)" : "DISABLED (OK)");
        }
    }

    /* Check 3a: Control test  -  data cave write via DMAP */
    {
        uint64_t dcave_va = cave + 0x5000;
        uint64_t dcave_phys = va_to_phys(dcave_va);
        uint64_t dcave_dmap = dmap_base + dcave_phys;
        uint64_t dcave_orig = kread64(dcave_va);
        printf("[D] dcave: VA=0x%lx phys=0x%lx dmap=0x%lx orig=0x%lx\n",
               (unsigned long)dcave_va, (unsigned long)dcave_phys,
               (unsigned long)dcave_dmap, (unsigned long)dcave_orig);

        kwrite64(dcave_dmap, 0xAAAABBBBCCCCDDDDULL);
        uint64_t rb_dmap = kread64(dcave_dmap);
        uint64_t rb_va   = kread64(dcave_va);
        kwrite64(dcave_dmap, dcave_orig);
        printf("[D] dcave: DMAP rb=0x%lx VA rb=0x%lx %s\n",
               (unsigned long)rb_dmap, (unsigned long)rb_va,
               (rb_dmap == 0xAAAABBBBCCCCDDDDULL && rb_va == 0xAAAABBBBCCCCDDDDULL)
               ? "PASS" : "FAIL");
    }

    return 0;
}
