// SPDX-License-Identifier: GPL-2.0
/*
 * vfcs_pd15v_patch - one-shot in-place patcher for vfcs_core fixed-PD request.
 * Target: iQOO Neo 10 PD2425, OriginOS 5, kernel 6.1.124-android14-11-maybe-dirty.
 *
 * Patches vfcs_loop_charge_protocol in already-loaded vfcs_core (NO rmmod):
 *   VA 0x15e1c: 0xf2c46509 -> 0xf2c75309 (movk x9,#0x2328,lsl#32 -> #0x3a98)
 *   VA 0x183d4: 0x52846501 -> 0x52875301 (mov w1,#0x2328 -> #0x3a98)
 *
 * Default dry_run=1: verify signatures only, do not write.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/set_memory.h>
#include <asm/cacheflush.h>

#define EXPECTED_UTS "6.1.124-android14-11-maybe-dirty"

static bool dry_run = true;
module_param(dry_run, bool, 0644);
MODULE_PARM_DESC(dry_run, "Verify only, do not modify memory (default: 1)");

static bool force;
module_param(force, bool, 0644);
MODULE_PARM_DESC(force, "Allow patch when uname differs (default: 0)");

struct patch_site {
	const char *name;
	unsigned long off;      /* offset in vfcs_loop_charge_protocol */
	u32 old_insn;
	u32 new_insn;
	/* nearby signature checks: offset -> expected insn */
	unsigned long chk_off[3];
	u32 chk_insn[3];
	unsigned int chk_n;
};

static struct patch_site sites[] = {
	{
		.name = "siteA_va_0x15e1c",
		.off = 0x15e1c,
		.old_insn = 0xf2c46509, /* movk x9, #0x2328, lsl #32 */
		.new_insn = 0xf2c75309, /* movk x9, #0x3a98, lsl #32 */
		.chk_off = { 0x15e14, 0x15e18, 0x15e20 },
		.chk_insn = {
			0xd280fa09, /* mov x9, #0x7d0 */
			0x91146268, /* add x8, x19, #0x52c */
			0xf9000109, /* str x9, [x8] */
		},
		.chk_n = 3,
	},
	{
		.name = "siteB_va_0x183d4",
		.off = 0x183d4,
		.old_insn = 0x52846501, /* mov w1, #0x2328 */
		.new_insn = 0x52875301, /* mov w1, #0x3a98 */
		.chk_off = { 0x183d0, 0x183d8, 0x183dc },
		.chk_insn = {
			0xaa1303e0, /* mov x0, x19 */
			0x5280fa02, /* mov w2, #0x7d0 */
			0x2a1f03e3, /* mov w3, wzr */
		},
		.chk_n = 3,
	},
};

static unsigned long lookup_symbol(const char *name)
{
	struct kprobe kp;
	unsigned long addr = 0;
	int ret;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_err("vfcs_pd15v_patch: register_kprobe(%s) failed: %d\n", name, ret);
		return 0;
	}
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);

	if (!addr) {
		pr_err("vfcs_pd15v_patch: resolved address is NULL for %s\n", name);
		return 0;
	}
	return addr;
}

static bool read_u32(void *addr, u32 *out)
{
	/* addr is a kernel text address we already validated by symbol+signature checks */
	*out = le32_to_cpu(READ_ONCE(*(u32 *)addr));
	return true;
}

static int write_u32_text(void *addr, u32 val)
{
	struct page *page;
	void *vaddr;
	u32 *p;

	page = vmalloc_to_page(addr);
	if (!page) {
		pr_err("vfcs_pd15v_patch: vmalloc_to_page failed for %px\n", addr);
		return -EFAULT;
	}
	vaddr = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!vaddr) {
		pr_err("vfcs_pd15v_patch: vmap failed for %px\n", addr);
		return -EFAULT;
	}
	p = (u32 *)((u8 *)vaddr + offset_in_page(addr));
	WRITE_ONCE(*p, cpu_to_le32(val));
	vunmap(vaddr);

	flush_icache_range((unsigned long)addr, (unsigned long)addr + sizeof(u32));
	isb();
	return 0;
}

static int __init vfcs_pd15v_patch_init(void)
{
	unsigned long fn_addr;
	u32 cur;
	unsigned int i, j;
	int ret;
	bool all_old = true;
	bool all_new = true;

	pr_info("vfcs_pd15v_patch: init (dry_run=%d force=%d uts=%s)\n",
		dry_run ? 1 : 0, force ? 1 : 0, init_utsname()->release);

	if (strcmp(init_utsname()->release, EXPECTED_UTS) != 0 && !force) {
		pr_err("vfcs_pd15v_patch: uname mismatch (expected %s, got %s). Use force=1 to override.\n",
		       EXPECTED_UTS, init_utsname()->release);
		return -EINVAL;
	}

	fn_addr = lookup_symbol("vfcs_loop_charge_protocol");
	if (!fn_addr) {
		pr_err("vfcs_pd15v_patch: vfcs_loop_charge_protocol not found\n");
		return -ENOENT;
	}
	pr_info("vfcs_pd15v_patch: vfcs_loop_charge_protocol=%lx\n", fn_addr);

	/* Verify signatures. */
	for (i = 0; i < ARRAY_SIZE(sites); i++) {
		struct patch_site *s = &sites[i];
		void *addr = (void *)(fn_addr + s->off);

		if (!read_u32(addr, &cur)) {
			pr_err("vfcs_pd15v_patch: %s read failed\n", s->name);
			return -EFAULT;
		}
		pr_info("vfcs_pd15v_patch: %s addr=%lx cur=%08x old=%08x new=%08x\n",
			s->name, (unsigned long)addr, cur, s->old_insn, s->new_insn);

		for (j = 0; j < s->chk_n; j++) {
			u32 c = 0;
			void *ca = (void *)(fn_addr + s->chk_off[j]);
			if (!read_u32(ca, &c))
				return -EFAULT;
			if (c != s->chk_insn[j]) {
				pr_err("vfcs_pd15v_patch: %s context mismatch at +%lx: got %08x expected %08x\n",
				       s->name, s->chk_off[j], c, s->chk_insn[j]);
				return -EINVAL;
			}
			pr_info("vfcs_pd15v_patch: %s context ok at +%lx (%08x)\n", s->name, s->chk_off[j], c);
		}

		if (cur != s->old_insn)
			all_old = false;
		if (cur != s->new_insn)
			all_new = false;
	}

	if (all_new) {
		pr_info("vfcs_pd15v_patch: already patched (both sites have new values). Nothing to do.\n");
		return 0;
	}
	if (!all_old) {
		pr_err("vfcs_pd15v_patch: unexpected instruction values (not original, not patched). Refusing to write.\n");
		return -EINVAL;
	}

	pr_info("vfcs_pd15v_patch: signatures match original instructions.\n");
	if (dry_run) {
		pr_info("vfcs_pd15v_patch: dry_run=1, no memory modified. Re-run with dry_run=0 to apply.\n");
		return 0;
	}

	/* Apply patches. */
	for (i = 0; i < ARRAY_SIZE(sites); i++) {
		struct patch_site *s = &sites[i];
		void *addr = (void *)(fn_addr + s->off);

		ret = write_u32_text(addr, s->new_insn);
		if (ret) {
			pr_err("vfcs_pd15v_patch: %s write failed: %d\n", s->name, ret);
			return ret;
		}
		if (!read_u32(addr, &cur) || cur != s->new_insn) {
			pr_err("vfcs_pd15v_patch: %s verify-after-write failed (got %08x)\n", s->name, cur);
			return -EIO;
		}
		pr_info("vfcs_pd15v_patch: %s patched OK (%08x)\n", s->name, cur);
	}

	pr_info("vfcs_pd15v_patch: APPLY COMPLETE (2 sites). Check charging logs/dmesg.\n");
	return 0;
}

static void __exit vfcs_pd15v_patch_exit(void)
{
	pr_info("vfcs_pd15v_patch: exit (module removed; patched instructions remain in memory until reboot)\n");
}

module_init(vfcs_pd15v_patch_init);
module_exit(vfcs_pd15v_patch_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("OpenCode");
MODULE_DESCRIPTION("One-shot dry-run-safe in-place patch for vfcs_core fixed-PD 9V->15V (PD2425 OS5)");
MODULE_VERSION("0.2");
