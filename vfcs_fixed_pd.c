// SPDX-License-Identifier: GPL-2.0
/*
 * vfcs_fixed_pd - KernelSU companion LKM for iQOO Neo 10 (PD2425, OS5)
 *
 * Read-only diagnosis showed OS5 vfcs_loop_charge_protocol hardcodes
 * 9000mV/2000mA for fixed-PD state=9 (and a second PD point) and never
 * ramps/requests a higher fixed PDO. This module hooks
 * vfcs_request_source_power() and, only for the strict fixed-PD case,
 * selects a better fixed PDO from adpt_info.
 *
 * Default is dry_run=1 (log only, no register changes).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/minmax.h>
#include <linux/compiler.h>
#include <linux/mm.h>

#define VFCS_CTX_ADPT_INFO0	0xC20	/* primary PD adpt_info (state=9 path) */
#define VFCS_CTX_ADPT_INFO1	0xD30	/* secondary PD adpt_info */
#define VFCS_ADPT_PDO_COUNT	0x14
#define VFCS_ADPT_MIN_MV	0x18	/* u32[7] */
#define VFCS_ADPT_MAX_MV	0x34	/* u32[7] */
#define VFCS_ADPT_MAX_MA	0x6C	/* u32[7] */
#define VFCS_ADPT_APDO_FLAG	0x10C	/* u32, !=0 means APDO/PPS present */
#define VFCS_PDO_SLOTS		7

static bool dry_run = true;
module_param(dry_run, bool, 0644);
MODULE_PARM_DESC(dry_run, "Log only; do not change volt/curr (default: 1)");

static unsigned int max_mv = 15000;
module_param(max_mv, uint, 0644);
MODULE_PARM_DESC(max_mv, "Ceiling for selected fixed PDO voltage mV (default: 15000, hard max: 20000)");

static unsigned int max_ma = 2000;
module_param(max_ma, uint, 0644);
MODULE_PARM_DESC(max_ma, "Ceiling for selected fixed PDO current mA (default: 2000, hard max: 3000)");

struct vfcs_pd_pick {
	u32 mv;
	u32 ma;
	int idx;
};

static unsigned int clamp_max_mv(void)
{
	unsigned int v = max_mv;

	if (v < 9000)
		v = 9000;
	if (v > 20000)
		v = 20000;
	return v;
}

static unsigned int clamp_max_ma(void)
{
	unsigned int a = max_ma;

	if (a < 1000)
		a = 1000;
	if (a > 3000)
		a = 3000;
	return a;
}

/*
 * Atomic-safe read for kprobe context (no sleeping calls).
 * We only read a few fixed u32 fields from a live kernel object (ctx/adpt_info)
 * passed by vfcs-core. Guard against obviously bad pointers/offsets.
 */
static bool safe_read_u32(const void *base, size_t off, u32 *out)
{
	unsigned long addr = (unsigned long)base + off;

	if ((unsigned long)base < PAGE_OFFSET)
		return false;
	if (addr & 0x3)
		return false;
	*out = READ_ONCE(*(const u32 *)addr);
	return true;
}

static bool adpt_info_fresh(unsigned long base)
{
	u32 count = 0, apdo = 0, min0 = 0, max0 = 0;

	if (!base)
		return false;
	if (!safe_read_u32((const void *)base, VFCS_ADPT_PDO_COUNT, &count))
		return false;
	if (count < 1 || count > VFCS_PDO_SLOTS)
		return false;
	if (!safe_read_u32((const void *)base, VFCS_ADPT_APDO_FLAG, &apdo))
		return false;
	if (apdo != 0)
		return false;
	/* PD spec sanity: slot 0 must be fixed 5V base profile. */
	if (!safe_read_u32((const void *)base, VFCS_ADPT_MIN_MV + 0 * 4, &min0))
		return false;
	if (!safe_read_u32((const void *)base, VFCS_ADPT_MAX_MV + 0 * 4, &max0))
		return false;
	if (min0 != 5000 || max0 != 5000)
		return false;
	return true;
}

static bool pick_fixed_pdo(unsigned long base, struct vfcs_pd_pick *pick)
{
	u32 count = 0;
	unsigned int mv_ceiling = clamp_max_mv();
	unsigned int ma_ceiling = clamp_max_ma();
	int i;

	pick->mv = 0;
	pick->ma = 0;
	pick->idx = -1;

	if (!safe_read_u32((const void *)base, VFCS_ADPT_PDO_COUNT, &count))
		return false;
	if (count < 1 || count > VFCS_PDO_SLOTS)
		return false;

	for (i = 0; i < (int)count; i++) {
		u32 minv = 0, maxv = 0, maxa = 0, use_ma;

		if (!safe_read_u32((const void *)base, VFCS_ADPT_MIN_MV + i * 4, &minv))
			return false;
		if (!safe_read_u32((const void *)base, VFCS_ADPT_MAX_MV + i * 4, &maxv))
			return false;
		if (!safe_read_u32((const void *)base, VFCS_ADPT_MAX_MA + i * 4, &maxa))
			return false;

		/* Ignore zero/damaged slots. */
		if (minv == 0 || maxv == 0 || maxa == 0)
			continue;
		if (maxv > 20000 || maxa > 5000)
			continue;

		/* Fixed PDO only, above stock 9V, within ceiling. */
		if (minv != maxv)
			continue;
		if (maxv <= 9000 || maxv > mv_ceiling)
			continue;
		if (maxa < 1000)
			continue;

		use_ma = min_t(u32, maxa, ma_ceiling);
		if (pick->idx < 0 || maxv > pick->mv || (maxv == pick->mv && use_ma > pick->ma)) {
			pick->mv = maxv;
			pick->ma = use_ma;
			pick->idx = i;
		}
	}

	return pick->idx >= 0;
}

static int vfcs_req_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long ctx;
	unsigned long volt, curr, flags;
	unsigned long lr;
	unsigned long adpt0, adpt1, chosen = 0;
	bool f0, f1;
	struct vfcs_pd_pick pick0, pick1, pick;
	bool p0, p1;

	ctx = regs->regs[0];
	volt = regs->regs[1];
	curr = regs->regs[2];
	flags = regs->regs[3];
	lr = regs->regs[30]; /* return address in vfcs_loop_charge_protocol */

	/* Strict trigger: only the hardcoded OS5 fixed-PD request. */
	if (volt != 9000 || curr != 2000 || flags != 0)
		return 0;
	if (!ctx)
		return 0;

	adpt0 = ctx + VFCS_CTX_ADPT_INFO0;
	adpt1 = ctx + VFCS_CTX_ADPT_INFO1;

	f0 = adpt_info_fresh(adpt0);
	f1 = adpt_info_fresh(adpt1);

	p0 = f0 && pick_fixed_pdo(adpt0, &pick0);
	p1 = f1 && pick_fixed_pdo(adpt1, &pick1);

	/*
	 * Both buffers can look fresh (filled earlier). Prefer ctx+0xC20, which
	 * is the state=9 PD path (vfcs_loop_charge_protocol+0x4e08 -> ret +0x4e0c).
	 * The secondary path uses ctx+0xD30 (+0x73a0 -> ret +0x73a4). If only one
	 * has a valid candidate, use it. LR is logged for dry-run verification.
	 */
	if (p0 && !p1) {
		chosen = adpt0;
		pick = pick0;
	} else if (!p0 && p1) {
		chosen = adpt1;
		pick = pick1;
	} else if (p0 && p1) {
		/* Both valid: prefer primary 0xC20 (state=9). */
		chosen = adpt0;
		pick = pick0;
	} else {
		return 0;
	}

	{
		static int log_budget = 20;

		if (log_budget > 0) {
			log_budget--;
			pr_info("vfcs_fixed_pd: %s ctx=0x%lx adpt=0x%lx(+0x%lx) req=%lumV/%lumA -> %umV/%umA (pdo=%d, lr=0x%lx, dry_run=%d, budget_left=%d)\n",
				dry_run ? "would-upgrade" : "upgrade",
				ctx, chosen, chosen - ctx, volt, curr,
				pick.mv, pick.ma, pick.idx, lr, dry_run ? 1 : 0, log_budget);
		}
	}

	if (!dry_run) {
		regs->regs[1] = pick.mv;
		regs->regs[2] = pick.ma;
	}

	return 0;
}

static struct kprobe kp = {
	.symbol_name = "vfcs_request_source_power",
	.pre_handler = vfcs_req_pre,
};

static int __init vfcs_fixed_pd_init(void)
{
	int ret;

	ret = register_kprobe(&kp);
	if (ret) {
		pr_err("vfcs_fixed_pd: register_kprobe(vfcs_request_source_power) failed: %d\n", ret);
		return ret;
	}

	pr_info("vfcs_fixed_pd: loaded (dry_run=%d max_mv=%u max_ma=%u, hook=%pS)\n",
		dry_run ? 1 : 0, clamp_max_mv(), clamp_max_ma(), kp.addr);
	return 0;
}

static void __exit vfcs_fixed_pd_exit(void)
{
	unregister_kprobe(&kp);
	pr_info("vfcs_fixed_pd: unloaded\n");
}

module_init(vfcs_fixed_pd_init);
module_exit(vfcs_fixed_pd_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("OpenCode");
MODULE_DESCRIPTION("Temporary fixed-PD voltage selector hook for vfcs_request_source_power (OS5 PD2425)");
MODULE_VERSION("0.1");




