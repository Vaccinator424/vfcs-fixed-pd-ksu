#!/system/bin/sh
# VFCS Fixed PD selector - KernelSU service script
# SAFE DEFAULT: dry_run=1 (log only). Do NOT enable dry_run=0 until
# dmesg confirms the candidate PDO on a real fixed-PD charger.

MODDIR=${0%/*}
LOGTAG="vfcs_fixed_pd"
KO="$MODDIR/vfcs_fixed_pd.ko"
CONF="$MODDIR/config.prop"
RUNTIME_CONF="/data/adb/vfcs_fixed_pd.conf"

log() {
  /system/bin/log -t "$LOGTAG" "$1" 2>/dev/null || true
}

# Read config (KEY=VALUE). Runtime config overrides module config.
DRY_RUN=1
MAX_MV=15000
MAX_MA=2000
for f in "$CONF" "$RUNTIME_CONF"; do
  if [ -f "$f" ]; then
    # shellcheck disable=SC1090
    . "$f" 2>/dev/null || true
  fi
done

# Hard safety clamps in shell too (module clamps again).
[ "$MAX_MV" -lt 9000 ] 2>/dev/null && MAX_MV=9000
[ "$MAX_MV" -gt 20000 ] 2>/dev/null && MAX_MV=20000
[ "$MAX_MA" -lt 1000 ] 2>/dev/null && MAX_MA=1000
[ "$MAX_MA" -gt 3000 ] 2>/dev/null && MAX_MA=3000
[ "$DRY_RUN" != "0" ] && DRY_RUN=1

if [ ! -f "$KO" ]; then
  log "missing $KO (build vfcs_fixed_pd.ko for vermagic 6.1.124-android14-11-maybe-dirty)"
  exit 0
fi

# Wait for vfcs-core symbol/module to be present.
i=0
while [ $i -lt 30 ]; do
  if grep -q "vfcs_request_source_power" /proc/kallsyms 2>/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 2
done

if ! grep -q "vfcs_request_source_power" /proc/kallsyms 2>/dev/null; then
  log "vfcs_request_source_power symbol not found in /proc/kallsyms; not loading"
  exit 0
fi

# Avoid double-load.
if lsmod 2>/dev/null | grep -q '^vfcs_fixed_pd '; then
  log "already loaded"
  exit 0
fi

insmod "$KO" dry_run="$DRY_RUN" max_mv="$MAX_MV" max_ma="$MAX_MA" 2>/tmp/vfcs_fixed_pd.insmod.err
RC=$?
if [ $RC -ne 0 ]; then
  log "insmod failed rc=$RC err=$(cat /tmp/vfcs_fixed_pd.insmod.err 2>/dev/null)"
  exit 0
fi

log "loaded dry_run=$DRY_RUN max_mv=$MAX_MV max_ma=$MAX_MA"
