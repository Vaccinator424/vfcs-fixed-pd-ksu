#!/system/bin/sh
# Unload hook module on module removal/disable.
MODDIR=${0%/*}
if lsmod 2>/dev/null | grep -q '^vfcs_fixed_pd '; then
  rmmod vfcs_fixed_pd 2>/dev/null || true
fi
rm -f /tmp/vfcs_fixed_pd.insmod.err 2>/dev/null || true
