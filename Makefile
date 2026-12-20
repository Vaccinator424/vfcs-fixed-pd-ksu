obj-m += vfcs_fixed_pd.o
ccflags-y += -fno-stack-protector -fno-stack-protector-strong

# Build against a matching kernel tree (OS5 PD2425):
#   make KDIR=/path/to/kernel/out ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
# The target device vermagic is:
#   6.1.124-android14-11-maybe-dirty SMP preempt mod_unload modversions aarch64 vivo
# Kernel config (device): CONFIG_KPROBES=y CONFIG_HAVE_KPROBES=y CONFIG_MODULES=y CONFIG_MODVERSIONS=y
#
# Default (native build, not typical for Android):
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

