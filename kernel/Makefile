obj-m := rezygisk_kernel.o

rezygisk_kernel-y := rz_kernel_main.o rz_compat.o rz_ctl.o \
                     rz_module_hide.o rz_lifecycle.o \
                     rz_arm64_hook.o \
                     mnt_guard/rz_mg_syms.o mnt_guard/rz_mg_policy.o \
                     mnt_guard/rz_mg_mountinfo.o mnt_guard/rz_mg_normalize.o \
                     mnt_guard/rz_mg_pending.o mnt_guard/rz_mg_native_ns.o \
                     mnt_guard/rz_mg_hooks.o rz_mnt_guard.o \
                     rz_inject.o rz_fd_hide.o rz_uid_hide.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(CURDIR)

ccflags-y := -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-sign-compare
ccflags-y += -Werror=implicit-function-declaration -Werror=return-type
ccflags-y += -ffile-prefix-map=$(M)=. -fdebug-prefix-map=$(M)=. -fmacro-prefix-map=$(M)=.
ccflags-y += -I$(srctree)/fs -I$(M) -I$(M)/include

ifeq ($(RZ_STEALTH),1)
ccflags-y += -DRZ_STEALTH=1
endif

ifeq ($(RZ_BENCH_STATS),1)
ccflags-y += -DRZ_BENCH_STATS=1
endif

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
