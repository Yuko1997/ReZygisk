override CFLAGS += -MMD -MP
CONFIG_DIR := $(or $(out),$(OBJ_DIR))
CONFIG_FILE := $(CONFIG_DIR)/.build-flags
CONFIG_VALUE := $(strip $(CC_ARCH) $(AR) $(CFLAGS) $(BUILD_FLAGS))

ifneq ($(CONFIG_VALUE),$(file <$(CONFIG_FILE)))
.PHONY: refresh-config
$(CONFIG_FILE): refresh-config
endif

$(CONFIG_DIR):
	@mkdir -p $@

$(CONFIG_FILE): | $(CONFIG_DIR)
ifeq ($(findstring n,$(firstword -$(MAKEFLAGS))),)
	$(file >$@,$(CONFIG_VALUE))
endif

$(OBJS): Makefile $(lastword $(MAKEFILE_LIST)) $(CONFIG_FILE)
ifndef DEPS
-include $(OBJS:.o=.d)
endif
