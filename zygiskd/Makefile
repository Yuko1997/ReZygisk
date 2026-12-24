ROOT_DIR := ..
include ../common.mk

BUILD_DIR ?= $(ROOT_DIR)/build

OBJ_ROOT = $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
OBJ_DIR = $(OBJ_ROOT)/$(ARCH)

ZKSU_VERSION ?= $(VER_NAME)

ifeq ($(BUILD_TYPE),release)
	TYPE_CFLAGS = -O3 -ffast-math -flto
	TYPE_LDFLAGS = -Wl,--strip-all -flto
else
	TYPE_CFLAGS = -g -O0 -DDEBUG
	TYPE_LDFLAGS =
endif

ZYGISKD_CFLAGS = -D_GNU_SOURCE -std=c99 -Wpedantic -Wall -Wextra -Werror  \
				 -Wuninitialized -Wshadow -Wno-zero-length-array \
			 	 -Wno-fixed-enum-extension -Wno-unknown-warning-option    \
				 -Wno-c23-extensions -Wconversion                         \
				 -DMIN_APATCH_VERSION=$(MIN_APATCH_VERSION)               \
				 -DMIN_KSU_VERSION=$(MIN_KSU_VERSION)                     \
				 -DMIN_MAGISK_VERSION=$(MIN_MAGISK_VERSION)               \
				 -DZKSU_VERSION=\"$(ZKSU_VERSION)\"

SRCS = src/root_impl/apatch.c src/root_impl/common.c        \
	   src/root_impl/kernelsu.c src/root_impl/magisk.c      \
	   src/companion.c src/lsposed_scope.c src/module_scope.c src/main.c \
	   src/utils.c src/zygiskd.c

OBJS = $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SRCS)) $(OBJ_DIR)/kernel_ctl.o
BIN = $(OBJ_DIR)/zygiskd
INCLUDES = -Isrc -Isrc/root_impl -I../loader/src/include -I../kernel/include
CFLAGS = $(COMMON_CFLAGS) $(ZYGISKD_CFLAGS) $(TYPE_CFLAGS)
BUILD_FLAGS = $(INCLUDES) $(TYPE_LDFLAGS)

.PHONY: all arch clean

all:
	@set -e; for arch in $(ARCHS); do                                                                          \
		$(MAKE) BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ARCH=$$arch ZKSU_VERSION=$(ZKSU_VERSION) arch; \
	done

arch: $(OBJ_DIR)/.done

$(OBJ_DIR)/.done: $(BIN)
	@touch $@

clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd

$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(OBJ_DIR)/kernel_ctl.o: ../loader/src/common/kernel_ctl.c
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(BIN): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(TYPE_LDFLAGS) $(OBJS) -llog -ldl -o $@

$(OBJS): ../common.mk
include ../native-deps.mk
