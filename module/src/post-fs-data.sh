#!/system/bin/sh

set -e

MODDIR=${0%/*}
if [ "$ZYGISK_ENABLED" ]; then
  exit 0
fi

cd "$MODDIR"

if [ "$(which magisk)" ]; then
  for file in ../*; do
    if [ -d "$file" ] && [ -d "$file/zygisk" ] && ! [ -f "$file/disable" ]; then
      if [ -f "$file/post-fs-data.sh" ]; then
        cd "$file"
        log -p i -t "zygisk-sh" "Manually trigger post-fs-data.sh for $file"

        # INFO: Don't propagate errexit
        set +e

        sh "$(realpath ./post-fs-data.sh)"

        # INFO: Re-enable errexit
        set -e

        cd "$MODDIR"
      fi
    fi
  done
fi

create_sys_perm() {
  mkdir -p $1
  chmod 555 $1
  chcon u:object_r:system_file:s0 $1
}

export TMP_PATH=/data/adb/rezygisk
rm -rf "$TMP_PATH"

create_sys_perm $TMP_PATH

# INFO: We need to cleanup the module.prop to its default state before ReZygisk writes to it
#         so that it never duplicates the module status in there.
cp "$MODDIR/module.prop.bak" "$MODDIR/module.prop"

# INFO: Utilize the one with the biggest output, as some devices with Tango have the full list
#         in ro.product.cpu.abilist but others only have a subset there, and the full list in
#         ro.system.product.cpu.abilist
CPU_ABIS_PROP1=$(getprop ro.system.product.cpu.abilist)
CPU_ABIS_PROP2=$(getprop ro.product.cpu.abilist)

if [ "${#CPU_ABIS_PROP2}" -gt "${#CPU_ABIS_PROP1}" ]; then
  CPU_ABIS=$CPU_ABIS_PROP2
else
  CPU_ABIS=$CPU_ABIS_PROP1
fi

read_kconf_bool() {
  key="$1"
  default_val="$2"
  conf="$MODDIR/kernel-modules.conf"
  if [ -f "$conf" ]; then
    val=$(grep -E "^${key}=" "$conf" | head -n 1 | cut -d= -f2 | tr -d ' \t\r\n')
    case "$val" in
      0|1) echo "$val"; return ;;
    esac
  fi
  echo "$default_val"
}

gen_nonzero_hex64() {
  for _try in 1 2 3 4; do
    _val=$(od -An -tx8 -N8 /dev/urandom 2>/dev/null | tr -d ' \t\r\n' || true)
    case "$_val" in
      ''|0|0000000000000000) continue ;;
      *) echo "$_val"; return 0 ;;
    esac
  done
  return 1
}

load_kernel_module() {
  _ko_path="$1"
  _p_life="$2"
  _p_mnt="$3"
  _p_fd="$4"
  _p_inj="$5"
  _p_hide="$6"
  _p_cacerts="$7"
  _p_uidhide="$8"
  _p_rm="$9"
  shift 9
  _tok0="$1"
  _tok1="$2"
  _exe_ino="$3"
  _exe_dev="$4"

  set -- "lifecycle=$_p_life" "mnt_guard=$_p_mnt" "fd_hide=$_p_fd" "inject=$_p_inj" "hide_module=$_p_hide" "hide_cacerts=$_p_cacerts" "uid_hide=$_p_uidhide"
  if [ -n "$_p_rm" ]; then
    set -- "$@" "$_p_rm"
  fi
  if [ -n "$_tok0" ] && [ -n "$_tok1" ]; then
    set -- "$@" "ctl_tok0=0x$_tok0" "ctl_tok1=0x$_tok1"
  fi
  if [ -n "$_exe_ino" ] && [ -n "$_exe_dev" ]; then
    set -- "$@" "ctl_ino=$_exe_ino" "ctl_dev=0x$_exe_dev"
  fi

  insmod "$_ko_path" "$@" \
    || log -p e -t ReZygisk "insmod failed for $_ko_path" 2>/dev/null || true
}

TOK0=""
TOK1=""
EXE_INO=""
EXE_DEV=""

if [[ "$CPU_ABIS" == *"arm64-v8a"* ]]; then
  KREL=$(uname -r)
  KMI=$(echo "$KREL" | sed -nE 's/^([0-9]+\.[0-9]+)\.[0-9]+-(android[0-9]+-[0-9]+).*/\1-\2/p')
  KO_PATH="$MODDIR/kernel/arm64/$KMI/rezygisk_kernel.ko"
  if [ -n "$KMI" ] && [ -f "$KO_PATH" ]; then
    if ! ./bin/zygisk-ptrace64 kernel-ping >/dev/null 2>&1 && ! grep -q '^rezygisk_kernel ' /proc/modules 2>/dev/null; then
      P_LIFE=$(read_kconf_bool lifecycle 1)
      P_MNT=$(read_kconf_bool mnt_guard 1)
      P_FD=$(read_kconf_bool fd_hide 1)
      P_INJ=$(read_kconf_bool inject 1)
      P_HIDE=$(read_kconf_bool hide_module 1)
      P_CACERTS=$(read_kconf_bool hide_cacerts 0)
      P_UIDHIDE=$(read_kconf_bool uid_hide 0)
      P_RM=""
      if [ -n "$KSU" ] || [ -x "/data/adb/ksu/bin/ksud" ]; then
        P_RM="root_manager=KSU"
      elif [ -n "$APATCH" ] || [ -x "/data/adb/ap/bin/apd" ] || [ -x "/data/adb/apd" ]; then
        P_RM="root_manager=APatch"
      elif command -v magisk >/dev/null 2>&1; then
        P_RM="root_manager=magisk"
      fi

      TOK0=$(gen_nonzero_hex64 || true)
      TOK1=$(gen_nonzero_hex64 || true)
      EXE_META=$(stat -L -c '%i %D' ./bin/zygisk-ptrace64 2>/dev/null || true)
      if [ -n "$EXE_META" ]; then
        _ino=${EXE_META%% *}
        _dev=${EXE_META#* }
        if [ -n "$_ino" ] && [ -n "$_dev" ] && [ "$_ino" != "$_dev" ]; then
          EXE_INO="$_ino"
          EXE_DEV="$_dev"
        fi
        unset _ino _dev
      fi

      load_kernel_module "$KO_PATH" "$P_LIFE" "$P_MNT" "$P_FD" "$P_INJ" "$P_HIDE" "$P_CACERTS" "$P_UIDHIDE" "$P_RM" "$TOK0" "$TOK1" "$EXE_INO" "$EXE_DEV"
    fi
  fi
fi

if [[ "$CPU_ABIS" == *"arm64-v8a"* || "$CPU_ABIS" == *"x86_64"* ]]; then
  if [ -n "$TOK0" ] && [ -n "$TOK1" ]; then
    printf '%s %s\n' "$TOK0" "$TOK1" | ./bin/zygisk-ptrace64 monitor --token-fd 0 &
  else
    ./bin/zygisk-ptrace64 monitor &
  fi
else
  # INFO: Device is 32-bit only

  ./bin/zygisk-ptrace32 monitor &
fi
unset TOK0 TOK1 EXE_INO EXE_DEV EXE_META

exit 0
