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
      if [ -n "$P_RM" ]; then
        insmod "$KO_PATH" "lifecycle=$P_LIFE" "mnt_guard=$P_MNT" "fd_hide=$P_FD" "inject=$P_INJ" "hide_module=$P_HIDE" "hide_cacerts=$P_CACERTS" "uid_hide=$P_UIDHIDE" "$P_RM" \
          || log -p e -t ReZygisk "insmod failed for $KO_PATH" 2>/dev/null || true
      else
        insmod "$KO_PATH" "lifecycle=$P_LIFE" "mnt_guard=$P_MNT" "fd_hide=$P_FD" "inject=$P_INJ" "hide_module=$P_HIDE" "hide_cacerts=$P_CACERTS" "uid_hide=$P_UIDHIDE" \
          || log -p e -t ReZygisk "insmod failed for $KO_PATH" 2>/dev/null || true
      fi
    fi
  fi
fi

if [[ "$CPU_ABIS" == *"arm64-v8a"* || "$CPU_ABIS" == *"x86_64"* ]]; then
  ./bin/zygisk-ptrace64 monitor &
else
  # INFO: Device is 32-bit only

  ./bin/zygisk-ptrace32 monitor &
fi

exit 0
