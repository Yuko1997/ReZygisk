#!/system/bin/sh
# Sync hidden app UID rules into ReZygisk kernel uid_hide subsystem.

MODDIR=${0%/*}
CONF="$MODDIR/kernel-modules.conf"
RULES_CONF="$MODDIR/uid_hide_rules.conf"
PTRACE="$MODDIR/bin/zygisk-ptrace64"

[ -x "$PTRACE" ] || exit 0

read_kconf() {
  key="$1"
  default_val="$2"
  if [ -f "$CONF" ]; then
    val=$(grep -E "^${key}=" "$CONF" | head -n 1 | cut -d= -f2 | tr -d ' \t\r\n')
    if [ -n "$val" ]; then
      echo "$val"
      return
    fi
  fi
  echo "$default_val"
}

ENABLED=$(read_kconf uid_hide 0)
if [ "$ENABLED" != "1" ]; then
  "$PTRACE" kernel-cmd 4 enable=0 >/dev/null 2>&1 || true
  exit 0
fi

"$PTRACE" kernel-cmd 4 enable=1 >/dev/null 2>&1 || exit 0
"$PTRACE" kernel-cmd 4 clear >/dev/null 2>&1 || exit 0

# Build package -> uid map once (wait briefly after boot until pm is ready).
PM_MAP=""
i=0
while [ "$i" -lt 30 ]; do
  PM_MAP=$(pm list packages -U 2>/dev/null)
  if [ -n "$PM_MAP" ]; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
[ -n "$PM_MAP" ] || exit 0

pkg_to_uid() {
  p="$1"
  case "$p" in
    '*'|0) echo "0"; return ;;
    *[!0-9]*)
      echo "$PM_MAP" | awk -v pkg="package:${p}" '$1 == pkg { sub("uid:", "", $2); print $2; exit }'
      ;;
    *) echo "$p" ;;
  esac
}

# 1. Explicit rules file: "<caller_uid|pkg|*> <target_uid|pkg>" per line.
if [ -f "$RULES_CONF" ]; then
  while IFS= read -r line; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    set -- $line
    [ -n "$1" ] && [ -n "$2" ] || continue
    cuid=$(pkg_to_uid "$1")
    tuid=$(pkg_to_uid "$2")
    if [ -n "$cuid" ] && [ -n "$tuid" ]; then
      "$PTRACE" kernel-cmd 4 "add $cuid $tuid" >/dev/null 2>&1 || true
    fi
  done < "$RULES_CONF"
fi

# 2. Auto-sync HMA-OSS scope callers against common hidden target packages
#    plus any extraAppList entries inside HMA config.json.
HMA_CONF=""
for cand in \
  /data/user/0/org.frknkrc44.hma_oss/files/config.json \
  /data/user/0/com.tsng.hidemyapplist/files/config.json \
  /data/user/0/com.tsng.pzyhrx.hma/files/config.json; do
  if [ -r "$cand" ]; then
    HMA_CONF="$cand"
    break
  fi
done

if [ -n "$HMA_CONF" ]; then
  DEFAULT_TARGETS="org.frknkrc44.hma_oss com.tsng.hidemyapplist com.tsng.pzyhrx.hma org.lsposed.manager me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra com.resukisu.resukisu com.topjohnwu.magisk io.github.vvb2060.magisk me.bmax.apatch moe.shizuku.privileged.api com.luckyzyx.luckytool li.songe.gkd me.garfieldhan.holmes com.kowx712.supermanager"

  TARGET_UIDS=""
  for tp in $DEFAULT_TARGETS; do
    tu=$(pkg_to_uid "$tp")
    if [ -n "$tu" ] && [ "$tu" -ge 10000 ] 2>/dev/null; then
      case ",$TARGET_UIDS," in
        *",$tu,"*) ;;
        *) TARGET_UIDS="${TARGET_UIDS:+$TARGET_UIDS,}$tu" ;;
      esac
    fi
  done

  if [ -n "$TARGET_UIDS" ]; then
    # Extract scope package names from HMA config.json (flat string match).
    CALLERS=$(sed -n 's/.*"scope":[[:space:]]*{\(.*\)}.*/\1/p' "$HMA_CONF" | tr ',' '\n' | sed -nE 's/^[[:space:]]*"([A-Za-z0-9_.]+)"[[:space:]]*:[[:space:]]*\{.*/\1/p')
    for cp in $CALLERS; do
      cu=$(pkg_to_uid "$cp")
      if [ -n "$cu" ] && [ "$cu" -ge 10000 ] 2>/dev/null; then
        "$PTRACE" kernel-cmd 4 "add_multi $cu $TARGET_UIDS" >/dev/null 2>&1 || true
      fi
    done
  fi
fi

"$PTRACE" kernel-cmd 4 commit >/dev/null 2>&1 || true
exit 0
