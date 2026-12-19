#!/system/bin/sh
# Sync hidden app UID rules into ReZygisk kernel uid_hide subsystem.

MODDIR=${0%/*}
CONF="$MODDIR/kernel-modules.conf"
RULES_CONF="$MODDIR/uid_hide_rules.conf"
RULES_CACHE="$MODDIR/uid_hide_rules.cache"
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

kernel_cmd() {
  "$PTRACE" kernel-cmd 4 "$1" >/dev/null 2>&1
}

ENABLED=$(read_kconf uid_hide 0)
if [ "$ENABLED" != "1" ]; then
  kernel_cmd enable=0 || true
  exit 0
fi

kernel_cmd enable=1 || exit 0

PM_MAP=""

build_pm_map() {
  i=0
  while [ "$i" -lt 30 ]; do
    PM_MAP=$(pm list packages -U 2>/dev/null)
    [ -n "$PM_MAP" ] && return 0
    i=$((i + 1))
    sleep 1
  done
  return 1
}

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

# INFO: Rules resolved from the HMA config are cached, since that config sits on the
#         credential-encrypted storage and a device that boots without being unlocked never
#         exposes it. Explicit rules stay package based so a reinstall never leaves a stale UID.
CONF_RULES=""
CACHED=""

stage_conf_pair() {
  [ -n "$1" ] && [ -n "$2" ] || return 0
  CONF_RULES="$CONF_RULES$1 $2
"
}

stage_cached_pair() {
  [ -n "$1" ] && [ -n "$2" ] || return 0
  CACHED="$CACHED$1 $2
"
}

stage_rules_conf() {
  [ -f "$RULES_CONF" ] || return 0
  while IFS= read -r line; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    set -- $line
    [ -n "$1" ] && [ -n "$2" ] || continue
    stage_conf_pair "$(pkg_to_uid "$1")" "$(pkg_to_uid "$2")"
  done < "$RULES_CONF"
}

stage_cached() {
  [ -f "$RULES_CACHE" ] || return 0
  while IFS= read -r line; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    stage_cached_pair $line
  done < "$RULES_CACHE"
}

emit_rule_group() {
  [ -n "$1" ] && [ -n "$2" ] || return 0
  case "$2" in
    *,*) kernel_cmd "add_multi $1 $2" ;;
    *) kernel_cmd "add $1 $2" ;;
  esac
}

flush_rules() {
  cur_c=""
  cur_ts=""
  while read -r c t; do
    [ -n "$c" ] && [ -n "$t" ] || continue
    if [ "$c" = "$cur_c" ]; then
      cur_ts="$cur_ts,$t"
    else
      emit_rule_group "$cur_c" "$cur_ts"
      cur_c="$c"
      cur_ts="$t"
    fi
  done <<EOF
$CONF_RULES$CACHED
EOF
  emit_rule_group "$cur_c" "$cur_ts"
}

DEFAULT_TARGETS="org.frknkrc44.hma_oss com.tsng.hidemyapplist com.tsng.pzyhrx.hma org.lsposed.manager me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra com.resukisu.resukisu com.topjohnwu.magisk io.github.vvb2060.magisk me.bmax.apatch moe.shizuku.privileged.api com.luckyzyx.luckytool li.songe.gkd me.garfieldhan.holmes com.kowx712.supermanager"

find_hma_conf() {
  for cand in \
    /data/user/0/org.frknkrc44.hma_oss/files/config.json \
    /data/user/0/com.tsng.hidemyapplist/files/config.json \
    /data/user/0/com.tsng.pzyhrx.hma/files/config.json; do
    if [ -r "$cand" ] && [ -s "$cand" ]; then
      HMA_CONF="$cand"
      return 0
    fi
  done
  return 1
}

# Stage HMA-OSS scope callers against common hidden target packages plus any extraAppList
# entries inside HMA config.json.
stage_hma() {
  HMA_CONF=""
  find_hma_conf || return 1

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
  [ -n "$TARGET_UIDS" ] || return 0

  # Extract scope package names from HMA config.json (flat string match).
  CALLERS=$(sed -n 's/.*"scope":[[:space:]]*{\(.*\)}.*/\1/p' "$HMA_CONF" | tr ',' '\n' | sed -nE 's/^[[:space:]]*"([A-Za-z0-9_.]+)"[[:space:]]*:[[:space:]]*\{.*/\1/p')
  for cp in $CALLERS; do
    cu=$(pkg_to_uid "$cp")
    if [ -n "$cu" ] && [ "$cu" -ge 10000 ] 2>/dev/null; then
      for tu in $(echo "$TARGET_UIDS" | tr ',' ' '); do
        stage_cached_pair "$cu" "$tu"
      done
    fi
  done
  return 0
}

write_cache() {
  printf '%s' "$CACHED" > "$RULES_CACHE.tmp" || return 1
  chmod 0644 "$RULES_CACHE.tmp" 2>/dev/null
  mv -f "$RULES_CACHE.tmp" "$RULES_CACHE"
}

build_pm_map || exit 0

# INFO: Boot pass. pm answers before unlock, so every rule that does not need the HMA config is
#         applied here; the cached ones keep the device hidden on a reboot that never unlocks.
stage_rules_conf
stage_cached
if [ -n "$CONF_RULES$CACHED" ]; then
  kernel_cmd clear || exit 0
  flush_rules
  kernel_cmd commit
fi

# INFO: Refresh pass. The HMA config becomes readable only after the user unlocks, so resolve it
#         again and swap the rule set in one go; the previous set stays active while resolving.
waited=0
while ! find_hma_conf; do
  [ "$waited" -ge 150 ] && exit 0
  sleep 2
  waited=$((waited + 1))
done

CONF_RULES=""
stage_rules_conf
CACHED=""
if ! stage_hma; then
  exit 0
fi
if [ -n "$CONF_RULES$CACHED" ]; then
  kernel_cmd clear || exit 0
  flush_rules
  kernel_cmd commit
fi
if [ -n "$CACHED" ]; then
  write_cache
fi
