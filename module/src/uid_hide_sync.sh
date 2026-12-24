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

wait_boot_completed() {
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
    sleep 2
  done
}

build_pm_map() {
  i=0
  while :; do
    PM_MAP=$(pm list packages -U 2>/dev/null)
    [ -n "$PM_MAP" ] && return 0
    i=$((i + 1))
    if [ "$i" -lt 30 ]; then
      sleep 1
    else
      sleep 5
    fi
  done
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
  flush_err=0
  while read -r c t; do
    [ -n "$c" ] && [ -n "$t" ] || continue
    if [ "$c" = "$cur_c" ]; then
      cur_ts="$cur_ts,$t"
    else
      if [ -n "$cur_c" ] && ! emit_rule_group "$cur_c" "$cur_ts"; then
        flush_err=1
      fi
      cur_c="$c"
      cur_ts="$t"
    fi
  done <<EOF
$CONF_RULES$CACHED
EOF
  if [ -n "$cur_c" ] && ! emit_rule_group "$cur_c" "$cur_ts"; then
    flush_err=1
  fi
  return $flush_err
}

apply_staged_rules() {
  if ! kernel_cmd clear; then
    log -p w -t ReZygisk "uid_hide_sync: kernel clear failed" 2>/dev/null || true
    return 1
  fi
  sync_ok=1
  if [ -n "$CONF_RULES$CACHED" ]; then
    if ! flush_rules; then
      log -p w -t ReZygisk "uid_hide_sync: one or more uid_hide rules failed to stage" 2>/dev/null || true
      sync_ok=0
    fi
  fi
  if ! kernel_cmd commit; then
    log -p e -t ReZygisk "uid_hide_sync: kernel commit failed" 2>/dev/null || true
    return 1
  fi
  [ "$sync_ok" = "1" ]
}

find_hma_conf() {
  for cand in \
    /data/misc/hide_my_applist_*/config.json \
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

# Stage HMA-OSS scope callers with wildcard target 0 (hide all other app UIDs; kernel
# always excludes caller == target so self-visibility checks stay intact).
stage_hma() {
  HMA_CONF=""
  find_hma_conf || return 1

  SEEN_CALLERS=""
  # Extract top-level keys inside the top-level JSON "scope": { ... } object.
  # Uses a full JSON string/brace lexer so string values containing "scope":{...}
  # are never mistaken for the real scope object, and supports hyphenated package names.
  CALLERS=$(awk '
    BEGIN { buf = "" }
    { buf = buf " " $0 }
    END {
      len = length(buf)
      i = 1
      in_str = 0
      esc = 0
      depth = 0
      in_scope = 0
      scope_depth = 0
      str_buf = ""
      while (i <= len) {
        c = substr(buf, i, 1)
        if (in_str) {
          if (esc) {
            esc = 0
          } else if (c == "\\") {
            esc = 1
          } else if (c == "\"") {
            in_str = 0
            # Look ahead past whitespace to see if this string is an object key (followed by ":")
            j = i + 1
            while (j <= len && substr(buf, j, 1) ~ /[ \t\r\n]/) j++
            if (j <= len && substr(buf, j, 1) == ":") {
              k = j + 1
              while (k <= len && substr(buf, k, 1) ~ /[ \t\r\n]/) k++
              if (!in_scope && depth == 1 && str_buf == "scope" && k <= len && substr(buf, k, 1) == "{") {
                in_scope = 1
                depth++
                scope_depth = depth
                i = k + 1
                str_buf = ""
                continue
              } else if (in_scope && depth == scope_depth && k <= len && substr(buf, k, 1) == "{") {
                if (str_buf ~ /^[A-Za-z0-9_.-]+$/) {
                  print str_buf
                }
              }
            }
            str_buf = ""
          } else {
            if ((!in_scope && depth == 1) || (in_scope && depth == scope_depth)) {
              str_buf = str_buf c
            }
          }
        } else {
          if (c == "\"") {
            in_str = 1
            str_buf = ""
          } else if (c == "{") {
            depth++
          } else if (c == "}") {
            depth--
            if (in_scope && depth < scope_depth) {
              exit
            }
          }
        }
        i++
      }
    }
  ' "$HMA_CONF")
  for cp in $CALLERS; do
    cu=$(pkg_to_uid "$cp")
    if [ -n "$cu" ] && [ "$cu" -ge 10000 ] 2>/dev/null; then
      case ",$SEEN_CALLERS," in
        *",$cu,"*) ;;
        *)
          SEEN_CALLERS="${SEEN_CALLERS:+$SEEN_CALLERS,}$cu"
          stage_cached_pair "$cu" "0"
          ;;
      esac
    fi
  done
  return 0
}

write_cache() {
  printf '%s' "$CACHED" > "$RULES_CACHE.tmp" || return 1
  chmod 0644 "$RULES_CACHE.tmp" 2>/dev/null
  mv -f "$RULES_CACHE.tmp" "$RULES_CACHE"
}

is_ce_unlocked() {
  for d in \
    /data/user/0/org.frknkrc44.hma_oss \
    /data/user/0/com.tsng.hidemyapplist \
    /data/user/0/com.tsng.pzyhrx.hma \
    /data/user/0/com.android.settings; do
    if [ -d "$d" ] && [ -r "$d" ]; then
      return 0
    fi
  done
  return 1
}

wait_boot_completed
build_pm_map

# INFO: Boot pass. pm answers once the system service is up, so every rule that does not need
#         the HMA config is applied here; cached rules keep the device hidden before unlock.
stage_rules_conf
stage_cached
if [ -n "$CONF_RULES$CACHED" ]; then
  apply_staged_rules || true
fi

# INFO: Refresh pass. The HMA config becomes readable only after the user unlocks, so resolve it
#         again and swap the rule set in one go; if CE storage is unlocked and no config exists,
#         clear stale cached HMA rules and remove the cache file.
waited=0
hma_present=1
while ! find_hma_conf; do
  if [ "$waited" -ge 150 ] && is_ce_unlocked; then
    hma_present=0
    break
  fi
  if [ "$waited" -lt 150 ]; then
    sleep 2
    waited=$((waited + 1))
  else
    sleep 5
  fi
done

CONF_RULES=""
stage_rules_conf
CACHED=""
if [ "$hma_present" = "1" ]; then
  if ! stage_hma; then
    CACHED=""
  fi
fi

if apply_staged_rules; then
  if [ -n "$CACHED" ]; then
    write_cache
  else
    rm -f "$RULES_CACHE" "$RULES_CACHE.tmp"
  fi
fi
