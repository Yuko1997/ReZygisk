#!/system/bin/sh

set -e

DEBUG=@DEBUG@

MODDIR=${0%/*}

if [ "$ZYGISK_ENABLED" ]; then
  sed -i "s|^description=|description=[❌ Disable Magisk's built-in Zygisk] |" "$MODDIR/module.prop"

  exit 0
fi

cd "$MODDIR"

if [ "$(which magisk)" ]; then
  for file in ../*; do
    if [ -d "$file" ] && [ -d "$file/zygisk" ] && ! [ -f "$file/disable" ]; then
      if [ -f "$file/service.sh" ]; then
        cd "$file"
        log -p i -t "zygisk-sh" "Manually trigger service.sh for $file"

        # INFO: Don't propagate errexit
        set +e

        sh "$(realpath ./service.sh)" &

        # INFO: Re-enable errexit
        set -e

        cd "$MODDIR"
      fi
    fi
  done
fi

# INFO: uid_hide_sync.sh itself waits for boot completion and user unlock, since app data
#         under /data/user/0 stays unreadable until the credential-encrypted storage is up.
if [ -x "$MODDIR/uid_hide_sync.sh" ]; then
  sh "$MODDIR/uid_hide_sync.sh" >/dev/null 2>&1 &
fi

exit 0
