import { loadPage } from '../pageLoader.js'
import utils from '../utils.js'
import { exec, fullScreen } from '../../kernelsu.js'

const KERNEL_CONF_PATH = '/data/adb/modules/rezygisk/kernel-modules.conf'
const PTRACE_BIN_64 = '/data/adb/modules/rezygisk/bin/zygisk-ptrace64'
const PTRACE_BIN_32 = '/data/adb/modules/rezygisk/bin/zygisk-ptrace32'
const PTRACE_RUN = `if [ -x '${PTRACE_BIN_64}' ]; then PBIN='${PTRACE_BIN_64}'; else PBIN='${PTRACE_BIN_32}'; fi`

function _writeState(ConfigState) {
  return localStorage.setItem('/ReZygisk/webui_config', JSON.stringify(ConfigState))
}

export async function loadOnce() {

}

export async function loadOnceView() {

}

export async function onceViewAfterUpdate() {

}

export async function load() {
  let ConfigState = {
    disableFullscreen: false,
    enableSystemFont: false
  }

  let webui_config = localStorage.getItem('/ReZygisk/webui_config')

  if (!webui_config) {
    localStorage.setItem('/ReZygisk/webui_config', JSON.stringify(ConfigState))
  } else {
    ConfigState = JSON.parse(webui_config)
  }

  utils.addListener(document.getElementById('lang_page_toggle'), 'click', () => {
    loadPage('mini_settings_language')
  })

  utils.addListener(document.getElementById('theme_page_toggle'), 'click', () => {
    loadPage('mini_settings_theme')
  })

  const rz_webui_fullscreen_switch = document.getElementById('rz_webui_fullscreen_switch')
  /* INFO: The saved setting decides, in both directions */
  rz_webui_fullscreen_switch.checked = !!ConfigState.disableFullscreen

  utils.addListener(rz_webui_fullscreen_switch, 'click', () => {
    /* INFO: This is swapped, as it meant to disable the fullscreen */
    ConfigState.disableFullscreen = !ConfigState.disableFullscreen
    _writeState(ConfigState)

    fullScreen(!ConfigState.disableFullscreen)
  })

  const rz_webui_font_switch = document.getElementById('rz_webui_font_switch')
  rz_webui_font_switch.checked = !!ConfigState.enableSystemFont

  utils.addListener(rz_webui_font_switch, 'click', () => {
    /* INFO: This is swapped, as it meant to enable the system font */
    ConfigState.enableSystemFont = !ConfigState.enableSystemFont

    if (ConfigState.enableSystemFont) {
      const headTag = document.getElementsByTagName('head')[0]
      const styleTag = document.createElement('style')

      styleTag.id = 'font-tag'
      headTag.appendChild(styleTag)
      styleTag.innerHTML = `
        :root {
          --font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, 'Open Sans', 'Helvetica Neue', sans-serif
        }`
    } else {
      const fontTag = document.getElementById('font-tag')
      if (fontTag) fontTag.remove()
    }

    _writeState(ConfigState)
  })

  const rz_hide_cacerts_switch = document.getElementById('rz_hide_cacerts_switch')
  if (rz_hide_cacerts_switch) {
    try {
      const res = await exec(`grep -E '^hide_cacerts=' '${KERNEL_CONF_PATH}' | head -n 1 | cut -d= -f2 | tr -d ' \\t\\r\\n'`)
      rz_hide_cacerts_switch.checked = res && res.errno === 0 && res.stdout.trim() === '1'
    } catch {
      rz_hide_cacerts_switch.checked = false
    }

    utils.addListener(rz_hide_cacerts_switch, 'click', async () => {
      const enabled = rz_hide_cacerts_switch.checked ? '1' : '0'
      const cmd = `if [ -f '${KERNEL_CONF_PATH}' ]; then if grep -q '^hide_cacerts=' '${KERNEL_CONF_PATH}'; then sed -i 's/^hide_cacerts=.*/hide_cacerts=${enabled}/' '${KERNEL_CONF_PATH}'; else printf '\\nhide_cacerts=${enabled}\\n' >> '${KERNEL_CONF_PATH}'; fi; else printf 'hide_cacerts=${enabled}\\n' > '${KERNEL_CONF_PATH}'; fi; ${PTRACE_RUN}; "$PBIN" kernel-cmd 1 hide_cacerts=${enabled} >/dev/null 2>&1 || true`
      try {
        await exec(cmd)
      } catch {
        /* ignore runtime apply errors on non-root / dev environments */
      }
    })
  }

  const rz_uid_hide_switch = document.getElementById('rz_uid_hide_switch')
  if (rz_uid_hide_switch) {
    try {
      const res = await exec(`grep -E '^uid_hide=' '${KERNEL_CONF_PATH}' | head -n 1 | cut -d= -f2 | tr -d ' \\t\\r\\n'`)
      rz_uid_hide_switch.checked = res && res.errno === 0 && res.stdout.trim() === '1'
    } catch {
      rz_uid_hide_switch.checked = false
    }

    utils.addListener(rz_uid_hide_switch, 'click', async () => {
      const enabled = rz_uid_hide_switch.checked ? '1' : '0'
      const cmd = `if [ -f '${KERNEL_CONF_PATH}' ]; then if grep -q '^uid_hide=' '${KERNEL_CONF_PATH}'; then sed -i 's/^uid_hide=.*/uid_hide=${enabled}/' '${KERNEL_CONF_PATH}'; else printf '\\nuid_hide=${enabled}\\n' >> '${KERNEL_CONF_PATH}'; fi; else printf 'uid_hide=${enabled}\\n' > '${KERNEL_CONF_PATH}'; fi; ${PTRACE_RUN}; "$PBIN" kernel-cmd 4 enable=${enabled} >/dev/null 2>&1 || true; if [ '${enabled}' = '1' ] && [ -f /data/adb/modules/rezygisk/uid_hide_sync.sh ]; then (sh /data/adb/modules/rezygisk/uid_hide_sync.sh </dev/null >/dev/null 2>&1 &); fi`
      try {
        await exec(cmd)
      } catch {
        /* ignore runtime apply errors on non-root / dev environments */
      }
    })
  }
}
