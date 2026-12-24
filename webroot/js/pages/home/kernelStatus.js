const modules = [
  ['lifecycle', 1 << 0],
  ['mnt_guard', 1 << 1],
  ['fd_hide', 1 << 2],
  ['inject', 1 << 3],
  ['uid_hide', 1 << 4]
]

function moduleState(section, available) {
  if (!section) return available ? 'unknown' : 'unavailable'
  if (section.state === 'error') return 'error'
  if (section.state === 'disabled' || section.enabled === '0') return 'disabled'
  if (section.state === 'loaded' && section.enabled === '1') return 'enabled'
  return 'unknown'
}

export function parseKernelStatus({ errno, stdout }) {
  if (errno === 1 && /^kernel: unavailable$/m.test(stdout)) return { state: 'unavailable' }
  const caps = /^caps=(0x[\da-f]{1,8})$/im.exec(stdout)
  if (errno !== 0 || !caps) return { state: 'unknown' }

  const mask = Number(caps[1])
  const sections = new Map()
  let current
  for (const line of stdout.split(/\r?\n/)) {
    const header = /^\[(.+)\]$/.exec(line)
    if (header) {
      current = {}
      sections.set(header[1], current)
      continue
    }
    const field = /^(state|enabled)=(.*)$/.exec(line)
    if (current && field) current[field[1]] = field[2]
  }

  return {
    state: 'active',
    modules: modules.map(([name, bit]) => [name, moduleState(sections.get(name), mask & bit)])
  }
}
