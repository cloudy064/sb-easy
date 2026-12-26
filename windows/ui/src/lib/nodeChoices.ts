export interface RoutingNode { tag: string; type: string; label?: string; source?: string }

export interface Choice {
  key: string
  tag: string
  label?: string
  type: string
  source?: string
  mode: 'node' | 'server' | 'default'
}

interface Options {
  server: string
  defaultExit?: string
  allowDefault: boolean
  allowServer?: boolean
  editable: boolean
  nodes: RoutingNode[]
}

// Both pickers expose exactly the same routes and editable modes.
export function nodeChoices(options: Options): Choice[] {
  const choices: Choice[] = []
  if (options.allowServer !== false)
    choices.push({ key: 'server', tag: '跟随服务器', type: options.server || '由服务器决定', mode: 'server' })
  if (!options.editable) return choices
  if (options.allowDefault)
    choices.push({ key: 'default', tag: '跟随默认代理', type: options.defaultExit || '与默认代理保持一致', mode: 'default' })
  for (const node of options.nodes)
    choices.push({ key: 'node:' + node.tag, tag: node.tag, label: node.label,
      type: node.type.toUpperCase(), source: node.source, mode: 'node' })
  return choices
}

export function choiceKey(mode: Choice['mode'] | 'automatic', tag?: string) {
  return mode === 'node' ? 'node:' + tag : mode
}
