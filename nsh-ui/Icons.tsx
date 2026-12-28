import { Canvas, colorScheme, Path2D, View } from 'nsh'

// One stroke grid for all hosts. The bridge only supplies display labels and
// opaque handles, so an unknown label gets a neutral glyph, never a new action.
const paths = {
  home: 'M3 10L12 3L21 10V19Q21 21 19 21H15V14H9V21H5Q3 21 3 19Z',
  globe: 'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12ZM2 12H22M12 2C6 8 6 16 12 22C18 16 18 8 12 2Z',
  layers: 'M2 7L12 2L22 7L12 12ZM2 12L12 17L22 12M2 17L12 22L22 17',
  pulse: 'M2 12H7L10 3L14 21L17 12H22',
  settings: 'M4 6H8M14 6H20M4 18H12M18 18H20M14 6A3 3 0 1 1 8 6A3 3 0 1 1 14 6ZM18 18A3 3 0 1 1 12 18A3 3 0 1 1 18 18Z',
  route: 'M8 6A2.5 2.5 0 1 1 3 6A2.5 2.5 0 1 1 8 6ZM8 6H17A3 3 0 0 1 17 12H7A3 3 0 1 0 7 18H16M21 18A2.5 2.5 0 1 1 16 18A2.5 2.5 0 1 1 21 18Z',
  chart: 'M4 20V13M10 20V4M16 20V9M22 20V6',
  signal: 'M3 20V17M9 20V13M15 20V9M21 20V4',
  file: 'M5 4Q5 2 7 2H14L20 8V20Q20 22 18 22H7Q5 22 5 20ZM14 2V8H20M9 12H15M9 16H13',
  device: 'M5 4H19Q21 4 21 6V15Q21 17 19 17H5Q3 17 3 15V6Q3 4 5 4ZM12 17V21M8 21H16',
  shield: 'M12 2L20 5V11Q20 18 12 22Q4 18 4 11V5ZM8 12L11 15L16 9',
  info: 'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12ZM12 11V16M12 7.5V8',
  more: 'M5 12H5.1M12 12H12.1M19 12H19.1',
  alert: 'M12 2L22 20H2ZM12 9V13M12 16V16.2',
  up: 'M12 21V3M5 10L12 3L19 10',
  down: 'M12 3V21M5 14L12 21L19 14',
  power: 'M12 2V12M6 5A9 9 0 1 0 18 5',
  refresh: 'M21 4V10H15M3 20V14H9M21 10A9 9 0 0 0 4 8M3 14A9 9 0 0 0 20 16',
  plus: 'M12 4V20M4 12H20',
  search: 'M18 10.5A7.5 7.5 0 1 1 3 10.5A7.5 7.5 0 1 1 18 10.5ZM16 16L22 22',
  sort: 'M3 5H14M3 11H11M3 17H8M18 5V20M14 16L18 20L22 16',
  right: 'M9 5L16 12L9 19',
  back: 'M19 12H4M11 5L4 12L11 19',
  check: 'M4 12L10 18L20 6',
  clear: 'M6 6L18 18M6 18L18 6',
}

export type Glyph = keyof typeof paths

export function glyph(label: string, fallback: Glyph): Glyph {
  if (/^(总览|概览|overview|home)$/i.test(label)) return 'home'
  if (/^(启动|停止|断开|start|stop|connect$|disconnect)/i.test(label)) return 'power'
  if (/^(新增|新建|添加|创建|add|new)/i.test(label)) return 'plus'
  if (/使用原生|格式|应用信息|about/i.test(label)) return 'info'
  if (/同步|刷新|更新|sync|refresh/i.test(label)) return 'refresh'
  if (/下载|download/i.test(label)) return 'down'
  if (/上传|upload/i.test(label)) return 'up'
  if (/异常|告警|alert/i.test(label)) return 'alert'
  if (/流量|统计|traffic|usage/i.test(label)) return 'chart'
  if (/诊断|测速|检测|工具|健康|连接|tools|diagnos|connections/i.test(label)) return 'pulse'
  if (/分组|订阅|来源|subscriptions|sources|feeds|groups/i.test(label)) return 'layers'
  if (/默认|路由|分流|规则|route|routing|rules/i.test(label)) return 'route'
  if (/代理|节点|域名|proxy|proxies|nodes|dns/i.test(label)) return 'globe'
  if (/安全|权限|加密|vpn|security/i.test(label)) return 'shield'
  if (/设置|模式|偏好|settings|preferences/i.test(label)) return 'settings'
  if (/配置|日志|profile|config|logs/i.test(label)) return 'file'
  if (/设备|中心|主机|devices|hosts/i.test(label)) return 'device'
  if (/更多|more/i.test(label)) return 'more'
  return fallback
}

export const ink = (light: string, dark: string) => colorScheme() === 'dark' ? dark : light
export const accent = () => ink('#007865', '#58E0BE')
export const muted = () => ink('#718195', '#9AAFC1')

export function Icon(props: { name: Glyph; size?: number; color?: string }) {
  return (
    <Canvas style={{ width: props.size ?? 20, height: props.size ?? 20, pointerEvents: 'none' }}
      draw={(c, { width }) => {
        c.scale(width / 24, width / 24)
        c.strokeStyle = props.color ?? muted()
        c.lineWidth = props.name === 'more' ? 3.5 : props.name === 'signal' ? 3 : 1.9
        c.lineCap = 'round'
        c.lineJoin = 'round'
        c.stroke(new Path2D(paths[props.name]))
      }} />
  )
}

export function Tile(props: { name: Glyph; disabled?: boolean }) {
  const blue = () => ['layers', 'file', 'device', 'down', 'shield'].includes(props.name)
  const violet = () => ['chart', 'pulse', 'signal'].includes(props.name)
  return (
    <View class="w-9 h-9 rounded-xl items-center justify-center" style={{
      backgroundColor: props.disabled ? ink('#F2F5F8', '#263342')
        : props.name === 'alert' ? ink('#FFEFEE', '#442832')
        : blue() ? ink('#E8F2FF', '#183653')
        : violet() ? ink('#F0EDFF', '#322E51') : ink('#E1F7F1', '#143B3B'),
    }}>
      <Icon name={props.name} color={props.disabled ? muted()
        : props.name === 'alert' ? ink('#BE3445', '#FFA7A2')
        : blue() ? ink('#286CC5', '#7CBDFE')
        : violet() ? ink('#6D56C6', '#B8A7FF') : accent()} />
    </View>
  )
}
