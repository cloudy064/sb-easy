import { Text, View, windowSize } from 'nsh'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import { Globe, Landscape } from './Artwork'
import { accent, glyph, Icon, ink, muted, Tile } from './Icons'
import type { Action, Item, Workspace } from './workspace'

type Dispatch = (id?: string) => void

export function Command(props: { item: Action; send: Dispatch; overArt?: boolean; back?: boolean }) {
  const color = () => props.item.disabled ? muted()
    : props.item.danger ? ink('#BE3445', '#FFA7A2')
    : props.overArt ? '#062F37' : props.item.primary ? '#FFFFFF' : accent()
  const icon = () => props.back ? 'back' : glyph(props.item.label, 'right')
  return (
    <View role="button" accessibilityLabel={props.item.label} disabled={!!props.item.disabled}
      accessibilityState={{ disabled: !!props.item.disabled }}
      onPress={() => props.send(props.item.id)}
      class="flex-row max-w-full min-h-11 gap-2 items-center justify-center rounded-xl active:opacity-70 hover:opacity-90"
      style={{
        paddingHorizontal: props.overArt ? 20 : props.back ? 10 : 14, paddingVertical: 8,
        backgroundColor: props.item.disabled ? ink('#E8EDF2', '#293948')
          : props.item.danger ? ink('#FFEBEA', '#442832')
          : props.overArt ? '#68EAC5' : props.item.primary ? '#007865' : ink('#FFFFFF', '#192938'),
        borderWidth: props.item.disabled || props.item.danger || props.overArt || props.item.primary ? 0 : 1,
        borderColor: ink('#DEE6EE', '#2C4050'),
      }}>
      {icon() !== 'right' && <Icon name={icon()} size={18} color={color()} />}
      <Text style={{ fontFamily, color: color(), flexShrink: 1, fontSize: props.overArt ? 15 : 14 }}
        class="font-semibold text-center">{props.item.label}</Text>
    </View>
  )
}

function Setting(props: { item: Item; last: boolean; send: Dispatch }) {
  const enabled = () => !!props.item.id && !props.item.disabled
  return (
    <View role={!props.item.id ? 'group' : props.item.checked == null ? 'button' : 'switch'}
      accessibilityLabel={props.item.label}
      accessibilityState={{ checked: props.item.checked, disabled: !!props.item.disabled }}
      disabled={!enabled()} onPress={() => props.send(props.item.id)}
      class="flex-row items-center px-4 gap-3 hover:bg-slate-50 active:bg-slate-100 dark:hover:bg-slate-800 dark:active:bg-slate-700">
      {!!props.item.id && <Tile name={props.item.danger ? 'alert' : glyph(props.item.label, 'file')} disabled={props.item.disabled} />}
      <View class="flex-1 flex-row items-center gap-3 py-3 border-[#EDF1F5] dark:border-[#293A49]"
        style={{ minHeight: props.item.id ? 60 : 48, borderBottomWidth: props.last ? 0 : 1 }}>
        <View class="flex-1 gap-1">
          <Text style={{ fontFamily, fontSize: 15, color: props.item.disabled ? muted() : props.item.danger
            ? ink('#BE3445', '#FFA7A2') : ink('#14283D', '#EFF7FF') }} class="font-medium">{props.item.label}</Text>
          {!!props.item.detail && <Text style={{ fontFamily, fontSize: 13 }} class="text-[#637588] dark:text-[#A6BACB]">{props.item.detail}</Text>}
        </View>
        {!!props.item.value && <Text style={{ fontFamily, maxWidth: '45%' }} class="text-right text-sm text-[#52667C] dark:text-[#B4C8D7]">{props.item.value}</Text>}
        {props.item.checked != null ? (
          <View class={props.item.checked ? 'w-11 h-6 p-[3px] items-end rounded-full bg-[#008571]'
            : 'w-11 h-6 p-[3px] rounded-full bg-slate-300 dark:bg-slate-600'}>
            <View class="w-[18px] h-[18px] rounded-full bg-white" />
          </View>
        ) : enabled() && <Icon name="right" size={16} color={ink('#91A2B4', '#7891A6')} />}
      </View>
    </View>
  )
}

function Hero(props: { hero: NonNullable<Workspace['hero']>; home: boolean; send: Dispatch }) {
  const wide = () => windowSize().width >= 780
  const status = () => props.hero.tone === 'good' ? '#55E8B6' : props.hero.tone === 'busy' ? '#FFD276'
    : props.hero.tone === 'bad' ? '#FF8889' : '#9ECCE9'
  return (
    <View class="justify-center overflow-hidden bg-[#0B243D]"
      style={{ minHeight: props.home ? wide() ? 208 : 172 : 0, padding: props.home && wide() ? 32 : 20 }}>
      {props.home ? <Landscape connected={props.hero.tone === 'good'} /> : <Globe />}
      <View class="items-start gap-4" style={{ maxWidth: props.home ? '67%' : '100%' }}>
        <View class="gap-1">
          <View class="flex-row items-center gap-2">
            <View class="w-5 h-5 rounded-full items-center justify-center" style={{ backgroundColor: status() + '30' }}>
              <View class="w-[10px] h-[10px] rounded-full" style={{ backgroundColor: status() }} />
            </View>
            <Text style={{ fontFamily, fontSize: props.home ? wide() ? 32 : props.hero.title.length > 9 ? 20 : 26 : 21, flexShrink: 1 }}
              accessibilityLiveRegion="polite" class="font-semibold text-white">{props.hero.title}</Text>
          </View>
          {!!props.hero.detail && <Text style={{ fontFamily }} class="text-sm text-[#C1D8E9]">{props.hero.detail}</Text>}
        </View>
        {!!props.hero.action && <Command item={props.hero.action!} send={props.send} overArt />}
      </View>
    </View>
  )
}

function MetricValue(props: { value: string; size: number }) {
  // Keep the host's exact units and precision. Fit the column without changing
  // the size of the digits as telemetry comes in.
  const parts = () => /^(\d[\d.,]*)(\s*[KMGT]?i?B(?:\/s)?)$/.exec(props.value)
  return (
    <Text style={{ fontFamily, fontVariant: 'tabular-nums', fontSize: props.size }}
      class="font-semibold text-center text-[#12263C] dark:text-white">{parts()?.[1] ?? props.value}<Text
        style={{ fontFamily, fontSize: Math.round(props.size * 0.72) }} class="font-medium">{parts()?.[2] ?? ''}</Text></Text>
  )
}

function Metrics(props: { stats: NonNullable<Workspace['stats']> }) {
  const columns = () => windowSize().width < 520 && props.stats.length >= 4 ? 2 : Math.min(4, props.stats.length)
  const cell = () => (windowSize().width - (windowSize().width >= 780 ? 280 : 32)) / columns()
  return (
    <View class="flex-row flex-wrap py-4 gap-y-4">
      <Each of={props.stats} key="index">{(stat, i) => (
        <View class="items-center gap-1 border-[#E3EAF0] dark:border-[#314452]"
          style={{ width: `${100 / columns()}%`, borderLeftWidth: i() % columns() ? 1 : 0 }}>
          <View class="flex-row items-center gap-1">
            <Icon name={glyph(stat().label, 'pulse')} size={15}
              color={glyph(stat().label, 'pulse') === 'down' ? accent() : glyph(stat().label, 'pulse') === 'up'
                ? ink('#286CC5', '#7CBDFE') : ink('#7958C9', '#B8A7FF')} />
            <Text style={{ fontFamily, fontSize: cell() < 128 ? 12 : 13, flexShrink: 1 }} class="text-[#5B7084] dark:text-[#AFBFCE]">{stat().label}</Text>
          </View>
          <MetricValue value={stat().value} size={cell() < 108 ? 15 : cell() < 140 ? 17 : 20} />
        </View>
      )}</Each>
    </View>
  )
}

export function Overview(props: { page: Workspace; send: Dispatch; inlineAction: boolean }) {
  return (
    <View class="gap-4">
      {(!!props.page.hero || !!props.page.stats?.length) && (
        <View class="rounded-[22px] overflow-hidden bg-white dark:bg-[#172634]">
          {!!props.page.hero && <Hero hero={props.page.hero!} home={props.page.screen === 'home'} send={props.send} />}
          {!!props.page.stats?.length && <Metrics stats={props.page.stats!} />}
        </View>
      )}
      {!props.inlineAction && !!props.page.actions?.length && (
        <View class="flex-row flex-wrap gap-2">
          <Each of={props.page.actions!}>{item => <Command item={item()} send={props.send} />}</Each>
        </View>
      )}
      {!!props.page.sections?.length && <View class="flex-row flex-wrap gap-4">
        <Each of={props.page.sections ?? []}>{section => (
          <View class="gap-2" style={{ flexGrow: 1, flexBasis: windowSize().width >= 1050 ? '48%' : '100%' }}>
            {!!section().title && <Text style={{ fontFamily }} role="header" class="px-1 text-[15px] font-semibold text-[#33495F] dark:text-[#D0E0EE]">{section().title}</Text>}
            <View class="rounded-[18px] overflow-hidden bg-white dark:bg-[#172634]">
              <Each of={section().items}>{(item, i) => (
                <Setting item={item()} last={i() === section().items.length - 1} send={props.send} />
              )}</Each>
            </View>
          </View>
        )}</Each>
      </View>}
    </View>
  )
}
