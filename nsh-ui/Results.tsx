import { computed, Scroll, signal, Text, View, windowSize } from 'nsh'
import { Input } from 'nsh/base'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import { indexRows, matches, type Snapshot } from './directory'
import { accent, Icon, ink, muted } from './Icons'

export function createResults(data: () => Snapshot, onFilter?: () => void) {
  const query = signal('')
  const group = signal('')
  const sort = signal(false)
  const index = computed(() => indexRows(data().rows))
  const shown = computed(() => matches(index(), query(), group(), sort()))
  function reconcile(reset = false) {
    if (reset) {
      query.set('')
      sort.set(false)
    }
    if (reset || (group() && !index().groups.includes(group()))) group.set('')
  }
  return { data, query, group, sort, index, shown, reconcile, onFilter }
}

type Results = ReturnType<typeof createResults>

export function Filters(props: { results: Results }) {
  const { data, query, group, sort, index, shown, onFilter } = props.results
  const en = () => data().locale === 'en'
  const narrow = () => windowSize().width < 370
  return (
    <View class="gap-2">
      <View class="flex-row gap-2 items-center">
        <View class="flex-1 flex-row items-center pl-3 gap-2 rounded-[14px] bg-white dark:bg-[#172634] border border-[#DDE6ED] dark:border-[#2A4051] focus-within:border-[#009782]">
          <Icon name="search" size={17} />
          <Input style={{ fontFamily, fontSize: 14 }} testID="search" autoCapitalize="none" value={query()}
            placeholder={en() ? 'Search' : narrow() || index().hasLatency ? '搜索' : '搜索名称或分组'}
            accessibilityLabel={en() ? 'Search' : '搜索'}
            class="flex-1 h-11 text-[#14283D] dark:text-white placeholder:text-slate-500 dark:placeholder:text-slate-400"
            onChange={({ value }) => { query.set(value); onFilter?.() }} />
          {!!query() && (
            <View role="button" accessibilityLabel={en() ? 'Clear search' : '清空搜索'}
              class="h-11 w-11 justify-center items-center" onPress={() => { query.set(''); onFilter?.() }}>
              <Icon name="clear" size={17} />
            </View>
          )}
        </View>
        {index().hasLatency && (
          <View role="button" accessibilityState={{ pressed: sort() }} onPress={() => { sort.set(!sort()); onFilter?.() }}
            class="flex-row items-center gap-1 h-11 rounded-xl px-2 active:opacity-60">
            <Icon name="sort" size={17} color={accent()} />
            <Text style={{ fontFamily, color: accent() }} class="text-[13px] font-semibold">
              {sort() ? (en() ? 'Default order' : '默认顺序') : (en() ? 'Fastest' : '低延迟优先')}
            </Text>
          </View>
        )}
      </View>
      <View class="flex-row gap-3 items-center">
        {index().groups.length > 1 && (
          <Scroll horizontal scrollbar={false} style={{ flex: 1, height: 44 }} keyboardShouldPersistTaps="handled">
            <View class="flex-row items-center gap-2">
              <Each of={index().groups}>{label => (
                <View role="button" accessibilityState={{ selected: label() === group() }} class="h-11 justify-center active:opacity-70"
                  onPress={() => { group.set(label()); onFilter?.() }}>
                  <View class={label() === group() ? 'justify-center h-8 rounded-full px-4 bg-[#007865] dark:bg-[#52DFC1]'
                    : 'justify-center h-8 rounded-full px-4 bg-[#E5EBF1] dark:bg-[#213545]'}>
                    <Text style={{ fontFamily, numberOfLines: 1, fontSize: 13 }} class={label() === group() ? 'font-semibold text-white dark:text-[#092E31]'
                      : 'font-medium text-[#475E74] dark:text-[#BAD0DE]'}>
                      {label() || (en() ? 'All' : '全部')}
                    </Text>
                  </View>
                </View>
              )}</Each>
            </View>
          </Scroll>
        )}
        <Text style={{ fontFamily, fontVariant: 'tabular-nums' }} class="text-xs text-[#637588] dark:text-[#A6BACB]">{shown().length} / {data().rows.length}</Text>
      </View>
    </View>
  )
}

function Latency(props: { ms: number }) {
  const color = () => props.ms < 200 ? accent() : props.ms < 500 ? ink('#A75209', '#F7C166') : ink('#BE3445', '#FF9BA7')
  return (
    <View class="flex-row items-center gap-1">
      <Icon name="signal" size={14} color={color()} />
      <Text style={{ fontFamily, color: color(), fontSize: 13, fontVariant: 'tabular-nums' }}
        class="font-semibold">{Math.round(props.ms)} ms</Text>
    </View>
  )
}

export function Result(props: {
  item: ReturnType<Results['shown']>[number]
  index: number
  results: Results
  send: (id: string) => void
}) {
  const { data, shown } = props.results
  const selected = () => props.item.id === data().selected
  const last = () => props.index === shown().length - 1
  return (
    <View role="button" accessibilityLabel={props.item.name} disabled={!!props.item.disabled}
      accessibilityState={{ selected: selected(), disabled: !!props.item.disabled }}
      onPress={() => { if (!props.item.disabled) props.send(props.item.id) }}
      class="px-4 hover:bg-slate-50 dark:hover:bg-slate-800 active:opacity-75"
      style={{
        backgroundColor: selected() ? ink('#DDF5EF', '#143C3C') : ink('#FFFFFF', '#172634'),
        borderTopLeftRadius: props.index === 0 ? 16 : 0, borderTopRightRadius: props.index === 0 ? 16 : 0,
        borderBottomLeftRadius: last() ? 16 : 0, borderBottomRightRadius: last() ? 16 : 0,
      }}>
      <View class="flex-row gap-3 items-center min-h-[68px] py-3 border-[#E8EEF3] dark:border-[#2A3B49]"
        style={{ borderBottomWidth: selected() || last() ? 0 : 1 }}>
        <View class="flex-1 gap-1">
          <Text style={{ fontFamily, numberOfLines: 2, fontSize: 15, color: props.item.disabled ? muted() : selected() ?
            accent() : ink('#14283D', '#F4FAFF') }} class="font-semibold">{props.item.name}</Text>
          {!!props.item.subtitle && <Text style={{ fontFamily, numberOfLines: 2 }} class="text-[13px] text-[#607287] dark:text-[#A6BACB]">{props.item.subtitle}</Text>}
        </View>
        {props.item.latency != null && <Latency ms={props.item.latency!} />}
        <View class="flex-row items-center justify-end gap-1 max-w-[32%]">
          {selected() && <Icon name="check" size={16} color={accent()} />}
          {selected() || props.item.disabled || data().action ? (
            <Text style={{ fontFamily, flexShrink: 1, fontSize: 13, color: props.item.disabled ? muted() : accent() }}
              class="font-semibold">{selected() ? (data().locale === 'en' ? 'Current' : '当前') : props.item.disabled ? '—' : data().action}</Text>
          ) : <Icon name="right" size={16} />}
        </View>
      </View>
    </View>
  )
}

export function Empty(props: { text: string }) {
  return (
    <View class="items-center gap-3 py-8 px-4">
      <Icon name="search" size={28} />
      <Text style={{ fontFamily }} class="text-center text-sm text-[#637588] dark:text-[#A6BACB]">{props.text}</Text>
    </View>
  )
}
