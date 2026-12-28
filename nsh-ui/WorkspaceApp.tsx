import { computed, host, List, Scroll, signal, Text, View, windowSize } from 'nsh'
import type { ListRef } from 'nsh'
import { Input } from 'nsh/base'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import { indexRows, matches } from './directory'
import { canSelect, type Action, type Item, type Workspace } from './workspace'

type Dispatch = (id?: string) => void

function Command(props: { item: Action; send: Dispatch }) {
  return (
    <View role="button" accessibilityLabel={props.item.label} disabled={!!props.item.disabled}
      onPress={() => props.send(props.item.id)}
      class={props.item.disabled ? 'px-4 min-h-11 items-center justify-center rounded-xl bg-slate-200 dark:bg-slate-700'
        : props.item.danger ? 'px-4 min-h-11 items-center justify-center rounded-xl bg-rose-50 dark:bg-rose-950 active:bg-rose-100'
        : props.item.primary ? 'px-4 min-h-11 items-center justify-center rounded-xl bg-blue-700 hover:bg-blue-800 active:bg-blue-900'
        : 'px-4 min-h-11 items-center justify-center rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 active:bg-blue-50 dark:active:bg-slate-800'}>
      <Text style={{ fontFamily }} class={props.item.disabled ? 'font-semibold text-sm text-slate-500 dark:text-slate-400'
        : props.item.danger ? 'font-semibold text-sm text-rose-700 dark:text-rose-300'
        : props.item.primary ? 'font-semibold text-sm text-white'
        : 'font-semibold text-sm text-blue-700 dark:text-blue-300'}>{props.item.label}</Text>
    </View>
  )
}

function Setting(props: { item: Item; send: Dispatch }) {
  const enabled = () => !!props.item.id && !props.item.disabled
  return (
    <View role={!props.item.id ? 'group' : props.item.checked == null ? 'button' : 'switch'}
      accessibilityLabel={props.item.label}
      accessibilityState={{ checked: props.item.checked, disabled: !!props.item.disabled }}
      disabled={!enabled()} onPress={() => props.send(props.item.id)}
      class="flex-row items-center px-4 py-3 gap-3 min-h-14 border-b border-slate-100 dark:border-slate-800 active:bg-slate-100 dark:active:bg-slate-800">
      <View class="flex-1 gap-1">
        <Text style={{ fontFamily }} class={props.item.disabled ? 'text-base text-slate-400' : props.item.danger
          ? 'text-base text-rose-700 dark:text-rose-300' : 'text-base font-medium text-slate-900 dark:text-slate-100'}>{props.item.label}</Text>
        {!!props.item.detail && <Text style={{ fontFamily }} class="text-sm text-slate-500 dark:text-slate-400">{props.item.detail}</Text>}
      </View>
      {!!props.item.value && <Text style={{ fontFamily, maxWidth: '45%' }} class="text-sm text-slate-600 dark:text-slate-300">{props.item.value}</Text>}
      {props.item.checked != null ? (
        <View class={props.item.checked ? 'w-11 h-6 p-1 items-end rounded-full bg-blue-700' : 'w-11 h-6 p-1 rounded-full bg-slate-400 dark:bg-slate-600'}>
          <View class="w-4 h-4 rounded-full bg-white" />
        </View>
      ) : enabled() && <Text style={{ fontFamily }} class="text-xl text-slate-400">›</Text>}
    </View>
  )
}

function Overview(props: { page: Workspace; send: Dispatch }) {
  return (
    <View class="gap-4">
      {!!props.page.hero && (
        <View class="bg-slate-900 dark:bg-slate-800 rounded-2xl p-5 gap-4">
          <View class="flex-row items-center gap-3">
            <View class={props.page.hero!.tone === 'good' ? 'w-3 h-3 rounded-full bg-emerald-400'
              : props.page.hero!.tone === 'bad' ? 'w-3 h-3 rounded-full bg-rose-400'
              : props.page.hero!.tone === 'busy' ? 'w-3 h-3 rounded-full bg-amber-400'
              : 'w-3 h-3 rounded-full bg-sky-400'} />
            <Text style={{ fontFamily }} accessibilityLiveRegion="polite" class="text-2xl font-semibold flex-1 text-white">{props.page.hero!.title}</Text>
          </View>
          {!!props.page.hero!.detail && <Text style={{ fontFamily }} class="text-base text-slate-300">{props.page.hero!.detail}</Text>}
          {!!props.page.hero!.action && <Command item={props.page.hero!.action!} send={props.send} />}
        </View>
      )}
      {!!props.page.stats?.length && (
        <View class="flex-row flex-wrap gap-2">
          <Each of={props.page.stats!}>{stat => (
            <View class="flex-1 min-w-28 p-3 gap-1 rounded-xl bg-white dark:bg-slate-900">
              <Text style={{ fontFamily }} class="text-sm text-slate-500 dark:text-slate-400">{stat().label}</Text>
              <Text style={{ fontFamily }} class="text-lg font-semibold text-slate-900 dark:text-white">{stat().value}</Text>
            </View>
          )}</Each>
        </View>
      )}
      {!!props.page.actions?.length && (
        <View class="flex-row flex-wrap gap-2">
          <Each of={props.page.actions!}>{item => <Command item={item()} send={props.send} />}</Each>
        </View>
      )}
      <Each of={props.page.sections ?? []}>{section => (
        <View class="gap-2">
          {!!section().title && <Text style={{ fontFamily }} role="header" class="text-sm font-semibold text-slate-600 dark:text-slate-300">{section().title}</Text>}
          <View class="rounded-2xl overflow-hidden bg-white dark:bg-slate-900">
            <Each of={section().items}>{item => <Setting item={item()} send={props.send} />}</Each>
          </View>
        </View>
      )}</Each>
    </View>
  )
}

function Navigation(props: { page: Workspace; wide: boolean; send: Dispatch }) {
  return (
    <View role="tablist" class={props.wide ? 'gap-1' : 'flex-row items-center gap-1 px-3'}>
      <Each of={props.page.tabs ?? []}>{tab => (
        <View role="tab" accessibilityLabel={tab().label} accessibilityState={{ selected: tab().id === props.page.active }}
          disabled={!!tab().disabled} onPress={() => props.send(tab().id)}
          class={tab().id === props.page.active ? 'px-3 h-11 justify-center rounded-xl bg-blue-700'
            : 'px-3 h-11 justify-center rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 active:bg-slate-200 dark:active:bg-slate-700'}>
          <Text style={{ fontFamily, numberOfLines: 1 }} class={tab().disabled ? 'text-sm text-slate-400'
            : tab().id === props.page.active ? 'text-sm font-semibold text-white'
            : 'text-sm font-medium text-slate-700 dark:text-slate-200'}>{tab().label}</Text>
        </View>
      )}</Each>
    </View>
  )
}

export function WorkspaceApp() {
  const data = signal(host.params as Workspace)
  const query = signal('')
  const group = signal('')
  const sort = signal(false)
  const en = () => data().locale === 'en'
  const wide = () => windowSize().width >= 780 && !!data().tabs?.length
  const index = computed(() => indexRows(data().rows))
  const shown = computed(() => matches(index(), query(), group(), sort()))
  const canSearch = () => data().searchable ?? data().rows.length > 0
  let list: ListRef | undefined
  const top = () => list?.scrollToOffset({ offset: 0, animated: false })
  function send(id?: string) {
    if (id && canSelect(data(), id)) host.post('select', { id })
  }
  host.on<Workspace>('snapshot', next => {
    if (next.mode !== 'workspace') return
    const changed = data().screen !== next.screen
    data.set(next)
    if (changed || !canSearch()) {
      query.set('')
      group.set('')
      sort.set(false)
    }
    if (changed) top()
    if (group() && !index().groups.includes(group())) group.set('')
  })
  host.post('ready', { version: 1 })

  const header = () => (
    <View class="gap-4 pb-3">
      <Overview page={data()} send={send} />
      {canSearch() && (
        <View class="gap-2">
          <View class="flex-row items-center gap-2">
            <Input style={{ fontFamily }} testID="search" autoCapitalize="none" value={query()}
              placeholder={en() ? 'Search' : '搜索名称或分组'} accessibilityLabel={en() ? 'Search' : '搜索'}
              class="flex-1 h-11 rounded-xl bg-white dark:bg-slate-800 px-3 text-base text-slate-900 dark:text-white placeholder:text-slate-500 dark:placeholder:text-slate-400"
              onChange={({ value }) => query.set(value)} />
            <Text style={{ fontFamily }} class="text-xs text-slate-500 dark:text-slate-400">{shown().length} / {data().rows.length}</Text>
            {index().hasLatency && (
              <View role="button" accessibilityState={{ pressed: sort() }} onPress={() => sort.set(!sort())} class="h-11 justify-center px-2">
                <Text style={{ fontFamily }} class="text-sm font-semibold text-blue-700 dark:text-blue-300">
                  {sort() ? (en() ? 'Default order' : '默认顺序') : (en() ? 'Fastest' : '低延迟优先')}
                </Text>
              </View>
            )}
          </View>
          {index().groups.length > 1 && (
            <Scroll horizontal style={{ height: 44 }} keyboardShouldPersistTaps="handled">
              <View class="flex-row items-center gap-2">
                <Each of={index().groups}>{label => (
                  <View role="button" accessibilityState={{ selected: label() === group() }}
                    onPress={() => group.set(label())}
                    class={label() === group() ? 'justify-center h-11 rounded-full px-4 bg-blue-700'
                      : 'justify-center h-11 rounded-full px-4 bg-white dark:bg-slate-800'}>
                    <Text style={{ fontFamily, numberOfLines: 1 }} class={label() === group() ? 'text-sm text-white' : 'text-sm text-slate-700 dark:text-slate-200'}>
                      {label() || (en() ? 'All' : '全部')}
                    </Text>
                  </View>
                )}</Each>
              </View>
            </Scroll>
          )}
        </View>
      )}
      {!shown().length && (canSearch() || !!data().empty) && (
        <Text style={{ fontFamily }} class="text-center p-6 text-slate-500 dark:text-slate-300">{data().rows.length ? (en() ? 'No results' : '暂无匹配项') : data().empty || (en() ? 'No items' : '暂无内容')}</Text>
      )}
    </View>
  )

  return (
    <View class="flex-1 flex-row bg-slate-100 dark:bg-slate-950">
      {wide() && (
        <View class="w-52 p-4 gap-5 bg-white dark:bg-slate-900">
          <View class="flex-row items-center gap-3 px-2 py-3">
            <View class="w-8 h-8 flex-row gap-1 items-center justify-center rounded-xl bg-blue-700">
              <View class="w-1 h-3 bg-white rounded-full" />
              <View class="w-1 h-5 bg-white rounded-full" />
              <View class="w-1 h-2 bg-white rounded-full" />
            </View>
            <Text style={{ fontFamily }} class="font-semibold text-xl text-slate-900 dark:text-white">sb-easy</Text>
          </View>
          <Scroll class="flex-1"><Navigation page={data()} wide send={send} /></Scroll>
        </View>
      )}
      <View class="flex-1">
        <View class={wide() ? 'px-7 py-5 gap-2' : 'px-4 py-3 gap-2'}>
          <View class="flex-row gap-3 items-center">
            {!!data().back && <Command item={data().back!} send={send} />}
            <View class="flex-1 gap-1">
              <Text role="header" style={{ fontFamily, numberOfLines: 1 }} class="text-2xl font-semibold text-slate-900 dark:text-white">{data().title}</Text>
              {!!data().subtitle && <Text style={{ fontFamily, numberOfLines: 2 }} class="text-sm text-slate-500 dark:text-slate-400">{data().subtitle}</Text>}
            </View>
          </View>
        </View>
        {!wide() && !!data().tabs?.length && (
          <Scroll horizontal style={{ height: 48 }} keyboardShouldPersistTaps="handled">
            <Navigation page={data()} wide={false} send={send} />
          </Scroll>
        )}
        <List each={shown()} keyExtractor={row => row.id} estimatedItemSize={68} header={header}
          contentClass={wide() ? 'px-7 pb-7' : 'px-4 pt-2 pb-5'} testID="workspace"
          ref={ref => { list = ref }} keyboardShouldPersistTaps="handled" style={{ flex: 1 }}>
          {item => (
            <View role="button" accessibilityLabel={item().name} disabled={!!item().disabled}
              accessibilityState={{ selected: item().id === data().selected }}
              onPress={() => send(item().id)}
              class="flex-row items-center gap-3 min-h-[68px] py-3 px-4 bg-white dark:bg-slate-900 border-b border-slate-100 dark:border-slate-800 active:bg-slate-50 dark:active:bg-slate-800">
              <View class="flex-1 gap-1">
                <Text style={{ fontFamily, numberOfLines: 1 }} class="text-base font-medium text-slate-900 dark:text-white">{item().name}</Text>
                {!!item().subtitle && <Text style={{ fontFamily, numberOfLines: 2 }} class="text-sm text-slate-500 dark:text-slate-400">{item().subtitle}</Text>}
              </View>
              {item().latency != null && (
                <Text style={{ fontFamily }} class={item().latency! < 200 ? 'text-sm text-emerald-700 dark:text-emerald-300'
                  : item().latency! < 500 ? 'text-sm text-amber-700 dark:text-amber-300'
                  : 'text-sm text-rose-700 dark:text-rose-300'}>{Math.round(item().latency!)} ms</Text>
              )}
              <Text style={{ fontFamily }} class="text-sm font-semibold text-blue-700 dark:text-blue-300">
                {item().id === data().selected ? (en() ? 'Current' : '当前') : item().disabled ? '—' : data().action || '›'}
              </Text>
            </View>
          )}
        </List>
      </View>
    </View>
  )
}
