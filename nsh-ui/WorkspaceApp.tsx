import { computed, effect, host, keyboardFrame, List, Scroll, signal, Text, View, windowSize } from 'nsh'
import type { ListRef, ViewRef } from 'nsh'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import { createResults, Empty, Filters, Result } from './Results'
import { canSelect, type Workspace } from './workspace'
import { Brand } from './Artwork'
import { accent, glyph, Icon, ink, muted } from './Icons'
import { Command, Overview } from './Overview'

function Navigation(props: { page: Workspace; wide: boolean; send: (id?: string) => void }) {
  const tabs: ViewRef[] = []
  const activeIndex = computed(() => props.page.tabs?.findIndex(tab => tab.id === props.page.active) ?? -1)
  // Reveal an off-screen tab on navigation or resize, not on telemetry updates.
  effect(() => {
    const index = activeIndex()
    windowSize()
    tabs[index]?.reveal({ vertical: 'nearest', horizontal: 'nearest', animated: false })
  })
  const selected = (id: string) => id === props.page.active
  const tabWidth = () => Math.floor(windowSize().width / Math.max(props.page.tabs?.length ?? 0, 1))
  return (
    <View role="tablist" class={props.wide ? 'gap-1' : 'flex-row items-center'}>
      <Each of={props.page.tabs ?? []} key="index">{(tab, i) => (
        <View role="tab" ref={node => { tabs[i()] = node }} accessibilityLabel={tab().label}
          accessibilityState={{ selected: selected(tab().id), disabled: !!tab().disabled }}
          disabled={!!tab().disabled} onPress={() => props.send(tab().id)}
          class={props.wide ? 'flex-row items-center gap-3 min-h-12 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800'
            : 'justify-center items-center gap-1 h-16 active:opacity-60'}
          style={{
            minWidth: props.wide ? 0 : Math.max(44, tabWidth()),
            paddingHorizontal: props.wide ? 16 : props.page.locale === 'en' ? 9 : 4,
            backgroundColor: props.wide && selected(tab().id) ? ink('#DDF5EF', '#153D3E') : 'transparent',
          }}>
          <View class="items-center justify-center" style={{
            width: props.wide ? 22 : Math.min(46, Math.max(36, tabWidth() - 8)), height: 28, borderRadius: 14,
            backgroundColor: !props.wide && selected(tab().id) ? ink('#DDF5EF', '#153D3E') : 'transparent',
          }}>
            <Icon name={glyph(tab().label, 'more')} size={props.wide ? 20 : 22}
              color={selected(tab().id) ? accent() : muted()} />
          </View>
          <Text style={{
            fontFamily, fontSize: props.wide ? 15 : 12, flexShrink: props.wide ? 1 : 0,
            color: tab().disabled ? muted() : selected(tab().id) ? accent() : ink('#52677C', '#A7BBCA'),
          }} class={selected(tab().id) ? 'font-semibold' : 'font-medium'}>{tab().label}</Text>
        </View>
      )}</Each>
    </View>
  )
}

export function WorkspaceApp() {
  const data = signal(host.params as Workspace)
  const en = () => data().locale === 'en'
  const wide = () => windowSize().width >= 780 && !!data().tabs?.length
  const title = () => wide() && data().title === 'sb-easy'
    ? data().tabs?.find(tab => tab.id === data().active)?.label || data().title : data().title
  const canSearch = () => data().searchable ?? data().rows.length > 0
  let list: ListRef | undefined
  const top = () => list?.scrollToOffset({ offset: 0, animated: false })
  // Android shrinks the embedded surface for the keyboard. Other hosts may
  // report an overlay. Keep the query and first match together in either case.
  const short = () => !wide() && windowSize().height - keyboardFrame().height < 510
  const editing = signal(false)
  const compactSearch = () => short() && editing()
  const results = createResults(data)
  const inlineAction = () => !!data().back && data().actions?.length === 1 &&
    data().actions![0].label.length <= 5 && data().back!.label.length <= 5 && windowSize().width >= 370
  function send(id?: string) {
    if (id && canSelect(data(), id)) host.post('select', { id })
  }
  host.on<Workspace>('snapshot', next => {
    if (next.mode !== 'workspace') return
    const changed = data().screen !== next.screen
    data.set(next)
    results.reconcile(changed || !canSearch())
    if (changed || !canSearch()) editing.set(false)
    if (changed) top()
  })
  host.post('ready', { version: 1 })

  const header = () => (
    <View class="gap-3 pb-3">
      {!compactSearch() && <Overview page={data()} send={send} inlineAction={inlineAction()} />}
      {canSearch() && (
        <View onFocusIn={() => editing.set(true)} onFocusOut={() => editing.set(false)}>
          <Filters results={results} />
        </View>
      )}
      {!results.shown().length && (canSearch() || !!data().empty) && (
        <Empty text={data().rows.length ? (en() ? 'No results' : '暂无匹配项') : data().empty || (en() ? 'No items' : '暂无内容')} />
      )}
    </View>
  )

  return (
    <View class="flex-1 flex-row bg-[#F3F6F9] dark:bg-[#0C1621]">
      {wide() && (
        <View class="w-[216px] px-4 py-6 gap-7 bg-white dark:bg-[#13202D] border-r border-[#E6EDF2] dark:border-[#263948]">
          <View class="flex-row items-center gap-3 px-3">
            <Brand />
            <Text style={{ fontFamily }} class="font-bold text-[22px] text-[#10253B] dark:text-white">sb-easy</Text>
          </View>
          <Scroll class="flex-1"><Navigation page={data()} wide send={send} /></Scroll>
        </View>
      )}
      <View class="flex-1 items-center">
        <View class="flex-1 w-full max-w-[1080px]">
          <View class={wide() ? 'flex-row gap-3 items-center px-8' : 'flex-row gap-3 items-center px-4'}
            style={{ paddingVertical: wide() ? 24 : short() ? 6 : 16 }}>
            {data().back ? <Command item={data().back!} send={send} back /> : !wide() && data().screen === 'home' && <Brand />}
            <View class={data().title === 'sb-easy' ? 'flex-1 flex-row items-center justify-between gap-2' : 'flex-1 gap-1'}>
              <Text role="header" style={{ fontFamily, numberOfLines: 1, fontSize: wide() ? 26 : 22 }}
                class="font-bold text-[#10253B] dark:text-[#F4FAFF]">{title()}</Text>
              {!!data().subtitle && <Text style={{ fontFamily, numberOfLines: 2, flexShrink: 1 }}
                class="text-[13px] text-[#61758A] dark:text-[#ADBDCB]">{data().subtitle}</Text>}
            </View>
            {inlineAction() && <Command item={data().actions![0]} send={send} />}
          </View>
          <List each={results.shown()} keyExtractor={row => row.id} estimatedItemSize={68} header={header}
            contentClass={wide() ? 'px-8 pb-8' : 'px-4 pb-5'} testID="workspace"
            ref={ref => { list = ref }} keyboardShouldPersistTaps="handled" style={{ flex: 1 }}>
            {(item, i) => <Result item={item()} index={i()} results={results} send={send} />}
          </List>
        </View>
        {!wide() && !compactSearch() && !!data().tabs?.length && (
          <View class="w-full border-t border-[#E3EBF1] dark:border-[#263948] bg-white dark:bg-[#13202D]">
            <Scroll horizontal scrollbar={false} style={{ height: 66 }} keyboardShouldPersistTaps="handled">
              <Navigation page={data()} wide={false} send={send} />
            </Scroll>
          </View>
        )}
      </View>
    </View>
  )
}
