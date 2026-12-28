import { computed, host, List, mount, Scroll, signal, Text, View } from 'nsh'
import type { ListRef } from 'nsh'
import { WorkspaceApp } from './WorkspaceApp'
import { Input } from 'nsh/base'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import { indexRows, matches, type Snapshot } from './directory'

function Directory() {
  const data = signal<Snapshot>({ title: 'sb-easy', rows: [], ...host.params })
  const query = signal('')
  const group = signal('')
  const sort = signal(false)
  const en = () => data().locale === 'en'
  const index = computed(() => indexRows(data().rows))
  const shown = computed(() => matches(index(), query(), group(), sort()))
  let list: ListRef | undefined
  const top = () => list?.scrollToOffset({ offset: 0, animated: false })
  host.on<Snapshot>('snapshot', snapshot => {
    data.set(snapshot)
    if (group() && !index().groups.includes(group())) group.set('')
  })

  return (
    <View class="flex-1 bg-white dark:bg-slate-950">
      <View class="px-4 pt-3 pb-2 gap-3">
        <View class="flex-row items-center gap-3">
          <Text style={{ fontFamily, numberOfLines: 1 }} class="flex-1 text-lg font-semibold text-slate-900 dark:text-white">{data().title}</Text>
          <Text style={{ fontFamily }} class="text-sm text-slate-500 dark:text-slate-300">{shown().length} / {data().rows.length}</Text>
        </View>
        <View class="flex-row items-center gap-2">
          <Input style={{ fontFamily }} testID="search" autoCapitalize="none" value={query()}
            placeholder={en() ? 'Search' : '搜索名称或分组'} accessibilityLabel={en() ? 'Search' : '搜索'}
            class="flex-1 h-11 rounded-xl bg-slate-100 dark:bg-slate-800 px-3 text-base text-slate-900 dark:text-white placeholder:text-slate-500 dark:placeholder:text-slate-400"
            onChange={({ value }) => { query.set(value); top() }} />
          {index().hasLatency && (
            <View role="button" onPress={() => { sort.set(!sort()); top() }}
              class="justify-center px-2 h-11 rounded-xl active:bg-slate-100 dark:active:bg-slate-800">
              <Text style={{ fontFamily }} class="text-sm font-semibold text-blue-700 dark:text-blue-300">
                {sort() ? (en() ? 'Default order' : '默认顺序') : (en() ? 'Fastest' : '低延迟优先')}
              </Text>
            </View>
          )}
        </View>
        {index().groups.length > 1 && (
          <Scroll horizontal style={{ height: 40 }} keyboardShouldPersistTaps="handled">
            <View class="flex-row items-center gap-2">
              <Each of={index().groups}>{label => (
                <View role="button" onPress={() => { group.set(label()); top() }}
                  class={label() === group() ? 'rounded-full px-4 py-2 bg-blue-700' : 'rounded-full px-4 py-2 bg-slate-100 dark:bg-slate-800'}>
                  <Text style={{ fontFamily, numberOfLines: 1 }} class={label() === group() ? 'text-sm text-white' : 'text-sm text-slate-600 dark:text-slate-200'}>
                    {label() || (en() ? 'All' : '全部')}
                  </Text>
                </View>
              )}</Each>
            </View>
          </Scroll>
        )}
      </View>
      {!shown().length && <Text style={{ fontFamily }} class="p-6 text-center text-slate-500">{en() ? 'No results' : '暂无匹配项'}</Text>}
      <List each={shown()} keyExtractor={row => row.id} estimatedItemSize={68}
        ref={ref => { list = ref }} keyboardShouldPersistTaps="handled" style={{ flex: 1 }}>
        {item => (
          <View role="button" accessibilityLabel={item().name} disabled={!!item().disabled}
            onPress={() => { if (!item().disabled) host.post('select', { id: item().id }) }}
            class="flex-row items-center gap-3 h-[68px] mx-4 border-b border-slate-100 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-900 active:bg-slate-100 dark:active:bg-slate-800">
            <View class="flex-1 gap-1">
              <Text style={{ fontFamily, numberOfLines: 1 }} class="text-base font-medium text-slate-900 dark:text-white">{item().name}</Text>
              {!!item().subtitle && <Text style={{ fontFamily, numberOfLines: 1 }} class="text-sm text-slate-500 dark:text-slate-300">{item().subtitle}</Text>}
            </View>
            {item().latency != null && (
              <Text style={{ fontFamily }} class={item().latency! < 200 ? 'text-sm text-emerald-700 dark:text-emerald-300'
                : item().latency! < 500 ? 'text-sm text-amber-700 dark:text-amber-300'
                : 'text-sm text-red-700 dark:text-red-300'}>{Math.round(item().latency!)} ms</Text>
            )}
            <Text style={{ fontFamily }} class="text-sm font-semibold text-blue-700 dark:text-blue-300">
              {item().id === data().selected ? (en() ? 'Current' : '当前') : item().disabled ? '—' : data().action || (en() ? 'Select' : '选择')}
            </Text>
          </View>
        )}
      </List>
    </View>
  )
}

mount(host.params.mode === 'workspace' ? WorkspaceApp : Directory)
