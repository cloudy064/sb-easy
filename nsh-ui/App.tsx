import { host, List, mount, signal, Text, View } from 'nsh'
import type { ListRef } from 'nsh'
import fontFamily from './fonts/Vibe42Sans-Variable.ttf'
import type { Snapshot } from './directory'
import { createResults, Empty, Filters, Result } from './Results'
import { WorkspaceApp } from './WorkspaceApp'

function Directory() {
  const data = signal<Snapshot>({ title: 'sb-easy', rows: [], ...host.params })
  const en = () => data().locale === 'en'
  let list: ListRef | undefined
  const results = createResults(() => ({ ...data(), action: data().action || (en() ? 'Select' : '选择') }),
    () => list?.scrollToOffset({ offset: 0, animated: false }))
  host.on<Snapshot>('snapshot', snapshot => {
    data.set(snapshot)
    results.reconcile()
  })

  return (
    <View class="flex-1 bg-[#F3F6F9] dark:bg-[#0C1621]">
      <View class="px-4 pt-3 pb-2 gap-3">
        <Text style={{ fontFamily, numberOfLines: 1 }} class="text-lg font-semibold text-[#14283D] dark:text-white">{data().title}</Text>
        <Filters results={results} />
      </View>
      {!results.shown().length && <Empty text={en() ? 'No results' : '暂无匹配项'} />}
      <List each={results.shown()} keyExtractor={row => row.id} estimatedItemSize={68} contentClass="px-4 pb-4"
        ref={ref => { list = ref }} keyboardShouldPersistTaps="handled" style={{ flex: 1 }}>
        {(item, i) => <Result item={item()} index={i()} results={results} send={id => host.post('select', { id })} />}
      </List>
    </View>
  )
}

mount(host.params.mode === 'workspace' ? WorkspaceApp : Directory)
