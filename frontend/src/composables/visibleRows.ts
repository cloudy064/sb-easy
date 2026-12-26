import { computed, ref, watch, type ComputedRef, type WatchSource } from 'vue'

// Limit rendered rows only. Filters and totals still operate on the entire
// snapshot. Polls do not reset the user's position in a long list.
export function useVisibleRows<T>(rows: ComputedRef<T[]>, reset: WatchSource[], batch = 48) {
  const limit = ref(batch)
  const visible = computed(() => rows.value.slice(0, limit.value))
  const moreButton = ref<HTMLButtonElement | null>(null)
  function showMore() { limit.value += batch }

  watch(reset, () => { limit.value = batch })
  watch(moreButton, (button, _, cleanup) => {
    if (!button || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver(entries => {
      if (moreButton.value === button && entries.some(entry => entry.isIntersecting)) showMore()
    }, { rootMargin: '600px 0px' })
    observer.observe(button)
    cleanup(() => observer.disconnect())
  })
  return { visible, moreButton, showMore }
}
