<template>
  <svg :width="size" :height="size" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink:0">
    <path :d="paths[name]" />
  </svg>
</template>

<script lang="ts">
const paths: Record<string, string> = {
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  devices: 'M11 17H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2v1M6 21h5M9 17v4M15 9h6a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1M18 18h.1',
  monitor:'M4 4h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2M12 17v4m-5 0h10',
  phone:'M7 2h10a1.5 1.5 0 0 1 1.5 1.5v17A1.5 1.5 0 0 1 17 22H7a1.5 1.5 0 0 1-1.5-1.5v-17A1.5 1.5 0 0 1 7 2M11 18.5h2',
  nodes: 'M12 2a3 3 0 1 0 .01 6A3 3 0 0 0 12 2M5 15a3 3 0 1 0 .01 6A3 3 0 0 0 5 15M19 15a3 3 0 1 0 .01 6A3 3 0 0 0 19 15M6.5 15.4l4-7.8m3 0 4 7.8M8 18h8',
  subs: 'M4 5a15 15 0 0 1 15 15M4 11a9 9 0 0 1 9 9M5 17a1.5 1.5 0 1 0 0 3 1.5 1.5 0 1 0 0-3',
  profile:'M5 3h9l5 5v13H5zM14 3v6h5M9 13h6M9 17h4',
  users:'M9 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8M2 21v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1M16 4.4a4 4 0 0 1 0 7.3M18 15.5a5 5 0 0 1 4 5.5',
  key:'M14 11a6 6 0 1 0-2-2L3 18v3h4v-3h3v-3zM17 7h.1',
  shield:'M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5zM8.5 12l2.5 2.5 5-5',
  chart:'M3 3v18h18M8 16v-5m5 5V5m5 11V8',
  logs:'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4',
  download:'M12 3v12m-5-5 5 5 5-5M3 16v4h18v-4',
  settings:'M4 7h7m6 0h3M4 17h3m6 0h7M14 4a3 3 0 1 0 0 6 3 3 0 0 0 0-6M10 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
  logout:'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
  search:'M10.5 3a7.5 7.5 0 1 0 0 15 7.5 7.5 0 1 0 0-15M16 16l5 5',
  close:'M6 6l12 12M6 18 18 6', menu:'M3 5h18M3 12h18M3 19h18',
  panel:'M3 4h18v16H3zM9 4v16',
  sun:'M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  moon:'M21 13a9 9 0 1 1-10-10 7.5 7.5 0 0 0 10 10z',
  plus:'M12 5v14M5 12h14', next:'m9 6 6 6-6 6', arrow:'M4 12h16m-6-6 6 6-6 6',
  refresh:'M20 10a8 8 0 0 0-14-3L3 10m0-6v6h6M4 14a8 8 0 0 0 14 3l3-3m0 6v-6h-6',
  net:'M2 12h5l3-8 4 16 3-8h5',
  server:'M4 3h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1M4 14h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1M7 6.5h.2M7 17.5h.2',
  eye:'M2 12q10-16 20 0-10 16-20 0M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
  hidden:'M3 3l18 18M9 5q7-2 13 7l-3 4M6 6l-4 6q6 9 14 6',
}
</script>
<script setup lang="ts">
withDefaults(defineProps<{ name: string; size?: number }>(), { size: 19 })
</script>
