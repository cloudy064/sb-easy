<script lang="ts" context="module">
  const paths = {
    overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    switch: 'M3 7h17m-5-5 5 5-5 5M21 17H4m5-5-5 5 5 5',
    route: 'M7 5h9a3.5 3.5 0 0 1 0 7H8a3.5 3.5 0 0 0 0 7h9M7 5a2 2 0 1 1-4 0 2 2 0 1 1 4 0m14 14a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
    settings: 'M3 7h4m6 0h8M3 17h8m6 0h4M13 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0m4 10a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    config: 'M8 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6H8m6 0v6h6M8 13h8m-8 4h5',
    device: 'M4 4h16a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1M12 17v4m-4 0h8',
    logout: 'M10 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h5m-1-8h12l-4-4m4 4-4 4',
    refresh: 'M20 4v6h-6M4 20v-6h6M4 9a8.3 8.3 0 0 1 13.5-3L20 10M4 14l2.5 4A8.3 8.3 0 0 0 20 15',
    sync: 'M6 17H5a4 4 0 0 1-.1-8A7 7 0 0 1 18 8a4.5 4.5 0 0 1 .8 9h-1M12 12v9m-3-6 3-3 3 3',
    upload: 'M12 17V3m-6 6 6-6 6 6M4 17v3h16v-3',
    download: 'M12 3v14m-6-6 6 6 6-6M4 17v3h16v-3',
    traffic: 'M3 12h4l3-8 4 16 3-8h4',
    link: 'M9 14a5 5 0 0 1 0-7l3.5-3.5a5 5 0 0 1 7 7L17 13m-2 1a5 5 0 0 0 0-4M15 10a5 5 0 0 1 0 7l-3.5 3.5a5 5 0 0 1-7-7L7 11',
    layers: 'M2 7l10-5 10 5-10 5L2 7m0 5 10 5 10-5M2 17l10 5 10-5',
    reload: 'M3 4v6h6M3 10a9 9 0 1 1 1 7',
    power: 'M12 2v10M6 6a9 9 0 1 0 12 0',
    arrow: 'M4 12h16m-6-6 6 6-6 6',
    next: 'M9 5l7 7-7 7',
    check: 'M4 12l5 5L20 6',
    shield: 'M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5l8-3M8 12l3 3 5-6',
    user: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2',
    lock: 'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3m-4 5v2',
    eye: 'M2 12Q12-3 22 12 12 27 2 12m13 0a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
    hidden: 'M3 3l18 18M6 6Q4 8 2 12q7 10 14 6m5-3 1-3Q17 4 11 5',
    search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6',
    globe: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M12 2.5q-8 9.5 0 19 8-9.5 0-19M3 12h18',
    alert: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M12 7v6m0 4v-.5',
    code: 'M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18',
  }
  export type IconName = keyof typeof paths
</script>

<script lang="ts">
  export let name: IconName
  export let size = 19
</script>

<svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d={paths[name]} />
</svg>
