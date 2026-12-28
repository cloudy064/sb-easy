<template>
  <div>
    <div class="page-header">
      <h2>{{ t('page.downloads.title') }}</h2>
      <p class="text-sm text-muted">{{ text('选择手动下载的版本。浏览器会记住此选择，设备的自动更新设置保持不变。', 'Choose a channel for manual downloads. This browser remembers your choice. Device update settings stay unchanged.') }}</p>
    </div>

    <div class="channel-bar">
      <div class="channels" role="group" :aria-label="text('下载渠道', 'Download channel')">
        <button v-for="item in channels" :key="item" type="button" :data-channel="item"
                :aria-pressed="item === channel" @click="selectChannel(item)">
          {{ label(item) }}
        </button>
      </div>
      <p class="text-sm text-muted" aria-live="polite">
        {{ channel === 'previews'
          ? text('预览版仅供测试。安装前请备份配置并核对校验值。', 'For testing only. Back up your settings and verify the checksum before installation.')
          : text('仅显示 GitHub 常规发布。安装前请查看各平台的签名说明。', 'Only regular GitHub releases are shown. Check the signing notice for your platform.') }}
      </p>
    </div>

    <div class="platform-grid">
      <article v-for="platform in platforms" :key="platform.id" class="card platform-card" :data-platform="platform.id">
        <div class="platform-heading">
          <h3>{{ platform.name }}</h3>
          <span v-if="platform.release || !platform.other" class="stage-badge">{{ t(`downloads.channel.${platform.release?.channel ?? 'unpublished'}`) }}</span>
        </div>
        <p class="text-sm text-muted platform-summary">{{ t(`downloads.summary.${platform.id}`) }}</p>
        <dl class="version-details">
          <div v-if="platform.release"><dt>{{ t('downloads.version') }}</dt><dd>{{ platform.release.version }}</dd></div>
          <div v-if="platform.release"><dt>{{ t('downloads.core') }}</dt><dd>sing-box {{ platform.release.core_version }}</dd></div>
          <div v-if="platform.release"><dt>{{ text('核验日期', 'Verified') }}</dt><dd>{{ platform.release.verified_at }}</dd></div>
          <div><dt>{{ t('downloads.requirements') }}</dt><dd>{{ platform.release?.nsh_packages
            ? text('NSH 版 Android 8.0+，兼容版 Android 7.0+', 'NSH requires Android 8.0+, compatibility builds support Android 7.0+')
            : t(`downloads.requirements.${platform.id}`) }}</dd></div>
        </dl>
        <template v-if="platform.release">
          <div class="download-actions">
            <a v-for="artifact in platform.release.artifacts" :key="artifact.name" class="btn-primary download-button"
               :href="artifact.url" target="_blank" rel="noopener noreferrer">
              {{ packageLabel(artifact.architecture, platform.release) }} · {{ artifact.format.toUpperCase() }}
              <small>{{ Math.ceil(artifact.size / 1048576) }} MiB</small>
            </a>
          </div>
          <p class="text-sm release-note">{{ t(`downloads.notice.${platform.id}`) }}</p>
          <p class="text-sm release-note">{{ t(`downloads.trust.${platform.release.channel}`) }}</p>
          <p v-if="platform.release.features?.packet_capture === false" class="text-sm release-note">{{ t('downloads.captureUnavailable') }}</p>
          <div class="release-links">
            <a :href="platform.release.release_url" target="_blank" rel="noopener noreferrer">{{ t('downloads.releaseNotes') }}</a>
            <a :href="platform.release.checksums_url" target="_blank" rel="noopener noreferrer">SHA-256</a>
            <a :href="platform.release.source_url" target="_blank" rel="noopener noreferrer">{{ t('downloads.matchingSource') }}</a>
          </div>
          <details class="artifact-digests">
            <summary>{{ t('downloads.checksums') }}</summary>
            <div v-for="artifact in platform.release.artifacts" :key="artifact.name">
              <span>{{ artifact.name }}</span><code>{{ artifact.sha256 }}</code>
            </div>
          </details>
        </template>
        <p v-else class="text-sm text-muted unavailable">{{ platform.other ? text('此渠道暂无安装包。', 'No package in this channel.') : t('downloads.noPackage') }}</p>
        <button v-if="platform.other" type="button" class="btn-secondary btn-sm switch-channel" @click="selectChannel(otherChannel)">
          {{ text('切换至', 'Switch to') }} {{ label(otherChannel) }} · {{ platform.name }} {{ platform.other.version }}
        </button>
        <div class="source-build">
          <span>{{ t('downloads.sourceVersion') }} <strong>{{ platform.version }}</strong> · sing-box {{ currentCore }}</span>
          <span v-if="platform.release?.version !== platform.version && platform.other?.version !== platform.version" class="text-muted">{{ t('downloads.notPublished') }}</span>
          <a :href="platform.docs" target="_blank" rel="noopener noreferrer">{{ t('downloads.buildDocs') }}</a>
        </div>
      </article>
    </div>
    <p class="card notice text-sm text-muted">{{ t('downloads.enroll') }}</p>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace } from '../composables/workspace'
import { computed, ref } from 'vue'
import releases from '../../../config/client-releases.json'
import runtime from '../../../config/runtime-versions.json'
import { useI18n } from '../composables/i18n'

const { t, text } = useI18n()
interface Release {
  version: string
  core_version: string
  channel: string
  verified_at: string
  release_url: string
  checksums_url: string
  source_url: string
  nsh_packages?: boolean
  features?: { packet_capture?: boolean; http_debug?: boolean }
  artifacts: Array<{ name: string; architecture: string; format: string; size: number; url: string; sha256: string }>
}
function packageLabel(arch: string, release: Release) {
  const name = arch === 'universal' ? t('downloads.universal') : arch
  if (!release.nsh_packages) return name
  if (arch === 'legacy-universal') return text('兼容版 · 通用', 'Compatibility · Universal')
  if (arch === 'x86') return text('兼容版 · x86', 'Compatibility · x86')
  return 'NSH · ' + name
}
const channels = ['published', 'previews'] as const
type Channel = typeof channels[number]
const storageKey = 'sb-easy-download-channel'
const channel = ref<Channel>('published')
try {
  if (localStorage.getItem(storageKey) === 'previews') channel.value = 'previews'
} catch { /* Browsing without persistent storage. */ }
function selectChannel(value: Channel) {
  channel.value = value
  try { localStorage.setItem(storageKey, value) } catch { /* Session only. */ }
}
const label = (value: Channel) => value === 'previews' ? text('测试预览', 'Preview') : text('常规发布', 'Regular')
const otherChannel = computed<Channel>(() => channel.value === 'previews' ? 'published' : 'previews')
const catalogs: Record<Channel, Partial<Record<string, Release>>> = releases
const currentCore = runtime.sing_box.version
const names = { android: 'Android', windows: 'Windows', linux: 'Linux desktop', apple: 'macOS / iOS / tvOS' }
const platforms = computed(() => (Object.keys(names) as Array<keyof typeof names>).map(id => ({
  id, name: names[id], version: releases.development[id].version,
  release: catalogs[channel.value][id], other: catalogs[otherChannel.value][id],
  docs: `${releases.repository}/blob/master/${id}/README.md`,
})))

useWorkspace((ui, classic) => ({
  screen: 'downloads',
  subtitle: channel.value === 'previews' ? text('预览版仅供测试，请核验签名与校验值。','For testing only. Check signatures and checksums.') :
    text('安装前请核验签名与校验值。','Check signatures and checksums before installation.'),
  actions: [
    ...channels.map(c => ui.action('channel:' + c, label(c), () => selectChannel(c), { primary: channel.value === c })),
    ui.action('details', text('校验值与说明','Verification & notes'), classic),
  ],
  sections: platforms.value.map(platform => {
    const release = platform.release
    return { title: platform.name + ' · ' + (release?.version || '—'),
      items: release ? [
        { label: t('downloads.notice.' + platform.id), detail: t('downloads.trust.' + release.channel) },
        ...release.artifacts.map(a => ui.item('file:' + platform.id + ':' + a.name,
          packageLabel(a.architecture, release) + ' · ' + a.format.toUpperCase(),
          () => window.open(a.url, '_blank', 'noopener,noreferrer'), { value: Math.ceil(a.size / 1048576) + ' MiB' })),
      ] : [{ label: t('downloads.noPackage') }] }
  }),
}))
</script>

<style scoped>
.page-header p { margin-top: .3rem; }
.channel-bar { display:flex; flex-wrap:wrap; align-items:center; gap:.6rem 1rem; margin-bottom:1rem; }
.channels { display:inline-flex; padding:.2rem; border:1px solid var(--paper-border); border-radius:var(--radius); background:var(--paper-muted); }
.channels button { padding:.5rem 1rem; color:var(--ink-secondary); background:none; border:0; border-radius:var(--radius-sm); font-weight:600; cursor:pointer; }
.channels button[aria-pressed=true] { background:var(--paper-surface); box-shadow:var(--paper-shadow-card); color:var(--accent); }
.switch-channel { margin-top:.8rem; white-space:normal; }
.platform-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
.platform-card { padding: 1.5rem; min-width: 0; }
.platform-heading { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: .6rem; }
.platform-heading h3 { font-size: 1.2rem; }
.stage-badge { color: var(--accent); font-size: .72rem; border: 1px solid var(--paper-border); border-radius: 20px; padding: .3rem .65rem; }
.platform-summary { line-height: 1.65; margin: 1rem 0; min-height: 3.3em; }
.version-details { display: flex; flex-wrap: wrap; gap: 1.2rem; margin: 1rem 0 1.3rem; }
.version-details dt { color: var(--ink-muted); font-size: .72rem; margin-bottom: .3rem; }
.version-details dd { margin: 0; font-size: .85rem; font-weight: 600; }
.download-actions, .release-links { display: flex; gap: .6rem; flex-wrap: wrap; }
.download-button { display: inline-flex; align-items: center; gap: .45rem; padding: .65rem .85rem; border-radius: var(--radius-sm); text-decoration: none; font-size: .8rem; }
.download-button:hover { color:white; }
.download-button small { font-size: .65rem; font-weight: 400; opacity: .8; }
.release-note { margin: 1rem 0 .6rem; color: var(--ink-muted); line-height: 1.6; }
.release-links { font-size: .78rem; gap: 1rem; }
.artifact-digests { margin-top: 1rem; color: var(--ink-muted); font-size: .72rem; }
.artifact-digests summary { cursor: pointer; }
.artifact-digests div { margin-top: .75rem; }
.artifact-digests span, .artifact-digests code { display: block; overflow-wrap: anywhere; }
.artifact-digests code { margin-top: .25rem; user-select: all; }
.source-build { margin-top: 1.3rem; padding-top: 1rem; border-top: 1px solid var(--paper-border); display: flex; flex-wrap: wrap; gap: .5rem .8rem; font-size: .76rem; }
.unavailable { padding: 1rem 0; }
.notice { margin-top: 1rem; padding: 1rem 1.3rem; line-height: 1.65; }
@media (max-width: 850px) { .platform-grid { grid-template-columns: 1fr; } }
@media (max-width: 400px) { .platform-card { padding: 1.1rem; } .download-button { flex-grow: 1; justify-content: center; } }
</style>
