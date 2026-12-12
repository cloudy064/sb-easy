<template>
  <section class="card full-backup" aria-labelledby="database-backup-title">
    <h3 id="database-backup-title">{{ text('中心数据库完整备份', 'Full center database backup') }}</h3>
    <p class="text-sm text-muted">
      {{ text('包含共享配置、设备个性设置、账号和历史记录。请在服务器的项目目录运行命令，另行保管环境配置和证书。压缩包含敏感信息，未经加密。',
              'Includes shared configuration, device settings, accounts and history. Run these commands in the project directory on the server. Save your environment file and certificates separately. Backups contain sensitive data and are unencrypted.') }}
    </p>
    <div class="backup-actions">
      <div v-for="item in commands" :key="item.command">
        <p class="text-sm">{{ item.label }}</p>
        <code>{{ item.command }}</code>
        <button class="btn-secondary btn-sm" type="button" :aria-label="text('复制命令', 'Copy command') + ' ' + item.command"
                @click="copy(item.command)">{{ text('复制', 'Copy') }}</button>
      </div>
    </div>
    <details>
      <summary>{{ text('安排每日备份', 'Schedule daily backups') }}</summary>
      <div class="schedule">
        <label>{{ text('运行方式', 'Run with') }}
          <select v-model="mode"><option value="docker">Docker Compose</option><option value="cron">crontab</option></select>
        </label>
        <label>{{ mode === 'docker' ? text('每日时间 (UTC)', 'Daily time (UTC)') : text('服务器时间', 'Server time') }}<input v-model="time" type="time" /></label>
        <label>{{ text('保留份数', 'Copies to retain') }}<input v-model.number="keep" type="number" min="1" step="1" /></label>
      </div>
      <template v-if="schedule">
        <p v-if="mode === 'docker'" class="text-sm text-muted">{{ text('在使用默认数据目录的服务器上运行一次。首次启动会补做最近一次错过的备份。已有定时任务时请只保留一种方式。',
          'Run once on the server using the default data directory. The worker catches up on startup. Use only one scheduler.') }}</p>
        <p v-else class="text-sm text-muted">{{ text('将示例目录换成项目实际目录，再将这一行加入服务器的 crontab。此处仅生成命令。',
          'Replace the example directory with your project path and add the line to the server’s crontab. This form only generates the command.') }}</p>
        <code class="cron">{{ schedule }}</code>
        <button class="btn-secondary btn-sm" type="button" @click="copy(schedule)">{{ text('复制定时任务', 'Copy schedule') }}</button>
      </template>
      <p v-else role="alert">{{ text('请选择时间并输入正整数。', 'Choose a time and enter a positive whole number.') }}</p>
    </details>
    <details>
      <summary>{{ text('校验与恢复', 'Verify and restore') }}</summary>
      <p class="text-sm text-muted">{{ text('从备份列表选择时间。下方命令按本机时区换算成 UTC，选择不晚于此时的最近快照。先核对校验结果中的文件名，再恢复到新目录，原数据库保持运行。',
        'Pick a time from the backup list. The command uses UTC converted from local time and selects the latest snapshot at or before that instant. Verify the file name first. Restore writes to a new directory.') }}</p>
      <label>{{ text('本地时间', 'Local time') }}<input v-model="cutoff" type="datetime-local" step="1" /></label>
      <template v-if="before">
        <code class="cron">{{ verify }}</code>
        <button class="btn-secondary btn-sm" type="button" @click="copy(verify)">{{ text('复制校验命令', 'Copy verification') }}</button>
        <code class="cron">{{ restore }}</code>
        <button class="btn-secondary btn-sm" type="button" @click="copy(restore)">{{ text('复制恢复命令', 'Copy restore') }}</button>
      </template>
      <p class="text-sm">{{ text('停服切换和回退步骤见项目中的 docs/database-backup.md。',
        'See docs/database-backup.md for offline cutover and rollback.') }}</p>
    </details>
    <p v-if="notice" class="text-sm" role="status">{{ notice }}</p>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from '../composables/i18n'

const { text } = useI18n()
const time = ref('03:30'), keep = ref(14), notice = ref('')
const mode = ref('docker'), cutoff = ref('')
const before = computed(() => {
  const timestamp = new Date(cutoff.value)
  if (!Number.isFinite(timestamp.getTime())) return ''
  return timestamp.toISOString()
})
const verify = computed(() => './scripts/backup.sh verify --before ' + before.value)
const restore = computed(() => './scripts/backup.sh restore --before ' + before.value + ' --into ./data/recovered')
const commands = computed(() => [
  { label: text('在线备份', 'Back up online'), command: './scripts/backup.sh' },
  { label: text('查看可恢复的版本', 'List snapshots'), command: './scripts/backup.sh list' },
  { label: text('校验最近一份备份', 'Check latest backup'), command: './scripts/backup.sh status' },
])
const schedule = computed(() => {
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time.value) || !Number.isSafeInteger(keep.value) || keep.value < 1) return ''
  if (mode.value === 'docker')
    return `SB_EASY_BACKUP_UTC=${time.value} SB_EASY_BACKUP_KEEP=${keep.value} docker compose -f docker-compose.yml -f deploy/backup.compose.yml up -d --no-deps sb-easy-backup`
  const [hours, minutes] = time.value.split(':').map(Number)
  return `${minutes} ${hours} * * * cd /opt/sb-easy && SB_EASY_BACKUP_KEEP=${keep.value} ./scripts/backup.sh`
})
async function copy(command: string) {
  try {
    await navigator.clipboard.writeText(command)
    notice.value = text('已复制。', 'Copied.')
  } catch {
    notice.value = text('请选中命令手动复制。', 'Select and copy the command manually.')
  }
}
</script>

<style scoped>
.full-backup { display: grid; gap: .8rem; min-width: 0; }
h3 { font-size: .95rem; font-weight: 650; }
details { border-top: 1px solid var(--paper-border); padding-top: .8rem; }
summary { cursor: pointer; font-size: .9rem; }
details p, .schedule { margin-top: .65rem; }
.backup-actions, .schedule { display: flex; flex-wrap: wrap; gap: .75rem; }
.backup-actions > div { flex: 1 1 17rem; padding: .8rem; background: var(--paper-muted); border-radius: .75rem; }
.schedule label { font-size: .825rem; max-width: 10rem; }
input, select { display: block; width: 100%; margin-top: .25rem; }
code { display: inline-block; overflow-wrap: anywhere; user-select: all; font-size: .8rem; margin-right: .5rem; }
.cron { display: block; white-space: normal; margin: .65rem 0; }
button { margin-top: .4rem; }
</style>
