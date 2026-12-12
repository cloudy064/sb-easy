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
        <label>{{ text('服务器时间', 'Server time') }}<input v-model="time" type="time" /></label>
        <label>{{ text('保留份数', 'Copies to retain') }}<input v-model.number="keep" type="number" min="1" step="1" /></label>
      </div>
      <template v-if="cron">
        <p class="text-sm text-muted">{{ text('将示例目录换成项目实际目录，再将这一行加入服务器的 crontab。此处仅生成命令。',
          'Replace the example directory with your project path and add the line to the server’s crontab. This form only generates the command.') }}</p>
        <code class="cron">{{ cron }}</code>
        <button class="btn-secondary btn-sm" type="button" @click="copy(cron)">{{ text('复制定时任务', 'Copy schedule') }}</button>
      </template>
      <p v-else role="alert">{{ text('请选择时间并输入正整数。', 'Choose a time and enter a positive whole number.') }}</p>
    </details>
    <details>
      <summary>{{ text('校验与恢复', 'Verify and restore') }}</summary>
      <p class="text-sm text-muted">{{ text('将示例文件名替换为备份路径，并保留同名 .sha256 文件。恢复命令只会创建新目录，原数据库保持运行。',
        'Substitute your archive path and keep its .sha256 file alongside it. Restore creates a new directory and leaves the live database untouched.') }}</p>
      <code class="cron">./scripts/backup.sh verify backups/FILE.db.gz<br />./scripts/backup.sh restore backups/FILE.db.gz --into ./data/recovered</code>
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
const commands = computed(() => [
  { label: text('在线备份', 'Back up online'), command: './scripts/backup.sh' },
  { label: text('校验最近一份备份', 'Check latest backup'), command: './scripts/backup.sh status' },
])
const cron = computed(() => {
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time.value) || !Number.isSafeInteger(keep.value) || keep.value < 1) return ''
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
.schedule input { display: block; width: 100%; margin-top: .25rem; }
code { display: inline-block; overflow-wrap: anywhere; user-select: all; font-size: .8rem; margin-right: .5rem; }
.cron { display: block; white-space: normal; margin: .65rem 0; }
button { margin-top: .4rem; }
</style>
