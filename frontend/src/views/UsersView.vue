<template>
  <div>
    <div class="page-header flex-between">
      <div>
        <h2>{{ t('page.users.title') }}</h2>
        <p class="text-sm text-muted" style="margin-top:0.25rem">{{ t('page.users.desc') }}</p>
      </div>
      <button class="btn-primary" @click="openCreate">{{ text('添加用户', 'Add User') }}</button>
    </div>

    <!-- Users -->
    <div class="card mb-6">
      <h3 class="card-title">{{ text('账户列表', 'Accounts') }}</h3>
      <div v-if="users.length === 0" class="text-sm text-muted">{{ text('暂无用户', 'No users.') }}</div>
      <div v-else class="tbl">
        <div class="tbl-row tbl-head"><span>{{ t('login.username') }}</span><span>{{ text('角色', 'Role') }}</span><span>{{ text('创建时间', 'Created') }}</span><span></span></div>
        <div v-for="u in users" :key="u.id" class="tbl-row">
          <span class="font-medium">{{ u.username }}</span>
          <span><span class="badge" :class="u.role === 'admin' ? 'badge-blue' : 'badge-gray'">{{ u.role }}</span></span>
          <span class="text-muted text-xs">{{ u.created_at }}</span>
          <span class="flex-center gap-2" style="justify-content:flex-end">
            <button class="btn-ghost btn-sm" @click="newPw = ''; pwTarget = u">{{ text('重置密码', 'Reset password') }}</button>
            <button class="btn-danger btn-sm" @click="deleteUser(u)" :disabled="u.username === auth.username">{{ t('action.delete') }}</button>
          </span>
        </div>
      </div>
    </div>

    <IdentityAccessPanel :users="users" @changed="loadUsers" />

    <!-- Audit log -->
    <div class="card">
      <div class="flex-between mb-4">
        <h3 class="card-title" style="margin:0;border:none;padding:0">{{ text('审计日志', 'Audit Log') }}</h3>
        <button class="btn-ghost btn-sm" @click="loadAudit">{{ t('action.refresh') }}</button>
      </div>
      <div v-if="audit.length === 0" class="text-sm text-muted">{{ text('暂无审计记录', 'No audit entries yet.') }}</div>
      <div v-else class="tbl">
        <div class="tbl-row audit-row tbl-head"><span>{{ text('时间', 'Time') }}</span><span>{{ text('操作人', 'Actor') }}</span><span>{{ text('操作', 'Action') }}</span><span>{{ text('对象', 'Target') }}</span></div>
        <div v-for="a in audit" :key="a.id" class="tbl-row audit-row">
          <span class="text-xs text-muted">{{ a.ts }}</span>
          <span>{{ a.actor }}</span>
          <span><span class="badge" :class="methodClass(a.action)">{{ a.action }}</span></span>
          <span class="font-mono text-xs truncate" :title="a.target">{{ a.target }}</span>
        </div>
      </div>
    </div>

    <!-- Create user -->
    <div v-if="showCreate" class="modal-overlay" @click.self="showCreate = false">
      <div class="modal">
        <h3>{{ text('添加用户', 'Add User') }}</h3>
        <form @submit.prevent="createUser">
          <div class="form-group"><label>{{ t('login.username') }}</label><input v-model="form.username" required /></div>
          <div class="form-group"><label>{{ t('login.password') }}</label><input v-model="form.password" type="password" required :placeholder="text('至少 4 个字符', 'At least 4 characters')" autocomplete="new-password" /></div>
          <div class="form-group"><label>{{ text('角色', 'Role') }}</label>
            <select v-model="form.role">
              <option value="viewer">{{ text('只读用户（仅查看）', 'viewer (read-only)') }}</option>
              <option value="operator">{{ text('操作员（操作设备）', 'operator (device operations)') }}</option>
              <option value="admin">{{ text('管理员（全部权限）', 'admin (full access)') }}</option>
            </select>
          </div>
          <p v-if="createErr" class="text-sm" style="color:var(--bad)">{{ createErr }}</p>
          <div class="modal-actions">
            <button type="button" class="btn-secondary" @click="showCreate = false">{{ t('action.cancel') }}</button>
            <button type="submit" class="btn-primary">{{ text('创建', 'Create') }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Reset password -->
    <div v-if="pwTarget" class="modal-overlay" @click.self="pwTarget = null">
      <div class="modal">
        <h3>{{ text('重置密码', 'Reset password') }} · {{ pwTarget.username }}</h3>
        <form @submit.prevent="resetPassword">
          <div class="form-group"><label>{{ text('新密码', 'New password') }}</label><input v-model="newPw" type="password" required :placeholder="text('至少 4 个字符', 'At least 4 characters')" autocomplete="new-password" /></div>
          <div class="modal-actions">
            <button type="button" class="btn-secondary" @click="pwTarget = null">{{ t('action.cancel') }}</button>
            <button type="submit" class="btn-primary">{{ text('更新', 'Update') }}</button>
          </div>
        </form>
      </div>
    </div>

    <div v-if="toast" class="toast"><div class="toast-item" :class="toastCls">{{ toast }}</div></div>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import IdentityAccessPanel from '../components/IdentityAccessPanel.vue'
import { useI18n } from '../composables/i18n'
import { ref, onMounted } from 'vue'
import client from '../api/client'
import { useAuthStore } from '../stores/auth'

interface User { id: string; username: string; role: string; created_at: string }
interface Audit { id: number; ts: string; actor: string; action: string; target: string }

const { t, text } = useI18n()
const auth = useAuthStore()
const users = ref<User[]>([])
const audit = ref<Audit[]>([])
const showCreate = ref(false)
const form = ref({ username: '', password: '', role: 'viewer' })
const createErr = ref('')
const pwTarget = ref<User | null>(null)
const newPw = ref('')
const toast = ref('')
const toastCls = ref('toast-success')

function notify(msg: string, ok = true) {
  toast.value = msg
  toastCls.value = ok ? 'toast-success' : 'toast-error'
  setTimeout(() => (toast.value = ''), 2400)
}

async function loadUsers() {
  const { data } = await client.get('/users')
  users.value = data
}
async function loadAudit() {
  const { data } = await client.get('/users/audit')
  audit.value = data
}

function openCreate() {
  form.value = { username: '', password: '', role: 'viewer' }
  createErr.value = ''
  showCreate.value = true
}

async function createUser() {
  createErr.value = ''
  try {
    await client.post('/users', form.value)
    showCreate.value = false
    form.value.password = ''
    await loadUsers()
    notify(text('已创建用户，可在下方分配设备权限。', 'User created. Assign device access below.'))
  } catch (e: any) {
    createErr.value = e.response?.data?.error || text('创建用户失败', 'Failed to create user')
  }
}

async function deleteUser(u: User) {
  if (!window.confirm(text(`确定删除用户「${u.username}」？`, `Delete user ${u.username}?`))) return
  try {
    await client.delete(`/users/${u.id}`)
    await loadUsers()
    notify(text('用户已删除', 'User deleted'))
  } catch (e: any) {
    notify(e.response?.data?.error || text('删除失败', 'Delete failed'), false)
  }
}

async function resetPassword() {
  if (!pwTarget.value) return
  try {
    await client.post(`/users/${pwTarget.value.id}/password`, { password: newPw.value })
    pwTarget.value = null
    newPw.value = ''
    notify(text('密码已更新', 'Password updated'))
  } catch (e: any) {
    notify(e.response?.data?.error || text('更新失败', 'Update failed'), false)
  }
}

function methodClass(m: string) {
  if (m === 'DELETE') return 'badge-red'
  if (m === 'POST') return 'badge-green'
  return 'badge-yellow'
}

onMounted(() => { loadUsers(); loadAudit() })

useWorkspace((ui, classic) => ({
  screen: 'users',
  stats: ['admin', 'operator', 'viewer'].map(role =>
    ({ label: role, value: String(users.value.filter(u => u.role === role).length) })),
  actions: [
    ui.action('create', text('添加用户','Add user'), () => { classic(); openCreate() }, { primary: true }),
    ui.action('refresh', text('刷新','Refresh'), () => Promise.all([loadUsers(), loadAudit()])),
    ui.action('audit', text('权限与审计','Access & audit'), classic),
  ],
  action: text('重置密码','Reset password'), searchable: true,
  rows: users.value.map(u => ui.row('user:' + u.id, displayName(u.username), () => {
    classic(); newPw.value = ''; pwTarget.value = u
  }, { group: u.role })),
}))
</script>

<style scoped>
.card-title {
  font-size: 0.88rem; font-weight: 650; color: var(--ink-primary);
  margin-bottom: 0.85rem; padding-bottom: 0.65rem; border-bottom: 1px solid var(--paper-border);
}
.tbl { font-size: 0.85rem; }
.tbl-row {
  display: grid;
  grid-template-columns: 1.5fr 1fr 1.5fr 1.5fr;
  gap: 0.75rem; align-items: center;
  padding: 0.5rem 0; border-bottom: 1px solid var(--paper-border);
}
.audit-row { grid-template-columns: 1.6fr 1fr 0.8fr 2.4fr; }
.tbl-row > span { min-width: 0; overflow-wrap: anywhere; }
.tbl-head { font-weight: 600; color: var(--ink-muted); text-transform: uppercase; font-size: 0.65rem; letter-spacing: 0.04em; }
.font-medium { font-weight: 550; }
@media (max-width: 700px) {
  .tbl-head { display: none; }
  .tbl-row { grid-template-columns: minmax(0, 1fr) auto; padding: 1rem 0; gap: .5rem; }
  .tbl-row:last-child { padding-bottom: 0; border-bottom: 0; }
  .tbl-row > span:nth-child(3), .tbl-row > span:last-child { grid-column: 1 / -1; }
  .tbl-row .flex-center { flex-wrap: wrap; }
  .tbl-row button { min-height: 40px; }
}
</style>
