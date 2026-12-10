<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import { auth } from '../store'

const loading = ref(true)
const entries = ref([])
const total = ref(0)
const page = ref(1)
const totalPages = ref(1)
const maxVisible = ref(200)
const verification = ref(null)
const zoneLabel = ref('CST+08:00')

const q = ref('')
const range = ref(null)
const role = ref('')
const action = ref('')
const jumpTo = ref('')

const fromTs = computed(() => (range.value?.[0] ?? ''))
const toTs = computed(() => (range.value?.[1] ?? ''))

// 请求序号：同 SessionsView，只有最后一次请求的结果会被采用。
let requestSeq = 0

async function load() {
  loading.value = true
  const my = ++requestSeq
  try {
    const data = await api.auditLog({
      page: page.value,
      q: q.value,
      from_ts: fromTs.value,
      to_ts: toTs.value,
      role: role.value,
      action: action.value
    })
    if (my !== requestSeq) return
    entries.value = data.entries ?? []
    total.value = data.total ?? 0
    totalPages.value = data.total_pages ?? 1
    page.value = data.page ?? 1
    maxVisible.value = data.max_visible ?? 200
    verification.value = data.verification ?? null
    zoneLabel.value = data.display_zone_label ?? zoneLabel.value
  } catch (err) {
    if (my === requestSeq) ElMessage.error(err.message || '加载审计日志失败')
  } finally {
    if (my === requestSeq) loading.value = false
  }
}

function search() {
  page.value = 1
  load()
}

function reset() {
  q.value = ''
  range.value = null
  role.value = ''
  action.value = ''
  page.value = 1
  load()
}

function jump() {
  const n = parseInt(jumpTo.value, 10)
  if (!n || n < 1 || n > totalPages.value) {
    ElMessage.warning(`请输入 1 ~ ${totalPages.value} 之间的页码`)
    return
  }
  jumpTo.value = ''
  page.value = n
  load()
}

// ── 审计日志的人类可读化：动作列与详情列不再直接展示原始代码/JSON ──
const ACTION_LABELS = {
  LOGIN: '登录审计台',
  ADMIN_LOGIN: '登录管理员',
  ADMIN_LOGOUT: '退出管理员',
  ADMIN_LOGIN_FAILED: '管理员登录失败',
  ADMIN_LOGIN_BLOCKED: '管理员登录被拒（冷却中）',
  ADMIN_LOGIN_REFUSED: '管理员登录被拒（测试账号）',
  SESSION_VIEWED: '查看会话详情',
  ENTITY_REVEAL_REQUESTED: '请求查看脱敏原文',
  ENTITY_REVEALED: '查看脱敏原文',
  ENTITY_REVEAL_FAILED: '查看脱敏原文失败',
  DECRYPT_PERFORMED: '解密实体（服务操作）',
  MEDIA_DECRYPT_PERFORMED: '解密查看附件',
  RETENTION_RUN: '保留期清理任务'
}

const DETAIL_KEY_LABELS = {
  session_user: '会话用户',
  entity_id: '实体编号',
  entity_type: '实体类型',
  object_id: '对象',
  object_type: '对象类型',
  retry_after_seconds: '需等待（秒）',
  unlock_minutes: '解锁时长（分钟）',
  cooldown_minutes: '冷却时长（分钟）',
  reason: '原因',
  trace_id: 'trace',
  session_id: '会话',
  via: '登录方式',
  deleted_traces: '删除 trace 数',
  expired_entities: '过期实体数',
  error: '错误'
}

function actionLabel(action) {
  return ACTION_LABELS[action] || action
}

function actionRaw(action) {
  // 已知动作不需要再展示英文代码；未知动作本身就是要看的内容
  return ACTION_LABELS[action] ? action : ''
}

function detailLines(row) {
  const d = row.detail
  if (!d || typeof d !== 'object') return []
  return Object.entries(d)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => ({
      label: DETAIL_KEY_LABELS[k] || k,
      value: typeof v === 'object' ? JSON.stringify(v) : String(v)
    }))
}

function rawDetail(row) {
  return row.detail && typeof row.detail === 'object'
    ? JSON.stringify(row.detail, null, 2)
    : String(row.detail ?? '')
}

onMounted(() => {
  if (!auth.isAdmin) return
  load()
})

// 管理员到期/退出后立刻清掉已加载的日志，不让管理员数据留在页面上。
watch(() => auth.isAdmin, (isAdmin) => {
  if (!isAdmin) {
    entries.value = []
    verification.value = null
    total.value = 0
  }
})
</script>

<template>
  <div class="page" v-loading="loading">
    <h1 class="page-title">审计日志</h1>
    <p class="page-sub">
      共 {{ total }} 条，显示第 {{ page }}/{{ totalPages }} 页（每页 10 条）。
      时间均为 {{ zoneLabel }}（存储使用 UTC）。日志按哈希链追加写入，任何删改都会被发现。
    </p>

    <el-card shadow="never" class="filter-card">
      <div class="filters">
        <el-input
          v-model="q"
          placeholder="账号 / 动作 / 对象"
          clearable
          style="width: 220px"
          @keyup.enter="search"
        />
        <el-date-picker
          v-model="range"
          type="datetimerange"
          range-separator="至"
          start-placeholder="开始时间"
          end-placeholder="结束时间"
          value-format="YYYY-MM-DDTHH:mm:ss"
          style="width: 340px"
        />
        <el-select v-model="role" placeholder="角色" clearable style="width: 130px">
          <el-option label="普通用户" value="user" />
          <el-option label="管理员" value="admin" />
          <el-option label="服务" value="service" />
        </el-select>
        <el-input
          v-model="action"
          placeholder="如 ADMIN_LOGIN"
          clearable
          style="width: 170px"
          @keyup.enter="search"
        />
        <el-button type="primary" @click="search">搜索</el-button>
        <el-button @click="reset">重置</el-button>
      </div>
    </el-card>

    <el-alert
      v-if="verification"
      :type="verification.ok ? 'success' : 'error'"
      :closable="false"
      show-icon
      class="chain-alert"
      :title="verification.ok ? '哈希链完整' : `哈希链异常（第 ${verification.first_bad_seq} 条）`"
      :description="`共校验 ${verification.entries} 条记录`"
    />

    <el-table :data="entries" stripe class="log-table">
      <el-table-column label="时间" min-width="170">
        <template #default="{ row }">
          <span class="mono text-secondary">{{ row.ts_display }}</span>
        </template>
      </el-table-column>
      <el-table-column label="账号" min-width="140">
        <template #default="{ row }">
          <span class="mono">{{ row.actor }}</span>
        </template>
      </el-table-column>
      <el-table-column label="角色" width="110">
        <template #default="{ row }">
          <span>{{ row.role_label }}</span>
        </template>
      </el-table-column>
      <el-table-column label="动作" min-width="150">
        <template #default="{ row }">
          <div>{{ actionLabel(row.action) }}</div>
          <div v-if="actionRaw(row.action)" class="text-muted action-code">{{ row.action }}</div>
        </template>
      </el-table-column>
      <el-table-column prop="object_type" label="对象类型" width="95">
        <template #default="{ row }">
          <span class="small">{{ row.object_type || '-' }}</span>
        </template>
      </el-table-column>
      <el-table-column label="对象" min-width="150">
        <template #default="{ row }">
          <div class="mono object-id" :title="row.object_id">{{ row.object_id || '-' }}</div>
        </template>
      </el-table-column>
      <el-table-column label="详情" min-width="280">
        <template #default="{ row }">
          <div v-if="detailLines(row).length" class="detail-block">
            <div v-for="(line, i) in detailLines(row)" :key="i" class="detail-line">
              <span class="detail-k">{{ line.label }}</span>
              <span class="mono detail-v" :title="line.value">{{ line.value }}</span>
            </div>
            <el-popover placement="top" :width="420" trigger="click">
              <template #reference>
                <el-button link size="small" class="raw-toggle">原始 JSON</el-button>
              </template>
              <pre class="detail-raw">{{ rawDetail(row) }}</pre>
            </el-popover>
          </div>
          <span v-else class="text-muted">-</span>
        </template>
      </el-table-column>
    </el-table>

    <div class="pager-wrap">
      <!-- 同会话列表：用后端钳制后的页数，超限时第 20 页即终点 -->
      <el-pagination
        v-model:current-page="page"
        :page-count="totalPages"
        :page-size="10"
        layout="prev, pager, next"
        background
        @current-change="load"
      />
      <form class="jump-form" @submit.prevent="jump">
        <span class="jump-label">跳至第</span>
        <el-input v-model="jumpTo" class="jump-input" placeholder="页码" />
        <span class="jump-label">页</span>
        <el-button type="primary" plain size="small" native-type="submit">跳转</el-button>
      </form>
    </div>
  </div>
</template>

<style scoped>
.filter-card { margin-bottom: 16px; }
.filters { display: flex; gap: 12px; align-items: flex-end; flex-wrap: wrap; }
.chain-alert { margin-bottom: 16px; }
.log-table { --el-table-row-hover-bg-color: #f8fafc; }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 0.9em; }
.small { font-size: 12.5px; }
.text-secondary { color: #64748b; }
.text-muted { color: #94a3b8; }
.pager-wrap { display: flex; justify-content: center; align-items: center;
  gap: 10px; margin-top: 20px; }
.jump-form { display: flex; align-items: center; gap: 4px; }
.jump-label { font-size: 13px; color: #475569; }
.jump-input { width: 64px; }
.jump-input :deep(.el-input__inner) { text-align: center; }

/* ── 审计日志可读化 ── */
.action-code { font-size: 11px; font-family: ui-monospace, Consolas, monospace; }
.object-id {
  max-width: 220px; overflow: hidden; text-overflow: ellipsis;
  white-space: nowrap; color: #475569;
}
.detail-block { display: flex; flex-direction: column; gap: 2px; }
.detail-line { display: flex; gap: 8px; align-items: baseline; font-size: 12.5px; }
.detail-k { color: #64748b; flex: none; }
.detail-v {
  color: #334155; max-width: 340px; overflow: hidden;
  text-overflow: ellipsis; white-space: nowrap;
}
.raw-toggle { padding: 0; margin-top: 4px; font-size: 12px; }
.detail-raw {
  margin: 0; max-height: 300px; overflow: auto; font-size: 12px;
  white-space: pre-wrap; word-break: break-all; background: #f8fafc;
  border: 1px solid #eef2f6; border-radius: 6px; padding: 10px 12px;
}
</style>
