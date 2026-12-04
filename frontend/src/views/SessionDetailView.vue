<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import { auth, setPrincipal } from '../store'
import { parseEntSegments } from '../entmark'

const route = useRoute()
// 会话 id 取响应式的路由参数：同一组件在不同会话间切换时也会重新加载。
const sessionId = computed(() => route.params.id)

const loading = ref(true)
const error = ref('')
const traces = ref([])
const zoneLabel = ref('CST+08:00')

// 脱敏芯片：管理员可查看原文；普通用户点击给提示。
const revealed = ref({}) // entityId -> plaintext

const revealable = computed(() => auth.isAdmin)

async function load() {
  loading.value = true
  error.value = ''
  const id = sessionId.value
  traces.value = []
  try {
    const data = await api.session(id)
    if (id !== sessionId.value) return // 已切换到别的会话
    traces.value = data.traces ?? []
  } catch (err) {
    if (id === sessionId.value) error.value = err.message || '加载会话失败'
  } finally {
    if (id === sessionId.value) loading.value = false
  }
}

async function reveal(entityId) {
  const result = await api.reveal(entityId)
  revealed.value = { ...revealed.value, [entityId]: result.plaintext }
}

async function onChipClick(segment) {
  if (!auth.isAdmin) {
    ElMessage.info('查看原文需要登录管理员（每次查看都会记录审计日志）')
    return
  }
  try {
    await reveal(segment.entityId)
  } catch (err) {
    ElMessage.error(err.message || '无法查看原文')
  }
}

// 附件：卡片由 parseEntSegments 解析出 type === 'media'；
// 管理员点击 → /v1/media 解密（服务端每次都写审计日志）→ 预览/下载。
const mediaPreview = ref({ visible: false, loading: false, kind: '', url: '', text: '', name: '' })

function isPreviewableText(mime) {
  return /^(text\/|application\/(json|xml|javascript|x-yaml|sql))/.test(mime || '')
}

async function openMedia(seg) {
  if (seg.url === '-') {
    ElMessage.info('该附件未进入审计存档（超过单文件大小上限），仅保留元数据。')
    return
  }
  if (!auth.isAdmin) {
    ElMessage.info('查看附件内容需要登录管理员（每次查看都会记录审计日志）')
    return
  }
  mediaPreview.value = { visible: true, loading: true, kind: '', url: '', text: '', name: seg.name }
  try {
    const resp = await fetch(
      '/v1/media?key=' + encodeURIComponent(seg.url) + '&mime=' + encodeURIComponent(seg.mime),
      { credentials: 'same-origin' }
    )
    if (!resp.ok) {
      let detail = `加载附件失败（${resp.status}）`
      try {
        const body = await resp.json()
        if (body && body.detail) detail = body.detail
      } catch { /* 非 JSON 响应 */ }
      ElMessage.error(detail)
      mediaPreview.value.visible = false
      return
    }
    const blob = await resp.blob()
    const objectUrl = URL.createObjectURL(blob)
    if ((seg.mime || '').startsWith('image/')) {
      mediaPreview.value = { visible: true, loading: false, kind: 'image', url: objectUrl, text: '', name: seg.name }
    } else if (isPreviewableText(seg.mime)) {
      // 上限保护：超大文本不整体渲染
      const text = blob.size <= 2 * 1024 * 1024 ? await blob.text() : '（文本超过 2 MB，请下载后查看）'
      mediaPreview.value = { visible: true, loading: false, kind: 'text', url: objectUrl, text, name: seg.name }
    } else {
      mediaPreview.value = { visible: true, loading: false, kind: 'binary', url: objectUrl, text: '', name: seg.name }
    }
  } catch (err) {
    ElMessage.error(err.message || '加载附件失败')
    mediaPreview.value.visible = false
  }
}

function closeMedia() {
  const url = mediaPreview.value.url
  if (url) URL.revokeObjectURL(url)
  mediaPreview.value.visible = false
}

function fmtBytes(n) {
  if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB'
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB'
  return n + ' B'
}

onMounted(load)
watch(sessionId, () => {
  revealed.value = {}
  load()
})
</script>

<template>
  <div class="page" v-loading="loading">
    <h1 class="page-title">会话 <span class="mono">{{ sessionId }}</span></h1>
    <p class="page-sub">
      敏感值以「编号 + 掩码」入库。
      <template v-if="revealable">
        点击脱敏芯片可查看原文，<strong>每次查看都会记录到审计日志</strong>。
      </template>
      <template v-else>
        查看原文请先「登录管理员」。
      </template>
    </p>

    <router-link class="back-link" to="/sessions">← 返回会话列表</router-link>

    <el-alert v-if="error" type="error" :title="error" class="mt-3" :closable="false" />

    <el-empty v-else-if="!loading && !traces.length" description="该会话没有 trace 记录" />

    <el-card
      v-for="t in traces"
      :key="t.trace_id"
      shadow="never"
      class="trace-card"
    >
      <template #header>
        <span class="pill b3 obs-tag">trace</span>
        <span class="mono">{{ t.trace_id }}</span>
        <span class="text-secondary small ms-2">{{ t.timestamp }}</span>
      </template>

      <p class="meta-line">
        用户 <span class="mono">{{ t.user_id }}</span>
        <template v-if="t.agent_tag">
          · Agent <el-tag size="small" effect="plain" type="primary">{{ t.agent_tag }}</el-tag>
        </template>
        · {{ t.name }}
      </p>

      <div v-for="o in t.observations" :key="o.id || o.name" class="observation">
        <p class="obs-head">
          <span class="obs-kind-label">{{ o.type }}</span>
          <span class="obs-name">{{ o.name }}</span>
          <span v-if="o.latency_ms" class="text-secondary small">{{ o.latency_ms }}ms</span>
        </p>

        <!-- 用户输入：蓝色系 -->
        <div v-if="o.input" class="msg msg-user">
          <div class="msg-label label-user">用户</div>
          <div class="msg-body">
            <template v-for="(seg, idx) in parseEntSegments(o.input)" :key="'i' + idx">
              <span v-if="seg.type === 'text'">{{ seg.text }}</span>
              <span v-else-if="seg.type === 'media'">
                <button
                  class="media-chip"
                  :title="seg.url === '-' ? '未入审计存档' : '点击查看附件'"
                  @click="openMedia(seg)"
                >
                  📎 {{ seg.name }}（{{ seg.mime }}，{{ fmtBytes(seg.bytes) }}）
                </button>
              </span>
              <span v-else-if="revealed[seg.entityId]" class="ent-revealed">{{ revealed[seg.entityId] }}</span>
              <button
                v-else
                class="ent-chip"
                :title="seg.entityType"
                @click="onChipClick(seg)"
              >
                {{ seg.mask }}
              </button>
            </template>
          </div>
        </div>

        <!-- 模型回复：紫色系 -->
        <div v-if="o.output" class="msg msg-agent">
          <div class="msg-label label-agent">模型</div>
          <div class="msg-body">
            <template v-for="(seg, idx) in parseEntSegments(o.output)" :key="'o' + idx">
              <span v-if="seg.type === 'text'">{{ seg.text }}</span>
              <span v-else-if="seg.type === 'media'">
                <button
                  class="media-chip"
                  :title="seg.url === '-' ? '未入审计存档' : '点击查看附件'"
                  @click="openMedia(seg)"
                >
                  📎 {{ seg.name }}（{{ seg.mime }}，{{ fmtBytes(seg.bytes) }}）
                </button>
              </span>
              <span v-else-if="revealed[seg.entityId]" class="ent-revealed">{{ revealed[seg.entityId] }}</span>
              <button
                v-else
                class="ent-chip"
                :title="seg.entityType"
                @click="onChipClick(seg)"
              >
                {{ seg.mask }}
              </button>
            </template>
          </div>
        </div>
      </div>
    </el-card>

    <el-dialog
      :model-value="mediaPreview.visible"
      :title="mediaPreview.name"
      width="720px"
      @update:model-value="(v) => { if (!v) closeMedia() }"
      @close="closeMedia"
    >
      <div v-loading="mediaPreview.loading" class="media-preview">
        <img
          v-if="mediaPreview.kind === 'image'"
          :src="mediaPreview.url"
          :alt="mediaPreview.name"
          class="media-image"
        />
        <pre v-else-if="mediaPreview.kind === 'text'" class="media-text">{{ mediaPreview.text }}</pre>
        <div v-else-if="mediaPreview.kind === 'binary'" class="media-binary">
          <p class="small text-secondary">该类型不支持在线预览，可下载后查看。</p>
          <a :href="mediaPreview.url" :download="mediaPreview.name">
            <el-button type="primary" size="small">下载附件</el-button>
          </a>
        </div>
      </div>
    </el-dialog>
  </div>
</template>

<style scoped>
.page-title .mono { font-size: 20px; }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 0.92em; }
.media-chip {
  cursor: pointer;
  border: 1px dashed #c7d2fe;
  background: #fffbeb;
  color: #92400e;
  border-radius: 6px;
  padding: 2px 10px;
  font-size: 0.92em;
  margin: 2px 4px 2px 0;
  display: inline-block;
}
.media-chip:hover { background: #fef3c7; }
.media-preview { display: flex; flex-direction: column; gap: 12px; }
.media-image { max-width: 100%; max-height: 68vh; object-fit: contain; display: block; margin: 0 auto; }
.media-text {
  background: #f8fafc; border: 1px solid #eef2f6; border-radius: 8px;
  padding: 12px 16px; margin: 0; white-space: pre-wrap; word-break: break-all;
  max-height: 68vh; overflow: auto; font-size: 13px; color: #334155;
}
.media-binary { text-align: center; padding: 16px 0; }
.meta-line { color: #475569; font-size: 13px; margin: 0 0 6px; }
.obs-head { margin: 16px 0 8px; display: flex; align-items: center; gap: 8px; }
.obs-kind-label { font-size: 11.5px; font-weight: 600; color: #94a3b8;
  text-transform: uppercase; letter-spacing: 0.04em; }
.obs-name { font-size: 13.5px; font-weight: 600; color: #1e293b; }
.obs-tag { margin-right: 8px; }
.text-secondary { color: #94a3b8; font-size: 12.5px; }
.ms-2 { margin-left: 8px; }
.mt-3 { margin-top: 12px; }
.pill.b3 { background: #eef2ff; color: #4f46e5; }
.pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
.pill.tool { background: #eef2ff; color: #4f46e5; }

/* ── 用户/模型卡片区分：左侧色条 + 标签 ── */
.observation { margin-bottom: 4px; }
.msg { position: relative; padding-left: 18px; }
.msg::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; }
.msg-user { --chip-tint: #eff6ff; }
.msg-user::before { background: #3b82f6; }
.msg-agent { --chip-tint: #f5f3ff; }
.msg-agent::before { background: #8b5cf6; }
.msg-user .msg-body { background: var(--chip-tint, #eff6ff); }
.msg-agent .msg-body { background: var(--chip-tint, #f5f3ff); }
.msg-label {
  position: absolute; top: 6px; right: 10px;
  font-size: 11px; font-weight: 600; letter-spacing: 0.04em;
}
.label-user { color: #2563eb; }
.label-agent { color: #7c3aed; }
.msg-user { padding-left: 18px; }
.msg-body { font-family: inherit; }
</style>
