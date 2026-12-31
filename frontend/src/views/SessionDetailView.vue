<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import { auth } from '../store'
import { parseEntSegments } from '../entmark'
import { SESSIONS_PATH } from '../routePaths'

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
  expanded.value = {}
  try {
    const data = await api.session(id)
    if (id !== sessionId.value) return // 已切换到别的会话
    traces.value = data.traces ?? []
    autoExpandIfOnlyProcess(traces.value)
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

// 预览弹窗状态：图片 / 文本 / 二进制三个分支字段一致，只有 kind 与 text 不同。
function _previewState(kind, url, text, name) {
  return { visible: true, loading: false, kind, url, text, name }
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
      mediaPreview.value = _previewState('image', objectUrl, '', seg.name)
    } else if (isPreviewableText(seg.mime)) {
      // 上限保护：超大文本不整体渲染
      const text = blob.size <= 2 * 1024 * 1024 ? await blob.text() : '（文本超过 2 MB，请下载后查看）'
      mediaPreview.value = _previewState('text', objectUrl, text, seg.name)
    } else {
      mediaPreview.value = _previewState('binary', objectUrl, '', seg.name)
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

// ── 附件展示：文本流里不再混入小芯片，附件独立成行平铺卡片 ──
// messageParts() 把含标记的文本拆成「正文片段 + 附件列表」两部分，
// 附件在消息卡片底部像邮件附件一样逐个平铺，扫描对话时一眼可见。
// ── 完整性提示 ──
// 审计台展示"用户提问 / 模型回答"完全依赖携带 langfuse.observation.input/output 的
// 回合 span。若一条 trace 下只有工具 span，说明上游（Agent）没有上报这一轮的对话
// 正文——不是审计台漏显示。这里显式标注，避免审计员误判。
function hasConversationContent(trace) {
  // 工具 span 也带 input/output（入参 / 返回值），但那不是对话正文；只认非工具 span。
  return (trace.observations || []).some(
    (o) => !String(o.type || '').toLowerCase().startsWith('tool') && (o.input || o.output)
  )
}

// ── 对话正文 vs 过程记录 ──
// 审计员首先要看“用户问了什么、模型答了什么、带了什么附件”；工具调用和思考过程
// 是支撑材料，数量多、篇幅长，默认收起，点击才展开。
function isProcessObservation(o) {
  const type = String(o.type || '').toLowerCase()
  const name = String(o.name || '').toLowerCase()
  return type.startsWith('tool') || name.startsWith('think') || name.includes('reasoning') || name === 'skill'
}

function conversationObservations(trace) {
  return (trace.observations || []).filter((o) => !isProcessObservation(o))
}

function processObservations(trace) {
  return (trace.observations || []).filter(isProcessObservation)
}

function processKind(o) {
  const name = String(o.name || '').toLowerCase()
  if (name.startsWith('think') || name.includes('reasoning')) return '思考'
  return 'TOOL'
}

// 每条 trace 独立记录展开状态；默认收起。
const expanded = ref({})
function toggleProcess(traceId) {
  expanded.value = { ...expanded.value, [traceId]: !expanded.value[traceId] }
}

// 一条 trace 只有过程记录、没有任何对话正文时，过程就是它的全部内容：
// 这时默认展开，否则该卡片除提示外一片空白。
function autoExpandIfOnlyProcess(traces) {
  const next = { ...expanded.value }
  for (const t of traces) {
    if (!(t.trace_id in next) && conversationObservations(t).length === 0 && processObservations(t).length > 0) {
      next[t.trace_id] = true
    }
  }
  expanded.value = next
}

// 工具 span 的 input 若上游直接 ToString() 了 .NET 对象，会以类型名形式出现；
// 识别后显示为占位说明，而不是一串对审计员无意义的类型签名。
function isUnserializedDotNetObject(text) {
  return typeof text === 'string' && /^System\.Collections\.Generic\./.test(text.trim())
}
function messageParts(text) {
  const segs = parseEntSegments(text)
  return {
    text: segs.filter((s) => s.type !== 'media'),
    media: segs.filter((s) => s.type === 'media')
  }
}

function mediaIcon(mime) {
  const m = mime || ''
  if (m.startsWith('image/')) return '🖼'
  if (m.startsWith('audio/')) return '🎵'
  if (m.startsWith('video/')) return '🎬'
  if (m.startsWith('text/')) return '📄'
  if (m.includes('pdf')) return '📕'
  if (m.includes('zip') || m.includes('compressed') || m.includes('tar')) return '🗜'
  if (m.includes('json') || m.includes('xml') || m.includes('sheet') || m.includes('excel') || m.includes('word')) return '📊'
  return '📦'
}

function mediaState(seg) {
  if (seg.url === '-') return { label: '未入审计存档', cls: 'att-st-none' }
  if (auth.isAdmin) return { label: '点击查看（留痕）', cls: 'att-st-admin' }
  return { label: '管理员可查看', cls: 'att-st-user' }
}

async function copyMediaText() {
  try {
    await navigator.clipboard.writeText(mediaPreview.value.text || '')
    ElMessage.success('已复制到剪贴板')
  } catch {
    window.prompt('请手动复制：', mediaPreview.value.text || '')
  }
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

    <router-link class="back-link" :to="SESSIONS_PATH">← 返回会话列表</router-link>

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

      <el-alert
        v-if="!hasConversationContent(t)"
        type="warning"
        :closable="false"
        show-icon
        class="content-warning"
        title="此记录未包含用户提问与模型回答"
        description="该会话仅上报了工具调用，对话正文未被上游 Agent 写入审计链路。下方为工具的入参与返回结果，不是用户提问或模型回答。"
      />

      <!-- 对话正文：用户提问 / 模型回答 / 附件。默认展开，审计员一眼看到“聊了什么”。 -->
      <div v-for="o in conversationObservations(t)" :key="o.id || o.name" class="observation">
        <p class="obs-head">
          <span class="obs-kind-label">{{ o.type }}</span>
          <span class="obs-name">{{ o.name }}</span>
          <span v-if="o.latency_ms" class="text-secondary small">{{ o.latency_ms }}ms</span>
        </p>

        <!-- 用户输入：蓝色系；附件不混入正文，在消息底部独立成行平铺 -->
        <div v-if="o.input" class="msg msg-user">
          <div class="msg-label label-user">用户</div>
          <div class="msg-body">
            <template v-for="(seg, idx) in messageParts(o.input).text" :key="'i' + idx">
              <span v-if="seg.type === 'text' && isUnserializedDotNetObject(seg.text)" class="ent-chip" title="上游以 .NET 类型名上报，参数内容未被序列化">
                [未序列化的参数对象]
              </span>
              <span v-else-if="seg.type === 'text'">{{ seg.text }}</span>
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
            <div v-if="messageParts(o.input).media.length" class="attachment-bar">
              <button
                v-for="seg in messageParts(o.input).media"
                :key="seg.url + seg.name"
                class="attachment-tile"
                :class="{ 'is-clickable': seg.url !== '-' && auth.isAdmin }"
                @click="openMedia(seg)"
              >
                <span class="att-icon">{{ mediaIcon(seg.mime) }}</span>
                <span class="att-info">
                  <span class="att-name">{{ seg.name }}</span>
                  <span class="att-meta">{{ seg.mime }} · {{ fmtBytes(seg.bytes) }}</span>
                </span>
                <span class="att-state" :class="mediaState(seg).cls">{{ mediaState(seg).label }}</span>
              </button>
            </div>
          </div>
        </div>

        <!-- 模型回复：紫色系 -->
        <div v-if="o.output" class="msg msg-agent">
          <div class="msg-label label-agent">模型</div>
          <div class="msg-body">
            <template v-for="(seg, idx) in messageParts(o.output).text" :key="'o' + idx">
              <span v-if="seg.type === 'text'">{{ seg.text }}</span>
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
            <div v-if="messageParts(o.output).media.length" class="attachment-bar">
              <button
                v-for="seg in messageParts(o.output).media"
                :key="seg.url + seg.name"
                class="attachment-tile"
                :class="{ 'is-clickable': seg.url !== '-' && auth.isAdmin }"
                @click="openMedia(seg)"
              >
                <span class="att-icon">{{ mediaIcon(seg.mime) }}</span>
                <span class="att-info">
                  <span class="att-name">{{ seg.name }}</span>
                  <span class="att-meta">{{ seg.mime }} · {{ fmtBytes(seg.bytes) }}</span>
                </span>
                <span class="att-state" :class="mediaState(seg).cls">{{ mediaState(seg).label }}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- 过程记录：工具调用 / 思考过程。默认收起，点击才展开，避免淹没对话正文。 -->
      <div v-if="processObservations(t).length" class="process-block">
        <button
          class="process-toggle"
          type="button"
          :aria-expanded="expanded[t.trace_id] ? 'true' : 'false'"
          @click="toggleProcess(t.trace_id)"
        >
          <span class="process-caret" :class="{ 'is-open': expanded[t.trace_id] }">▸</span>
          工具调用 / 思考过程（{{ processObservations(t).length }} 条）
          <span class="text-secondary small">{{ expanded[t.trace_id] ? '点击收起' : '点击展开' }}</span>
        </button>
        <div v-if="expanded[t.trace_id]" class="process-body">
          <div v-for="o in processObservations(t)" :key="'p-' + (o.id || o.name)" class="observation is-process">
            <p class="obs-head">
              <span class="obs-kind-label">{{ processKind(o) }}</span>
              <span class="obs-name">{{ o.name }}</span>
              <span v-if="o.latency_ms" class="text-secondary small">{{ o.latency_ms }}ms</span>
            </p>

            <div v-if="o.input" class="msg msg-user is-process-input">
              <div class="msg-label label-user">入参</div>
              <div class="msg-body">
                <template v-for="(seg, idx) in messageParts(o.input).text" :key="'pi' + idx">
                  <span v-if="seg.type === 'text' && isUnserializedDotNetObject(seg.text)" class="ent-chip" title="上游以 .NET 类型名上报，参数内容未被序列化">
                    [未序列化的参数对象]
                  </span>
                  <span v-else-if="seg.type === 'text'">{{ seg.text }}</span>
                  <span v-else-if="revealed[seg.entityId]" class="ent-revealed">{{ revealed[seg.entityId] }}</span>
                  <button v-else class="ent-chip" :title="seg.entityType" @click="onChipClick(seg)">{{ seg.mask }}</button>
                </template>
              </div>
            </div>

            <div v-if="o.output" class="msg msg-agent is-process-output">
              <div class="msg-label label-agent">返回</div>
              <div class="msg-body">
                <template v-for="(seg, idx) in messageParts(o.output).text" :key="'po' + idx">
                  <span v-if="seg.type === 'text'">{{ seg.text }}</span>
                  <span v-else-if="revealed[seg.entityId]" class="ent-revealed">{{ revealed[seg.entityId] }}</span>
                  <button v-else class="ent-chip" :title="seg.entityType" @click="onChipClick(seg)">{{ seg.mask }}</button>
                </template>
              </div>
            </div>
          </div>
        </div>
      </div>
    </el-card>

    <el-dialog
      :model-value="mediaPreview.visible"
      :title="mediaPreview.name"
      width="760px"
      top="6vh"
      @update:model-value="(v) => { if (!v) closeMedia() }"
      @close="closeMedia"
    >
      <div v-loading="mediaPreview.loading" class="media-preview">
        <el-image
          v-if="mediaPreview.kind === 'image'"
          :src="mediaPreview.url"
          :alt="mediaPreview.name"
          :preview-src-list="[mediaPreview.url]"
          :initial-index="0"
          fit="contain"
          class="media-image"
          hide-on-click-modal
        />
        <div v-else-if="mediaPreview.kind === 'text'" class="media-text-wrap">
          <pre class="media-text">{{ mediaPreview.text }}</pre>
        </div>
        <div v-else-if="mediaPreview.kind === 'binary'" class="media-binary">
          <p class="small text-secondary">该类型不支持在线预览，可下载后查看。</p>
        </div>
      </div>
      <template #footer>
        <div class="media-footer">
          <span class="media-footer-note" v-if="!mediaPreview.loading && mediaPreview.kind">
            本次查看已记录到审计日志
          </span>
          <span class="media-footer-actions">
            <el-button v-if="mediaPreview.kind === 'text'" size="small" @click="copyMediaText">复制文本</el-button>
            <a
              v-if="mediaPreview.url && mediaPreview.kind !== 'text'"
              :href="mediaPreview.url"
              :download="mediaPreview.name"
            >
              <el-button type="primary" size="small">下载</el-button>
            </a>
            <el-button size="small" @click="closeMedia">关闭</el-button>
          </span>
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.page-title .mono { font-size: 20px; }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 0.92em; }

/* ── 附件卡片：像邮件附件一样独立成行平铺，一眼可见 ── */
.attachment-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px dashed #e2e8f0;
}
.attachment-tile {
  display: flex;
  align-items: center;
  gap: 10px;
  max-width: 100%;
  padding: 8px 12px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #fbfdff;
  cursor: default;
  text-align: left;
  font: inherit;
}
.attachment-tile.is-clickable {
  cursor: pointer;
  border-color: #c7d2fe;
  background: #f8faff;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.attachment-tile.is-clickable:hover {
  border-color: #818cf8;
  background: #eef2ff;
}
.att-icon { font-size: 20px; line-height: 1; }
.att-info { display: flex; flex-direction: column; min-width: 0; }
.att-name {
  font-weight: 600;
  font-size: 13px;
  color: #1e293b;
  max-width: 320px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.att-meta { font-size: 11.5px; color: #94a3b8; margin-top: 2px; }
.att-state { font-size: 11.5px; white-space: nowrap; align-self: center; }
.att-st-admin { color: #4f46e5; }
.att-st-user { color: #94a3b8; }
.att-st-none { color: #d97706; }

.media-preview { display: flex; flex-direction: column; gap: 12px; min-height: 120px; }
.media-image { max-width: 100%; max-height: 68vh; display: block; margin: 0 auto; }
.media-text-wrap { margin: 0; }
.media-text {
  background: #f8fafc; border: 1px solid #eef2f6; border-radius: 8px;
  padding: 12px 16px; margin: 0; white-space: pre-wrap; word-break: break-all;
  max-height: 68vh; overflow: auto; font-size: 13px; color: #334155;
}
.media-binary { text-align: center; padding: 16px 0; }
.media-footer { display: flex; justify-content: space-between; align-items: center; width: 100%; }
.media-footer-note { font-size: 12px; color: #94a3b8; }
.media-footer-actions { display: flex; gap: 8px; }
.meta-line { color: #475569; font-size: 13px; margin: 0 0 6px; }
.content-warning { margin: 0 0 8px; width: auto; }

/* ── 过程记录折叠区：对话正文在前，工具/思考默认收起 ── */
.process-block { margin-top: 12px; border-top: 1px dashed var(--el-border-color); padding-top: 8px; }
.process-toggle {
  display: flex; align-items: center; gap: 8px; width: 100%;
  padding: 6px 4px; border: 0; background: transparent; cursor: pointer;
  color: var(--el-text-color-primary); font-size: 13px; text-align: left;
}
.process-toggle:hover { color: var(--el-color-primary); }
.process-caret { display: inline-block; transition: transform 0.15s; font-size: 12px; }
.process-caret.is-open { transform: rotate(90deg); }
.process-body { padding: 4px 0 0 12px; border-left: 2px solid var(--el-fill-color); margin-left: 6px; }
.observation.is-process .obs-head { margin: 12px 0 6px; }
.is-process .msg { opacity: 0.92; }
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
