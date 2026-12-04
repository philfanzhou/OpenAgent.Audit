// 脱敏标记解析：⟦TYPE#编号|掩码⟧ → 可点击的脱敏芯片；
// 附件标记：⟦MEDIA#url|文件名|mime|字节数⟧ → 附件卡片（管理员可查看原文）。
// 管理员点击后调用 /v1/reveal、/v1/media 换取原文；普通用户点击给出提示。

export const ENT_RE = /⟦([^⟧]*?)#([0-9a-fA-F]{8,})\|([^⟧]*)⟧/g
export const MEDIA_RE = /⟦MEDIA#([^⟧|]*)\|([^⟧|]*)\|([^⟧|]*)\|(\d+)⟧/g

/** 把含标记的文本拆成片段：[{ type: 'text'|'ent'|'media', ... }] */
export function parseEntSegments(text) {
  const segments = []
  const s = String(text ?? '')
  let last = 0
  for (const match of s.matchAll(MEDIA_RE)) {
    _pushText(segments, s.slice(last, match.index))
    segments.push({
      type: 'media',
      url: match[1],
      name: match[2],
      mime: match[3],
      bytes: Number(match[4])
    })
    last = match.index + match[0].length
  }
  _pushText(segments, s.slice(last))
  return segments
}

/** 文本片段里再拆出脱敏芯片。 */
function _pushText(segments, chunk) {
  if (!chunk) return
  let last = 0
  for (const match of chunk.matchAll(ENT_RE)) {
    if (match.index > last) segments.push({ type: 'text', text: chunk.slice(last, match.index) })
    segments.push({
      type: 'ent',
      entityType: match[1],
      entityId: match[2],
      mask: match[3]
    })
    last = match.index + match[0].length
  }
  if (last < chunk.length) segments.push({ type: 'text', text: chunk.slice(last) })
}

export function escapeHtml(text) {
  return String(text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}
