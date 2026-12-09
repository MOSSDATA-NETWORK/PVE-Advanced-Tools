/**
 * 安全 Markdown 渲染器（专用于 AI 助手回复）：
 * 1. 先强制 HTML 转义，彻底杜绝原始 HTML / XSS；
 * 2. 强制拦截所有 Markdown 远程图片（![alt](url)），防提示词注入借图片请求外泄数据；
 * 3. 链接仅放行 http:// 与 https://，过滤 javascript: / data:；
 * 4. 支持标题、代码块、行内代码、加粗、斜体、列表、引用和表格。
 */

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function renderInline(escaped: string): string {
  // 1. 拦截所有 Markdown 图片语法，绝不生成 <img>
  let s = escaped.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_m, alt) => {
    const label = (alt || '外部图片').slice(0, 32)
    return `<span class="ai-blocked-img">[已拦截外部图片: ${label}]</span>`
  })

  // 2. 行内代码（先占位保护内部字符不被加粗/斜体误匹配）
  const codeSpans: string[] = []
  s = s.replace(/`([^`\n]+)`/g, (_m, code) => {
    const idx = codeSpans.length
    codeSpans.push(`<code>${code}</code>`)
    return `\u0000CODE${idx}\u0000`
  })

  // 3. 安全链接：仅放行 https:// 或 http://，并占位保护防止 URL 里的 * 被斜体正则撕裂标签
  const linkSpans: string[] = []
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_m, text, url) => {
    const idx = linkSpans.length
    linkSpans.push(`<a href="${url}" target="_blank" rel="noopener noreferrer">${text}</a>`)
    return `\u0000LINK${idx}\u0000`
  })

  // 4. 加粗与斜体
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')

  // 5. 还原链接与行内代码
  s = s.replace(/\u0000LINK(\d+)\u0000/g, (_m, idx) => linkSpans[Number(idx)] || '')
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeSpans[Number(idx)] || '')
  return s
}

const RE_FENCE = /^```([a-zA-Z0-9_-]*)\s*$/
const RE_HR = /^\s*(?:---+|___+|\*\*\*+)\s*$/
const RE_HEADING = /^(#{1,4})\s+(.+)$/
const RE_TABLE_SEP = /^\s*\|?[\s:-]+\|[\s|:-]*$/
const RE_UL = /^\s*[-*+]\s+/
const RE_OL = /^\s*\d+\.\s+/

function isBlockOpener(lines: string[], idx: number): boolean {
  const line = lines[idx]
  if (!line || !line.trim()) return true
  if (RE_FENCE.test(line)) return true
  if (RE_HR.test(line)) return true
  if (RE_HEADING.test(line)) return true
  if (line.includes('|') && idx + 1 < lines.length && RE_TABLE_SEP.test(lines[idx + 1])) return true
  if (line.startsWith('>')) return true
  if (RE_UL.test(line)) return true
  if (RE_OL.test(line)) return true
  return false
}

export function renderSafeMarkdown(raw: string): string {
  if (!raw) return ''
  const lines = raw.replace(/\r\n/g, '\n').split('\n')
  const out: string[] = []
  let i = 0

  while (i < lines.length) {
    const startIdx = i
    const line = lines[i]

    // 围栏代码块 ```
    const fence = line.match(RE_FENCE)
    if (fence) {
      const lang = escapeHtml(fence[1] || '')
      const codeLines: string[] = []
      i++
      while (i < lines.length && !lines[i].startsWith('```')) {
        codeLines.push(escapeHtml(lines[i]))
        i++
      }
      if (i < lines.length) i++ // skip closing ```
      const langBadge = lang ? `<div class="ai-code-lang">${lang}</div>` : ''
      out.push(`<div class="ai-code-block">${langBadge}<pre><code>${codeLines.join('\n')}</code></pre></div>`)
      continue
    }

    // 空行
    if (!line.trim()) {
      i++
      continue
    }

    // 分隔线
    if (RE_HR.test(line)) {
      out.push('<hr />')
      i++
      continue
    }

    // 标题
    const h = line.match(RE_HEADING)
    if (h) {
      const level = Math.min(h[1].length + 1, 5)
      out.push(`<h${level}>${renderInline(escapeHtml(h[2]))}</h${level}>`)
      i++
      continue
    }

    // Markdown 表格
    if (line.includes('|') && i + 1 < lines.length && RE_TABLE_SEP.test(lines[i + 1])) {
      const parseRow = (r: string) =>
        r.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => renderInline(escapeHtml(c.trim())))
      const headers = parseRow(line)
      i += 2
      const bodyRows: string[][] = []
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        bodyRows.push(parseRow(lines[i]))
        i++
      }
      const thead = `<thead><tr>${headers.map(h => `<th>${h}</th>`).join('')}</tr></thead>`
      const tbody = `<tbody>${bodyRows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody>`
      out.push(`<div class="ai-md-table-wrap"><table class="ai-md-table">${thead}${tbody}</table></div>`)
      continue
    }

    // 引用块
    if (line.startsWith('>')) {
      const qLines: string[] = []
      while (i < lines.length && lines[i].startsWith('>')) {
        qLines.push(renderInline(escapeHtml(lines[i].replace(/^>\s?/, ''))))
        i++
      }
      out.push(`<blockquote>${qLines.join('<br />')}</blockquote>`)
      continue
    }

    // 无序列表
    if (RE_UL.test(line)) {
      const items: string[] = []
      while (i < lines.length && RE_UL.test(lines[i])) {
        items.push(`<li>${renderInline(escapeHtml(lines[i].replace(RE_UL, '')))}</li>`)
        i++
      }
      out.push(`<ul>${items.join('')}</ul>`)
      continue
    }

    // 有序列表
    if (RE_OL.test(line)) {
      const items: string[] = []
      while (i < lines.length && RE_OL.test(lines[i])) {
        items.push(`<li>${renderInline(escapeHtml(lines[i].replace(RE_OL, '')))}</li>`)
        i++
      }
      out.push(`<ol>${items.join('')}</ol>`)
      continue
    }

    // 普通段落：仅在遇到前面规则真正识别的块级起始行时停止；并兜底保证每轮至少推进 1 行，彻底杜绝死循环
    const pLines: string[] = []
    while (i < lines.length && !isBlockOpener(lines, i)) {
      pLines.push(renderInline(escapeHtml(lines[i])))
      i++
    }
    if (i === startIdx) {
      pLines.push(renderInline(escapeHtml(lines[i])))
      i++
    }
    out.push(`<p>${pLines.join('<br />')}</p>`)
  }

  return out.join('\n')
}
