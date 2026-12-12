// 会话列表与审计日志列表共用的分页与跳页逻辑。
// 两个视图原先各有一份逐字相同的内联实现，这里抽取到一处共享，行为不变：
// search() 回到第 1 页并重新加载；jump() 校验页码范围，超界时提示同样的文案。

import { ElMessage } from 'element-plus'

export function createPager({ page, totalPages, jumpTo, load }) {
  function search() {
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

  return { search, jump }
}
