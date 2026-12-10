// 站内对话框：替代浏览器原生 alert / confirm / prompt，与页面 UI 一致
import { reactive } from 'vue'

type Kind = 'alert' | 'confirm' | 'prompt'

interface DialogState {
  open: boolean
  kind: Kind
  title: string
  message: string
  confirmText: string
  danger: boolean
  value: string
  resolve: ((v: any) => void) | null
}

export const dialogState = reactive<DialogState>({
  open: false,
  kind: 'alert',
  title: '',
  message: '',
  confirmText: '确定',
  danger: false,
  value: '',
  resolve: null,
})

const queue: (() => void)[] = []

function show(kind: Kind, message: string, opts: { title?: string; confirmText?: string; danger?: boolean; value?: string }) {
  return new Promise<any>(resolve => {
    const run = () => {
      Object.assign(dialogState, {
        open: true,
        kind,
        title: opts.title ?? (kind === 'alert' ? '提示' : kind === 'confirm' ? '请确认' : '请输入'),
        message,
        confirmText: opts.confirmText ?? '确定',
        danger: !!opts.danger,
        value: opts.value ?? '',
        resolve,
      })
    }
    if (dialogState.open) queue.push(run)
    else run()
  })
}

/** 关闭当前对话框并返回结果；有排队的对话框则接着显示 */
export function closeDialog(result: any) {
  const r = dialogState.resolve
  dialogState.open = false
  dialogState.resolve = null
  r?.(result)
  const next = queue.shift()
  if (next) next()
}

// 删除、停用、回滚这类不可轻易撤回的操作，确认按钮显示为红色
const DANGER = /删除|停用|撤销|回滚|中止|禁用|重置|不可回滚/

export function appAlert(message: string, title?: string): Promise<void> {
  return show('alert', String(message ?? ''), { title })
}

export function appConfirm(message: string, opts: { title?: string; confirmText?: string; danger?: boolean } = {}): Promise<boolean> {
  return show('confirm', message, { ...opts, danger: opts.danger ?? DANGER.test(message) })
}

export function appPrompt(message: string, defaultValue = '', title?: string): Promise<string | null> {
  return show('prompt', message, { title, value: defaultValue })
}
