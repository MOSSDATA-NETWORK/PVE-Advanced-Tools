<script setup lang="ts">
import { appConfirm } from '../dialog'
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppleSelect from './AppleSelect.vue'
import LoadError from './LoadError.vue'
import { checkResponses, qosApi, requestError } from '../api'
import {
  ALLOCATION_NOTE,
  CREATE_HOST_RULE,
  EMPTY_VM_LIST_EFFECT,
  EXTERNAL_TOKEN_HINT,
  INHERIT_RULE_HINT,
  PERCENT_GROUP_HINT,
  RESTORE_GLOBAL_RULE,
  SCOPE_GLOBAL,
  SOURCE_CUSTOM,
  SOURCE_INHERITED,
  VM_LIST_SCOPE,
  draftFromRule,
  emptyRuleDraft,
  globalSettingsBody,
  hostOptionLabel,
  hostOptionSource,
  nodeRuleBody,
  parseGlobalSettings,
  parseNodeRule,
  parseRuleHosts,
  resolveHostScope,
  sourceLabel,
  templatesQuery,
  validateRuleDraft,
  type QosRule,
  type QosRuleHost,
  type RuleDraft,
} from './qosRules.ts'

const props = defineProps<{ canControl: boolean }>()
const route = useRoute()
const router = useRouter()
const stageLabels = ['一档', '二档', '三档']

const hosts = ref<QosRuleHost[]>([])
const hostsNote = ref('')
const phase = ref<'loading' | 'ready' | 'invalid' | 'error'>('loading')
const loadError = ref('')
const invalidQuery = ref('')
const view = ref<
  | { kind: 'global'; rule: QosRule; endpoint: string; tokenSet: boolean }
  | { kind: 'node'; host: QosRuleHost; source: 'global' | 'node'; rule: QosRule; endpoint: string | null }
  | null
>(null)
const draft = ref<RuleDraft>(emptyRuleDraft())
const bearerToken = ref('')
const clearToken = ref(false)
const composing = ref(false)
const saving = ref(false)
const errors = ref<Record<string, string>>({})
const confirmed = ref('')
const live = ref('正在读取规则')
let loadGen = 0
let booted = false
let mounted = true

const hostQuery = computed(() => route.query.host)
onUnmounted(() => {
  mounted = false
  loadGen += 1
})

const managedHosts = computed(() => hosts.value.filter(item => item.managed))
const scopeOptions = computed(() => [
  { value: 'global', label: SCOPE_GLOBAL },
  ...managedHosts.value.map(item => ({
    value: item.host_id,
    label: hostOptionLabel(item),
    desc: hostOptionSource(item),
  })),
])
const scopeModel = computed(() => {
  if (view.value?.kind === 'node') return view.value.host.host_id
  if (phase.value === 'invalid') return null
  return 'global'
})
const locked = computed(() => !props.canControl || (view.value?.kind === 'node' && view.value.source === 'global' && !composing.value))
const errorList = computed(() => Object.values(errors.value))
const changingTokenDestination = computed(() => view.value?.kind === 'global' && view.value.tokenSet
  && !!view.value.endpoint && draft.value.endpoint.trim() !== view.value.endpoint)
const shownSource = computed(() => {
  if (view.value?.kind !== 'node') return ''
  if (composing.value && view.value.source === 'global') return SOURCE_CUSTOM
  return sourceLabel(view.value.source)
})
const actionBar = computed(() => {
  const current = view.value
  if (!props.canControl || current == null) return false
  if (current.kind === 'global') return true
  return current.source === 'node' || composing.value
})

watch(hostQuery, () => { void load() }, { immediate: true })
watch(changingTokenDestination, changed => { if (changed) clearToken.value = false })

function apply(rule: QosRule, endpoint: string) {
  draft.value = draftFromRule(rule, endpoint)
  bearerToken.value = ''
  clearToken.value = false
  errors.value = {}
  composing.value = false
}

function writeCurrent(ticket: number): boolean {
  return mounted && ticket === loadGen
}

async function load() {
  const gen = ++loadGen
  bearerToken.value = ''
  clearToken.value = false
  saving.value = false
  confirmed.value = ''
  phase.value = 'loading'
  loadError.value = ''
  invalidQuery.value = ''
  hostsNote.value = ''
  live.value = '正在读取规则'
  const query = hostQuery.value
  const hostMissing = query === undefined
  let parsedHosts: QosRuleHost[] = []
  let hostListError = ''
  try {
    const nodesRes = await qosApi.nodes()
    if (gen !== loadGen) return
    checkResponses(nodesRes)
    const parsed = parseRuleHosts(nodesRes.data)
    if (!parsed.ok) throw new Error(parsed.error)
    parsedHosts = parsed.value
  } catch (error) {
    if (gen !== loadGen) return
    if (!hostMissing) {
      view.value = null
      phase.value = 'error'
      loadError.value = requestError(error)
      live.value = '规则没有读到。'
      return
    }
    hostListError = requestError(error)
  }
  if (gen !== loadGen) return
  hosts.value = parsedHosts
  hostsNote.value = hostListError ? '主机列表暂时读不到，不能选择机器。' : ''
  try {
    const scope = resolveHostScope(query, parsedHosts)
    if (scope.kind === 'invalid') {
      view.value = null
      phase.value = 'invalid'
      invalidQuery.value = scope.query
      live.value = `主机 ${scope.query} 未安装 QoS，不能编辑规则。`
      await nextTick()
      document.getElementById('qos-rule-invalid')?.focus()
      return
    }
    if (scope.kind === 'node') {
      const ruleRes = await qosApi.nodeRule(scope.host.host_id)
      const settingsRes = await qosApi.settings().catch(() => null)
      if (gen !== loadGen) return
      checkResponses(ruleRes)
      const parsed = parseNodeRule(ruleRes.data)
      if (!parsed.ok) throw new Error(parsed.error)
      if (parsed.value.host_id !== scope.host.host_id) throw new Error('机器规则与所选主机不一致')
      let endpoint: string | null = null
      if (settingsRes) {
        try {
          checkResponses(settingsRes)
          const settings = parseGlobalSettings(settingsRes.data)
          if (settings.ok) endpoint = settings.value.endpoint
        } catch {
          endpoint = null
        }
      }
      view.value = { kind: 'node', host: scope.host, source: parsed.value.source, rule: parsed.value.rule, endpoint }
      apply(parsed.value.rule, '')
      phase.value = 'ready'
      live.value = parsed.value.source === 'node'
        ? `已读取 ${scope.host.name} 的自定义机器规则。`
        : `已读取 ${scope.host.name} 的规则。这台主机完整继承全局规则。`
      if (booted) await focusStatus()
      booted = true
      return
    }
    const settingsRes = await qosApi.settings()
    if (gen !== loadGen) return
    checkResponses(settingsRes)
    const settings = parseGlobalSettings(settingsRes.data)
    if (!settings.ok) throw new Error(settings.error)
    view.value = { kind: 'global', rule: settings.value, endpoint: settings.value.endpoint, tokenSet: settings.value.bearer_token_set }
    apply(settings.value, settings.value.endpoint)
    phase.value = 'ready'
    live.value = '已读取全局规则。'
    booted = true
  } catch (error) {
    if (gen !== loadGen) return
    view.value = null
    phase.value = 'error'
    loadError.value = requestError(error)
    live.value = '规则没有读到。'
  }
}

function onScope(value: string | number | null) {
  if (value === 'global') {
    if (scopeModel.value !== 'global') confirmed.value = ''
    void router.replace({ path: '/qos', query: templatesQuery('global') })
    return
  }
  if (typeof value === 'number') {
    if (scopeModel.value !== value) confirmed.value = ''
    void router.replace({ path: '/qos', query: templatesQuery(value) })
  }
}

function beginHostRule() {
  if (!props.canControl || view.value?.kind !== 'node' || view.value.source !== 'global') return
  composing.value = true
  errors.value = {}
  confirmed.value = ''
  live.value = `正在为 ${view.value.host.name} 编写自定义机器规则。保存后这台主机不再继承全局规则。`
  void nextTick(() => document.getElementById('qos-bw-0')?.focus())
}

function cancelHostRule() {
  if (view.value?.kind !== 'node') return
  apply(view.value.rule, '')
  confirmed.value = ''
  live.value = `${view.value.host.name} 仍${SOURCE_INHERITED}。`
}

async function save() {
  const current = view.value
  const ticket = loadGen
  if (!writeCurrent(ticket) || !props.canControl || saving.value || current == null) return
  if (current.kind === 'node' && current.source === 'global' && !composing.value) return
  confirmed.value = ''
  const parsed = validateRuleDraft(draft.value, current.kind === 'global')
  const fieldErrors: Record<string, string> = parsed.ok ? {} : parsed.errors
  if (current.kind === 'global' && !clearToken.value && /[^\x21-\x7e]/.test(bearerToken.value)) {
    fieldErrors.bearerToken = '请输入令牌本身，不含空格或 Bearer 前缀。'
  }
  if (!parsed.ok || Object.keys(fieldErrors).length) {
    errors.value = fieldErrors
    live.value = '还有没通过的字段。'
    await nextTick()
    if (writeCurrent(ticket)) document.getElementById('qos-rule-error')?.focus()
    return
  }
  saving.value = true
  errors.value = {}
  live.value = '正在保存规则'
  try {
    if (current.kind === 'global') {
      const body = globalSettingsBody(parsed.rule, parsed.endpoint, clearToken.value ? '' : bearerToken.value || undefined)
      const res = await qosApi.saveSettings(body)
      if (!writeCurrent(ticket)) return
      checkResponses(res)
      const saved = parseGlobalSettings(res.data)
      if (!saved.ok) throw new Error(saved.error)
      if (!writeCurrent(ticket)) return
      view.value = { kind: 'global', rule: saved.value, endpoint: saved.value.endpoint, tokenSet: saved.value.bearer_token_set }
      apply(saved.value, saved.value.endpoint)
      live.value = saved.value.endpoint
        ? '全局规则已保存。'
        : '全局规则已保存。清单地址为空，节点暂不执行限速。'
      confirmed.value = live.value
      return
    }
    const host = current.host
    const body = nodeRuleBody(parsed.rule)
    const res = await qosApi.saveNodeRule(host.host_id, body)
    if (!writeCurrent(ticket)) return
    checkResponses(res)
    const saved = parseNodeRule(res.data)
    if (!saved.ok) throw new Error(saved.error)
    if (saved.value.host_id !== host.host_id) throw new Error('机器规则与所选主机不一致')
    if (!writeCurrent(ticket)) return
    view.value = { kind: 'node', host, source: saved.value.source, rule: saved.value.rule, endpoint: current.endpoint }
    apply(saved.value.rule, '')
    const listed = hosts.value.find(item => item.host_id === host.host_id)
    if (listed) listed.rule_source = saved.value.source
    live.value = `已保存 ${host.name} 的机器规则。`
    confirmed.value = live.value
  } catch (error) {
    if (!writeCurrent(ticket)) return
    errors.value = { form: requestError(error) }
    live.value = '规则没有保存。'
    await nextTick()
    if (writeCurrent(ticket)) document.getElementById('qos-rule-error')?.focus()
  } finally {
    if (writeCurrent(ticket)) saving.value = false
  }
}

async function restore() {
  const current = view.value
  if (!mounted || !props.canControl || saving.value || current?.kind !== 'node' || current.source !== 'node') return
  const host = current.host
  const endpoint = current.endpoint
  if (!(await appConfirm(`删除 ${host.name} 的自定义规则，让该节点恢复使用全局规则？`))) return
  const ticket = loadGen
  if (!writeCurrent(ticket) || view.value?.kind !== 'node' || view.value.host.host_id !== host.host_id) return
  confirmed.value = ''
  saving.value = true
  errors.value = {}
  live.value = '正在恢复全局规则'
  try {
    const res = await qosApi.deleteNodeRule(host.host_id)
    if (!writeCurrent(ticket)) return
    checkResponses(res)
    const saved = parseNodeRule(res.data)
    if (!saved.ok) throw new Error(saved.error)
    if (saved.value.host_id !== host.host_id || saved.value.source !== 'global') throw new Error('恢复后的规则无效')
    if (!writeCurrent(ticket)) return
    view.value = { kind: 'node', host, source: 'global', rule: saved.value.rule, endpoint }
    apply(saved.value.rule, '')
    const listed = hosts.value.find(item => item.host_id === host.host_id)
    if (listed) listed.rule_source = 'global'
    live.value = `${host.name} 已恢复使用全局规则。`
    confirmed.value = live.value
  } catch (error) {
    if (!writeCurrent(ticket)) return
    errors.value = { form: requestError(error) }
    live.value = '没有恢复全局规则。'
    await nextTick()
    if (writeCurrent(ticket)) document.getElementById('qos-rule-error')?.focus()
  } finally {
    if (writeCurrent(ticket)) saving.value = false
  }
}

function clearError(key: string) {
  confirmed.value = ''
  if (!errors.value[key]) return
  const next = { ...errors.value }
  delete next[key]
  errors.value = next
}

async function focusStatus() {
  await nextTick()
  document.getElementById('qos-rule-source')?.focus()
}
</script>

<template>
  <section class="qos-rules" aria-labelledby="qos-rules-title" :aria-busy="phase === 'loading'">
    <div class="qos-rules-head">
      <h3 id="qos-rules-title">资源规则</h3>
      <p class="qos-help">{{ INHERIT_RULE_HINT }}</p>
    </div>
    <p class="qos-live" aria-live="polite">{{ phase === 'loading' ? '' : live }}</p>

    <div class="qos-toolbar">
      <div class="qos-field qos-scope-field">
        <label class="form-label" for="qos-rule-scope">范围</label>
        <AppleSelect
          id="qos-rule-scope"
          :model-value="scopeModel"
          :options="scopeOptions"
          placeholder="未选择主机"
          style="width: 100%;"
          @update:model-value="onScope"
        />
      </div>
      <div v-if="shownSource" class="qos-toolbar-side">
        <p id="qos-rule-source" class="rule-source" tabindex="-1">{{ shownSource }}</p>
        <button
          v-if="canControl && phase === 'ready' && view?.kind === 'node' && view.source === 'global' && !composing"
          type="button"
          class="btn btn-primary qos-action"
          @click="beginHostRule"
        >{{ CREATE_HOST_RULE }}</button>
      </div>
    </div>
    <p v-if="hostsNote" class="qos-help">{{ hostsNote }}</p>

    <p v-if="!canControl" class="qos-help">当前账号只能查看。修改规则需要超级管理员。</p>
    <p v-if="phase === 'invalid'" id="qos-rule-invalid" class="notice-err" role="alert" tabindex="-1">
      主机 {{ invalidQuery }} 未安装 QoS，不能编辑规则。
    </p>
    <LoadError v-else-if="phase === 'error'" :message="loadError" @retry="load" />
    <div v-else-if="phase === 'loading'" class="qos-loading" role="status">
      <div class="spinner" aria-hidden="true"></div>
      <span class="qos-sr">正在读取规则</span>
    </div>

    <form v-else-if="view" id="qos-rule-form" class="qos-rule-form" @submit.prevent="save">
      <section class="qos-rule-section" aria-labelledby="qos-rule-sec-source">
        <div class="qos-section-copy">
          <h4 id="qos-rule-sec-source">外部虚拟机清单</h4>
          <p v-if="view.kind === 'global'" id="qos-vm-list-hint" class="qos-help">{{ VM_LIST_SCOPE }}支持 HTTPS，或本机回环上的 HTTP。{{ EMPTY_VM_LIST_EFFECT }}</p>
          <p v-else class="qos-help">地址和令牌只在全局规则里设置。</p>
        </div>
        <div class="qos-section-fields">
          <div v-if="view.kind === 'global'" class="qos-endpoint">
            <div class="qos-field">
              <label class="form-label" for="qos-vm-list">虚拟机清单地址</label>
              <input
                id="qos-vm-list"
                class="form-input"
                v-model="draft.endpoint"
                autocomplete="off"
                spellcheck="false"
                :readonly="locked"
                :aria-invalid="errors.endpoint ? true : undefined"
                :aria-describedby="errors.endpoint ? 'qos-vm-list-error' : 'qos-vm-list-hint'"
                @input="clearError('endpoint')"
              />
              <p v-if="errors.endpoint" id="qos-vm-list-error" class="field-error">{{ errors.endpoint }}</p>
            </div>
            <div class="qos-field">
              <template v-if="canControl">
                <label class="form-label" for="qos-vm-list-token">清单 Bearer 令牌</label>
                <input
                  id="qos-vm-list-token" v-model="bearerToken" class="form-input qos-token-input" type="password"
                  autocomplete="new-password" autocapitalize="none" spellcheck="false" maxlength="4096"
                  :disabled="saving || clearToken"
                  :placeholder="clearToken ? '保存后将清除' : view.tokenSet && !changingTokenDestination ? '已设置，留空保留' : '可选，只填令牌本身'"
                  :aria-invalid="errors.bearerToken ? true : undefined"
                  :aria-describedby="errors.bearerToken ? 'qos-token-error' : 'qos-token-hint'"
                  @input="clearError('bearerToken')"
                />
                <label v-if="view.tokenSet && !changingTokenDestination" class="qos-check">
                  <input v-model="clearToken" type="checkbox" :disabled="saving" @change="bearerToken = ''; clearError('bearerToken')" />
                  清除已保存的令牌
                </label>
                <p id="qos-token-hint" class="qos-help" aria-live="polite">
                  {{ changingTokenDestination ? '保存新地址会清除原地址的令牌。如需认证，请填写新令牌。' : EXTERNAL_TOKEN_HINT }}
                </p>
                <p v-if="errors.bearerToken" id="qos-token-error" class="field-error">{{ errors.bearerToken }}</p>
              </template>
              <p v-else class="qos-help">清单 Bearer 令牌{{ view.tokenSet ? '已设置' : '未设置' }}。</p>
            </div>
          </div>
          <p v-else class="qos-help qos-endpoint-note">
            <template v-if="view.endpoint === null">暂时读不到全局清单地址。</template>
            <template v-else-if="view.endpoint">当前清单地址 <bdi class="qos-url">{{ view.endpoint }}</bdi>。</template>
            <template v-else>{{ EMPTY_VM_LIST_EFFECT }}</template>
          </p>
        </div>
      </section>

      <section class="qos-rule-section" aria-labelledby="qos-rule-sec-limits">
        <div class="qos-section-copy">
          <h4 id="qos-rule-sec-limits">限额档位</h4>
          <p id="qos-percent-hint" class="qos-help">{{ ALLOCATION_NOTE }}{{ PERCENT_GROUP_HINT }}</p>
        </div>
        <div class="qos-section-fields">
          <div class="qos-matrix">
            <span class="qos-matrix-corner" aria-hidden="true"></span>
            <span v-for="label in stageLabels" :key="'limit-head' + label" class="qos-matrix-head" aria-hidden="true">{{ label }}</span>

            <span class="qos-matrix-row" aria-hidden="true">带宽</span>
            <div v-for="(label, index) in stageLabels" :key="'bw' + index" class="qos-unit">
              <label class="qos-sr" :for="'qos-bw-' + index">带宽 {{ label }}</label>
              <input
                :id="'qos-bw-' + index"
                class="form-input"
                v-model="draft.bandwidth[index]"
                inputmode="decimal"
                autocomplete="off"
                :readonly="locked"
                :aria-invalid="errors.bandwidth ? true : undefined"
                aria-describedby="qos-percent-hint"
                @input="clearError('bandwidth')"
              />
              <span aria-hidden="true">%</span>
            </div>
            <p v-if="errors.bandwidth" class="field-error qos-matrix-error">{{ errors.bandwidth }}</p>

            <span class="qos-matrix-row" aria-hidden="true">CPU</span>
            <div v-for="(label, index) in stageLabels" :key="'cpu' + index" class="qos-unit">
              <label class="qos-sr" :for="'qos-cpu-' + index">CPU {{ label }}</label>
              <input
                :id="'qos-cpu-' + index"
                class="form-input"
                v-model="draft.cpu[index]"
                inputmode="decimal"
                autocomplete="off"
                :readonly="locked"
                :aria-invalid="errors.cpu ? true : undefined"
                aria-describedby="qos-percent-hint"
                @input="clearError('cpu')"
              />
              <span aria-hidden="true">%</span>
            </div>
            <p v-if="errors.cpu" class="field-error qos-matrix-error">{{ errors.cpu }}</p>

            <span class="qos-matrix-row" aria-hidden="true">磁盘</span>
            <div v-for="(label, index) in stageLabels" :key="'disk' + index" class="qos-unit">
              <label class="qos-sr" :for="'qos-disk-pct-' + index">磁盘 {{ label }}</label>
              <input
                :id="'qos-disk-pct-' + index"
                class="form-input"
                v-model="draft.diskPercent[index]"
                inputmode="decimal"
                autocomplete="off"
                :readonly="locked"
                :aria-invalid="errors.diskPercent ? true : undefined"
                aria-describedby="qos-percent-hint"
                @input="clearError('diskPercent')"
              />
              <span aria-hidden="true">%</span>
            </div>
            <p v-if="errors.diskPercent" class="field-error qos-matrix-error">{{ errors.diskPercent }}</p>
          </div>
        </div>
      </section>

      <section class="qos-rule-section" aria-labelledby="qos-rule-sec-trigger">
        <div class="qos-section-copy">
          <h4 id="qos-rule-sec-trigger">触发条件</h4>
          <p id="qos-sustained-hint" class="qos-help">持续占用阈值须大于 0% 且不超过 100%。</p>
          <p id="qos-points-hint" class="qos-help">各档点数范围为 −20 至 100，依次递减。离开点数须高于本档进入点数，第二、三档还须低于上一档进入点数。</p>
        </div>
        <div class="qos-section-fields qos-trigger-fields">
          <div class="qos-matrix">
            <span class="qos-matrix-corner" aria-hidden="true"></span>
            <span class="qos-matrix-head" aria-hidden="true">网络</span>
            <span class="qos-matrix-head" aria-hidden="true">CPU</span>
            <span class="qos-matrix-head" aria-hidden="true">磁盘</span>

            <span class="qos-matrix-row" aria-hidden="true">持续占用</span>
            <div class="qos-unit">
              <label class="qos-sr" for="qos-sustained-net">网络持续占用 %</label>
              <input id="qos-sustained-net" class="form-input" v-model="draft.sustainedNetwork" inputmode="decimal" autocomplete="off" :readonly="locked" aria-describedby="qos-sustained-hint" @input="clearError('sustained')" />
              <span aria-hidden="true">%</span>
            </div>
            <div class="qos-unit">
              <label class="qos-sr" for="qos-sustained-cpu">CPU 持续占用 %</label>
              <input id="qos-sustained-cpu" class="form-input" v-model="draft.sustainedCpu" inputmode="decimal" autocomplete="off" :readonly="locked" aria-describedby="qos-sustained-hint" @input="clearError('sustained')" />
              <span aria-hidden="true">%</span>
            </div>
            <div class="qos-unit">
              <label class="qos-sr" for="qos-sustained-disk">磁盘持续占用 %</label>
              <input id="qos-sustained-disk" class="form-input" v-model="draft.sustainedDisk" inputmode="decimal" autocomplete="off" :readonly="locked" aria-describedby="qos-sustained-hint" @input="clearError('sustained')" />
              <span aria-hidden="true">%</span>
            </div>
            <p v-if="errors.sustained" class="field-error qos-matrix-error">{{ errors.sustained }}</p>
          </div>

          <div class="qos-matrix">
            <span class="qos-matrix-corner" aria-hidden="true"></span>
            <span v-for="label in stageLabels" :key="'point-head' + label" class="qos-matrix-head" aria-hidden="true">{{ label }}</span>

            <span class="qos-matrix-row" aria-hidden="true">进入点数</span>
            <div v-for="(label, index) in stageLabels" :key="'enter' + index" class="qos-unit qos-unit-plain">
              <label class="qos-sr" :for="'qos-enter-' + index">进入 {{ label }}</label>
              <input :id="'qos-enter-' + index" class="form-input" v-model="draft.enter[index]" inputmode="decimal" autocomplete="off" :readonly="locked" aria-describedby="qos-points-hint" @input="clearError('points')" />
            </div>

            <span class="qos-matrix-row" aria-hidden="true">离开点数</span>
            <div v-for="(label, index) in stageLabels" :key="'leave' + index" class="qos-unit qos-unit-plain">
              <label class="qos-sr" :for="'qos-leave-' + index">离开 {{ label }}</label>
              <input :id="'qos-leave-' + index" class="form-input" v-model="draft.leave[index]" inputmode="decimal" autocomplete="off" :readonly="locked" aria-describedby="qos-points-hint" @input="clearError('points')" />
            </div>
            <p v-if="errors.points" class="field-error qos-matrix-error">{{ errors.points }}</p>
          </div>
        </div>
      </section>

      <div v-if="errorList.length" id="qos-rule-error" class="notice-err" role="alert" tabindex="-1">
        <p v-for="(item, index) in errorList" :key="index">{{ item }}</p>
      </div>
      <div v-if="confirmed || actionBar" class="qos-form-footer">
        <p v-if="confirmed" class="qos-confirmed" aria-hidden="true">{{ confirmed }}</p>
        <div v-if="actionBar" class="qos-actions">
          <button type="submit" class="btn btn-primary qos-action" :disabled="saving">
            {{ view.kind === 'global' ? '保存规则' : '保存机器规则' }}
          </button>
          <button v-if="composing" type="button" class="btn btn-secondary qos-action" :disabled="saving" @click="cancelHostRule">取消</button>
          <button
            v-if="view.kind === 'node' && view.source === 'node'"
            type="button"
            class="btn qos-action qos-text-danger qos-restore"
            :disabled="saving"
            @click="restore"
          >{{ RESTORE_GLOBAL_RULE }}</button>
        </div>
      </div>
    </form>
  </section>
</template>

<style scoped>
.qos-rules {
  container: qos-rules / inline-size;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
  min-width: 0;
  font-optical-sizing: auto;
}
.qos-rules-head { display: grid; gap: 6px; min-width: 0; }
.qos-rules-head h3 {
  margin: 0;
  color: var(--text);
  font-size: 16px;
  font-weight: 600;
  letter-spacing: -0.012em;
  line-height: 1.3;
}
.qos-rules-head h3:focus { outline: none; }
.qos-rules-head h3:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-help {
  margin: 0;
  color: var(--qos-muted);
  font-size: 13px;
  font-weight: 400;
  letter-spacing: 0;
  line-height: 1.5;
  overflow-wrap: anywhere;
  text-wrap: pretty;
}
.qos-live, .qos-sr {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
.qos-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 12px 16px;
  min-width: 0;
}
.qos-toolbar-side {
  display: flex;
  flex: 1 1 180px;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  min-width: 0;
  min-height: 44px;
}
.qos-field { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-width: 0; align-content: start; }
.qos-field .form-label { margin-bottom: 0; }
.qos-field .form-input,
.qos-token-input { width: 100%; max-width: none; }
.qos-scope-field { flex: 1 1 220px; max-width: 320px; min-width: 0; }
.qos-rule-form {
  display: flex;
  flex-direction: column;
  min-width: 0;
  margin-top: 4px;
}
.qos-rule-section {
  display: grid;
  grid-template-columns: minmax(165px, 220px) minmax(0, 1fr);
  align-items: start;
  column-gap: 24px;
  row-gap: 8px;
  min-width: 0;
  padding: 20px 0;
  border-top: 1px solid var(--qos-divider);
}
.qos-section-copy { display: grid; align-content: start; gap: 6px; min-width: 0; }
.qos-section-copy h4 {
  margin: 0;
  color: var(--text);
  font-size: 15px;
  font-weight: 600;
  letter-spacing: -0.011em;
  line-height: 1.35;
}
.qos-section-fields {
  container: qos-fields / inline-size;
  display: grid;
  gap: 16px;
  min-width: 0;
}
.qos-endpoint {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  align-items: start;
  gap: 16px;
  min-width: 0;
}
.qos-url {
  color: inherit;
  font-weight: inherit;
  font-style: normal;
  text-decoration: none;
  overflow-wrap: anywhere;
}
.qos-trigger-fields { gap: 0; }
.qos-trigger-fields .qos-matrix + .qos-matrix {
  margin-top: 16px;
  padding-top: 16px;
  border-top: 1px solid var(--qos-divider);
}
.qos-matrix {
  display: grid;
  grid-template-columns: minmax(3.25rem, 4.75rem) repeat(3, minmax(0, 1fr));
  align-items: center;
  gap: 8px 10px;
  width: 100%;
  min-width: 0;
}
.qos-matrix-head {
  min-width: 0;
  padding-inline-end: 10px;
  color: var(--qos-muted);
  font-size: 12px;
  font-weight: 400;
  letter-spacing: 0.01em;
  line-height: 1.35;
  text-align: right;
}
.qos-matrix-row {
  grid-column: 1;
  min-width: 0;
  padding-inline-end: 8px;
  color: var(--text);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0;
  line-height: 1.3;
}
.qos-matrix-error { grid-column: 1 / -1; min-width: 0; }
.qos-unit { position: relative; min-width: 0; }
.qos-unit .form-input {
  width: 100%;
  min-width: 0;
  padding-right: 28px;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.qos-unit > span {
  position: absolute;
  top: 50%;
  right: 10px;
  transform: translateY(-50%);
  color: var(--qos-muted);
  font-size: 13px;
  line-height: 1;
  pointer-events: none;
}
.qos-unit-plain .form-input { padding-right: 10px; }
.qos-check {
  display: flex;
  align-items: center;
  gap: 8px;
  width: fit-content;
  max-width: 100%;
  font-size: 14px;
  line-height: 1.4;
  touch-action: manipulation;
}
.qos-check input { width: 20px; height: 20px; margin: 0; flex: none; }
.rule-source {
  display: block;
  margin: 0;
  color: var(--text);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0;
  line-height: 1.4;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.rule-source:focus { outline: none; }
.rule-source:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.field-error,
.notice-err {
  margin: 0;
  color: var(--qos-tone-bad, var(--red));
  font-size: 13px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.notice-err {
  padding: 8px 12px;
  background: var(--qos-tone-bad-bg, rgba(255, 59, 48, 0.12));
  border-radius: var(--radius-xs);
}
.notice-err p { margin: 0; }
.notice-err p + p { margin-top: 4px; }
.qos-form-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 16px;
  min-width: 0;
  margin-top: 4px;
  padding-top: 16px;
  border-top: 1px solid var(--qos-divider);
}
.qos-confirmed {
  flex: 1 1 16rem;
  min-width: 0;
  margin: 0;
  color: var(--qos-tone-ok);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.qos-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}
.qos-restore { margin-left: auto; }
.qos-action { min-width: 44px; min-height: 44px; touch-action: manipulation; }
.qos-loading { display: flex; justify-content: center; padding: 28px; }
.qos-rules input:disabled { opacity: 1; color: var(--text); background: var(--bg-secondary); }
.qos-rules input[readonly],
.qos-rules input[readonly]:hover {
  border-color: transparent;
  background: var(--qos-surface, color-mix(in srgb, var(--text) 5%, var(--bg-secondary)));
  color: var(--text);
  cursor: default;
}
.qos-rules :is(button, a, input):focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
@container qos-fields (min-width: 520px) {
  .qos-endpoint {
    grid-template-columns: minmax(0, 1.45fr) minmax(12.5rem, 0.9fr);
    column-gap: 20px;
  }
}
@container qos-rules (max-width: 639px) {
  .qos-rule-section {
    grid-template-columns: minmax(0, 1fr);
    row-gap: 10px;
    padding: 16px 0;
  }
}
@container qos-rules (max-width: 420px) {
  .qos-scope-field,
  .qos-toolbar-side { flex-basis: 100%; max-width: none; }
  .qos-toolbar-side .qos-action { flex: 1 1 auto; }
  .qos-form-footer { align-items: stretch; }
  .qos-actions { width: 100%; margin-left: 0; }
  .qos-restore { margin-left: 0; }
}
@container qos-rules (max-width: 380px) {
  .qos-matrix {
    grid-template-columns: minmax(2.6rem, 3.5rem) repeat(3, minmax(0, 1fr));
    gap: 8px 6px;
  }
  .qos-matrix-head { padding-inline-end: 4px; }
  .qos-unit .form-input { padding-inline: 4px 16px; }
  .qos-unit-plain .form-input { padding-inline: 4px; }
  .qos-unit > span { right: 4px; }
}
@container qos-rules (max-width: 768px) {
  .qos-check { min-height: 44px; }
}
@media (pointer: coarse) {
  .qos-check { min-height: 44px; }
}
@media (prefers-reduced-motion: reduce) {
  .qos-rules :is(button, input) { transition: none; animation: none; }
  .qos-rules button:active:not(:disabled) { transform: none; }
}
@media (prefers-reduced-motion: no-preference) {
  .qos-rules button:active:not(:disabled) { transform: scale(0.98); }
}
</style>
