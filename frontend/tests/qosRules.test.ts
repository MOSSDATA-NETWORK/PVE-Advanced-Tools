import {
  ALLOCATION_NOTE,
  CREATE_HOST_RULE,
  EMPTY_VM_LIST_EFFECT,
  EXTERNAL_TOKEN_HINT,
  INHERIT_RULE_HINT,
  PERCENT_GROUP_HINT,
  RESTORE_GLOBAL_RULE,
  SOURCE_CUSTOM,
  SOURCE_INHERITED,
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
  templatesQuery,
  validatePointPair,
  validateRuleDraft,
  validateSustained,
  validateVmListUrl,
  VM_LIST_SCOPE,
  type QosRule,
  type QosRuleHost,
} from '../src/components/qosRules.ts'

let failed = 0

function check(cond: boolean, message: string) {
  if (!cond) {
    failed += 1
    console.error(message)
  }
}

function rule(over: Partial<QosRule> = {}): QosRule {
  return {
    bandwidth_percent: [40, 10, 2.5],
    cpu_percent: [80, 40, 20],
    disk_percent: [40, 20, 10],
    sustained_percent: { network: 4, cpu: 20, disk: 10 },
    enter_points: [0, -10, -20],
    leave_points: [3, -7, -17],
    ...over,
  }
}

const RULE_KEYS = 'bandwidth_percent,cpu_percent,disk_percent,sustained_percent,enter_points,leave_points'

function host(over: Partial<QosRuleHost> = {}): QosRuleHost {
  return {
    host_id: 7,
    name: 'pve-a',
    host: '10.0.0.8',
    managed: true,
    rule_source: 'global',
    ...over,
  }
}

const sample = rule()
const draft = validateRuleDraft(draftFromRule(sample, ''), true)
check(draft.ok && draft.endpoint === '' && Object.keys(draft.rule).join() === RULE_KEYS, 'empty vm list writes the six rule fields')
check(draft.ok && JSON.stringify(draft.rule) === JSON.stringify(rule()), 'empty draft keeps the six default values')

const saved = draft.ok ? globalSettingsBody(draft.rule, draft.endpoint) : null
check(saved != null && Object.keys(saved).join() === `endpoint,${RULE_KEYS}`, 'global write is the vm list plus six fields')
check(saved != null && JSON.stringify(saved) === JSON.stringify({ endpoint: '', ...rule() }), 'global write matches those six values')
check(saved != null && !('reports' in saved), 'global body has no telemetry')
check(saved != null && !('bearer_token' in saved) && !('initial_mbps' in saved) && !('net2_mbps' in saved) && !('cores' in saved) && !('disk' in saved), 'an untouched token is omitted and rates are not written')
const cleared = globalSettingsBody(sample, '', '')
check(Object.keys(cleared).join() === `endpoint,${RULE_KEYS},bearer_token` && cleared.bearer_token === '', 'an explicit empty string clears the token')
const replaced = globalSettingsBody(sample, '', 'example')
check(Object.keys(replaced).join() === `endpoint,${RULE_KEYS},bearer_token` && replaced.bearer_token === 'example', 'a new token is included in the write')
const publicSettings = parseGlobalSettings({ ...sample, endpoint: '', bearer_token_set: true, bearer_token: 'example', initial_mbps: 80, net2_mbps: 0, cores: 2, disk: { iops_rd: 1 } })
check(publicSettings.ok && publicSettings.value.bearer_token_set && !('bearer_token' in publicSettings.value), 'only the presence flag is read')
check(publicSettings.ok && Object.keys(publicSettings.value).join() === `${RULE_KEYS},endpoint,bearer_token_set`, 'a read drops extra rate fields and the token value')
const nodeBody = nodeRuleBody(sample)
check(Object.keys(nodeBody).join() === RULE_KEYS && JSON.stringify(nodeBody) === JSON.stringify(rule()), 'machine rule writes exactly the six fields')
check(!Object.prototype.hasOwnProperty.call(nodeBody, 'endpoint') && !('cpu_enabled' in nodeBody) && !('disk_enabled' in nodeBody), 'machine rule has no vm list or resource switches')

const flat = validatePercentCase([40, 40, 2.5])
check(!flat.ok, 'bandwidth must strictly decrease')
const high = validatePercentCase([100, 10, 2])
check(!high.ok, 'bandwidth stays below 100')
const zero = validatePercentCase([40, 10, 0])
check(!zero.ok, 'bandwidth stays above 0')
check(validateSustained({ network: 0, cpu: 20, disk: 10 }) != null, 'sustained rejects 0')
check(validateSustained({ network: 100, cpu: 20, disk: 10 }) == null, 'sustained allows 100')
check(validateSustained({ network: 100.1, cpu: 20, disk: 10 }) != null, 'sustained rejects above 100')
check(validatePointPair([0, -10, -20], [3, -7, -17]) == null, 'sample points fit')
check(validatePointPair([0, -10, -20], [-1, -7, -17]) != null, 'enter must be below leave')
check(validatePointPair([0, -10, -20], [3, -7, -10]) != null, 'next leave must be below previous enter')
check(validatePointPair([0, -10, -21], [3, -7, -17]) != null, 'points stay within range')

check(validateVmListUrl('') == null, 'empty vm list is allowed')
check(validateVmListUrl('http://127.0.0.1:8080/vms') == null, 'loopback http is allowed')
check(validateVmListUrl('http://10.1.1.1/vms') != null, 'public http is rejected')
check(validateVmListUrl('https://user:secret@panel.example/vms') != null, 'credentials are rejected')

const legacy = parseGlobalSettings({
  endpoint: ' https://panel.example/inventory ',
  bandwidth_percent: [60, 20, 5],
  cpu_enabled: false,
  disk_enabled: 'yes',
  plan_id: 4,
  initial_mbps: 80,
  net2_mbps: 'bad',
  cores: 0,
  disk: { iops_rd: 1 },
})
check(legacy.ok && legacy.value.endpoint === 'https://panel.example/inventory', 'server endpoint is kept')
check(legacy.ok && !legacy.value.bearer_token_set, 'older stored settings start without a panel token')
check(legacy.ok && legacy.value.bandwidth_percent.join() === '60,20,5', 'server bandwidth is kept')
check(legacy.ok && legacy.value.cpu_percent.join() === '80,40,20', 'absent cpu tiers use the documented fallback')
check(legacy.ok && !('initial_mbps' in legacy.value) && !('net2_mbps' in legacy.value) && !('cores' in legacy.value) && !('disk' in legacy.value), 'older rate fields are ignored')
check(legacy.ok && !('cpu_enabled' in legacy.value) && !('disk_enabled' in legacy.value) && !('plan_id' in legacy.value), 'unknown older fields are ignored')
check(!parseGlobalSettings({ endpoint: '', bandwidth_percent: [40, 40, 1], cpu_enabled: true, disk_enabled: true, initial_mbps: 10 }).ok, 'invalid stored bandwidth is not replaced')

const inherited = parseNodeRule({
  host_id: 7,
  source: 'global',
  rule: { ...rule(), initial_mbps: 25, net2_mbps: 0, cores: 4, disk: null },
})
check(inherited.ok && inherited.value.source === 'global' && Object.keys(inherited.value.rule).join() === RULE_KEYS, 'inherited rule keeps the six server fields')
check(inherited.ok && JSON.stringify(nodeRuleBody(inherited.value.rule)) === JSON.stringify(rule()), 'saving an inherited rule writes only those six fields')
check(inherited.ok && !('endpoint' in inherited.value.rule), 'node payload drops any vm list')
check(!parseNodeRule({ host_id: 7, source: 'plan', rule: rule() }).ok, 'unknown source is rejected')

const hosts = parseRuleHosts([
  host(),
  host({ host_id: 8, name: 'pve-b', host: '10.0.0.9', managed: false, rule_source: null }),
])
check(hosts.ok, 'hosts parse')
const list = hosts.ok ? hosts.value : []
check(resolveHostScope(undefined, list).kind === 'global', 'missing host opens the global rule')
check(resolveHostScope('', list).kind === 'invalid', 'empty explicit host does not open global')
check(resolveHostScope('   ', list).kind === 'invalid', 'blank host does not open global')
check(resolveHostScope(null, list).kind === 'invalid', 'null host does not open global')
check(resolveHostScope(['7', '8'], list).kind === 'invalid', 'duplicate host selector does not open global')
check(resolveHostScope('7', list).kind === 'node', 'installed host opens its rule')
check(!('host' in templatesQuery('global')), 'global route has no host')
const emptyDraft = emptyRuleDraft()
check(emptyDraft.bandwidth.join() === '40,10,2.5' && !('initial_mbps' in emptyDraft) && !('cores' in emptyDraft) && !('iops_rd' in emptyDraft), 'draft uses the shared defaults')
check(resolveHostScope('8', list).kind === 'invalid', 'uninstalled host does not edit global')
check(resolveHostScope('99', list).kind === 'invalid', 'unknown host does not edit global')
check(resolveHostScope('abc', list).kind === 'invalid', 'bad host id does not edit global')
check(templatesQuery('global').host == null && templatesQuery(7).host === '7', 'host selection keeps the templates tab')
check(hostOptionLabel(host({ rule_source: 'node' })) === 'pve-a（10.0.0.8）' && hostOptionSource(host({ rule_source: 'node' })) === SOURCE_CUSTOM, 'closed label is the host, custom source stays in the menu')
check(hostOptionLabel(host()) === 'pve-a（10.0.0.8）' && hostOptionSource(host()) === SOURCE_INHERITED && hostOptionSource(host({ rule_source: null })) === '已安装', 'closed label omits inheritance, menu keeps it')
check(CREATE_HOST_RULE === '创建机器规则' && RESTORE_GLOBAL_RULE === '恢复全局规则', 'rule actions keep their labels')
check(EMPTY_VM_LIST_EFFECT === '留空时节点不获取虚拟机列表，也不执行限速。', 'empty vm list uses the short warning')
check(ALLOCATION_NOTE.includes('清单网站') && ALLOCATION_NOTE.includes('每台虚拟机'), 'allocation stays on the website')
check(INHERIT_RULE_HINT.includes('完整继承全局规则') && INHERIT_RULE_HINT.includes('自定义'), 'a node inherits the whole global rule unless custom')
check(EXTERNAL_TOKEN_HINT.includes('可以留空') && !EXTERNAL_TOKEN_HINT.includes('内置'), 'external token stays optional')
check(VM_LIST_SCOPE.includes('外部地址'), 'inventory is an external address')
check(PERCENT_GROUP_HINT.includes('递减') && PERCENT_GROUP_HINT.includes('0%') && PERCENT_GROUP_HINT.includes('100%'), 'stage hints describe the ordering and percentage range')

function validatePercentCase(bandwidth: [number, number, number]) {
  return validateRuleDraft(draftFromRule(rule({ bandwidth_percent: bandwidth }), ''), false)
}

if (failed) {
  console.error(`${failed} failed`)
  process.exit(1)
}
console.log('qosRules ok')
