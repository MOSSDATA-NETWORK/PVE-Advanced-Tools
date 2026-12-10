import {
  buildInstallRequest,
  classifyInstallTargets,
  beginResourceToggle,
  CONFIRM_UNINSTALL_LABEL,
  defaultPanelUrl,
  describeHost,
  describeService,
  hostChecks,
  hostTone,
  installEligibility,
  parseInstallResult,
  parseJobReceipt,
  parseNodes,
  parseResourceUpdate,
  PROGRESS_POLL_MS,
  progressStillOpen,
  pruneInstallDrafts,
  receiptTone,
  reconcileTrackedInstalls,
  repairAllowed,
  RESOURCE_LABEL,
  RESOURCE_PAUSED_HINT,
  RESOURCE_SAVED_NOTE,
  resourceRowFromServer,
  resourceToggleError,
  ruleSourceLabel,
  switchActionLabel,
  settleResourceToggle,
  syncResourceRows,
  toneSummary,
  trackedInstallLabel,
  trackedInstallSummary,
  trackedServiceOpen,
  UNINSTALL_EFFECT_TEXT,
  VERIFY_STOP_LABEL,
  visibleServiceRetry,
  type QosResources,
  type ServiceOperation,
  type TrackedInstall,
  VM_LIST_ADDRESS_LABEL,
  type QosNode,
  type NodeInstallation,
} from '../src/components/qos.ts'

const NOW = 1_700_000_000
const ENDPOINT = 'https://panel.example'
let failed = 0

function check(cond: boolean, message: string) {
  if (!cond) {
    failed += 1
    console.error(message)
  }
}

function node(over: Partial<QosNode> = {}): QosNode {
  return {
    host_id: 7,
    name: 'pve-a',
    host: '10.0.0.8',
    confirmed: true,
    paired: false,
    enabled: false,
    managed: false,
    rule_source: 'global',
    legacy_running: false,
    ready: false,
    last_seen: null,
    ssh_available: true,
    installation: null,
    service_operation: null,
    resources: { net: true, cpu: true, disk: true },
    ...over,
  }
}

function install(over: Partial<NodeInstallation> = {}): NodeInstallation {
  return {
    job_id: 41,
    status: 'succeeded',
    step: null,
    error: null,
    confirmed: false,
    sent: false,
    ...over,
  }
}

function phase(host: QosNode, endpoint: string | null = ENDPOINT) {
  return describeHost(host, endpoint, NOW)
}

const fresh = phase(node())
check(fresh.phase === 'fresh' && fresh.action === 'install' && fresh.actionLabel === '启用 QoS' && !fresh.repair && !fresh.poll, 'fresh install enters selection')
check(installEligibility(node()).selectable && installEligibility(node()).reason === '', 'fresh host can be selected')

const noSsh = phase(node({ ssh_available: false }))
check(noSsh.phase === 'fresh' && noSsh.action === 'inspect' && noSsh.actionLabel === '查看' && !noSsh.repair && noSsh.reason.includes('SSH 凭据'), 'missing credentials are not selectable')
check(!installEligibility(node({ ssh_available: false })).selectable, 'missing ssh is ineligible')

const unconfirmed = phase(node({ confirmed: false }))
check(unconfirmed.action === 'inspect' && unconfirmed.reason.includes('指纹'), 'unconfirmed fingerprint is not selectable')

const enabledEmpty = phase(node({
  managed: true,
  enabled: true,
  paired: true,
  ready: false,
  legacy_running: true,
  last_seen: null,
  installation: install({ status: 'succeeded', sent: true, confirmed: false }),
}), '')
check(enabledEmpty.phase === 'enabled' && enabledEmpty.state === '已启用' && enabledEmpty.action === 'pause', 'success is enabled immediately')
check(enabledEmpty.reason.includes(`${VM_LIST_ADDRESS_LABEL}为空`), 'empty vm list is an inline reason')
check(enabledEmpty.reason.includes('尚未收到这次签到'), 'pending heartbeat is an inline reason')
check(enabledEmpty.reason.includes('服务未就绪'), 'service not ready is an inline reason')
check(enabledEmpty.reason.includes('旧限速器仍在运行'), 'previous limiter is an inline reason')
check(enabledEmpty.action !== 'inspect' && !enabledEmpty.repair, 'operational reasons are not a gate')

const queued = phase(node({ installation: install({ status: 'queued', step: '准备安装' }) }))
check(queued.phase === 'queued' && queued.action === 'progress' && queued.actionLabel === '查看进度' && queued.poll && !queued.repair && queued.reason.includes('准备安装'), 'queued install is polled')
check(!installEligibility(node({ installation: install({ status: 'queued' }) })).selectable, 'running install cannot be selected')

const running = phase(node({ installation: install({ status: 'running', step: null }) }))
check(running.phase === 'installing' && running.state === '安装中' && running.poll && running.action === 'progress', 'running install is polled')

const justSucceeded = phase(node({
  paired: true,
  ready: true,
  last_seen: NOW - 5,
  installation: install({ status: 'succeeded', sent: true, confirmed: false }),
}))
check(justSucceeded.phase === 'enabled' && justSucceeded.state === '已启用' && justSucceeded.action === 'pause' && justSucceeded.reason.includes('这次签到'), 'succeeded host is enabled before the first accepted heartbeat')
check(justSucceeded.action !== 'install' && !justSucceeded.fixOrigin, 'succeeded host is not sent back through install')

const stranded = phase(node({ installation: install({ status: 'succeeded', sent: false, confirmed: false }) }))
check(stranded.phase === 'enabled' && stranded.state === '已启用' && stranded.action === 'pause' && stranded.reason.includes('首次签到'), 'succeeded without a heartbeat is already enabled')

const pairedNever = phase(node({ paired: true, ready: false, last_seen: null }))
check(pairedNever.phase === 'fresh' && pairedNever.action === 'install' && pairedNever.state === '未启用' && pairedNever.reason.includes('已有登记'), 'registered but unenabled service can be selected')
const manual = node({ paired: true, managed: false, enabled: false, ready: true, last_seen: NOW - 10 })
check(installEligibility(manual).selectable && phase(manual).action === 'install', 'old unenabled registration stays selectable')

const neverChecks = hostChecks(node({ paired: true, confirmed: false, ssh_available: false, last_seen: null }), 'https://panel.example', NOW)
check(neverChecks.some(item => item.hostId === 7 && item.text.includes('指纹')), 'missing fingerprint links to the host')
check(neverChecks.some(item => item.hostId === 7 && item.text.includes('连接')), 'missing connection links to the host')
check(neverChecks.some(item => item.text.includes(VM_LIST_ADDRESS_LABEL)), 'vm list label is the endpoint check')

const failedFresh = phase(node({ installation: install({ status: 'failed', error: '磁盘不足' }) }))
check(failedFresh.phase === 'failed' && failedFresh.action === 'repair' && failedFresh.actionLabel === '修复安装' && failedFresh.repair && failedFresh.reason === '磁盘不足' && failedFresh.jobId === 41, 'failed install repairs inline')
check(installEligibility(node({ installation: install({ status: 'failed' }) })).selectable, 'unmanaged failure can be selected again')
check(repairAllowed(node({ installation: install({ status: 'failed' }) })).ok, 'repair is allowed after a real failure')

const failedSent = phase(node({
  paired: true,
  ready: true,
  last_seen: NOW - 5,
  installation: install({ status: 'failed', sent: true, confirmed: false, error: '下发失败' }),
}))
check(failedSent.phase === 'failed' && failedSent.action === 'repair' && failedSent.checkin === 'not-this-install', 'unconfirmed failure stays a failed install')

const offlineFailure = phase(node({
  paired: true,
  last_seen: NOW - 500,
  installation: install({ status: 'failed', sent: false, error: '昨天的失败' }),
}))
check(offlineFailure.phase === 'failed' && offlineFailure.action === 'repair' && offlineFailure.reason === '昨天的失败', 'a failed install stays repairable')

const liveOldFailure = phase(node({
  paired: true,
  ready: true,
  last_seen: NOW - 5,
  installation: install({ status: 'rolled_back', sent: false, error: '旧任务' }),
}))
check(liveOldFailure.phase === 'failed' && liveOldFailure.action === 'repair' && liveOldFailure.actionLabel === '修复安装', 'rolled back install is repaired')

const enabled = phase(node({
  managed: true,
  paired: true,
  enabled: true,
  ready: true,
  last_seen: NOW - 400,
  installation: install({ status: 'failed', error: '不应成为主状态' }),
}))
check(enabled.phase === 'enabled' && enabled.state === '已启用' && enabled.action === 'pause' && !enabled.repair && enabled.reason.includes('签到已中断'), 'enabled host stays enabled when the heartbeat is stale')

const managedFailure = phase(node({
  managed: true,
  enabled: false,
  installation: install({ status: 'failed', error: '再次失败' }),
}))
check(managedFailure.phase === 'failed' && managedFailure.action === 'repair', 'managed host with a failed install can be repaired')
check(!installEligibility(node({ managed: true, installation: install({ status: 'failed' }) })).selectable, 'managed host is not offered in the empty selection')

const ready = phase(node({ paired: true, ready: true, last_seen: NOW - 10, legacy_running: false }))
check(ready.phase === 'fresh' && ready.action === 'install' && ready.state === '未启用', 'pre-existing unenabled service is an explicit install')

const idle = phase(node({ paired: true, ready: true, last_seen: NOW - 10 }), '')
check(idle.phase === 'fresh' && idle.action === 'install' && !idle.reason.includes('资源规则'), 'blank vm list does not block selection')

const legacy = phase(node({ paired: true, ready: true, last_seen: NOW - 10, legacy_running: true }))
check(legacy.action === 'install' && legacy.phase === 'fresh', 'legacy limiter does not block an unenabled host')

const paused = phase(node({
  managed: true,
  paired: true,
  ready: false,
  last_seen: null,
  legacy_running: null,
}), null)
check(paused.phase === 'paused' && paused.action === 'resume' && paused.actionLabel === '恢复 QoS' && !paused.repair && !paused.poll, 'resume does not wait for the vm list or a handshake')
check(paused.reason.includes(VM_LIST_ADDRESS_LABEL) && paused.reason.includes('签到'), 'pause reasons stay inline')
const pausedHistory = phase(node({
  managed: true,
  enabled: false,
  installation: install({ status: 'succeeded' }),
}))
check(pausedHistory.phase === 'paused' && pausedHistory.state === '已暂停' && pausedHistory.action === 'resume' && !pausedHistory.poll, 'a paused host with a successful install is not enabled')

const activeJob = phase(node({
  managed: true,
  paired: true,
  enabled: true,
  ready: true,
  last_seen: NOW - 10,
  installation: install({ status: 'running' }),
}))
check(activeJob.phase === 'installing' && activeJob.action === 'progress' && activeJob.action !== 'install' && activeJob.poll, 'in-flight install stays visible and is polled, not started again')

check(switchActionLabel(node({ enabled: false, managed: false })) === '启用 QoS', 'unenabled label')
check(switchActionLabel(node({ enabled: false, managed: true })) === '恢复 QoS', 'resume label')
check(switchActionLabel(node({ enabled: true, managed: true })) === '暂停 QoS', 'pause label')
check(ruleSourceLabel('node') === '机器规则' && ruleSourceLabel('global') === '全局规则', 'rule source labels')

const other = node({ host_id: 8, name: 'pve-b', host: '10.0.0.9', managed: true, enabled: true })
const decisions = classifyInstallTargets([node(), other, node({ host_id: 9, name: 'gone', ssh_available: false })], [7, 7, 99, 8, 9])
check(decisions.length === 4, 'duplicate ids are submitted once')
check(decisions[0]?.submit && decisions[0].name === 'pve-a' && decisions[0].address === '10.0.0.8', 'selected host is submitted')
check(!decisions[1]?.submit && decisions[1]?.reason.includes('不在列表'), 'disappeared host is not submitted')
check(!decisions[2]?.submit && decisions[2]?.reason.includes('已经接入'), 'managed host is not submitted')
check(!decisions[3]?.submit && decisions[3]?.reason.includes('凭据'), 'host without credentials is not submitted')

const drafts = new Map<number, { token: string; panelUrl: string }>([
  [7, { token: 'secret-a', panelUrl: 'https://a.example' }],
  [8, { token: 'secret-b', panelUrl: 'https://b.example' }],
])
const pruned = pruneInstallDrafts(drafts, [7])
check(pruned.size === 1 && pruned.get(7)?.token === 'secret-a' && !pruned.has(8), 'deselected credentials are dropped')
check(defaultPanelUrl(node({ installation: install({ panel_url: ' https://kept.example ' }) }), 'https://fallback.example') === 'https://kept.example', 'saved panel origin is kept')
check(defaultPanelUrl(node(), 'https://fallback.example') === 'https://fallback.example', 'panel origin falls back to the current origin')

const blankToken = buildInstallRequest('https://panel.example', '  ')
check(blankToken.ok && !('pve_token' in blankToken.body), 'blank token is omitted')
const keptToken = buildInstallRequest('https://panel.example', 'qa@pve!limits=sample')
check(keptToken.ok && keptToken.body.pve_token === 'qa@pve!limits=sample', 'token is sent only in the body')
check(!buildInstallRequest('https://panel.example/path', '').ok, 'panel origin has no API path')
check(!buildInstallRequest('https://panel.example/?', '').ok, 'panel origin has no query')
const invalidToken = buildInstallRequest('https://panel.example', 'invalid')
check(!invalidToken.ok && invalidToken.field === 'pve_token', 'invalid credential identifies its own field')
const badOrigin = buildInstallRequest('http://10.1.1.1', 'qa@pve!limits=sample')
check(!badOrigin.ok && !badOrigin.error.includes('qa@pve!limits=sample'), 'origin error does not echo the token')
check(buildInstallRequest('http://127.0.0.1:3210', '').ok, 'loopback http is allowed')

function raw(over: Record<string, unknown> = {}) {
  return {
    host_id: 7,
    name: 'pve-a',
    host: '10.0.0.8',
    confirmed: true,
    paired: false,
    enabled: false,
    managed: false,
    rule_source: 'global',
    legacy_running: null,
    ready: false,
    last_seen: null,
    ssh_available: false,
    installation: {
      job_id: 9,
      status: 'rollback_failed',
      step: '  ',
      error: '回滚中断',
      confirmed: false,
      sent: true,
    },
    resources: { net: true, cpu: true, disk: true },
    ...over,
  }
}

const parsed = parseNodes([raw({ rule_source: 'node', managed: true })])
check(parsed.ok && parsed.value[0].managed && parsed.value[0].rule_source === 'node' && parsed.value[0].installation?.status === 'rollback_failed' && parsed.value[0].installation?.step === null && parsed.value[0].service_operation === null && !('switched' in parsed.value[0]), 'parse managed node and installation')
const withLegacyField = parseNodes([raw({ switched: true })])
check(withLegacyField.ok && !('switched' in withLegacyField.value[0]), 'legacy switched field is dropped')
const { installation: _installation, ...withoutInstallation } = raw()
check(!parseNodes([withoutInstallation]).ok, 'missing installation is invalid')
check(!parseNodes([raw({ installation: { job_id: 1, status: 'nope', step: null, error: null, confirmed: false, sent: false } })]).ok, 'unknown status is invalid')
const { managed: _managed, ...withoutManaged } = raw()
check(!parseNodes([withoutManaged]).ok, 'missing managed is invalid')
check(!parseNodes([raw({ rule_source: 'vm' })]).ok, 'rule source must be global or node')
check(parseInstallResult({ job_id: 3, reused: true }).ok, 'install result')
check(!parseInstallResult({ job_id: 3 }).ok, 'install result requires reused')

function tracked(hostId: number, jobId: number | null, name = 'pve-a'): TrackedInstall {
  return { hostId, name, address: hostId === 8 ? '10.0.0.9' : '10.0.0.8', state: 'submitted', jobId, detail: '已提交' }
}

const accepted = [tracked(7, 41)]
const queuedReceipt = reconcileTrackedInstalls(accepted, [node({ installation: install({ job_id: 41, status: 'queued', step: '准备安装' }) })])
check(queuedReceipt[0].state === 'queued' && queuedReceipt[0].detail === '准备安装' && !trackedInstallSummary(queuedReceipt).includes('已启用'), 'accepted job stays queued')
const runningReceipt = reconcileTrackedInstalls(queuedReceipt, [node({ installation: install({ job_id: 41, status: 'running' }) })])
check(runningReceipt[0].state === 'running' && runningReceipt[0].state !== 'ok', 'accepted job moves to running')
const failedReceipt = reconcileTrackedInstalls(runningReceipt, [node({ installation: install({ job_id: 41, status: 'failed', error: '磁盘不足' }) })])
check(failedReceipt[0].state === 'error' && failedReceipt[0].detail === '磁盘不足', 'accepted job failure becomes an error')
check(trackedInstallSummary(failedReceipt) === '共 1 台，1 台失败', 'failed summary does not claim enabled')

const waiting = reconcileTrackedInstalls(accepted, [node({ managed: false, enabled: false, installation: install({ job_id: 41, status: 'succeeded' }) })])
check(waiting[0].state === 'submitted' && waiting[0].detail === '等待节点接入' && waiting[0].state !== 'ok', 'succeeded job waits for managed or enabled')
const enabledReceipt = reconcileTrackedInstalls(waiting, [node({ managed: true, enabled: true, installation: install({ job_id: 41, status: 'succeeded' }) })])
check(enabledReceipt[0].state === 'ok' && enabledReceipt[0].detail === '已启用', 'same job is enabled only after managed or enabled')
check(trackedInstallSummary(enabledReceipt) === '共 1 台，1 台已启用', 'enabled summary')

const newer = reconcileTrackedInstalls(
  [tracked(7, 41)],
  [node({ managed: true, enabled: true, installation: install({ job_id: 99, status: 'succeeded' }) })],
)
check(newer[0].state !== 'ok' && newer[0].state !== 'error' && newer[0].jobId === 41 && newer[0].detail.includes('不是当前安装'), 'an older receipt does not adopt a newer job')

const mixed = reconcileTrackedInstalls(
  [tracked(7, 41), tracked(8, 42, 'pve-b')],
  [
    node({ installation: install({ job_id: 41, status: 'failed', error: '磁盘不足' }) }),
    node({ host_id: 8, name: 'pve-b', host: '10.0.0.9', managed: true, enabled: true, installation: install({ job_id: 42, status: 'succeeded' }) }),
  ],
)
check(mixed[0].state === 'error' && mixed[1].state === 'ok', 'only the failed job is an error')
check(mixed.filter(item => item.state === 'error').map(item => item.hostId).join(',') === '7', 'retry stays on the failed id')

const localError = reconcileTrackedInstalls(
  [{ ...tracked(7, null), state: 'error', detail: '网络中断' }],
  [node({ managed: true, enabled: true, installation: install({ job_id: 41, status: 'succeeded' }) })],
)
check(localError[0].state === 'error' && localError[0].detail === '网络中断' && localError[0].jobId == null, 'a receipt without a job id is not rewritten')

check(phase(node({ installation: install({ status: 'queued', step: '准备安装' }) })).state === '排队中', 'reload keeps a queued install on the host row')

const pausedHost = node({ managed: true, enabled: false, installation: install({ job_id: 41, status: 'succeeded' }) })
const pausedReceipt = reconcileTrackedInstalls(accepted, [pausedHost])
check(pausedReceipt[0].state === 'paused' && pausedReceipt[0].detail === '已暂停' && trackedInstallLabel(pausedReceipt[0]) === '已暂停', 'paused historical success is not called enabled')
check(!trackedInstallSummary(pausedReceipt).includes('已启用') && !progressStillOpen(pausedReceipt, [pausedHost]), 'a paused success is not polled')

const queuedHost = node({ installation: install({ job_id: 41, status: 'queued', step: '准备安装' }) })
check(progressStillOpen([], [queuedHost]) && progressStillOpen(queuedReceipt, [queuedHost]), 'a queued host row is polled after reload and while its receipt is open')
check(progressStillOpen(accepted, [node()]) && PROGRESS_POLL_MS === 4000, 'a submitted receipt keeps the progress GET until the record arrives')
check(!progressStillOpen(failedReceipt, [node({ installation: install({ job_id: 41, status: 'failed', error: '磁盘不足' }) })]), 'a failed receipt stops the progress GET')
check(!progressStillOpen(enabledReceipt, [node({ managed: true, enabled: true, installation: install({ job_id: 41, status: 'succeeded' }) })]), 'an enabled receipt stops the progress GET')
check(!progressStillOpen(newer, [node({ managed: true, enabled: true, installation: install({ job_id: 99, status: 'succeeded' }) })]), 'a superseded receipt does not poll after the current job is finished')
const supersededWhileRunning = reconcileTrackedInstalls(
  [tracked(7, 41)],
  [node({ installation: install({ job_id: 99, status: 'running' }) })],
)
check(supersededWhileRunning[0].state === 'submitted' && supersededWhileRunning[0].jobId === 41 && progressStillOpen(supersededWhileRunning, [node({ installation: install({ job_id: 99, status: 'running' }) })]), 'an active replacement job is polled, the old receipt is not treated as that job')
check(!progressStillOpen([{ ...tracked(7, null), state: 'error', detail: '网络中断' }], []), 'a receipt without a job id does not poll')

function operation(over: Partial<ServiceOperation> = {}): ServiceOperation {
  return { job_id: 70, action: 'stop', status: 'running', step: null, error: null, ...over }
}

const removedHost = phase(node({ managed: false, enabled: false, installation: null,
  service_operation: operation({ action: 'uninstall', status: 'succeeded' }) }))
check(removedHost.state === '已卸载' && removedHost.action === 'install' && removedHost.jobId === 70,
  'a confirmed uninstall remains visible with its receipt and can be installed again')

const runningStop = node({
  managed: true,
  enabled: true,
  paired: true,
  ready: true,
  last_seen: NOW - 10,
  service_operation: operation({ step: '恢复限额' }),
})
check(phase(runningStop).state === '已启用' && phase(runningStop).poll && phase(runningStop).action === 'pause', 'a running stop keeps the last confirmed state and is polled')
const runningControls = describeService(runningStop)
check(runningControls?.checked === true && runningControls.pending && runningControls.toggle == null && runningControls.statusLabel === '已启用' && runningControls.progress === '停止服务 · 恢复限额' && !runningControls.uninstall, 'stop progress is not a completed state')
const drainingStep = describeService(node({
  managed: true,
  enabled: true,
  service_operation: operation({ action: 'stop', status: 'running', step: '正在恢复虚拟机限额' }),
}))
const removingStep = describeService(node({
  managed: true,
  enabled: true,
  service_operation: operation({ action: 'uninstall', status: 'running', step: '正在恢复虚拟机限额' }),
}))
check(drainingStep?.progress === '停止服务 · 正在恢复虚拟机限额' && removingStep?.progress === '卸载服务 · 正在恢复虚拟机限额', 'a shared drain step still names stop and uninstall')
check(progressStillOpen([], [runningStop]), 'a pending service operation is polled after reload')

const failedDrain = node({
  managed: true,
  enabled: true,
  service_operation: operation({ status: 'failed', error: '回滚中断' }),
})
const failedDrainControls = describeService(failedDrain)
check(failedDrainControls?.checked === true && failedDrainControls.retry == null && failedDrainControls.resumeStart && failedDrainControls.toggle === 'stop' && failedDrainControls.statusLabel === '未知' && failedDrainControls.progress.includes('尚未确认') && failedDrainControls.progress.includes('回滚中断'), 'failed drain keeps the switch on, starts explicitly, and does not repeat stop')
check(phase(failedDrain).state === '未知' && !phase(failedDrain).poll && !failedDrainControls?.progress.includes('已暂停'), 'a failed service operation is unknown, does not poll, and does not claim the host paused')

const failedDrainOff = describeService(node({
  managed: true,
  enabled: false,
  ready: false,
  service_operation: operation({ status: 'failed', error: '未停干净' }),
}))
check(failedDrainOff?.checked === false && failedDrainOff.toggle === 'start' && failedDrainOff.retry === 'stop' && failedDrainOff.verifyStop === false && failedDrainOff.statusLabel === '未知' && failedDrainOff.resumeStart === false, 'after a failed stop the switch can start and the retry stops again')

const failedUninstall = describeService(node({
  managed: true,
  enabled: true,
  service_operation: operation({ action: 'uninstall', status: 'failed', error: '未卸干净' }),
}))
check(failedUninstall?.resumeStart === true && failedUninstall.checked === true && failedUninstall.toggle === 'stop' && failedUninstall.retry == null && failedUninstall.uninstall === true && failedUninstall.statusLabel === '未知', 'a failed uninstall can start again without a second stop or uninstall button')
check(visibleServiceRetry('stop', { toggle: 'stop', resumeStart: true, uninstall: true }) == null && visibleServiceRetry('uninstall', { toggle: 'start', resumeStart: false, uninstall: true }) == null, 'a local fault does not repeat the switch or the uninstall button')
check(CONFIRM_UNINSTALL_LABEL === '确认卸载', 'uninstall confirmation names the destructive action')

const legacyPaused = describeService(node({ managed: true, enabled: false, ready: false }))
check(legacyPaused?.checked === false && legacyPaused.toggle === 'start' && legacyPaused.verifyStop && legacyPaused.statusLabel === '已暂停' && legacyPaused.uninstall && legacyPaused.switchName === 'pve-a（#7）的 QoS 服务' && VERIFY_STOP_LABEL === '核实停止', 'legacy pause can start, verify the stop, and uninstall')

const confirmedStop = describeService(node({
  managed: true,
  enabled: false,
  ready: false,
  service_operation: operation({ status: 'succeeded' }),
}))
check(confirmedStop?.toggle === 'start' && confirmedStop.verifyStop === false && confirmedStop.progress === '' && confirmedStop.checked === false && confirmedStop.statusLabel === '已停止' && phase(node({ managed: true, enabled: false, ready: false, service_operation: operation({ status: 'succeeded' }) })).state === '已停止', 'a confirmed stop is labeled stopped and does not ask to stop again')
const stoppedQuiet = phase(node({
  managed: true,
  enabled: false,
  paired: true,
  ready: false,
  last_seen: NOW - 500,
  legacy_running: false,
  service_operation: operation({ status: 'succeeded' }),
}))
check(stoppedQuiet.state === '已停止' && stoppedQuiet.checkin === 'stamp' && !stoppedQuiet.poll && !stoppedQuiet.reason.includes('签到已中断') && !stoppedQuiet.reason.includes('服务未就绪'), 'a confirmed stop keeps its timestamp and does not treat the quiet heartbeat as a fault')
const stoppedLegacy = phase(node({
  managed: true,
  enabled: false,
  paired: true,
  ready: false,
  last_seen: NOW - 500,
  legacy_running: true,
  service_operation: operation({ status: 'succeeded' }),
}), '')
check(stoppedLegacy.reason.includes('旧限速器仍在运行') && stoppedLegacy.reason.includes(VM_LIST_ADDRESS_LABEL) && !stoppedLegacy.reason.includes('服务未就绪'), 'a confirmed stop still shows a legacy conflict and the vm list')
const stopping = phase(node({
  managed: true,
  enabled: true,
  paired: true,
  ready: false,
  last_seen: NOW - 500,
  service_operation: operation({ status: 'running', step: '正在恢复虚拟机限额' }),
}))
check(stopping.state === '已启用' && stopping.poll && stopping.reason.includes('签到已中断') && describeService(node({
  managed: true,
  enabled: true,
  service_operation: operation({ status: 'running', step: '正在恢复虚拟机限额' }),
}))?.progress === '停止服务 · 正在恢复虚拟机限额', 'an in-progress stop stays distinct from a completed stop')

const stillReady = describeService(node({
  managed: true,
  enabled: false,
  ready: true,
  service_operation: operation({ status: 'succeeded' }),
}))
check(stillReady?.verifyStop === true && stillReady.checked === false, 'a disabled host whose process is still ready can stop again')

const earlyStart = describeService(node({
  managed: true,
  enabled: false,
  service_operation: operation({ action: 'start', status: 'succeeded' }),
}))
check(earlyStart?.checked === false && earlyStart.progress.includes('尚未核对') && !earlyStart.progress.includes('已启用'), 'a finished start stays off until the node is enabled')

check(describeService(node()) == null && phase(node()).action === 'install', 'a fresh host stays on the install picker')
const repairedControls = describeService(node({ managed: true, enabled: false, installation: install({ status: 'failed' }) }))
check(repairedControls?.uninstall === true && repairedControls.toggle === 'start' && repairedControls.checked === false, 'a managed host keeps the switch and uninstall after a failed repair')
check(describeService(node({ managed: true, enabled: false, installation: install({ status: 'running' }) })) == null && describeService(node({ managed: true, enabled: true, installation: install({ status: 'queued' }) })) == null, 'service controls hide only while the current install is pending')

const otherSwitch = describeService(node({ host_id: 8, name: 'pve-b', managed: true, enabled: true }))
check(otherSwitch?.switchName === 'pve-b（#8）的 QoS 服务' && otherSwitch.switchName !== legacyPaused?.switchName, 'each host switch has its own name')

const enabledService = describeService(node({ managed: true, enabled: true }))
check(enabledService?.toggle === 'stop' && enabledService.checked && enabledService.uninstall && !enabledService.verifyStop && !enabledService.pending, 'an enabled host turns off and can uninstall')

const parsedOperation = parseNodes([raw({
  managed: true,
  enabled: true,
  service_operation: { job_id: 70, action: 'uninstall', status: 'queued', step: '  ', error: null },
})])
check(parsedOperation.ok && parsedOperation.value[0].service_operation?.action === 'uninstall' && parsedOperation.value[0].service_operation?.step === null, 'service operation is optional and blank steps are empty')
check(!parseNodes([raw({ service_operation: { job_id: 1, action: 'pause', status: 'queued', step: null, error: null } })]).ok, 'unknown service action is invalid')
check(parseJobReceipt({ job_id: 8, reused: false }).ok && !parseJobReceipt({ enabled: false }).ok, 'service changes return a job receipt')

const submitted = [{ hostId: 7, jobId: 70 }]
check(trackedServiceOpen(submitted, [node({ managed: true, enabled: true })]), 'a submitted service job is polled until its record arrives')
check(trackedServiceOpen(submitted, [node({ service_operation: operation({ job_id: 69, status: 'succeeded' }) })]), 'a list read started before submission cannot dismiss the new receipt')
check(!trackedServiceOpen(submitted, [node({ installation: install({ job_id: 71, status: 'succeeded' }) })]), 'a later installation supersedes the receipt for the previous service')
check(trackedServiceOpen(submitted, [runningStop]), 'the same running service job stays open')
check(!trackedServiceOpen(submitted, [failedDrain]), 'a terminal service job stops the progress GET')
check(!trackedServiceOpen(submitted, [node({
  managed: true,
  enabled: true,
  service_operation: operation({ job_id: 80, action: 'start', status: 'succeeded' }),
})]), 'a replaced service job does not keep the old receipt open')
check(!trackedServiceOpen([{ hostId: 7, jobId: 70 }], []), 'a disappeared host does not poll')

const staleDaemon = node({
  managed: true,
  enabled: true,
  paired: true,
  ready: true,
  last_seen: NOW - 10,
  installation: install({ status: 'succeeded' }),
  service_operation: operation({ status: 'failed', error: '节点程序过旧', upgrade_required: true }),
})
const staleView = phase(staleDaemon)
check(staleView.state === '未知' && staleView.action === 'repair' && staleView.actionLabel === '更新节点程序' && staleView.repair, 'an enabled host with an unconfirmed stop updates the node program through the existing repair form')
check(repairAllowed(staleDaemon).ok, 'repair stays allowed while the host is enabled and the daemon must be updated')
const staleControls = describeService(staleDaemon)
check(staleControls?.checked === true && staleControls.retry == null && staleControls.resumeStart && staleControls.toggle === 'stop', 'after the update the switch still stops and an explicit start recovers the inhibited host')

const staleUninstall = node({
  managed: true,
  enabled: false,
  installation: install({ status: 'succeeded' }),
  service_operation: operation({ action: 'uninstall', status: 'failed', error: '节点程序过旧', upgrade_required: true }),
})
check(phase(staleUninstall).state === '未知' && phase(staleUninstall).actionLabel === '更新节点程序' && describeService(staleUninstall)?.uninstall === true && describeService(staleUninstall)?.retry == null, 'a paused host updates, and uninstall stays on the confirmation button')
check(phase(node({
  managed: true,
  enabled: true,
  service_operation: operation({ status: 'failed', error: '回滚中断', upgrade_required: false }),
})).action === 'pause', 'a false upgrade flag does not replace the switch')
const missingSsh = node({
  managed: true,
  enabled: true,
  ssh_available: false,
  service_operation: operation({ status: 'failed', upgrade_required: true }),
})
check(phase(missingSsh).action === 'inspect' && !repairAllowed(missingSsh).ok, 'the update still needs SSH credentials')
check(phase(node({
  installation: install({ status: 'failed', error: '磁盘不足' }),
  service_operation: operation({ status: 'failed', upgrade_required: true }),
})).actionLabel === '修复安装', 'a host that is not installed keeps the failed-install repair')

const parsedFlag = parseNodes([raw({
  managed: true,
  enabled: true,
  service_operation: { job_id: 70, action: 'stop', status: 'failed', step: null, error: '过旧', upgrade_required: true },
})])
check(parsedFlag.ok && parsedFlag.value[0].service_operation?.upgrade_required === true, 'upgrade flag is kept')
const parsedAbsent = parseNodes([raw({
  managed: true,
  enabled: true,
  service_operation: { job_id: 70, action: 'stop', status: 'failed', step: null, error: null },
})])
check(parsedAbsent.ok && parsedAbsent.value[0].service_operation?.upgrade_required !== true, 'an absent upgrade flag is not an update')
const parsedFalse = parseNodes([raw({
  managed: true,
  enabled: true,
  service_operation: { job_id: 70, action: 'stop', status: 'failed', step: null, error: null, upgrade_required: false },
})])
check(parsedFalse.ok && parsedFalse.value[0].service_operation?.upgrade_required !== true, 'a false upgrade flag is not an update')
check(!parseNodes([raw({
  service_operation: { job_id: 70, action: 'stop', status: 'failed', step: null, error: null, upgrade_required: 'yes' },
})]).ok, 'upgrade flag must be a boolean')

check(hostTone({ phase: 'enabled', reason: null }, null) === 'ok', 'a healthy enabled host is green')
check(hostTone({ phase: 'enabled', reason: '超过两分钟没有签到' }, null) === 'warn', 'an enabled host with a problem is amber, not green')
check(hostTone({ phase: 'failed', reason: '磁盘不足' }, null) === 'bad', 'a failed install is red')
check(hostTone({ phase: 'enabled', reason: null }, { failed: true, pending: false }) === 'bad', 'a failed stop or start is red')
check(hostTone({ phase: 'paused', reason: null }, { failed: false, pending: true }) === 'busy', 'a running service job is busy')
check(hostTone({ phase: 'installing', reason: null }, null) === 'busy', 'an install in flight is busy')
check(hostTone({ phase: 'fresh', reason: null }, null) === 'idle', 'a host without QoS is neutral')
check(receiptTone('ok') === 'ok' && receiptTone('error') === 'bad' && receiptTone('running') === 'busy'
  && receiptTone('submitted') === 'busy' && receiptTone('skipped') === 'idle', 'install receipts map to the same tones')
check(toneSummary(['ok', 'ok', 'warn', 'bad', 'busy', 'idle']) === '共 6 台：2 台生效，1 台处理中，2 台需要处理，1 台未生效',
  'the summary counts each tone and folds amber and red into one call to action')
check(toneSummary(['idle']) === '共 1 台：1 台未生效' && toneSummary([]) === '', 'the summary skips empty groups')

const mask: QosResources = { net: true, cpu: true, disk: false }
const parsedMask = parseNodes([raw({ managed: true, enabled: false, rule_source: 'node', resources: { net: false, cpu: true, disk: false } })])
check(parsedMask.ok && parsedMask.value[0].resources.net === false && parsedMask.value[0].resources.cpu && parsedMask.value[0].resources.disk === false && parsedMask.value[0].rule_source === 'node' && parsedMask.value[0].enabled === false, 'the node list keeps the resource mask and the service state apart')
const { resources: _resources, ...withoutResources } = raw()
check(!parseNodes([withoutResources]).ok, 'a node without a resource mask is invalid')
check(!parseNodes([raw({ resources: { net: true, cpu: true } })]).ok, 'a resource mask needs net, cpu, and disk')
check(!parseNodes([raw({ resources: { net: true, cpu: 1, disk: false } })]).ok, 'resource mask values are booleans')
const savedMask = parseResourceUpdate({ resources: { net: false, cpu: true, disk: true } })
check(savedMask.ok && savedMask.value.net === false && savedMask.value.cpu && savedMask.value.disk, 'a resource update returns the whole saved mask')
check(!parseResourceUpdate({ net: false, cpu: true, disk: true }).ok && !parseResourceUpdate({ resources: { net: false, cpu: true } }).ok, 'a resource update without the mask is invalid')

let resources = resourceRowFromServer(mask, null)
const diskOn = beginResourceToggle(resources, 'disk')
check(diskOn != null && diskOn.enabled === true && diskOn.row.disk.inflight === diskOn.generation && diskOn.row.disk.shown && diskOn.row.net.shown && diskOn.row.cpu.inflight == null && diskOn.row.net.inflight == null, 'starting disk leaves net and cpu idle')
check(beginResourceToggle(diskOn!.row, 'disk') == null, 'the in-flight disk switch does not start a second request')
const duringDisk = resourceRowFromServer({ net: false, cpu: true, disk: false }, diskOn!.row)
check(duringDisk.disk.shown && duringDisk.disk.inflight === diskOn!.generation && duringDisk.net.shown === false && duringDisk.cpu.shown, 'a refresh keeps the in-flight choice and still accepts idle fields')
const diskSaved = settleResourceToggle(duringDisk, 'disk', diskOn!.generation, { ok: true, value: true })
check(diskSaved.disk.shown && diskSaved.disk.inflight == null && diskSaved.disk.note === RESOURCE_SAVED_NOTE && diskSaved.cpu.shown && diskSaved.net.shown === false && diskSaved.cpu.note === '' && diskSaved.net.note === '', 'disk success does not rewrite net or cpu')

let paired = resourceRowFromServer({ net: true, cpu: true, disk: true }, null)
const netOff = beginResourceToggle(paired, 'net')
const cpuOff = beginResourceToggle(netOff!.row, 'cpu')
paired = settleResourceToggle(cpuOff!.row, 'cpu', cpuOff!.generation, { ok: true, value: false })
check(paired.cpu.shown === false && paired.net.shown === false && paired.net.inflight === netOff!.generation, 'cpu success does not restore the in-flight net choice')
paired = settleResourceToggle(paired, 'net', netOff!.generation, { ok: true, value: false })
check(paired.net.shown === false && paired.cpu.shown === false && paired.cpu.saved === false, 'a later net response does not roll back cpu')

const staleMask = parseResourceUpdate({ resources: { net: false, cpu: true, disk: true } })
check(staleMask.ok, 'stale sibling payload still parses')
let crossed = paired
if (staleMask.ok) {
  crossed = settleResourceToggle(paired, 'net', netOff!.generation, { ok: true, value: staleMask.value.net })
}
check(crossed.net.shown === false && crossed.cpu.shown === false && crossed.cpu.saved === false && crossed.disk.shown, 'a net response that still says cpu is on does not roll cpu back')
const netFailed = settleResourceToggle(resourceRowFromServer(mask, null), 'net', 1, { ok: false, error: 'ignored' })
const netStart = beginResourceToggle(resourceRowFromServer({ net: true, cpu: true, disk: true }, null), 'net')
const netError = resourceToggleError('net', '面板暂时不可用')
const netBroken = settleResourceToggle(netStart!.row, 'net', netStart!.generation, { ok: false, error: netError })
check(netFailed.net.shown && netBroken.net.shown && netBroken.net.saved && netBroken.net.error === netError && netBroken.net.error.includes('网络未保存') && netBroken.net.error.includes('请重试') && netBroken.cpu.shown && netBroken.cpu.error === '' && netBroken.disk.shown, 'a failed net save restores only net and names that field')
check(RESOURCE_LABEL.net === '网络' && RESOURCE_LABEL.cpu === 'CPU' && RESOURCE_LABEL.disk === '磁盘', 'resource labels stay 网络, CPU, and 磁盘')
check(RESOURCE_PAUSED_HINT.includes('下次签到') && RESOURCE_PAUSED_HINT.includes('服务关闭'), 'a stopped service still says the saved choice is used at the next check-in')

const hostA = node({ managed: true, resources: { net: true, cpu: false, disk: true } })
const hostB = node({ host_id: 8, name: 'pve-b', managed: true, enabled: false, resources: { net: false, cpu: false, disk: false } })
const rows = syncResourceRows([hostA, hostB], new Map([[7, diskSaved]]))
const nextRows = syncResourceRows([hostB], rows)
check(rows.get(7)?.cpu.shown === false && rows.get(8)?.net.shown === false && rows.get(8)?.disk.shown === false && nextRows.get(7) == null && nextRows.get(8)?.net.shown === false, 'resource state stays on its own host and leaves when the host is no longer managed')
check(describeService(node({ managed: true, enabled: false })) != null, 'a stopped managed service keeps its own switch beside the resource choices')
check(!UNINSTALL_EFFECT_TEXT.includes('VM 方案') && UNINSTALL_EFFECT_TEXT.includes('规则') && UNINSTALL_EFFECT_TEXT.includes('历史'), 'uninstall keeps this machine rule and history and does not claim VM plans remain')

const seenNet = resourceRowFromServer({ net: true, cpu: true, disk: true }, null)
const netWrite = beginResourceToggle(seenNet, 'net', 1)
const netSaved = settleResourceToggle(netWrite!.row, 'net', 1, { ok: true, value: false })
const host91 = node({ host_id: 91, name: 'pve-91', host: '10.0.0.91', managed: true, resources: { net: true, cpu: false, disk: true } })
const staleRead = syncResourceRows(
  [host91, node({ host_id: 8, name: 'pve-b', host: '10.0.0.9', managed: true, resources: { net: false, cpu: true, disk: true } })],
  new Map([[91, seenNet]]),
  new Map([[91, netSaved]]),
)
check(staleRead.get(91)?.net.shown === false && staleRead.get(91)?.net.saved === false && staleRead.get(91)?.cpu.shown === false && staleRead.get(91)?.disk.shown === true && staleRead.get(8)?.net.shown === false, 'a node list that started before an acknowledged write does not restore that resource, and other fields and hosts still refresh')
const inFlightAtRead = syncResourceRows(
  [host91],
  new Map([[91, netWrite!.row]]),
  new Map([[91, netSaved]]),
)
check(inFlightAtRead.get(91)?.net.shown === false, 'a list read that saw the write in flight keeps the acknowledged value')
const stillPending = syncResourceRows(
  [node({ ...host91, resources: { net: true, cpu: true, disk: true } })],
  new Map([[91, seenNet]]),
  new Map([[91, netWrite!.row]]),
)
check(stillPending.get(91)?.net.shown === false && stillPending.get(91)?.net.inflight === 1, 'a list read keeps a resource that is still saving')
const laterRead = syncResourceRows(
  [node({ ...host91, resources: { net: true, cpu: false, disk: false } })],
  new Map([[91, netSaved]]),
  new Map([[91, netSaved]]),
)
check(laterRead.get(91)?.net.shown === true && laterRead.get(91)?.cpu.shown === false && laterRead.get(91)?.disk.shown === false, 'a later list read shows another administrator update')
const reopened = beginResourceToggle(resourceRowFromServer({ net: true, cpu: true, disk: true }, null), 'net', 2)
const wrongReceipt = settleResourceToggle(reopened!.row, 'net', 1, { ok: true, value: true })
check(wrongReceipt.net.inflight === 2 && wrongReceipt.net.shown === false, 'a write receipt applies only to its open request')
const recreated = settleResourceToggle(resourceRowFromServer({ net: true, cpu: true, disk: true }, null), 'net', 1, { ok: true, value: false })
check(recreated.net.shown === true && recreated.net.inflight == null, 'a receipt does not apply to a recreated host row')
check(beginResourceToggle(netSaved, 'net', 1) == null, 'a new toggle does not reuse an older request id')

if (failed) throw new Error(`${failed} qos fixture checks failed`)
console.log('qos fixtures ok')
