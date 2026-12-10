<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'
import { auditApi } from '../api'
import { formatTime } from '../time'

const logs = ref<any[]>([])
const loading = ref(true)
const total = ref(0)
const pageSize = ref(50)
const currentPage = ref(1)
const filterAction = ref('')
const filterActor = ref('')
const excludeSystem = ref(false)
const loadError = ref('')
const totalPages = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)))

const ACTION_LABELS: Record<string, string> = {
  'host.create': '添加主机',
  'host.update': '编辑主机',
  'host.delete': '删除主机',
  'host.reorder': '调整主机排序',
  'host.hostkey_confirm': '确认 SSH 指纹',
  'host.deploy_agent': '部署检测脚本',
  'host.scan_vm': '扫描单台 VM 磁盘',
  'notification.create': '新增通知渠道',
  'notification.update': '修改通知渠道',
  'notification.test': '测试通知渠道',
  'alert.rule_add': '新增告警规则',
  'alert.rule_toggle': '切换告警规则',
  'alert.rule_delete': '删除告警规则',
  'inspect.settings': '修改定时巡检设置',
  'scan.create': '发起防滥用扫描',
  'schedule.create': '新增定时扫描',
  'schedule.update': '修改定时扫描',
  'schedule.delete': '删除定时扫描',
  'signature.create': '新增检测特征',
  'signature.toggle': '切换检测特征状态',
  'signature.delete': '删除检测特征',
  'signature.push': '下发检测特征',
  'signature.push_batch': '批量下发检测特征',
  'netguard.port_add': '新增封堵端口',
  'netguard.port_del': '删除封堵端口',
  'netguard.domain_add': '新增拦截域名',
  'netguard.domain_import': '批量导入拦截域名',
  'netguard.domain_del': '删除拦截域名',
  'netguard.scope': '调整出网管控主机范围',
  'netguard.whitelist_add': '添加出网白名单',
  'netguard.whitelist_del': '移除出网白名单',
  'netguard.deploy': '下发出网管控规则',
  'netguard.detect': '检测出网管控状态',
  'netguard.log.toggle': '切换出网拦截日志',
  'arp.set_mode': '设置 ARP 降噪模式',
  'arp.switch_mode': '切换 ARP 降噪模式',
  'arp.uninstall': '卸载 ARP 降噪',
  'arp.sync': '同步 ARP 规则',
  'arp.detect': '检测 ARP 降噪状态',
  'optimize.init': '母机一键初始化',
  'optimize.upgrade': '母机系统更新',
  'optimize.tune': '母机内核参数优化',
  'optimize.rollback': '回滚母机优化',
  'optimize.status': '采集母机优化状态',
  'optimize.batch': '批量母机优化',
  'qos.policy.save': '保存 QoS 全局规则',
  'qos.rule.save': '保存 QoS 机器规则',
  'qos.rule.inherit': '恢复继承 QoS 全局规则',
  'qos.resource.set': '设置节点 QoS 资源开关',
  'qos.enabled': '变更 QoS 主机状态',
  'qos.pair': '配对 QoS 节点',
  'qos.switch': '设置 QoS 主机启用',
  'qos.install_service': '安装 QoS',
  'qos.start_service': '启动 QoS',
  'qos.stop_service': '停止 QoS',
  'qos.uninstall_service': '卸载 QoS',
  'qos.install': '安装旧版 QoS',
  'qos.config_apply': '下发旧版 QoS 配置',
  'qos.uninstall': '卸载旧版 QoS',
  'qos.status': '查询旧版 QoS 状态',
  'qos.template.create': '新增 QoS 档位模板',
  'qos.template.delete': '删除 QoS 档位模板',
  'qos.template.assign': '分配主机 QoS 模板',
  'qos.policy.upsert': '保存 VM 限速策略',
  'qos.policy.delete': '删除 VM 限速策略',
  'qos.token.issue': '签发节点接入令牌',
  'settings.put': '修改平台设置',
  'system.update': '平台在线更新',
  'team.invite_create': '生成团队邀请链接',
  'team.invite_accept': '受邀加入团队',
  'team.invite_revoke': '撤销团队邀请',
  'team.user_role': '调整成员角色',
  'team.user_toggle': '启停团队成员',
  'team.user_reset_mfa': '重置成员二次验证',
  'team.user_delete': '删除团队成员',
  'vm.rebind': 'VM 标识自动重绑',
  'job.create': '创建主机任务',
  'job.retry': '重试主机任务',
}

const JOB_KIND_LABELS: Record<string, string> = {
  'inspect.host': '主机巡检',
  'netguard.install': '安装/更新出网管控',
  'netguard.uninstall': '卸载出网管控',
  'netguard.logs': '拉取出网拦截日志',
  'netguard.status': '查询出网管控状态',
  'arpfilter.stats': '采集 ARP 降噪统计',
  'arpfilter.status': '查询 ARP 降噪状态',
  'detect.signatures': '下发防滥用特征库',
  'optimize.init': '母机一键初始化',
  'optimize.upgrade': '母机系统更新',
  'optimize.tune': '母机内核优化',
  'optimize.status': '查询母机优化状态',
  'qos.install_service': '安装 QoS',
  'qos.start_service': '启动 QoS',
  'qos.stop_service': '停止 QoS',
  'qos.uninstall_service': '卸载 QoS',
  'qos.install': '安装旧版 QoS',
  'qos.config_apply': '下发旧版 QoS 配置',
  'qos.uninstall': '卸载旧版 QoS',
  'qos.status': '查询旧版 QoS 状态',
}

const TARGET_TYPE_LABELS: Record<string, string> = {
  host: '主机',
  user: '成员',
  invite: '邀请',
  notification: '通知渠道',
  alert_rule: '告警规则',
  schedule: '定时扫描',
  scan: '扫描任务',
  qos_template: 'QoS 模板',
  qos_policy: 'QoS 策略',
  detect_signatures: '检测特征',
  settings: '平台设置',
  system: '平台系统',
}

function actionCode(action: string): string {
  return action.replace(/^native_qos\./, 'qos.')
}

function actionLabel(action: string): string {
  const code = actionCode(action)
  return ACTION_LABELS[code] || code
}

function jobKindLabel(kind: string): string {
  if (JOB_KIND_LABELS[kind]) return JOB_KIND_LABELS[kind]
  if (kind.startsWith('arpfilter.install.')) return `安装 ARP 降噪（${kind.slice('arpfilter.install.'.length)}）`
  if (kind.startsWith('arpfilter.uninstall.')) return `卸载 ARP 降噪（${kind.slice('arpfilter.uninstall.'.length)}）`
  if (kind.startsWith('arpfilter.switch.')) return `切换 ARP 模式（${kind.slice('arpfilter.switch.'.length).replace('.', ' → ')}）`
  if (kind.startsWith('arpfilter.sync.')) return `同步 ARP 规则（${kind.slice('arpfilter.sync.'.length)}）`
  if (kind.startsWith('optimize.rollback.')) return `回滚母机优化（${kind.slice('optimize.rollback.'.length)}）`
  return kind
}

function formatTarget(l: any): string {
  if (!l.target_type) return '-'
  const typeLabel = TARGET_TYPE_LABELS[l.target_type] || l.target_type
  if (l.target_name && l.target_id) return `${typeLabel} · ${l.target_name} (#${l.target_id})`
  if (l.target_name) return `${typeLabel} · ${l.target_name}`
  if (l.target_id) return `${typeLabel} #${l.target_id}`
  return typeLabel
}

function formatDetail(l: any): string {
  const raw: string = l.detail || ''
  if (!raw) return '-'

  // 兼容历史/现有 job.create 的 "job_id=7 kind=inspect.host seq=1"
  if (l.action === 'job.create') {
    const m = raw.match(/^job_id=(\d+)\s+kind=(\S+)(?:\s+seq=(\d+))?$/)
    if (m) {
      const [, jobId, kind, seq] = m
      const prefix = l.actor === 'system' ? '定时' : ''
      return `${prefix}${jobKindLabel(kind)}（任务 #${jobId}${seq ? `，步骤 ${seq}` : ''}）`
    }
  }
  if (l.action === 'job.retry') {
    const m = raw.match(/^job_id=(\d+)$/)
    if (m) return `重试任务 #${m[1]}`
  }
  if (l.action === 'host.reorder') {
    const m = raw.match(/^count=(\d+)$/)
    if (m) return `已更新 ${m[1]} 台主机的展示顺序`
  }
  if (l.action === 'schedule.update') {
    if (raw === 'enabled=true') return '已启用定时扫描'
    if (raw === 'enabled=false') return '已停用定时扫描'
    const m = raw.match(/^enabled=(true|false)\s+disk_fallback=(true|false)$/)
    if (m) return `状态：${m[1] === 'true' ? '启用' : '停用'}，QA 不可用磁盘检测：${m[2] === 'true' ? '开启' : '关闭'}`
  }
  if (l.action === 'schedule.create') {
    const m = raw.match(/^cron_expr=(.+?)\s+host_id=(\S+)(?:\s+disk_fallback=(true|false))?$/)
    if (m) {
      const df = m[3] ? `，QA 不可用磁盘检测：${m[3] === 'true' ? '开启' : '关闭'}` : ''
      return `计划：${m[1]}，范围：${m[2] === 'null' ? '全部主机' : '主机 #' + m[2]}${df}`
    }
  }
  return raw
}

onMounted(loadLogs)

async function loadLogs() {
  loading.value = true
  loadError.value = ''
  try {
    const params: any = { limit: pageSize.value, offset: (currentPage.value - 1) * pageSize.value }
    if (filterAction.value) params.action = filterAction.value
    if (filterActor.value) params.actor = filterActor.value
    if (excludeSystem.value) params.exclude_system = true
    const res = await auditApi.list(params)
    if (res.ok) {
      logs.value = res.data
      total.value = res.total || 0
    } else {
      loadError.value = res.error || '审计日志加载失败'
    }
  } catch (e: any) {
    loadError.value = e.response?.data?.error || '审计日志加载失败'
  } finally {
    loading.value = false
  }
}

function onFilterChange() {
  currentPage.value = 1
  loadLogs()
}

function changePage(page: number) {
  if (page < 1 || page > totalPages.value) return
  currentPage.value = page
  loadLogs()
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div>
        <h1 class="page-title">审计日志</h1>
        <p class="page-subtitle">记录管理员操作与系统后台任务，含操作人、对象与明细</p>
      </div>
      <div class="page-actions">
        <label class="audit-sys-toggle">
          <input type="checkbox" v-model="excludeSystem" @change="onFilterChange" />
          隐藏系统定时任务
        </label>
        <input class="form-input" style="width: 170px;" v-model="filterAction" placeholder="操作前缀，如 host." @change="onFilterChange" />
        <input class="form-input" style="width: 130px;" v-model="filterActor" placeholder="操作者" @change="onFilterChange" />
      </div>
    </div>

    <div v-if="loadError" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ loadError }}</span>
    </div>

    <div class="card card-list-shell">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="logs.length === 0" class="empty-state">
        <p>{{ loadError ? '审计日志加载失败' : '暂无审计记录' }}</p>
      </div>
      <div v-else>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>操作者</th>
                <th>操作</th>
                <th>对象</th>
                <th>详情</th>
                <th>IP</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="l in logs" :key="l.id">
                <td class="m-card-title" style="font-size: 13px; color: var(--text-secondary); white-space: nowrap;">
                  <span>{{ formatTime(l.created_at) }}</span>
                  <span v-if="l.actor === 'system'" class="badge badge-unknown m-only-badge">系统定时</span>
                  <span v-else class="m-only-inline" style="font-size: 13px; font-weight: 600; color: var(--text);">{{ l.actor }}</span>
                </td>
                <td class="m-card-hide" style="white-space: nowrap;">
                  <span v-if="l.actor === 'system'" class="badge badge-unknown" title="后台调度器自动触发">系统定时</span>
                  <span v-else style="font-weight: 600;">{{ l.actor }}</span>
                </td>
                <td data-label="操作">
                  <div>
                    <div style="font-weight: 500; font-size: 13px;">{{ actionLabel(l.action) }}</div>
                    <div v-if="actionLabel(l.action) !== actionCode(l.action)" style="font-size: 11px; color: var(--text-tertiary); font-family: monospace;">{{ actionCode(l.action) }}</div>
                  </div>
                </td>
                <td data-label="对象" style="font-size: 13px; white-space: nowrap;">{{ formatTarget(l) }}</td>
                <td class="m-card-block" data-label="详情" style="font-size: 13px; color: var(--text-secondary); max-width: 360px; word-break: break-all;">{{ formatDetail(l) }}</td>
                <td data-label="IP" style="font-size: 12px; color: var(--text-tertiary);">{{ l.ip || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div style="display: flex; align-items: center; justify-content: space-between; padding: 16px 0 4px; flex-wrap: wrap; gap: 10px;">
          <span style="font-size: 13px; color: var(--text-secondary);">共 {{ total }} 条，第 {{ currentPage }}/{{ totalPages }} 页</span>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-sm btn-secondary" :disabled="currentPage <= 1" @click="changePage(currentPage - 1)">上一页</button>
            <button class="btn btn-sm btn-secondary" :disabled="currentPage >= totalPages" @click="changePage(currentPage + 1)">下一页</button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.audit-sys-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text-secondary);
  cursor: pointer;
  user-select: none;
}
@media (max-width: 768px) {
  .audit-sys-toggle {
    flex: 1 1 100%;
    padding: 2px 0;
  }
}
</style>
