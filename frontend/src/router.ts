import { createRouter, createWebHistory } from 'vue-router'
import axios from 'axios'
import { fetchCurrentUser, clearCurrentUser, hasMinRole } from './auth'

export function aiSection(tab: unknown): 'chat' | 'models' | 'skills' {
  return tab === 'models' || tab === 'skills' ? tab : 'chat'
}

const sectionTabs: Record<string, string[]> = {
  'host-detail': ['overview', 'components', 'vms', 'jobs', 'rollback'],
  netguard: ['overview', 'scope', 'ports', 'domains', 'logs'],
  arp: ['mode', 'whitelist', 'stats'],
  qos: ['nodes', 'states', 'templates'],
  optimize: ['init', 'tune', 'rollback'],
  alerts: ['inspect', 'rules', 'history'],
  settings: ['account', 'notify', 'integration', 'about'],
}

const router = createRouter({
  history: createWebHistory(),
  // 二级菜单 hash 锚点滚动（等目标组件渲染后再滚）
  scrollBehavior(to) {
    if (to.hash) {
      return new Promise((resolve) => {
        setTimeout(() => {
          const el = document.getElementById(to.hash.slice(1))
          resolve(el ? { el, behavior: 'smooth', top: 80 } : { top: 0 })
        }, 150)
      })
    }
    return { top: 0 }
  },
  routes: [
    // 不带侧边栏的页面
    { path: '/setup', name: 'setup', component: () => import('./views/Setup.vue') },
    { path: '/login', name: 'login', component: () => import('./views/Login.vue') },
    { path: '/invite/:token', name: 'invite', component: () => import('./views/Invite.vue') },

    // 带侧边栏的页面
    {
      path: '/',
      component: () => import('./views/Layout.vue'),
      children: [
        { path: '', name: 'dashboard', component: () => import('./views/Dashboard.vue') },
        { path: 'ai', name: 'ai', component: () => import('./views/AiAssistant.vue') },
        { path: 'hosts', name: 'hosts', component: () => import('./views/Hosts.vue') },
        { path: 'hosts/:id', name: 'host-detail', component: () => import('./views/HostDetail.vue') },
        { path: 'scans', name: 'scans', component: () => import('./views/Scans.vue') },
        { path: 'schedules', name: 'schedules', component: () => import('./views/Schedules.vue') },
        { path: 'signatures', name: 'signatures', component: () => import('./views/Signatures.vue') },
        { path: 'results', name: 'results', component: () => import('./views/Results.vue') },
        { path: 'jobs', name: 'jobs', component: () => import('./views/Jobs.vue') },
        { path: 'netguard', name: 'netguard', component: () => import('./views/Netguard.vue') },
        { path: 'arp', name: 'arp', component: () => import('./views/Arp.vue') },
        { path: 'optimize', name: 'optimize', component: () => import('./views/Optimize.vue') },
        { path: 'qos', name: 'qos', component: () => import('./views/Qos.vue') },
        { path: 'alerts', name: 'alerts', component: () => import('./views/Alerts.vue') },
        { path: 'audit', name: 'audit', component: () => import('./views/AuditLog.vue') },
        { path: 'team', name: 'team', component: () => import('./views/Team.vue') },
        { path: 'settings', name: 'settings', component: () => import('./views/Settings.vue') },
        { path: ':pathMatch(.*)*', name: 'not-found', component: () => import('./views/NotFound.vue') },
      ]
    },
  ]
})

router.beforeEach(async (to, _from, next) => {
  if (to.name === 'qos' && (to.query.tab === 'access' || to.query.tab === 'policies' || to.hash === '#access' || to.hash === '#policies')) {
    next({ path: to.path, query: { ...to.query, tab: 'nodes' }, hash: '', replace: true })
    return
  }
  const tabs = sectionTabs[String(to.name)]
  if (tabs && to.query.tab !== undefined && (typeof to.query.tab !== 'string' || !tabs.includes(to.query.tab))) {
    next({ path: to.path, query: { ...to.query, tab: undefined }, replace: true })
    return
  }
  const oldTab = to.hash.slice(1)
  if (tabs && !to.query.tab && tabs.includes(oldTab)) {
    next({ path: to.path, query: { ...to.query, tab: oldTab }, replace: true })
    return
  }
  // Setup、Login、邀请注册页直接放行
  if (to.name === 'setup' || to.name === 'login' || to.name === 'invite') {
    next()
    return
  }

  try {
    const res = await axios.get('/api/auth/check')
    if (!res.data.initialized) {
      // 未初始化 → 跳 setup
      next({ name: 'setup' })
      return
    }
  } catch {
    next({ name: 'login' })
    return
  }

  // 已初始化，拉取当前用户与角色
  try {
    await fetchCurrentUser()
    if (to.name === 'team' && !hasMinRole('admin')) {
      next({ name: 'dashboard' })
      return
    }
    if (to.name === 'settings' && to.query.tab === 'integration' && !hasMinRole('super_admin')) {
      next({ path: '/settings', query: { tab: 'account' }, replace: true })
      return
    }
    next()
  } catch (e: any) {
    if (e.response?.status === 401) {
      clearCurrentUser()
      next({ name: 'login' })
    } else {
      next()
    }
  }
})

export default router
