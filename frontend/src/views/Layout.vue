<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router'
import { computed, ref, nextTick, onMounted, onBeforeUnmount, watch } from 'vue'
import { versionApi } from '../api'
import { currentUser, hasMinRole } from '../auth'
import { aiSection } from '../router'

const route = useRoute()
const router = useRouter()
const appVersion = ref('')
const updateAvailable = ref(false)
const latestVersion = ref('')
const sidebarOpen = ref(false)
const menuTrigger = ref<HTMLButtonElement | null>(null)
const menuCloseButton = ref<HTMLButtonElement | null>(null)
const mobileWidth = window.matchMedia('(max-width: 768px)')
const mobile = ref(mobileWidth.matches)

interface SubItem { label: string; path: string; minRole?: 'operator' | 'admin' | 'super_admin' }
interface NavGroup { name: string; label: string; icon: string; path?: string; children?: SubItem[] }

// 菜单结构对齐大纲：一级功能域 + 二级子项；二级项指向页面内分区（hash 锚点或 ?tab=）
const navGroups: NavGroup[] = [
  { name: 'dashboard', label: '总览', icon: 'dashboard', path: '/' },
  {
    name: 'ai', label: 'AI 助手', icon: 'ai',
    children: [
      { label: '对话诊断', path: '/ai?tab=chat' },
      { label: '模型与授权', path: '/ai?tab=models' },
      { label: 'PVE Skill', path: '/ai?tab=skills' },
    ],
  },
  {
    name: 'hosts', label: '宿主机管理', icon: 'hosts',
    children: [
      { label: '主机列表', path: '/hosts' },
      { label: '任务中心', path: '/jobs' },
    ],
  },
  {
    name: 'detect', label: '滥用检测', icon: 'scans',
    children: [
      { label: '扫描任务', path: '/scans' },
      { label: '定时扫描', path: '/schedules' },
      { label: '检测结果', path: '/results' },
      { label: '特征库管理', path: '/signatures' },
    ],
  },
  {
    name: 'netguard', label: '出网管控', icon: 'netguard',
    children: [
      { label: '管控总览', path: '/netguard?tab=overview' },
      { label: '生效范围', path: '/netguard?tab=scope' },
      { label: '端口封堵', path: '/netguard?tab=ports' },
      { label: '域名拦截', path: '/netguard?tab=domains' },
      { label: '拦截日志', path: '/netguard?tab=logs' },
    ],
  },
  {
    name: 'arp', label: 'ARP 降噪', icon: 'arp',
    children: [
      { label: '运行模式', path: '/arp?tab=mode' },
      { label: '白名单管理', path: '/arp?tab=whitelist' },
      { label: '效果统计', path: '/arp?tab=stats' },
    ],
  },
  {
    name: 'qos', label: '带宽 QoS', icon: 'qos',
    children: [
      { label: '节点状态', path: '/qos?tab=nodes' },
      { label: '带宽策略', path: '/qos?tab=policies' },
      { label: '阶梯档位', path: '/qos?tab=templates' },
      { label: '限速事件流', path: '/qos?tab=events' },
      { label: '快照 API 接入', path: '/qos?tab=access' },
    ],
  },
  {
    name: 'optimize', label: '母机优化', icon: 'optimize',
    children: [
      { label: '一键初始化', path: '/optimize?tab=init' },
      { label: '参数优化', path: '/optimize?tab=tune' },
      { label: '回滚中心', path: '/optimize?tab=rollback' },
    ],
  },
  {
    name: 'alerts', label: '告警与巡检', icon: 'alerts',
    children: [
      { label: '巡检计划', path: '/alerts?tab=inspect' },
      { label: '告警规则', path: '/alerts?tab=rules' },
      { label: '告警历史', path: '/alerts?tab=history' },
    ],
  },
  {
    name: 'settings', label: '系统设置', icon: 'settings',
    children: [
      { label: '账户与安全', path: '/settings?tab=account' },
      { label: '团队管理', path: '/team', minRole: 'admin' },
      { label: '通知渠道', path: '/settings?tab=notify', minRole: 'admin' },
      { label: '审计日志', path: '/audit' },
      { label: '关于与更新', path: '/settings?tab=about' },
    ],
  },
]

const visibleNavGroups = computed(() =>
  navGroups.map(g => g.children
    ? { ...g, children: g.children.filter(sub => !sub.minRole || hasMinRole(sub.minRole)) }
    : g)
)

// 当前路由归属的一级组
const activeGroup = computed(() => {
  const p = route.path
  if (p === '/') return 'dashboard'
  if (p.startsWith('/hosts') || p.startsWith('/jobs')) return 'hosts'
  if (p.startsWith('/scans') || p.startsWith('/schedules') || p.startsWith('/results') || p.startsWith('/signatures')) return 'detect'
  for (const g of navGroups) {
    if (g.children && p.startsWith('/' + g.name)) return g.name
  }
  if (p.startsWith('/audit') || p.startsWith('/team')) return 'settings'
  return ''
})

const expanded = ref<Record<string, boolean>>({ hosts: true })
function toggleGroup(name: string) {
  expanded.value[name] = !isExpanded(name)
}
function isExpanded(name: string) {
  return expanded.value[name] ?? activeGroup.value === name
}

const pageTitle = computed(() => {
  const g = navGroups.find(g => g.name === activeGroup.value)
  return g?.label || 'PVE Advanced Tools'
})

const activeSubPath = computed(() => {
  if (route.name === 'ai') return `/ai?tab=${aiSection(route.query.tab)}`
  if (route.name === 'host-detail') return '/hosts'
  const children = visibleNavGroups.value.find(group => group.name === activeGroup.value)?.children
  const paths = children?.map(sub => sub.path).filter(path => path.split('?')[0] === route.path) || []
  return paths.find(path => router.resolve(path).query.tab === route.query.tab) || paths[0]
})

async function checkVersion() {
  try {
    const res = await versionApi.current()
    if (res.ok) appVersion.value = res.version
  } catch {}
  try {
    const res = await versionApi.check()
    if (res.ok && res.data?.update_available) {
      updateAvailable.value = true
      latestVersion.value = res.data.latest
    } else {
      updateAvailable.value = false
    }
  } catch {}
}

function closeOnDesktop() {
  mobile.value = mobileWidth.matches
  if (!mobile.value) sidebarOpen.value = false
}
onMounted(() => {
  checkVersion()
  mobileWidth.addEventListener('change', closeOnDesktop)
})

watch(() => route.fullPath, () => {
  sidebarOpen.value = false
})

watch(() => route.path, () => {
  sidebarOpen.value = false
  checkVersion()
})

// iOS 抽屉打开时锁定背景滚动，避免穿透滑动
watch(sidebarOpen, async (open) => {
  document.body.style.overflow = open ? 'hidden' : ''
  await nextTick()
  if (open) menuCloseButton.value?.focus()
  else if (mobileWidth.matches) menuTrigger.value?.focus()
})

onBeforeUnmount(() => {
  mobileWidth.removeEventListener('change', closeOnDesktop)
  document.body.style.overflow = ''
})

function toggleSidebar() {
  sidebarOpen.value = !sidebarOpen.value
}

function navigate(path: string) {
  // 同页二级跳转（仅 hash/query 变化）也要滚到锚点
  router.push(path)
  sidebarOpen.value = false
}

</script>

<template>
  <!-- Mobile Header -->
  <header class="mobile-header" :inert="sidebarOpen">
    <button ref="menuTrigger" class="hamburger" aria-label="打开菜单" aria-controls="app-navigation" :aria-expanded="sidebarOpen" @click="toggleSidebar">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="22" height="22">
        <line x1="3" y1="6" x2="21" y2="6"/>
        <line x1="3" y1="12" x2="21" y2="12"/>
        <line x1="3" y1="18" x2="21" y2="18"/>
      </svg>
    </button>
    <span class="mobile-title">{{ pageTitle }}</span>
    <button v-if="currentUser" type="button" class="mobile-user-chip" @click="navigate('/settings?tab=account')">
      <span>{{ currentUser.username }}</span>
    </button>
  </header>

  <!-- Sidebar Overlay -->
  <div class="sidebar-overlay" :class="{ open: sidebarOpen }" @click="sidebarOpen = false"></div>

  <div class="app-layout">
    <aside id="app-navigation" class="sidebar" :class="{ open: sidebarOpen }" :inert="mobile && !sidebarOpen" @keydown.esc="sidebarOpen = false">
      <div class="sidebar-logo">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
        <span style="flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">PVE Advanced Tools</span>
        <button ref="menuCloseButton" type="button" class="sidebar-close-btn" aria-label="关闭菜单" @click="sidebarOpen = false">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <nav class="sidebar-nav">
        <template v-for="group in visibleNavGroups" :key="group.name">
          <!-- 无子项的一级项（总览） -->
          <router-link
            v-if="!group.children"
            class="nav-item"
            :class="{ active: activeGroup === group.name }"
            :to="group.path!"
            @click="sidebarOpen = false"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
            {{ group.label }}
          </router-link>
          <!-- 有子项的一级组（可折叠） -->
          <div v-else>
            <button
              type="button"
              class="nav-item nav-group-header"
              :aria-expanded="isExpanded(group.name)"
              :class="{ active: activeGroup === group.name }"
              @click="toggleGroup(group.name)"
            >
              <svg v-if="group.icon === 'ai'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.8L20 10.7l-5.1 3.7 1.9 5.9L12 16.6l-4.8 3.7 1.9-5.9L4 10.7l6.1-1.9L12 3z"/></svg>
              <svg v-else-if="group.icon === 'hosts'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
              <svg v-else-if="group.icon === 'scans'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>
              <svg v-else-if="group.icon === 'netguard'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="4" y1="4" x2="20" y2="20"/></svg>
              <svg v-else-if="group.icon === 'arp'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              <svg v-else-if="group.icon === 'qos'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1117.32 0"/></svg>
              <svg v-else-if="group.icon === 'optimize'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>
              <svg v-else-if="group.icon === 'alerts'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 006 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 01-3.46 0"/></svg>
              <svg v-else-if="group.icon === 'settings'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
              <span style="flex: 1;">{{ group.label }}</span>
              <svg class="chevron" :class="{ open: isExpanded(group.name) }" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
            <div v-show="isExpanded(group.name)" class="nav-children">
              <router-link
                v-for="sub in group.children"
                :key="sub.path"
                :to="sub.path"
                class="nav-subitem"
                :class="{ active: activeSubPath === sub.path }"
                :aria-current-value="activeSubPath === sub.path ? 'page' : 'false'"
                @click="sidebarOpen = false"
              >
                {{ sub.label }}
              </router-link>
            </div>
          </div>
        </template>
      </nav>
      <div class="sidebar-footer">
        <router-link v-if="currentUser" class="user-pill" to="/settings?tab=account" @click="sidebarOpen = false" title="账户与安全">
          <div style="font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">{{ currentUser.username }}</div>
          <span class="user-role-tag">{{ currentUser.role_label }}</span>
        </router-link>
        <router-link v-if="updateAvailable && hasMinRole('super_admin')" class="update-banner" to="/settings?tab=about" @click="sidebarOpen = false">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          <span>新版本 v{{ latestVersion }} 可用</span>
        </router-link>
        <div class="version-text">v{{ appVersion || '...' }}</div>
      </div>
    </aside>
    <main class="main-content" :inert="sidebarOpen">
      <router-view :key="route.path" />
    </main>
  </div>
</template>

<style scoped>
a.nav-item, .user-pill, .update-banner { text-decoration: none; }
.user-pill { color: inherit; }
.sidebar-footer {
  padding: 12px;
}

.user-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  margin-bottom: 8px;
  border-radius: 10px;
  background: rgba(0, 0, 0, 0.035);
  cursor: pointer;
  transition: background 0.15s ease;
}

.user-pill:hover {
  background: rgba(0, 0, 0, 0.06);
}

.user-role-tag {
  font-size: 11px;
  font-weight: 600;
  color: var(--accent);
  background: rgba(0, 122, 255, 0.1);
  padding: 2px 7px;
  border-radius: 999px;
  flex-shrink: 0;
}

.update-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  background: linear-gradient(135deg, rgba(0,122,255,0.08), rgba(88,86,214,0.08));
  border: 1px solid rgba(0,122,255,0.12);
  border-radius: 10px;
  font-size: 12px;
  font-weight: 500;
  color: var(--accent);
  cursor: pointer;
  margin-bottom: 8px;
  transition: all 0.2s;
}

.update-banner:hover {
  background: rgba(0,122,255,0.15);
}

.version-text {
  font-size: 12px;
  color: var(--text-tertiary);
}

:where(.nav-group-header) {
  width: 100%;
  border: 0;
  background: transparent;
  font-family: inherit;
  line-height: inherit;
  text-align: left;
}
.nav-group-header .chevron {
  transition: transform 0.2s;
  flex-shrink: 0;
}
.nav-group-header .chevron.open {
  transform: rotate(180deg);
}

.nav-children {
  margin: 2px 0 6px;
}

.nav-subitem {
  display: block;
  text-decoration: none;
  padding: 7px 12px 7px 40px;
  font-size: 13px;
  color: var(--text-secondary, #666);
  cursor: pointer;
  border-radius: 8px;
  margin: 1px 8px;
  transition: all 0.15s;
}

.nav-subitem:hover {
  background: rgba(0, 122, 255, 0.08);
  color: var(--accent, #007aff);
}

.nav-subitem.active {
  color: var(--accent, #007aff);
  font-weight: 500;
}

.mobile-user-chip {
  display: inline-flex;
  align-items: center;
  max-width: 110px;
  padding: 5px 10px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: rgba(0, 0, 0, 0.04);
  color: var(--text);
  font-size: 12px;
  font-weight: 600;
  font-family: var(--font);
  cursor: pointer;
  flex-shrink: 0;
}
.mobile-user-chip span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.sidebar-close-btn {
  display: none;
  background: rgba(0, 0, 0, 0.05);
  border: none;
  border-radius: 8px;
  width: 32px;
  height: 32px;
  align-items: center;
  justify-content: center;
  color: var(--text-secondary);
  cursor: pointer;
  flex-shrink: 0;
}

@media (max-width: 768px) {
  .nav-group-header, .nav-subitem { transition-property: color, background-color; }
  .sidebar-close-btn {
    display: inline-flex;
  }
  .nav-subitem {
    min-height: 40px;
    display: flex;
    align-items: center;
    font-size: 14px;
    padding: 8px 12px 8px 38px;
  }
  .user-pill {
    min-height: 44px;
  }
}
</style>
