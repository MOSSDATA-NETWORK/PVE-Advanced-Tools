<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { inviteApi } from '../api'
import { formatTime } from '../time'
import MfaEnroll from '../components/MfaEnroll.vue'

const route = useRoute()
const router = useRouter()
const token = String(route.params.token || '')

const checking = ref(true)
const inviteInfo = ref<{ role: string; role_label: string; note?: string; invited_by?: string; expires_at: string } | null>(null)
const invalidError = ref('')

const step = ref(1) // 1=创建个人账号, 2=绑定二次验证, 3=完成
const username = ref('')
const password = ref('')
const confirmPassword = ref('')
const loading = ref(false)
const error = ref('')
const enrolledMethod = ref<'totp' | 'passkey' | ''>('')

const stepText = ['', '步骤 1 / 3 · 创建个人账号', '步骤 2 / 3 · 绑定二次验证', '步骤 3 / 3 · 加入成功']

onMounted(async () => {
  try {
    const res = await inviteApi.inspect(token)
    if (res.ok) {
      inviteInfo.value = res.data
    } else {
      invalidError.value = res.error || '邀请链接无效、已过期或已被使用'
    }
  } catch (e: any) {
    invalidError.value = e.response?.data?.error || '无法验证邀请链接，请稍后再试'
  } finally {
    checking.value = false
  }
})

async function submitRegister() {
  const name = username.value.trim()
  if (name.length < 2 || name.length > 32 || !/^[A-Za-z0-9._-]+$/.test(name)) {
    error.value = '用户名需为 2-32 位字母、数字或 . _ - 字符'
    return
  }
  if (password.value.length < 8) {
    error.value = '密码至少 8 位'
    return
  }
  if (password.value !== confirmPassword.value) {
    error.value = '两次输入的密码不一致'
    return
  }

  loading.value = true
  error.value = ''
  try {
    const res = await inviteApi.accept(token, { username: name, password: password.value })
    if (res.ok) {
      step.value = 2
    } else {
      error.value = res.error || '注册失败'
    }
  } catch (e: any) {
    error.value = e.response?.data?.error || '注册失败，请检查网络或重试'
  } finally {
    loading.value = false
  }
}

function onEnrolled(method: 'totp' | 'passkey') {
  enrolledMethod.value = method
  password.value = ''
  confirmPassword.value = ''
  step.value = 3
}

function finish() {
  router.push('/')
}
</script>

<template>
  <div class="invite-page">
    <div class="invite-card">
      <div v-if="checking" style="text-align: center; padding: 32px 0;">
        <div class="spinner" style="margin: 0 auto 12px;"></div>
        <p style="font-size: 14px; color: var(--text-secondary);">正在验证邀请链接...</p>
      </div>

      <div v-else-if="invalidError" style="text-align: center; padding: 12px 0;">
        <div style="font-size: 42px; margin-bottom: 12px;">⚠️</div>
        <h1 class="invite-title">邀请链接不可用</h1>
        <p class="invite-subtitle" style="margin-bottom: 24px;">{{ invalidError }}</p>
        <button class="btn btn-secondary" @click="router.push('/login')">前往登录页</button>
      </div>

      <template v-else>
        <p class="invite-step">{{ stepText[step] }}</p>

        <!-- Step 1: 创建个人账号 -->
        <template v-if="step === 1">
          <div class="invite-logo">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="40" height="40">
              <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
              <circle cx="9" cy="7" r="4" />
              <line x1="19" y1="8" x2="19" y2="14" />
              <line x1="22" y1="11" x2="16" y2="11" />
            </svg>
          </div>
          <h1 class="invite-title">加入运维团队</h1>
          <p class="invite-subtitle">
            <span v-if="inviteInfo?.invited_by">{{ inviteInfo.invited_by }} 邀请你加入，</span>
            分配角色：<span class="badge badge-online" style="vertical-align: middle;">{{ inviteInfo?.role_label }}</span>
          </p>

          <div v-if="inviteInfo?.note" class="invite-note">
            备注：{{ inviteInfo.note }}
          </div>

          <div class="form-group">
            <label class="form-label" for="inv-username">用户名</label>
            <input id="inv-username" class="form-input" v-model="username" autocomplete="username" placeholder="2-32 位字母/数字/._-" />
          </div>
          <div class="form-group">
            <label class="form-label" for="inv-password">登录密码</label>
            <input id="inv-password" class="form-input" type="password" v-model="password" autocomplete="new-password" placeholder="至少 8 位" />
          </div>
          <div class="form-group">
            <label class="form-label" for="inv-confirm">确认密码</label>
            <input id="inv-confirm" class="form-input" type="password" v-model="confirmPassword" autocomplete="new-password" placeholder="再次输入密码" @keyup.enter="submitRegister" />
          </div>

          <div v-if="error" role="alert" style="color: var(--red); font-size: 14px; margin-bottom: 16px;">{{ error }}</div>

          <button class="btn btn-primary" style="width: 100%;" @click="submitRegister" :disabled="loading">
            {{ loading ? '创建中...' : '创建账号并下一步' }}
          </button>
          <p v-if="inviteInfo?.expires_at" style="text-align: center; font-size: 12px; color: var(--text-tertiary); margin-top: 12px;">
            链接有效期至 {{ formatTime(inviteInfo.expires_at) }}（使用一次即失效）
          </p>
        </template>

        <!-- Step 2: 绑定个人二次验证 -->
        <template v-if="step === 2">
          <MfaEnroll :password="password" @done="onEnrolled" />
        </template>

        <!-- Step 3: 加入完成 -->
        <template v-if="step === 3">
          <div style="text-align: center;">
            <div style="font-size: 48px; margin-bottom: 16px;">✅</div>
            <h1 class="invite-title">欢迎加入团队</h1>
            <p class="invite-subtitle">
              {{ enrolledMethod === 'passkey' ? 'Passkey 已注册，之后可直接使用 Passkey 登录' : 'TOTP 已绑定，之后登录需输入个人账号、密码与验证码' }}
            </p>
            <button class="btn btn-primary" style="margin-top: 24px;" @click="finish">
              进入控制台
            </button>
          </div>
        </template>
      </template>
    </div>
  </div>
</template>

<style scoped>
.invite-page {
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--bg);
  padding: max(20px, env(safe-area-inset-top, 0px)) max(16px, env(safe-area-inset-right, 0px)) max(20px, env(safe-area-inset-bottom, 0px)) max(16px, env(safe-area-inset-left, 0px));
}
.invite-card {
  background: var(--bg-secondary);
  border-radius: 20px;
  box-shadow: var(--shadow-lg);
  padding: 40px;
  width: 100%;
  max-width: 440px;
}
@media (max-width: 768px) {
  .invite-card {
    padding: 28px 20px;
    border-radius: 18px;
  }
  .invite-title {
    font-size: 21px;
  }
}
.invite-step {
  font-size: 12px;
  color: var(--text-secondary);
  text-align: center;
  margin: 0 0 16px;
}
.invite-logo {
  text-align: center;
  color: var(--accent);
  margin-bottom: 14px;
}
.invite-title {
  text-align: center;
  font-size: 24px;
  font-weight: 700;
  margin-bottom: 6px;
}
.invite-subtitle {
  text-align: center;
  font-size: 14px;
  color: var(--text-secondary);
  margin-bottom: 22px;
  line-height: 1.6;
}
.invite-note {
  padding: 10px 14px;
  margin-bottom: 18px;
  border-radius: 10px;
  background: rgba(0, 122, 255, 0.06);
  border: 1px solid rgba(0, 122, 255, 0.14);
  font-size: 13px;
  color: var(--text-secondary);
}
</style>
