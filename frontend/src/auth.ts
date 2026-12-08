import { ref } from 'vue'
import axios from 'axios'

export type UserRole = 'operator' | 'admin' | 'super_admin'

export interface CurrentUser {
  id: number
  username: string
  role: UserRole
  role_label: string
  totp_enabled: boolean
  passkey_enabled: boolean
}

const ROLE_RANK: Record<UserRole, number> = {
  operator: 1,
  admin: 2,
  super_admin: 3,
}

export const currentUser = ref<CurrentUser | null>(null)

export function hasMinRole(min: UserRole): boolean {
  const role = currentUser.value?.role
  if (!role) return false
  return (ROLE_RANK[role] || 0) >= ROLE_RANK[min]
}

export function roleLabel(role?: string | null): string {
  if (role === 'super_admin') return '超级管理员'
  if (role === 'admin') return '普通管理员'
  if (role === 'operator') return '运维员'
  return role || '未知'
}

export async function fetchCurrentUser(): Promise<CurrentUser | null> {
  const res = await axios.get('/api/auth/me')
  if (res.data?.ok && res.data.user) {
    currentUser.value = res.data.user
    return currentUser.value
  }
  currentUser.value = null
  return null
}

export function clearCurrentUser() {
  currentUser.value = null
}
