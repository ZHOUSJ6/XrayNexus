import { parseLocalDateEndUnix, toLocalDateInput } from './api'

interface Limits {
  quota: number
  expiry: number
  reset_days?: number
  max_ips: number
  max_connections: number
}

export function userLimitDraft(item?: Limits) {
  return {
    quotaGB: (item?.quota || 0) / 1e9,
    expiry: item?.expiry ? toLocalDateInput(item.expiry * 1000) : '',
    resetDays: item?.reset_days || 0,
    maxIPs: item?.max_ips || 0,
    maxConnections: item?.max_connections || 0,
  }
}

export type UserLimitDraft = ReturnType<typeof userLimitDraft>

export function userLimitPayload(draft: UserLimitDraft) {
  return {
    quota: Math.max(0, Math.round(draft.quotaGB * 1e9)),
    expiry: draft.expiry ? parseLocalDateEndUnix(draft.expiry) : 0,
    reset_days: Math.max(0, Math.min(365, Math.floor(draft.resetDays || 0))),
    max_ips: Math.max(0, Math.floor(draft.maxIPs || 0)),
    max_connections: Math.max(0, Math.floor(draft.maxConnections || 0)),
  }
}
