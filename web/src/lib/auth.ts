export class AuthError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

export async function signIn(password: string, code: string): Promise<void> {
  const res = await fetch('/api/v1/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Nexus-Request': 'console',
    },
    credentials: 'same-origin',
    body: JSON.stringify({ password, code }),
    signal: AbortSignal.timeout(12000),
  }).catch(() => {
    throw new AuthError(0, '服务暂不可用，请稍后重试')
  })
  if (res.ok) return
  const data = await res.json().catch(() => ({ error: '验证失败' }))
  throw new AuthError(res.status, data.error || '验证失败')
}

export async function checkSession(): Promise<boolean> {
  const res = await fetch('/api/v1/overview?period=24h', {
    method: 'GET',
    headers: { 'X-Nexus-Request': 'console' },
    credentials: 'same-origin',
    signal: AbortSignal.timeout(10000),
  }).catch(() => null)
  return !!res && res.ok
}
