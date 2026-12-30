// Role-loading gate for /api/auth/me (round 58).
//
// AdminRoute used to render a loading card until the role arrived,
// with no error branch: when /api/auth/me failed (dead session, 5xx,
// network down) the role never arrived and the page spun forever;
// when the request hung, fetch had no timeout and it spun forever
// too. The gate now always settles: ready (role known), error
// (definite, retryable / sign-in state), or loading only while the
// first attempt is genuinely in flight.

export const ME_REQUEST_TIMEOUT_MS = 10_000

export type RoleGateState = 'loading' | 'error' | 'ready'

// A known role wins over a later refetch error (keep the page, the
// session guard announces a dead session); with no role yet, an
// error is a definite state, never eternal loading.
export function roleGateState(input: { loaded: boolean; error: unknown }): RoleGateState {
  if (input.loaded) return 'ready'
  if (input.error) return 'error'
  return 'loading'
}

// Run a fetch with a hard deadline: abort the underlying request and
// reject even if the fetcher ignores the signal, so callers always
// settle into their error state instead of loading forever.
export async function fetchWithTimeout<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number = ME_REQUEST_TIMEOUT_MS,
): Promise<T> {
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort()
      reject(new Error('request timed out'))
    }, timeoutMs)
  })
  try {
    return await Promise.race([fetcher(controller.signal), deadline])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}
