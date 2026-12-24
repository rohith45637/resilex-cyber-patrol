import { useCallback, useEffect, useState } from 'react'

/**
 * Fetches live backend status from `/health` (proxied to FastAPI in dev).
 * Returns status ('checking' | 'ok' | 'offline'), parsed JSON details, and a refresh callback.
 */
export function useBackendHealth() {
  const [status, setStatus] = useState('checking')
  const [details, setDetails] = useState(null)
  const [lastChecked, setLastChecked] = useState(null)

  const checkHealth = useCallback(async (signal) => {
    setStatus('checking')
    try {
      const response = await fetch('/health', {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal,
      })
      if (!response.ok) {
        setStatus('offline')
        setDetails(null)
        setLastChecked(new Date())
        return
      }
      const data = await response.json()
      const isOk =
        typeof data?.status === 'string' &&
        data.status.toLowerCase() === 'ok'
      setStatus(isOk ? 'ok' : 'offline')
      setDetails(data)
      setLastChecked(new Date())
    } catch (err) {
      if (err?.name === 'AbortError') return
      setStatus('offline')
      setDetails(null)
      setLastChecked(new Date())
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    checkHealth(controller.signal)
    return () => controller.abort()
  }, [checkHealth])

  const refresh = useCallback(() => {
    checkHealth()
  }, [checkHealth])

  return { status, details, lastChecked, refresh }
}
