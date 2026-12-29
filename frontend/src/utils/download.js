/**
 * Download a binary export/notice/ZIP from an authenticated FastAPI endpoint.
 */
export async function downloadAuthenticatedFile(url, fallbackFilename, token, onSessionExpired) {
  const res = await fetch(url, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
    },
  })
  if (res.status === 401) {
    onSessionExpired?.()
    throw new Error('Session expired.')
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const json = await res.json()
      if (json?.detail) detail = String(json.detail)
    } catch {
      // Ignore non-JSON error body
    }
    throw new Error(detail)
  }

  let filename = fallbackFilename
  const cd = res.headers.get('content-disposition') || ''
  const m = cd.match(/filename="?([^";\n]+)"?/i)
  if (m && m[1]) {
    filename = m[1].trim()
  }

  const blob = await res.blob()
  const objUrl = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = objUrl
    link.download = filename
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    URL.revokeObjectURL(objUrl)
  }
}
