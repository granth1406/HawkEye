import { API_BASE } from './api'

/**
 * One request path for every scan, with a hard timeout.
 *
 * The bug this exists to prevent: a scan request that never settles leaves the
 * screen on "scanning" forever. Every call here resolves within timeoutMs, one
 * way or another, so the UI always has something to show.
 *
 * Returns { ok, status, data, timedOut, networkError }. It never throws for an
 * HTTP status, an abort or a body that is not JSON.
 */
async function send(method, path, { json, form, timeoutMs = 30000 } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  const headers = {}
  let body
  if (form) {
    body = form
  } else if (json !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(json)
  }

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body,
      // The session is a cookie; this is what tells the browser to send it.
      credentials: 'include',
      signal: controller.signal,
    })
    const text = await response.text()
    let data = null
    try {
      data = text ? JSON.parse(text) : null
    } catch {
      data = { error: text.slice(0, 200) || `The server answered ${response.status}.` }
    }
    return { ok: response.ok, status: response.status, data, timedOut: false, networkError: null }
  } catch (error) {
    if (error.name === 'AbortError') {
      return { ok: false, status: 0, data: null, timedOut: true, networkError: null }
    }
    return { ok: false, status: 0, data: null, timedOut: false, networkError: error.message }
  } finally {
    clearTimeout(timer)
  }
}

export const requestJson = (path, options = {}) => send('POST', path, options)
export const getJson = (path, options = {}) => send('GET', path, options)

/** What to show when a request ran out of time. */
export function timeoutMessage(kind) {
  if (kind === 'file') {
    return 'The upload did not finish in time. Check the connection and scan the file again.'
  }
  return 'The scan took too long to answer. Try again.'
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/* VirusTotal's free tier allows 4 lookups a minute, so a check every 20s stays
   inside it. Polling faster earns a 429 and tells the user nothing new. */
export const POLL_INTERVAL_MS = Number(import.meta.env.VITE_SCAN_POLL_MS || 20000)
export const POLL_MAX_WAIT_MS = Number(import.meta.env.VITE_SCAN_POLL_MAX_MS || 5 * 60 * 1000)
export const POLL_MAX_ATTEMPTS = Math.floor(POLL_MAX_WAIT_MS / POLL_INTERVAL_MS)

/**
 * Follow a file scan the server has accepted.
 *
 * The server hands back a scan id when VirusTotal is analysing a file it has not
 * seen before. This polls it, reporting every stage so the screen can show
 * which step it is on and how many checks have run, and it always returns:
 *   { kind: 'complete', data }        the verdict
 *   { kind: 'timeout',  message }     still analysing upstream, stop waiting
 *   { kind: 'error',    status, data } the poll itself failed
 *   { kind: 'cancelled' }             a newer scan replaced this one
 */
export async function pollFileScan(
  id,
  { onStage, shouldContinue = () => true, maxWaitMs = POLL_MAX_WAIT_MS, intervalMs = POLL_INTERVAL_MS } = {},
) {
  const startedAt = Date.now()
  let attempt = 0
  let failures = 0

  while (Date.now() - startedAt < maxWaitMs) {
    await sleep(intervalMs)
    if (!shouldContinue()) return { kind: 'cancelled' }

    attempt += 1
    const elapsedSeconds = Math.round((Date.now() - startedAt) / 1000)
    const res = await getJson(`/scan/file/${id}`, { timeoutMs: 20000 })
    if (!shouldContinue()) return { kind: 'cancelled' }

    if (res.timedOut || res.networkError) {
      failures += 1
      if (failures >= 3) {
        return {
          kind: 'error',
          status: 0,
          data: {
            error:
              'Lost contact with the server while waiting for the verdict. Scan the file again - once VirusTotal has finished it, the result comes back instantly.',
          },
        }
      }
      onStage?.({ stage: 'waiting', attempt, elapsedSeconds, maxAttempts: POLL_MAX_ATTEMPTS })
      continue
    }
    failures = 0

    if (res.status === 200 && res.data && res.data.status === 'complete') {
      return { kind: 'complete', data: res.data, attempt }
    }
    if (res.status === 202) {
      onStage?.({
        stage: 'analysing',
        attempt,
        elapsedSeconds,
        maxAttempts: POLL_MAX_ATTEMPTS,
        upstream: res.data && res.data.stage,
      })
      continue
    }
    return { kind: 'error', status: res.status, data: res.data }
  }

  const waited = maxWaitMs >= 60000 ? `${Math.round(maxWaitMs / 60000)} minutes` : `${Math.round(maxWaitMs / 1000)} seconds`
  return {
    kind: 'timeout',
    attempt,
    message: `VirusTotal has been analysing this file for ${waited} without finishing. It is saved in your history as Not checked, and it keeps running on their side - scan the same file again later and the finished report comes back instantly.`,
  }
}
