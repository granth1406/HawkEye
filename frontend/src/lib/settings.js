// lib/settings.js
//
// The settings page's calls. Every response here describes a key's state; none
// of them ever carries a key value, and nothing on this side would know what to
// do with one if it did.
import { API_BASE, withSession } from './api'

const JSON_HEADERS = { 'Content-Type': 'application/json' }

async function read(res) {
  const body = await res.json().catch(() => ({}))
  if (!res.ok) {
    const error = new Error(body.error || `That did not work (${res.status}).`)
    error.code = body.code
    error.status = res.status
    throw error
  }
  return body
}

/** Account, key states and today's allowance, in one call. */
export const fetchSettings = async () => read(await fetch(`${API_BASE}/settings`, withSession()))

/** Save this account's key for one provider. The value goes up and never comes back. */
export const saveKey = async (provider, key) =>
  read(
    await fetch(`${API_BASE}/settings/keys/${provider}`, withSession({
      method: 'PUT',
      headers: JSON_HEADERS,
      body: JSON.stringify({ key }),
    }))
  )

/** Drop this account's key, so the server's value applies again. */
export const clearKey = async (provider) =>
  read(await fetch(`${API_BASE}/settings/keys/${provider}`, withSession({ method: 'DELETE' })))

export const changePassword = async (currentPassword, newPassword) =>
  read(
    await fetch(`${API_BASE}/auth/change-password`, withSession({
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ currentPassword, newPassword }),
    }))
  )
