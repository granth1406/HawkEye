import React, { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import AppShell from '../components/AppShell'
import EmailVerify from '../components/EmailVerify'
import { getSessionUser, rememberUser } from '../lib/api'

/**
 * Standalone verification screen, so a link or a redirect can land here.
 * The email comes from ?email=; without one there is nothing to verify, so the
 * page sends people back to sign in.
 */
export default function VerifyEmailPage() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const [notice, setNotice] = useState(null)
  const email = params.get('email') || ''
  const user = getSessionUser()

  const onVerified = (verifiedUser) => {
    // The server set the session cookie on a successful verification; this only
    // remembers the name to show in the shell.
    rememberUser((verifiedUser && verifiedUser.email) || email)
    setNotice('Verified. Taking you to the console…')
    setTimeout(() => navigate('/dashboard'), 700)
  }

  return (
    <AppShell user={user} crumb="console / verify email">
      <div className="max-w-md">
        <div className="panel p-6">
          {email ? (
            <EmailVerify email={email} initialCooldown={60} onVerified={onVerified} onBack={() => navigate('/dashboard')} />
          ) : (
            <>
              <p className="label-mono text-ink-400">Email verification</p>
              <h1 className="mt-1 text-lg font-semibold text-ink-100">No address to verify</h1>
              <p className="mt-2 text-sm text-ink-300">
                This page needs the address that was just registered. Sign up again, or sign in and follow the prompt.
              </p>
              <button type="button" onClick={() => navigate('/dashboard')} className="btn-accent mt-4 w-full py-2 font-mono text-[11px] tracking-[0.12em]">
                BACK TO SIGN IN
              </button>
            </>
          )}
          {notice && <p className="mt-3 font-mono text-[11px] text-accent-300">{notice}</p>}
        </div>
      </div>
    </AppShell>
  )
}
