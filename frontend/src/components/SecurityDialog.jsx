import React, { useEffect, useRef } from 'react'
import { LockIcon } from './Icons'
import TwoFactorSettings from './TwoFactorSettings'

/**
 * Security, reached from the avatar menu rather than the rail: an account
 * setting, not a place you work. Same components as the sign-in offer, so there
 * is one implementation of enrolling and one of disabling.
 */
export default function SecurityDialog({ isOpen, onClose, token }) {
  const ref = useRef(null)

  useEffect(() => {
    if (!isOpen) return undefined
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    ref.current?.focus()
    return () => document.removeEventListener('keydown', onKey)
  }, [isOpen, onClose])

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 bg-ink-950/80 backdrop-blur-sm flex items-center justify-center z-50 p-4">
      <div
        ref={ref}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="security-dialog-title"
        className="panel w-full max-w-lg max-h-[90vh] overflow-y-auto focus:outline-none"
      >
        <div className="panel-head">
          <h2 id="security-dialog-title" className="panel-title flex items-center gap-2">
            <LockIcon className="w-4 h-4 text-accent-400" aria-hidden="true" />
            Security
          </h2>
          <button type="button" onClick={onClose} className="panel-meta hover:text-ink-200" aria-label="Close security settings">
            close ✕
          </button>
        </div>
        <div className="p-4">
          <TwoFactorSettings token={token} />
        </div>
      </div>
    </div>
  )
}
