import React from 'react'
import TwoFactorSetup from './TwoFactorSetup'

/**
 * The one-time offer to turn on two-factor, shown after signup verification and
 * after a sign-in for an account that has it off.
 *
 * Dismissing it is remembered on the account (POST /2fa/dismiss-prompt), so it
 * follows the user across devices and never appears again - a security nudge
 * that returns every login is a nudge people learn to click away.
 */
export default function TwoFactorPrompt({ isOpen, token, onClose, onDismiss }) {
  return (
    <TwoFactorSetup
      isOpen={isOpen}
      token={token}
      onClose={onClose}
      onNotNow={onDismiss}
      notNowLabel="NOT NOW"
      subtitle="Two minutes, no navigation. You can also do this later from the avatar menu."
    />
  )
}
