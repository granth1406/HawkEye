import React, { useState, useEffect } from 'react'
import TwoFactorLogin from './TwoFactorLogin'
import { API_BASE, GOOGLE_CLIENT_ID } from '../lib/api'

export default function AuthForm({ onSuccess, onNeedsVerification }) {
  const [loading, setLoading] = useState(false)
  const [activeTab, setActiveTab] = useState('login')
  const [message, setMessage] = useState(null)
  const [requiresTwoFA, setRequiresTwoFA] = useState(false)
  const [pendingUserId, setPendingUserId] = useState(null)
  
  const [loginEmail, setLoginEmail] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [regName, setRegName] = useState('')
  const [regEmail, setRegEmail] = useState('')
  const [regPassword, setRegPassword] = useState('')


  // Initialize Google Sign-In
  useEffect(() => {
    // Check if google is available
    if (window.google) {
      try {
        window.google.accounts.id.initialize({
          client_id: GOOGLE_CLIENT_ID,
          callback: handleGoogleLogin,
          error_callback: () => {
            console.error('Google Sign-In initialization error. Please ensure http://localhost:3002 is added as an authorized origin in Google Cloud Console.');
          }
        });

        // Render the Sign-In button
        const googleButtonElement = document.getElementById('google-signin-button');
        if (googleButtonElement) {
          window.google.accounts.id.renderButton(googleButtonElement, {
            theme: 'outline',
            size: 'large',
            width: '100%'
          });
        }
      } catch (error) {
        console.error('Failed to initialize Google Sign-In:', error);
        showMessage('Google Sign-In is not available. Please try email/password login.', 'error');
      }
    }
  }, [activeTab]);

  const handleGoogleLogin = async (response) => {
    try {
      setLoading(true);
      const googleToken = response.credential;

      const res = await fetch(`${API_BASE}/auth/google`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ googleToken })
      });

      const data = await res.json();

      if (res.ok) {
        localStorage.setItem('hawkeye_token', data.token);
        localStorage.setItem('hawkeye_user', data.user.email);
        showMessage('Google login successful!', 'success');
        onSuccess(data.token, data.user.email);
      } else {
        showMessage(data.error || 'Google login failed', 'error');
      }
    } catch (error) {
      showMessage('Error: ' + error.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  const showMessage = (msg, type) => {
    setMessage({ text: msg, type })
    setTimeout(() => setMessage(null), 5000)
  }

  const handleRegister = async (e) => {
    e.preventDefault()
    if (!regName || !regEmail || !regPassword) {
      showMessage('Please fill in all fields', 'error')
      return
    }

    setLoading(true)
    try {
      const response = await fetch(`${API_BASE}/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: regName,
          email: regEmail,
          password: regPassword
        })
      })

      const data = await response.json()

      if (response.ok) {
        setRegName('')
        setRegEmail('')
        setRegPassword('')
        // The account exists but is not usable until the emailed code is entered.
        if (data.verificationPending && onNeedsVerification) {
          onNeedsVerification(data.email || regEmail)
          return
        }
        showMessage('Account created! Now login with your credentials.', 'success')
        setActiveTab('login')
      } else {
        showMessage(data.error || 'Registration failed', 'error')
      }
    } catch (error) {
      showMessage('Error: ' + error.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  const handleLogin = async (e) => {
    e.preventDefault()
    if (!loginEmail || !loginPassword) {
      showMessage('Please enter email and password', 'error')
      return
    }

    setLoading(true)
    try {
      const response = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: loginEmail,
          password: loginPassword
        })
      })

      const data = await response.json()

      if (response.ok) {
        // Check if 2FA is required
        if (data.requiresTwoFactor) {
          setRequiresTwoFA(true)
          setPendingUserId(data.userId)
          showMessage('Enter your 2FA code to continue', 'info')
        } else {
          localStorage.setItem('hawkeye_token', data.token)
          localStorage.setItem('hawkeye_user', data.user.email)
          setLoginEmail('')
          setLoginPassword('')
          onSuccess(data.token, data.user.email)
        }
      } else if (response.status === 403 && data.code === 'EMAIL_NOT_VERIFIED' && onNeedsVerification) {
        // The address is real but unverified: send them to the code screen.
        onNeedsVerification(data.email || loginEmail)
      } else {
        showMessage(data.error || 'Login failed', 'error')
      }
    } catch (error) {
      showMessage('Error: ' + error.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="w-full">
      {/* Show 2FA login if required */}
      {requiresTwoFA && pendingUserId ? (
        <TwoFactorLogin
          userId={pendingUserId}
          onSuccess={(data) => {
            setRequiresTwoFA(false)
            setPendingUserId(null)
            setLoginEmail('')
            setLoginPassword('')
            onSuccess(data.token, data.user.email)
          }}
          onBack={() => {
            setRequiresTwoFA(false)
            setPendingUserId(null)
          }}
        />
      ) : (
        <div className="space-y-4">
          {message && (
            <div
              role="alert"
              className={`px-3 py-2 rounded-md border font-mono text-[11px] ${
                message.type === 'success'
                  ? 'bg-accent-500/10 text-accent-300 border-accent-600/40'
                  : 'bg-red-500/10 text-red-200 border-red-500/40'
              }`}
            >
              {message.text}
            </div>
          )}

          <div className="flex items-center gap-0.5 bg-ink-950 border border-line-strong rounded-md p-[3px]" role="tablist" aria-label="Sign in or sign up">
            {[
              ['login', 'Login'],
              ['register', 'Signup'],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={activeTab === id}
                onClick={() => setActiveTab(id)}
                className={`flex-1 px-3 py-[7px] rounded font-mono text-[10.5px] uppercase tracking-[0.1em] transition-colors ${
                  activeTab === id ? 'bg-accent-500 text-[#06120b] font-semibold' : 'text-ink-400 hover:text-ink-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {activeTab === 'login' && (
            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label htmlFor="login-email" className="label-mono block mb-1">Email</label>
                <input
                  id="login-email"
                  type="email"
                  placeholder="you@example.com"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  className="field text-[13px]"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="label-mono block mb-1">Password</label>
                <input
                  id="login-password"
                  type="password"
                  placeholder="••••••••"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  className="field text-[13px]"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="btn-accent w-full py-2 font-mono text-[11px] uppercase tracking-[0.12em]"
              >
                {loading ? 'Signing in…' : 'Sign in'}
              </button>

              <div className="flex items-center gap-2 my-1">
                <div className="flex-1 border-t border-line-strong"></div>
                <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">or</span>
                <div className="flex-1 border-t border-line-strong"></div>
              </div>

              <div id="google-signin-button" className="w-full"></div>
            </form>
          )}

          {activeTab === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3">
              <div>
                <label htmlFor="reg-name" className="label-mono block mb-1">Name</label>
                <input
                  id="reg-name"
                  type="text"
                  placeholder="John Doe"
                  value={regName}
                  onChange={(e) => setRegName(e.target.value)}
                  className="field text-[13px]"
                />
              </div>

              <div>
                <label htmlFor="reg-email" className="label-mono block mb-1">Email</label>
                <input
                  id="reg-email"
                  type="email"
                  placeholder="you@example.com"
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  className="field text-[13px]"
                />
              </div>

              <div>
                <label htmlFor="reg-password" className="label-mono block mb-1">Password</label>
                <input
                  id="reg-password"
                  type="password"
                  placeholder="••••••••"
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  className="field text-[13px]"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="btn-accent w-full py-2 font-mono text-[11px] uppercase tracking-[0.12em]"
              >
                {loading ? 'Creating account…' : 'Create account'}
              </button>

              <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500 leading-relaxed">
                we email a six-digit code; the account works once it is entered
              </p>

              <div className="flex items-center gap-2 my-1">
                <div className="flex-1 border-t border-line-strong"></div>
                <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">or</span>
                <div className="flex-1 border-t border-line-strong"></div>
              </div>

              <div id="google-signin-button" className="w-full"></div>
            </form>
          )}
        </div>
      )}
    </div>
  )
}
