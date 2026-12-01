// =============================================================================
// FootprintHub — Opt-Out Registry Page
// =============================================================================

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowLeft, CheckCircle2, ShieldOff } from 'lucide-react'
import { identityApi, ApiError } from '../api/client'

export default function OptOutPage() {
  const [email, setEmail] = useState('')
  const [code, setCode] = useState('')
  const [reason, setReason] = useState('')
  const [deliveryNotice, setDeliveryNotice] = useState('')
  const [step, setStep] = useState<'request' | 'confirm' | 'done'>('request')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleRequestCode = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const res = await identityApi.requestOptOut(email.trim())
      setDeliveryNotice(res.message || '')
      setStep('confirm')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to send verification code.')
    } finally {
      setLoading(false)
    }
  }

  const handleConfirmOptOut = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await identityApi.confirmOptOut(email.trim(), code.trim(), reason.trim() || undefined)
      setStep('done')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to confirm opt-out.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="max-w-xl mx-auto px-4 sm:px-6 py-12">
      <Link
        to="/terms"
        className="inline-flex items-center gap-1.5 text-sm text-zinc-400 hover:text-zinc-200 mb-6"
      >
        <ArrowLeft className="w-4 h-4" />
        Back to Terms &amp; Privacy
      </Link>

      <div className="glass-card p-8 space-y-5">
        <div className="flex items-center gap-3">
          <ShieldOff className="w-7 h-7 text-indigo-400" />
          <div>
            <h1 className="text-xl font-bold text-zinc-100">Identity Opt-Out Registry</h1>
            <p className="text-xs text-zinc-400">
              Verify an email address to permanently block it from Identity Exposure searches. Only a cryptographic hash is stored.
            </p>
          </div>
        </div>

        {step === 'request' && (
          <form onSubmit={handleRequestCode} className="space-y-4 text-sm">
            <div>
              <label className="block text-xs font-medium text-zinc-400 mb-1">Email address to opt out</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3.5 py-2.5 text-zinc-100 font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-400 mb-1">Optional reason</label>
              <input
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Personal privacy preference"
                className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3.5 py-2 text-zinc-100"
              />
            </div>
            {error && <div className="text-xs text-red-400">{error}</div>}
            <button
              type="submit"
              disabled={loading}
              className="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-medium py-2.5 rounded-lg"
            >
              {loading ? 'Sending code...' : 'Send 6-digit confirmation code'}
            </button>
          </form>
        )}

        {step === 'confirm' && (
          <form onSubmit={handleConfirmOptOut} className="space-y-4 text-sm">
            <p className="text-xs text-zinc-300">
              Enter the 6-digit code sent to <span className="font-mono text-zinc-100">{email}</span>. Expires in 10 minutes (5 attempts max).
            </p>
            {deliveryNotice && (
              <p className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg p-2.5">
                {deliveryNotice}
              </p>
            )}
            <input
              type="text"
              required
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
              placeholder="123456"
              className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3.5 py-2.5 text-zinc-100 font-mono text-center text-lg tracking-widest"
            />
            {error && <div className="text-xs text-red-400">{error}</div>}
            <button
              type="submit"
              disabled={loading || code.length !== 6}
              className="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-medium py-2.5 rounded-lg"
            >
              {loading ? 'Confirming...' : 'Confirm Opt-Out Block'}
            </button>
          </form>
        )}

        {step === 'done' && (
          <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-start gap-2.5">
            <CheckCircle2 className="w-4 h-4 flex-shrink-0 mt-0.5" />
            <div>
              <strong>Opt-out confirmed.</strong> Future Identity Exposure searches and organization scans for this address are now blocked.
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
