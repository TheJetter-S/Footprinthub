// =============================================================================
// FootprintHub — Home Page (Matches Requested UI Design)
// =============================================================================

import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Loader2, AlertCircle, Globe, UserCheck, Lock, CheckCircle2 } from 'lucide-react'
import { scansApi, identityApi, ApiError, IdentityQuotaStatus } from '../api/client'

export default function HomePage() {
  const navigate = useNavigate()
  const [checkCategory, setCheckCategory] = useState<'domain' | 'identity'>('domain')
  const [domain, setDomain] = useState('')
  const [profile, setProfile] = useState<'passive' | 'standard' | 'full'>('passive')
  const [authorized, setAuthorized] = useState(true)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  // Identity Exposure state
  const [idMode, setIdMode] = useState<'username' | 'email' | 'phone'>('username')
  const [idInput, setIdInput] = useState('')
  const [purpose, setPurpose] = useState('Checking my own digital footprint')
  const [saveResults, setSaveResults] = useState(false)
  const [quota, setQuota] = useState<IdentityQuotaStatus | null>(null)
  const [precheckResult, setPrecheckResult] = useState<Record<string, any> | null>(null)
  const [otpRequested, setOtpRequested] = useState(false)
  const [otpStatusMessage, setOtpStatusMessage] = useState('')
  const [otpSimulated, setOtpSimulated] = useState(false)
  const [otpDigits, setOtpDigits] = useState<string[]>(['', '', '', '', '', ''])
  const [otpExpirySeconds, setOtpExpirySeconds] = useState(600)
  const [otpAttemptsLeft, setOtpAttemptsLeft] = useState(5)
  const [verificationToken, setVerificationToken] = useState('')
  const [showOptionalOtp, setShowOptionalOtp] = useState(false)
  const [platformCoverage, setPlatformCoverage] = useState<{ total: number; enabled: number; unavailable: number } | null>(null)

  useEffect(() => {
    identityApi.getQuota().then(setQuota).catch(() => {})
    identityApi.getPlatformCoverage().then(setPlatformCoverage).catch(() => {})
  }, [])

  useEffect(() => {
    if (!otpRequested || otpExpirySeconds <= 0) return
    const t = window.setInterval(() => {
      setOtpExpirySeconds((s) => (s > 0 ? s - 1 : 0))
    }, 1000)
    return () => window.clearInterval(t)
  }, [otpRequested, otpExpirySeconds])

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault()
    const cleanDomain = domain.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
    
    if (!cleanDomain) {
      setError('Please enter a target domain name.')
      return
    }

    if (!authorized) {
      setError('You must confirm authorization before scanning.')
      return
    }

    setError('')
    setLoading(true)

    try {
      const scan = await scansApi.create(cleanDomain, profile, authorized)
      navigate(`/scan/${scan.id}`, { state: { initialScan: scan } })
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message)
      } else {
        setError('Failed to start scan. Please verify target and backend connection.')
      }
    } finally {
      setLoading(false)
    }
  }

  // Display target in sample preview
  const displayTarget = domain.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '') || 'example.com'

  const handleIdentityUsernameSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = idInput.trim().replace(/^@+/, '')
    if (!clean) {
      setError('Please enter a username handle.')
      return
    }
    if (!authorized) {
      setError('You must confirm authorization before searching.')
      return
    }
    if (purpose.trim().length < 5) {
      setError('Please declare the purpose of this search (min 5 characters).')
      return
    }
    setError('')
    setLoading(true)
    try {
      const res = await identityApi.searchUsername(clean, purpose.trim(), { saveResults })
      navigate('/identity', {
        state: {
          searchId: res.search_id,
          wsUrl: res.status === 'completed' ? undefined : res.ws_url,
          mode: 'username',
          identifier: clean,
          purpose: purpose.trim(),
          notice: res.notice,
          attribution: res.attribution,
          report: res.status === 'completed' ? (res as any) : undefined,
        },
      })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to start username search.')
    } finally {
      setLoading(false)
    }
  }

  const handlePrecheckAndSendOtp = async () => {
    const clean = idInput.trim()
    if (!clean) {
      setError(`Enter a${idMode === 'email' ? 'n email address' : ' phone number'} first.`)
      return
    }
    setError('')
    setLoading(true)
    try {
      const pre = await identityApi.precheck(idMode as 'email' | 'phone', clean)
      setPrecheckResult(pre)
      const otpRes = await identityApi.requestOtp(idMode as 'email' | 'phone', clean)
      setOtpRequested(true)
      setOtpStatusMessage(otpRes.message || 'Verification code sent.')
      setOtpSimulated(Boolean(otpRes.simulated))
      setOtpExpirySeconds(otpRes.expires_in_seconds || 600)
      setOtpAttemptsLeft(otpRes.max_attempts || 5)
      setOtpDigits(['', '', '', '', '', ''])
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not send verification code.')
    } finally {
      setLoading(false)
    }
  }

  const handleFreeEmailCheck = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = idInput.trim()
    if (!clean) {
      setError('Please enter an email address.')
      return
    }
    if (purpose.trim().length < 5) {
      setError('Please enter a purpose declaration (min 5 characters).')
      return
    }
    setError('')
    setLoading(true)
    try {
      const res = await identityApi.investigateEmail(clean, purpose.trim(), saveResults)
      navigate('/identity', {
        state: {
          searchId: res.investigation_id,
          wsUrl: res.report ? undefined : (res.ws_url || undefined),
          mode: 'email',
          identifier: res.email || clean,
          purpose: purpose.trim(),
          notice: res.notice,
          report: res.report,
        },
      })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Email investigation failed.')
    } finally {
      setLoading(false)
    }
  }

  const handleVerifyAndRun = async (e: React.FormEvent) => {
    e.preventDefault()
    const clean = idInput.trim()
    const code = otpDigits.join('')
    if (purpose.trim().length < 5) {
      setError('Please enter a purpose declaration (min 5 characters).')
      return
    }
    setError('')
    setLoading(true)
    try {
      let tok = verificationToken
      if (!tok) {
        if (code.length !== 6) {
          setError('Enter the 6-digit verification code sent to your identifier.')
          setLoading(false)
          return
        }
        const confirmed = await identityApi.confirmOtp(idMode as 'email' | 'phone', clean, code)
        tok = confirmed.verification_token
        setVerificationToken(tok)
      }
      if (idMode === 'email') {
        const res = await identityApi.investigateEmail(clean, tok ? purpose.trim() : purpose.trim(), saveResults, tok)
        navigate('/identity', {
          state: {
            searchId: res.investigation_id,
            wsUrl: res.report ? undefined : (res.ws_url || undefined),
            mode: 'email',
            identifier: res.email || clean,
            purpose: purpose.trim(),
            notice: res.notice,
            report: res.report,
          },
        })
        return
      }
      const report = await identityApi.searchPhone(clean, tok, purpose.trim(), saveResults)
      navigate('/identity', {
        state: {
          mode: idMode,
          identifier: clean,
          purpose: purpose.trim(),
          notice: report.notice,
          report,
        },
      })
    } catch (err: any) {
      const msg = err?.message || 'Verification failed.'
      const remMatch = msg.match(/(\d+)\s+attempt/)
      if (remMatch) setOtpAttemptsLeft(Number(remMatch[1]))
      setError(msg)
    } finally {
      setLoading(false)
    }
  }

  const mm = String(Math.floor(otpExpirySeconds / 60)).padStart(2, '0')
  const ss = String(otpExpirySeconds % 60).padStart(2, '0')

  return (
    <main className="flex-grow max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 w-full pt-12 pb-24">
      {/* Hero Section */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-8 items-start">
        {/* Left Column */}
        <div className="lg:col-span-7 flex flex-col items-start pt-2">
          <span className="inline-flex items-center gap-2 rounded-full border border-indigo-500/20 bg-indigo-500/10 px-3 py-1 text-xs font-medium text-indigo-400 uppercase tracking-widest mb-5">
            For authorized security assessments
          </span>

          <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight text-zinc-50 leading-[1.1]">
            {checkCategory === 'domain'
              ? 'Map your external attack surface in one scan.'
              : idMode !== 'username' && otpRequested
              ? 'Verify the identifier is yours.'
              : 'Find where an identity is exposed online.'}
          </h1>

          <p className="mt-4 text-base max-w-2xl leading-relaxed text-zinc-400">
            {checkCategory === 'domain'
              ? 'Enter a domain and FootprintHub gathers DNS, subdomains, certificates, web technologies, exposed services and public intelligence into a single prioritized report.'
              : 'Search a username, or verify an email or phone number you own, to see linked public accounts and breach exposure in one report.'}
          </p>

          {/* Step 1 Selector: Domain footprint vs Identity exposure */}
          <div className="w-full max-w-2xl mt-7">
            <div className="text-xs text-zinc-400 font-medium mb-2.5 flex items-center justify-between">
              <span>1. Choose what to check</span>
              {quota && (
                <span className="text-[11px] text-zinc-500">
                  Identity quota: {quota.remaining}/{quota.limit} left &middot; resets{' '}
                  {new Date(quota.reset_at).toLocaleDateString()}
                </span>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => {
                  setCheckCategory('domain')
                  setError('')
                }}
                className={`text-left rounded-xl p-4 border transition-all ${
                  checkCategory === 'domain'
                    ? 'border-indigo-500/60 bg-indigo-500/10'
                    : 'border-zinc-800 bg-zinc-900/40 hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <Globe className="w-4 h-4 text-indigo-400" />
                  <span>Domain footprint</span>
                </div>
                <p className="mt-1 text-xs text-zinc-400">
                  DNS, subdomains, SSL/TLS, ports, technologies and OSINT for an authorized site.
                </p>
              </button>

              <button
                type="button"
                onClick={() => {
                  setCheckCategory('identity')
                  setError('')
                }}
                className={`text-left rounded-xl p-4 border transition-all ${
                  checkCategory === 'identity'
                    ? 'border-indigo-500/60 bg-indigo-500/10'
                    : 'border-zinc-800 bg-zinc-900/40 hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <UserCheck className="w-4 h-4 text-emerald-400" />
                  <span>Identity exposure</span>
                </div>
                <p className="mt-1 text-xs text-zinc-400">
                  Public accounts and breach exposure linked to a username, or verified email/phone.
                </p>
              </button>
            </div>
          </div>

          {checkCategory === 'domain' ? (
            <>
              {/* Action Area: Domain */}
              <form
                onSubmit={handleStartScan}
                className="w-full max-w-2xl mt-5 p-1.5 rounded-xl border border-zinc-800/80 bg-zinc-900/50 backdrop-blur shadow-sm shadow-black/50"
              >
            {/* Input Bar */}
            <div className="flex items-center w-full gap-2 mb-4 p-1">
              <div className="relative flex-grow flex items-center bg-zinc-950/50 border border-zinc-800 rounded-lg overflow-hidden focus-within:border-indigo-500/50 focus-within:ring-1 focus-within:ring-indigo-500/50 transition-all">
                <span className="pl-4 text-zinc-500 text-sm font-mono select-none">https://</span>
                <input
                  type="text"
                  value={domain}
                  onChange={(e) => {
                    setDomain(e.target.value)
                    if (error) setError('')
                  }}
                  placeholder="example.com"
                  className="w-full bg-transparent text-zinc-50 text-sm py-3 px-2 outline-none placeholder-zinc-600 font-mono"
                  disabled={loading}
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed text-white font-medium py-3 px-6 rounded-lg text-sm transition-all whitespace-nowrap active:scale-95 shadow-lg shadow-indigo-900/20 flex items-center gap-2"
              >
                {loading ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Scanning...</span>
                  </>
                ) : (
                  <span>Start scan</span>
                )}
              </button>
            </div>

            {/* Error Message */}
            {error && (
              <div className="mx-1 mb-3 p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 flex-shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {/* Scan Options */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-1">
              {/* Passive (Recommended) */}
              <div
                onClick={() => setProfile('passive')}
                className={`relative rounded-lg p-4 cursor-pointer transition-all ${
                  profile === 'passive'
                    ? 'border border-indigo-500/50 bg-indigo-500/5 hover:bg-indigo-500/10'
                    : 'border border-zinc-800/80 bg-zinc-950/50 hover:border-zinc-700 hover:bg-zinc-900'
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span
                    className={`text-sm ${
                      profile === 'passive' ? 'font-semibold text-zinc-50' : 'font-medium text-zinc-300'
                    }`}
                  >
                    Passive
                  </span>
                  <span className="text-[10px] font-medium bg-indigo-500/20 text-indigo-400 px-1.5 py-0.5 rounded">
                    Recommended
                  </span>
                </div>
                <p className={`text-xs ${profile === 'passive' ? 'text-zinc-400' : 'text-zinc-500'}`}>
                  Public sources only. No contact with the target.
                </p>
              </div>

              {/* Standard */}
              <div
                onClick={() => setProfile('standard')}
                className={`relative rounded-lg p-4 cursor-pointer transition-all ${
                  profile === 'standard'
                    ? 'border border-indigo-500/50 bg-indigo-500/5 hover:bg-indigo-500/10'
                    : 'border border-zinc-800/80 bg-zinc-950/50 hover:border-zinc-700 hover:bg-zinc-900'
                }`}
              >
                <div className="mb-1">
                  <span
                    className={`text-sm ${
                      profile === 'standard' ? 'font-semibold text-zinc-50' : 'font-medium text-zinc-300'
                    }`}
                  >
                    Standard
                  </span>
                </div>
                <p className={`text-xs ${profile === 'standard' ? 'text-zinc-400' : 'text-zinc-500'}`}>
                  Passive plus light HTTP GET/HEAD checks.
                </p>
              </div>

              {/* Full */}
              <div
                onClick={() => setProfile('full')}
                className={`relative rounded-lg p-4 cursor-pointer transition-all ${
                  profile === 'full'
                    ? 'border border-indigo-500/50 bg-indigo-500/5 hover:bg-indigo-500/10'
                    : 'border border-zinc-800/80 bg-zinc-950/50 hover:border-zinc-700 hover:bg-zinc-900'
                }`}
              >
                <div className="mb-1">
                  <span
                    className={`text-sm ${
                      profile === 'full' ? 'font-semibold text-zinc-50' : 'font-medium text-zinc-300'
                    }`}
                  >
                    Full
                  </span>
                </div>
                <p className={`text-xs ${profile === 'full' ? 'text-zinc-400' : 'text-zinc-500'}`}>
                  Adds port scanning and deeper active checks.
                </p>
              </div>
            </div>
          </form>
            </>
          ) : (
            /* Identity Exposure Action Area */
            <form
              onSubmit={
                idMode === 'username'
                  ? handleIdentityUsernameSubmit
                  : idMode === 'email' && !showOptionalOtp
                  ? handleFreeEmailCheck
                  : handleVerifyAndRun
              }
              className="w-full max-w-2xl mt-5 p-4 rounded-xl border border-zinc-800/80 bg-zinc-900/50 backdrop-blur space-y-4"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-400">
                  2. {idMode === 'phone' ? 'Verify phone ownership' : 'Enter the identifier'}
                </span>
                <div className="flex gap-1.5">
                  {(['username', 'email', 'phone'] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => {
                        setIdMode(tab)
                        setOtpRequested(false)
                        setShowOptionalOtp(false)
                        setPrecheckResult(null)
                        setVerificationToken('')
                        setError('')
                      }}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize border transition-all ${
                        idMode === tab
                          ? 'border-indigo-500/60 bg-indigo-500/15 text-zinc-50'
                          : 'border-zinc-800 bg-zinc-950/60 text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      {tab}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={idInput}
                  onChange={(e) => {
                    setIdInput(e.target.value)
                    setVerificationToken('')
                    if (error) setError('')
                  }}
                  placeholder={
                    idMode === 'username'
                      ? 'Enter a username, e.g. example_user'
                      : idMode === 'email'
                      ? 'name@example.com'
                      : '+14155552671'
                  }
                  className="flex-1 bg-zinc-950/70 border border-zinc-800 rounded-lg px-3.5 py-2.5 text-sm text-zinc-50 font-mono outline-none focus:border-indigo-500/60"
                />
                {idMode === 'username' || (idMode === 'email' && !showOptionalOtp) ? (
                  <button
                    type="submit"
                    disabled={loading}
                    className="bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium py-2.5 px-5 rounded-lg text-sm whitespace-nowrap"
                  >
                    {loading ? 'Searching...' : 'Search'}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handlePrecheckAndSendOtp}
                    disabled={loading}
                    className="bg-zinc-950 hover:bg-zinc-900 border border-zinc-700 text-zinc-200 font-medium py-2.5 px-4 rounded-lg text-xs whitespace-nowrap"
                  >
                    {otpRequested ? 'Resend code' : 'Send code'}
                  </button>
                )}
              </div>

              {idMode === 'email' && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
                  <span>
                    {platformCoverage
                      ? `Public-signal discovery active (${platformCoverage.enabled} enabled of ${platformCoverage.total} catalog platforms). Verify ownership for deep discovery.`
                      : 'Public-signal APIs active without OTP. Verify ownership for deep account discovery.'}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setShowOptionalOtp(!showOptionalOtp)
                      setOtpRequested(false)
                      setError('')
                    }}
                    className="text-indigo-400 hover:underline whitespace-nowrap ml-2"
                  >
                    {showOptionalOtp ? 'Skip OTP (public signals only)' : 'Verify via OTP (unlock deep checks)'}
                  </button>
                </div>
              )}

              {((idMode === 'phone') || (idMode === 'email' && showOptionalOtp)) && otpRequested && (
                <div className="space-y-2 pt-1">
                  <div className="text-xs text-zinc-400">Enter the 6-digit code we sent</div>
                  <div className="grid grid-cols-6 gap-2 max-w-xs">
                    {otpDigits.map((d, idx) => (
                      <input
                        key={idx}
                        type="text"
                        inputMode="numeric"
                        maxLength={1}
                        value={d}
                        onChange={(e) => {
                          const v = e.target.value.replace(/\D/g, '').slice(-1)
                          const next = [...otpDigits]
                          next[idx] = v
                          setOtpDigits(next)
                        }}
                        className="h-11 text-center text-base font-mono bg-zinc-950 border border-zinc-800 rounded-lg text-zinc-100 focus:border-indigo-500"
                      />
                    ))}
                  </div>
                  <div className="text-[11px] text-zinc-500">
                    Expires in {mm}:{ss} &middot; {otpAttemptsLeft} attempts left
                  </div>
                  {otpStatusMessage && (
                    <div
                      className={`text-[11px] rounded-lg px-3 py-2 border ${
                        otpSimulated
                          ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                          : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                      }`}
                    >
                      {otpStatusMessage}
                    </div>
                  )}
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-zinc-400 mb-1">
                  Purpose of this search
                </label>
                <input
                  type="text"
                  value={purpose}
                  onChange={(e) => setPurpose(e.target.value)}
                  placeholder="Checking my own digital footprint"
                  className="w-full bg-zinc-950/70 border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-100"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-zinc-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveResults}
                  onChange={(e) => setSaveResults(e.target.checked)}
                />
                <span>Save results to my history (off by default — findings remain ephemeral)</span>
              </label>

              {error && (
                <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 flex-shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {(idMode === 'phone' || (idMode === 'email' && showOptionalOtp)) && (
                <button
                  type="submit"
                  disabled={loading || (!otpRequested && !verificationToken)}
                  className="w-full bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium py-2.5 px-5 rounded-lg text-sm"
                >
                  {loading ? 'Verifying...' : 'Verify and unlock report'}
                </button>
              )}
            </form>
          )}

          {/* Authorization Checkbox */}
          <label className="mt-4 flex items-start gap-2.5 max-w-xl pl-2 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-900 text-indigo-600 focus:ring-indigo-500 focus:ring-offset-0 cursor-pointer"
            />
            <span className="text-[11px] text-zinc-500 hover:text-zinc-400 transition-colors leading-relaxed">
              I own this domain or have written permission to assess it. This confirmation is logged with my IP address and timestamp.
            </span>
          </label>
        </div>

        {/* Right Column (Widget) */}
        <div className="lg:col-span-5 relative mt-8 lg:mt-0">
          {/* Decorative glow behind card */}
          <div className="absolute -inset-0.5 bg-gradient-to-br from-indigo-500/20 to-zinc-900/0 rounded-2xl blur-xl opacity-50 pointer-events-none" />

          {checkCategory === 'identity' ? (
            idMode === 'username' ? (
              <div className="relative rounded-2xl border border-zinc-800 bg-[#121214] p-6 shadow-2xl space-y-4">
                <div className="flex items-center justify-between text-xs text-zinc-400">
                  <span className="uppercase tracking-wider font-semibold">Sample results &middot; Illustrative</span>
                  <span className="font-mono text-zinc-500">{idInput || 'example_user'}</span>
                </div>
                <div className="text-xs text-emerald-400 flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-emerald-400" />
                  <span>Results stream live over WebSocket &middot; checking sites</span>
                </div>
                <div className="space-y-2.5 text-xs">
                  {[
                    { name: 'GitHub', badge: 'High match', cls: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' },
                    { name: 'Reddit', badge: 'High match', cls: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' },
                    { name: 'Medium', badge: 'Medium match', cls: 'text-amber-400 border-amber-500/30 bg-amber-500/10' },
                    { name: 'Steam', badge: 'Low match', cls: 'text-red-400 border-red-500/30 bg-red-500/10' },
                  ].map((row) => (
                    <div
                      key={row.name}
                      className="flex items-center justify-between p-3 rounded-lg bg-zinc-950/70 border border-zinc-800/80"
                    >
                      <div>
                        <div className="font-semibold text-zinc-100">{row.name}</div>
                        <div className="text-zinc-500 font-mono">@{idInput.replace(/^@+/, '') || 'example_user'}</div>
                      </div>
                      <span className={`px-2.5 py-0.5 rounded border text-[11px] font-medium ${row.cls}`}>
                        {row.badge}
                      </span>
                    </div>
                  ))}
                </div>
                <p className="text-[11px] text-zinc-500 leading-relaxed">
                  Matches are leads, not proof of identity. Each result lists the signals behind its confidence level.
                </p>
              </div>
            ) : (
              <div className="relative rounded-2xl border border-zinc-800 bg-[#121214] p-6 shadow-2xl space-y-5">
                <div>
                  <div className="text-xs font-semibold text-emerald-400 uppercase tracking-wider mb-3">
                    Available now
                  </div>
                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-start gap-2 text-zinc-300">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
                      <div>
                        <div className="font-medium">
                          {idMode === 'email' ? 'Email syntax check' : 'Phone syntax & region'}
                        </div>
                        <div className="text-zinc-500">
                          {precheckResult
                            ? precheckResult.syntax_valid
                              ? `Valid${precheckResult.region ? ` (${precheckResult.region})` : ''}`
                              : 'Enter a valid identifier and click Send code'
                            : 'Non-identifying format verification'}
                        </div>
                      </div>
                    </div>
                    {idMode === 'email' && (
                      <div className="flex items-start gap-2 text-zinc-300">
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
                        <div>
                          <div className="font-medium">Mail server (MX) check</div>
                          <div className="text-zinc-500">
                            {precheckResult
                              ? precheckResult.mx_valid
                                ? `MX found (${(precheckResult.mx_hosts || [])[0] || 'valid'})`
                                : 'No MX record detected yet'
                              : 'Verifies domain can receive email'}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                <div className="border-t border-zinc-800 pt-4 space-y-3 text-xs">
                  <div className="flex items-center gap-2 text-amber-400 font-semibold uppercase tracking-wider">
                    <Lock className="w-3.5 h-3.5" />
                    <span>Unlocks after verification</span>
                  </div>
                  <div className="space-y-2 text-zinc-400">
                    <div>
                      <span className="text-zinc-200 font-medium">Breach exposure:</span> Services where this identifier appears in known breaches.
                    </div>
                    <div>
                      <span className="text-zinc-200 font-medium">Linked public accounts:</span> Gravatar, GitHub commit profiles, carrier/line metadata.
                    </div>
                    <div>
                      <span className="text-zinc-200 font-medium">Recommendations:</span> Password rotation, app-based MFA &amp; SIM-swap protection.
                    </div>
                  </div>
                  <p className="text-[11px] text-zinc-500 leading-relaxed pt-1">
                    Why is this locked? Full reports are limited to identifiers you own, so this tool cannot be used to look up other people.
                  </p>
                </div>
              </div>
            )
          ) : (
            <div className="relative rounded-2xl border border-zinc-800 bg-[#121214] p-6 lg:p-8 shadow-2xl shadow-black/80">
            <div className="flex items-center justify-between mb-6">
              <h3 className="text-xs font-semibold text-zinc-400 tracking-wider uppercase">
                Sample Report &middot; Illustrative
              </h3>
              <span className="text-xs font-mono text-zinc-500 truncate max-w-[180px]">
                {displayTarget}
              </span>
            </div>

            <div className="flex items-end gap-3">
              <span className="text-6xl font-bold tracking-tighter text-amber-500 leading-none">
                62
              </span>
              <span className="text-sm text-zinc-500 font-medium mb-1.5">
                / 100 risk score
              </span>
            </div>

            {/* Progress Bar */}
            <div className="w-full h-1.5 bg-zinc-800/80 rounded-full mt-6 overflow-hidden">
              <div className="h-full bg-amber-500 rounded-full w-[62%]" />
            </div>

            {/* Findings List */}
            <div className="mt-8 flex flex-col">
              <div className="flex items-center justify-between py-3.5 border-b border-zinc-800/60">
                <span className="text-sm font-medium text-zinc-300">
                  Missing HSTS header
                </span>
                <span className="text-xs font-medium text-amber-400 bg-amber-400/10 px-2 py-0.5 rounded border border-amber-400/20">
                  Medium
                </span>
              </div>
              <div className="flex items-center justify-between py-3.5 border-b border-zinc-800/60">
                <span className="text-sm font-medium text-zinc-300">
                  TLS 1.0 still enabled
                </span>
                <span className="text-xs font-medium text-red-400 bg-red-400/10 px-2 py-0.5 rounded border border-red-400/20">
                  High
                </span>
              </div>
              <div className="flex items-center justify-between py-3.5 border-b border-zinc-800/60">
                <span className="text-sm font-medium text-zinc-300">
                  DMARC policy set to none
                </span>
                <span className="text-xs font-medium text-amber-400 bg-amber-400/10 px-2 py-0.5 rounded border border-amber-400/20">
                  Medium
                </span>
              </div>
              <div className="flex items-center justify-between py-3.5">
                <span className="text-sm font-medium text-zinc-300">
                  Certificate valid, 62 days left
                </span>
                <span className="text-xs font-medium text-indigo-400 bg-indigo-400/10 px-2 py-0.5 rounded border border-indigo-400/20">
                  Info
                </span>
              </div>
            </div>
          </div>
          )}
        </div>
      </div>

      {/* Who can search what access tiers */}
      {checkCategory === 'identity' && (
        <div className="mt-16">
          <h2 className="text-xl font-bold text-zinc-100">Who can search what</h2>
          <p className="text-xs text-zinc-400 mt-1">
            Email and phone reports are limited to identifiers you prove you own, so the tool cannot be used to track other people.
          </p>
          <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            {[
              { tag: 'OPEN TO SIGNED-IN USERS', title: 'Username', desc: 'Checks whether public profile URLs exist on supported sites.', cls: 'text-emerald-400' },
              { tag: 'VERIFY OWNERSHIP', title: 'Email', desc: 'A 6-digit OTP proves the address is yours before the full report unlocks.', cls: 'text-amber-400' },
              { tag: 'VERIFY OWNERSHIP', title: 'Phone', desc: 'An SMS code is required before carrier & breach checks run.', cls: 'text-amber-400' },
              { tag: 'VERIFY DOMAIN', title: 'Organization', desc: 'An admin proves domain ownership with a DNS TXT record, then runs staff exposure reports.', cls: 'text-indigo-400' },
            ].map((card) => (
              <div key={card.title} className="bg-[#121214] border border-zinc-800/80 rounded-xl p-4 space-y-1.5">
                <div className={`text-[10px] font-semibold uppercase tracking-wider ${card.cls}`}>{card.tag}</div>
                <div className="text-sm font-semibold text-zinc-100">{card.title}</div>
                <p className="text-zinc-500 leading-relaxed">{card.desc}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Features Section */}
      <div className="mt-32">
        <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-zinc-50">
          Ten reconnaissance modules
        </h2>
        <p className="mt-2 text-sm text-zinc-400">
          Each module is labeled passive or active, so you always know what touches the target.
        </p>

        <div className="mt-10 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {/* Card 1: DNS */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="12" cy="12" r="10" />
              <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20" />
              <path d="M2 12h20" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">DNS</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Records, WHOIS, SPF/DKIM/DMARC, zone transfer
            </p>
          </div>

          {/* Card 2: Subdomains */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M18 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-3.9a2 2 0 0 1-1.69-.9L10.8 2.1A2 2 0 0 0 9.11 1.2H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12Z" />
              <path d="M14 14h-4v-4" />
              <path d="M10 14h-2" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Subdomains</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Certificate logs, passive DNS, takeover checks
            </p>
          </div>

          {/* Card 3: IP & Network */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="2" y="2" width="20" height="8" rx="2" ry="2" />
              <rect x="2" y="14" width="20" height="8" rx="2" ry="2" />
              <line x1="6" y1="6" x2="6.01" y2="6" />
              <line x1="6" y1="18" x2="6.01" y2="18" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">IP & Network</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              ASN, hosting, CIDR ranges, CDN and WAF
            </p>
          </div>

          {/* Card 4: Web Tech */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Web Tech</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Frameworks, CMS, headers, cookie flags
            </p>
          </div>

          {/* Card 5: SSL/TLS */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">SSL/TLS</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Certificates, protocols, cipher strength
            </p>
          </div>

          {/* Card 6: Content */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" />
              <polyline points="14 2 14 8 20 8" />
              <line x1="16" y1="13" x2="8" y2="13" />
              <line x1="16" y1="17" x2="8" y2="17" />
              <line x1="10" y1="9" x2="8" y2="9" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Content</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              robots.txt, sitemaps, exposed paths, history
            </p>
          </div>

          {/* Card 7: Ports */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22v-4" />
              <path d="M12 8V4" />
              <path d="M22 12h-4" />
              <path d="M8 12H4" />
              <circle cx="12" cy="12" r="4" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Ports</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Service banners and CVE matching
            </p>
          </div>

          {/* Card 8: OSINT */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">OSINT</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Public emails, breach exposure, code leaks
            </p>
          </div>

          {/* Card 9: Cloud */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Cloud</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Public storage bucket exposure
            </p>
          </div>

          {/* Card 10: Reputation */}
          <div className="group bg-[#121214] border border-zinc-800/80 rounded-xl p-5 hover:bg-zinc-900 transition-all hover:border-zinc-700">
            <svg
              className="w-6 h-6 text-indigo-400 mb-4 group-hover:scale-110 transition-transform"
              xmlns="http://www.w3.org/2000/svg"
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
            <h3 className="text-sm font-semibold text-zinc-100">Reputation</h3>
            <p className="mt-2 text-xs text-zinc-500 leading-relaxed">
              Blocklists and threat intelligence
            </p>
          </div>
        </div>
      </div>
    </main>
  )
}
