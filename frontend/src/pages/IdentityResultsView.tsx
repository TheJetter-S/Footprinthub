// =============================================================================
// FootprintHub — Identity Exposure Intelligence & Live Streaming Dashboard
// =============================================================================

import { useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  CheckCircle2,
  Copy,
  Database,
  ExternalLink,
  Filter,
  Globe,
  Image as ImageIcon,
  Info,
  LayoutGrid,
  List as ListIcon,
  Loader2,
  Lock,
  Mail,
  MapPin,
  Phone,
  Search,
  ShieldAlert,
  ShieldCheck,
  Table as TableIcon,
  User,
  UserCheck,
  Users,
} from 'lucide-react'
import { identityApi, IdentitySiteMatch, IdentityQuotaStatus } from '../api/client'
import PlatformIcon, { getPlatformAccentColor } from '../components/PlatformIcon'

interface InitialIdentityState {
  searchId?: string
  wsUrl?: string
  mode: 'username' | 'email' | 'phone'
  identifier: string
  purpose: string
  notice: string
  attribution?: string
  report?: Record<string, any>
}

export default function IdentityResultsView() {
  const location = useLocation()
  const navigate = useNavigate()
  const state = (location.state || null) as InitialIdentityState | null

  const [mode, setMode] = useState<'username' | 'email' | 'phone'>(state?.mode || 'username')
  const [handleInput, setHandleInput] = useState(state?.identifier || '')
  const [purposeInput, setPurposeInput] = useState(state?.purpose || 'Checking my own digital footprint')
  const [saveResults, setSaveResults] = useState(false)
  const [quota, setQuota] = useState<IdentityQuotaStatus | null>(null)

  const [streaming, setStreaming] = useState(false)
  const [results, setResults] = useState<IdentitySiteMatch[]>(
    state?.mode === 'username' && Array.isArray(state?.report?.matches) ? state.report.matches : []
  )
  const [checkedCount, setCheckedCount] = useState(
    state?.mode === 'username' ? Number(state?.report?.checked_count || 0) : 0
  )
  const [totalCount, setTotalCount] = useState(
    state?.mode === 'username' ? Number(state?.report?.checked_count || 0) : 0
  )
  const [excludedSites, setExcludedSites] = useState<string[]>(
    state?.mode === 'username' && Array.isArray(state?.report?.excluded_unreliable_sites)
      ? state.report.excluded_unreliable_sites
      : []
  )
  const [elapsedSeconds, setElapsedSeconds] = useState(0)
  const [attribution, setAttribution] = useState(
    state?.attribution || 'WhatsMyName Project (https://github.com/WebBreacher/WhatsMyName)'
  )
  const [notice, setNotice] = useState(
    state?.notice || 'Matches are leads, not proof of identity.'
  )
  const [report, setReport] = useState<Record<string, any> | null>(state?.report || null)
  const [error, setError] = useState('')

  // Progressive email streaming state
  const [liveSources, setLiveSources] = useState<Record<string, { status: string; detail?: string }>>({})
  const [liveProfiles, setLiveProfiles] = useState<any[]>([])
  const [liveBreaches, setLiveBreaches] = useState<any[]>([])
  const [liveMailMeta, setLiveMailMeta] = useState<Record<string, any> | null>(null)
  const [liveCorrelations, setLiveCorrelations] = useState<any[]>([])
  const [discoveryProgress, setDiscoveryProgress] = useState<{ checked: number; total: number; message?: string } | null>(null)

  // View, Summary-Card focus & Filter state
  const [activeSummary, setActiveSummary] = useState<string>('all')
  const [selectedPicture, setSelectedPicture] = useState<any | null>(null)
  const [selectedUsername, setSelectedUsername] = useState<any | null>(null)
  const [layout, setLayout] = useState<'cards' | 'table'>('cards')
  const [searchFilter, setSearchFilter] = useState('')
  const [platformFilter, setPlatformFilter] = useState('all')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [confidenceFilter, setConfidenceFilter] = useState<'all' | 'High' | 'Medium' | 'Low'>('all')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [hasAvatarOnly, setHasAvatarOnly] = useState(false)
  const [hasBannerOnly, setHasBannerOnly] = useState(false)
  const [hasLastActiveOnly, setHasLastActiveOnly] = useState(false)
  const [statusFilter, setStatusFilter] = useState<'found' | 'all'>('found')
  const [verifiedOnly, setVerifiedOnly] = useState(false)
  const [locationFilter, setLocationFilter] = useState('')
  const [minFollowers, setMinFollowers] = useState(0)
  const [sortBy, setSortBy] = useState<'discovery' | 'confidence' | 'platform' | 'elapsed' | 'followers' | 'last_active'>('discovery')

  const [copiedUrl, setCopiedUrl] = useState<string | null>(null)
  const [expandedCards, setExpandedCards] = useState<Record<string, boolean>>({})
  const [expandedEvidence, setExpandedEvidence] = useState<Record<string, boolean>>({})
  const [showLowConfidence, setShowLowConfidence] = useState(false)
  const [showUnsupported, setShowUnsupported] = useState(false)
  const [suggestedPivots, setSuggestedPivots] = useState<any[]>([])
  const [pivotDepth, setPivotDepth] = useState(1)
  const [pivotQueriesUsed, setPivotQueriesUsed] = useState(1)
  const [pivotBusy, setPivotBusy] = useState(false)
  const [pivotResults, setPivotResults] = useState<any[]>([])

  // Admin Organization Exposure state
  const [showOrgMode, setShowOrgMode] = useState(false)
  const [orgDomain, setOrgDomain] = useState('')
  const [orgChallenge, setOrgChallenge] = useState<Record<string, any> | null>(null)
  const [orgNoticeConfirmed, setOrgNoticeConfirmed] = useState(false)
  const [orgVerified, setOrgVerified] = useState(false)
  const [orgEmailsText, setOrgEmailsText] = useState('')
  const [orgReport, setOrgReport] = useState<Record<string, any> | null>(null)
  const [pwdInput, setPwdInput] = useState('')
  const [pwdResult, setPwdResult] = useState<{ pwned: boolean; exposure_count: number; sha1_prefix: string } | null>(null)
  const [pwdLoading, setPwdLoading] = useState(false)

  const timerRef = useRef<number | null>(null)
  const pollTimerRef = useRef<number | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const streamGenRef = useRef<number>(0)
  const completedRef = useRef<boolean>(false)

  useEffect(() => {
    identityApi.getQuota().then(setQuota).catch(() => {})
    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current)
      if (pollTimerRef.current) window.clearTimeout(pollTimerRef.current)
      if (wsRef.current) {
        wsRef.current.onopen = null
        wsRef.current.onmessage = null
        wsRef.current.onerror = null
        wsRef.current.onclose = null
        wsRef.current.close()
        wsRef.current = null
      }
    }
  }, [])

  const applyStreamMessage = (msg: Record<string, any>) => {
    if (msg.type === 'site_result') {
      setCheckedCount(msg.checked || 0)
      setTotalCount(msg.total || 0)
      setResults((prev) => [
        ...prev,
        {
          site: msg.site,
          category: msg.category || 'other',
          status: msg.status,
          url: msg.url || '',
          elapsed_ms: msg.elapsed_ms || 0,
          reason: msg.reason,
          profile: msg.profile,
          confidence: msg.confidence,
        },
      ])
    } else if (msg.type === 'enrichment' && Array.isArray(msg.profiles)) {
      const profMap = new Map<string, any>(
        msg.profiles.map((p: any) => [String(p.platform || '').toLowerCase(), p])
      )
      setResults((prev) =>
        prev.map((row) => {
          const p = profMap.get(row.site.toLowerCase())
          return p ? { ...row, profile: p, confidence: p.confidence } : row
        })
      )
    } else if (msg.type === 'source_status' && msg.source) {
      setLiveSources((prev) => ({
        ...prev,
        [msg.source]: { status: msg.status, detail: msg.detail },
      }))
    } else if (msg.type === 'metadata_ready' && msg.mail_metadata) {
      setLiveMailMeta(msg.mail_metadata)
    } else if (msg.type === 'profile_discovered' && msg.profile) {
      setLiveProfiles((prev) => {
        const key = `${String(msg.profile.platform || '').toLowerCase()}::${String(msg.profile.username || msg.profile.profile_url || '').toLowerCase()}`
        const exists = prev.some(
          (p) => `${String(p.platform || '').toLowerCase()}::${String(p.username || p.profile_url || '').toLowerCase()}` === key
        )
        return exists ? prev : [...prev, msg.profile]
      })
    } else if (msg.type === 'hit_discovered' && msg.hit) {
      const h = msg.hit
      const mapped = {
        platform_id: h.platform_id,
        platform: h.platform_name,
        platform_category: h.category,
        icon: h.icon,
        profile_url: h.profile_url,
        display_name: h.display_name,
        username: h.username,
        avatar_url: h.avatar_url,
        banner_url: h.banner_url,
        bio: h.bio,
        location: h.location,
        last_active_at: h.last_active,
        joined_at: h.created_at,
        followers: h.followers,
        source: h.source,
        confidence: h.confidence,
        verified: h.verified,
        email: h.email,
        additional_fields: h.raw_fields || {},
      }
      setLiveProfiles((prev) => {
        const key = `${String(mapped.platform || '').toLowerCase()}::${String(mapped.username || mapped.profile_url || '').toLowerCase()}`
        const exists = prev.some(
          (p) => `${String(p.platform || '').toLowerCase()}::${String(p.username || p.profile_url || '').toLowerCase()}` === key
        )
        return exists ? prev : [...prev, mapped]
      })
    } else if (msg.type === 'discovery_progress') {
      setDiscoveryProgress({ checked: msg.checked || 0, total: msg.total || 0, message: msg.message })
    } else if (msg.type === 'breach_discovered' && msg.breach) {
      setLiveBreaches((prev) => [...prev, msg.breach])
    } else if (msg.type === 'correlation_updated') {
      if (Array.isArray(msg.correlations)) setLiveCorrelations(msg.correlations)
      if (Array.isArray(msg.profiles)) setLiveProfiles(msg.profiles)
    } else if (msg.type === 'search_complete') {
      completedRef.current = true
      if (msg.report) {
        setReport(msg.report)
        if (Array.isArray(msg.report.profiles)) setLiveProfiles(msg.report.profiles)
        if (Array.isArray(msg.report.correlations)) setLiveCorrelations(msg.report.correlations)
        if (msg.report.breach_summary?.services) setLiveBreaches(msg.report.breach_summary.services)
        if (msg.report.mail_metadata) setLiveMailMeta(msg.report.mail_metadata)
      }
      if (msg.excluded_unreliable_sites) setExcludedSites(msg.excluded_unreliable_sites)
      if (Array.isArray(msg.suggested_pivots)) setSuggestedPivots(msg.suggested_pivots)
      if (msg.error) setError(msg.error)
      setStreaming(false)
      if (timerRef.current) window.clearInterval(timerRef.current)
      if (pollTimerRef.current) window.clearTimeout(pollTimerRef.current)
      identityApi.getQuota().then(setQuota).catch(() => {})
    }
  }

  const startEmailPollingFallback = (investigationId: string, gen: number, fallbackEmail?: string) => {
    let attempts = 0
    const poll = async () => {
      if (gen !== streamGenRef.current || completedRef.current) return
      attempts += 1
      try {
        const snap = await identityApi.getEmailInvestigation(investigationId)
        if (gen !== streamGenRef.current || completedRef.current) return

        // Hydrate progressive sources/metadata/profiles/breaches from buffered events
        const nextSources: Record<string, { status: string; detail?: string }> = {}
        const nextProfiles: any[] = []
        const nextBreaches: any[] = []
        for (const ev of snap.events || []) {
          if (ev.type === 'source_status' && ev.source) {
            nextSources[ev.source] = { status: ev.status, detail: ev.detail }
          } else if (ev.type === 'metadata_ready' && ev.mail_metadata) {
            setLiveMailMeta(ev.mail_metadata)
          } else if (ev.type === 'profile_discovered' && ev.profile) {
            nextProfiles.push(ev.profile)
          } else if (ev.type === 'breach_discovered' && ev.breach) {
            nextBreaches.push(ev.breach)
          }
        }
        if (Object.keys(nextSources).length > 0) setLiveSources(nextSources)
        if (nextProfiles.length > 0) setLiveProfiles(nextProfiles)
        if (nextBreaches.length > 0) setLiveBreaches(nextBreaches)

        if (snap.status === 'complete' || snap.status === 'error') {
          applyStreamMessage({
            type: 'search_complete',
            report: snap.report,
            error: snap.error,
          })
          return
        }
        if (attempts < 35) {
          pollTimerRef.current = window.setTimeout(poll, 1200)
          return
        }
      } catch {
        // Stream not found (e.g. backend restarted) -> try synchronous REST fallback once
        if (fallbackEmail && attempts === 1) {
          try {
            const directReport = await identityApi.checkEmailFree(
              fallbackEmail,
              purposeInput.trim() || 'Checking my own digital footprint',
              saveResults
            )
            if (gen === streamGenRef.current && !completedRef.current) {
              applyStreamMessage({ type: 'search_complete', report: directReport })
            }
            return
          } catch (err: any) {
            if (gen === streamGenRef.current) {
              setError(err?.message || 'Unable to reach email investigation service.')
            }
          }
        }
      }
      if (gen === streamGenRef.current && !completedRef.current) {
        setStreaming(false)
        if (timerRef.current) window.clearInterval(timerRef.current)
      }
    }
    poll()
  }

  const connectStream = (wsPath: string, searchId?: string, emailFallback?: string) => {
    const gen = ++streamGenRef.current
    completedRef.current = false
    if (pollTimerRef.current) window.clearTimeout(pollTimerRef.current)
    if (wsRef.current) {
      wsRef.current.onopen = null
      wsRef.current.onmessage = null
      wsRef.current.onerror = null
      wsRef.current.onclose = null
      wsRef.current.close()
      wsRef.current = null
    }
    if (timerRef.current) window.clearInterval(timerRef.current)

    setStreaming(true)
    setResults([])
    setLiveSources({})
    setLiveProfiles([])
    setLiveBreaches([])
    setLiveMailMeta(null)
    setLiveCorrelations([])
    setCheckedCount(0)
    setTotalCount(0)
    setExcludedSites([])
    const startTs = Date.now()
    setElapsedSeconds(0)

    timerRef.current = window.setInterval(() => {
      if (gen === streamGenRef.current && !completedRef.current) {
        setElapsedSeconds(Number(((Date.now() - startTs) / 1000).toFixed(1)))
      }
    }, 200)

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${proto}//${window.location.host}${wsPath}`)
    wsRef.current = ws

    ws.onmessage = (ev) => {
      if (gen !== streamGenRef.current) return
      try {
        const msg = JSON.parse(ev.data)
        applyStreamMessage(msg)
        if (msg.type === 'search_complete') {
          ws.onclose = null
          ws.close()
        }
      } catch {
        // Ignore malformed frame
      }
    }

    const triggerFallbackOrStop = () => {
      if (gen !== streamGenRef.current || completedRef.current) return
      if (searchId) {
        startEmailPollingFallback(searchId, gen, emailFallback)
      } else {
        setStreaming(false)
        if (timerRef.current) window.clearInterval(timerRef.current)
      }
    }

    ws.onerror = triggerFallbackOrStop
    ws.onclose = triggerFallbackOrStop
  }

  useEffect(() => {
    if (state?.wsUrl) {
      connectStream(state.wsUrl, state.searchId, state.mode === 'email' ? state.identifier : undefined)
    }
    return () => {
      streamGenRef.current += 1
      if (timerRef.current) window.clearInterval(timerRef.current)
      if (pollTimerRef.current) window.clearTimeout(pollTimerRef.current)
      if (wsRef.current) {
        wsRef.current.onopen = null
        wsRef.current.onmessage = null
        wsRef.current.onerror = null
        wsRef.current.onclose = null
        wsRef.current.close()
        wsRef.current = null
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state?.wsUrl, state?.searchId])

  const handleRunUsernameSearch = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    const clean = handleInput.trim().replace(/^@+/, '')
    if (!clean) {
      setError('Enter a username handle to search.')
      return
    }
    if (purposeInput.trim().length < 5) {
      setError('Please enter a brief purpose declaration (at least 5 characters).')
      return
    }
    try {
      setMode('username')
      setReport(null)
      const res = await identityApi.searchUsername(clean, purposeInput.trim(), { saveResults })
      setAttribution(res.attribution)
      setNotice(res.notice)
      if (res.ws_url) {
        connectStream(res.ws_url)
      }
    } catch (err: any) {
      setError(err?.message || 'Identity search failed.')
    }
  }

  // Unified email/live computed views
  const emailProfiles: any[] = useMemo(() => {
    if (report?.profiles && Array.isArray(report.profiles)) return report.profiles
    return liveProfiles
  }, [report, liveProfiles])

  const emailBreaches: any[] = useMemo(() => {
    if (report?.breach_summary?.services) return report.breach_summary.services
    return liveBreaches
  }, [report, liveBreaches])

  const emailMailMeta: Record<string, any> | null = useMemo(
    () => report?.mail_metadata || liveMailMeta,
    [report, liveMailMeta]
  )

  const correlationsByKey = useMemo(() => {
    const list = report?.correlations || liveCorrelations || []
    const m = new Map<string, any>()
    list.forEach((c: any) => {
      m.set(`${String(c.platform || '').toLowerCase()}::${String(c.username || c.profile_url || '').toLowerCase()}`, c)
    })
    return m
  }, [report, liveCorrelations])

  const galleryPictures = useMemo(() => {
    if (report?.summary?.profile_picture_gallery) return report.summary.profile_picture_gallery
    const seen = new Set<string>()
    return emailProfiles
      .filter((p) => p.avatar_url && !seen.has(p.avatar_url) && seen.add(p.avatar_url))
      .map((p) => ({
        url: p.avatar_url,
        platform: p.platform,
        username: p.username,
        profile_url: p.profile_url,
        source_url: p.source_url,
        collected_at: p.collected_at,
      }))
  }, [report, emailProfiles])

  const galleryBanners = useMemo(() => {
    if (report?.summary?.banners) return report.summary.banners
    const seen = new Set<string>()
    return emailProfiles
      .filter((p) => p.banner_url && !seen.has(p.banner_url) && seen.add(p.banner_url))
      .map((p) => ({
        url: p.banner_url,
        platform: p.platform,
        username: p.username,
        profile_url: p.profile_url,
        source_url: p.source_url,
        collected_at: p.collected_at,
      }))
  }, [report, emailProfiles])

  const uniqueUsernames = useMemo(() => {
    if (report?.summary?.username_records) return report.summary.username_records
    const out: any[] = []
    const seen = new Set<string>()
    emailProfiles.forEach((p) => {
      if (p.username && !seen.has(`${p.username}-${p.platform}`)) {
        seen.add(`${p.username}-${p.platform}`)
        out.push({ username: p.username, platform: p.platform, source: p.source, profile_url: p.profile_url, match_type: p.match_type })
      }
    })
    return out
  }, [report, emailProfiles])

  const uniqueNames = useMemo(() => {
    if (report?.summary?.name_records) return report.summary.name_records
    const out: any[] = []
    const seen = new Set<string>()
    emailProfiles.forEach((p) => {
      if (p.display_name && !seen.has(p.display_name)) {
        seen.add(p.display_name)
        out.push({ name: p.display_name, platform: p.platform, profile_url: p.profile_url })
      }
    })
    return out
  }, [report, emailProfiles])

  const connectedEmailsList = useMemo(() => {
    if (report?.summary?.connected_emails) return report.summary.connected_emails
    const base = [{ email: handleInput, category: 'submitted_email', source: 'Submitted Address' }]
    return base
  }, [report, handleInput])

  const publicPhonesList = useMemo(() => report?.summary?.phone_numbers || [], [report])

  const uniqueLocations = useMemo(() => {
    if (report?.summary?.location_records) return report.summary.location_records
    const out: any[] = []
    const seen = new Set<string>()
    emailProfiles.forEach((p) => {
      const loc = String(p.location || '').trim()
      if (loc && !seen.has(loc.toLowerCase())) {
        seen.add(loc.toLowerCase())
        out.push({ location: loc, platform: p.platform, profile_url: p.profile_url, source: p.source })
      }
    })
    return out
  }, [report, emailProfiles])

  // Email filter facets
  const emailPlatforms = useMemo(() => {
    const s = new Set<string>()
    emailProfiles.forEach((p) => p.platform && s.add(p.platform))
    return ['all', ...Array.from(s).sort()]
  }, [emailProfiles])

  const emailCategories = useMemo(() => {
    const s = new Set<string>()
    emailProfiles.forEach((p) => p.platform_category && s.add(p.platform_category))
    return ['all', ...Array.from(s).sort()]
  }, [emailProfiles])

  const emailSources = useMemo(() => {
    const s = new Set<string>()
    emailProfiles.forEach((p) => p.source && s.add(p.source))
    return ['all', ...Array.from(s).sort()]
  }, [emailProfiles])

  const filteredEmailProfiles = useMemo(() => {
    const q = searchFilter.trim().toLowerCase()
    const list = emailProfiles.filter((p) => {
      if (activeSummary === 'avatars' && !p.avatar_url) return false
      if (activeSummary === 'banners' && !p.banner_url) return false
      if (activeSummary === 'usernames' && !p.username) return false
      if (activeSummary === 'names' && !p.display_name) return false
      if (activeSummary === 'locations' && !p.location) return false
      if (activeSummary === 'phones' && !p.phone) return false
      if (hasAvatarOnly && !p.avatar_url) return false
      if (hasBannerOnly && !p.banner_url) return false
      if (hasLastActiveOnly && !p.last_active_at) return false
      if (verifiedOnly && !p.verified && p.match_type === 'derived_username_lead') return false
      if (platformFilter !== 'all' && p.platform !== platformFilter) return false
      if (categoryFilter !== 'all' && p.platform_category !== categoryFilter) return false
      if (sourceFilter !== 'all' && p.source !== sourceFilter) return false
      if (confidenceFilter !== 'all') {
        const lvl = p.confidence_level || (p.confidence >= 75 ? 'High' : p.confidence >= 40 ? 'Medium' : 'Low')
        if (lvl !== confidenceFilter) return false
      }
      if (q) {
        const hay = `${p.platform} ${p.username || ''} ${p.display_name || ''} ${p.email || ''} ${p.bio || ''} ${p.location || ''} ${p.source}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
    if (sortBy === 'platform') return [...list].sort((a, b) => String(a.platform).localeCompare(String(b.platform)))
    if (sortBy === 'confidence') return [...list].sort((a, b) => (b.confidence || 0) - (a.confidence || 0))
    if (sortBy === 'last_active') {
      return [...list].sort((a, b) => String(b.last_active_at || '').localeCompare(String(a.last_active_at || '')))
    }
    return list
  }, [
    emailProfiles,
    activeSummary,
    hasAvatarOnly,
    hasBannerOnly,
    hasLastActiveOnly,
    verifiedOnly,
    platformFilter,
    categoryFilter,
    sourceFilter,
    confidenceFilter,
    searchFilter,
    sortBy,
  ])

  // Username mode memos
  const categories = useMemo(() => {
    const set = new Set<string>()
    results.forEach((r) => r.category && set.add(r.category))
    return ['all', ...Array.from(set).sort()]
  }, [results])

  const foundCount = useMemo(
    () => results.filter((r) => r.status === 'found').length,
    [results]
  )

  const filteredResults = useMemo(() => {
    const q = searchFilter.trim().toLowerCase()
    const locQ = locationFilter.trim().toLowerCase()
    const filtered = results.filter((r) => {
      if (statusFilter === 'found' && r.status !== 'found') return false
      if (categoryFilter !== 'all' && r.category !== categoryFilter) return false
      if (verifiedOnly && !r.profile?.verified) return false
      if (locQ && !(r.profile?.location || '').toLowerCase().includes(locQ)) return false
      if (minFollowers > 0 && (r.profile?.followers ?? 0) < minFollowers) return false
      if (q) {
        const hay = `${r.site} ${r.category} ${r.url} ${r.profile?.display_name || ''} ${r.profile?.bio || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })

    return filtered.sort((a, b) => {
      if (sortBy === 'confidence') return (b.confidence?.score ?? 0) - (a.confidence?.score ?? 0)
      if (sortBy === 'elapsed') return a.elapsed_ms - b.elapsed_ms
      if (sortBy === 'followers') return (b.profile?.followers ?? 0) - (a.profile?.followers ?? 0)
      return a.site.localeCompare(b.site)
    })
  }, [results, statusFilter, categoryFilter, verifiedOnly, locationFilter, minFollowers, searchFilter, sortBy])

  const handleApprovePivot = async (pivot: any) => {
    if (pivot.requires_verification) {
      setError('Email/phone pivots require OTP verification before execution — verify ownership on the Home page first.')
      return
    }
    if (pivotDepth > 2 || pivotQueriesUsed + 1 > 50) {
      setError('Pivot depth (max 2) or query budget (max 50) reached.')
      return
    }
    setPivotBusy(true)
    setError('')
    try {
      const resp = await identityApi.executePivots(
        pivotDepth,
        pivotQueriesUsed,
        purposeInput.trim() || 'User-approved identity pivot',
        [{ identifier_type: pivot.identifier_type, value: pivot.value, approved: true }],
        saveResults
      )
      setPivotDepth((d) => Math.min(2, d + 1))
      setPivotQueriesUsed(resp.query_count_total || pivotQueriesUsed + 1)
      setPivotResults((prev) => [...prev, ...(resp.results || [])])
      setSuggestedPivots((prev) => prev.filter((p) => p.value !== pivot.value))
    } catch (err: any) {
      setError(err?.message || 'Pivot failed.')
    } finally {
      setPivotBusy(false)
    }
  }

  const copyLink = (url: string) => {
    navigator.clipboard?.writeText(url)
    setCopiedUrl(url)
    window.setTimeout(() => setCopiedUrl(null), 1500)
  }

  const sourceStatusEntries = useMemo(() => {
    if (report?.source_statuses && Array.isArray(report.source_statuses)) {
      return report.source_statuses
    }
    return Object.entries(liveSources).map(([source, info]) => ({ source, ...info }))
  }, [report, liveSources])

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      {/* Header & Quota Strip */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-800/80 pb-5">
        <div>
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-indigo-400 mb-1">
            <UserCheck className="w-4 h-4" />
            <span>Identity Exposure Intelligence</span>
          </div>
          <h1 className="text-2xl font-bold text-zinc-50 font-mono">
            {mode === 'username'
              ? `@${handleInput.replace(/^@+/, '') || 'username'}`
              : handleInput || `${mode.toUpperCase()} Investigation`}
          </h1>
          <p className="text-xs text-zinc-400 mt-1">{notice}</p>
        </div>

        {quota && (
          <div className="bg-zinc-900/70 border border-zinc-800 rounded-xl px-4 py-2.5 text-xs flex items-center gap-4">
            <div>
              <div className="text-zinc-400">Monthly Search Quota</div>
              <div className="text-zinc-100 font-semibold mt-0.5">
                {quota.used} / {quota.limit} used ({quota.remaining} left)
              </div>
            </div>
            <div className="border-l border-zinc-800 pl-4 text-zinc-400">
              Resets {new Date(quota.reset_at).toLocaleDateString()}
            </div>
          </div>
        )}
      </div>

      {/* Leads disclaimer banner & export bar */}
      <div className="bg-amber-500/10 border border-amber-500/30 text-amber-200 rounded-xl px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <Info className="w-4 h-4 text-amber-400 flex-shrink-0 mt-0.5" />
          <div>
            <strong className="font-semibold">Leads, not proof of identity:</strong> {notice}{' '}
            <button
              type="button"
              onClick={() => navigate('/')}
              className="underline text-amber-300 hover:text-white ml-1"
            >
              New investigation
            </button>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {(['json', 'csv', 'pdf'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={async () => {
                const payload = report || {
                  identifier_type: mode,
                  username: handleInput,
                  email: mode === 'email' ? handleInput : undefined,
                  notice,
                  audit: { purpose: purposeInput },
                  profiles: emailProfiles,
                  matches: results.filter((r) => r.status === 'found'),
                  breach_summary: { services: emailBreaches },
                }
                const tok = localStorage.getItem('access_token')
                const resp = await fetch(`/api/v1/identity/export?format=${fmt}`, {
                  method: 'POST',
                  headers: {
                    'Content-Type': 'application/json',
                    ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
                  },
                  body: JSON.stringify(payload),
                })
                if (!resp.ok) return
                const blob = await resp.blob()
                const url = URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url
                a.download = `footprinthub_identity.${fmt}`
                a.click()
                URL.revokeObjectURL(url)
              }}
              className="px-2.5 py-1 rounded bg-zinc-950 border border-zinc-700 text-zinc-200 hover:border-indigo-400 uppercase font-semibold"
            >
              Export {fmt}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs">{error}</div>
      )}

      {/* Email Digital Footprint Multi-Column Dashboard */}
      {mode === 'email' && (
        <div className="space-y-5">
          {/* A. Investigation Header Metrics */}
          <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 text-sm font-semibold">
                {streaming ? (
                  <Loader2 className="w-4 h-4 text-emerald-400 animate-spin" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-400" />
                )}
                <span className="text-zinc-100">
                  {emailProfiles.length} public accounts &amp; {emailBreaches.length} historical breaches found
                  {' · '}{sourceStatusEntries.length} sources checked
                  {' · '}{report?.duration_seconds ?? elapsedSeconds}s
                </span>
              </div>
              <div className="text-xs text-zinc-400">
                {report?.summary?.first_seen && (
                  <span className="mr-3">
                    First seen <strong className="text-zinc-200">{report.summary.first_seen}</strong>
                  </span>
                )}
                {report?.summary?.last_seen && (
                  <span>
                    Last seen <strong className="text-zinc-200">{report.summary.last_seen}</strong>
                  </span>
                )}
                {!report?.summary?.first_seen && !report?.summary?.last_seen && (
                  <span>Evidence dates displayed only when disclosed by sources</span>
                )}
              </div>
            </div>
            {report?.risk && (
              <div className="text-xs bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-1.5">
                Risk Score: <strong className="text-zinc-100">{report.risk.score}/100</strong> (Grade {report.risk.grade})
              </div>
            )}
          </div>

          {/* Ownership Gate Banner for Unverified Email */}
          {report?.ownership_gate_notice && !report?.verified && (
            <div className="bg-indigo-500/10 border border-indigo-500/30 text-indigo-200 rounded-xl px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-indigo-400 flex-shrink-0" />
                <span>{report.ownership_gate_notice}</span>
              </div>
              <button
                type="button"
                onClick={() => navigate('/')}
                className="px-3 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-medium"
              >
                Verify Ownership (OTP)
              </button>
            </div>
          )}

          {/* Live Source Status Strip */}
          {(sourceStatusEntries.length > 0 || report?.discovery_summary?.summary_line || discoveryProgress) && (
            <div className="bg-zinc-900/40 border border-zinc-800/80 rounded-xl p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-zinc-400 font-semibold uppercase tracking-wider">Source Execution Telemetry</span>
                <div className="flex items-center gap-3">
                  {streaming && (
                    <span className="text-indigo-300 font-mono text-[11px]">
                      {discoveryProgress?.message || `Checking ${discoveryProgress?.total || sourceStatusEntries.length} sources... found ${emailProfiles.length} accounts`}
                    </span>
                  )}
                  {(report?.unsupported_platforms || []).length > 0 && (
                    <button
                      type="button"
                      onClick={() => setShowUnsupported(!showUnsupported)}
                      className="text-indigo-400 hover:underline"
                    >
                      {showUnsupported ? 'Hide' : 'Show'} {(report?.unsupported_platforms || []).length} unavailable platforms
                    </button>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {sourceStatusEntries.map((s: any) => {
                  const st = String(s.status || '').toLowerCase()
                  const badgeCls =
                    st === 'found' || st === 'match_found'
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                      : st === 'searching' || st === 'pending'
                      ? 'bg-indigo-500/10 border-indigo-500/30 text-indigo-300'
                      : st === 'rate_limited' || st === 'error' || st === 'failed'
                      ? 'bg-red-500/10 border-red-500/30 text-red-300'
                      : st === 'unknown'
                      ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                      : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                  return (
                    <div key={s.source} className={`text-[11px] px-2.5 py-1 rounded-lg border ${badgeCls}`} title={s.detail || st}>
                      <span className="font-medium">{s.source}:</span> {st.replace(/_/g, ' ')}
                    </div>
                  )
                })}
              </div>
              {report?.discovery_summary?.summary_line && (
                <div className="text-[11px] text-zinc-400 pt-1">
                  {report.discovery_summary.summary_line}
                </div>
              )}
              {showUnsupported && report?.unsupported_platforms && (
                <div className="pt-2 border-t border-zinc-800 text-[11px] text-zinc-400">
                  Platforms marked unavailable require a configured licensed provider or opt-in verified plugin (FootprintHub never probes password-reset/signup forms or bypasses CAPTCHAs):{' '}
                  <span className="text-zinc-300">{report.unsupported_platforms.map((u: any) => u.platform).join(', ')}</span>
                </div>
              )}
            </div>
          )}

          {/* B. 9 Clickable Intelligence Summary Cards (strict parity with underlying arrays) */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-9 gap-2.5 text-xs">
            {[
              { id: 'avatars', label: 'Profile pictures', count: galleryPictures.length, icon: ImageIcon },
              { id: 'banners', label: 'Banners', count: galleryBanners.length, icon: ImageIcon },
              { id: 'usernames', label: 'Usernames', count: uniqueUsernames.length, icon: User },
              { id: 'names', label: 'Names', count: uniqueNames.length, icon: Users },
              { id: 'emails', label: 'Emails', count: connectedEmailsList.length, icon: Mail },
              { id: 'locations', label: 'Locations', count: uniqueLocations.length, icon: MapPin },
              { id: 'phones', label: 'Phone numbers', count: publicPhonesList.length, icon: Phone },
              { id: 'accounts', label: 'Social accounts', count: emailProfiles.length, icon: Globe },
              { id: 'breaches', label: 'Data breaches', count: emailBreaches.length, icon: Database },
            ].map((card) => {
              const Icon = card.icon
              const active = activeSummary === card.id
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => setActiveSummary(active ? 'all' : card.id)}
                  className={`text-left rounded-xl p-3 border transition-all ${
                    active
                      ? 'border-indigo-500 bg-indigo-500/15'
                      : 'border-zinc-800 bg-zinc-900/60 hover:border-zinc-700'
                  }`}
                >
                  <div className="flex items-center justify-between text-zinc-400 mb-1">
                    <Icon className="w-3.5 h-3.5 text-indigo-400" />
                    <span className="text-base font-bold text-zinc-100">{card.count}</span>
                  </div>
                  <div className="text-[11px] font-medium text-zinc-300 truncate">{card.label}</div>
                </button>
              )
            })}
          </div>

          {/* D. Profile Picture Gallery & Banners */}
          {(galleryPictures.length > 0 || galleryBanners.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {galleryPictures.length > 0 && (
                <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-3 text-xs">
                  <div className="font-semibold text-zinc-300">Profile Pictures Gallery ({galleryPictures.length})</div>
                  <div className="flex gap-3 overflow-x-auto pb-1">
                    {galleryPictures.map((pic: any, i: number) => (
                      <button
                        key={i}
                        type="button"
                        onClick={() => setSelectedPicture(selectedPicture?.url === pic.url ? null : pic)}
                        className="flex-shrink-0 group text-left"
                      >
                        <img
                          src={pic.url}
                          alt={pic.platform}
                          className="w-12 h-12 rounded-full object-cover border-2 border-zinc-700 group-hover:border-indigo-400 bg-zinc-950"
                        />
                        <div className="text-[10px] text-zinc-400 text-center mt-1 truncate max-w-[56px]">{pic.platform}</div>
                      </button>
                    ))}
                  </div>
                  {selectedPicture && (
                    <div className="p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 space-y-1 text-[11px] text-zinc-300">
                      <div><strong>Platform:</strong> {selectedPicture.platform} ({selectedPicture.username || 'N/A'})</div>
                      <div><strong>Source URL:</strong> <span className="font-mono break-all">{selectedPicture.source_url}</span></div>
                      <div><strong>Collected:</strong> {selectedPicture.collected_at}</div>
                    </div>
                  )}
                </div>
              )}

              {galleryBanners.length > 0 && (
                <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-3 text-xs">
                  <div className="font-semibold text-zinc-300">Banners &amp; Cover Images ({galleryBanners.length})</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {galleryBanners.map((b: any, i: number) => (
                      <div key={i} className="rounded-lg overflow-hidden border border-zinc-800 bg-zinc-950">
                        <img src={b.url} alt={b.platform} className="w-full h-20 object-cover" />
                        <div className="px-2 py-1 text-[10px] text-zinc-400 flex justify-between">
                          <span>{b.platform}</span>
                          <span>{b.source}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* E/F/G/H Collections: Usernames, Names, Emails, Phones */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4 text-xs">
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2">
              <div className="font-semibold text-zinc-300">Usernames ({uniqueUsernames.length})</div>
              <div className="flex flex-wrap gap-1.5">
                {uniqueUsernames.length === 0 ? <span className="text-zinc-500">None found</span> : uniqueUsernames.map((u: any, idx: number) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setSelectedUsername(u)}
                    className="px-2 py-1 rounded bg-zinc-950 border border-zinc-800 hover:border-indigo-400 font-mono text-indigo-300"
                  >
                    @{u.username}
                  </button>
                ))}
              </div>
              {selectedUsername && (
                <div className="p-2 rounded bg-zinc-950 border border-zinc-800 text-[11px] text-zinc-400">
                  @{selectedUsername.username} via <strong>{selectedUsername.platform}</strong> ({selectedUsername.source})
                </div>
              )}
            </div>

            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2">
              <div className="font-semibold text-zinc-300">Names ({uniqueNames.length})</div>
              <div className="flex flex-wrap gap-1.5">
                {uniqueNames.length === 0 ? <span className="text-zinc-500">None found</span> : uniqueNames.map((n: any, idx: number) => (
                  <span key={idx} className="px-2 py-1 rounded bg-zinc-950 border border-zinc-800 text-zinc-200" title={`${n.platform}`}>
                    {n.name}
                  </span>
                ))}
              </div>
            </div>

            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2">
              <div className="font-semibold text-zinc-300">Emails ({connectedEmailsList.length})</div>
              <div className="space-y-1.5 max-h-36 overflow-y-auto">
                {connectedEmailsList.map((ce: any, idx: number) => (
                  <div key={idx} className="bg-zinc-950 border border-zinc-800 rounded px-2 py-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-zinc-200 truncate">{ce.email}</span>
                      <span className="text-[9px] uppercase px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-300">
                        {String(ce.category || 'email').replace(/_/g, ' ')}
                      </span>
                    </div>
                    <div className="text-[10px] text-zinc-500">{ce.source}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2">
              <div className="font-semibold text-zinc-300">Locations ({uniqueLocations.length})</div>
              <div className="flex flex-wrap gap-1.5">
                {uniqueLocations.length === 0 ? <span className="text-zinc-500">None disclosed</span> : uniqueLocations.map((loc: any, idx: number) => (
                  <span key={idx} className="px-2 py-1 rounded bg-zinc-950 border border-zinc-800 text-zinc-200" title={loc.platform}>
                    {loc.location}
                  </span>
                ))}
              </div>
            </div>

            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2">
              <div className="font-semibold text-zinc-300">Phone Numbers ({publicPhonesList.length})</div>
              {publicPhonesList.length === 0 ? (
                <span className="text-zinc-500">None disclosed in public profiles</span>
              ) : (
                <div className="space-y-1.5">
                  {publicPhonesList.map((ph: any, idx: number) => (
                    <div key={idx} className="bg-zinc-950 border border-zinc-800 rounded p-2">
                      <div className="font-mono text-zinc-100">{ph.masked_number}</div>
                      <div className="text-[10px] text-zinc-400">
                        {ph.country} {ph.region} &middot; {ph.line_type} {ph.carrier ? `· ${ph.carrier}` : ''}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Email DNS / SPF / DMARC / WHOIS Technical Metadata */}
          {emailMailMeta && (
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
              <div><div className="text-zinc-500">Mail Provider</div><div className="text-zinc-100 font-medium">{emailMailMeta.provider_name}</div></div>
              <div><div className="text-zinc-500">MX Hosts</div><div className="text-zinc-300 font-mono truncate">{(emailMailMeta.mx_hosts || []).join(', ') || 'None'}</div></div>
              <div><div className="text-zinc-500">SPF Policy</div><div className="text-zinc-200">{emailMailMeta.spf?.policy || (emailMailMeta.spf?.present ? 'Present' : 'Missing')}</div></div>
              <div><div className="text-zinc-500">DMARC Policy</div><div className="text-zinc-200">{emailMailMeta.dmarc?.policy || (emailMailMeta.dmarc?.present ? 'Present' : 'Missing')}</div></div>
              <div><div className="text-zinc-500">Registrar</div><div className="text-zinc-200 truncate">{emailMailMeta.whois?.registrar || 'Unavailable'}</div></div>
            </div>
          )}

          {/* Automatic Email-to-Social Accounts Breakdown */}
          {(() => {
            const getGroup = (p: any): string => {
              const name = `${p.platform || ''} ${p.profile_url || ''}`.toLowerCase()
              if (name.includes('instagram')) return 'Instagram'
              if (name.includes('facebook')) return 'Facebook'
              if (name.includes('twitter') || /\bx\.com\b/.test(name) || name === 'x') return 'X / Twitter'
              if (name.includes('linkedin')) return 'LinkedIn'
              if (name.includes('github')) return 'GitHub'
              return 'Other Social & Accounts'
            }
            const getConfidenceNum = (p: any): number => {
              if (typeof p.confidence === 'number') return p.confidence
              if (typeof p.confidence?.score === 'number') return p.confidence.score
              const lvl = String(p.confidence?.level || p.confidence_level || '').toLowerCase()
              if (lvl === 'high') return 90
              if (lvl === 'medium') return 60
              if (lvl === 'low') return 25
              return p.verified ? 90 : 35
            }
            const getLinkStatus = (p: any): 'confirmed' | 'requires_login' | 'possible' => {
              if (p.link_status === 'confirmed' || p.verified || p.match_type === 'explicit_public_email') return 'confirmed'
              if (p.link_status === 'requires_login') return 'requires_login'
              return 'possible'
            }

            const lowConfCount = emailProfiles.filter((p) => getConfidenceNum(p) < 40).length
            const visibleSocial = emailProfiles.filter((p) => showLowConfidence || getConfidenceNum(p) >= 40)
            const buckets: Record<string, any[]> = {
              Instagram: [],
              Facebook: [],
              'X / Twitter': [],
              LinkedIn: [],
              GitHub: [],
              'Other Social & Accounts': [],
            }
            visibleSocial.forEach((p) => {
              buckets[getGroup(p)].push(p)
            })
            const orderedGroups = ['Instagram', 'Facebook', 'X / Twitter', 'LinkedIn', 'GitHub', 'Other Social & Accounts']

            return (
              <div className="bg-zinc-900/50 border border-zinc-800 rounded-xl p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-zinc-200 flex items-center gap-2">
                    <Globe className="w-4 h-4 text-indigo-400" />
                    <span>Social Accounts</span>
                    <span className="px-2 py-0.5 rounded-full bg-zinc-950 border border-zinc-800 text-[11px] font-mono text-zinc-300">
                      {visibleSocial.length} shown
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    {lowConfCount > 0 && (
                      <button
                        type="button"
                        onClick={() => setShowLowConfidence((v) => !v)}
                        className={`px-2.5 py-1 rounded-lg border text-[11px] transition-colors ${
                          showLowConfidence
                            ? 'bg-indigo-500/15 border-indigo-500/40 text-indigo-300'
                            : 'bg-zinc-950 border-zinc-800 text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        {showLowConfidence
                          ? `Hide low-confidence (<40)`
                          : `Show low-confidence (${lowConfCount} hidden)`}
                      </button>
                    )}
                  </div>
                </div>

                {visibleSocial.length === 0 ? (
                  <div className="rounded-lg bg-zinc-950/70 border border-zinc-800/80 p-3 text-zinc-400 space-y-1">
                    <div className="text-zinc-300 font-medium">No confirmed or medium-confidence social profiles matched yet.</div>
                    <div>
                      Instagram, Facebook, X, and LinkedIn direct email attribution requires a configured provider (
                      <code className="text-zinc-300">OSINT_INDUSTRIES_API_KEY</code> or{' '}
                      <code className="text-zinc-300">EPIEOS_API_KEY</code>) or verified ownership with public web search.
                    </div>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {orderedGroups.map((groupName) => {
                      const items = buckets[groupName]
                      if (!items || items.length === 0) return null
                      return (
                        <div key={groupName} className="rounded-lg bg-zinc-950/60 border border-zinc-800/80 p-3 space-y-2">
                          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-zinc-400 font-semibold">
                            <span>{groupName}</span>
                            <span className="font-mono text-zinc-500">{items.length}</span>
                          </div>
                          <div className="space-y-2">
                            {items.map((p: any, idx: number) => {
                              const status = getLinkStatus(p)
                              const conf = getConfidenceNum(p)
                              const evKey = `${groupName}-${p.platform}-${p.username || p.profile_url || idx}`
                              const showEv = !!expandedEvidence[evKey]
                              const evList: any[] = Array.isArray(p.evidence_items) && p.evidence_items.length > 0
                                ? p.evidence_items
                                : (p.evidence || []).map((e: string) => ({ type: p.match_type || 'signal', source: p.source || p.platform, url: p.source_url || p.profile_url, note: e }))
                              const srcs: string[] = Array.isArray(p.sources) && p.sources.length > 0 ? p.sources : (p.source ? [p.source] : [])

                              return (
                                <div key={evKey} className="rounded-lg bg-zinc-900/80 border border-zinc-800 p-2.5 space-y-2">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex items-center gap-2.5 min-w-0">
                                      <PlatformIcon
                                        platformId={String(p.platform || '').toLowerCase().replace(/[^a-z0-9]+/g, '_')}
                                        platformName={p.platform || groupName}
                                        size={18}
                                      />
                                      <div className="min-w-0">
                                        <div className="flex items-center gap-2 flex-wrap">
                                          <span className="font-semibold text-zinc-100 truncate">
                                            {p.display_name || (p.username ? `@${p.username}` : p.platform)}
                                          </span>
                                          {p.username && p.display_name && (
                                            <span className="text-zinc-400 font-mono text-[11px]">@{p.username}</span>
                                          )}
                                          <span
                                            className={`px-2 py-0.5 rounded text-[10px] font-medium border ${
                                              status === 'confirmed'
                                                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                                : status === 'requires_login'
                                                ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                                : 'bg-sky-500/10 border-sky-500/30 text-sky-300'
                                            }`}
                                          >
                                            {status === 'confirmed'
                                              ? 'Confirmed'
                                              : status === 'requires_login'
                                              ? 'Account found - details require login'
                                              : 'Possible match'}
                                          </span>
                                        </div>
                                        {p.bio && (
                                          <div className="text-[11px] text-zinc-400 truncate max-w-xl mt-0.5">{p.bio}</div>
                                        )}
                                      </div>
                                    </div>
                                    <div className="flex items-center gap-2.5">
                                      <div className="flex items-center gap-1.5 text-[11px]" title={`Match confidence: ${conf}/100`}>
                                        <div className="w-16 h-1.5 rounded-full bg-zinc-800 overflow-hidden">
                                          <div
                                            className={`h-full ${conf >= 75 ? 'bg-emerald-400' : conf >= 40 ? 'bg-amber-400' : 'bg-zinc-500'}`}
                                            style={{ width: `${Math.max(5, Math.min(100, conf))}%` }}
                                          />
                                        </div>
                                        <span className="font-mono text-zinc-300">{conf}%</span>
                                      </div>
                                      <button
                                        type="button"
                                        onClick={() => setExpandedEvidence((prev) => ({ ...prev, [evKey]: !prev[evKey] }))}
                                        className="px-2 py-1 rounded bg-zinc-950 border border-zinc-800 hover:border-indigo-500/40 text-indigo-300 text-[11px]"
                                      >
                                        {showEv ? 'Hide evidence' : 'Why this match?'}
                                      </button>
                                      {p.profile_url && (
                                        <a
                                          href={p.profile_url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="p-1.5 rounded bg-zinc-950 border border-zinc-800 hover:border-zinc-600 text-zinc-300"
                                          title="Open public profile"
                                        >
                                          <ExternalLink className="w-3.5 h-3.5" />
                                        </a>
                                      )}
                                    </div>
                                  </div>
                                  {showEv && (
                                    <div className="pt-2 border-t border-zinc-800/80 text-[11px] text-zinc-300 space-y-1">
                                      {srcs.length > 0 && (
                                        <div>
                                          <span className="text-zinc-500">Sources:</span>{' '}
                                          {srcs.join(', ')}
                                        </div>
                                      )}
                                      {evList.map((ev: any, eidx: number) => (
                                        <div key={eidx} className="flex items-center justify-between gap-2 text-zinc-400">
                                          <span>
                                            <code className="text-indigo-300">{ev.type || 'signal'}</code> — {ev.note || ev.source}
                                          </span>
                                          {ev.url && (
                                            <a href={ev.url} target="_blank" rel="noopener noreferrer" className="text-indigo-400 hover:underline truncate max-w-[220px]">
                                              evidence link
                                            </a>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              )
                            })}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}

                {/* Missing social coverage honest notice */}
                {(!buckets.Instagram.length || !buckets.Facebook.length || !buckets['X / Twitter'].length || !buckets.LinkedIn.length) && visibleSocial.length > 0 && (
                  <div className="text-[11px] text-zinc-400 pt-1">
                    Missing platforms (
                    {[
                      !buckets.Instagram.length && 'Instagram',
                      !buckets.Facebook.length && 'Facebook',
                      !buckets['X / Twitter'].length && 'X',
                      !buckets.LinkedIn.length && 'LinkedIn',
                    ]
                      .filter(Boolean)
                      .join(', ')}
                    ): automatic email-to-social attribution across walled-garden platforms needs <code className="text-zinc-300">OSINT_INDUSTRIES_API_KEY</code> or{' '}
                    <code className="text-zinc-300">EPIEOS_API_KEY</code> (or verified ownership + public web search).
                  </div>
                )}
              </div>
            )
          })()}

          {/* Provider Health & Configuration Status */}
          {Array.isArray(report?.provider_health) && report.provider_health.length > 0 && (
            <div className="bg-zinc-900/40 border border-zinc-800 rounded-xl p-4 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-zinc-300 font-semibold">Provider Health</span>
                <span className="text-[11px] text-zinc-500">
                  {report.provider_health.filter((p: any) => p.status === 'active').length} active ·{' '}
                  {report.provider_health.filter((p: any) => p.status !== 'active').length} inactive/gated
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                {report.provider_health.map((ph: any) => {
                  const stCls =
                    ph.status === 'active'
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                      : ph.status === 'locked_unverified'
                      ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                      : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                  const stLabel =
                    ph.status === 'active'
                      ? 'Active'
                      : ph.status === 'locked_unverified'
                      ? 'Verify OTP to run'
                      : 'Unconfigured'
                  return (
                    <div key={ph.id} className="rounded-lg bg-zinc-950/70 border border-zinc-800/80 p-2.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-200 truncate" title={ph.name}>
                          {ph.stage}: {ph.name}
                        </span>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] shrink-0 ${stCls}`}>{stLabel}</span>
                      </div>
                      <div className="text-[11px] text-zinc-500 truncate" title={ph.detail}>{ph.detail}</div>
                      {ph.env_var && ph.status !== 'active' && (
                        <div className="text-[10px] font-mono text-zinc-400 truncate" title={ph.env_var}>
                          Env: {ph.env_var}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          {/* Collapsed Manual Search Fallback (moved out of main view) */}
          {report?.social_connectors?.dork_links && (
            <details className="bg-zinc-900/30 border border-zinc-800/80 rounded-xl px-4 py-3 text-xs">
              <summary className="cursor-pointer font-medium text-zinc-400 hover:text-zinc-200 select-none">
                Manual search (fallback) — open direct query links only if automated providers had no matches
              </summary>
              <div className="flex flex-wrap gap-2 mt-3">
                {(report.social_connectors.dork_links || []).map((dl: any) => (
                  <a
                    key={dl.platform}
                    href={dl.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-indigo-500/50 text-zinc-200 transition-colors"
                    title={dl.query}
                  >
                    <PlatformIcon platformId={dl.platform_id} platformName={dl.platform} size={14} />
                    <span>Search {dl.platform}</span>
                    <ExternalLink className="w-3 h-3 text-zinc-500" />
                  </a>
                ))}
              </div>
            </details>
          )}

          {/* I. Filters, Sorting & View Switcher for Discovered Accounts */}
          <div className="bg-zinc-900/40 border border-zinc-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span className="text-sm font-semibold text-zinc-100">Discovered Accounts &amp; Identity Leads</span>
                <span className="text-xs px-2 py-0.5 rounded-full bg-zinc-950 border border-zinc-800 text-zinc-300 font-mono">
                  {filteredEmailProfiles.length} found
                </span>
              </div>
              <div className="flex items-center gap-2">
                {activeSummary !== 'all' && (
                  <button type="button" onClick={() => setActiveSummary('all')} className="text-xs text-indigo-400 hover:underline mr-2">
                    Clear summary filter
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setLayout('cards')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 border ${
                    layout === 'cards' ? 'bg-indigo-600/20 border-indigo-500/40 text-indigo-300' : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                  }`}
                >
                  <LayoutGrid className="w-3.5 h-3.5" /> Grid
                </button>
                <button
                  type="button"
                  onClick={() => setLayout('table')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 border ${
                    layout === 'table' ? 'bg-indigo-600/20 border-indigo-500/40 text-indigo-300' : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                  }`}
                >
                  <ListIcon className="w-3.5 h-3.5" /> List
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter results..."
                  className="w-full bg-zinc-950 border border-zinc-800 rounded-lg pl-8 pr-3 py-1.5 text-zinc-100"
                />
              </div>
              <select value={platformFilter} onChange={(e) => setPlatformFilter(e.target.value)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-zinc-200">
                {emailPlatforms.map((p) => <option key={p} value={p}>{p === 'all' ? 'All Platforms' : p}</option>)}
              </select>
              <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-zinc-200">
                {emailCategories.map((c) => <option key={c} value={c}>{c === 'all' ? 'All Categories' : c}</option>)}
              </select>
              <select value={confidenceFilter} onChange={(e) => setConfidenceFilter(e.target.value as any)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-zinc-200">
                <option value="all">All Confidence</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-zinc-200">
                {emailSources.map((s) => <option key={s} value={s}>{s === 'all' ? 'All Sources' : s}</option>)}
              </select>
              <select value={sortBy} onChange={(e) => setSortBy(e.target.value as any)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-zinc-200">
                <option value="discovery">Sort: Discovery Time</option>
                <option value="confidence">Sort: Confidence</option>
                <option value="platform">Sort: Platform</option>
                <option value="last_active">Sort: Last Active</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={hasAvatarOnly} onChange={(e) => setHasAvatarOnly(e.target.checked)} />
                <span>Has avatar</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={hasBannerOnly} onChange={(e) => setHasBannerOnly(e.target.checked)} />
                <span>Has banner</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={verifiedOnly} onChange={(e) => setVerifiedOnly(e.target.checked)} />
                <span>Verified only</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={hasLastActiveOnly} onChange={(e) => setHasLastActiveOnly(e.target.checked)} />
                <span>Has last active</span>
              </label>
            </div>

            {filteredEmailProfiles.length === 0 ? (
              <p className="text-xs text-zinc-400 py-4">No matching public profiles discovered yet.</p>
            ) : layout === 'cards' ? (
              /* C. Multi-Column Masonry Profile Cards */
              <div className="columns-1 md:columns-2 lg:columns-3 gap-4 space-y-4">
                {filteredEmailProfiles.map((prof: any, idx: number) => {
                  const pKey = `prof-${prof.platform}-${prof.username || idx}`
                  const isOpen = !!expandedCards[pKey]
                  const isLocked = Boolean(prof.fields_locked || (report && report.verified === false && Object.keys(prof.additional_fields || {}).some((k) => k === '_locked')))
                  const corr = correlationsByKey.get(`${String(prof.platform || '').toLowerCase()}::${String(prof.username || prof.profile_url || '').toLowerCase()}`)
                  const rawExtraPairs = [
                    ...(prof.bio ? [['Bio', prof.bio]] : []),
                    ...(prof.location ? [['Location', prof.location]] : []),
                    ...(prof.website ? [['Website', prof.website]] : []),
                    ...(prof.following != null ? [['Following', prof.following]] : []),
                    ['Match Type', prof.match_type],
                    ['Source', prof.source],
                    ...(prof.source_url ? [['Source URL', prof.source_url]] : []),
                    ['Collected', prof.collected_at],
                    ...Object.entries(prof.additional_fields || {})
                      .filter(([k]) => !k.startsWith('_'))
                      .map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : v]),
                  ]
                  const lockedCount = Number((prof.additional_fields || {})._redacted_count || rawExtraPairs.length)
                  const accentColor = getPlatformAccentColor(prof.platform_id, prof.platform)
                  return (
                    <div key={pKey} className="break-inside-avoid bg-zinc-950 border border-zinc-800 rounded-xl overflow-hidden text-xs">
                      {prof.banner_url && (
                        <img src={prof.banner_url} alt={`${prof.platform} banner`} className="w-full h-24 object-cover border-b border-zinc-800" />
                      )}
                      <div className="p-4 space-y-2.5">
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2.5 min-w-0">
                            {prof.avatar_url ? (
                              <img src={prof.avatar_url} alt={prof.platform} className="w-9 h-9 rounded-full object-cover border border-zinc-700 flex-shrink-0" />
                            ) : (
                              <PlatformIcon icon={prof.icon} platformId={prof.platform_id} platformName={String(prof.platform || '?')} size={24} />
                            )}
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                {prof.profile_url ? (
                                  <a
                                    href={prof.profile_url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="font-bold uppercase truncate hover:underline"
                                    style={{ color: accentColor }}
                                  >
                                    {prof.platform}
                                  </a>
                                ) : (
                                  <span className="font-bold uppercase truncate" style={{ color: accentColor }}>
                                    {prof.platform}
                                  </span>
                                )}
                                {prof.verified && (
                                  <span title="Verified account attribution">
                                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                                  </span>
                                )}
                                {prof.profile_url && (
                                  <a href={prof.profile_url} target="_blank" rel="noopener noreferrer" className="text-zinc-400 hover:text-zinc-200">
                                    <ExternalLink className="w-3.5 h-3.5" />
                                  </a>
                                )}
                              </div>
                              {prof.username && <div className="font-mono text-zinc-400 truncate">@{prof.username}</div>}
                            </div>
                          </div>
                          {prof.avatar_url && (
                            <PlatformIcon icon={prof.icon} platformId={prof.platform_id} platformName={String(prof.platform || '?')} size={18} />
                          )}
                        </div>

                        {prof.display_name && <div className="text-zinc-100 font-semibold">{prof.display_name}</div>}
                        {prof.email && <div className="text-zinc-400 font-mono truncate">Email: {prof.email}</div>}
                        {/* Up to 3 key fields */}
                        <div className="space-y-0.5 text-[11px] text-zinc-400">
                          {prof.location && <div>Location: <span className="text-zinc-200">{prof.location}</span></div>}
                          {(prof.followers != null || prof.following != null) && (
                            <div>
                              {prof.followers != null && <span className="mr-3"><strong className="text-zinc-200">{prof.followers}</strong> Followers</span>}
                              {prof.following != null && <span><strong className="text-zinc-200">{prof.following}</strong> Following</span>}
                            </div>
                          )}
                          {(prof.joined_at || prof.last_active_at) && (
                            <div className="text-zinc-500">
                              {prof.joined_at && <span className="mr-3">Joined: {String(prof.joined_at).slice(0, 10)}</span>}
                              {prof.last_active_at && <span>Last active: {String(prof.last_active_at).slice(0, 10)}</span>}
                            </div>
                          )}
                        </div>

                        {corr && (
                          <div className="p-2 rounded-lg bg-zinc-900/70 border border-zinc-800/80 text-[11px] text-zinc-400 space-y-1">
                            <div><strong className="text-zinc-300">Correlation:</strong> {corr.reason}</div>
                            <div className="text-[10px] text-zinc-500">{corr.alternative_explanations}</div>
                          </div>
                        )}

                        {(isLocked || rawExtraPairs.length > 0) && (
                          <div>
                            {isLocked ? (
                              <div className="inline-flex items-center gap-1.5 text-[11px] text-amber-300/90">
                                <Lock className="w-3 h-3" />
                                <span>+{lockedCount} more fields (verify ownership to expand)</span>
                              </div>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  onClick={() => setExpandedCards((p) => ({ ...p, [pKey]: !p[pKey] }))}
                                  className="text-[11px] text-indigo-400 hover:text-indigo-300"
                                >
                                  {isOpen ? 'Hide fields' : `+${rawExtraPairs.length} more fields`}
                                </button>
                                {isOpen && (
                                  <div className="mt-2 pt-2 border-t border-zinc-800 space-y-1 text-[11px] text-zinc-400">
                                    {rawExtraPairs.map(([fk, fv], eIdx) => (
                                      <div key={eIdx} className="break-words">
                                        <span className="text-zinc-500">{String(fk)}:</span> {String(fv)}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            ) : (
              <div className="overflow-x-auto bg-zinc-950 border border-zinc-800 rounded-xl">
                <table className="w-full text-left text-xs">
                  <thead className="bg-zinc-900/80 text-zinc-400 border-b border-zinc-800">
                    <tr>
                      <th className="py-2.5 px-3">Platform</th>
                      <th className="py-2.5 px-3">Username / Name</th>
                      <th className="py-2.5 px-3">Confidence</th>
                      <th className="py-2.5 px-3">Match Type &amp; Source</th>
                      <th className="py-2.5 px-3">URL</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {filteredEmailProfiles.map((prof: any, idx: number) => (
                      <tr key={idx}>
                        <td className="py-2.5 px-3 font-semibold text-zinc-100">{prof.platform}</td>
                        <td className="py-2.5 px-3 text-zinc-300 font-mono">
                          {prof.username ? `@${prof.username}` : ''} {prof.display_name ? `(${prof.display_name})` : ''}
                        </td>
                        <td className="py-2.5 px-3 text-emerald-400">{prof.confidence}%</td>
                        <td className="py-2.5 px-3 text-zinc-400">{prof.match_type} &middot; {prof.source}</td>
                        <td className="py-2.5 px-3">
                          {prof.profile_url && (
                            <a href={prof.profile_url} target="_blank" rel="noopener noreferrer" className="text-indigo-400 hover:underline">
                              Open
                            </a>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Historical Breaches (Strictly Separated from Live Public Profiles) */}
          {(activeSummary === 'all' || activeSummary === 'breaches') && (
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-amber-400" />
                  <span>Historical Data Breaches ({emailBreaches.length})</span>
                </h2>
                <span className="text-[11px] text-zinc-400">
                  {report?.breach_summary?.provider_status || 'XposedOrNot / HackMyIP / HIBP'}
                </span>
              </div>
              {emailBreaches.length === 0 ? (
                <p className="text-xs text-zinc-400">No historical breaches recorded across queried providers.</p>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                  {emailBreaches.map((b: any, idx: number) => {
                    const bKey = `breach-${b.service}-${idx}`
                    const isOpen = !!expandedCards[bKey]
                    const extraItems = [
                      ['Domain', b.domain],
                      ['Industry', b.industry],
                      ['Password Risk', b.password_risk],
                      ['Exposed Records', b.pwn_count],
                      ['Sources', (b.sources || [b.source]).filter(Boolean).join(', ')],
                      ['Verified', b.is_verified ? 'Yes' : 'Unverified'],
                      ['Details', b.details],
                    ].filter(([, v]) => v)
                    return (
                      <div key={bKey} className="bg-zinc-950 border border-zinc-800 rounded-xl p-3.5 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            {b.logo ? (
                              <img src={b.logo} alt={b.service} className="w-6 h-6 rounded object-contain bg-white/5 p-0.5" />
                            ) : (
                              <div className="w-6 h-6 rounded bg-red-500/20 text-red-300 flex items-center justify-center font-bold uppercase">
                                {String(b.service || 'B').slice(0, 1)}
                              </div>
                            )}
                            <span className="font-semibold text-zinc-100 uppercase truncate">{b.breach_name || b.service}</span>
                          </div>
                          {b.breach_date && <span className="text-[11px] text-zinc-500">{b.breach_date}</span>}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {(b.data_classes || []).map((dc: string) => (
                            <span key={dc} className="px-1.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/20 text-amber-300 text-[10px]">
                              {dc}
                            </span>
                          ))}
                        </div>
                        {extraItems.length > 0 && (
                          <div>
                            <button
                              type="button"
                              onClick={() => setExpandedCards((p) => ({ ...p, [bKey]: !p[bKey] }))}
                              className="text-[11px] text-indigo-400 hover:text-indigo-300"
                            >
                              {isOpen ? 'Hide details' : `+${extraItems.length} more fields`}
                            </button>
                            {isOpen && (
                              <div className="mt-2 pt-2 border-t border-zinc-800 space-y-1 text-[11px] text-zinc-400">
                                {extraItems.map(([k, v]) => (
                                  <div key={String(k)}>
                                    <span className="text-zinc-500">{k}:</span> {String(v)}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          )}

          {/* Free HIBP Pwned Passwords (k-anonymity) Checker */}
          <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-3 text-xs">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Pwned Passwords Check (HaveIBeenPwned k-Anonymity — Free)
              </h2>
              <p className="text-zinc-400 mt-0.5">
                Only the first 5 SHA-1 characters are queried against api.pwnedpasswords.com; your plaintext password never leaves the browser.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                type="password"
                value={pwdInput}
                onChange={(e) => setPwdInput(e.target.value)}
                placeholder="Enter a password to check if it leaked in breaches..."
                className="flex-1 min-w-[220px] bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-zinc-100"
              />
              <button
                type="button"
                disabled={!pwdInput || pwdLoading}
                onClick={async () => {
                  setPwdLoading(true)
                  try {
                    const r = await identityApi.checkPasswordLeak(pwdInput)
                    setPwdResult(r)
                  } catch (e: any) {
                    setError(e?.message || 'Password check failed')
                  } finally {
                    setPwdLoading(false)
                  }
                }}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium"
              >
                {pwdLoading ? 'Checking...' : 'Check Password'}
              </button>
            </div>
            {pwdResult && (
              <div
                className={`p-3 rounded-lg border ${
                  pwdResult.pwned
                    ? 'bg-red-500/10 border-red-500/30 text-red-300'
                    : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                }`}
              >
                {pwdResult.pwned
                  ? `Password found ${pwdResult.exposure_count.toLocaleString()} times in public breaches (SHA-1 prefix ${pwdResult.sha1_prefix}). Do not reuse this password.`
                  : `Not found in HaveIBeenPwned Pwned Passwords (SHA-1 prefix ${pwdResult.sha1_prefix}).`}
              </div>
            )}
          </div>

          {Array.isArray(report?.recommendations) && (
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-zinc-100">Recommended Actions</h2>
              <ul className="list-disc pl-5 text-zinc-300 space-y-1">
                {report.recommendations.map((rec: string, i: number) => (
                  <li key={i}>{rec}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Verified Phone Report */}
      {mode === 'phone' && report && (
        <div className="space-y-4">
          <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-5 flex items-center justify-between">
            <div className="flex items-center gap-2.5 text-emerald-400 text-sm font-semibold">
              <ShieldCheck className="w-5 h-5" />
              <span>Ownership Verified — Phone Exposure Report</span>
            </div>
            {report.risk && (
              <div className="text-xs bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-1.5">
                Risk Score: <strong className="text-zinc-100">{report.risk.score}/100</strong> (Grade {report.risk.grade})
              </div>
            )}
          </div>
          {report.technical && (
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div><div className="text-zinc-500">Masked Number</div><div className="text-zinc-100 font-mono">{report.technical.masked_number || report.technical.e164}</div></div>
              <div><div className="text-zinc-500">Region</div><div className="text-zinc-100">{report.technical.region}</div></div>
              <div><div className="text-zinc-500">Carrier</div><div className="text-zinc-100">{report.technical.carrier}</div></div>
              <div><div className="text-zinc-500">Line Type</div><div className="text-zinc-100">{report.technical.line_type}</div></div>
            </div>
          )}
        </div>
      )}

      {/* Username Streaming Mode */}
      {mode === 'username' && (
        <>
          <form
            onSubmit={handleRunUsernameSearch}
            className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-4">
              <label className="block text-xs font-medium text-zinc-400 mb-1">Username handle</label>
              <input
                type="text"
                value={handleInput}
                onChange={(e) => setHandleInput(e.target.value)}
                placeholder="e.g. example_user"
                className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-zinc-100 font-mono"
              />
            </div>
            <div className="md:col-span-5">
              <label className="block text-xs font-medium text-zinc-400 mb-1">
                Purpose declaration (logged with IP &amp; hash)
              </label>
              <input
                type="text"
                value={purposeInput}
                onChange={(e) => setPurposeInput(e.target.value)}
                placeholder="Checking my own digital footprint"
                className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            <div className="md:col-span-3 flex items-center gap-3">
              <label className="flex items-center gap-1.5 text-xs text-zinc-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveResults}
                  onChange={(e) => setSaveResults(e.target.checked)}
                  className="rounded border-zinc-700 bg-zinc-950"
                />
                Save
              </label>
              <button
                type="submit"
                disabled={streaming}
                className="flex-1 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-sm font-medium py-2 px-4 rounded-lg"
              >
                {streaming ? 'Searching...' : 'Search'}
              </button>
            </div>
          </form>

          <div className="flex flex-wrap items-center justify-between gap-4 bg-zinc-900/40 border border-zinc-800/80 rounded-xl px-4 py-3">
            <div className="flex items-center gap-3 text-sm">
              {streaming ? (
                <Loader2 className="w-4 h-4 text-emerald-400 animate-spin" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              )}
              <span className="font-semibold text-zinc-100">{foundCount} found</span>
              <span className="text-zinc-500">
                &middot; {checkedCount}/{totalCount || checkedCount} sites checked &middot; {elapsedSeconds}s
              </span>
              {excludedSites.length > 0 && (
                <span className="text-xs text-zinc-500">
                  ({excludedSites.length} false-positive-prone excluded)
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setLayout('cards')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 border ${
                  layout === 'cards' ? 'bg-indigo-600/20 border-indigo-500/40 text-indigo-300' : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                }`}
              >
                <LayoutGrid className="w-3.5 h-3.5" /> Cards
              </button>
              <button
                type="button"
                onClick={() => setLayout('table')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 border ${
                  layout === 'table' ? 'bg-indigo-600/20 border-indigo-500/40 text-indigo-300' : 'bg-zinc-950 border-zinc-800 text-zinc-400'
                }`}
              >
                <TableIcon className="w-3.5 h-3.5" /> Table
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
            <div className="lg:col-span-2 relative">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Filter results..."
                className="w-full bg-zinc-950 border border-zinc-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-zinc-100"
              />
            </div>

            <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs text-zinc-200">
              {categories.map((cat) => <option key={cat} value={cat}>{cat === 'all' ? 'All Categories' : cat}</option>)}
            </select>

            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as 'found' | 'all')} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs text-zinc-200">
              <option value="found">Found only ({foundCount})</option>
              <option value="all">All checked ({results.length})</option>
            </select>

            <select value={sortBy} onChange={(e) => setSortBy(e.target.value as any)} className="bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs text-zinc-200">
              <option value="platform">Sort: Platform</option>
              <option value="confidence">Sort: Confidence</option>
              <option value="elapsed">Sort: Fastest</option>
              <option value="followers">Sort: Followers</option>
            </select>

            <label className="flex items-center gap-2 bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-1.5 text-xs text-zinc-300 cursor-pointer">
              <Filter className="w-3.5 h-3.5 text-zinc-500" />
              <input type="checkbox" checked={verifiedOnly} onChange={(e) => setVerifiedOnly(e.target.checked)} />
              <span>Verified only</span>
            </label>
          </div>

          <div className="flex flex-wrap gap-2.5 text-xs">
            <input
              type="text"
              value={locationFilter}
              onChange={(e) => setLocationFilter(e.target.value)}
              placeholder="Location filter (when enriched)..."
              className="bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-1.5 text-xs text-zinc-200"
            />
            <input
              type="number"
              min={0}
              value={minFollowers || ''}
              onChange={(e) => setMinFollowers(Number(e.target.value) || 0)}
              placeholder="Min followers"
              className="w-36 bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-1.5 text-xs text-zinc-200"
            />
          </div>

          {layout === 'cards' ? (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredResults.map((item) => {
                const key = `${item.site}-${item.url}`
                const extraFields = Object.entries(item.profile?.raw_fields || {})
                const expanded = !!expandedCards[key]
                return (
                  <div key={key} className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 flex flex-col justify-between gap-3">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <Globe className="w-4 h-4 text-indigo-400" />
                          <span className="font-semibold text-zinc-100 text-sm">{item.site}</span>
                          <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">{item.category}</span>
                        </div>
                        <p className="text-xs text-zinc-500 font-mono mt-1 break-all">{item.url || item.reason}</p>
                      </div>
                      <span
                        className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${
                          item.status === 'found'
                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                            : item.status === 'excluded_unreliable'
                            ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                            : 'bg-zinc-800 border-zinc-700 text-zinc-400'
                        }`}
                      >
                        {item.confidence ? `${item.confidence.level} (${item.confidence.score})` : item.status}
                      </span>
                    </div>

                    {item.profile?.bio && <p className="text-xs text-zinc-300 line-clamp-2">{item.profile.bio}</p>}

                    {extraFields.length > 0 && (
                      <div>
                        <button
                          type="button"
                          onClick={() => setExpandedCards((p) => ({ ...p, [key]: !p[key] }))}
                          className="text-xs text-indigo-400 hover:text-indigo-300"
                        >
                          {expanded ? 'Hide fields' : `+${extraFields.length} more fields`}
                        </button>
                        {expanded && (
                          <div className="mt-2 bg-zinc-950 rounded-lg p-2.5 text-[11px] text-zinc-300 space-y-1">
                            {extraFields.map(([fk, fv]) => (
                              <div key={fk} className="flex justify-between gap-2">
                                <span className="text-zinc-500">{fk}:</span>
                                <span className="truncate">{String(fv)}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    <div className="flex items-center justify-between pt-2 border-t border-zinc-800/80 text-xs">
                      <span className="text-zinc-500">{item.elapsed_ms} ms</span>
                      {item.url && (
                        <div className="flex items-center gap-3">
                          <button type="button" onClick={() => copyLink(item.url)} className="text-zinc-400 hover:text-zinc-100 flex items-center gap-1">
                            <Copy className="w-3.5 h-3.5" />
                            <span>{copiedUrl === item.url ? 'Copied' : 'Copy'}</span>
                          </button>
                          <a href={item.url} target="_blank" rel="noopener noreferrer" className="text-indigo-400 hover:text-indigo-300 flex items-center gap-1">
                            <span>Open</span>
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          ) : (
            <div className="bg-zinc-900/50 border border-zinc-800 rounded-xl overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-950/70 text-zinc-400 border-b border-zinc-800">
                  <tr>
                    <th className="py-3 px-4">Platform</th>
                    <th className="py-3 px-4">Category</th>
                    <th className="py-3 px-4">Status / Match</th>
                    <th className="py-3 px-4">URL / Note</th>
                    <th className="py-3 px-4">Time</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {filteredResults.map((item) => (
                    <tr key={`${item.site}-${item.url}`} className="hover:bg-zinc-900/60">
                      <td className="py-2.5 px-4 font-medium text-zinc-100">{item.site}</td>
                      <td className="py-2.5 px-4 text-zinc-400">{item.category}</td>
                      <td className="py-2.5 px-4">
                        <span className="text-emerald-400 font-medium">
                          {item.confidence ? `${item.confidence.level} (${item.confidence.score})` : item.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-300 max-w-md truncate">{item.url || item.reason}</td>
                      <td className="py-2.5 px-4 text-zinc-500">{item.elapsed_ms} ms</td>
                      <td className="py-2.5 px-4 text-right">
                        {item.url && (
                          <button type="button" onClick={() => copyLink(item.url)} className="text-indigo-400 hover:underline mr-3">
                            {copiedUrl === item.url ? 'Copied' : 'Copy'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {(suggestedPivots.length > 0 || pivotResults.length > 0) && (
            <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-zinc-100">Suggested Pivots (Approval Required)</h2>
                <span className="text-xs text-zinc-400">Depth {pivotDepth}/2 &middot; Queries {pivotQueriesUsed}/50</span>
              </div>
              <div className="flex flex-wrap gap-2">
                {suggestedPivots.map((piv) => (
                  <button
                    key={`${piv.identifier_type}-${piv.value}`}
                    type="button"
                    disabled={pivotBusy}
                    onClick={() => handleApprovePivot(piv)}
                    className="text-xs px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-700 hover:border-indigo-500 text-zinc-200 flex items-center gap-2"
                    title={piv.reason}
                  >
                    <span className="text-indigo-400 uppercase text-[10px]">{piv.identifier_type}</span>
                    <span className="font-mono">{piv.value}</span>
                    <span className="text-emerald-400 text-[10px]">{piv.requires_verification ? '(OTP required)' : 'Approve Pivot'}</span>
                  </button>
                ))}
              </div>
              {pivotResults.length > 0 && (
                <div className="space-y-2 pt-2 border-t border-zinc-800 text-xs">
                  {pivotResults.map((pr, idx) => (
                    <div key={idx} className="bg-zinc-950 border border-zinc-800 rounded-lg p-3">
                      <span className="font-semibold text-zinc-100">Pivot @{pr.value}:</span>{' '}
                      <span className="text-zinc-400">{(pr.matches || []).length} public account lead(s) found</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </>
      )}

      {/* Admin Organization Exposure Mode */}
      {quota?.is_admin && (
        <div className="bg-zinc-900/60 border border-zinc-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Organization Exposure Mode (Admin Only)</h2>
              <p className="text-xs text-zinc-400">Verify corporate DNS TXT ownership and scan domain email exposure.</p>
            </div>
            <button
              type="button"
              onClick={() => setShowOrgMode(!showOrgMode)}
              className="text-xs px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-700 text-zinc-200"
            >
              {showOrgMode ? 'Hide Org Mode' : 'Open Org Mode'}
            </button>
          </div>
          {showOrgMode && (
            <div className="space-y-3 text-xs">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={orgDomain}
                  onChange={(e) => setOrgDomain(e.target.value)}
                  placeholder="company.com"
                  className="flex-1 bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-zinc-100 font-mono"
                />
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const c = await identityApi.orgDomainChallenge(orgDomain)
                      setOrgChallenge(c)
                      setOrgVerified(false)
                    } catch (e: any) {
                      setError(e?.message || 'Domain challenge failed')
                    }
                  }}
                  className="px-3 py-2 rounded-lg bg-indigo-600 text-white font-medium"
                >
                  Get DNS TXT
                </button>
              </div>
              {orgChallenge && (
                <div className="p-3 rounded-lg bg-zinc-950 border border-zinc-800 space-y-2">
                  <div>
                    Add TXT record on <code className="text-indigo-300">{orgChallenge.record_host}</code>:{' '}
                    <code className="text-emerald-400">{orgChallenge.txt_value}</code>
                  </div>
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input type="checkbox" checked={orgNoticeConfirmed} onChange={(e) => setOrgNoticeConfirmed(e.target.checked)} />
                    <span>I confirm employees have been notified prior to running exposure checks.</span>
                  </label>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await identityApi.orgDomainVerify(orgDomain, orgNoticeConfirmed)
                        setOrgVerified(true)
                      } catch (e: any) {
                        setError(e?.message || 'TXT verification failed')
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white"
                  >
                    Verify Domain TXT
                  </button>
                </div>
              )}
              {orgVerified && (
                <div className="space-y-2">
                  <textarea
                    rows={3}
                    value={orgEmailsText}
                    onChange={(e) => setOrgEmailsText(e.target.value)}
                    placeholder="Enter corporate emails (one per line)"
                    className="w-full bg-zinc-950 border border-zinc-800 rounded-lg p-2.5 text-zinc-100 font-mono"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const emails = orgEmailsText.split(/[\s,;]+/).filter(Boolean)
                      try {
                        const r = await identityApi.orgExposureScan(orgDomain, emails, purposeInput || 'Admin domain assessment')
                        setOrgReport(r)
                      } catch (e: any) {
                        setError(e?.message || 'Org scan failed')
                      }
                    }}
                    className="px-4 py-2 rounded-lg bg-indigo-600 text-white font-medium"
                  >
                    Run Organization Exposure Report
                  </button>
                </div>
              )}
              {orgReport?.summary && (
                <div className="p-3 rounded-lg bg-zinc-950 border border-zinc-800 space-y-2">
                  <div className="font-semibold text-zinc-100">
                    Checked {orgReport.summary.total_checked} &middot; Total Breaches {orgReport.summary.total_breaches} &middot; High Risk {orgReport.summary.high_exposure_count}
                  </div>
                  {(orgReport.per_person_rows || []).map((row: any) => (
                    <div key={row.email} className="flex justify-between border-t border-zinc-800/70 pt-1.5">
                      <span className="font-mono text-zinc-200">{row.email}</span>
                      <span className="text-zinc-400">
                        {row.opted_out ? 'Opted out' : `${row.exposure_level} (${row.breach_count} breaches)`}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
