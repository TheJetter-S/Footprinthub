// =============================================================================
// FootprintHub — API Client
// =============================================================================

const API_BASE = '/api/v1'

interface RequestOptions {
  method?: string
  body?: unknown
  headers?: Record<string, string>
}

/**
 * Base fetch wrapper with JWT auth and error handling.
 */
async function request<T>(endpoint: string, options: RequestOptions = {}): Promise<T> {
  const token = localStorage.getItem('access_token')
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...options.headers,
  }

  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const response = await fetch(`${API_BASE}${endpoint}`, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  })

  if (response.status === 401) {
    // Try to refresh the token
    const refreshed = await tryRefreshToken()
    if (refreshed) {
      // Retry the request with new token
      headers['Authorization'] = `Bearer ${localStorage.getItem('access_token')}`
      const retryResponse = await fetch(`${API_BASE}${endpoint}`, {
        method: options.method || 'GET',
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
      })
      if (!retryResponse.ok) {
        throw new ApiError(retryResponse.status, await retryResponse.text())
      }
      return retryResponse.json()
    }
    // Refresh failed — redirect to login
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    window.location.href = '/login'
    throw new ApiError(401, 'Session expired')
  }

  if (!response.ok) {
    let errorDetail = response.statusText
    try {
      const errorBody = await response.json()
      if (typeof errorBody?.detail === 'string') {
        errorDetail = errorBody.detail
      } else if (Array.isArray(errorBody?.detail)) {
        errorDetail = errorBody.detail.map((e: { msg?: string }) => e.msg || '').filter(Boolean).join(', ') || response.statusText
      } else if (errorBody?.message) {
        errorDetail = errorBody.message
      }
    } catch {
      if (response.status >= 500) {
        errorDetail = 'Backend service is unreachable. Please try again shortly.'
      }
    }
    throw new ApiError(response.status, errorDetail)
  }

  // Handle 204 No Content
  if (response.status === 204) {
    return undefined as T
  }

  return response.json()
}

async function tryRefreshToken(): Promise<boolean> {
  const refreshToken = localStorage.getItem('refresh_token')
  if (!refreshToken) return false

  try {
    const response = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    })
    if (!response.ok) return false

    const data = await response.json()
    localStorage.setItem('access_token', data.access_token)
    localStorage.setItem('refresh_token', data.refresh_token)
    return true
  } catch {
    return false
  }
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
    this.name = 'ApiError'
  }
}

// ── Auth API ────────────────────────────────────────────────────────────────

export const authApi = {
  register: (email: string, password: string, fullName?: string) =>
    request<{ access_token: string; refresh_token: string }>('/auth/register', {
      method: 'POST',
      body: { email, password, full_name: fullName },
    }),

  login: (email: string, password: string) =>
    request<{ access_token: string; refresh_token: string }>('/auth/login', {
      method: 'POST',
      body: { email, password },
    }),

  getMe: () => request<{ id: string; email: string; full_name: string | null }>('/auth/me'),
}

// ── Scans API ───────────────────────────────────────────────────────────────

export interface ScanResponse {
  id: string
  domain: string
  profile: string
  status: string
  risk_score: number | null
  authorization_confirmed: boolean
  created_at: string
  completed_at: string | null
  error_message: string | null
  results?: ModuleResultResponse[]
  findings?: FindingResponse[]
}

export interface ModuleResultResponse {
  id: string
  module_name: string
  mode: string
  status: string
  data: Record<string, unknown>
  error_message: string | null
  duration_seconds: number | null
  created_at: string
}

export interface FindingResponse {
  id: string
  module_name: string
  severity: string
  title: string
  description: string
  remediation: string | null
  created_at: string
}

export const scansApi = {
  create: (domain: string, profile: string, authorizationConfirmed: boolean) =>
    request<ScanResponse>('/scans/', {
      method: 'POST',
      body: { domain, profile, authorization_confirmed: authorizationConfirmed },
    }),

  list: (page = 1, perPage = 20) =>
    request<{ scans: ScanResponse[]; total: number; page: number; per_page: number }>(
      `/scans/?page=${page}&per_page=${perPage}`
    ),

  get: (scanId: string) => request<ScanResponse>(`/scans/${scanId}`),

  getResults: (scanId: string) =>
    request<ModuleResultResponse[]>(`/scans/${scanId}/results`),

  getModuleResult: (scanId: string, moduleName: string) =>
    request<ModuleResultResponse>(`/scans/${scanId}/results/${moduleName}`),

  getFindings: (scanId: string) =>
    request<FindingResponse[]>(`/scans/${scanId}/findings`),

  delete: (scanId: string) =>
    request<void>(`/scans/${scanId}`, { method: 'DELETE' }),

  getGraph: (scanId: string) =>
    request<{ nodes: any[]; edges: any[] }>(`/scans/${scanId}/graph`),

  compare: (scan1Id: string, scan2Id: string) =>
    request<any>(`/scans/analytics/compare?scan1_id=${scan1Id}&scan2_id=${scan2Id}`),

  getExportUrl: (scanId: string, format: 'pdf' | 'json' | 'csv') => {
    const token = localStorage.getItem('access_token')
    return `${API_BASE}/scans/${scanId}/export?format=${format}${token ? `&token=${token}` : ''}`
  },
}

// ── Identity Exposure API ───────────────────────────────────────────────────

export interface IdentitySiteMatch {
  site: string
  category: string
  status: 'found' | 'not_found' | 'error' | 'excluded_unreliable'
  url: string
  http_status?: number
  elapsed_ms: number
  reason?: string
  profile?: NormalizedProfile
  confidence?: ConfidenceResult
}

export interface NormalizedProfile {
  platform: string
  username: string
  display_name?: string | null
  bio?: string | null
  avatar_url?: string | null
  followers?: number | null
  following?: number | null
  posts?: number | null
  location?: string | null
  website?: string | null
  joined_date?: string | null
  last_active?: string | null
  verified?: boolean
  raw_fields?: Record<string, unknown>
}

export interface ConfidenceResult {
  score: number
  level: 'Low' | 'Medium' | 'High'
  signals: string[]
}

export interface IdentityQuotaStatus {
  month: string
  used: number
  limit: number
  remaining: number
  reset_at: string
  history_enabled: boolean
  is_admin: boolean
}

export interface IdentityHistoryEntry {
  id: string
  identifier_type: string
  query_hash: string
  result_count: number
  save_results: boolean
  has_saved_payload: boolean
  created_at: string | null
}

export const identityApi = {
  getQuota: () => request<IdentityQuotaStatus>('/identity/quota'),

  precheck: (identifierType: 'email' | 'phone', identifier: string, defaultRegion = 'US') =>
    request<Record<string, any>>('/identity/precheck', {
      method: 'POST',
      body: { identifier_type: identifierType, identifier, default_region: defaultRegion },
    }),

  requestOtp: (identifierType: 'email' | 'phone', identifier: string, defaultRegion = 'US') =>
    request<Record<string, any>>('/identity/verify/request', {
      method: 'POST',
      body: { identifier_type: identifierType, identifier, default_region: defaultRegion },
    }),

  confirmOtp: (identifierType: 'email' | 'phone', identifier: string, code: string, defaultRegion = 'US') =>
    request<{ verified: boolean; verification_token: string; expires_at: string }>('/identity/verify/confirm', {
      method: 'POST',
      body: { identifier_type: identifierType, identifier, code, default_region: defaultRegion },
    }),

  searchUsername: (
    username: string,
    purpose: string,
    opts?: { saveResults?: boolean; sync?: boolean; categories?: string[]; maxSites?: number }
  ) =>
    request<{
      search_id: string
      username: string
      status: string
      ws_url?: string
      attribution: string
      notice: string
      checked_count?: number
      found_count?: number
      matches?: IdentitySiteMatch[]
      all_checks?: IdentitySiteMatch[]
    }>('/identity/search/username', {
      method: 'POST',
      body: {
        username,
        purpose,
        save_results: opts?.saveResults ?? false,
        sync: opts?.sync ?? false,
        categories: opts?.categories,
        max_sites: opts?.maxSites ?? 80,
      },
    }),

  searchEmail: (identifier: string, verificationToken: string, purpose: string, saveResults = false) =>
    request<Record<string, any>>('/identity/search/email', {
      method: 'POST',
      body: { identifier, verification_token: verificationToken, purpose, save_results: saveResults },
    }),

  checkEmailFree: (identifier: string, purpose: string, saveResults = false) =>
    request<Record<string, any>>('/identity/email/check', {
      method: 'POST',
      body: { identifier, purpose, save_results: saveResults },
    }),

  investigateEmail: (
    identifier: string,
    purpose: string,
    saveResults = false,
    verificationToken?: string
  ) =>
    request<{
      investigation_id: string
      identifier_type: string
      email: string
      status: string
      ws_url?: string | null
      notice: string
      duration_seconds?: number
      report?: Record<string, any>
    }>('/identity/email/investigate', {
      method: 'POST',
      body: {
        identifier,
        purpose,
        save_results: saveResults,
        ...(verificationToken ? { verification_token: verificationToken } : {}),
      },
    }),

  getPlatformCoverage: () =>
    request<{
      total: number
      enabled: number
      unavailable: number
      by_method: Record<string, { total: number; enabled: number; unavailable: number }>
    }>('/identity/platforms/coverage'),

  getEmailInvestigation: (investigationId: string) =>
    request<{
      investigation_id: string
      status: 'running' | 'complete' | 'error'
      events: Array<Record<string, any>>
      report?: Record<string, any> | null
      error?: string | null
    }>(`/identity/email/investigate/${encodeURIComponent(investigationId)}`),

  checkPasswordLeak: async (password: string) => {
    const buf = new TextEncoder().encode(password)
    const digest = await crypto.subtle.digest('SHA-1', buf)
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase()
    return request<{ pwned: boolean; exposure_count: number; sha1_prefix: string; k_anonymity: boolean; source: string }>(
      '/identity/password/check',
      {
        method: 'POST',
        body: { sha1_prefix: hex.slice(0, 5), sha1_suffix: hex.slice(5) },
      }
    )
  },

  searchPhone: (identifier: string, verificationToken: string, purpose: string, saveResults = false, defaultRegion = 'US') =>
    request<Record<string, any>>('/identity/search/phone', {
      method: 'POST',
      body: {
        identifier,
        verification_token: verificationToken,
        purpose,
        save_results: saveResults,
        default_region: defaultRegion,
      },
    }),

  requestOptOut: (email: string) =>
    request<Record<string, any>>('/identity/opt-out/request', {
      method: 'POST',
      body: { email },
    }),

  confirmOptOut: (email: string, code: string, reason?: string) =>
    request<Record<string, any>>('/identity/opt-out/confirm', {
      method: 'POST',
      body: { email, code, reason },
    }),

  getHistory: () =>
    request<{ history_enabled: boolean; items: IdentityHistoryEntry[] }>('/identity/history'),

  setHistoryPreference: (enabled: boolean) =>
    request<{ history_enabled: boolean }>('/identity/history/preference', {
      method: 'PATCH',
      body: { enabled },
    }),

  deleteHistoryItem: (id: string) =>
    request<{ deleted: boolean }>(`/identity/history/${id}`, { method: 'DELETE' }),

  clearHistory: () =>
    request<{ cleared: boolean; deleted_count: number }>('/identity/history', { method: 'DELETE' }),

  executePivots: (
    depth: number,
    queryCountSoFar: number,
    purpose: string,
    pivots: Array<{ identifier_type: 'username' | 'email' | 'phone'; value: string; approved: boolean; verification_token?: string }>,
    saveResults = false
  ) =>
    request<Record<string, any>>('/identity/pivot', {
      method: 'POST',
      body: { depth, query_count_so_far: queryCountSoFar, purpose, pivots, save_results: saveResults },
    }),

  orgDomainChallenge: (domain: string) =>
    request<Record<string, any>>('/identity/domain/challenge', { method: 'POST', body: { domain } }),

  orgDomainVerify: (domain: string, employeeNoticeConfirmed: boolean) =>
    request<Record<string, any>>('/identity/domain/verify', {
      method: 'POST',
      body: { domain, employee_notice_confirmed: employeeNoticeConfirmed },
    }),

  orgExposureScan: (domain: string, emails: string[], purpose: string, saveResults = false) =>
    request<Record<string, any>>('/identity/org/scan', {
      method: 'POST',
      body: { domain, emails, purpose, save_results: saveResults },
    }),
}

export default request
