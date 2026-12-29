export interface Latency {
  p50_ms?: number
  p95_ms?: number
  p99_ms?: number
  max_ms?: number
  count?: number
}

export interface UpstreamStat {
  address: string
  latency_ms?: number
  healthy?: boolean
  [k: string]: unknown
}

// Subset of GET /api/stats that the Overview uses.
export interface Stats {
  qps: number
  cache_hits: number
  cache_misses: number
  cache_hit_rate: number
  active_proxy_conns: number
  total_proxy_conns: number
  total_relays: number
  alloc_memory_mb: number
  sys_memory_mb: number
  cpu_usage: number
  cpu_usage_percent: number
  total_bytes_transferred: number
  stale_served: number
  refresh_started: number
  refresh_failed: number
  refresh_dropped: number
  total_queries: number
  cache_entries: number
  cache_hit_ratio: number
  active_relays: number
  bytes_sent: number
  bytes_recv: number
  speed_in_kbps: number
  speed_out_kbps: number
  uptime_sec: number
  num_cpu: number
  num_goroutines: number
  rate_limited: number
  rate_limit_qps: number
  access_denied: number
  system_cpu_percent: number
  system_mem_used_mb: number
  system_mem_total_mb: number
  system_mem_percent: number
  ram_usage_mb: number
  relays_refused: number
  relays_unreadable: number
  latency?: Latency
  latency_uncached?: Latency
  upstreams: UpstreamStat[]
}

export interface Version {
  display: string
  hash: string
}

export interface TlsConfig {
  domain?: string
  email?: string
  dot_domain?: string
  panel_https?: boolean
}

export interface AuthSnapshot {
  totp_enabled?: boolean
  totp_configured?: boolean
  totp_enrolling?: boolean
  ldap_enabled?: boolean
  ldap_server_url?: string
  ldap_bind_dn?: string
  ldap_base_dn?: string
  ldap_user_attr?: string
  ldap_login_mode?: string
  ldap_reachable?: boolean | null
}

export interface SubscriptionConfig {
  enabled: boolean
  domain: string
  port: number
  uri_path: string
  title: string
  theme_css: string
  cert_path: string
  key_path: string
  use_panel_certificate: boolean
}

export interface ServerConfig {
  public_ip?: string
  dns_pair_status?: 'single' | 'none'
  web_port?: number
  admin_username?: string
  admin_path?: string
  api_key?: string
  api_bind?: string
  session_idle_minutes?: number
}

export interface PanelConfig {
  access?: { doh_tokens?: string[] }
  version?: Version
  server?: ServerConfig
  tls?: TlsConfig
  auth?: AuthSnapshot
  subscription?: SubscriptionConfig
  subscription_origin?: string
  dns_primary?: string
  dns_secondary?: string
  dns_pair_status?: 'single' | 'none'
  doh_url?: string
  public_doh_url?: string
  private_dns_hostname?: string
  private_dns_ready?: boolean
  private_dns_cert_status?: string
  private_dns_cert_expires_at?: string
  dot_ready?: boolean
  doh_ready?: boolean
  ip_register_no_password?: boolean
}

export interface ClientRow {
  id: string
  uuid: string
  name: string
  customer?: string
  download_enabled?: boolean
  token: string
  allowed_ips: string[] | null
  traffic_limit_gb: number
  traffic_used_bytes: number
  expires_at: string
  last_seen: string
  total_queries: number
  enabled: boolean
  note: string
  custom_policies: string[] | null
  profile_plan?: string
  node_id?: string
  owner_reseller_id?: string
  register_secret: string
  traffic_reset_cycle: string
  quota_exceeded?: boolean
  next_traffic_reset?: string
  max_clients?: number
}

export interface ClientsResponse {
  clients: ClientRow[] | null
  allow_all: boolean
  public_ip: string
  allowed_plans?: string[]
}

export interface PanelBrand {
  brand: string
  neon_color: string
  customer_neon_color?: string
  default_neon_color: string
  slogan?: string
  language: string
  logo_url: string
  mark_url?: string
}

export interface Me {
  username: string
  role: 'admin' | 'operator' | 'viewer'
  primary: boolean
  password_weak?: boolean
  is_default_password?: boolean
  totp_enabled?: boolean
}

export interface PanelAdmin {
  username: string
  role: string
  enabled: boolean
  primary: boolean
}

export interface SalesPlan {
  id: string
  name: string
  label_fa?: string
  label_en?: string
  profile_plan: string
  days: number
  traffic_gb: number
  quota_reset_cycle?: string
  price: number
  currency?: string
  enabled: boolean
}

// GET /api/settings/bot. The webhook/username fields are filled in by the
// backend once the token is saved (webhook auto-connect); older backends may
// omit them, so every consumer must treat them as optional.
export interface SalesBotStatus {
  enabled: boolean
  has_token: boolean
  token_masked?: string
  admin_id?: string
  manager_connected?: boolean
  manager_username?: string
  channel_id?: string
  text_defaults?: Record<string, string>
  plans: SalesPlan[]
  allowed_plans: string[]
  config: Record<string, unknown>
  api_guide_fa?: string
  api_guide_en?: string
  bot_username?: string
  username?: string
  webhook_connected?: boolean
  webhook_url?: string
  status?: string
  last_error?: string
  orders?: Array<{ id: string; kind: string; telegram_user_id: number; username?: string; profile: string; price: number; days: number; quota_gb: number; receipt_text?: string; has_receipt_file: boolean; status: string; created_at: number }>
}

export interface PolicyEntry {
  key: string
  label: string
  blocking?: boolean
  locked?: boolean
}

export interface UpdateOperation {
  action: string
  tag?: string
  phase?: string
  started_at: number
  updated_at?: number
  heartbeat?: boolean
}

export interface UpdateStatus {
  current: string
  latest: string
  available: boolean
  url?: string
  can_apply: boolean
  blocked_reason?: string
  in_progress: boolean
  operation?: UpdateOperation
  checked_at?: string
  error?: string
}

// IP-address certificate status (1.0.39), reported by
// GET /api/tls/acme/status when the panel runs on an IP instead of a
// domain. enabled=false means domain mode — the UI shows nothing.
export interface IpCertStatus {
  enabled: boolean
  ip: string
  state: 'valid' | 'pending' | 'failed' | 'disabled'
  https: boolean
  not_after: string
  last_attempt_at: string
  last_error_fa: string
  next_retry_at: string
  telegram_note_fa: string
}

export interface AcmeStatus {
  running: boolean
  purpose?: string
  domain?: string
  stage?: string
  progress?: number
  detail?: string
  error?: string
  last_detail?: string
  ip_cert?: IpCertStatus
}

export interface DiagResult {
  name: string
  target: string
  success: boolean
  latency_ms: number
}

export interface DiagReport {
  overall_score: number
  overall_quality: string
  avg_latency_ms: number
  reachable: number
  total: number
  results: DiagResult[]
}

export interface AcmeStatus {
  running: boolean
  purpose?: string
  domain?: string
  stage?: string
  progress?: number
  detail?: string
  error?: string
  last_detail?: string
  ip_cert?: IpCertStatus
}

export interface DiagResult {
  name: string
  target: string
  success: boolean
  latency_ms: number
}

export interface DiagReport {
  overall_score: number
  overall_quality: string
  avg_latency_ms: number
  reachable: number
  total: number
  results: DiagResult[]
}
