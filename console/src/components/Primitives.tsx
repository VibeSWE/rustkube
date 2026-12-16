import type { ComponentChildren } from 'preact'
import { K8sApiError } from '../lib/api'
import { promptAuth } from '../lib/auth'
import type { StatusTone } from '../lib/format'
import { IconCheck, IconClock, IconError, IconInfo, IconWarn } from './Icons'

export function StatusBadge({ tone, label }: { tone: StatusTone; label: string }) {
  const icon =
    tone === 'ok' ? (
      <IconCheck size={12} />
    ) : tone === 'warn' ? (
      <IconWarn size={12} />
    ) : tone === 'err' ? (
      <IconError size={12} />
    ) : tone === 'info' ? (
      <IconInfo size={12} />
    ) : (
      <IconClock size={12} />
    )

  return (
    <span className="badge" data-tone={tone}>
      {icon}
      <span>{label}</span>
    </span>
  )
}

export function MetricGauge({
  label,
  valueText,
  percent,
  tone,
}: {
  label: string
  valueText: string
  percent: number
  tone?: StatusTone
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(percent) ? percent : 0))
  const resolvedTone: StatusTone =
    tone ?? (clamped >= 85 ? 'err' : clamped >= 65 ? 'warn' : 'ok')
  return (
    <div className="gauge">
      <div className="gauge-head">
        <span>{label}</span>
        <span className="mono">{valueText}</span>
      </div>
      <div
        className="gauge-track"
        role="progressbar"
        aria-label={label}
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div className="gauge-fill" data-tone={resolvedTone} style={{ width: `${clamped}%` }} />
      </div>
    </div>
  )
}

export function DonutRing({
  value,
  total,
  tone,
  label,
}: {
  value: number
  total: number
  tone: StatusTone
  label: string
}) {
  const pct = total > 0 ? Math.max(0, Math.min(1, value / total)) : 0
  const r = 24
  const circ = 2 * Math.PI * r
  const strokeColor =
    tone === 'ok'
      ? 'var(--status-ok-solid)'
      : tone === 'warn'
        ? 'var(--status-warn-solid)'
        : tone === 'err'
          ? 'var(--status-err-solid)'
          : tone === 'info'
            ? 'var(--status-info-solid)'
            : 'var(--accent-solid)'

  return (
    <svg width="60" height="60" viewBox="0 0 60 60" role="img" aria-label={`${label}: ${value} of ${total}`} style={{ flexShrink: 0 }}>
      <circle cx="30" cy="30" r={r} fill="none" stroke="var(--bg-subtle)" stroke-width="5.5" />
      <circle
        cx="30"
        cy="30"
        r={r}
        fill="none"
        stroke={strokeColor}
        stroke-width="5.5"
        stroke-linecap="round"
        stroke-dasharray={`${circ * pct} ${circ}`}
        transform="rotate(-90 30 30)"
      />
      <text
        x="30"
        y="34"
        text-anchor="middle"
        font-size="12"
        font-weight="700"
        fill="var(--text-primary)"
        style={{ fontVariantNumeric: 'tabular-nums' }}
      >
        {total > 0 ? `${Math.round(pct * 100)}%` : '—'}
      </text>
    </svg>
  )
}

export function Sparkline({
  values,
  tone = 'accent',
  label,
}: {
  values: number[]
  tone?: StatusTone
  label: string
}) {
  const w = 120
  const h = 28
  const stroke =
    tone === 'ok'
      ? 'var(--status-ok-solid)'
      : tone === 'warn'
        ? 'var(--status-warn-solid)'
        : tone === 'err'
          ? 'var(--status-err-solid)'
          : tone === 'info'
            ? 'var(--status-info-solid)'
            : 'var(--accent-solid)'

  if (values.length < 2) {
    return (
      <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-label={label}>
        <line x1="0" y1={h / 2} x2={w} y2={h / 2} stroke="var(--border-subtle)" stroke-width="1.5" stroke-dasharray="3 3" />
      </svg>
    )
  }

  const min = Math.min(...values)
  const max = Math.max(...values)
  const span = max - min || 1
  const pts = values.map((v, i) => {
    const x = (i / (values.length - 1)) * (w - 4) + 2
    const y = h - 4 - ((v - min) / span) * (h - 8)
    return `${x.toFixed(1)},${y.toFixed(1)}`
  })

  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} role="img" aria-label={label}>
      <polyline fill="none" stroke={stroke} stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points={pts.join(' ')} />
    </svg>
  )
}

export function ErrorBanner({ error, onRetry }: { error: Error | null; onRetry?: () => void }) {
  if (!error) return null
  const isApi = error instanceof K8sApiError
  const is403 = isApi && error.isForbidden
  const is401 = isApi && error.isUnauthorized

  return (
    <div className="banner" data-tone={is403 ? 'warn' : 'err'} role="alert">
      <div>
        <strong>
          {is401
            ? 'Authentication required (401)'
            : is403
              ? 'Permission denied (403)'
              : 'API request failed'}
        </strong>
        <div>{error.message}</div>
        {is403 && (
          <div style={{ marginTop: 4, fontSize: 'var(--text-xs)' }}>
            Your current credentials do not have read access to this resource.
          </div>
        )}
      </div>
      <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
        {is401 && (
          <button type="button" className="btn btn-sm btn-primary" onClick={() => promptAuth(error.message)}>
            Set Token
          </button>
        )}
        {onRetry && (
          <button type="button" className="btn btn-sm" onClick={onRetry}>
            Retry
          </button>
        )}
      </div>
    </div>
  )
}

export function EmptyState({
  title,
  detail,
  action,
}: {
  title: string
  detail?: string
  action?: ComponentChildren
}) {
  return (
    <div className="empty-state">
      <div className="empty-title">{title}</div>
      {detail && <div style={{ maxWidth: 440, fontSize: 'var(--text-sm)' }}>{detail}</div>}
      {action}
    </div>
  )
}

export function KeyChips({
  keys,
  max = 8,
  emptyText = 'None',
}: {
  keys: string[]
  max?: number
  emptyText?: string
}) {
  if (keys.length === 0) return <span style={{ color: 'var(--text-muted)' }}>{emptyText}</span>
  const shown = keys.slice(0, max)
  const rest = keys.length - shown.length
  return (
    <div className="chip-list">
      {shown.map((k) => (
        <span key={k} className="chip" title={k}>
          {k}
        </span>
      ))}
      {rest > 0 && <span className="chip">+{rest} more</span>}
    </div>
  )
}

export function SectionCard({
  title,
  count,
  actions,
  children,
}: {
  title: string
  count?: number
  actions?: ComponentChildren
  children: ComponentChildren
}) {
  return (
    <section className="card">
      <div className="card-header">
        <h2 className="card-title">
          <span>{title}</span>
          {count !== undefined && <span className="card-count">{count}</span>}
        </h2>
        {actions && <div className="filter-bar">{actions}</div>}
      </div>
      {children}
    </section>
  )
}
