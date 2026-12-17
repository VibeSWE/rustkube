import { useEffect, useRef } from 'preact/hooks'
import { IconCheck, IconClose, IconError, IconInfo, IconWarn } from './Icons'

export type ToastTone = 'ok' | 'info' | 'warn' | 'err'

export interface ToastItem {
  id: number
  tone: ToastTone
  title: string
  detail?: string
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[]
  onDismiss: (id: number) => void
}) {
  const hostRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = hostRef.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null
    if (!el || typeof el.showPopover !== 'function') return
    try {
      if (toasts.length > 0) {
        // Re-promote above any open native <dialog>.showModal() top-layer element
        if (el.matches(':popover-open')) {
          el.hidePopover?.()
        }
        el.showPopover()
      } else if (el.matches(':popover-open')) {
        el.hidePopover?.()
      }
    } catch {
      // Fallback to fixed z-index positioning if popover API is unavailable
    }
  }, [toasts])

  if (toasts.length === 0) return null

  return (
    <div
      ref={hostRef}
      popover="manual"
      className="toast-stack"
      role="region"
      aria-label="Notifications"
      aria-live="polite"
    >
      {toasts.map((t) => {
        const Icon =
          t.tone === 'ok'
            ? IconCheck
            : t.tone === 'err'
              ? IconError
              : t.tone === 'warn'
                ? IconWarn
                : IconInfo
        return (
          <div key={t.id} className="toast" data-tone={t.tone}>
            <span className="toast-icon">
              <Icon size={15} />
            </span>
            <div className="toast-body">
              <div className="toast-title">{t.title}</div>
              {t.detail && <div className="toast-detail">{t.detail}</div>}
            </div>
            <button
              type="button"
              className="btn btn-icon btn-ghost toast-close"
              aria-label="Dismiss notification"
              onClick={() => onDismiss(t.id)}
            >
              <IconClose size={13} />
            </button>
          </div>
        )
      })}
    </div>
  )
}
