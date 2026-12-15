import { useEffect, useRef, useState } from 'preact/hooks'
import { clearToken, dismissAuthPrompt, hasToken, setToken } from '../lib/auth'
import { invalidateAllK8sQueries } from '../lib/query'
import { IconClose, IconKey } from './Icons'

export function TokenDialog({
  open,
  message,
  onClose,
}: {
  open: boolean
  message: string
  onClose: () => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)
  const [draft, setDraft] = useState('')
  const tokenPresent = hasToken()

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (open && !el.open) {
      setDraft('')
      el.showModal()
      requestAnimationFrame(() => inputRef.current?.focus())
    } else if (!open && el.open) {
      el.close()
    }
  }, [open])

  const handleClose = () => {
    dismissAuthPrompt()
    onClose()
  }

  const handleSubmit = (e: Event) => {
    e.preventDefault()
    if (!draft.trim()) return
    setToken(draft)
    setDraft('')
    invalidateAllK8sQueries()
    onClose()
  }

  const handleClear = () => {
    clearToken()
    setDraft('')
    invalidateAllK8sQueries()
    onClose()
  }

  return (
    <dialog
      ref={dialogRef}
      className="modal"
      aria-labelledby="token-dialog-title"
      onCancel={(e) => {
        e.preventDefault()
        handleClose()
      }}
    >
      <div className="modal-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconKey size={16} />
          <h2 id="token-dialog-title" style={{ fontSize: 'var(--text-md)', fontWeight: 700 }}>
            API Bearer Token
          </h2>
        </div>
        <button type="button" className="btn btn-icon btn-ghost" aria-label="Close token dialog" onClick={handleClose}>
          <IconClose size={16} />
        </button>
      </div>

      <form onSubmit={handleSubmit}>
        <div className="modal-body">
          {message && (
            <div className="banner" data-tone="warn">
              <div>{message}</div>
            </div>
          )}
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
            Provide a Kubernetes ServiceAccount or bearer token to send as{' '}
            <code className="mono">Authorization: Bearer &lt;token&gt;</code> on API requests.
          </p>
          <p style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
            Stored in <code className="mono">sessionStorage</code> only for this browser tab and never logged or
            persisted to disk. Clearing it omits the Authorization header.
          </p>
          <div>
            <label htmlFor="rk-bearer-input" className="field-label">
              Bearer Token {tokenPresent ? '(token currently saved in sessionStorage)' : '(none set)'}
            </label>
            <textarea
              ref={inputRef}
              id="rk-bearer-input"
              className="textarea"
              placeholder="Paste bearer token..."
              value={draft}
              onInput={(e) => setDraft((e.target as HTMLTextAreaElement).value)}
              autocomplete="off"
              spellcheck={false}
            />
          </div>
        </div>

        <div className="modal-footer">
          {tokenPresent && (
            <button type="button" className="btn" onClick={handleClear}>
              Clear Token
            </button>
          )}
          <button type="button" className="btn" onClick={handleClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={!draft.trim()}>
            Save &amp; Retry
          </button>
        </div>
      </form>
    </dialog>
  )
}
