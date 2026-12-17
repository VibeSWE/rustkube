import {
  HotkeysProvider,
  useAppHotkeyList,
  useCustomHotkeys,
  useFormatForDisplay,
  useHotkey,
  useHotkeyRecorder,
  type AppHotkeyBinding,
  type Hotkey,
} from '@tanstack/preact-hotkeys'
import { useEffect, useMemo, useRef, useState } from 'preact/hooks'
import type { AppHotkeyId } from '../lib/hotkeys'
import { IconClose, IconKeyboard, IconRotate } from './Icons'
import { Kbd } from './Kbd'

function resolveBinding(binding: AppHotkeyBinding): Hotkey | null {
  if (!binding) return null
  if (typeof binding === 'string' || Array.isArray(binding)) return binding as Hotkey
  if ('default' in binding && binding.default) return binding.default as Hotkey
  return null
}

function ShortcutRow({
  name,
  description,
  hotkey,
  isCustomized,
  isRecording,
  onStartRecord,
  onReset,
}: {
  name: string
  description?: string
  hotkey: AppHotkeyBinding
  isCustomized: boolean
  isRecording: boolean
  onStartRecord: () => void
  onReset: () => void
}) {
  return (
    <div className={`shortcut-row ${isRecording ? 'is-recording' : ''}`}>
      <div className="shortcut-info">
        <div className="shortcut-name">
          {name}
          {isCustomized && <span className="chip shortcut-custom-chip">Custom</span>}
        </div>
        {description && <div className="shortcut-desc">{description}</div>}
      </div>
      <div className="shortcut-actions">
        <button
          type="button"
          className={`shortcut-bind-btn ${isRecording ? 'is-recording' : ''}`}
          onClick={onStartRecord}
          title="Click to record a new shortcut"
          aria-label={`Rebind ${name}`}
        >
          {isRecording ? (
            <span className="recording-pulse">Press keys… (Esc cancels)</span>
          ) : resolveBinding(hotkey) ? (
            <Kbd hotkey={hotkey} />
          ) : (
            <span className="shortcut-unbound">Unbound</span>
          )}
        </button>
        {isCustomized && !isRecording && (
          <button
            type="button"
            className="btn btn-icon btn-ghost"
            title="Reset to default shortcut"
            aria-label={`Reset ${name} to default`}
            onClick={onReset}
          >
            <IconRotate size={13} />
          </button>
        )}
      </div>
    </div>
  )
}

function ShortcutsInner({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const items = useAppHotkeyList()
  const formatForDisplay = useFormatForDisplay()
  const { customHotkeys, setCustomHotkey, resetCustomHotkey, resetCustomHotkeys, findConflicts } =
    useCustomHotkeys()
  const [recordingId, setRecordingId] = useState<AppHotkeyId | null>(null)
  const [conflictMsg, setConflictMsg] = useState<string | null>(null)
  const [filter, setFilter] = useState('')

  const recorder = useHotkeyRecorder({
    maxSteps: 2,
    idleTimeoutMs: 900,
    validate: (hotkey, context) => {
      if (!recordingId) return true
      const conflicts = findConflicts(recordingId, hotkey, context)
      if (conflicts.length > 0) {
        const names = conflicts.map((c) => c.meta?.name || c.id).join(', ')
        const msg = `${formatForDisplay(hotkey)} is already bound to ${names}`
        setConflictMsg(msg)
        return msg
      }
      setConflictMsg(null)
      return true
    },
    onRecord: (hotkey, context) => {
      if (!recordingId) return
      setCustomHotkey(recordingId, hotkey, context)
      setRecordingId(null)
      setConflictMsg(null)
    },
    onCancel: () => {
      setRecordingId(null)
      setConflictMsg(null)
    },
    onClear: () => {
      if (!recordingId) return
      setCustomHotkey(recordingId, null)
      setRecordingId(null)
      setConflictMsg(null)
    },
  })

  useEffect(() => {
    if (!open && recorder.isRecording) {
      recorder.cancelRecording()
      setRecordingId(null)
      setConflictMsg(null)
    }
  }, [open, recorder])

  useHotkey(
    'Escape',
    () => {
      if (recorder.isRecording) {
        recorder.cancelRecording()
        setRecordingId(null)
        setConflictMsg(null)
      } else {
        onClose()
      }
    },
    { enabled: open, ignoreInputs: false },
  )

  const customCount = Object.keys(customHotkeys).length

  const grouped = useMemo(() => {
    const q = filter.trim().toLowerCase()
    const map = new Map<string, typeof items>()
    for (const entry of items) {
      const group = entry.appHotkey.meta?.group || 'General'
      const name = entry.appHotkey.meta?.name || entry.appHotkey.id
      const desc = entry.appHotkey.meta?.description || ''
      if (q && !`${name} ${desc} ${group} ${entry.appHotkey.id}`.toLowerCase().includes(q)) {
        continue
      }
      const list = map.get(group) ?? []
      list.push(entry)
      map.set(group, list)
    }
    return Array.from(map.entries())
  }, [items, filter])

  const startRecording = (id: AppHotkeyId) => {
    setConflictMsg(null)
    setRecordingId(id)
    recorder.startRecording()
  }

  return (
    <>
      <div className="modal-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconKeyboard size={17} />
          <div>
            <h2 id="shortcuts-dialog-title" style={{ fontSize: 'var(--text-md)', fontWeight: 700 }}>
              Keyboard Shortcuts
            </h2>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
              Click any binding to rebind live · Saved locally via TanStack Hotkeys
            </div>
          </div>
        </div>
        <button type="button" className="btn btn-icon btn-ghost" aria-label="Close shortcuts dialog" onClick={onClose}>
          <IconClose size={16} />
        </button>
      </div>

      <div className="modal-body shortcuts-body">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <input
            type="search"
            className="input"
            style={{ flex: '1 1 200px' }}
            placeholder="Filter shortcuts..."
            aria-label="Filter keyboard shortcuts"
            value={filter}
            onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
          />
          {customCount > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                resetCustomHotkeys()
                setConflictMsg(null)
              }}
            >
              <IconRotate size={13} />
              <span>Reset {customCount} custom</span>
            </button>
          )}
        </div>

        {conflictMsg && (
          <div className="banner" data-tone="warn">
            <div>{conflictMsg}</div>
          </div>
        )}

        <div className="shortcuts-scroll">
          {grouped.map(([group, entries]) => (
            <section key={group} className="shortcut-group">
              <div className="shortcut-group-title">{group}</div>
              <div className="shortcut-list">
                {entries.map(({ appHotkey }) => {
                  const id = appHotkey.id as AppHotkeyId
                  return (
                    <ShortcutRow
                      key={id}
                      name={appHotkey.meta?.name || id}
                      description={appHotkey.meta?.description}
                      hotkey={appHotkey.hotkey}
                      isCustomized={id in customHotkeys}
                      isRecording={recordingId === id && recorder.isRecording}
                      onStartRecord={() => startRecording(id)}
                      onReset={() => resetCustomHotkey(id)}
                    />
                  )
                })}
              </div>
            </section>
          ))}
        </div>
      </div>

      <div className="modal-footer" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
          Supports single chords and 2-step sequences (e.g. <kbd className="kbd">G</kbd> <kbd className="kbd">W</kbd>).
        </span>
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Done
        </button>
      </div>
    </>
  )
}

export function ShortcutsModal({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (open && !el.open) {
      el.showModal()
    } else if (!open && el.open) {
      el.close()
    }
  }, [open])

  return (
    <dialog
      ref={dialogRef}
      className="modal shortcuts-modal"
      aria-labelledby="shortcuts-dialog-title"
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose()
      }}
    >
      {open && (
        <HotkeysProvider scope="shortcuts-modal" exclusive>
          <ShortcutsInner open={open} onClose={onClose} />
        </HotkeysProvider>
      )}
    </dialog>
  )
}
