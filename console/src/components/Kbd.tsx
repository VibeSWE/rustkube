import {
  useAppHotkeys,
  useFormatForDisplay,
  type AppHotkeyBinding,
  type Hotkey,
} from '@tanstack/preact-hotkeys'
import type { AppHotkeyId } from '../lib/hotkeys'

function resolveBinding(binding: AppHotkeyBinding): Hotkey | null {
  if (!binding) return null
  if (typeof binding === 'string' || Array.isArray(binding)) return binding as Hotkey
  if ('default' in binding && binding.default) return binding.default as Hotkey
  return null
}

/**
 * Renders a platform-formatted keyboard shortcut badge backed by TanStack Hotkeys.
 */
export function Kbd({
  hotkey,
  id,
  className,
}: {
  hotkey?: Hotkey | AppHotkeyBinding
  id?: AppHotkeyId
  className?: string
}) {
  const formatForDisplay = useFormatForDisplay()
  const appHotkeys = useAppHotkeys()
  const raw = id ? appHotkeys[id]?.hotkey : hotkey
  const resolved = resolveBinding(raw ?? null)
  if (!resolved) return null

  if (Array.isArray(resolved)) {
    return (
      <span className={`kbd-seq ${className ?? ''}`.trim()} aria-hidden="true">
        {resolved.map((step, i) => (
          <kbd key={i} className="kbd">
            {formatForDisplay(step)}
          </kbd>
        ))}
      </span>
    )
  }

  return (
    <kbd className={`kbd ${className ?? ''}`.trim()} aria-hidden="true">
      {formatForDisplay(resolved)}
    </kbd>
  )
}
