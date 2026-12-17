import type { ComponentChildren, JSX, RefObject } from 'preact'
import { useEffect, useState } from 'preact/hooks'
import type { WatchConnectionState } from '../lib/api'
import type { AppHotkeyId } from '../lib/hotkeys'
import { navigate, routeHref, type Route } from '../lib/router'
import {
  BrandMark,
  IconCommand,
  IconConfig,
  IconEvents,
  IconExplore,
  IconKey,
  IconKeyboard,
  IconMenu,
  IconMonitor,
  IconMoon,
  IconNetwork,
  IconNodes,
  IconOverview,
  IconPlus,
  IconRbac,
  IconRefresh,
  IconStorage,
  IconSun,
  IconTopology,
  IconWorkloads,
} from './Icons'
import { Kbd } from './Kbd'

export type ThemeMode = 'system' | 'light' | 'dark'

interface NavItem {
  id: Route['page']
  path: string
  label: string
  hotkeyId: AppHotkeyId
  icon: (p: { size?: number }) => JSX.Element
}

const NAV_SECTIONS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: 'Cluster',
    items: [
      { id: 'overview', path: '/', label: 'Overview', hotkeyId: 'nav.overview', icon: IconOverview },
      { id: 'topology', path: '/topology', label: 'Topology', hotkeyId: 'nav.topology', icon: IconTopology },
      { id: 'nodes', path: '/nodes', label: 'Nodes', hotkeyId: 'nav.nodes', icon: IconNodes },
      { id: 'events', path: '/events', label: 'Events', hotkeyId: 'nav.events', icon: IconEvents },
    ],
  },
  {
    title: 'Resources',
    items: [
      { id: 'workloads', path: '/workloads', label: 'Workloads', hotkeyId: 'nav.workloads', icon: IconWorkloads },
      { id: 'networking', path: '/networking', label: 'Networking', hotkeyId: 'nav.networking', icon: IconNetwork },
      { id: 'storage', path: '/storage', label: 'Storage', hotkeyId: 'nav.storage', icon: IconStorage },
      { id: 'config', path: '/config', label: 'Config', hotkeyId: 'nav.config', icon: IconConfig },
      { id: 'rbac', path: '/rbac', label: 'Access / RBAC', hotkeyId: 'nav.rbac', icon: IconRbac },
    ],
  },
  {
    title: 'Discovery',
    items: [{ id: 'explore', path: '/explore', label: 'Explore All', hotkeyId: 'nav.explore', icon: IconExplore }],
  },
]

const CONN_LABELS: Record<WatchConnectionState, string> = {
  streaming: 'Live watch',
  polling: 'Sync active',
  reconnecting: 'Reconnecting',
  paused: 'Paused',
  error: 'Disconnected',
}

export function Shell({
  route,
  namespaces,
  namespace,
  onNamespaceChange,
  search,
  onSearchChange,
  searchInputRef,
  namespaceSelectRef,
  theme,
  onThemeCycle,
  connectionState,
  onRefresh,
  hasToken,
  onOpenAuth,
  onOpenPalette,
  onOpenCreate,
  onOpenShortcuts,
  liveMessage,
  children,
}: {
  route: Route
  namespaces: string[]
  namespace: string
  onNamespaceChange: (ns: string) => void
  search: string
  onSearchChange: (q: string) => void
  searchInputRef?: RefObject<HTMLInputElement | null>
  namespaceSelectRef?: RefObject<HTMLSelectElement | null>
  theme: ThemeMode
  onThemeCycle: () => void
  connectionState: WatchConnectionState
  onRefresh: () => void
  hasToken: boolean
  onOpenAuth: () => void
  onOpenPalette: () => void
  onOpenCreate: () => void
  onOpenShortcuts: () => void
  liveMessage: string
  children: ComponentChildren
}) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false)

  useEffect(() => {
    setMobileNavOpen(false)
  }, [route.page])

  useEffect(() => {
    if (!mobileNavOpen) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileNavOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mobileNavOpen])

  const activeNavId: Route['page'] = route.page === 'explore-list' ? 'explore' : route.page

  const ThemeIcon = theme === 'light' ? IconSun : theme === 'dark' ? IconMoon : IconMonitor
  const themeLabel = theme === 'light' ? 'Theme: Light' : theme === 'dark' ? 'Theme: Dark' : 'Theme: System'

  return (
    <div className="shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div
        className="sidebar-backdrop"
        data-open={mobileNavOpen ? 'true' : 'false'}
        onClick={() => setMobileNavOpen(false)}
        aria-hidden="true"
      />

      <aside className="sidebar" data-open={mobileNavOpen ? 'true' : 'false'} aria-label="Primary navigation">
        <div className="sidebar-brand">
          <span className="brand-mark">
            <BrandMark size={16} />
          </span>
          <span className="brand-title">RustKube</span>
          <span className="brand-tag">Live Ops</span>
        </div>

        <nav className="sidebar-nav">
          {NAV_SECTIONS.map((sec) => (
            <div key={sec.title}>
              <div className="nav-section-title">{sec.title}</div>
              <ul className="nav-list">
                {sec.items.map((item) => {
                  const active = activeNavId === item.id
                  const Icon = item.icon
                  return (
                    <li key={item.id}>
                      <a
                        href={routeHref(item.path)}
                        className="nav-link"
                        aria-current={active ? 'page' : undefined}
                        onClick={(e) => {
                          if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return
                          e.preventDefault()
                          navigate(item.path)
                        }}
                      >
                        <Icon size={15} />
                        <span>{item.label}</span>
                        <span className="nav-kbd">
                          <Kbd id={item.hotkeyId} />
                        </span>
                      </a>
                    </li>
                  )
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <button
            type="button"
            className="sidebar-shortcuts-btn"
            onClick={onOpenShortcuts}
            title="View & customize keyboard shortcuts (?)"
          >
            <IconKeyboard size={14} />
            <span>Shortcuts</span>
            <Kbd id="shortcuts.open" />
          </button>
          <span className="mono">v0.2</span>
        </div>
      </aside>

      <div className="shell-main">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileNavOpen}
              onClick={() => setMobileNavOpen((v) => !v)}
            >
              <IconMenu size={18} />
            </button>

            <div className="conn-pill" data-state={connectionState} title={`API sync state: ${CONN_LABELS[connectionState]}`}>
              <span className="conn-dot" aria-hidden="true" />
              <span>{CONN_LABELS[connectionState]}</span>
            </div>

            <button
              type="button"
              className="btn btn-icon"
              aria-label="Refresh cluster data"
              title="Refresh cluster data"
              onClick={onRefresh}
            >
              <IconRefresh size={14} />
            </button>
            <button
              type="button"
              className="btn btn-sm palette-trigger"
              onClick={onOpenPalette}
              title="Open Command Palette"
            >
              <IconCommand size={13} />
              <span>Commands</span>
              <Kbd id="palette.open" />
            </button>
          </div>

          <div className="topbar-controls">
            <div className="input-wrap">
              <span className="input-icon">
                <IconExplore size={14} />
              </span>
              <input
                ref={searchInputRef}
                type="search"
                className="input input-search"
                aria-label="Filter resources"
                placeholder="Filter resources..."
                value={search}
                onInput={(e) => onSearchChange((e.target as HTMLInputElement).value)}
              />
              {!search && (
                <span className="input-kbd">
                  <Kbd id="search.focus" />
                </span>
              )}
            </div>

            <select
              ref={namespaceSelectRef}
              className="select"
              aria-label="Namespace filter"
              value={namespace}
              onChange={(e) => onNamespaceChange((e.target as HTMLSelectElement).value)}
            >
              <option value="_all">All namespaces</option>
              {namespaces.map((ns) => (
                <option key={ns} value={ns}>
                  {ns}
                </option>
              ))}
            </select>

            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={onOpenCreate}
              title="Create Kubernetes resource (C)"
            >
              <IconPlus size={13} />
              <span>Create</span>
              <Kbd id="resource.create" className="kbd-on-accent" />
            </button>

            <button
              type="button"
              className={`btn btn-sm ${hasToken ? 'btn-active' : ''}`}
              onClick={onOpenAuth}
              title={hasToken ? 'Bearer token configured in sessionStorage' : 'Configure API bearer token'}
            >
              <IconKey size={13} />
              <span>{hasToken ? 'Token' : 'Auth'}</span>
            </button>

            <button
              type="button"
              className="btn btn-icon"
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              onClick={onOpenShortcuts}
            >
              <IconKeyboard size={15} />
            </button>

            <button
              type="button"
              className="btn btn-icon"
              aria-label={themeLabel}
              title={`${themeLabel} (T)`}
              onClick={onThemeCycle}
            >
              <ThemeIcon size={15} />
            </button>
          </div>
        </header>

        <main id="main-content" className="main-content" tabIndex={-1}>
          {children}
        </main>

        <div className="sr-only" role="status" aria-live="polite">
          {liveMessage}
        </div>
      </div>
    </div>
  )
}
