import { HotkeysProvider, useAppHotkeys, useHotkey, type CustomHotkeys } from '@tanstack/preact-hotkeys'
import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks'
import { CommandPalette } from './components/CommandPalette'
import { CreateModal } from './components/CreateModal'
import { DetailDrawer, type DrawerTarget } from './components/DetailDrawer'
import { Shell, type ThemeMode } from './components/Shell'
import { ShortcutsModal } from './components/ShortcutsModal'
import { ToastStack, type ToastItem, type ToastTone } from './components/Toast'
import { TokenDialog } from './components/TokenDialog'
import { dismissAuthPrompt, getAuthState, subscribeAuth } from './lib/auth'
import { appHotkeys, loadCustomHotkeys, saveCustomHotkeys } from './lib/hotkeys'
import type { Namespace } from './lib/k8s-types'
import { invalidateAllK8sQueries, useConnectionState, useK8sList } from './lib/query'
import { navigate, useRoute } from './lib/router'
import { ConfigView } from './views/ConfigView'
import { EventsView } from './views/EventsView'
import { ExploreCatalogView, ExploreResourceListView } from './views/ExploreView'
import { NetworkingView } from './views/NetworkingView'
import { NodesView } from './views/NodesView'
import { OverviewView } from './views/OverviewView'
import { RbacView } from './views/RbacView'
import { StorageView } from './views/StorageView'
import { TopologyView } from './views/TopologyView'
import { WorkloadsView } from './views/WorkloadsView'

const THEME_KEY = 'rustkube-theme'

function loadTheme(): ThemeMode {
  try {
    const v = localStorage.getItem(THEME_KEY)
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch {
    // ignore storage restriction
  }
  return 'system'
}

function ConsoleApp() {
  const route = useRoute()
  const connectionState = useConnectionState()
  const hotkeys = useAppHotkeys()

  const searchInputRef = useRef<HTMLInputElement>(null)
  const namespaceSelectRef = useRef<HTMLSelectElement>(null)
  const toastIdRef = useRef(1)

  const [namespace, setNamespace] = useState('_all')
  const [search, setSearch] = useState('')
  const [theme, setTheme] = useState<ThemeMode>(loadTheme)
  const [drawerTarget, setDrawerTarget] = useState<DrawerTarget | null>(null)
  const [authDialogManual, setAuthDialogManual] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [authState, setAuthState] = useState(getAuthState)
  const [liveMessage, setLiveMessage] = useState('')
  const [toasts, setToasts] = useState<ToastItem[]>([])

  const notify = useCallback((tone: ToastTone, title: string, detail?: string) => {
    const id = toastIdRef.current++
    setToasts((prev) => [...prev.slice(-3), { id, tone, title, detail }])
    setLiveMessage(detail ? `${title}: ${detail}` : title)
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 3600)
  }, [])

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }, [])

  useEffect(() => subscribeAuth(() => setAuthState(getAuthState())), [])

  useEffect(() => {
    const root = document.documentElement
    if (theme === 'system') {
      root.removeAttribute('data-theme')
    } else {
      root.setAttribute('data-theme', theme)
    }
    try {
      localStorage.setItem(THEME_KEY, theme)
    } catch {
      // ignore
    }
  }, [theme])

  const nsQuery = useK8sList<Namespace>(
    { group: '', version: 'v1', resource: 'namespaces', namespaced: false },
    { watch: false },
  )

  const namespaceNames = useMemo(
    () => nsQuery.items.map((n) => n.metadata.name).sort(),
    [nsQuery.items],
  )

  const cycleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'
      notify('info', `Theme switched to ${next.charAt(0).toUpperCase()}${next.slice(1)}`)
      return next
    })
  }, [notify])

  const handleRefresh = useCallback(() => {
    invalidateAllK8sQueries()
    notify('info', 'Refreshed cluster data')
  }, [notify])

  const showAuthModal = authDialogManual || authState.authRequired
  const anyOverlayOpen = paletteOpen || shortcutsOpen || createOpen || showAuthModal || Boolean(drawerTarget)

  // Global operations via TanStack Hotkeys
  useHotkey(hotkeys['palette.open'], () => {
    setShortcutsOpen(false)
    setCreateOpen(false)
    setPaletteOpen((v) => !v)
  })

  useHotkey(
    hotkeys['shortcuts.open'],
    () => {
      setPaletteOpen(false)
      setShortcutsOpen((v) => !v)
    },
    { enabled: !createOpen && !showAuthModal },
  )

  useHotkey(
    hotkeys['resource.create'],
    () => {
      setPaletteOpen(false)
      setShortcutsOpen(false)
      setDrawerTarget(null)
      setCreateOpen(true)
    },
    { enabled: !anyOverlayOpen },
  )

  useHotkey(
    hotkeys['search.focus'],
    () => {
      searchInputRef.current?.focus()
      searchInputRef.current?.select()
    },
    { enabled: !anyOverlayOpen },
  )

  useHotkey(
    hotkeys['cluster.refresh'],
    () => {
      handleRefresh()
    },
    { enabled: !anyOverlayOpen },
  )

  useHotkey(
    hotkeys['namespace.focus'],
    () => {
      namespaceSelectRef.current?.focus()
    },
    { enabled: !anyOverlayOpen },
  )

  useHotkey(
    hotkeys['theme.cycle'],
    () => {
      cycleTheme()
    },
    { enabled: !anyOverlayOpen },
  )

  useHotkey(hotkeys['auth.open'], () => {
    setAuthDialogManual(true)
  })

  // Vim-style G + key navigation sequences
  const navGo = (path: string, label: string) => {
    setDrawerTarget(null)
    navigate(path)
    setLiveMessage(`Navigated to ${label}`)
  }

  useHotkey(hotkeys['nav.overview'], () => navGo('/', 'Overview'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.topology'], () => navGo('/topology', 'Topology'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.nodes'], () => navGo('/nodes', 'Nodes'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.events'], () => navGo('/events', 'Events'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.workloads'], () => navGo('/workloads', 'Workloads'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.networking'], () => navGo('/networking', 'Networking'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.storage'], () => navGo('/storage', 'Storage'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.config'], () => navGo('/config', 'Config'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.rbac'], () => navGo('/rbac', 'Access / RBAC'), { enabled: !anyOverlayOpen })
  useHotkey(hotkeys['nav.explore'], () => navGo('/explore', 'Explore All'), { enabled: !anyOverlayOpen })

  // Clear search with Escape when search input is focused and no overlay is open
  useHotkey(
    'Escape',
    () => {
      if (document.activeElement === searchInputRef.current) {
        if (search) setSearch('')
        searchInputRef.current?.blur()
      }
    },
    { enabled: !anyOverlayOpen, ignoreInputs: false },
  )

  return (
    <>
      <Shell
        route={route}
        namespaces={namespaceNames}
        namespace={namespace}
        onNamespaceChange={(ns) => {
          setNamespace(ns)
          notify('info', ns === '_all' ? 'Showing all namespaces' : `Filtered to namespace ${ns}`)
        }}
        search={search}
        onSearchChange={setSearch}
        searchInputRef={searchInputRef}
        namespaceSelectRef={namespaceSelectRef}
        theme={theme}
        onThemeCycle={cycleTheme}
        connectionState={connectionState}
        onRefresh={handleRefresh}
        hasToken={authState.hasToken}
        onOpenAuth={() => setAuthDialogManual(true)}
        onOpenPalette={() => setPaletteOpen(true)}
        onOpenCreate={() => setCreateOpen(true)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        liveMessage={liveMessage}
      >
        {route.page === 'overview' && (
          <OverviewView namespace={namespace} onInspect={setDrawerTarget} />
        )}
        {route.page === 'workloads' && (
          <WorkloadsView
            namespace={namespace}
            search={search}
            onInspect={setDrawerTarget}
            onNotify={notify}
          />
        )}
        {route.page === 'nodes' && (
          <NodesView search={search} onInspect={setDrawerTarget} onNotify={notify} />
        )}
        {route.page === 'networking' && (
          <NetworkingView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'storage' && (
          <StorageView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'config' && (
          <ConfigView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'rbac' && (
          <RbacView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'events' && (
          <EventsView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'topology' && (
          <TopologyView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'explore' && <ExploreCatalogView search={search} />}
        {route.page === 'explore-list' && (
          <ExploreResourceListView
            group={route.group}
            version={route.version}
            resource={route.resource}
            namespace={namespace}
            search={search}
            onInspect={setDrawerTarget}
          />
        )}
      </Shell>

      <DetailDrawer
        target={drawerTarget}
        onClose={() => setDrawerTarget(null)}
        onUpdateTarget={setDrawerTarget}
        onNotify={notify}
      />

      <CommandPalette
        open={paletteOpen}
        namespaces={namespaceNames}
        currentNamespace={namespace}
        onClose={() => setPaletteOpen(false)}
        onSelectNamespace={(ns) => {
          setNamespace(ns)
          notify('info', ns === '_all' ? 'Showing all namespaces' : `Switched namespace to ${ns}`)
        }}
        onOpenCreate={() => setCreateOpen(true)}
        onRefresh={handleRefresh}
        onCycleTheme={cycleTheme}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onOpenAuth={() => setAuthDialogManual(true)}
        onInspect={setDrawerTarget}
      />

      <CreateModal
        open={createOpen}
        defaultNamespace={namespace}
        namespaces={namespaceNames}
        onClose={() => setCreateOpen(false)}
        onCreated={(resource, kind) => {
          notify('ok', `Created ${kind}/${resource.metadata.name}`)
          setDrawerTarget({ resource, kind })
        }}
      />

      <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />

      <TokenDialog
        open={showAuthModal}
        message={authState.authMessage}
        onClose={() => {
          setAuthDialogManual(false)
          dismissAuthPrompt()
        }}
      />

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </>
  )
}

export function App() {
  const [customHotkeys, setCustomHotkeys] = useState<CustomHotkeys<typeof appHotkeys>>(loadCustomHotkeys)

  return (
    <HotkeysProvider
      appHotkeys={appHotkeys}
      customHotkeys={customHotkeys}
      onCustomHotkeysChange={(next) => {
        setCustomHotkeys(next)
        saveCustomHotkeys(next)
      }}
      scope="global"
    >
      <ConsoleApp />
    </HotkeysProvider>
  )
}
