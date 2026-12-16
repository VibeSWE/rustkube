import { useEffect, useMemo, useState } from 'preact/hooks'
import { DetailDrawer, type DrawerTarget } from './components/DetailDrawer'
import { Shell, type ThemeMode } from './components/Shell'
import { TokenDialog } from './components/TokenDialog'
import { dismissAuthPrompt, getAuthState, subscribeAuth } from './lib/auth'
import type { Namespace } from './lib/k8s-types'
import { invalidateAllK8sQueries, useConnectionState, useK8sList } from './lib/query'
import { useRoute } from './lib/router'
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

export function App() {
  const route = useRoute()
  const connectionState = useConnectionState()

  const [namespace, setNamespace] = useState('_all')
  const [search, setSearch] = useState('')
  const [theme, setTheme] = useState<ThemeMode>(loadTheme)
  const [drawerTarget, setDrawerTarget] = useState<DrawerTarget | null>(null)
  const [authDialogManual, setAuthDialogManual] = useState(false)
  const [authState, setAuthState] = useState(getAuthState)
  const [liveMessage, setLiveMessage] = useState('')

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

  const cycleTheme = () => {
    setTheme((prev) => (prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'))
  }

  const handleRefresh = () => {
    invalidateAllK8sQueries()
    setLiveMessage(`Refreshed cluster data at ${new Date().toLocaleTimeString()}`)
  }

  const showAuthModal = authDialogManual || authState.authRequired

  return (
    <>
      <Shell
        route={route}
        namespaces={namespaceNames}
        namespace={namespace}
        onNamespaceChange={setNamespace}
        search={search}
        onSearchChange={setSearch}
        theme={theme}
        onThemeCycle={cycleTheme}
        connectionState={connectionState}
        onRefresh={handleRefresh}
        hasToken={authState.hasToken}
        onOpenAuth={() => setAuthDialogManual(true)}
        liveMessage={liveMessage}
      >
        {route.page === 'overview' && (
          <OverviewView namespace={namespace} onInspect={setDrawerTarget} />
        )}
        {route.page === 'workloads' && (
          <WorkloadsView namespace={namespace} search={search} onInspect={setDrawerTarget} />
        )}
        {route.page === 'nodes' && <NodesView search={search} onInspect={setDrawerTarget} />}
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
          <TopologyView namespace={namespace} onInspect={setDrawerTarget} />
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

      <DetailDrawer target={drawerTarget} onClose={() => setDrawerTarget(null)} />

      <TokenDialog
        open={showAuthModal}
        message={authState.authMessage}
        onClose={() => {
          setAuthDialogManual(false)
          dismissAuthPrompt()
        }}
      />
    </>
  )
}
