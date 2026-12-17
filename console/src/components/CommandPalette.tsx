import { HotkeysProvider, useHotkey } from '@tanstack/preact-hotkeys'
import { useEffect, useMemo, useRef, useState } from 'preact/hooks'
import type { JSX } from 'preact'
import type { AppHotkeyId } from '../lib/hotkeys'
import type { K8sList, K8sResource } from '../lib/k8s-types'
import { queryClient } from '../lib/query'
import { navigate } from '../lib/router'
import type { DrawerTarget } from './DetailDrawer'
import {
  IconConfig,
  IconEvents,
  IconExplore,
  IconKey,
  IconKeyboard,
  IconMonitor,
  IconNetwork,
  IconNodes,
  IconOverview,
  IconPlus,
  IconRbac,
  IconRefresh,
  IconStorage,
  IconTopology,
  IconWorkloads,
} from './Icons'
import { Kbd } from './Kbd'

interface PaletteItem {
  id: string
  group: 'Actions' | 'Navigation' | 'Namespaces' | 'Resources'
  label: string
  subtitle?: string
  keywords: string
  hotkeyId?: AppHotkeyId
  icon: (p: { size?: number }) => JSX.Element
  run: () => void
}

function collectCachedResources(): Array<{ kind: string; resource: K8sResource }> {
  const seen = new Set<string>()
  const out: Array<{ kind: string; resource: K8sResource }> = []
  const kindByPlural: Record<string, string> = {
    pods: 'Pod',
    deployments: 'Deployment',
    statefulsets: 'StatefulSet',
    daemonsets: 'DaemonSet',
    services: 'Service',
    nodes: 'Node',
    configmaps: 'ConfigMap',
    secrets: 'Secret',
    ingresses: 'Ingress',
    persistentvolumeclaims: 'PersistentVolumeClaim',
  }

  for (const query of queryClient.getQueryCache().getAll()) {
    const key = query.queryKey
    if (!Array.isArray(key) || key[0] !== 'k8s-list') continue
    const plural = String(key[3] ?? '')
    const fallbackKind = kindByPlural[plural]
    if (!fallbackKind) continue
    const data = query.state.data as K8sList<K8sResource> | undefined
    if (!data?.items) continue
    for (const item of data.items) {
      const kind = item.kind || fallbackKind
      const uid = item.metadata?.uid || `${kind}:${item.metadata?.namespace ?? ''}/${item.metadata?.name}`
      if (seen.has(uid)) continue
      seen.add(uid)
      out.push({ kind, resource: item })
    }
  }
  return out
}

function PaletteInner({
  open,
  namespaces,
  currentNamespace,
  onClose,
  onSelectNamespace,
  onOpenCreate,
  onRefresh,
  onCycleTheme,
  onOpenShortcuts,
  onOpenAuth,
  onInspect,
}: {
  open: boolean
  namespaces: string[]
  currentNamespace: string
  onClose: () => void
  onSelectNamespace: (ns: string) => void
  onOpenCreate: () => void
  onRefresh: () => void
  onCycleTheme: () => void
  onOpenShortcuts: () => void
  onOpenAuth: () => void
  onInspect: (target: DrawerTarget) => void
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const [query, setQuery] = useState('')
  const [activeIdx, setActiveIdx] = useState(0)

  useEffect(() => {
    if (open) {
      setQuery('')
      setActiveIdx(0)
      requestAnimationFrame(() => inputRef.current?.focus())
    }
  }, [open])

  const items = useMemo<PaletteItem[]>(() => {
    if (!open) return []
    const base: PaletteItem[] = [
      {
        id: 'act-create',
        group: 'Actions',
        label: 'Create Resource',
        subtitle: 'Quick deploy or raw JSON manifest',
        keywords: 'create deploy new pod deployment service configmap yaml json',
        hotkeyId: 'resource.create',
        icon: IconPlus,
        run: () => {
          onClose()
          onOpenCreate()
        },
      },
      {
        id: 'act-refresh',
        group: 'Actions',
        label: 'Refresh Cluster Data',
        subtitle: 'Invalidate cache and refetch active views',
        keywords: 'refresh reload sync refetch cluster',
        hotkeyId: 'cluster.refresh',
        icon: IconRefresh,
        run: () => {
          onClose()
          onRefresh()
        },
      },
      {
        id: 'act-theme',
        group: 'Actions',
        label: 'Cycle Appearance Theme',
        subtitle: 'Toggle System / Light / Dark mode',
        keywords: 'theme dark light system appearance color',
        hotkeyId: 'theme.cycle',
        icon: IconMonitor,
        run: () => {
          onClose()
          onCycleTheme()
        },
      },
      {
        id: 'act-shortcuts',
        group: 'Actions',
        label: 'Keyboard Shortcuts & Keybinding Settings',
        subtitle: 'Inspect or customize TanStack Hotkeys',
        keywords: 'shortcuts hotkeys keys keybindings help cheat sheet rebind',
        hotkeyId: 'shortcuts.open',
        icon: IconKeyboard,
        run: () => {
          onClose()
          onOpenShortcuts()
        },
      },
      {
        id: 'act-auth',
        group: 'Actions',
        label: 'Configure API Bearer Token',
        subtitle: 'Set or clear sessionStorage authorization token',
        keywords: 'auth token bearer login credentials security',
        hotkeyId: 'auth.open',
        icon: IconKey,
        run: () => {
          onClose()
          onOpenAuth()
        },
      },
      // Navigation
      {
        id: 'nav-overview',
        group: 'Navigation',
        label: 'Overview',
        subtitle: 'Cluster summary & health',
        keywords: 'overview home summary dashboard',
        hotkeyId: 'nav.overview',
        icon: IconOverview,
        run: () => {
          onClose()
          navigate('/')
        },
      },
      {
        id: 'nav-topology',
        group: 'Navigation',
        label: 'Topology',
        subtitle: 'Interactive node, pod & service map',
        keywords: 'topology graph map visual network',
        hotkeyId: 'nav.topology',
        icon: IconTopology,
        run: () => {
          onClose()
          navigate('/topology')
        },
      },
      {
        id: 'nav-nodes',
        group: 'Navigation',
        label: 'Nodes',
        subtitle: 'Node capacity, metrics & cordon controls',
        keywords: 'nodes host worker control-plane cordon',
        hotkeyId: 'nav.nodes',
        icon: IconNodes,
        run: () => {
          onClose()
          navigate('/nodes')
        },
      },
      {
        id: 'nav-workloads',
        group: 'Navigation',
        label: 'Workloads',
        subtitle: 'Pods, Deployments, StatefulSets, Jobs',
        keywords: 'workloads pods deployments statefulsets daemonsets jobs cronjobs scale restart',
        hotkeyId: 'nav.workloads',
        icon: IconWorkloads,
        run: () => {
          onClose()
          navigate('/workloads')
        },
      },
      {
        id: 'nav-events',
        group: 'Navigation',
        label: 'Events',
        subtitle: 'Recent cluster warnings and normal events',
        keywords: 'events log warnings errors timeline',
        hotkeyId: 'nav.events',
        icon: IconEvents,
        run: () => {
          onClose()
          navigate('/events')
        },
      },
      {
        id: 'nav-networking',
        group: 'Navigation',
        label: 'Networking',
        subtitle: 'Services, Ingresses, EndpointSlices, NetworkPolicies',
        keywords: 'networking services ingress dns endpoints networkpolicy',
        hotkeyId: 'nav.networking',
        icon: IconNetwork,
        run: () => {
          onClose()
          navigate('/networking')
        },
      },
      {
        id: 'nav-storage',
        group: 'Navigation',
        label: 'Storage',
        subtitle: 'PVCs, PVs, and StorageClasses',
        keywords: 'storage pvc pv volumes storageclass csi',
        hotkeyId: 'nav.storage',
        icon: IconStorage,
        run: () => {
          onClose()
          navigate('/storage')
        },
      },
      {
        id: 'nav-config',
        group: 'Navigation',
        label: 'Config',
        subtitle: 'ConfigMaps and masked Secrets',
        keywords: 'config configmaps secrets env',
        hotkeyId: 'nav.config',
        icon: IconConfig,
        run: () => {
          onClose()
          navigate('/config')
        },
      },
      {
        id: 'nav-rbac',
        group: 'Navigation',
        label: 'Access / RBAC',
        subtitle: 'Roles, ClusterRoles, and Bindings',
        keywords: 'rbac roles clusterroles bindings permissions',
        hotkeyId: 'nav.rbac',
        icon: IconRbac,
        run: () => {
          onClose()
          navigate('/rbac')
        },
      },
      {
        id: 'nav-explore',
        group: 'Navigation',
        label: 'Explore All Resources',
        subtitle: 'API discovery catalog and CRDs',
        keywords: 'explore discovery api crd custom resources',
        hotkeyId: 'nav.explore',
        icon: IconExplore,
        run: () => {
          onClose()
          navigate('/explore')
        },
      },
    ]

    // Namespaces
    base.push({
      id: 'ns-_all',
      group: 'Namespaces',
      label: 'Namespace: All namespaces',
      subtitle: currentNamespace === '_all' ? 'Current filter' : 'Show resources across every namespace',
      keywords: 'namespace all _all switch',
      icon: IconExplore,
      run: () => {
        onClose()
        onSelectNamespace('_all')
      },
    })
    for (const ns of namespaces) {
      base.push({
        id: `ns-${ns}`,
        group: 'Namespaces',
        label: `Namespace: ${ns}`,
        subtitle: currentNamespace === ns ? 'Current filter' : 'Filter views to this namespace',
        keywords: `namespace ns ${ns}`,
        icon: IconExplore,
        run: () => {
          onClose()
          onSelectNamespace(ns)
        },
      })
    }

    // Cached live cluster resources
    for (const { kind, resource } of collectCachedResources()) {
      const name = resource.metadata.name
      const ns = resource.metadata.namespace
      base.push({
        id: `res-${kind}-${ns ?? ''}-${name}`,
        group: 'Resources',
        label: `${kind} / ${name}`,
        subtitle: ns ? `namespace: ${ns}` : 'cluster-scoped',
        keywords: `${kind} ${name} ${ns ?? ''} inspect open`,
        icon: kind === 'Node' ? IconNodes : kind === 'Service' ? IconNetwork : IconWorkloads,
        run: () => {
          onClose()
          onInspect({ resource, kind })
        },
      })
      if (kind === 'Pod') {
        base.push({
          id: `logs-${ns ?? ''}-${name}`,
          group: 'Resources',
          label: `Logs: ${name}`,
          subtitle: ns ? `Pod logs · ${ns}` : 'Pod logs',
          keywords: `logs pod ${name} ${ns ?? ''} tail container`,
          icon: IconEvents,
          run: () => {
            onClose()
            onInspect({ resource, kind: 'Pod', initialTab: 'logs' })
          },
        })
      }
    }

    return base
  }, [
    open,
    namespaces,
    currentNamespace,
    onClose,
    onSelectNamespace,
    onOpenCreate,
    onRefresh,
    onCycleTheme,
    onOpenShortcuts,
    onOpenAuth,
    onInspect,
  ])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) {
      return items.filter((it) => it.group === 'Actions' || it.group === 'Navigation').slice(0, 18)
    }
    const tokens = q.split(/\s+/).filter(Boolean)
    return items
      .filter((it) => {
        const hay = `${it.label} ${it.subtitle ?? ''} ${it.keywords}`.toLowerCase()
        return tokens.every((tok) => hay.includes(tok))
      })
      .slice(0, 24)
  }, [items, query])

  useEffect(() => {
    setActiveIdx(0)
  }, [query])

  useEffect(() => {
    const row = listRef.current?.querySelector<HTMLElement>(`[data-idx="${activeIdx}"]`)
    row?.scrollIntoView({ block: 'nearest' })
  }, [activeIdx])

  useHotkey(
    'ArrowDown',
    () => {
      if (filtered.length === 0) return
      setActiveIdx((i) => (i + 1) % filtered.length)
    },
    { enabled: open, ignoreInputs: false },
  )

  useHotkey(
    'ArrowUp',
    () => {
      if (filtered.length === 0) return
      setActiveIdx((i) => (i - 1 + filtered.length) % filtered.length)
    },
    { enabled: open, ignoreInputs: false },
  )

  useHotkey(
    'Enter',
    () => {
      const target = filtered[activeIdx]
      if (target) target.run()
    },
    { enabled: open, ignoreInputs: false },
  )

  useHotkey(
    'Escape',
    () => {
      onClose()
    },
    { enabled: open, ignoreInputs: false },
  )

  // Group filtered items preserving order
  const groups = useMemo(() => {
    const map = new Map<string, Array<{ item: PaletteItem; idx: number }>>()
    filtered.forEach((item, idx) => {
      const arr = map.get(item.group) ?? []
      arr.push({ item, idx })
      map.set(item.group, arr)
    })
    return Array.from(map.entries())
  }, [filtered])

  return (
    <>
      <div className="palette-input-row">
        <IconExplore size={16} />
        <input
          ref={inputRef}
          type="text"
          className="palette-input"
          placeholder="Type a command, view, namespace, or resource name..."
          aria-label="Command palette search"
          value={query}
          onInput={(e) => setQuery((e.target as HTMLInputElement).value)}
        />
        <Kbd hotkey="Escape" />
      </div>

      <div ref={listRef} className="palette-list" role="listbox" aria-label="Command results">
        {filtered.length === 0 ? (
          <div className="empty-state" style={{ padding: '28px 16px' }}>
            <div className="empty-title">No matching commands or resources</div>
            <div className="empty-detail">Try searching for a view, namespace, Pod, Deployment, or action.</div>
          </div>
        ) : (
          groups.map(([groupName, entries]) => (
            <div key={groupName} className="palette-group">
              <div className="palette-group-title">{groupName}</div>
              {entries.map(({ item, idx }) => {
                const Icon = item.icon
                const active = idx === activeIdx
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    data-idx={idx}
                    className={`palette-item ${active ? 'is-active' : ''}`}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => item.run()}
                  >
                    <span className="palette-item-icon">
                      <Icon size={15} />
                    </span>
                    <span className="palette-item-copy">
                      <span className="palette-item-label">{item.label}</span>
                      {item.subtitle && <span className="palette-item-sub">{item.subtitle}</span>}
                    </span>
                    {item.hotkeyId && <Kbd id={item.hotkeyId} />}
                  </button>
                )
              })}
            </div>
          ))
        )}
      </div>

      <div className="palette-footer">
        <span>
          <kbd className="kbd">↑</kbd> <kbd className="kbd">↓</kbd> navigate
        </span>
        <span>
          <kbd className="kbd">↵</kbd> select
        </span>
        <span>
          <kbd className="kbd">Esc</kbd> close
        </span>
        <span style={{ marginLeft: 'auto', opacity: 0.85 }}>Powered by TanStack Hotkeys</span>
      </div>
    </>
  )
}

export function CommandPalette(props: {
  open: boolean
  namespaces: string[]
  currentNamespace: string
  onClose: () => void
  onSelectNamespace: (ns: string) => void
  onOpenCreate: () => void
  onRefresh: () => void
  onCycleTheme: () => void
  onOpenShortcuts: () => void
  onOpenAuth: () => void
  onInspect: (target: DrawerTarget) => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (props.open && !el.open) {
      el.showModal()
    } else if (!props.open && el.open) {
      el.close()
    }
  }, [props.open])

  return (
    <dialog
      ref={dialogRef}
      className="modal palette-modal"
      aria-label="Command palette"
      onCancel={(e) => {
        e.preventDefault()
        props.onClose()
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) props.onClose()
      }}
    >
      {props.open && (
        <HotkeysProvider scope="command-palette" exclusive={{ allow: ['global'] }}>
          <PaletteInner {...props} />
        </HotkeysProvider>
      )}
    </dialog>
  )
}
