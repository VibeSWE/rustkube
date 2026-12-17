import { defineAppHotkeys, type CustomHotkeys } from '@tanstack/preact-hotkeys'

const STORAGE_KEY = 'rustkube-hotkeys-v1'

const hotkeyDefinitions = {
  // Global operations
  'palette.open': {
    hotkey: 'Mod+K',
    scope: 'global',
    meta: {
      name: 'Open Command Palette',
      description: 'Jump to views, namespaces, resources, or actions',
      group: 'Operations',
    },
    options: { ignoreInputs: false },
  },
  'shortcuts.open': {
    hotkey: '?',
    scope: 'global',
    meta: {
      name: 'Keyboard Shortcuts',
      description: 'View and customize all console keyboard shortcuts',
      group: 'Operations',
    },
  },
  'resource.create': {
    hotkey: 'C',
    scope: 'global',
    meta: {
      name: 'Create Resource',
      description: 'Open quick deploy or raw manifest creation dialog',
      group: 'Operations',
    },
  },
  'search.focus': {
    hotkey: '/',
    scope: 'global',
    meta: {
      name: 'Focus Filter Search',
      description: 'Jump cursor to the topbar resource filter input',
      group: 'Operations',
    },
  },
  'cluster.refresh': {
    hotkey: 'R',
    scope: 'global',
    meta: {
      name: 'Refresh Cluster Data',
      description: 'Invalidate caches and refetch active Kubernetes queries',
      group: 'Operations',
    },
  },
  'namespace.focus': {
    hotkey: 'N',
    scope: 'global',
    meta: {
      name: 'Switch Namespace',
      description: 'Focus the namespace selector dropdown',
      group: 'Operations',
    },
  },
  'theme.cycle': {
    hotkey: 'T',
    scope: 'global',
    meta: {
      name: 'Cycle Theme',
      description: 'Switch between System, Light, and Dark appearance',
      group: 'Operations',
    },
  },
  'auth.open': {
    hotkey: 'Mod+Shift+A',
    scope: 'global',
    meta: {
      name: 'API Bearer Token',
      description: 'Open authentication token configuration modal',
      group: 'Operations',
    },
    options: { ignoreInputs: false },
  },

  // Vim-style G + key navigation sequences
  'nav.overview': {
    hotkey: ['G', 'O'],
    scope: 'global',
    meta: { name: 'Go to Overview', description: 'Cluster health summary', group: 'Navigation' },
  },
  'nav.topology': {
    hotkey: ['G', 'T'],
    scope: 'global',
    meta: { name: 'Go to Topology', description: 'Live node, pod, and service graph', group: 'Navigation' },
  },
  'nav.nodes': {
    hotkey: ['G', 'N'],
    scope: 'global',
    meta: { name: 'Go to Nodes', description: 'Cluster nodes, capacity, and cordon controls', group: 'Navigation' },
  },
  'nav.events': {
    hotkey: ['G', 'E'],
    scope: 'global',
    meta: { name: 'Go to Events', description: 'Recent cluster event stream', group: 'Navigation' },
  },
  'nav.workloads': {
    hotkey: ['G', 'W'],
    scope: 'global',
    meta: { name: 'Go to Workloads', description: 'Pods, Deployments, StatefulSets, Jobs', group: 'Navigation' },
  },
  'nav.networking': {
    hotkey: ['G', 'K'],
    scope: 'global',
    meta: { name: 'Go to Networking', description: 'Services, Ingresses, NetworkPolicies', group: 'Navigation' },
  },
  'nav.storage': {
    hotkey: ['G', 'S'],
    scope: 'global',
    meta: { name: 'Go to Storage', description: 'PVCs, PVs, and StorageClasses', group: 'Navigation' },
  },
  'nav.config': {
    hotkey: ['G', 'C'],
    scope: 'global',
    meta: { name: 'Go to Config', description: 'ConfigMaps and masked Secrets', group: 'Navigation' },
  },
  'nav.rbac': {
    hotkey: ['G', 'R'],
    scope: 'global',
    meta: { name: 'Go to Access / RBAC', description: 'Roles, ClusterRoles, and Bindings', group: 'Navigation' },
  },
  'nav.explore': {
    hotkey: ['G', 'X'],
    scope: 'global',
    meta: { name: 'Go to Explore All', description: 'API discovery catalog and CRDs', group: 'Navigation' },
  },

  // Detail Drawer contextual operations
  'drawer.tab1': {
    hotkey: '1',
    scope: 'detail-drawer',
    meta: { name: 'Overview Tab', description: 'Switch drawer to Overview', group: 'Resource Drawer' },
  },
  'drawer.tab2': {
    hotkey: '2',
    scope: 'detail-drawer',
    meta: { name: 'Labels Tab', description: 'Switch drawer to Labels & Annotations', group: 'Resource Drawer' },
  },
  'drawer.tab3': {
    hotkey: '3',
    scope: 'detail-drawer',
    meta: { name: 'Events Tab', description: 'Switch drawer to object Events', group: 'Resource Drawer' },
  },
  'drawer.tab4': {
    hotkey: '4',
    scope: 'detail-drawer',
    meta: { name: 'YAML / JSON Tab', description: 'Switch drawer to Manifest viewer/editor', group: 'Resource Drawer' },
  },
  'drawer.tab5': {
    hotkey: '5',
    scope: 'detail-drawer',
    meta: { name: 'Logs Tab (Pods)', description: 'Switch drawer to container Logs', group: 'Resource Drawer' },
  },
  'drawer.edit': {
    hotkey: 'E',
    scope: 'detail-drawer',
    meta: { name: 'Edit Manifest', description: 'Edit the open resource JSON manifest', group: 'Resource Drawer' },
  },
  'drawer.save': {
    hotkey: 'Mod+S',
    scope: 'detail-drawer',
    meta: { name: 'Save Manifest', description: 'Apply edited manifest changes via PUT', group: 'Resource Drawer' },
    options: { ignoreInputs: false },
  },
  'drawer.format': {
    hotkey: 'Y',
    scope: 'detail-drawer',
    meta: { name: 'Toggle YAML / JSON', description: 'Switch manifest format in viewer', group: 'Resource Drawer' },
  },
  'drawer.scaleUp': {
    hotkey: '=',
    scope: 'detail-drawer',
    meta: { name: 'Scale Up (+1)', description: 'Increment Deployment or StatefulSet replicas', group: 'Resource Drawer' },
  },
  'drawer.scaleDown': {
    hotkey: '-',
    scope: 'detail-drawer',
    meta: { name: 'Scale Down (-1)', description: 'Decrement Deployment or StatefulSet replicas', group: 'Resource Drawer' },
  },
  'drawer.restart': {
    hotkey: 'Shift+R',
    scope: 'detail-drawer',
    meta: { name: 'Rollout Restart', description: 'Trigger rolling restart on workload', group: 'Resource Drawer' },
  },
  'drawer.cordon': {
    hotkey: 'U',
    scope: 'detail-drawer',
    meta: { name: 'Cordon / Uncordon Node', description: 'Toggle node scheduling state', group: 'Resource Drawer' },
  },
  'drawer.delete': {
    hotkey: 'Shift+D',
    scope: 'detail-drawer',
    meta: { name: 'Delete Resource', description: 'Prompt to delete the open resource', group: 'Resource Drawer' },
  },
} as const

export const appHotkeys = defineAppHotkeys<typeof hotkeyDefinitions>(hotkeyDefinitions)

declare module '@tanstack/hotkeys' {
  interface Register {
    appHotkeys: typeof appHotkeys
  }
}

export type AppHotkeyId = keyof typeof appHotkeys

export function loadCustomHotkeys(): CustomHotkeys<typeof appHotkeys> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      return parsed as CustomHotkeys<typeof appHotkeys>
    }
  } catch {
    // ignore storage restriction
  }
  return {}
}

export function saveCustomHotkeys(custom: CustomHotkeys<typeof appHotkeys>): void {
  try {
    if (Object.keys(custom).length === 0) {
      localStorage.removeItem(STORAGE_KEY)
    } else {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(custom))
    }
  } catch {
    // ignore storage restriction
  }
}
