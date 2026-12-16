import { QueryClient, QueryObserver, type QueryKey, type QueryObserverResult } from '@tanstack/query-core'
import { useEffect, useMemo, useRef, useState } from 'preact/hooks'
import {
  fetchResourceList,
  K8sApiError,
  startWatchStream,
  type ResourcePathSpec,
  type WatchConnectionState,
  type WatchEvent,
} from './api'
import type { K8sList, K8sResource } from './k8s-types'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      gcTime: 5 * 60_000,
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
})
queryClient.mount()

// Global connection status aggregator across active watches
const watchStates = new Map<string, WatchConnectionState>()
const connListeners = new Set<() => void>()

function emitConn() {
  for (const fn of connListeners) fn()
}

export function setWatchState(key: string, state: WatchConnectionState | null): void {
  if (state === null) {
    watchStates.delete(key)
  } else {
    watchStates.set(key, state)
  }
  emitConn()
}

export function getAggregateConnectionState(): WatchConnectionState {
  if (typeof document !== 'undefined' && document.hidden) return 'paused'
  const vals = Array.from(watchStates.values())
  if (vals.includes('streaming')) return 'streaming'
  if (vals.includes('reconnecting')) return 'reconnecting'
  if (vals.includes('polling')) return 'polling'
  if (vals.includes('error')) return 'error'
  return 'polling'
}

export function useConnectionState(): WatchConnectionState {
  const [state, setState] = useState<WatchConnectionState>(getAggregateConnectionState)
  useEffect(() => {
    const update = () => setState(getAggregateConnectionState())
    connListeners.add(update)
    document.addEventListener('visibilitychange', update)
    update()
    return () => {
      connListeners.delete(update)
      document.removeEventListener('visibilitychange', update)
    }
  }, [])
  return state
}

export function useQuery<T>(
  queryKey: QueryKey,
  queryFn: (signal: AbortSignal) => Promise<T>,
  options?: { enabled?: boolean; staleTime?: number },
): QueryObserverResult<T, Error> {
  const enabled = options?.enabled ?? true
  const keySig = JSON.stringify(queryKey)
  const fnRef = useRef(queryFn)
  fnRef.current = queryFn

  const observer = useMemo(
    () =>
      new QueryObserver<T, Error>(queryClient, {
        queryKey,
        queryFn: ({ signal }) => fnRef.current(signal),
        enabled,
        staleTime: options?.staleTime ?? 15_000,
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [keySig, enabled, options?.staleTime],
  )

  const [result, setResult] = useState<QueryObserverResult<T, Error>>(() =>
    observer.getCurrentResult(),
  )

  useEffect(() => {
    setResult(observer.getCurrentResult())
    const unsub = observer.subscribe((next) => {
      setResult(next)
    })
    return () => {
      unsub()
      observer.destroy()
    }
  }, [observer])

  return result
}

function itemIdentity(item: K8sResource): string {
  return item.metadata?.uid || `${item.metadata?.namespace ?? ''}/${item.metadata?.name ?? ''}`
}

function applyWatchEvent<T extends K8sResource>(
  prev: K8sList<T> | undefined,
  ev: WatchEvent<T>,
): K8sList<T> | undefined {
  if (!prev) return prev
  const obj = ev.object
  if (!obj?.metadata) return prev
  const id = itemIdentity(obj)
  const nextRv = obj.metadata.resourceVersion ?? prev.metadata?.resourceVersion
  const items = prev.items

  if (ev.type === 'DELETED') {
    const filtered = items.filter((it) => itemIdentity(it) !== id)
    return { ...prev, metadata: { ...prev.metadata, resourceVersion: nextRv }, items: filtered }
  }

  if (ev.type === 'ADDED' || ev.type === 'MODIFIED') {
    const idx = items.findIndex((it) => itemIdentity(it) === id)
    const nextItems =
      idx === -1
        ? [obj, ...items]
        : items.map((it, i) => (i === idx ? obj : it))
    return { ...prev, metadata: { ...prev.metadata, resourceVersion: nextRv }, items: nextItems }
  }

  return prev
}

export interface UseK8sListOptions {
  enabled?: boolean
  watch?: boolean
  fallbackIntervalMs?: number
}

export function useK8sList<T extends K8sResource = K8sResource>(
  spec: ResourcePathSpec,
  options?: UseK8sListOptions,
): {
  items: T[]
  list: K8sList<T> | undefined
  isLoading: boolean
  isFetching: boolean
  error: Error | null
  refetch: () => Promise<unknown>
} {
  const enabled = options?.enabled ?? true
  const enableWatch = options?.watch ?? true
  const fallbackIntervalMs = options?.fallbackIntervalMs ?? 20_000

  const queryKey = useMemo(
    () => [
      'k8s-list',
      spec.group,
      spec.version,
      spec.resource,
      spec.namespaced === false ? '_cluster' : spec.namespace || '_all',
      spec.labelSelector ?? '',
      spec.fieldSelector ?? '',
    ],
    [
      spec.group,
      spec.version,
      spec.resource,
      spec.namespaced,
      spec.namespace,
      spec.labelSelector,
      spec.fieldSelector,
    ],
  )

  const watchId = useMemo(() => JSON.stringify(queryKey), [queryKey])
  // Incremented after a 410 Gone relist so the watch reopens at the fresh
  // list resourceVersion instead of staying closed.
  const [watchEpoch, setWatchEpoch] = useState(0)

  const query = useQuery<K8sList<T>>(
    queryKey,
    (signal) => fetchResourceList<T>(spec, signal),
    { enabled },
  )

  const rv = query.data?.metadata?.resourceVersion
  const hasLoaded = query.isSuccess
  const errStatus = query.error instanceof K8sApiError ? query.error.status : 0

  useEffect(() => {
    if (!enabled || !enableWatch || !hasLoaded || errStatus === 401 || errStatus === 403 || errStatus === 404) {
      setWatchState(watchId, null)
      return
    }

    let fallbackTimer: number | null = null
    let usingFallback = false
    let disposed = false

    const stopFallback = () => {
      if (fallbackTimer !== null) {
        window.clearInterval(fallbackTimer)
        fallbackTimer = null
      }
    }

    const startFallback = () => {
      usingFallback = true
      stopFallback()
      fallbackTimer = window.setInterval(() => {
        if (!document.hidden) {
          void queryClient.invalidateQueries({ queryKey })
        }
      }, fallbackIntervalMs)
    }

    const onVisFallback = () => {
      if (!usingFallback) return
      if (document.hidden) {
        stopFallback()
      } else {
        void queryClient.invalidateQueries({ queryKey })
        startFallback()
      }
    }

    document.addEventListener('visibilitychange', onVisFallback)

    const stopWatch = startWatchStream<T>(spec, rv, {
      onEvent(ev) {
        queryClient.setQueryData<K8sList<T>>(queryKey, (old) => applyWatchEvent(old, ev))
      },
      onGone() {
        void queryClient.invalidateQueries({ queryKey }).then(() => {
          if (!disposed) setWatchEpoch((n) => n + 1)
        })
      },
      onState(st) {
        setWatchState(watchId, st)
      },
      onFallbackPolling() {
        startFallback()
      },
    })

    return () => {
      disposed = true
      document.removeEventListener('visibilitychange', onVisFallback)
      stopFallback()
      stopWatch()
      setWatchState(watchId, null)
    }
    // Re-open watch only when spec, loaded state, or a 410 relist changes,
    // not on every rv tick.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, enableWatch, hasLoaded, errStatus, watchId, watchEpoch])

  return {
    items: query.data?.items ?? [],
    list: query.data,
    isLoading: query.isPending,
    isFetching: query.isFetching,
    error: query.error ?? null,
    refetch: () => query.refetch(),
  }
}

export function invalidateAllK8sQueries(): void {
  void queryClient.invalidateQueries()
}
