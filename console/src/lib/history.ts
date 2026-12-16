import { useEffect, useState } from 'preact/hooks'

export interface MetricSample {
  ts: number
  pods: number
  runningPods: number
  nodes: number
  readyNodes: number
  restarts: number
  warnings: number
}

const MAX_SAMPLES = 60 // 30 minutes at 30s interval
const SAMPLE_INTERVAL_MS = 30_000

const samples: MetricSample[] = []
const listeners = new Set<() => void>()

function notify() {
  for (const fn of listeners) fn()
}

export function recordSample(sample: Omit<MetricSample, 'ts'>): void {
  const now = Date.now()
  const last = samples[samples.length - 1]
  // Avoid duplicate back-to-back recordings within 10s unless first point
  if (last && now - last.ts < 10_000) {
    samples[samples.length - 1] = { ...sample, ts: now }
  } else {
    samples.push({ ...sample, ts: now })
    if (samples.length > MAX_SAMPLES) {
      samples.shift()
    }
  }
  notify()
}

export function useHistorySampler(latest: Omit<MetricSample, 'ts'> | null): MetricSample[] {
  const [list, setList] = useState<MetricSample[]>(() => [...samples])

  useEffect(() => {
    const sync = () => setList([...samples])
    listeners.add(sync)
    return () => {
      listeners.delete(sync)
    }
  }, [])

  useEffect(() => {
    if (!latest) return
    if (samples.length === 0 && !document.hidden) {
      recordSample(latest)
    }

    let timer: number | null = null

    const start = () => {
      if (timer !== null || document.hidden) return
      timer = window.setInterval(() => {
        if (!document.hidden) {
          recordSample(latest)
        }
      }, SAMPLE_INTERVAL_MS)
    }

    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer)
        timer = null
      }
    }

    const onVis = () => {
      if (document.hidden) {
        stop()
      } else {
        recordSample(latest)
        start()
      }
    }

    start()
    document.addEventListener('visibilitychange', onVis)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVis)
    }
  }, [latest?.pods, latest?.runningPods, latest?.nodes, latest?.readyNodes, latest?.restarts, latest?.warnings])

  return list
}
