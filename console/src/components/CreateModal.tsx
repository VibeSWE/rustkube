import { HotkeysProvider, useHotkey } from '@tanstack/preact-hotkeys'
import { useEffect, useRef, useState } from 'preact/hooks'
import { createResource, K8sApiError } from '../lib/api'
import type { K8sResource } from '../lib/k8s-types'
import { invalidateAllK8sQueries } from '../lib/query'
import { IconClose, IconPlus } from './Icons'
import { Kbd } from './Kbd'

type CreateMode = 'quick' | 'manifest'

const TEMPLATES: Record<string, (ns: string) => Record<string, unknown>> = {
  Deployment: (ns) => ({
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: { name: 'demo-web', namespace: ns, labels: { app: 'demo-web' } },
    spec: {
      replicas: 2,
      selector: { matchLabels: { app: 'demo-web' } },
      template: {
        metadata: { labels: { app: 'demo-web' } },
        spec: {
          containers: [
            {
              name: 'web',
              image: 'nginx:1.27-alpine',
              ports: [{ containerPort: 80 }],
            },
          ],
        },
      },
    },
  }),
  Pod: (ns) => ({
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: { name: 'debug-shell', namespace: ns, labels: { app: 'debug-shell' } },
    spec: {
      containers: [
        {
          name: 'shell',
          image: 'busybox:1.36',
          command: ['sh', '-c', 'sleep 3600'],
        },
      ],
    },
  }),
  Service: (ns) => ({
    apiVersion: 'v1',
    kind: 'Service',
    metadata: { name: 'demo-web', namespace: ns },
    spec: {
      type: 'ClusterIP',
      selector: { app: 'demo-web' },
      ports: [{ name: 'http', port: 80, targetPort: 80, protocol: 'TCP' }],
    },
  }),
  ConfigMap: (ns) => ({
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: { name: 'app-config', namespace: ns },
    data: {
      LOG_LEVEL: 'info',
      FEATURE_FLAGS: 'hotkeys=true',
    },
  }),
  Job: (ns) => ({
    apiVersion: 'batch/v1',
    kind: 'Job',
    metadata: { name: 'one-shot-check', namespace: ns },
    spec: {
      template: {
        spec: {
          restartPolicy: 'Never',
          containers: [
            { name: 'job', image: 'busybox:1.36', command: ['echo', 'RustKube job complete'] },
          ],
        },
      },
    },
  }),
  Namespace: () => ({
    apiVersion: 'v1',
    kind: 'Namespace',
    metadata: { name: 'staging' },
  }),
}

function CreateModalInner({
  open,
  defaultNamespace,
  namespaces,
  onClose,
  onCreated,
}: {
  open: boolean
  defaultNamespace: string
  namespaces: string[]
  onClose: () => void
  onCreated: (resource: K8sResource, kind: string) => void
}) {
  const initialNs = defaultNamespace && defaultNamespace !== '_all' ? defaultNamespace : 'default'
  const [mode, setMode] = useState<CreateMode>('quick')
  const [name, setName] = useState('web-frontend')
  const [ns, setNs] = useState(initialNs)
  const [image, setImage] = useState('nginx:1.27-alpine')
  const [replicas, setReplicas] = useState(2)
  const [port, setPort] = useState(80)
  const [createService, setCreateService] = useState(true)

  const [templateKey, setTemplateKey] = useState<string>('Deployment')
  const [manifestText, setManifestText] = useState(() =>
    JSON.stringify(TEMPLATES.Deployment ? TEMPLATES.Deployment(initialNs) : {}, null, 2),
  )
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const nameInputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (open) {
      const nextNs = defaultNamespace && defaultNamespace !== '_all' ? defaultNamespace : 'default'
      setNs(nextNs)
      setError(null)
      requestAnimationFrame(() => nameInputRef.current?.focus())
    }
  }, [open, defaultNamespace])

  const loadTemplate = (key: string) => {
    setTemplateKey(key)
    const builder = TEMPLATES[key]
    if (builder) {
      setManifestText(JSON.stringify(builder(ns || 'default'), null, 2))
      setError(null)
    }
  }

  const submit = async () => {
    if (submitting) return
    setError(null)
    setSubmitting(true)
    try {
      if (mode === 'quick') {
        const cleanName = name.trim()
        const cleanNs = ns.trim() || 'default'
        const cleanImage = image.trim()
        if (!cleanName || !cleanImage) {
          setError('Name and container image are required.')
          setSubmitting(false)
          return
        }
        const deploymentBody: K8sResource = {
          apiVersion: 'apps/v1',
          kind: 'Deployment',
          metadata: {
            name: cleanName,
            namespace: cleanNs,
            labels: { app: cleanName },
          },
          spec: {
            replicas: Math.max(0, replicas),
            selector: { matchLabels: { app: cleanName } },
            template: {
              metadata: { labels: { app: cleanName } },
              spec: {
                containers: [
                  {
                    name: cleanName,
                    image: cleanImage,
                    ports: port > 0 ? [{ containerPort: port }] : [],
                  },
                ],
              },
            },
          },
        }
        const created = await createResource(deploymentBody)
        if (createService && port > 0) {
          await createResource({
            apiVersion: 'v1',
            kind: 'Service',
            metadata: { name: cleanName, namespace: cleanNs, labels: { app: cleanName } },
            spec: {
              type: 'ClusterIP',
              selector: { app: cleanName },
              ports: [{ name: 'http', port, targetPort: port, protocol: 'TCP' }],
            },
          })
        }
        invalidateAllK8sQueries()
        onCreated(created, 'Deployment')
        onClose()
      } else {
        let parsed: K8sResource
        try {
          parsed = JSON.parse(manifestText) as K8sResource
        } catch (e) {
          setError(`Invalid JSON: ${(e as Error).message}`)
          setSubmitting(false)
          return
        }
        if (!parsed || typeof parsed !== 'object' || !parsed.kind || !parsed.metadata?.name) {
          setError('Manifest JSON must include "kind" and "metadata.name".')
          setSubmitting(false)
          return
        }
        const created = await createResource(parsed)
        invalidateAllK8sQueries()
        onCreated(created, created.kind || parsed.kind)
        onClose()
      }
    } catch (err) {
      setError(err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err))
    } finally {
      setSubmitting(false)
    }
  }

  useHotkey(
    'Mod+Enter',
    () => {
      void submit()
    },
    { enabled: open, ignoreInputs: false },
  )

  useHotkey(
    'Mod+S',
    () => {
      void submit()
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

  return (
    <>
      <div className="modal-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconPlus size={16} />
          <h2 id="create-dialog-title" style={{ fontSize: 'var(--text-md)', fontWeight: 700 }}>
            Create Resource
          </h2>
        </div>
        <button type="button" className="btn btn-icon btn-ghost" aria-label="Close create dialog" onClick={onClose}>
          <IconClose size={16} />
        </button>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        <div className="modal-body">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <div className="segmented" role="group" aria-label="Creation mode">
              <button type="button" aria-pressed={mode === 'quick'} onClick={() => setMode('quick')}>
                Quick Deploy
              </button>
              <button type="button" aria-pressed={mode === 'manifest'} onClick={() => setMode('manifest')}>
                JSON Manifest
              </button>
            </div>
            {mode === 'manifest' && (
              <div className="chip-list">
                {Object.keys(TEMPLATES).map((k) => (
                  <button
                    key={k}
                    type="button"
                    className={`btn btn-sm ${templateKey === k ? 'btn-active' : ''}`}
                    onClick={() => loadTemplate(k)}
                  >
                    {k}
                  </button>
                ))}
              </div>
            )}
          </div>

          {error && (
            <div className="banner" data-tone="err">
              <div>{error}</div>
            </div>
          )}

          {mode === 'quick' ? (
            <div className="create-grid">
              <div>
                <label className="field-label" htmlFor="create-name">
                  Deployment Name
                </label>
                <input
                  ref={nameInputRef}
                  id="create-name"
                  className="input"
                  style={{ width: '100%' }}
                  value={name}
                  onInput={(e) => setName((e.target as HTMLInputElement).value)}
                  placeholder="my-app"
                  required
                />
              </div>

              <div>
                <label className="field-label" htmlFor="create-ns">
                  Namespace
                </label>
                <select
                  id="create-ns"
                  className="select"
                  style={{ width: '100%', maxWidth: '100%' }}
                  value={ns}
                  onChange={(e) => setNs((e.target as HTMLSelectElement).value)}
                >
                  {Array.from(new Set(['default', ...namespaces])).map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <label className="field-label" htmlFor="create-image">
                  Container Image
                </label>
                <input
                  id="create-image"
                  className="input mono"
                  style={{ width: '100%' }}
                  value={image}
                  onInput={(e) => setImage((e.target as HTMLInputElement).value)}
                  placeholder="nginx:1.27-alpine"
                  required
                />
              </div>

              <div>
                <label className="field-label" htmlFor="create-replicas">
                  Replicas
                </label>
                <input
                  id="create-replicas"
                  type="number"
                  min={0}
                  max={50}
                  className="input num"
                  style={{ width: '100%' }}
                  value={String(replicas)}
                  onInput={(e) => setReplicas(Number((e.target as HTMLInputElement).value) || 0)}
                />
              </div>

              <div>
                <label className="field-label" htmlFor="create-port">
                  Container Port
                </label>
                <input
                  id="create-port"
                  type="number"
                  min={0}
                  max={65535}
                  className="input num"
                  style={{ width: '100%' }}
                  value={String(port)}
                  onInput={(e) => setPort(Number((e.target as HTMLInputElement).value) || 0)}
                />
              </div>

              <label className="checkbox-row" style={{ gridColumn: '1 / -1' }}>
                <input
                  type="checkbox"
                  checked={createService}
                  onChange={(e) => setCreateService((e.target as HTMLInputElement).checked)}
                />
                <span>Also expose via a ClusterIP Service on port {port || 80}</span>
              </label>
            </div>
          ) : (
            <div>
              <label className="field-label" htmlFor="create-manifest-json">
                Kubernetes Resource JSON
              </label>
              <textarea
                id="create-manifest-json"
                className="textarea code-editor"
                value={manifestText}
                onInput={(e) => setManifestText((e.target as HTMLTextAreaElement).value)}
                spellcheck={false}
              />
            </div>
          )}
        </div>

        <div className="modal-footer" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
            Press <Kbd hotkey="Mod+Enter" /> to submit
          </span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              <IconPlus size={14} />
              <span>{submitting ? 'Creating...' : mode === 'quick' ? 'Deploy' : 'Create'}</span>
            </button>
          </div>
        </div>
      </form>
    </>
  )
}

export function CreateModal(props: {
  open: boolean
  defaultNamespace: string
  namespaces: string[]
  onClose: () => void
  onCreated: (resource: K8sResource, kind: string) => void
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
      className="modal create-modal"
      aria-labelledby="create-dialog-title"
      onCancel={(e) => {
        e.preventDefault()
        props.onClose()
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) props.onClose()
      }}
    >
      {props.open && (
        <HotkeysProvider scope="create-modal" exclusive>
          <CreateModalInner {...props} />
        </HotkeysProvider>
      )}
    </dialog>
  )
}
