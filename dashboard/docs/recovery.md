---
title: Backup and recovery
description: Rehearse a restore, verify snapshots and recover a single node or a high-availability cluster.
---

A portable RKSNAP archive contains the API store and revision metadata. Back up persistent volume contents, configuration, PKI, service-account signing keys and encryption key material separately. Protect the archive as sensitive cluster data and keep a verified copy off the node.

## Rehearse a single-node restore

Start with the `recovery-check` ConfigMap from [Quick start](../quickstart/). Stop the demo server with Ctrl-C and wait for it to exit. Run these commands as the same user from the repository root.

```sh
set -eu
umask 077
rk="$PWD/target/release/rustkube"
data="$HOME/.local/share/rustkube-demo"
backup=$(mktemp -d "$HOME/rustkube-backup.XXXXXXXX")
archive="$backup/state.rksnap"
echo "$backup"
"$rk" ctl snapshot save "$archive" --data-dir "$data"
"$rk" ctl snapshot verify "$archive"
"$rk" ctl snapshot status "$archive" -o json
"$rk" ctl snapshot restore "$archive" --data-dir "$backup/restored"
```

Record the SHA-256 digest, key count and `header.head_rev`. The archive must be outside the source directory. Full save recovers the checkpoint and committed write-ahead log and requires exclusive access. A save with `--from-checkpoint` can read a running store's newest valid checkpoint but omits every later write. Check its revision before relying on it.

Run the restored demo in the foreground. Leave the original server stopped.

```sh
"$rk" server --fake-runtime --data-dir "$backup/restored" \
  --bind-addr 127.0.0.1:17644 --no-metrics
```

In a second shell run the new server's printed `next:` command. Verify the address, readiness and saved value.

```sh
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl get --raw=/readyz
kubectl get configmap recovery-check -o jsonpath='{.data.state}'
```

Expect port 17644, `ok` and `before-backup`. Stop the rehearsal server with Ctrl-C. Keep the original directory intact until you have checked the restored cluster.

## Restore a real cluster

Use a fresh destination and isolate the recovery environment from the live cluster. Prevent controllers or workers in a rehearsal from managing live infrastructure. Supply the original PKI and encryption configuration before starting a production replacement. The generated demo identity is suitable only for the isolated exercise above. Verify stored resources and persistent volumes together before directing clients to the restored API. Writes newer than the archive need a separate recovery decision.

`verify` checks the archive structure and checksums. It cannot prove that your keys decrypt stored values or that applications can read their volumes. Include a restore and application read in each recovery drill.

## Online backup (single-node and HA)

No outage is required to take a consistent snapshot of a running single-node or HA cluster. Run `ctl snapshot save` against the authenticated API listener with an admin kubeconfig (`POST /raft/snapshot`, RBAC verb `create` on `/raft/snapshot`):

```sh
set -eu
umask 077
rustkube ctl snapshot save /backup/rk-$(date -u +%Y%m%dT%H%M%SZ).rksnap \
  --kubeconfig /etc/rustkube/admin.kubeconfig
```

In HA mode, the server runs a linearizable Raft `ReadIndex` barrier by default and captures an atomic point-in-time MVCC snapshot in memory (including active TTLs, compaction floor, Raft term/index, and membership) without writing to `CheckpointStore` or touching local disk. The client streams the `RKSNAP` archive into a staged `0600` temp file, verifies every CRC32C, key order, the SHA-256 trailer, and EOF, calls `fsync`, and only then atomically publishes the destination path. A dropped connection or corrupt stream leaves the destination untouched.

- **Offload the leader:** pass `--endpoint https://FOLLOWER:6443` alongside `--kubeconfig`. Followers forward `ReadIndex` to the leader, so the snapshot stays strictly linearizable while encoding CPU and network egress stay off the leader.
- **Fence a revision:** pass `--fence-rev R` to reject the snapshot (`409` / exit `4`) unless `head_rev >= R` (checked both before streaming and during verification).
- **Quorum-loss rescue:** when fewer than a majority of voters can reach each other, linearizable capture fails with `503`. An unimpersonated `system:masters` caller can pass `--consistency serializable` against a surviving voter to back up its local applied state.
- **Encryption at rest:** `k8s:enc:` envelopes are copied verbatim without consulting KMS or AEAD keys. Protect the archive as sensitive cluster data.

## HA cold backup and reseeding (disaster recovery)

Use cold backup only when the HA voters cannot be started or have lost quorum and you need offline proof of the committed state across stopped disks. Plan a full outage. Once clients have finished the writes you need to preserve, capture a minimum acceptable revision while the API is still serving. RustKube returns its store revision on a fresh list. Use the raw response so `kubectl` preserves the list metadata. A Raft log index is a different value.

```sh
minimum_revision=$(kubectl get --raw='/api/v1/configmaps?limit=1' | \
  python3 -c 'import json,sys; print(int(json.load(sys.stdin)["metadata"]["resourceVersion"]))')
echo "$minimum_revision"
```

Record the revision alongside the cluster identity. Stop the voters and make their distinct, stopped data directories available to the backup host. Set `voter1`, `voter2`, `voter3` to those paths and `archive` to a fresh destination outside them. For a three-voter cluster, use all three whenever possible. The tool needs evidence from a majority to prove the committed state.

```sh
rustkube ctl snapshot save "$archive" \
  --ha-data-dirs "$voter1,$voter2,$voter3" --ha-voter-count 3 \
  --fence-rev "${minimum_revision:?set the minimum acceptable head revision}"
rustkube ctl snapshot verify "$archive"
rustkube ctl snapshot status "$archive" -o json
```

Use the same verified archive, ordered peer set and cluster token for every replacement voter. For an encrypted source, include the matching `--kms-key-file`, `--kms-config` or `--kms-socket` during seeding. Run the following template once per voter on an empty destination. The peer set has the form `1=host1:7000,2=host2:7000,3=host3:7000`.

```sh
rustkube ctl snapshot restore "$archive" --ha-seed \
  --voter-id "$id" --data-dir "$fresh_dir" \
  --initial-cluster "$peers" --cluster-token "$cluster_id"
```

Start each seeded voter with `server --ha-cluster --disable-agent`, its own `--node-id` and `--data-dir`, matching `--initial-cluster` and `--cluster-id`, and the shared `--pki-dir`. Restore any separate Raft TLS and KMS configuration. Check `/raft/status` and `/readyz` on each voter before reconnecting agents. Keep the old voters offline.

## Snapshot exit codes

| Code | Meaning | Action |
|---|---|---|
| 0 | Completed | Record the reported digest and revision. |
| 1 | I/O or store failure | Check the path, free space and storage error. |
| 2 | Invalid invocation | Check `rustkube ctl snapshot --help`. |
| 3 | Corruption or unproven committed state | Preserve the evidence. Verify another copy or supply the complete voter set. |
| 4 | Operation refused | Read the specific refusal. Check running writers, destination contents, identity and the revision fence. |
| 5 | Unsupported format or operation | Use a compatible binary and verify the archive again. |
