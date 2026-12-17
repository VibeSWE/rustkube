---
title: Quick start
description: Build RustKube, try the API without root or deploy a workload on a real Linux node.
---

Use the fake runtime to try the API without root. Use a dedicated host that meets the [node requirements](../requirements/) to run containers.

## Build the binary

```sh
git clone https://github.com/VibeSWE/rustkube.git
cd rustkube
git rev-parse HEAD
cargo build --locked --release -p rustkube --bin rustkube
./target/release/rustkube server --help
```

Keep the commit ID with the binary. The examples assume the default Cargo target directory and Kubernetes 1.37 `kubectl`.

## Try the API without root

Start the server in one terminal. This example uses a separate persistent directory, an explicit loopback address and the main HTTPS listener for metrics.

```sh
./target/release/rustkube server --fake-runtime \
  --data-dir "$HOME/.local/share/rustkube-demo" \
  --bind-addr 127.0.0.1:17643 --no-metrics
```

When the server prints `next:`, open a second terminal and run the following commands. Keep this kubeconfig scoped to that shell.

```sh
export KUBECONFIG="$HOME/.local/share/rustkube-demo/admin.kubeconfig"
kubectl get --raw=/readyz
kubectl get nodes
kubectl create configmap recovery-check --from-literal=state=before-backup
kubectl get configmap recovery-check -o jsonpath='{.data.state}'
```

Expect `ok`, a Ready node and `before-backup`. The fake runtime simulates pod status. It cannot run application code. Press Ctrl-C in the server terminal and follow [Backup and recovery](../recovery/) to rehearse a restore.

## Run a real node

On a fresh host, install the binary and the standard CNI plugins. On Debian or Ubuntu run

```sh
sudo install -m 0755 target/release/rustkube /usr/local/bin/rustkube
sudo apt-get install -y containernetworking-plugins
sudo rustkube server
```

Use `cni-plugins` on Arch or `containernetworking-plugins` on Fedora. The default real node listens on all interfaces on TCP 6443. Review [network ports](../requirements/#ports) before exposing the host.

Wait for the printed `next:` line. In another shell that can read the generated admin kubeconfig, run that line and confirm the node is Ready before deploying a workload.

```sh
kubectl get pods -A
kubectl create deployment nginx --image=nginx
kubectl rollout status deployment/nginx --timeout=2m
kubectl logs deployment/nginx
kubectl delete deployment nginx
```

The workload needs registry access. If it stalls, inspect [health and events](../operations/#establish-a-baseline) before retrying. The default root data directory is `/var/lib/rustkube`.
