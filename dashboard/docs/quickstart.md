# Quick start

This walks one Linux machine from nothing to a running pod. Multi-node and HA
setups are covered by the architecture RFCs until the operations pages land.

## 1. Install the CNI plugins

```sh
# Debian / Ubuntu
sudo apt-get install -y containernetworking-plugins
# Arch
sudo pacman -S cni-plugins
# Fedora
sudo dnf install -y containernetworking-plugins
```

## 2. Build RustKube

There is no tagged release yet:

```sh
git clone https://github.com/VibeSWE/rustkube.git
cd rustkube
cargo build --release -p rustkube
```

The binary is `target/release/rustkube`.

## 3. Start the server

```sh
sudo target/release/rustkube server
```

The server runs the API, controllers, scheduler, kubelet and runtime on this
machine. It prints a `next:` line once the node is Ready; run that line in
another shell. It typically exports the generated kubeconfig:

```sh
export KUBECONFIG=/var/lib/rustkube/admin.kubeconfig
```

## 4. Check the node

```sh
kubectl get nodes
kubectl get pods -A
```

## 5. Run a workload

```sh
kubectl create deployment nginx --image=nginx
kubectl get pods -w
```

Then try the usual debugging paths:

```sh
kubectl logs deploy/nginx
kubectl exec -it deploy/nginx -- sh
kubectl port-forward deploy/nginx 8080:80
```

## Stopping and restarting

Ctrl-C, `SIGTERM`, a crash or `SIGKILL` detaches the server from the node
runtime: pods keep running and the next `rustkube server` adopts them. An
upgrade is "replace the binary, restart".

`--stop-runtime-on-exit` tears down every pod, mount and cgroup instead
(uninstall).

Under systemd, keep the runtime out of the stop path:

```ini
[Service]
ExecStart=/usr/local/bin/rustkube server
KillMode=process
Delegate=yes
Restart=always
```

## Without root

```sh
rustkube server --fake-runtime
```

This runs the API and controllers with state under `~/.local/share/rustkube`.
Pods never actually run.

## If something goes wrong

Startup problems print a `code`, `cause` and `fix`. Add `--error-format json`
for scripts and agents, or see the flags with:

```sh
rustkube server --help
```

The server checks privileges, ports, the data directory and the runtime before
starting; `--no-preflight` skips those checks. Data lives in
`/var/lib/rustkube` when running as root.
