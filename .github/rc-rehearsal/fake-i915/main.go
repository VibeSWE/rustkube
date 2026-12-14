// rk-fake-i915: a synthetic Intel-GPU-style device plugin for the rollback rehearsal (never a real GPU).
// It serves gpu.intel.com/i915 with two devices over the kubelet device-plugin API v1beta1 and hands each
// allocated container /dev/null as /dev/dri/renderD12N plus RK_FAKE_I915=<ids>. Registration is gated by
// a file so the rehearsal can prove that a GPU-limited workload waits for the plugin to come back:
//
//	rk-fake-i915 <plugin-dir> <gate-file> <log-file>
//
// While the gate file is absent the plugin never registers. Whenever kubelet.sock is (re)created (a kubelet
// restart, or another kubelet taking over the directory) or our own socket disappears, it registers again.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pluginapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

const resource = "gpu.intel.com/i915"

var devices = []string{"card0", "card1"}

var logFile *os.File

func logf(format string, a ...any) {
	line := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, a...))
	os.Stdout.WriteString(line)
	if logFile != nil {
		logFile.WriteString(line)
		logFile.Sync()
	}
}

type plugin struct {
	pluginapi.UnimplementedDevicePluginServer
}

func (plugin) GetDevicePluginOptions(context.Context, *pluginapi.Empty) (*pluginapi.DevicePluginOptions, error) {
	return &pluginapi.DevicePluginOptions{}, nil
}

func (plugin) ListAndWatch(_ *pluginapi.Empty, s pluginapi.DevicePlugin_ListAndWatchServer) error {
	var list []*pluginapi.Device
	for _, id := range devices {
		list = append(list, &pluginapi.Device{ID: id, Health: pluginapi.Healthy})
	}
	if err := s.Send(&pluginapi.ListAndWatchResponse{Devices: list}); err != nil {
		return err
	}
	logf("LISTANDWATCH sent %d devices", len(list))
	<-s.Context().Done()
	return nil
}

func (plugin) Allocate(_ context.Context, r *pluginapi.AllocateRequest) (*pluginapi.AllocateResponse, error) {
	resp := &pluginapi.AllocateResponse{}
	for _, c := range r.ContainerRequests {
		var specs []*pluginapi.DeviceSpec
		for _, id := range c.DevicesIds {
			n := strings.TrimPrefix(id, "card")
			specs = append(specs, &pluginapi.DeviceSpec{HostPath: "/dev/null", ContainerPath: "/dev/dri/renderD12" + n, Permissions: "rw"})
		}
		ids := strings.Join(c.DevicesIds, ",")
		logf("ALLOCATE %s", ids)
		resp.ContainerResponses = append(resp.ContainerResponses, &pluginapi.ContainerAllocateResponse{
			Envs: map[string]string{"RK_FAKE_I915": ids}, Devices: specs})
	}
	return resp, nil
}

func (plugin) GetPreferredAllocation(context.Context, *pluginapi.PreferredAllocationRequest) (*pluginapi.PreferredAllocationResponse, error) {
	return &pluginapi.PreferredAllocationResponse{}, nil
}

func (plugin) PreStartContainer(context.Context, *pluginapi.PreStartContainerRequest) (*pluginapi.PreStartContainerResponse, error) {
	return &pluginapi.PreStartContainerResponse{}, nil
}

func inode(path string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat(path, &st) != nil {
		return 0
	}
	return st.Ino
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: rk-fake-i915 <plugin-dir> <gate-file> <log-file>")
		os.Exit(2)
	}
	dir, gate := os.Args[1], os.Args[2]
	var err error
	if logFile, err = os.OpenFile(os.Args[3], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	kubelet := filepath.Join(dir, "kubelet.sock")
	endpoint := "rk-fake-i915.sock"
	sock := filepath.Join(dir, endpoint)
	logf("START pid=%d dir=%s", os.Getpid(), dir)
	var srv *grpc.Server
	var registeredKubelet uint64
	gateLogged, sockLogged := false, false
	for ; ; time.Sleep(time.Second) {
		k := inode(kubelet)
		if srv != nil && (k != registeredKubelet || !exists(sock)) {
			logf("RESET kubelet.sock inode %d -> %d, own socket present=%v", registeredKubelet, k, exists(sock))
			srv.Stop()
			srv, registeredKubelet = nil, 0
		}
		if srv != nil {
			continue
		}
		if !exists(gate) {
			if !gateLogged {
				logf("GATED waiting for %s before registering", gate)
				gateLogged = true
			}
			continue
		}
		gateLogged = false
		if k == 0 {
			if !sockLogged {
				logf("WAITING for %s", kubelet)
				sockLogged = true
			}
			continue
		}
		sockLogged = false
		os.Remove(sock)
		lis, err := net.Listen("unix", sock)
		if err != nil {
			logf("LISTEN error %v", err)
			continue
		}
		s := grpc.NewServer()
		pluginapi.RegisterDevicePluginServer(s, plugin{})
		go s.Serve(lis)
		conn, err := grpc.NewClient("unix://"+kubelet, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, err = pluginapi.NewRegistrationClient(conn).Register(ctx, &pluginapi.RegisterRequest{
				Version: pluginapi.Version, Endpoint: endpoint, ResourceName: resource, Options: &pluginapi.DevicePluginOptions{}})
			cancel()
			conn.Close()
		}
		if err != nil {
			logf("REGISTER error %v", err)
			s.Stop()
			continue
		}
		srv, registeredKubelet = s, k
		logf("REGISTERED %s with kubelet.sock inode %d", resource, k)
	}
}
