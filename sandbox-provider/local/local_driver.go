package local

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
)

// Driver spawns isolated `vbot-runner --mode vm` child processes in per-sandbox
// workspace directories — enabling full single-node dev/testing of Cloud VM auto-provisioning
// without requiring a Kubernetes cluster.
type Driver struct {
	runnerBinary string
	baseRootDir  string

	mu    sync.Mutex
	procs map[string]*localSandboxProc
}

type localSandboxProc struct {
	cmd          *exec.Cmd
	workspaceDir string
}

func NewDriver(runnerBinary, baseRootDir string) *Driver {
	if baseRootDir == "" {
		baseRootDir = filepath.Join(os.TempDir(), "vcoder-cloud-sandboxes")
	}
	return &Driver{
		runnerBinary: runnerBinary,
		baseRootDir:  baseRootDir,
		procs:        make(map[string]*localSandboxProc),
	}
}

func (d *Driver) Name() string {
	return "local-vm-process"
}

func (d *Driver) CreateSandbox(ctx context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	wsDir := filepath.Join(d.baseRootDir, spec.SandboxID)
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return "", err
	}

	if spec.RepoURL != "" {
		if _, gitErr := os.Stat(filepath.Join(wsDir, ".git")); os.IsNotExist(gitErr) {
			args := []string{"clone", "--depth", "1"}
			if spec.GitBranch != "" {
				args = append(args, "--branch", spec.GitBranch)
			}
			args = append(args, spec.RepoURL, wsDir)
			cloneCmd := exec.CommandContext(ctx, "git", args...)
			if out, err := cloneCmd.CombinedOutput(); err != nil {
				_ = os.RemoveAll(wsDir)
				return "", fmt.Errorf("git clone failed: %w (%s)", err, string(out))
			}
		}
	}

	return d.spawnRunner(spec, wsDir, !spec.Persistent)
}

func (d *Driver) StartSandbox(_ context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	wsDir := filepath.Join(d.baseRootDir, spec.SandboxID)
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return "", err
	}
	return d.spawnRunner(spec, wsDir, false)
}

func (d *Driver) StopSandbox(ctx context.Context, sandboxID string) error {
	_ = ctx
	d.StopProcess(sandboxID)
	// StopSandbox stops compute ONLY; persistent `workspaceDir` on disk is preserved.
	return nil
}

func (d *Driver) spawnRunner(spec sandboxprovider.SandboxSpec, wsDir string, removeDirOnErr bool) (string, error) {
	d.mu.Lock()
	if prev, ok := d.procs[spec.SandboxID]; ok && prev.cmd != nil && prev.cmd.Process != nil {
		_ = prev.cmd.Process.Kill()
		_, _ = prev.cmd.Process.Wait()
	}
	d.mu.Unlock()

	if d.runnerBinary == "" {
		// Workspace-only dry driver mode when binary is omitted in unit tests
		d.mu.Lock()
		d.procs[spec.SandboxID] = &localSandboxProc{workspaceDir: wsDir}
		d.mu.Unlock()
		return wsDir, nil
	}

	args := []string{
		"--connect", spec.ControlPlaneWSURL,
		"--runner-id", spec.SandboxID,
		"--workspace", wsDir,
		"--mode", "vm",
	}
	if spec.DeviceToken != "" {
		args = append(args, "--token", spec.DeviceToken)
	}

	cmd := exec.Command(d.runnerBinary, args...)
	if err := cmd.Start(); err != nil {
		if removeDirOnErr {
			_ = os.RemoveAll(wsDir)
		}
		return "", fmt.Errorf("spawn vbot-runner: %w", err)
	}

	d.mu.Lock()
	d.procs[spec.SandboxID] = &localSandboxProc{
		cmd:          cmd,
		workspaceDir: wsDir,
	}
	d.mu.Unlock()
	return wsDir, nil
}

func (d *Driver) StopProcess(sandboxID string) {
	d.mu.Lock()
	entry, ok := d.procs[sandboxID]
	if ok && entry != nil && entry.cmd != nil && entry.cmd.Process != nil {
		proc := entry.cmd
		entry.cmd = nil
		d.mu.Unlock()
		_ = proc.Process.Kill()
		_, _ = proc.Process.Wait()
		return
	}
	d.mu.Unlock()
}

// Close terminates all child `vbot-runner` processes spawned by this driver while preserving `/workspace` directories.
func (d *Driver) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	var cmds []*exec.Cmd
	for _, entry := range d.procs {
		if entry != nil && entry.cmd != nil && entry.cmd.Process != nil {
			cmds = append(cmds, entry.cmd)
			entry.cmd = nil
		}
	}
	d.mu.Unlock()
	for _, proc := range cmds {
		_ = proc.Process.Kill()
		_, _ = proc.Process.Wait()
	}
}

func (d *Driver) DestroySandbox(_ context.Context, sandboxID string) error {
	d.mu.Lock()
	entry, ok := d.procs[sandboxID]
	delete(d.procs, sandboxID)
	d.mu.Unlock()
	if !ok {
		return nil
	}
	if entry.cmd != nil && entry.cmd.Process != nil {
		_ = entry.cmd.Process.Kill()
		_, _ = entry.cmd.Process.Wait()
	}
	if entry.workspaceDir != "" {
		_ = os.RemoveAll(entry.workspaceDir)
	}
	return nil
}
