package model

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	ErrSandboxNotFound      = errors.New("cloud sandbox vm not found")
	ErrSandboxQuotaExceeded = errors.New("per-user cloud sandbox vm quota exceeded")
	ErrRuntimeAbsent        = errors.New("sandbox runtime absent")
)

type SandboxStatus string

const (
	StatusProvisioning SandboxStatus = "provisioning"
	StatusReady        SandboxStatus = "ready"
	StatusStopped      SandboxStatus = "stopped"
	StatusTerminated   SandboxStatus = "terminated"
)

type ProvisionRequest struct {
	RepoURL    string `json:"repo_url,omitempty"`
	GitBranch  string `json:"git_branch,omitempty"`
	ForceNew   bool   `json:"force_new,omitempty"`
	Persistent bool   `json:"persistent,omitempty"`
}

type SandboxSpec struct {
	SandboxID         string `json:"sandbox_id"`
	OrgID             string `json:"org_id"`
	OwnerUserID       string `json:"owner_user_id"`
	Username          string `json:"username,omitempty"`
	Persistent        bool   `json:"persistent"`
	RepoURL           string `json:"repo_url,omitempty"`
	GitBranch         string `json:"git_branch,omitempty"`
	Image             string `json:"image,omitempty"`
	ControlPlaneWSURL string `json:"control_plane_ws_url,omitempty"`
	DeviceToken       string `json:"device_token,omitempty"`
	CPULimit          string `json:"cpu_limit,omitempty"`
	MemoryLimit       string `json:"memory_limit,omitempty"`
}

type SandboxInstance struct {
	SandboxID    string        `json:"sandbox_id"`
	OrgID        string        `json:"org_id"`
	OwnerUserID  string        `json:"owner_user_id"`
	Username     string        `json:"username,omitempty"`
	Driver       string        `json:"driver"`
	Image        string        `json:"image,omitempty"`
	Status       SandboxStatus `json:"status"`
	Persistent   bool          `json:"persistent"`
	RepoURL      string        `json:"repo_url,omitempty"`
	GitBranch    string        `json:"git_branch,omitempty"`
	WorkspaceDir string        `json:"workspace_dir"`
	TokenID      string        `json:"-"`
	CreatedAtMs  int64         `json:"created_at_ms"`
	LastActiveMs int64         `json:"last_active_ms"`
	ExpiresAtMs  int64         `json:"expires_at_ms"`
}

// Driver abstracts cloud compute backends (Kubernetes Pods via `client-go` or remote Docker daemons via TCP IP:Port).
type Driver interface {
	Name() string
	CreateSandbox(ctx context.Context, spec SandboxSpec) (workspaceDir string, err error)
	DestroySandbox(ctx context.Context, sandboxID string) error
}

// HibernatableDriver is optionally implemented by Drivers that support stopping compute while
// keeping `/workspace` storage intact (`StopSandbox`) and waking it back up (`StartSandbox`).
type HibernatableDriver interface {
	StopSandbox(ctx context.Context, sandboxID string) error
	StartSandbox(ctx context.Context, spec SandboxSpec) (workspaceDir string, err error)
}

// RuntimeState describes the underlying compute state reported by a backend Driver (`k8s` or `docker`).
type RuntimeState string

const (
	RuntimeStateAbsent   RuntimeState = "absent"
	RuntimeStateStopped  RuntimeState = "stopped"
	RuntimeStateStarting RuntimeState = "starting"
	RuntimeStateRunning  RuntimeState = "running"
	RuntimeStateError    RuntimeState = "error"
)

// RuntimeStatus is returned by `StatusProvider` / `provisionerd` status queries.
type RuntimeStatus struct {
	SandboxID    string       `json:"sandbox_id"`
	State        RuntimeState `json:"state"`
	WorkspaceDir string       `json:"workspace_dir,omitempty"`
	Node         string       `json:"node,omitempty"`
	Error        string       `json:"error,omitempty"`
}

// StatusProvider is optionally implemented by Drivers that support querying live backend compute state.
type StatusProvider interface {
	StatusSandbox(ctx context.Context, sandboxID string) (RuntimeStatus, error)
}

// ReadinessChecker is optionally implemented by Drivers to report backend connectivity/initialization readiness.
type ReadinessChecker interface {
	CheckReady(ctx context.Context) error
}

// StoragePreservingDestroyer is optionally implemented by Drivers that distinguish between
// destroying compute while keeping persistent `/workspace` storage (`purgeStorage=false`) vs.
// purging both compute and underlying storage (`purgeStorage=true`).
type StoragePreservingDestroyer interface {
	DestroySandboxWithOptions(ctx context.Context, sandboxID string, purgeStorage bool) error
}

// MetadataStore persists Cloud Sandbox VM ownership and lifecycle state across pods and restarts.
type MetadataStore interface {
	SaveSandbox(ctx context.Context, inst SandboxInstance) error
	GetSandbox(ctx context.Context, sandboxID string) (SandboxInstance, bool, error)
	ListSandboxesForUser(ctx context.Context, orgID, userID string) ([]SandboxInstance, error)
	ListSandboxesForOrg(ctx context.Context, orgID string) ([]SandboxInstance, error)
	TouchSandbox(ctx context.Context, sandboxID string, lastActiveMs, expiresAtMs int64) error
	DeleteSandbox(ctx context.Context, sandboxID string) error
	TakeExpiredSandboxes(ctx context.Context, nowMs int64) ([]string, error)
	ListExpiredPersistentSandboxes(ctx context.Context, nowMs int64) ([]SandboxInstance, error)
	ListOutdatedPersistentSandboxes(ctx context.Context, desiredImage string) ([]SandboxInstance, error)
}

// DistributedLocker coordinates sandbox lifecycle transitions (create, wake, hibernate, reap)
// across multiple Control Plane pods sharing a SQL database.
type DistributedLocker interface {
	TryAcquireLock(ctx context.Context, key, leaseID string, nowMs, ttlMs int64) (bool, error)
	ReleaseLock(ctx context.Context, key, leaseID string) error
}

const (
	SandboxIDPrefix = "vbot-sandbox-"
)

// IsCloudSandboxID reports whether `id` identifies a VBot-managed cloud sandbox (`vbot-sandbox-*`).
func IsCloudSandboxID(id string) bool {
	return strings.HasPrefix(id, SandboxIDPrefix)
}

var validSandboxIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$`)

// ValidateSandboxID checks that a sandbox identifier is safe for K8s object names, Docker container/volume names, and URL paths.
func ValidateSandboxID(id string) error {
	if !validSandboxIDRe.MatchString(id) {
		return fmt.Errorf("invalid sandbox_id %q", id)
	}
	return nil
}

// ValidateGitCloneInputs rejects option injection (`--upload-pack=...`), unsafe git protocols
// (`ext::`, `file://`), and malformed ref names before constructing init containers or subprocesses.
func ValidateGitCloneInputs(repoURL, gitBranch string) error {
	if repoURL != "" {
		if strings.HasPrefix(repoURL, "-") || strings.ContainsAny(repoURL, " \t\r\n\x00") {
			return fmt.Errorf("invalid repo_url: leading dash or whitespace is forbidden")
		}
		lower := strings.ToLower(repoURL)
		allowedScheme := strings.HasPrefix(lower, "https://") ||
			strings.HasPrefix(lower, "http://") ||
			strings.HasPrefix(lower, "ssh://") ||
			(strings.HasPrefix(lower, "git@") && strings.Contains(repoURL, ":") && !strings.Contains(lower, "::"))
		if !allowedScheme {
			return fmt.Errorf("unsupported repo_url scheme (only https://, http://, ssh://, or git@host:path are permitted)")
		}
	}
	if gitBranch != "" {
		if strings.HasPrefix(gitBranch, "-") ||
			strings.Contains(gitBranch, "..") ||
			strings.ContainsAny(gitBranch, " \t\r\n\x00~^:\\?*[]@{") ||
			strings.HasSuffix(gitBranch, ".lock") ||
			strings.HasSuffix(gitBranch, "/") {
			return fmt.Errorf("invalid git_branch %q", gitBranch)
		}
	}
	return nil
}

// DestroyWithStoragePolicy invokes `StoragePreservingDestroyer` when supported, falling back to `Driver.DestroySandbox`.
func DestroyWithStoragePolicy(ctx context.Context, drv Driver, sandboxID string, purgeStorage bool) error {
	if spd, ok := drv.(StoragePreservingDestroyer); ok {
		return spd.DestroySandboxWithOptions(ctx, sandboxID, purgeStorage)
	}
	return drv.DestroySandbox(ctx, sandboxID)
}
