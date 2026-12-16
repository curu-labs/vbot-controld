// Package sandbox provides inside-sandbox desktop, application, and browser runtime services
// adapted from `bot-lite/machine/internal/desktop/desktop.go`:
// - On-demand Xvnc `:N` + dbus + xfwm4 + Chromium per Bot key
// - Persistent Chromium profile under `/workspace/.bots/<key>/chrome` (survives container rebuilds)
// - Stale `SingletonLock` / `SingletonSocket` / `SingletonCookie` cleanup across hostname resets
// - Viewer reference counting, LRU capacity eviction, and 30-minute idle reaping
package sandbox

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"syscall"
	"time"
)

const (
	firstDisplay = 10
	vncBase      = 5900
	cdpBase      = 9300
	resolution   = "1280x800"
)

var (
	// ErrDesktopPoolFull indicates all desktop slots are occupied by active human viewers.
	ErrDesktopPoolFull = errors.New("桌面数已达上限，且都有人在查看，请先关闭一个桌面")
	safeKeyRe          = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// Desktop represents an isolated Xvnc + window manager + Chromium session for one Bot.
type Desktop struct {
	Key     string
	N       int
	dir     string
	procs   []*exec.Cmd
	browser *exec.Cmd
	viewers int
	lastUse time.Time
}

func (d *Desktop) Display() string { return fmt.Sprintf(":%d", d.N) }
func (d *Desktop) VNCAddr() string { return fmt.Sprintf("127.0.0.1:%d", vncBase+d.N) }
func (d *Desktop) CDPPort() int    { return cdpBase + d.N }
func (d *Desktop) CDPURL() string  { return fmt.Sprintf("http://127.0.0.1:%d", d.CDPPort()) }

// DesktopStatus describes an active Bot desktop for `/v1/desktop/status`.
type DesktopStatus struct {
	Key     string `json:"key"`
	Display string `json:"display"`
	VNCAddr string `json:"vnc_addr"`
	CDPURL  string `json:"cdp_url"`
	Viewers int    `json:"viewers"`
}

// DesktopManager manages per-Bot Xvnc desktops inside a persistent Cloud Machine.
type DesktopManager struct {
	root   string
	max    int
	idle   time.Duration
	stopCh chan struct{}

	mu   sync.Mutex
	desk map[string]*Desktop
}

func NewDesktopManager(root string, max int, idle time.Duration) *DesktopManager {
	if max <= 0 {
		max = 4
	}
	if idle <= 0 {
		idle = 30 * time.Minute
	}
	m := &DesktopManager{
		root:   root,
		max:    max,
		idle:   idle,
		stopCh: make(chan struct{}),
		desk:   make(map[string]*Desktop),
	}
	go m.reaper()
	return m
}

func sanitizeDesktopKey(key string) string {
	cleaned := safeKeyRe.ReplaceAllString(key, "_")
	if cleaned == "" {
		return "default"
	}
	return cleaned
}

func (m *DesktopManager) Display(key string) string {
	key = sanitizeDesktopKey(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.desk[key]; d != nil {
		return d.Display()
	}
	return ""
}

func (m *DesktopManager) Ensure(key string, view bool) (*Desktop, error) {
	key = sanitizeDesktopKey(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.desk[key]
	if d == nil {
		if len(m.desk) >= m.max {
			if err := m.evictLocked(); err != nil {
				return nil, err
			}
		}
		n := m.freeDisplayLocked()
		var err error
		if d, err = startDesktop(key, m.root, n); err != nil {
			return nil, err
		}
		m.desk[key] = d
		slog.Info("desktop started", "bot_key", key, "display", n, "vnc", d.VNCAddr(), "cdp_port", d.CDPPort())
	}
	d.lastUse = time.Now()
	if view {
		d.viewers++
	}
	return d, nil
}

func (m *DesktopManager) Release(key string) {
	key = sanitizeDesktopKey(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.desk[key]; d != nil {
		if d.viewers > 0 {
			d.viewers--
		}
		d.lastUse = time.Now()
	}
}

// Browser ensures both the Xvnc desktop and its Chromium instance are running and returns its CDP base URL.
func (m *DesktopManager) Browser(key string) (string, error) {
	d, err := m.Ensure(key, false)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.browser == nil || d.browser.ProcessState != nil || !procAlive(d.browser) {
		if d.browser, err = startDesktopBrowser(d); err != nil {
			return "", err
		}
	}
	if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", d.CDPPort()), 15*time.Second); err != nil {
		return "", fmt.Errorf("浏览器未就绪: %w", err)
	}
	return d.CDPURL(), nil
}

func (m *DesktopManager) Close() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, d := range m.desk {
		d.stop()
		delete(m.desk, k)
	}
}

func (m *DesktopManager) freeDisplayLocked() int {
	used := map[int]bool{}
	for _, d := range m.desk {
		used[d.N] = true
	}
	n := firstDisplay
	for used[n] {
		n++
	}
	return n
}

func (m *DesktopManager) evictLocked() error {
	var list []*Desktop
	for _, d := range m.desk {
		if d.viewers == 0 {
			list = append(list, d)
		}
	}
	if len(list) == 0 {
		return ErrDesktopPoolFull
	}
	sort.Slice(list, func(i, j int) bool { return list[i].lastUse.Before(list[j].lastUse) })
	victim := list[0]
	slog.Info("evicting idle desktop", "bot_key", victim.Key, "display", victim.N)
	victim.stop()
	delete(m.desk, victim.Key)
	return nil
}

func (m *DesktopManager) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.mu.Lock()
			for k, d := range m.desk {
				if d.viewers == 0 && time.Since(d.lastUse) > m.idle {
					slog.Info("reaping idle desktop", "bot_key", k, "display", d.N)
					d.stop()
					delete(m.desk, k)
				}
			}
			m.mu.Unlock()
		}
	}
}

func spawnProcGroup(env []string, name string, args ...string) (*exec.Cmd, error) {
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), env...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	go func() { _ = c.Wait() }()
	return c, nil
}

func procAlive(c *exec.Cmd) bool {
	return c != nil && c.Process != nil && syscall.Kill(c.Process.Pid, 0) == nil
}

func killProcGroup(c *exec.Cmd) {
	if c != nil && c.Process != nil {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
}

func (d *Desktop) stop() {
	killProcGroup(d.browser)
	for i := len(d.procs) - 1; i >= 0; i-- {
		killProcGroup(d.procs[i])
	}
	_ = os.Remove(fmt.Sprintf("/tmp/.X%d-lock", d.N))
	_ = os.Remove(fmt.Sprintf("/tmp/.X11-unix/X%d", d.N))
}

func (d *Desktop) profile() string {
	return filepath.Join(d.dir, ".bots", d.Key, "chrome")
}

func (d *Desktop) env() []string {
	return []string{
		"DISPLAY=" + d.Display(),
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-desktop-%d", d.N),
		fmt.Sprintf("BOT_CDP_PORT=%d", d.CDPPort()),
		"BOT_CHROME_PROFILE=" + d.profile(),
		"BOT_WORKDIR=" + d.dir,
	}
}

func startDesktop(key, dir string, n int) (*Desktop, error) {
	d := &Desktop{Key: key, N: n, dir: dir, lastUse: time.Now()}
	_ = os.Remove(fmt.Sprintf("/tmp/.X%d-lock", n))
	_ = os.Remove(fmt.Sprintf("/tmp/.X11-unix/X%d", n))
	_ = os.Remove(fmt.Sprintf("/tmp/dbus-desktop-%d", n))

	x, err := spawnProcGroup(
		nil, "Xvnc", d.Display(),
		"-geometry", resolution, "-depth", "24",
		"-rfbport", fmt.Sprint(vncBase+n),
		"-localhost", "yes", "-SecurityTypes", "None", "-AlwaysShared",
	)
	if err != nil {
		return nil, err
	}
	d.procs = append(d.procs, x)
	if err := waitFile(fmt.Sprintf("/tmp/.X11-unix/X%d", n), 10*time.Second); err != nil {
		d.stop()
		return nil, fmt.Errorf("Xvnc 未就绪: %w", err)
	}
	steps := [][]string{
		{"dbus-daemon", "--session", "--nofork", "--nopidfile", fmt.Sprintf("--address=unix:path=/tmp/dbus-desktop-%d", n)},
		{"xfwm4"},
	}
	for i, s := range steps {
		if _, lookErr := exec.LookPath(s[0]); lookErr != nil {
			continue
		}
		c, serr := spawnProcGroup(d.env(), s[0], s[1:]...)
		if serr != nil {
			continue
		}
		d.procs = append(d.procs, c)
		if i == 0 {
			_ = waitFile(fmt.Sprintf("/tmp/dbus-desktop-%d", n), 5*time.Second)
		}
	}
	return d, nil
}

func startDesktopBrowser(d *Desktop) (*exec.Cmd, error) {
	profile := d.profile()
	if err := os.MkdirAll(profile, 0o755); err != nil {
		return nil, err
	}
	// Clean stale Chromium singleton locks left behind after container hostname changes
	for _, f := range []string{"SingletonLock", "SingletonSocket", "SingletonCookie"} {
		_ = os.Remove(filepath.Join(profile, f))
	}
	if _, err := exec.LookPath("bot-browser"); err == nil {
		return spawnProcGroup(d.env(), "bot-browser", "about:blank")
	}
	bin := "chromium"
	if _, err := exec.LookPath(bin); err != nil {
		bin = "chromium-browser"
	}
	return spawnProcGroup(
		d.env(),
		bin,
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--user-data-dir="+profile,
		"--remote-debugging-address=127.0.0.1",
		fmt.Sprintf("--remote-debugging-port=%d", d.CDPPort()),
		"--window-size="+resolution,
		"about:blank",
	)
}

func waitFile(p string, timeout time.Duration) error {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if _, err := os.Stat(p); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("timeout waiting " + p)
}

func waitTCP(addr string, timeout time.Duration) error {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("timeout waiting " + addr)
}
