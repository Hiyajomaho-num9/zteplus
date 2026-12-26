package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

func TestReadinessProbeCmdPOSIXSyntaxAndCompactness(t *testing.T) {
	cases := []struct {
		name   string
		mounts []string
	}{
		{"full_plugin", []string{PluginRoot}},
		{"lite_owdpts", []string{LiteRoot, "/owdptsplugin/bin"}},
		{"generic_no_mounts", nil},
	}
	banned := []string{"| head", "head -", "tail -", "mktemp ", "stat -", "base64", "sha256sum", "grep -qx", "local ", "readlink"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := buildReadinessProbeCmd(tc.mounts)
			if len(cmd) > 600 {
				t.Fatalf("readiness probe command too long (%d bytes > 600): %s", len(cmd), cmd)
			}
			for _, b := range banned {
				if strings.Contains(cmd, b) {
					t.Fatalf("readiness probe uses BusyBox v1.17.2 banned token %q: %s", b, cmd)
				}
			}
			if !strings.Contains(cmd, "ZTEPLUS_READY=") {
				t.Fatalf("readiness probe missing ZTEPLUS_READY sentinel: %s", cmd)
			}
			if runtime.GOOS != "windows" {
				if sh, err := exec.LookPath("sh"); err == nil {
					if out, err := exec.Command(sh, "-n", "-c", cmd).CombinedOutput(); err != nil {
						t.Fatalf("sh -n failed: %v\n%s", err, out)
					}
				}
			}
		})
	}
}

func TestPostRebootReadinessGateWaitsForSubsystemsAndLowRTT(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := syntheticSR6211ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "pw",
		configBlob: stockBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	type beat struct {
		out string
		rtt time.Duration
	}
	beats := []beat{
		{out: "ZTEPLUS_READY=cspd\n", rtt: 100 * time.Millisecond},
		{out: "ZTEPLUS_READY=mount:/status\n", rtt: 100 * time.Millisecond},
		{out: "ZTEPLUS_READY=br0\n", rtt: 100 * time.Millisecond},
		// First ready beat is slow (post-boot JFFS2/CPU load) -> must NOT pass yet.
		{out: "ZTEPLUS_READY=ok\n", rtt: 2400 * time.Millisecond},
		// Two consecutive fast beats -> READY.
		{out: "ZTEPLUS_READY=ok\n", rtt: 120 * time.Millisecond},
		{out: "ZTEPLUS_READY=ok\n", rtt: 80 * time.Millisecond},
	}

	var (
		clockMu    sync.Mutex
		now        = time.Date(2026, 12, 26, 23, 0, 0, 0, time.UTC)
		probeCount atomic.Int32
		dialCount  atomic.Int32
		events     []Event
	)
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			dialCount.Add(1)
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				if !strings.Contains(cmd, "ZTEPLUS_READY=") {
					return "", "", 0, nil
				}
				idx := int(probeCount.Add(1)) - 1
				if idx >= len(beats) {
					return "ZTEPLUS_READY=ok\n", "", 0, nil
				}
				clockMu.Lock()
				now = now.Add(beats[idx].rtt)
				clockMu.Unlock()
				return beats[idx].out, "", 0, nil
			}
			return tr, nil
		},
	}

	req := Request{Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "sr6211"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	tr, telBoot, rebooted, _, err := openWriteTransportDetailed(context.Background(), req, deps, backup, func(ev Event) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("openWriteTransportDetailed: %v", err)
	}
	defer func() { _ = tr.Close() }()

	if !telBoot || !rebooted {
		t.Fatalf("got telBoot=%v rebooted=%v, want true/true", telBoot, rebooted)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount = %d, want 1 (readiness heartbeats reuse open session without redial thrashing)", got)
	}
	if got := probeCount.Load(); got != int32(len(beats)) {
		t.Fatalf("probeCount = %d, want %d", got, len(beats))
	}
	sawCSPD, sawSlow := false, false
	for _, ev := range events {
		if strings.Contains(ev.Detail, "cspd") {
			sawCSPD = true
		}
		if strings.Contains(ev.Title, "开机负载回落") {
			sawSlow = true
		}
	}
	if !sawCSPD || !sawSlow {
		t.Fatalf("expected cspd & slow-RTT progress events, got %+v", events)
	}
}

func TestPostRebootReadinessGateAcceptsConsistentSlowDevice(t *testing.T) {
	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 26, 23, 0, 0, 0, time.UTC)
		probes  atomic.Int32
	)
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		probes.Add(1)
		clockMu.Lock()
		now = now.Add(1800 * time.Millisecond) // consistently > 1.5s, still healthy
		clockMu.Unlock()
		return "ZTEPLUS_READY=ok\n", "", 0, nil
	}
	deps := Deps{
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	err := verifyTelnetReadyHeartbeat(context.Background(), tr, []string{PluginRoot}, postRebootReadinessFastBeats, deps, nil)
	if err != nil {
		t.Fatalf("slow but healthy device should pass after %d beats, got: %v", postRebootReadinessSlowBeats, err)
	}
	if got := probes.Load(); got != postRebootReadinessSlowBeats {
		t.Fatalf("probes = %d, want %d", got, postRebootReadinessSlowBeats)
	}
}

type timeoutOnUploadTransport struct {
	*fakeShell
	failOnce atomic.Bool
	closed   atomic.Bool
}

func (u *timeoutOnUploadTransport) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	if strings.HasSuffix(remotePath, "/dropbear") && u.failOnce.CompareAndSwap(true, false) {
		return fmt.Errorf("%w after 15s", telnet.ErrTimeout)
	}
	return u.fakeShell.UploadBytes(ctx, remotePath, data, perm)
}

func (u *timeoutOnUploadTransport) Close() error {
	u.closed.Store(true)
	return nil
}

func TestSetupSSHFullRecoversFromTelnetUploadTimeout(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.sshOpen = false
	env.telnetOK = true
	env.shell.telnetCfg["TS_Enable"] = "1"
	env.shell.telnetCfg["Lan_Enable"] = "1"
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == TelnetPort
	}

	var telnetDials atomic.Int32
	firstTr := &timeoutOnUploadTransport{fakeShell: env.shell}
	firstTr.failOnce.Store(true)

	env.deps.OpenTelnet = func(_ context.Context, req Request) (Transport, error) {
		if req.TelnetPassword == "" {
			return nil, errors.New("missing telnet password")
		}
		if telnetDials.Add(1) == 1 {
			return firstTr, nil
		}
		return env.shell, nil
	}
	env.deps.OpenSSH = func(_ context.Context, _ Request) (Transport, error) {
		if env.shell.wroteCommand(SSH32Dir + "/start.sh") {
			return env.shell, nil
		}
		return nil, errors.New("ssh not started yet")
	}

	req := env.req()
	req.TelnetPassword = "known-open-telnet-pw"
	res, err := SetupSSH(context.Background(), req, env.deps, SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH should recover from mid-upload Telnet timeout: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after upload timeout recovery")
	}
	if got := telnetDials.Load(); got != 2 {
		t.Fatalf("telnetDials = %d, want 2", got)
	}
	if !firstTr.closed.Load() {
		t.Fatal("timed-out first Telnet transport was not closed before reconnect")
	}
	if env.web.rebootWaited != 0 {
		t.Fatalf("recovery must not reboot router, WaitForReboot = %d", env.web.rebootWaited)
	}
}

type timeoutOnVersionLiteShell struct {
	*liteFakeShell
	failOnce atomic.Bool
	closed   atomic.Bool
}

func (s *timeoutOnVersionLiteShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, LiteHookDir+"/bin/.version") && s.failOnce.CompareAndSwap(true, false) {
		return "", "", 1, fmt.Errorf("%w after 15s", telnet.ErrTimeout)
	}
	return s.liteFakeShell.Run(ctx, cmd)
}

func (s *timeoutOnVersionLiteShell) Close() error {
	s.closed.Store(true)
	return nil
}

func TestSetupSSHLiteRecoversFromTelnetTimeoutAndInlinesSmallFiles(t *testing.T) {
	origHook := liteEphemeralServerHook
	var httpServedSizes []int
	var hookMu sync.Mutex
	baseHook := makeLoopbackHTTPPullHook(t)
	liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
		hookMu.Lock()
		httpServedSizes = append(httpServedSizes, len(data))
		hookMu.Unlock()
		return baseHook(host, data)
	}
	defer func() { liteEphemeralServerHook = origHook }()

	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700)
	firstTr := &timeoutOnVersionLiteShell{liteFakeShell: sh}
	firstTr.failOnce.Store(true)

	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	var telnetDials atomic.Int32
	sshReady := false
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(_ context.Context, req Request) (Transport, error) {
			if req.TelnetPassword == "" {
				return nil, errors.New("missing telnet password")
			}
			if telnetDials.Add(1) == 1 {
				return firstTr, nil
			}
			return sh, nil
		},
		OpenSSH: func(context.Context, Request) (Transport, error) {
			if !sshReady && len(sh.files[LiteHookDir+"/stop.sh"]) == 0 {
				return nil, errors.New("ssh not running yet")
			}
			sshReady = true
			return sh, nil
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			if port == TelnetPort {
				return web.rebootWaited > 0
			}
			return sshReady
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "sr6211",
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(sr6211) should recover from .version Telnet timeout on first install: %v", err)
	}
	if !res.Verified || !res.TelnetClosed {
		t.Fatalf("SetupSSH(sr6211) = %+v, want Verified=true TelnetClosed=true", res)
	}
	if got := telnetDials.Load(); got != 2 {
		t.Fatalf("telnetDials = %d, want 2 (initial post-reboot + 1 reconnect)", got)
	}
	if !firstTr.closed.Load() {
		t.Fatal("timed-out first Lite Telnet transport was not closed before reconnect")
	}
	if string(sh.files[LiteHookDir+"/bin/.version"]) != liteHookVersionContent {
		t.Fatalf(".version content = %q, want %q", string(sh.files[LiteHookDir+"/bin/.version"]), liteHookVersionContent)
	}
	// Small files (<= 2 KiB, including 7-byte .version) must NOT spawn reverse HTTP servers.
	hookMu.Lock()
	sizes := append([]int(nil), httpServedSizes...)
	hookMu.Unlock()
	if len(sizes) == 0 {
		t.Fatal("expected large dropbear-arm64.xz to use HTTP pull fast path")
	}
	for _, sz := range sizes {
		if sz < liteHTTPPullMinBytes {
			t.Fatalf("small payload (%d bytes < %d) unexpectedly triggered reverse HTTP curl", sz, liteHTTPPullMinBytes)
		}
	}
}

func TestUploadFileLiteCurlTimeoutAbortsWithoutDesyncCommands(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	var seen []string
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		seen = append(seen, cmd)
		if strings.HasPrefix(cmd, "curl -sS ") {
			return "", "", 1, fmt.Errorf("%w after 15s", telnet.ErrTimeout)
		}
		return "", "", 0, nil
	}

	payload := bytes.Repeat([]byte("A"), liteHTTPPullMinBytes+256)
	err := uploadFileLite(context.Background(), tr, "127.0.0.1", "/tmp/large.bin", payload, 0o644)
	if !errors.Is(err, telnet.ErrTimeout) {
		t.Fatalf("uploadFileLite error = %v, want telnet.ErrTimeout", err)
	}
	for _, cmd := range seen {
		if strings.HasPrefix(cmd, "rm -f ") || strings.HasPrefix(cmd, ": > ") || strings.HasPrefix(cmd, "printf '") {
			t.Fatalf("uploadFileLite kept issuing follow-up command %q after curl Telnet timeout", cmd)
		}
	}
}

func TestReadinessMountsForProfileCoversFullAndLite(t *testing.T) {
	sr1010, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("missing sr1010")
	}
	if got := readinessMountsForProfile(sr1010, true); len(got) != 1 || got[0] != PluginRoot {
		t.Fatalf("sr1010 mounts = %v, want [/Plugin]", got)
	}
	sr6211, ok := ztecfg.ProfileByID("sr6211")
	if !ok {
		t.Fatal("missing sr6211")
	}
	if got := readinessMountsForProfile(sr6211, true); len(got) != 2 || got[0] != LiteRoot || got[1] != "/owdptsplugin/bin" {
		t.Fatalf("sr6211 mounts = %v, want [/status /owdptsplugin/bin]", got)
	}
	if got := readinessMountsForProfile(sr6211, false); len(got) != 0 {
		t.Fatalf("unknown profile mounts = %v, want nil", got)
	}
}
