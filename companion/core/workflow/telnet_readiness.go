package workflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

const (
	postRebootReadinessFastBeats   = 2
	postRebootReadinessSlowBeats   = 4
	postRebootReadinessMaxFastRTT  = 1500 * time.Millisecond
	postRebootReadinessProbeBudget = 5 * time.Second
	postRebootReadinessPollDelay   = 500 * time.Millisecond
	postRebootReadinessMaxProbes   = 60
	resilientTelnetMaxReconnects   = 4
	resilientFileMaxRetries        = 2
)

type timeoutRunner interface {
	RunWithTimeout(ctx context.Context, command string, timeout time.Duration) (stdout, stderr string, code int, err error)
}

type transportUnwrapper interface {
	unwrapTransport() Transport
}

type telnetReconnector interface {
	reconnectForRetry(ctx context.Context, label string, cause error) error
}

// mutableTransport allows transferring lock release ownership (e.g. from Telnet
// to verified SSH) while preserving transport unwrapping for resilient helpers.
type mutableTransport struct {
	Transport
}

func (m *mutableTransport) unwrapTransport() Transport {
	if m == nil {
		return nil
	}
	return m.Transport
}

func runWithOptionalTimeout(ctx context.Context, tr Transport, cmd string, timeout time.Duration) (string, string, int, error) {
	if timeout > 0 {
		if r, ok := tr.(timeoutRunner); ok {
			return r.RunWithTimeout(ctx, cmd, timeout)
		}
	}
	return tr.Run(ctx, cmd)
}

func isTelnetTransport(tr Transport) bool {
	for tr != nil {
		if _, ok := tr.(*telnet.Client); ok {
			return true
		}
		u, ok := tr.(transportUnwrapper)
		if !ok {
			return false
		}
		next := u.unwrapTransport()
		if next == tr {
			return false
		}
		tr = next
	}
	return false
}

func findTelnetReconnector(tr Transport) telnetReconnector {
	for tr != nil {
		if rc, ok := tr.(telnetReconnector); ok {
			return rc
		}
		u, ok := tr.(transportUnwrapper)
		if !ok {
			return nil
		}
		next := u.unwrapTransport()
		if next == tr {
			return nil
		}
		tr = next
	}
	return nil
}

func isRecoverableTelnetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, telnet.ErrTimeout) || errors.Is(err, telnet.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, needle := range []string{
		"telnet: command timed out",
		"telnet: connection closed",
		"telnet: write failed",
		"connection reset",
		"connection abort",
		"broken pipe",
		"use of closed network connection",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func readinessMountsForProfile(profile ztecfg.DeviceProfile, knownProfile bool) []string {
	if !knownProfile {
		return nil
	}
	if profile.SupportsLitePlatform() {
		if profile.EffectiveAutostartMode() == "owdpts" {
			return []string{LiteRoot, "/owdptsplugin/bin"}
		}
		return []string{LiteRoot}
	}
	if profile.SupportsPluginPlatform() {
		return []string{PluginRoot}
	}
	return nil
}

// buildReadinessProbeCmd builds a compact, read-only BusyBox v1.17.2-safe POSIX
// command that verifies cspd/DB responsiveness, target rw mountpoints, and br0
// IPv4 availability without writing to flash.
func buildReadinessProbeCmd(mounts []string) string {
	var b strings.Builder
	b.WriteString(`r=ok; if command -v sendcmd >/dev/null 2>&1; then (sendcmd 1 DB p DevInfo|grep '<Tbl')>/dev/null 2>&1||r=cspd; fi; `)
	if len(mounts) > 0 {
		quoted := make([]string, 0, len(mounts))
		for _, m := range mounts {
			if strings.TrimSpace(m) != "" {
				quoted = append(quoted, shellQuote(m))
			}
		}
		if len(quoted) > 0 {
			b.WriteString(`if [ "$r" = ok ] && [ -r /proc/mounts ]; then for m in `)
			b.WriteString(strings.Join(quoted, " "))
			b.WriteString(`; do awk -v m="$m" '$2==m&&($4=="rw"||$4~/^rw,/){ok=1}END{exit !ok}' /proc/mounts||{ r="mount:$m";break; }; done; fi; `)
		}
	}
	b.WriteString(`if [ "$r" = ok ] && [ -d /sys/class/net/br0 ]; then (ifconfig br0;ip -4 addr show br0) 2>/dev/null|awk '$1=="inet"{sub(/^addr:/,"",$2);sub(/\/.*/,"",$2);if($2~/^[0-9.]+$/&&$2!="0.0.0.0"){ok=1;exit}}END{exit !ok}'||r=br0; fi; echo "ZTEPLUS_READY=$r"`)
	return b.String()
}

func parseReadinessProbeOutput(out string, code int) (ready bool, reason string) {
	if code != 0 {
		return false, fmt.Sprintf("rc=%d", code)
	}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if val, ok := strings.CutPrefix(line, "ZTEPLUS_READY="); ok {
			val = strings.TrimSpace(val)
			if val == "ok" {
				return true, ""
			}
			if val == "" {
				return false, "empty"
			}
			return false, val
		}
	}
	// Minimal offline fake transports return empty stdout with rc=0 for unknown commands.
	if strings.TrimSpace(out) == "" {
		return true, ""
	}
	return false, "unexpected"
}

func describeReadinessReason(reason string) string {
	switch {
	case reason == "cspd":
		return "原厂配置服务（cspd）仍在初始化"
	case strings.HasPrefix(reason, "mount:"):
		return fmt.Sprintf("分区 %s 尚未挂载可写", strings.TrimPrefix(reason, "mount:"))
	case reason == "br0":
		return "局域网网桥 br0 尚未就绪"
	default:
		return "路由器子系统尚未就绪（" + reason + "）"
	}
}

func measureReadinessProbe(ctx context.Context, tr Transport, cmd string, deps Deps) (bool, string, time.Duration, error) {
	var start time.Time
	if deps.Now != nil {
		start = deps.Now()
	} else {
		start = time.Now()
	}
	out, _, code, err := runWithOptionalTimeout(ctx, tr, cmd, postRebootReadinessProbeBudget)
	var rtt time.Duration
	if deps.Now != nil {
		rtt = deps.Now().Sub(start)
	} else {
		rtt = time.Since(start)
	}
	if err != nil {
		return false, "", rtt, err
	}
	ready, reason := parseReadinessProbeOutput(out, code)
	return ready, reason, rtt, nil
}

// verifyTelnetReadyHeartbeat performs state- and latency-driven readiness
// heartbeats on an open Telnet session (zero blind sleep). When fastBeats > 1
// (post-reboot), it waits until subsystems (cspd, rw mounts, br0) are ready
// and respond with low latency across consecutive beats, falling back to
// slowBeats consecutive healthy beats on naturally slow devices.
func verifyTelnetReadyHeartbeat(
	ctx context.Context,
	tr Transport,
	mounts []string,
	fastBeats int,
	deps Deps,
	emit ProgressFunc,
) error {
	if fastBeats <= 0 {
		fastBeats = 1
	}
	slowBeats := postRebootReadinessSlowBeats
	if fastBeats == 1 {
		slowBeats = 1
	}
	cmd := buildReadinessProbeCmd(mounts)
	fastConsecutive := 0
	healthyConsecutive := 0
	lastReason := ""

	for probe := 0; probe < postRebootReadinessMaxProbes; probe++ {
		ready, reason, rtt, err := measureReadinessProbe(ctx, tr, cmd, deps)
		if err != nil {
			return err
		}
		if !ready {
			fastConsecutive = 0
			healthyConsecutive = 0
			lastReason = reason
			if probe == 0 || (probe+1)%3 == 0 {
				Emit(emit, StepTelnet, TotalSteps, "等待路由器子系统就绪",
					fmt.Sprintf("%s（心跳探针第 %d 次）", describeReadinessReason(reason), probe+1),
					LevelInfo, 30)
			}
		} else {
			healthyConsecutive++
			if rtt < postRebootReadinessMaxFastRTT {
				fastConsecutive++
			} else {
				fastConsecutive = 0
				lastReason = fmt.Sprintf("rtt=%s", rtt.Round(100*time.Millisecond))
				if probe == 0 || (probe+1)%2 == 0 {
					Emit(emit, StepTelnet, TotalSteps, "等待路由器开机负载回落",
						fmt.Sprintf("探针响应较慢（%s），等待闪存与系统稳定", rtt.Round(100*time.Millisecond)),
						LevelInfo, 31)
				}
			}
			if fastConsecutive >= fastBeats || healthyConsecutive >= slowBeats {
				return nil
			}
		}
		if probe < postRebootReadinessMaxProbes-1 {
			if sleepErr := deps.sleep(ctx, postRebootReadinessPollDelay); sleepErr != nil {
				return sleepErr
			}
		}
	}
	return fmt.Errorf("路由器子系统心跳探针未就绪（%s）", firstNonEmpty(lastReason, "timeout"))
}

// resilientTelnetTransport wraps a bootstrapped Telnet Transport so idempotent
// file transfers and lifecycle commands recover cleanly from transient Telnet
// drops/timeouts without rebooting the router or writing into a poisoned PTY.
type resilientTelnetTransport struct {
	mu           sync.Mutex
	cur          Transport
	req          Request
	deps         Deps
	backup       *BackupResult
	profile      ztecfg.DeviceProfile
	knownProfile bool
	emit         ProgressFunc
	reconnects   int
	maxReconn    int
	closed       bool
}

func newResilientTelnetTransport(
	tr Transport,
	req Request,
	deps Deps,
	backup *BackupResult,
	profile ztecfg.DeviceProfile,
	knownProfile bool,
	emit ProgressFunc,
) *resilientTelnetTransport {
	return &resilientTelnetTransport{
		cur:          tr,
		req:          req,
		deps:         deps,
		backup:       backup,
		profile:      profile,
		knownProfile: knownProfile,
		emit:         emit,
		maxReconn:    resilientTelnetMaxReconnects,
	}
}

func (r *resilientTelnetTransport) unwrapTransport() Transport {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur
}

func (r *resilientTelnetTransport) User() string {
	r.mu.Lock()
	cur := r.cur
	r.mu.Unlock()
	if u, ok := cur.(interface{ User() string }); ok {
		return u.User()
	}
	return ""
}

func (r *resilientTelnetTransport) HostKeyFingerprint() string {
	r.mu.Lock()
	cur := r.cur
	r.mu.Unlock()
	if hk, ok := cur.(interface{ HostKeyFingerprint() string }); ok {
		return hk.HostKeyFingerprint()
	}
	return ""
}

func (r *resilientTelnetTransport) ensureConnected(ctx context.Context, label string) (Transport, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, telnet.ErrClosed
	}
	if r.cur != nil {
		cur := r.cur
		r.mu.Unlock()
		return cur, nil
	}
	r.mu.Unlock()
	if err := r.reconnectForRetry(ctx, label, telnet.ErrClosed); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil {
		return nil, telnet.ErrClosed
	}
	return r.cur, nil
}

func (r *resilientTelnetTransport) dropCurrent(expected Transport) {
	r.mu.Lock()
	if r.cur != expected || r.cur == nil {
		r.mu.Unlock()
		return
	}
	old := r.cur
	r.cur = nil
	r.mu.Unlock()
	_ = old.Close()
}

func (r *resilientTelnetTransport) reconnectForRetry(ctx context.Context, label string, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return telnet.ErrClosed
	}
	if r.reconnects >= r.maxReconn {
		r.mu.Unlock()
		if cause != nil {
			return cause
		}
		return errors.New("telnet: 重连次数已达上限")
	}
	old := r.cur
	r.cur = nil
	r.reconnects++
	attemptNo := r.reconnects
	req := r.req
	deps := r.deps
	backup := r.backup
	mounts := readinessMountsForProfile(r.profile, r.knownProfile)
	emit := r.emit
	r.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	detail := safeErr(cause)
	if label != "" {
		detail = fmt.Sprintf("%s（%s；第 %d/%d 次）", label, detail, attemptNo, r.maxReconn)
	}
	Emit(emit, StepTelnet, TotalSteps, "Telnet 会话中断，正在自动重连并复检就绪状态", detail, LevelWarn, 52)

	var lastErr error
	for dialTry := 0; dialTry < 3; dialTry++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fresh, ok := reconnectOpenTelnet(ctx, nil, req, deps, backup)
		if ok && fresh != nil {
			if readyErr := verifyTelnetReadyHeartbeat(ctx, fresh, mounts, 1, deps, emit); readyErr == nil {
				r.mu.Lock()
				if r.closed {
					r.mu.Unlock()
					_ = fresh.Close()
					return telnet.ErrClosed
				}
				r.cur = fresh
				r.mu.Unlock()
				return nil
			} else {
				_ = fresh.Close()
				lastErr = readyErr
			}
		} else {
			lastErr = errors.New("无法重新连接现有 LAN Telnet")
		}
		if dialTry < 2 {
			if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
				return sleepErr
			}
		}
	}
	if cause != nil {
		return fmt.Errorf("%w（自动重连失败: %v）", cause, lastErr)
	}
	return lastErr
}

func (r *resilientTelnetTransport) Run(ctx context.Context, command string) (string, string, int, error) {
	cur, err := r.ensureConnected(ctx, "执行命令前重连")
	if err != nil {
		return "", "", 1, err
	}
	out, errOut, code, err := cur.Run(ctx, command)
	if err != nil && isRecoverableTelnetErr(err) {
		r.dropCurrent(cur)
	}
	return out, errOut, code, err
}

func (r *resilientTelnetTransport) RunWithTimeout(ctx context.Context, command string, timeout time.Duration) (string, string, int, error) {
	cur, err := r.ensureConnected(ctx, "执行命令前重连")
	if err != nil {
		return "", "", 1, err
	}
	out, errOut, code, err := runWithOptionalTimeout(ctx, cur, command, timeout)
	if err != nil && isRecoverableTelnetErr(err) {
		r.dropCurrent(cur)
	}
	return out, errOut, code, err
}

func (r *resilientTelnetTransport) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	var lastErr error
	for attempt := 0; attempt <= resilientFileMaxRetries; attempt++ {
		cur, err := r.ensureConnected(ctx, "上传 "+path.Base(remotePath))
		if err != nil {
			return err
		}
		err = cur.UploadBytes(ctx, remotePath, data, perm)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRecoverableTelnetErr(err) || ctx.Err() != nil {
			return err
		}
		r.dropCurrent(cur)
		if attempt == resilientFileMaxRetries {
			return err
		}
		if recErr := r.reconnectForRetry(ctx, "续传 "+path.Base(remotePath), err); recErr != nil {
			return recErr
		}
	}
	return lastErr
}

func (r *resilientTelnetTransport) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt <= 1; attempt++ {
		cur, err := r.ensureConnected(ctx, "读取 "+path.Base(remotePath))
		if err != nil {
			return nil, err
		}
		data, err := cur.DownloadBytes(ctx, remotePath)
		if err == nil {
			return data, nil
		}
		lastErr = err
		if !isRecoverableTelnetErr(err) || ctx.Err() != nil {
			return nil, err
		}
		r.dropCurrent(cur)
		if attempt == 1 {
			return nil, err
		}
		if recErr := r.reconnectForRetry(ctx, "重试读取 "+path.Base(remotePath), err); recErr != nil {
			return nil, recErr
		}
	}
	return nil, lastErr
}

func (r *resilientTelnetTransport) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	cur := r.cur
	r.cur = nil
	r.mu.Unlock()
	if cur != nil {
		return cur.Close()
	}
	return nil
}

// runIdempotent executes an explicitly idempotent shell command, transparently
// reconnecting and retrying when backed by a resilient Telnet transport.
func runIdempotent(ctx context.Context, tr Transport, cmd, label string) (string, string, int, error) {
	rc := findTelnetReconnector(tr)
	for attempt := 0; attempt <= resilientFileMaxRetries; attempt++ {
		out, errOut, code, err := tr.Run(ctx, cmd)
		if err == nil || rc == nil || !isRecoverableTelnetErr(err) || ctx.Err() != nil {
			return out, errOut, code, err
		}
		if attempt == resilientFileMaxRetries {
			return out, errOut, code, err
		}
		if recErr := rc.reconnectForRetry(ctx, label, err); recErr != nil {
			return out, errOut, code, recErr
		}
	}
	return "", "", 1, errors.New("unreachable")
}
