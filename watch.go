package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

// Notifier defines the interface for delivering user notifications.
type Notifier interface {
	Notify(title, message string) error
}

// ToastCall records invocation parameters for testing.
type ToastCall struct {
	Title   string
	Message string
}

// MockNotifier captures notification invocations for tests.
type MockNotifier struct {
	Calls []ToastCall
	Err   error
}

func (m *MockNotifier) Notify(title, message string) error {
	m.Calls = append(m.Calls, ToastCall{Title: title, Message: message})
	return m.Err
}

// WindowsToastNotifier delivers native Windows toast notifications using WinRT via PowerShell.
type WindowsToastNotifier struct {
	AppID string
}

func NewWindowsToastNotifier() *WindowsToastNotifier {
	return &WindowsToastNotifier{
		AppID: "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe",
	}
}

func (n *WindowsToastNotifier) Notify(title, message string) error {
	appID := n.AppID
	if appID == "" {
		appID = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe"
	}
	script := buildToastPowerShellScript(appID, title, message)
	return executePowerShellToast(script)
}

func buildToastPowerShellScript(appID, title, message string) string {
	escapedAppID := strings.ReplaceAll(appID, "'", "''")
	escapedTitle := strings.ReplaceAll(title, "'", "''")
	escapedMessage := strings.ReplaceAll(message, "'", "''")

	return fmt.Sprintf(`[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$app = '%s'
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$textNodes = $template.GetElementsByTagName('text')
$textNodes.Item(0).AppendChild($template.CreateTextNode('%s')) | Out-Null
$textNodes.Item(1).AppendChild($template.CreateTextNode('%s')) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show($toast)
`, escapedAppID, escapedTitle, escapedMessage)
}

func encodePowerShellCommand(script string) string {
	runes := utf16.Encode([]rune(script))
	bytes := make([]byte, len(runes)*2)
	for i, r := range runes {
		bytes[i*2] = byte(r)
		bytes[i*2+1] = byte(r >> 8)
	}
	return base64.StdEncoding.EncodeToString(bytes)
}

func executePowerShellToast(script string) error {
	encoded := encodePowerShellCommand(script)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW: 100% silent, no console flash
	}
	return cmd.Run()
}


// WatchConfig holds configuration options for the background quota watcher daemon.
type WatchConfig struct {
	Interval     time.Duration `json:"interval"`
	ThresholdPct float64       `json:"threshold_pct"`
	DryRun       bool          `json:"dry_run"`
	RunOnce      bool          `json:"run_once"`
	JSONOutput   bool          `json:"json_output"`
}

// ParseWatchFlags parses CLI flags for the 'watch' subcommand.
func ParseWatchFlags(args []string) (*WatchConfig, error) {
	cfg := &WatchConfig{
		Interval:     3 * time.Minute,
		ThresholdPct: 5.0,
		DryRun:       false,
		RunOnce:      false,
		JSONOutput:   false,
	}

	for i := 0; i < len(args); i++ {
		arg := strings.ToLower(args[i])

		if arg == "--dry-run" {
			cfg.DryRun = true
		} else if arg == "--once" {
			cfg.RunOnce = true
		} else if arg == "--json" {
			cfg.JSONOutput = true
		} else if arg == "--threshold" && i+1 < len(args) {
			val, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || val <= 0 {
				return nil, fmt.Errorf("invalid threshold value: %s", args[i+1])
			}
			cfg.ThresholdPct = val
			i++
		} else if strings.HasPrefix(arg, "--threshold=") {
			parts := strings.SplitN(args[i], "=", 2)
			val, err := strconv.ParseFloat(parts[1], 64)
			if err != nil || val <= 0 {
				return nil, fmt.Errorf("invalid threshold value: %s", parts[1])
			}
			cfg.ThresholdPct = val
		} else if arg == "--interval" && i+1 < len(args) {
			dur, err := parseInterval(args[i+1])
			if err != nil {
				return nil, err
			}
			cfg.Interval = dur
			i++
		} else if strings.HasPrefix(arg, "--interval=") {
			parts := strings.SplitN(args[i], "=", 2)
			dur, err := parseInterval(parts[1])
			if err != nil {
				return nil, err
			}
			cfg.Interval = dur
		}
	}

	return cfg, nil
}

func parseInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	// Try standard time.ParseDuration first (e.g. 3m, 30s, 1h)
	if dur, err := time.ParseDuration(s); err == nil {
		if dur <= 0 {
			return 0, fmt.Errorf("interval must be greater than 0: %s", s)
		}
		return dur, nil
	}

	// Try numeric as seconds (e.g. "30")
	if sec, err := strconv.Atoi(s); err == nil {
		if sec <= 0 {
			return 0, fmt.Errorf("interval must be greater than 0: %s", s)
		}
		return time.Duration(sec) * time.Second, nil
	}

	return 0, fmt.Errorf("invalid interval format (e.g. '3m', '30s'): %s", s)
}

// WatchDaemon encapsulates the background quota monitor engine.
type WatchDaemon struct {
	Config         WatchConfig
	Vault          *Vault
	GuardEvaluator func(vault *Vault, opts GuardOptions) (*GuardResult, error)
	Notifier       Notifier
	Out            io.Writer
	lastExhausted  bool
}

// Step performs a single check and action cycle.
func (w *WatchDaemon) Step(ctx context.Context) (*GuardResult, error) {
	evaluator := w.GuardEvaluator
	if evaluator == nil {
		evaluator = EvaluateGuardWithOptions
	}

	opts := GuardOptions{
		ThresholdPct: w.Config.ThresholdPct,
		DryRun:       w.Config.DryRun,
	}

	res, err := evaluator(w.Vault, opts)
	if err != nil {
		return nil, err
	}

	if w.Notifier != nil {
		switch res.Action {
		case GuardActionSwitched:
			w.lastExhausted = false
			title := "⚡ agy-switch: Quota Guard Activated"
			curPct := res.CurrentGeminiFlash
			if curPct == 0 {
				curPct = res.CurrentLowestLimit
			}
			tgtPct := res.TargetGeminiFlash
			if tgtPct == 0 {
				tgtPct = res.TargetLowestLimit
			}
			body := fmt.Sprintf("Switched from %s (%s) to %s (%s).",
				res.CurrentAccount, formatPct(curPct),
				res.TargetAccount, formatPct(tgtPct))
			_ = w.Notifier.Notify(title, body)

		case GuardActionExhausted:
			if !w.lastExhausted {
				w.lastExhausted = true
				title := "⚠️ agy-switch: All Quotas Exhausted"
				body := res.Message
				_ = w.Notifier.Notify(title, body)
			}

		case GuardActionStay:
			w.lastExhausted = false

		case GuardActionDryRun:
			w.lastExhausted = false
		}
	}

	return res, nil
}

func formatPct(pct float64) string {
	if pct == float64(int(pct)) {
		return fmt.Sprintf("%.0f%%", pct)
	}
	return fmt.Sprintf("%.1f%%", pct)
}

// Run starts the periodic watch loop until ctx is canceled or an error occurs.
func (w *WatchDaemon) Run(ctx context.Context) error {
	res, err := w.Step(ctx)
	w.logResult(res, err)

	if w.Config.RunOnce {
		return err
	}

	interval := w.Config.Interval
	if interval <= 0 {
		interval = 3 * time.Minute
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			res, err := w.Step(ctx)
			w.logResult(res, err)
		}
	}
}

func (w *WatchDaemon) logResult(res *GuardResult, err error) {
	out := w.Out
	if out == nil {
		out = os.Stdout
	}

	ts := time.Now().Format("2006-01-02 15:04:05")

	if w.Config.JSONOutput {
		entry := map[string]interface{}{
			"timestamp": ts,
		}
		if err != nil {
			entry["status"] = "error"
			entry["error"] = err.Error()
		} else if res != nil {
			entry["status"] = "ok"
			entry["action"] = res.Action
			entry["current_account"] = res.CurrentAccount
			entry["current_lowest_limit"] = res.CurrentLowestLimit
			entry["threshold_pct"] = res.ThresholdPct
			if res.TargetAccount != "" {
				entry["target_account"] = res.TargetAccount
				entry["target_lowest_limit"] = res.TargetLowestLimit
			}
			entry["message"] = res.Message
		}
		b, _ := json.Marshal(entry)
		fmt.Fprintln(out, string(b))
		return
	}

	if err != nil {
		fmt.Fprintf(out, "[%s] %s[WATCH ERROR]%s %v\n", ts, ColorBoldRed, ColorReset, err)
		return
	}

	if res == nil {
		return
	}

	switch res.Action {
	case GuardActionStay:
		fmt.Fprintf(out, "[%s] %s[WATCH]%s %s (%.1f%%) > %.1f%% - Quota healthy.\n",
			ts, ColorCyan, ColorReset, res.CurrentAccount, res.CurrentLowestLimit, res.ThresholdPct)
	case GuardActionSwitched:
		fmt.Fprintf(out, "[%s] %s[WATCH ⚡ SWITCHED]%s from %s (%.1f%%) to %s (%.1f%%)!\n",
			ts, ColorBoldGreen, ColorReset, res.CurrentAccount, res.CurrentLowestLimit, res.TargetAccount, res.TargetLowestLimit)
	case GuardActionDryRun:
		fmt.Fprintf(out, "[%s] %s[WATCH DRY-RUN]%s Would switch from %s (%.1f%%) to %s (%.1f%%).\n",
			ts, ColorBoldYellow, ColorReset, res.CurrentAccount, res.CurrentLowestLimit, res.TargetAccount, res.TargetLowestLimit)
	case GuardActionExhausted:
		fmt.Fprintf(out, "[%s] %s[WATCH ⚠️ EXHAUSTED]%s All accounts in vault are exhausted! %s\n",
			ts, ColorBoldRed, ColorReset, res.Message)
	case GuardActionNoChange:
		fmt.Fprintf(out, "[%s] %s[WATCH]%s Quota low for %s, but no other accounts in vault.\n",
			ts, ColorYellow, ColorReset, res.CurrentAccount)
	}
}

// RunWatchCommand is the entrypoint for the 'agy-switch watch' command.
func RunWatchCommand(vault *Vault, args []string) {
	cfg, err := ParseWatchFlags(args)
	if err != nil {
		fmt.Printf("%s[ERROR]%s %v\n", ColorBoldRed, ColorReset, err)
		return
	}

	if !cfg.JSONOutput {
		printHeader()
		fmt.Printf("%s[WATCH DAEMON]%s Starting background quota watcher...\n", ColorBoldCyan, ColorReset)
		fmt.Printf("  Interval  : %s%v%s\n", ColorBoldYellow, cfg.Interval, ColorReset)
		fmt.Printf("  Threshold : %s%.1f%%%s\n", ColorBoldYellow, cfg.ThresholdPct, ColorReset)
		if cfg.DryRun {
			fmt.Printf("  Mode      : %sDRY-RUN (no credentials will be modified)%s\n", ColorYellow, ColorReset)
		}
		if cfg.RunOnce {
			fmt.Printf("  Mode      : %sSingle Run%s\n", ColorCyan, ColorReset)
		}
		fmt.Printf("  Press Ctrl+C to stop.\n\n")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	daemon := &WatchDaemon{
		Config:   *cfg,
		Vault:    vault,
		Notifier: NewWindowsToastNotifier(),
		Out:      os.Stdout,
	}

	err = daemon.Run(ctx)
	if err != nil && err != context.Canceled {
		if cfg.JSONOutput {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": err.Error(),
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("\n%s[ERROR]%s Watcher stopped with error: %v\n", ColorBoldRed, ColorReset, err)
		}
		return
	}

	if !cfg.JSONOutput {
		fmt.Printf("\n%s[WATCH]%s Daemon stopped gracefully.\n", ColorGreen, ColorReset)
	}
}


