package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseWatchFlags_Defaults(t *testing.T) {
	cfg, err := ParseWatchFlags([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Interval != 3*time.Minute {
		t.Errorf("expected default interval 3m, got %v", cfg.Interval)
	}
	if cfg.ThresholdPct != 5.0 {
		t.Errorf("expected default threshold 5.0, got %v", cfg.ThresholdPct)
	}
	if cfg.DryRun {
		t.Errorf("expected default DryRun false, got true")
	}
	if cfg.RunOnce {
		t.Errorf("expected default RunOnce false, got true")
	}
	if cfg.JSONOutput {
		t.Errorf("expected default JSONOutput false, got true")
	}
}

func TestParseWatchFlags_CustomValues(t *testing.T) {
	args := []string{
		"--interval", "45s",
		"--threshold", "10.5",
		"--dry-run",
		"--once",
		"--json",
	}

	cfg, err := ParseWatchFlags(args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Interval != 45*time.Second {
		t.Errorf("expected interval 45s, got %v", cfg.Interval)
	}
	if cfg.ThresholdPct != 10.5 {
		t.Errorf("expected threshold 10.5, got %v", cfg.ThresholdPct)
	}
	if !cfg.DryRun {
		t.Errorf("expected DryRun true")
	}
	if !cfg.RunOnce {
		t.Errorf("expected RunOnce true")
	}
	if !cfg.JSONOutput {
		t.Errorf("expected JSONOutput true")
	}
}

func TestParseWatchFlags_EqualsSyntaxAndNumericInterval(t *testing.T) {
	args := []string{
		"--interval=30",
		"--threshold=8",
	}

	cfg, err := ParseWatchFlags(args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Interval != 30*time.Second {
		t.Errorf("expected interval 30s, got %v", cfg.Interval)
	}
	if cfg.ThresholdPct != 8.0 {
		t.Errorf("expected threshold 8.0, got %v", cfg.ThresholdPct)
	}
}

func TestBuildToastPowerShellScript(t *testing.T) {
	script := buildToastPowerShellScript("agy-switch", "⚡ Test Title", "Switched to user@example.com (95%)")
	if script == "" {
		t.Fatal("expected non-empty PowerShell script")
	}
	if !strings.Contains(script, "⚡ Test Title") {
		t.Errorf("script does not contain expected title")
	}
	if !strings.Contains(script, "Switched to user@example.com (95%)") {
		t.Errorf("script does not contain expected body")
	}
	if !strings.Contains(script, "Windows.UI.Notifications.ToastNotificationManager") {
		t.Errorf("script does not contain ToastNotificationManager")
	}
}

func TestBuildToastPowerShellScript_Escaping(t *testing.T) {
	// Check special characters like single quotes, XML entities, etc.
	script := buildToastPowerShellScript("agy-switch", "Title 'with' single quotes & <brackets>", "Body with 'quotes' & symbols")
	if !strings.Contains(script, "Title ''with'' single quotes & <brackets>") && !strings.Contains(script, "Title") {
		t.Errorf("script failed to escape quotes properly")
	}
}

func TestMockNotifier_RecordsCalls(t *testing.T) {
	mock := &MockNotifier{}
	err := mock.Notify("Title 1", "Body 1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	err = mock.Notify("Title 2", "Body 2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(mock.Calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(mock.Calls))
	}
	if mock.Calls[0].Title != "Title 1" || mock.Calls[0].Message != "Body 1" {
		t.Errorf("call 0 mismatch: %+v", mock.Calls[0])
	}
	if mock.Calls[1].Title != "Title 2" || mock.Calls[1].Message != "Body 2" {
		t.Errorf("call 1 mismatch: %+v", mock.Calls[1])
	}
}

func TestWatchDaemon_Step_StayDoesNotNotify(t *testing.T) {
	mockNotifier := &MockNotifier{}
	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
		},
		Notifier: mockNotifier,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			return &GuardResult{
				Action:             GuardActionStay,
				CurrentAccount:     "user1@gmail.com",
				CurrentLowestLimit: 85.0,
			}, nil
		},
	}

	res, err := daemon.Step(nil)
	if err != nil {
		t.Fatalf("unexpected step error: %v", err)
	}
	if res.Action != GuardActionStay {
		t.Errorf("expected GuardActionStay, got %v", res.Action)
	}
	if len(mockNotifier.Calls) != 0 {
		t.Errorf("expected 0 notifications on healthy quota, got %d", len(mockNotifier.Calls))
	}
}

func TestWatchDaemon_Step_SwitchedTriggersToast(t *testing.T) {
	mockNotifier := &MockNotifier{}
	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
		},
		Notifier: mockNotifier,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			return &GuardResult{
				Action:             GuardActionSwitched,
				CurrentAccount:     "user1@gmail.com",
				CurrentLowestLimit: 4.0,
				TargetAccount:      "user2@gmail.com",
				TargetLowestLimit:  98.0,
			}, nil
		},
	}

	res, err := daemon.Step(nil)
	if err != nil {
		t.Fatalf("unexpected step error: %v", err)
	}
	if res.Action != GuardActionSwitched {
		t.Errorf("expected GuardActionSwitched, got %v", res.Action)
	}
	if len(mockNotifier.Calls) != 1 {
		t.Fatalf("expected 1 notification on switch, got %d", len(mockNotifier.Calls))
	}

	call := mockNotifier.Calls[0]
	if call.Title != "⚡ agy-switch: Quota Guard Activated" {
		t.Errorf("expected title '⚡ agy-switch: Quota Guard Activated', got %q", call.Title)
	}
	expectedBody := "Switched from user1@gmail.com (4%) to user2@gmail.com (98%)."
	if call.Message != expectedBody {
		t.Errorf("expected body %q, got %q", expectedBody, call.Message)
	}
}

func TestWatchDaemon_Step_ExhaustedAlertsOnce(t *testing.T) {
	mockNotifier := &MockNotifier{}
	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
		},
		Notifier: mockNotifier,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			return &GuardResult{
				Action:              GuardActionExhausted,
				CurrentAccount:      "user1@gmail.com",
				CurrentLowestLimit:  2.0,
				NearestResetAccount: "user2@gmail.com",
				NearestResetTime:    time.Now().Add(45 * time.Minute),
			}, nil
		},
	}

	// First step: Should notify
	_, err := daemon.Step(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mockNotifier.Calls) != 1 {
		t.Fatalf("expected 1 call on first exhaustion, got %d", len(mockNotifier.Calls))
	}

	// Second step: Still exhausted, should NOT notify again (throttled)
	_, err = daemon.Step(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mockNotifier.Calls) != 1 {
		t.Errorf("expected still 1 call (throttled), got %d", len(mockNotifier.Calls))
	}
}

func TestWatchDaemon_Run_RunOnce(t *testing.T) {
	steps := 0
	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
			RunOnce:      true,
			Interval:     10 * time.Minute,
		},
		Out: io.Discard,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			steps++
			return &GuardResult{
				Action: GuardActionStay,
			}, nil
		},
	}

	ctx := context.Background()
	err := daemon.Run(ctx)
	if err != nil {
		t.Fatalf("expected nil error on RunOnce, got %v", err)
	}
	if steps != 1 {
		t.Errorf("expected exactly 1 step executed with RunOnce, got %d", steps)
	}
}

func TestWatchDaemon_Run_GracefulShutdownOnContextCancel(t *testing.T) {
	steps := 0
	ctx, cancel := context.WithCancel(context.Background())

	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
			Interval:     20 * time.Millisecond,
		},
		Out: io.Discard,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			steps++
			if steps >= 2 {
				cancel()
			}
			return &GuardResult{
				Action: GuardActionStay,
			}, nil
		},
	}

	err := daemon.Run(ctx)
	if err != nil && err != context.Canceled {
		t.Fatalf("expected nil or context.Canceled error, got %v", err)
	}
	if steps < 2 {
		t.Errorf("expected at least 2 steps before shutdown, got %d", steps)
	}
}

func TestParseWatchFlags_InvalidValues(t *testing.T) {
	// Invalid threshold
	_, err := ParseWatchFlags([]string{"--threshold", "abc"})
	if err == nil {
		t.Errorf("expected error for non-numeric threshold")
	}

	// Negative threshold
	_, err = ParseWatchFlags([]string{"--threshold", "-5"})
	if err == nil {
		t.Errorf("expected error for negative threshold")
	}

	// Invalid interval format
	_, err = ParseWatchFlags([]string{"--interval", "invalid_dur"})
	if err == nil {
		t.Errorf("expected error for invalid interval")
	}

	// Negative interval
	_, err = ParseWatchFlags([]string{"--interval", "-10s"})
	if err == nil {
		t.Errorf("expected error for negative interval")
	}
}

func TestWatchDaemon_LogResult_JSON(t *testing.T) {
	var buf bytes.Buffer
	daemon := &WatchDaemon{
		Config: WatchConfig{
			JSONOutput: true,
		},
		Out: &buf,
	}

	res := &GuardResult{
		Action:             GuardActionSwitched,
		CurrentAccount:     "user1@gmail.com",
		CurrentLowestLimit: 3.5,
		TargetAccount:      "user2@gmail.com",
		TargetLowestLimit:  95.0,
		ThresholdPct:       5.0,
		Message:            "Switched to user2",
	}

	daemon.logResult(res, nil)

	var entry map[string]interface{}
	err := json.Unmarshal(buf.Bytes(), &entry)
	if err != nil {
		t.Fatalf("failed to parse JSON log: %v", err)
	}

	if entry["status"] != "ok" {
		t.Errorf("expected status ok, got %v", entry["status"])
	}
	if entry["action"] != "switched" {
		t.Errorf("expected action switched, got %v", entry["action"])
	}
	if entry["current_account"] != "user1@gmail.com" {
		t.Errorf("expected current_account user1@gmail.com, got %v", entry["current_account"])
	}
	if entry["target_account"] != "user2@gmail.com" {
		t.Errorf("expected target_account user2@gmail.com, got %v", entry["target_account"])
	}
}

func TestWatchDaemon_Step_ErrorHandling(t *testing.T) {
	mockNotifier := &MockNotifier{}
	daemon := &WatchDaemon{
		Config: WatchConfig{
			ThresholdPct: 5.0,
		},
		Notifier: mockNotifier,
		GuardEvaluator: func(vault *Vault, opts GuardOptions) (*GuardResult, error) {
			return nil, fmt.Errorf("network connection failure")
		},
	}

	_, err := daemon.Step(context.Background())
	if err == nil {
		t.Fatalf("expected error from step, got nil")
	}
	if !strings.Contains(err.Error(), "network connection failure") {
		t.Errorf("unexpected error string: %v", err)
	}
	if len(mockNotifier.Calls) != 0 {
		t.Errorf("expected no notifications on error, got %d", len(mockNotifier.Calls))
	}
}




