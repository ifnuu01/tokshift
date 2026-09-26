package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseKeyWithLookup_SpecialKeys(t *testing.T) {
	tests := []struct {
		name       string
		char       int
		scan       int
		hasMore    bool
		wantAction KeyAction
		wantNum    int
	}{
		{
			name:       "Windows Up arrow with 224 prefix",
			char:       224,
			scan:       72,
			wantAction: ActionUp,
		},
		{
			name:       "Windows Down arrow with 224 prefix",
			char:       224,
			scan:       80,
			wantAction: ActionDown,
		},
		{
			name:       "Windows Up arrow with 0 prefix",
			char:       0,
			scan:       72,
			wantAction: ActionUp,
		},
		{
			name:       "Windows Down arrow with 0 prefix",
			char:       0,
			scan:       80,
			wantAction: ActionDown,
		},
		{
			name:       "Unknown scan code",
			char:       224,
			scan:       99,
			wantAction: ActionNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			action, num := ParseKeyWithLookup(tt.char, func() int { return tt.scan }, func() bool { return false })
			if action != tt.wantAction {
				t.Errorf("expected action %v, got %v", tt.wantAction, action)
			}
			if num != tt.wantNum {
				t.Errorf("expected num %d, got %d", tt.wantNum, num)
			}
		})
	}
}

func TestParseKeyWithLookup_ANSIEscapes(t *testing.T) {
	// Standalone ESC (no pending chars) -> ActionQuit
	action, _ := ParseKeyWithLookup(27, func() int { return 0 }, func() bool { return false })
	if action != ActionQuit {
		t.Errorf("expected ActionQuit for standalone ESC, got %v", action)
	}

	// ANSI Up arrow: \x1b[A
	seqUp := []int{'[', 'A'}
	idxUp := 0
	actionUp, _ := ParseKeyWithLookup(27, func() int {
		r := seqUp[idxUp]
		idxUp++
		return r
	}, func() bool { return true })
	if actionUp != ActionUp {
		t.Errorf("expected ActionUp for ANSI \\x1b[A, got %v", actionUp)
	}

	// ANSI Down arrow: \x1b[B
	seqDown := []int{'[', 'B'}
	idxDown := 0
	actionDown, _ := ParseKeyWithLookup(27, func() int {
		r := seqDown[idxDown]
		idxDown++
		return r
	}, func() bool { return true })
	if actionDown != ActionDown {
		t.Errorf("expected ActionDown for ANSI \\x1b[B, got %v", actionDown)
	}
}

func TestParseKeyWithLookup_Hotkeys(t *testing.T) {
	cases := []struct {
		char       int
		wantAction KeyAction
		wantNum    int
	}{
		{13, ActionEnter, 0},
		{10, ActionEnter, 0},
		{'q', ActionQuit, 0},
		{'Q', ActionQuit, 0},
		{'k', ActionUp, 0},
		{'K', ActionUp, 0},
		{'j', ActionDown, 0},
		{'J', ActionDown, 0},
		{'b', ActionBest, 0},
		{'B', ActionBest, 0},
		{'r', ActionRefresh, 0},
		{'R', ActionRefresh, 0},
		{'s', ActionSync, 0},
		{'S', ActionSync, 0},
		{'a', ActionAdd, 0},
		{'A', ActionAdd, 0},
		{'w', ActionWatcher, 0},
		{'W', ActionWatcher, 0},
		{'d', ActionRemove, 0},
		{'D', ActionRemove, 0},
		{'u', ActionUsage, 0},
		{'U', ActionUsage, 0},
		{'1', ActionNumber, 0},
		{'2', ActionNumber, 1},
		{'9', ActionNumber, 8},
		{'z', ActionNone, 0},
	}

	for _, c := range cases {
		action, num := ParseKeyWithLookup(c.char, nil, nil)
		if action != c.wantAction || num != c.wantNum {
			t.Errorf("char %c (%d): expected (%v, %d), got (%v, %d)", c.char, c.char, c.wantAction, c.wantNum, action, num)
		}
	}
}

func TestVisibleWidthAndPadding(t *testing.T) {
	plain := "Hello World"
	if VisibleWidth(plain) != 11 {
		t.Errorf("expected visible width 11, got %d", VisibleWidth(plain))
	}

	withANSI := "\033[1;32mHello World\033[0m"
	if VisibleWidth(withANSI) != 11 {
		t.Errorf("expected visible width 11 with ANSI, got %d", VisibleWidth(withANSI))
	}

	padded := PadRight(withANSI, 20)
	if VisibleWidth(padded) != 20 {
		t.Errorf("expected padded visible width 20, got %d", VisibleWidth(padded))
	}
	if !strings.HasSuffix(padded, "         ") {
		t.Errorf("expected 9 trailing spaces, got %q", padded)
	}

	truncated := PadRight("Very long string that exceeds target width", 15)
	if VisibleWidth(truncated) != 15 {
		t.Errorf("expected truncated width 15, got %d (string: %q)", VisibleWidth(truncated), truncated)
	}
	if !strings.HasSuffix(StripANSI(truncated), "...") {
		t.Errorf("expected truncation dots ..., got %q", truncated)
	}
}

func TestGetModelQuotaDetailAndCountdown(t *testing.T) {
	futureReset := time.Now().Add(2*time.Hour + 15*time.Minute)
	q := &AccountQuota{
		Email: "test@example.com",
		Groups: []QuotaGroup{
			{
				Name: "Gemini Models",
				Buckets: []QuotaBucket{
					{
						ID:         "gemini-5h",
						Window:     "5h",
						Percentage: 75.5,
						ResetTime:  futureReset,
					},
					{
						ID:         "gemini-weekly",
						Window:     "weekly",
						Percentage: 100.0,
					},
				},
			},
			{
				Name: "Claude and GPT models",
				Buckets: []QuotaBucket{
					{
						ID:         "claude-5h",
						Window:     "5h",
						Percentage: 42.0,
						ResetTime:  time.Now().Add(45 * time.Minute),
					},
				},
			},
		},
		Gemini5h:    75.5,
		GeminiWeek:  100.0,
		Claude5h:    42.0,
		LowestLimit: 42.0,
		LastChecked: time.Now(),
	}

	// 1. Gemini 5h
	g5h := getModelQuotaDetail(q, "gemini", "5h")
	if !g5h.Found || g5h.Percentage != 75.5 {
		t.Errorf("expected Gemini 5h detail 75.5%%, got %+v", g5h)
	}
	g5hCD := formatResetCountdown(g5h)
	if !strings.Contains(g5hCD, "resets in") {
		t.Errorf("expected reset countdown for Gemini 5h, got %q", g5hCD)
	}

	// 2. Gemini Weekly (100% -> Ready)
	gWk := getModelQuotaDetail(q, "gemini", "weekly")
	if !gWk.Found || gWk.Percentage != 100.0 {
		t.Errorf("expected Gemini Weekly 100%%, got %+v", gWk)
	}
	gWkCD := formatResetCountdown(gWk)
	if !strings.Contains(gWkCD, "Ready") {
		t.Errorf("expected Ready for full quota, got %q", gWkCD)
	}

	// 3. Claude & GPT 5h
	c5h := getModelQuotaDetail(q, "claude_gpt", "5h")
	if !c5h.Found || c5h.Percentage != 42.0 {
		t.Errorf("expected Claude 5h 42.0%%, got %+v", c5h)
	}

	// 4. Missing bucket
	missing := getModelQuotaDetail(q, "unknown", "5h")
	if missing.Found {
		t.Errorf("expected missing bucket to have Found=false")
	}
	missingCD := formatResetCountdown(missing)
	if !strings.Contains(missingCD, "N/A") {
		t.Errorf("expected N/A for missing bucket, got %q", missingCD)
	}
}

func TestRenderTUIDashboard_SplitView(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "alpha@example.com", Source: "oauth"},
			{Email: "beta@example.com", Source: "ide"},
		},
	}
	quotas := map[string]*AccountQuota{
		"alpha@example.com": {
			Email:       "alpha@example.com",
			LowestLimit: 85.0,
			Gemini5h:    85.0,
			GeminiWeek:  95.0,
			Claude5h:    90.0,
			LastChecked: time.Now(),
		},
	}

	out := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "Welcome Test", 100)
	if !strings.Contains(out, "ACCOUNTS (2)") {
		t.Errorf("expected output to contain ACCOUNTS (2), got: %s", out)
	}
	if !strings.Contains(out, "INSPECTOR: alpha@example.com") {
		t.Errorf("expected output to contain INSPECTOR header, got: %s", out)
	}
	if !strings.Contains(out, "Gemini 5-Hour:") {
		t.Errorf("expected output to contain Gemini 5-Hour inspector line, got: %s", out)
	}
	if !strings.Contains(out, "Welcome Test") {
		t.Errorf("expected output to contain bannerMsg, got: %s", out)
	}
}

func TestRenderTUIDashboard_StackedView(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "alpha@example.com", Source: "oauth"},
		},
	}
	quotas := map[string]*AccountQuota{
		"alpha@example.com": {
			Email:       "alpha@example.com",
			LowestLimit: 8.0, // Critical
			Gemini5h:    8.0,
			GeminiWeek:  50.0,
			Claude5h:    30.0,
			LastChecked: time.Now(),
		},
	}

	// Width 70 (< 80 columns) triggers Stacked View
	out := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "", 70)
	if !strings.Contains(out, "ACCOUNTS (1)") {
		t.Errorf("expected output to contain ACCOUNTS (1), got: %s", out)
	}
	if !strings.Contains(out, "INSPECTOR: alpha@example.com") {
		t.Errorf("expected output to contain INSPECTOR, got: %s", out)
	}
	if !strings.Contains(out, "CRITICAL:") {
		t.Errorf("expected critical warning banner for 8.0%% quota, got: %s", out)
	}
}

func TestRenderTUIDashboard_EmptyVault(t *testing.T) {
	vault := &Vault{Accounts: []Account{}}
	outSplit := RenderTUIDashboardString(vault, "", 0, nil, "", 100)
	if !strings.Contains(outSplit, "No accounts found") {
		t.Errorf("expected empty vault message in split view, got: %s", outSplit)
	}

	outStacked := RenderTUIDashboardString(vault, "", 0, nil, "", 65)
	if !strings.Contains(outStacked, "No accounts in vault") {
		t.Errorf("expected empty vault message in stacked view, got: %s", outStacked)
	}
}
