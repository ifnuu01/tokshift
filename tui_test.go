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

func TestGetTerminalHeight(t *testing.T) {
	h := GetTerminalHeight()
	if h < 10 {
		t.Errorf("expected terminal height >= 10, got %d", h)
	}
}

func TestRenderTUIDashboard_UltraCompactView(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "verylonguseraccountname@domain.com", Source: "oauth"},
			{Email: "second@domain.com", Source: "ide"},
		},
	}
	quotas := map[string]*AccountQuota{
		"verylonguseraccountname@domain.com": {
			Email:       "verylonguseraccountname@domain.com",
			LowestLimit: 85.0,
			Gemini5h:    85.0,
			LastChecked: time.Now(),
		},
	}

	// At 45 columns: Ultra-compact mode
	out45 := RenderTUIDashboardString(vault, "verylonguseraccountname@domain.com", 0, quotas, "", 45)
	if !strings.Contains(out45, "ACCOUNTS (2)") {
		t.Errorf("expected ACCOUNTS (2) at 45 cols, got: %s", out45)
	}
	if strings.Contains(out45, "INSPECTOR:") {
		t.Errorf("expected NO inspector pane in ultra-compact mode at 45 cols, got: %s", out45)
	}
	// 4-block quota bar check: 4 blocks used in narrow mode
	if !strings.Contains(out45, "85.0%") {
		t.Errorf("expected quota percentage 85.0%% to be present at 45 cols, got: %s", out45)
	}

	// At 55 columns: still ultra-compact (< 60)
	out55 := RenderTUIDashboardString(vault, "verylonguseraccountname@domain.com", 0, quotas, "", 55)
	if strings.Contains(out55, "INSPECTOR:") {
		t.Errorf("expected NO inspector pane at 55 cols, got: %s", out55)
	}
}

func TestRenderTUIDashboard_ExactBreakpoints(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "alpha@example.com", Source: "oauth"},
			{Email: "beta@example.com", Source: "ide"},
		},
	}
	quotas := map[string]*AccountQuota{
		"alpha@example.com": {
			Email:       "alpha@example.com",
			LowestLimit: 90.0,
			Gemini5h:    90.0,
			LastChecked: time.Now(),
		},
	}

	// 1. Boundary: 59 columns -> Ultra-compact (<60, no inspector)
	out59 := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "", 59)
	if strings.Contains(out59, "INSPECTOR:") {
		t.Errorf("breakpoint 59 should NOT contain inspector, got: %s", out59)
	}

	// 2. Boundary: 60 columns -> Stacked mode (60-79, has inspector)
	out60 := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "", 60)
	if !strings.Contains(out60, "INSPECTOR: alpha@example.com") {
		t.Errorf("breakpoint 60 should contain inspector, got: %s", out60)
	}
	// Verify it does not use side-by-side divider
	if strings.Contains(out60, "├────────────────────────────────────────────────────────┼") {
		t.Errorf("breakpoint 60 should be stacked, not split")
	}

	// 3. Boundary: 79 columns -> Stacked mode (60-79, has inspector)
	out79 := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "", 79)
	if !strings.Contains(out79, "INSPECTOR: alpha@example.com") {
		t.Errorf("breakpoint 79 should contain inspector, got: %s", out79)
	}

	// 4. Boundary: 80 columns -> Split mode (>=80, side-by-side)
	out80 := RenderTUIDashboardString(vault, "alpha@example.com", 0, quotas, "", 80)
	if !strings.Contains(out80, "INSPECTOR:") {
		t.Errorf("breakpoint 80 should contain inspector, got: %s", out80)
	}
	// Split mode contains column divider '┼' and bottom '┴'
	if !strings.Contains(out80, "┼") || !strings.Contains(out80, "┴") {
		t.Errorf("breakpoint 80 should contain split column dividers '┼' and '┴', got: %s", out80)
	}
}

func TestRenderTUIDashboard_TerminalHeightInspector(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "alpha@example.com", Source: "oauth"},
		},
	}
	quotas := map[string]*AccountQuota{
		"alpha@example.com": {
			Email:       "alpha@example.com",
			LowestLimit: 75.0,
			Gemini5h:    75.0,
			GeminiWeek:  90.0,
			Claude5h:    60.0,
			LastChecked: time.Now(),
		},
	}

	// 1. Height < 15: Hide inspector entirely (in stacked mode, 70 cols)
	outH14 := RenderTUIDashboardWithHeightString(vault, "alpha@example.com", 0, quotas, "", 70, 14)
	if strings.Contains(outH14, "INSPECTOR:") {
		t.Errorf("height 14 (<15) should hide inspector entirely, got: %s", outH14)
	}

	// 2. Height < 15 in split mode (85 cols) also hides inspector entirely
	outSplitH12 := RenderTUIDashboardWithHeightString(vault, "alpha@example.com", 0, quotas, "", 85, 12)
	if strings.Contains(outSplitH12, "INSPECTOR:") {
		t.Errorf("height 12 (<15) in wide mode should hide inspector entirely, got: %s", outSplitH12)
	}

	// 3. Height 18 (15 <= height < 20): Compact inspector (top 3 quota lines only)
	outH18 := RenderTUIDashboardWithHeightString(vault, "alpha@example.com", 0, quotas, "", 70, 18)
	if !strings.Contains(outH18, "INSPECTOR: alpha@example.com") {
		t.Errorf("height 18 should show inspector, got: %s", outH18)
	}
	if !strings.Contains(outH18, "Gemini 5-Hour:") || !strings.Contains(outH18, "Gemini Weekly:") || !strings.Contains(outH18, "Claude & GPT 5h:") {
		t.Errorf("height 18 should contain top 3 quota lines, got: %s", outH18)
	}
	if strings.Contains(StripANSI(outH18), "Source: [oauth]") {
		t.Errorf("height 18 (compact) should omit Source line, got: %s", outH18)
	}
	if strings.Contains(StripANSI(outH18), "Availability:") {
		t.Errorf("height 18 (compact) should omit Availability line, got: %s", outH18)
	}

	// 4. Height 25 (height >= 20): Full inspector
	outH25 := RenderTUIDashboardWithHeightString(vault, "alpha@example.com", 0, quotas, "", 70, 25)
	if !strings.Contains(StripANSI(outH25), "Source: [oauth]") {
		t.Errorf("height 25 should include Source line, got: %s", outH25)
	}
	if !strings.Contains(StripANSI(outH25), "Availability:") {
		t.Errorf("height 25 should include Availability line, got: %s", outH25)
	}
}

func TestRenderTUIDashboard_NoLineWidthOverflow(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "superlongemailaddresswhichmightoverflow@example.corporation.com", Source: "oauth"},
			{Email: "normal@gmail.com", Source: "ide"},
			{Email: "critical@service.io", Source: "oauth"},
		},
	}
	quotas := map[string]*AccountQuota{
		"superlongemailaddresswhichmightoverflow@example.corporation.com": {
			Email:       "superlongemailaddresswhichmightoverflow@example.corporation.com",
			LowestLimit: 65.4,
			Gemini5h:    65.4,
			GeminiWeek:  88.0,
			Claude5h:    72.1,
			LastChecked: time.Now(),
		},
		"critical@service.io": {
			Email:       "critical@service.io",
			LowestLimit: 5.0, // Triggers critical warning banner
			Gemini5h:    5.0,
			LastChecked: time.Now(),
		},
	}

	testWidths := []int{40, 45, 50, 55, 59, 60, 65, 70, 75, 79, 80, 85, 90, 100, 115, 120}

	for _, w := range testWidths {
		out := RenderTUIDashboardString(vault, "critical@service.io", 0, quotas, "Live test banner!", w)
		lines := strings.Split(out, "\n")
		for lineIdx, line := range lines {
			if line == "" {
				continue
			}
			vw := VisibleWidth(line)
			if vw > w {
				t.Errorf("Width %d, line %d visual width %d exceeds max %d:\n%q\n(stripped: %q)",
					w, lineIdx+1, vw, w, line, StripANSI(line))
			}
		}
	}
}

func TestBuildMiniBar_Adaptive(t *testing.T) {
	// 8 blocks
	bar8 := buildMiniBar(50.0)
	clean8 := StripANSI(bar8)
	if clean8 != "[████░░░░]" {
		t.Errorf("expected 8-block bar [████░░░░], got %s", clean8)
	}

	// 4 blocks
	bar4 := buildMiniBar(50.0, 4)
	clean4 := StripANSI(bar4)
	if clean4 != "[██░░]" {
		t.Errorf("expected 4-block bar [██░░], got %s", clean4)
	}

	// Clamping 0% and 100%
	bar0 := buildMiniBar(-10.0, 4)
	if StripANSI(bar0) != "[░░░░]" {
		t.Errorf("expected clamped 0%% [░░░░], got %s", StripANSI(bar0))
	}
	bar100 := buildMiniBar(150.0, 4)
	if StripANSI(bar100) != "[████]" {
		t.Errorf("expected clamped 100%% [████], got %s", StripANSI(bar100))
	}
}

