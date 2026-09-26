package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func createSampleQuota() *AccountQuota {
	reset5h := time.Now().Add(1*time.Hour + 22*time.Minute)
	resetWk := time.Now().Add(79 * time.Hour) // 3d 7h

	return &AccountQuota{
		Email:       "user1@gmail.com",
		Gemini5h:    78.0,
		GeminiWeek:  52.0,
		Claude5h:    100.0,
		ClaudeWeek:  100.0,
		LowestLimit: 52.0,
		LastChecked: time.Now(),
		Groups: []QuotaGroup{
			{
				Name: "Gemini Models",
				Buckets: []QuotaBucket{
					{
						ID:                "gemini-5h",
						Name:              "Five Hour Limit Remaining",
						Window:            "5h",
						RemainingFraction: 0.78,
						Percentage:        78.0,
						ResetTime:         reset5h,
					},
					{
						ID:                "gemini-weekly",
						Name:              "Weekly Limit Remaining",
						Window:            "weekly",
						RemainingFraction: 0.52,
						Percentage:        52.0,
						ResetTime:         resetWk,
					},
				},
			},
			{
				Name: "Claude and GPT models",
				Buckets: []QuotaBucket{
					{
						ID:                "3p-5h",
						Name:              "Five Hour Limit Remaining",
						Window:            "5h",
						RemainingFraction: 1.0,
						Percentage:        100.0,
						ResetTime:         time.Now().Add(4 * time.Hour),
					},
					{
						ID:                "3p-weekly",
						Name:              "Weekly Limit Remaining",
						Window:            "weekly",
						RemainingFraction: 1.0,
						Percentage:        100.0,
						ResetTime:         time.Now().Add(160 * time.Hour),
					},
				},
			},
		},
	}
}

func TestFormatQuotaDashboard_Plain(t *testing.T) {
	q := createSampleQuota()
	dash := FormatQuotaDashboard(q, false)

	// Check Active Account line
	if !strings.Contains(dash, "Active Account: user1@gmail.com") {
		t.Errorf("expected active account in dashboard, got: %s", dash)
	}

	// Check Group names
	if !strings.Contains(dash, "Gemini Models:") {
		t.Errorf("expected 'Gemini Models:' in dashboard, got: %s", dash)
	}
	if !strings.Contains(dash, "Claude and GPT models:") {
		t.Errorf("expected 'Claude and GPT models:' in dashboard, got: %s", dash)
	}

	// Check 5-hour limit and weekly limit
	if !strings.Contains(dash, "5-Hour Limit") {
		t.Errorf("expected '5-Hour Limit' in dashboard, got: %s", dash)
	}
	if !strings.Contains(dash, "Weekly Limit") {
		t.Errorf("expected 'Weekly Limit' in dashboard, got: %s", dash)
	}

	// Check percentage and progress bars
	if !strings.Contains(dash, "78.0%") {
		t.Errorf("expected '78.0%%' in dashboard, got: %s", dash)
	}
	if !strings.Contains(dash, "52.0%") {
		t.Errorf("expected '52.0%%' in dashboard, got: %s", dash)
	}

	// Check reset times for <100%
	if !strings.Contains(dash, "Resets in 1h") {
		t.Errorf("expected reset time for 5-hour limit, got: %s", dash)
	}
	if !strings.Contains(dash, "Resets in 3d") {
		t.Errorf("expected reset time for weekly limit, got: %s", dash)
	}

	// Check 100% buckets do not have resets shown
	lines := strings.Split(dash, "\n")
	for _, l := range lines {
		if strings.Contains(l, "100.0%") && strings.Contains(l, "Resets in") {
			t.Errorf("100%% line should not show resets, line: %s", l)
		}
	}
}

func TestFormatQuotaDashboard_Color(t *testing.T) {
	q := createSampleQuota()
	dash := FormatQuotaDashboard(q, true)

	// Must include ANSI color codes
	if !strings.Contains(dash, ColorBoldGreen) {
		t.Errorf("expected green ANSI code for >50%%, got: %s", dash)
	}
	if !strings.Contains(dash, ColorReset) {
		t.Errorf("expected ColorReset in colored dashboard")
	}
}

func TestFormatQuotaDashboard_Nil(t *testing.T) {
	dash := FormatQuotaDashboard(nil, false)
	if dash != "" {
		t.Errorf("expected empty string for nil quota, got: %s", dash)
	}
}

func TestFormatCompactQuota(t *testing.T) {
	q := createSampleQuota()

	// Plain compact indicator
	compactPlain := FormatCompactQuota(q, false)
	if !strings.Contains(compactPlain, "52.0%") {
		t.Errorf("expected 52.0%% in compact quota, got: %s", compactPlain)
	}
	if !strings.Contains(compactPlain, "█") {
		t.Errorf("expected bar in compact quota, got: %s", compactPlain)
	}

	// Colored compact indicator
	compactColor := FormatCompactQuota(q, true)
	if !strings.Contains(compactColor, ColorBoldGreen) {
		t.Errorf("expected color in compact quota, got: %s", compactColor)
	}

	// Nil quota
	if FormatCompactQuota(nil, false) != "" {
		t.Errorf("expected empty string for nil quota")
	}
}

func TestFormatUsageTable(t *testing.T) {
	q1 := createSampleQuota()
	q2 := &AccountQuota{
		Email:       "user2@gmail.com",
		Gemini5h:    10.0,
		GeminiWeek:  25.0,
		LowestLimit: 10.0,
	}

	table := FormatUsageTable("user1@gmail.com", []*AccountQuota{q1, q2}, false)

	// Check table contains header
	if !strings.Contains(table, "Account") || !strings.Contains(table, "Gemini 5h") {
		t.Errorf("expected header columns in table, got: %s", table)
	}

	// Check accounts are listed
	if !strings.Contains(table, "user1@gmail.com") {
		t.Errorf("expected user1@gmail.com in table, got: %s", table)
	}
	if !strings.Contains(table, "user2@gmail.com") {
		t.Errorf("expected user2@gmail.com in table, got: %s", table)
	}

	// Check active tag on user1
	if !strings.Contains(table, "Active") {
		t.Errorf("expected Active indicator in table, got: %s", table)
	}

	// Check lowest percentages
	if !strings.Contains(table, "52.0%") || !strings.Contains(table, "10.0%") {
		t.Errorf("expected percentage values in table, got: %s", table)
	}
}

func TestParseUsageFlags(t *testing.T) {
	// Defaults
	opts := parseUsageFlags([]string{})
	if opts.All || opts.JSON || opts.TargetAccount != "" {
		t.Errorf("expected defaults, got: %+v", opts)
	}

	// --all
	opts = parseUsageFlags([]string{"--all"})
	if !opts.All || opts.JSON {
		t.Errorf("expected All=true, got: %+v", opts)
	}

	// --json
	opts = parseUsageFlags([]string{"--json"})
	if !opts.JSON || opts.All {
		t.Errorf("expected JSON=true, got: %+v", opts)
	}

	// Both --all and --json
	opts = parseUsageFlags([]string{"--all", "--json"})
	if !opts.All || !opts.JSON {
		t.Errorf("expected All=true and JSON=true, got: %+v", opts)
	}

	// Target account with email
	opts = parseUsageFlags([]string{"user@test.com", "--json"})
	if opts.TargetAccount != "user@test.com" || !opts.JSON {
		t.Errorf("expected TargetAccount and JSON, got: %+v", opts)
	}

	// Target account by index
	opts = parseUsageFlags([]string{"2"})
	if opts.TargetAccount != "2" {
		t.Errorf("expected TargetAccount '2', got: %+v", opts)
	}
}

func TestUsageJSON_SingleAccount(t *testing.T) {
	q := createSampleQuota()
	data, err := FormatQuotaJSON(q)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}

	if parsed["status"] != "ok" {
		t.Errorf("expected status 'ok', got: %v", parsed["status"])
	}
	if parsed["email"] != "user1@gmail.com" {
		t.Errorf("expected email 'user1@gmail.com', got: %v", parsed["email"])
	}
	if parsed["lowest_limit"] != 52.0 {
		t.Errorf("expected lowest_limit 52.0, got: %v", parsed["lowest_limit"])
	}
	if parsed["gemini_5h"] != 78.0 {
		t.Errorf("expected gemini_5h 78.0, got: %v", parsed["gemini_5h"])
	}
}

func TestUsageJSON_AllAccounts(t *testing.T) {
	q1 := createSampleQuota()
	q2 := &AccountQuota{
		Email:       "user2@gmail.com",
		Gemini5h:    100.0,
		LowestLimit: 100.0,
	}

	data, err := FormatUsageAllJSON("user1@gmail.com", []*AccountQuota{q1, q2})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}

	if parsed["status"] != "ok" {
		t.Errorf("expected status 'ok', got: %v", parsed["status"])
	}
	if parsed["active"] != "user1@gmail.com" {
		t.Errorf("expected active 'user1@gmail.com', got: %v", parsed["active"])
	}

	accounts, ok := parsed["accounts"].([]interface{})
	if !ok || len(accounts) != 2 {
		t.Fatalf("expected 2 accounts in JSON, got: %v", accounts)
	}

	firstAcc := accounts[0].(map[string]interface{})
	if firstAcc["email"] != "user1@gmail.com" || firstAcc["active"] != true {
		t.Errorf("expected first account user1 active, got: %+v", firstAcc)
	}
}

func TestFormatBucketLabel(t *testing.T) {
	b1 := QuotaBucket{Window: "5h", Name: "Five Hour Limit Remaining"}
	if formatBucketLabel(b1) != "5-Hour Limit" {
		t.Errorf("expected '5-Hour Limit', got %s", formatBucketLabel(b1))
	}

	b2 := QuotaBucket{Window: "weekly", Name: "Weekly Limit Remaining"}
	if formatBucketLabel(b2) != "Weekly Limit" {
		t.Errorf("expected 'Weekly Limit', got %s", formatBucketLabel(b2))
	}

	b3 := QuotaBucket{ID: "custom-pool", Name: "Custom Pool Model"}
	if formatBucketLabel(b3) != "Custom Pool Model" {
		t.Errorf("expected 'Custom Pool Model', got %s", formatBucketLabel(b3))
	}

	b4 := QuotaBucket{ID: "custom-fallback"}
	if formatBucketLabel(b4) != "custom-fallback" {
		t.Errorf("expected 'custom-fallback', got %s", formatBucketLabel(b4))
	}
}

func TestBucketSortKey(t *testing.T) {
	b5h := QuotaBucket{Window: "5h"}
	bWk := QuotaBucket{Window: "weekly"}
	bOther := QuotaBucket{Window: "daily"}

	if bucketSortKey(b5h) != 1 {
		t.Errorf("expected sort key 1 for 5h, got %d", bucketSortKey(b5h))
	}
	if bucketSortKey(bWk) != 2 {
		t.Errorf("expected sort key 2 for weekly, got %d", bucketSortKey(bWk))
	}
	if bucketSortKey(bOther) != 3 {
		t.Errorf("expected sort key 3 for other, got %d", bucketSortKey(bOther))
	}
}

func TestFormatQuotaDashboard_ReadyNow(t *testing.T) {
	q := &AccountQuota{
		Email: "user@test.com",
		Groups: []QuotaGroup{
			{
				Name: "Gemini",
				Buckets: []QuotaBucket{
					{
						ID:         "5h",
						Window:     "5h",
						Percentage: 10.0,
						ResetTime:  time.Now().Add(-1 * time.Minute), // past time -> ready now
					},
				},
			},
		},
	}

	dash := FormatQuotaDashboard(q, false)
	if !strings.Contains(dash, "Ready now") {
		t.Errorf("expected 'Ready now' in dashboard, got: %s", dash)
	}
}

func TestFormatQuotaJSON_Nil(t *testing.T) {
	data, err := FormatQuotaJSON(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(string(data), "error") {
		t.Errorf("expected error status in json for nil quota, got: %s", string(data))
	}
}

