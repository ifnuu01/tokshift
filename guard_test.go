package main

import (
	"strings"
	"testing"
	"time"
)

func TestEvaluateGuard_StayWhenQuotaHealthy(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "active@example.com"},
			{Email: "other@example.com"},
		},
	}

	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "active@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			if email == "active@example.com" {
				return &AccountQuota{
					Email:       "active@example.com",
					LowestLimit: 45.0,
					LastChecked: time.Now(),
				}, nil
			}
			return nil, nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionStay {
		t.Errorf("expected action %q, got %q", GuardActionStay, res.Action)
	}
	if res.CurrentLowestLimit != 45.0 {
		t.Errorf("expected current lowest limit 45.0, got %f", res.CurrentLowestLimit)
	}
	if res.TargetAccount != "" {
		t.Errorf("expected empty target account, got %s", res.TargetAccount)
	}
}

func TestEvaluateGuard_SwitchToBestAccount(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "user1@example.com"},
			{Email: "user2@example.com"},
			{Email: "user3@example.com"},
			{Email: "user4@example.com"},
		},
	}

	quotas := map[string]*AccountQuota{
		"user1@example.com": {Email: "user1@example.com", LowestLimit: 4.0},
		"user2@example.com": {Email: "user2@example.com", LowestLimit: 30.0},
		"user3@example.com": {Email: "user3@example.com", LowestLimit: 85.0},
		"user4@example.com": {Email: "user4@example.com", LowestLimit: 2.0},
	}

	switchedTo := ""
	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "user1@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			if q, ok := quotas[email]; ok {
				return q, nil
			}
			return nil, nil
		},
		SwitchAccount: func(email string) error {
			switchedTo = email
			return nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionSwitched {
		t.Errorf("expected action %q, got %q", GuardActionSwitched, res.Action)
	}
	if res.TargetAccount != "user3@example.com" {
		t.Errorf("expected target account user3@example.com, got %s", res.TargetAccount)
	}
	if res.TargetLowestLimit != 85.0 {
		t.Errorf("expected target lowest limit 85.0, got %f", res.TargetLowestLimit)
	}
	if switchedTo != "user3@example.com" {
		t.Errorf("expected switchedTo user3@example.com, got %s", switchedTo)
	}
}

func TestEvaluateGuard_DryRun(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "user1@example.com"},
			{Email: "user2@example.com"},
		},
	}

	quotas := map[string]*AccountQuota{
		"user1@example.com": {Email: "user1@example.com", LowestLimit: 4.0},
		"user2@example.com": {Email: "user2@example.com", LowestLimit: 60.0},
	}

	switchedTo := ""
	opts := GuardOptions{
		ThresholdPct: 5.0,
		DryRun:       true,
		ActiveEmail:  "user1@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			return quotas[email], nil
		},
		SwitchAccount: func(email string) error {
			switchedTo = email
			return nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionDryRun {
		t.Errorf("expected action %q, got %q", GuardActionDryRun, res.Action)
	}
	if !res.DryRun {
		t.Errorf("expected DryRun true")
	}
	if res.TargetAccount != "user2@example.com" {
		t.Errorf("expected target account user2@example.com, got %s", res.TargetAccount)
	}
	if switchedTo != "" {
		t.Errorf("expected switch NOT to be called in dry run, but switched to %s", switchedTo)
	}
}

func TestEvaluateGuard_AllAccountsExhausted(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "user1@example.com"},
			{Email: "user2@example.com"},
			{Email: "user3@example.com"},
		},
	}

	baseTime := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	resetUser1 := baseTime.Add(2 * time.Hour)
	resetUser2 := baseTime.Add(30 * time.Minute)
	resetUser3 := baseTime.Add(4 * time.Hour)

	quotas := map[string]*AccountQuota{
		"user1@example.com": {
			Email:       "user1@example.com",
			LowestLimit: 4.0,
			Groups: []QuotaGroup{
				{
					Name: "Gemini",
					Buckets: []QuotaBucket{
						{ID: "gemini-5h", Percentage: 4.0, ResetTime: resetUser1},
					},
				},
			},
		},
		"user2@example.com": {
			Email:       "user2@example.com",
			LowestLimit: 3.0,
			Groups: []QuotaGroup{
				{
					Name: "Gemini",
					Buckets: []QuotaBucket{
						{ID: "gemini-5h", Percentage: 3.0, ResetTime: resetUser2},
					},
				},
			},
		},
		"user3@example.com": {
			Email:       "user3@example.com",
			LowestLimit: 1.0,
			Groups: []QuotaGroup{
				{
					Name: "Gemini",
					Buckets: []QuotaBucket{
						{ID: "gemini-5h", Percentage: 1.0, ResetTime: resetUser3},
					},
				},
			},
		},
	}

	switched := false
	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "user1@example.com",
		Now:          func() time.Time { return baseTime },
		InspectQuota: func(email string) (*AccountQuota, error) {
			return quotas[email], nil
		},
		SwitchAccount: func(email string) error {
			switched = true
			return nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionExhausted {
		t.Errorf("expected action %q, got %q", GuardActionExhausted, res.Action)
	}
	if switched {
		t.Errorf("expected no switch when all accounts are exhausted")
	}
	if res.NearestResetAccount != "user2@example.com" {
		t.Errorf("expected nearest reset account user2@example.com, got %s", res.NearestResetAccount)
	}
	if !res.NearestResetTime.Equal(resetUser2) {
		t.Errorf("expected nearest reset time %v, got %v", resetUser2, res.NearestResetTime)
	}
	if !strings.Contains(res.Message, "user2@example.com") {
		t.Errorf("expected message to mention user2@example.com, got: %s", res.Message)
	}
}

func TestEvaluateGuard_CooldownFilter(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "user1@example.com"},
			{Email: "user2@example.com"},
			{Email: "user3@example.com"},
		},
	}

	quotas := map[string]*AccountQuota{
		"user1@example.com": {Email: "user1@example.com", LowestLimit: 4.0},
		"user2@example.com": {Email: "user2@example.com", LowestLimit: 95.0}, // in cooldown
		"user3@example.com": {Email: "user3@example.com", LowestLimit: 75.0}, // available
	}

	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "user1@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			return quotas[email], nil
		},
		IsCooldown: func(email string) bool {
			return email == "user2@example.com"
		},
		SwitchAccount: func(email string) error {
			return nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionSwitched {
		t.Errorf("expected action %q, got %q", GuardActionSwitched, res.Action)
	}
	// user2 has higher quota, but is in cooldown, so user3 must be selected
	if res.TargetAccount != "user3@example.com" {
		t.Errorf("expected target account user3@example.com, got %s", res.TargetAccount)
	}
}

func TestEvaluateGuard_SingleAccountInVault(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "onlyone@example.com"},
		},
	}

	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "onlyone@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			return &AccountQuota{
				Email:       "onlyone@example.com",
				LowestLimit: 2.0,
			}, nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionNoChange {
		t.Errorf("expected action %q, got %q", GuardActionNoChange, res.Action)
	}
	if !strings.Contains(res.Message, "no other accounts") {
		t.Errorf("expected message mentioning no other accounts, got: %s", res.Message)
	}
}

func TestEvaluateGuard_NilVault(t *testing.T) {
	_, err := EvaluateGuardWithOptions(nil, GuardOptions{})
	if err == nil {
		t.Errorf("expected error when vault is nil")
	}
}

func TestParseGuardFlags(t *testing.T) {
	// Defaults
	th, dry, json := parseGuardFlags([]string{})
	if th != 5.0 || dry != false || json != false {
		t.Errorf("expected defaults (5.0, false, false), got (%f, %v, %v)", th, dry, json)
	}

	// Space separated --threshold 12.5 --dry-run
	th, dry, json = parseGuardFlags([]string{"--threshold", "12.5", "--dry-run"})
	if th != 12.5 || dry != true || json != false {
		t.Errorf("expected (12.5, true, false), got (%f, %v, %v)", th, dry, json)
	}

	// Equal separated --threshold=20 --json
	th, dry, json = parseGuardFlags([]string{"--threshold=20", "--json"})
	if th != 20.0 || dry != false || json != true {
		t.Errorf("expected (20.0, false, true), got (%f, %v, %v)", th, dry, json)
	}
}

func TestEvaluateGuard_StaysWhenGeminiFlashHealthyEvenIfClaudeZero(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "flash_healthy@example.com"},
			{Email: "backup@example.com"},
		},
	}

	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "flash_healthy@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			if email == "flash_healthy@example.com" {
				return &AccountQuota{
					Email:       "flash_healthy@example.com",
					Gemini5h:    85.0, // Gemini Flash is healthy!
					Claude5h:    0.0,  // Claude is exhausted
					LowestLimit: 0.0,  // Lowest limit is 0
					LastChecked: time.Now(),
				}, nil
			}
			return &AccountQuota{
				Email:       "backup@example.com",
				Gemini5h:    100.0,
				Claude5h:    100.0,
				LowestLimit: 100.0,
				LastChecked: time.Now(),
			}, nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Must STAY because Gemini Flash is 85% > 5% threshold
	if res.Action != GuardActionStay {
		t.Errorf("expected GuardActionStay when Gemini Flash is healthy, got %q (switched prematurely!)", res.Action)
	}
	if !strings.Contains(res.Message, "Gemini Flash") {
		t.Errorf("expected message mentioning Gemini Flash, got: %s", res.Message)
	}
}

func TestEvaluateGuard_SwitchesWhenGeminiFlashExhausted(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "flash_empty@example.com"},
			{Email: "candidate_high_gemini@example.com"},
			{Email: "candidate_high_claude@example.com"},
		},
	}

	quotas := map[string]*AccountQuota{
		"flash_empty@example.com": {
			Email:       "flash_empty@example.com",
			Gemini5h:    2.0, // Gemini Flash exhausted (<= 5%)
			Claude5h:    100.0,
			LowestLimit: 2.0,
		},
		"candidate_high_gemini@example.com": {
			Email:       "candidate_high_gemini@example.com",
			Gemini5h:    95.0, // High Gemini Flash capacity
			Claude5h:    10.0,
			LowestLimit: 10.0,
		},
		"candidate_high_claude@example.com": {
			Email:       "candidate_high_claude@example.com",
			Gemini5h:    40.0,
			Claude5h:    100.0,
			LowestLimit: 40.0,
		},
	}

	switchedTo := ""
	opts := GuardOptions{
		ThresholdPct: 5.0,
		ActiveEmail:  "flash_empty@example.com",
		InspectQuota: func(email string) (*AccountQuota, error) {
			if q, ok := quotas[email]; ok {
				return q, nil
			}
			return nil, nil
		},
		SwitchAccount: func(email string) error {
			switchedTo = email
			return nil
		},
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.Action != GuardActionSwitched {
		t.Fatalf("expected GuardActionSwitched, got %q", res.Action)
	}

	// Must switch to candidate_high_gemini because Gemini Flash capacity is 95%
	if res.TargetAccount != "candidate_high_gemini@example.com" {
		t.Errorf("expected switch to candidate_high_gemini@example.com (Gemini 95%%), got %s", res.TargetAccount)
	}
	if switchedTo != "candidate_high_gemini@example.com" {
		t.Errorf("expected switchedTo candidate_high_gemini@example.com, got %s", switchedTo)
	}
}






