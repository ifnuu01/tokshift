package main

import (
	"strings"
	"testing"
	"time"
)

func TestCalculateAccountScore(t *testing.T) {
	tests := []struct {
		name     string
		quota    *AccountQuota
		expected float64
	}{
		{
			name:     "Nil Quota",
			quota:    nil,
			expected: 0.0,
		},
		{
			name: "Perfect Quota (100%)",
			quota: &AccountQuota{
				Gemini5h:    100.0,
				Claude5h:    100.0,
				GeminiWeek:  100.0,
				LowestLimit: 100.0,
			},
			expected: 100.0,
		},
		{
			name: "Exhausted Quota (0%)",
			quota: &AccountQuota{
				Gemini5h:    0.0,
				Claude5h:    0.0,
				GeminiWeek:  0.0,
				LowestLimit: 0.0,
			},
			expected: 0.0,
		},
		{
			name: "Weighted Composite Calculation",
			quota: &AccountQuota{
				Gemini5h:    80.0, // 80 * 0.45 = 36.0
				Claude5h:    60.0, // 60 * 0.40 = 24.0
				GeminiWeek:  90.0, // 90 * 0.15 = 13.5
				LowestLimit: 60.0,
			},
			expected: 73.5, // 36 + 24 + 13.5 = 73.5
		},
		{
			name: "Gemini High vs Claude High Weight Comparison",
			// Gemini weight is 45% while Claude is 40%
			quota: &AccountQuota{
				Gemini5h:    90.0, // 90 * 0.45 = 40.5
				Claude5h:    30.0, // 30 * 0.40 = 12.0
				GeminiWeek:  50.0, // 50 * 0.15 = 7.5
				LowestLimit: 30.0,
			},
			expected: 60.0, // 40.5 + 12.0 + 7.5 = 60.0
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := CalculateAccountScore(tt.quota)
			if score != tt.expected {
				t.Errorf("CalculateAccountScore() = %.1f, want %.1f", score, tt.expected)
			}
		})
	}

	// Direct assertion: Gemini high (90/30) vs Claude high (30/90) with same weekly (50)
	qGeminiHigh := &AccountQuota{Gemini5h: 90.0, Claude5h: 30.0, GeminiWeek: 50.0, LowestLimit: 30.0}
	qClaudeHigh := &AccountQuota{Gemini5h: 30.0, Claude5h: 90.0, GeminiWeek: 50.0, LowestLimit: 30.0}
	scoreGeminiHigh := CalculateAccountScore(qGeminiHigh) // 60.0
	scoreClaudeHigh := CalculateAccountScore(qClaudeHigh) // (30*0.45)+(90*0.40)+(50*0.15) = 13.5+36+7.5 = 57.0

	if scoreGeminiHigh <= scoreClaudeHigh {
		t.Errorf("expected Gemini high score (%.1f) > Claude high score (%.1f) due to 0.45 vs 0.40 weight", scoreGeminiHigh, scoreClaudeHigh)
	}
}

func TestIsAccountValid(t *testing.T) {
	if IsAccountValid(nil) {
		t.Error("expected false for nil account")
	}

	accWithRefresh := &Account{
		Email:        "user@gmail.com",
		RefreshToken: "refresh-token-123",
	}
	if !IsAccountValid(accWithRefresh) {
		t.Error("expected true for account with refresh token")
	}

	accWithValidAccess := &Account{
		Email:       "user@gmail.com",
		AccessToken: "access-token-123",
		Expiry:      time.Now().Add(10 * time.Minute),
	}
	if !IsAccountValid(accWithValidAccess) {
		t.Error("expected true for unexpired access token")
	}

	accExpired := &Account{
		Email:       "expired@gmail.com",
		AccessToken: "expired-access",
		Expiry:      time.Now().Add(-10 * time.Minute),
	}
	if IsAccountValid(accExpired) {
		t.Error("expected false for expired access token without refresh token")
	}

	accEmpty := &Account{Email: "empty@gmail.com"}
	if IsAccountValid(accEmpty) {
		t.Error("expected false for account without any tokens")
	}
}

func TestFindBestAccount(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "acc1@gmail.com", RefreshToken: "tok1"},
			{Email: "acc2@gmail.com", RefreshToken: "tok2"},
			{Email: "acc3@gmail.com", RefreshToken: "tok3"},
			{
				Email:        "expired@gmail.com",
				AccessToken:  "old-token",
				Expiry:       time.Now().Add(-1 * time.Hour), // expired, no refresh token
			},
			{Email: "zero@gmail.com", RefreshToken: "tok_zero"},
		},
	}

	quotas := map[string]*AccountQuota{
		"acc1@gmail.com": {
			Gemini5h:    40.0,
			Claude5h:    30.0,
			GeminiWeek:  50.0,
			LowestLimit: 30.0,
		},
		"acc2@gmail.com": {
			Gemini5h:    95.0,
			Claude5h:    90.0,
			GeminiWeek:  98.0,
			LowestLimit: 90.0,
		},
		"acc3@gmail.com": {
			Gemini5h:    10.0,
			Claude5h:    5.0,
			GeminiWeek:  20.0,
			LowestLimit: 5.0,
		},
		"expired@gmail.com": {
			Gemini5h:    100.0,
			Claude5h:    100.0,
			GeminiWeek:  100.0,
			LowestLimit: 100.0,
		},
		"zero@gmail.com": {
			Gemini5h:    0.0,
			Claude5h:    0.0,
			GeminiWeek:  0.0,
			LowestLimit: 0.0,
		},
	}

	// Scenario 1: Best account selection without exclusion (acc2 has highest score)
	best, score, err := FindBestAccount(vault, quotas, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if best.Email != "acc2@gmail.com" {
		t.Errorf("expected acc2@gmail.com, got %s", best.Email)
	}
	if score < 90.0 {
		t.Errorf("expected score > 90, got %.1f", score)
	}

	// Scenario 2: Exclude acc2 (currently active), should select acc1 (second best valid account)
	best2, _, err := FindBestAccount(vault, quotas, "acc2@gmail.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if best2.Email != "acc1@gmail.com" {
		t.Errorf("expected acc1@gmail.com, got %s", best2.Email)
	}

	// Scenario 3: Expired account must NOT be selected even with 100% quota
	for _, acc := range []Account{{Email: "expired@gmail.com", AccessToken: "old", Expiry: time.Now().Add(-1 * time.Hour)}} {
		vaultExpiredOnly := &Vault{Accounts: []Account{acc}}
		_, _, err := FindBestAccount(vaultExpiredOnly, quotas, "")
		if err == nil {
			t.Error("expected error when all accounts are expired, but got none")
		}
	}

	// Scenario 4: Zero-quota account must NOT be selected
	vaultZeroOnly := &Vault{Accounts: []Account{{Email: "zero@gmail.com", RefreshToken: "tok"}}}
	_, _, err = FindBestAccount(vaultZeroOnly, quotas, "")
	if err == nil {
		t.Error("expected error when all accounts have 0 quota, but got none")
	}
}

func TestIsQuotaCritical(t *testing.T) {
	if IsQuotaCritical(nil, 10.0) {
		t.Error("expected false for nil quota")
	}

	qCritical := &AccountQuota{LowestLimit: 8.5}
	if !IsQuotaCritical(qCritical, 10.0) {
		t.Error("expected true for 8.5% < 10.0%")
	}

	qCriticalExact := &AccountQuota{LowestLimit: 8.2}
	if !IsQuotaCritical(qCriticalExact, 10.0) {
		t.Error("expected true for 8.2% < 10.0%")
	}

	qHealthy := &AccountQuota{LowestLimit: 45.0}
	if IsQuotaCritical(qHealthy, 10.0) {
		t.Error("expected false for 45.0% >= 10.0%")
	}
}

func TestFormatBestNotificationBanner(t *testing.T) {
	banner := FormatBestNotificationBanner("user@gmail.com", 94.2)
	if !strings.Contains(banner, "user@gmail.com") {
		t.Errorf("expected banner to contain email, got: %s", banner)
	}
	if !strings.Contains(banner, "94.2%") {
		t.Errorf("expected banner to contain score 94.2%%, got: %s", banner)
	}
}