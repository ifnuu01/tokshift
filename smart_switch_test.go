package main

import (
	"testing"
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := CalculateAccountScore(tt.quota)
			if score != tt.expected {
				t.Errorf("CalculateAccountScore() = %.1f, want %.1f", score, tt.expected)
			}
		})
	}
}

func TestFindBestAccount(t *testing.T) {
	vault := &Vault{
		Accounts: []Account{
			{Email: "acc1@gmail.com"},
			{Email: "acc2@gmail.com"},
			{Email: "acc3@gmail.com"},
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
	}

	// Scenario 1: Best account selection without exclusion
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

	// Scenario 2: Exclude acc2 (currently active), should select acc1 (second best)
	best2, _, err := FindBestAccount(vault, quotas, "acc2@gmail.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if best2.Email != "acc1@gmail.com" {
		t.Errorf("expected acc1@gmail.com, got %s", best2.Email)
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

	qHealthy := &AccountQuota{LowestLimit: 45.0}
	if IsQuotaCritical(qHealthy, 10.0) {
		t.Error("expected false for 45.0% >= 10.0%")
	}
}