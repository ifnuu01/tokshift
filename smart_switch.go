package main

import (
	"fmt"
	"math"
	"strings"
)

// DefaultCriticalQuotaThreshold is the minimum percentage below which an alert is raised.
const DefaultCriticalQuotaThreshold = 10.0

// CalculateAccountScore computes a composite availability score (0.0 to 100.0) for an account.
// Weights:
//   - Gemini 5-Hour Limit:  45% (High importance for short-term tasks)
//   - Claude 5-Hour Limit:  40% (High importance for complex reasoning)
//   - Gemini Weekly Limit:  15% (Long-term buffer)
func CalculateAccountScore(q *AccountQuota) float64 {
	if q == nil {
		return 0.0
	}

	// If lowest limit is exhausted or negative, score is zero
	if q.LowestLimit <= 0.0 && q.Gemini5h <= 0.0 && q.Claude5h <= 0.0 {
		return 0.0
	}

	// Calculate weighted composite score
	score := (q.Gemini5h * 0.45) + (q.Claude5h * 0.40) + (q.GeminiWeek * 0.15)

	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0.0
	}

	if score > 100.0 {
		score = 100.0
	}
	if score < 0.0 {
		score = 0.0
	}

	return math.Round(score*10) / 10
}

// FindBestAccount evaluates all accounts in the vault against their quotas and
// returns the account with the highest score.
// If excludeEmail is provided, other accounts are preferred unless no alternative exists.
func FindBestAccount(vault *Vault, quotas map[string]*AccountQuota, excludeEmail string) (*Account, float64, error) {
	if vault == nil || len(vault.Accounts) == 0 {
		return nil, 0.0, fmt.Errorf("no accounts in vault")
	}

	var bestCandidate *Account
	var bestScore float64 = -1.0

	var fallbackCandidate *Account
	var fallbackScore float64 = -1.0

	for i := range vault.Accounts {
		acc := &vault.Accounts[i]
		var q *AccountQuota
		if quotas != nil {
			q = quotas[acc.Email]
		}

		score := CalculateAccountScore(q)

		isExcluded := strings.EqualFold(acc.Email, excludeEmail)
		if isExcluded {
			if score > fallbackScore {
				fallbackScore = score
				fallbackCandidate = acc
			}
			continue
		}

		if score > bestScore {
			bestScore = score
			bestCandidate = acc
		}
	}

	// If a candidate other than excluded exists and has a non-zero score, return it
	if bestCandidate != nil && bestScore > 0.0 {
		return bestCandidate, bestScore, nil
	}

	// If all other candidates have 0 score or none exist, consider the non-excluded candidate anyway
	if bestCandidate != nil {
		return bestCandidate, bestScore, nil
	}

	// Fallback to excluded if no other candidate exists
	if fallbackCandidate != nil {
		return fallbackCandidate, fallbackScore, nil
	}

	return nil, 0.0, fmt.Errorf("unable to evaluate accounts")
}

// IsQuotaCritical checks whether the account's lowest remaining limit has fallen below the critical threshold.
func IsQuotaCritical(q *AccountQuota, threshold float64) bool {
	if q == nil {
		return false
	}
	if threshold <= 0.0 {
		threshold = DefaultCriticalQuotaThreshold
	}
	return q.LowestLimit < threshold
}

// FormatScoreBadge formats the composite score into an ANSI-styled badge.
func FormatScoreBadge(score float64) string {
	color := ColorBoldGreen
	if score < 30.0 {
		color = ColorBoldRed
	} else if score < 60.0 {
		color = ColorBoldYellow
	}
	return fmt.Sprintf("%s[SCORE: %.1f%%]%s", color, score, ColorReset)
}