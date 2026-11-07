package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

// DefaultCriticalQuotaThreshold is the minimum percentage below which an alert is raised.
const DefaultCriticalQuotaThreshold = 10.0

// IsAccountValid checks if an account has valid credentials (refresh token or non-expired access token).
func IsAccountValid(acc *Account) bool {
	if acc == nil {
		return false
	}
	// An account with a refresh token can always obtain a fresh access token
	if strings.TrimSpace(acc.RefreshToken) != "" {
		return true
	}
	// Without a refresh token, check if access token exists and has not expired
	if strings.TrimSpace(acc.AccessToken) != "" && !acc.Expiry.IsZero() && acc.Expiry.After(time.Now()) {
		return true
	}
	return false
}

// CalculateAccountScore computes a composite availability score (0.0 to 100.0) for an account.
// Weights with Argon present:
//   - Gemini 5-Hour: 40% (Daily coding velocity)
//   - Gemini Weekly: 30% (Account weekly tier baseline)
//   - Gemini 4 Argon: 15% (Dedicated reasoning model bucket)
//   - Claude & GPT 5-Hour: 10% (Secondary burst)
//   - Claude & GPT Weekly:  5% (Secondary weekly buffer)
// When Argon is not present, falls back to classic 45% / 40% / 15% weights.
func CalculateAccountScore(q *AccountQuota) float64 {
	if q == nil {
		return 0.0
	}

	// If lowest limit is exhausted or major limits are zero, score is zero
	if q.LowestLimit <= 0.0 && q.Gemini5h <= 0.0 && q.Claude5h <= 0.0 {
		return 0.0
	}

	// Calculate weighted composite score
	var score float64
	if q.HasArgon() {
		score = (q.Gemini5h * 0.40) + (q.GeminiWeek * 0.30) + (q.ArgonWeek * 0.15) + (q.Claude5h * 0.10) + (q.ClaudeWeek * 0.05)
	} else {
		score = (q.Gemini5h * 0.45) + (q.Claude5h * 0.40) + (q.GeminiWeek * 0.15)
	}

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
// Accounts with invalid/expired tokens or 0% quota are ignored.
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

		// Ignore accounts with invalid or expired tokens
		if !IsAccountValid(acc) {
			continue
		}

		var q *AccountQuota
		if quotas != nil {
			q = quotas[acc.Email]
		}

		score := CalculateAccountScore(q)
		// Ignore accounts with 0% quota
		if score <= 0.0 {
			continue
		}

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

	// Fallback to excluded if no other valid candidate exists
	if fallbackCandidate != nil && fallbackScore > 0.0 {
		return fallbackCandidate, fallbackScore, nil
	}

	return nil, 0.0, fmt.Errorf("no valid account available with remaining quota")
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

// FormatBestNotificationBanner renders a visual green banner confirming switch to the best account.
func FormatBestNotificationBanner(email string, score float64) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldGreen, ColorReset))
	sb.WriteString(fmt.Sprintf("%s│%s  ★  SMART FAILOVER: SWITCHED TO BEST ACCOUNT             %s│%s\n", ColorBoldGreen, ColorBold, ColorBoldGreen, ColorReset))
	sb.WriteString(fmt.Sprintf("%s│%s     Switched to %-33s (Score: %5.1f%%) %s│%s\n", ColorBoldGreen, ColorReset, email, score, ColorBoldGreen, ColorReset))
	sb.WriteString(fmt.Sprintf("%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldGreen, ColorReset))
	return sb.String()
}

// RunBestCommand finds the best available account and switches to it.
func RunBestCommand(vault *Vault, args []string) {
	isJSON := hasFlag(args, "--json")

	if vault == nil || len(vault.Accounts) == 0 {
		if isJSON {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": "no accounts in vault",
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s No accounts in vault. Run 'agy-switch sync' or 'agy-switch add'.\n", ColorBoldRed, ColorReset)
		}
		return
	}

	activeEmail := getActiveCLIEmail()
	if !isJSON {
		fmt.Printf("%s[SMART-FAILOVER]%s Inspecting vault quotas to find best account...\n", ColorCyan, ColorReset)
	}

	quotas, err := InspectAllAccountQuotas(vault)
	if err != nil {
		if qc, cErr := LoadQuotaCache(); cErr == nil && qc != nil {
			quotas = make(map[string]*AccountQuota)
			for email, q := range qc.Entries {
				qCopy := q
				quotas[email] = &qCopy
			}
		}
	}

	best, score, err := FindBestAccount(vault, quotas, activeEmail)
	if err != nil {
		if isJSON {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": err.Error(),
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s %v\n", ColorBoldRed, ColorReset, err)
		}
		return
	}

	// If already on the best account
	if strings.EqualFold(best.Email, activeEmail) {
		if isJSON {
			out, _ := json.Marshal(map[string]interface{}{
				"status":  "ok",
				"action":  "stay",
				"email":   best.Email,
				"score":   score,
				"message": fmt.Sprintf("Current account %s is already the best available account (Score: %.1f%%)", best.Email, score),
			})
			fmt.Println(string(out))
		} else {
			fmt.Println()
			fmt.Printf("%s✦ Active account %s%s%s is already the best available account (Score: %s%.1f%%%s).%s\n\n",
				ColorBold, ColorBoldGreen, best.Email, ColorBold, ColorBoldGreen, score, ColorBold, ColorReset)
		}
		return
	}

	// Perform switch
	runSwitchWithSource(vault, best.Email, isJSON, "smart-switch")

	if !isJSON {
		fmt.Print(FormatBestNotificationBanner(best.Email, score))
	}
}