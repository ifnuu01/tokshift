package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type GuardAction string

const (
	GuardActionStay      GuardAction = "stay"
	GuardActionSwitched  GuardAction = "switched"
	GuardActionDryRun    GuardAction = "dry_run"
	GuardActionExhausted GuardAction = "exhausted"
	GuardActionNoChange  GuardAction = "no_change"
)

type GuardOptions struct {
	ThresholdPct  float64
	DryRun        bool
	ActiveEmail   string
	InspectQuota  func(email string) (*AccountQuota, error)
	SwitchAccount func(email string) error
	IsCooldown    func(email string) bool
	Now           func() time.Time
}

type GuardResult struct {
	Action              GuardAction    `json:"action"`
	CurrentAccount      string         `json:"current_account"`
	CurrentLowestLimit  float64        `json:"current_lowest_limit"`
	CurrentGeminiFlash  float64        `json:"current_gemini_flash,omitempty"`
	ThresholdPct        float64        `json:"threshold_pct"`
	TargetAccount       string         `json:"target_account,omitempty"`
	TargetLowestLimit   float64        `json:"target_lowest_limit,omitempty"`
	TargetGeminiFlash   float64        `json:"target_gemini_flash,omitempty"`
	DryRun              bool           `json:"dry_run"`
	NearestResetAccount string         `json:"nearest_reset_account,omitempty"`
	NearestResetTime    time.Time      `json:"nearest_reset_time,omitempty"`
	Message             string         `json:"message"`
	EvaluatedAccounts   []AccountQuota `json:"evaluated_accounts,omitempty"`
}

// effectiveGeminiFlashQuota extracts the Gemini Flash (5-Hour) percentage.
// Gemini Flash is the core workhorse model in Antigravity CLI for code editing and agent reasoning.
// When Gemini5h is set, it uses Gemini5h; if unpopulated (minimal mocks), it uses LowestLimit.
func effectiveGeminiFlashQuota(q *AccountQuota) float64 {
	if q == nil {
		return 0.0
	}
	if q.Gemini5h > 0 {
		return q.Gemini5h
	}
	return q.LowestLimit
}

func EvaluateGuard(vault *Vault, thresholdPct float64) (*GuardResult, error) {
	return EvaluateGuardWithOptions(vault, GuardOptions{
		ThresholdPct: thresholdPct,
	})
}

func EvaluateGuardWithOptions(vault *Vault, opts GuardOptions) (*GuardResult, error) {
	if vault == nil {
		return nil, fmt.Errorf("vault cannot be nil")
	}

	threshold := opts.ThresholdPct
	if threshold <= 0 {
		threshold = 5.0
	}

	activeEmail := opts.ActiveEmail
	if activeEmail == "" {
		activeEmail = getActiveCLIEmail()
	}

	inspect := opts.InspectQuota
	if inspect == nil {
		inspect = func(email string) (*AccountQuota, error) {
			return InspectAccountQuota(vault, email)
		}
	}

	currentQuota, err := inspect(activeEmail)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect active account quota: %w", err)
	}
	if currentQuota == nil {
		return nil, fmt.Errorf("active account quota not found")
	}

	currentFlash := effectiveGeminiFlashQuota(currentQuota)
	if currentFlash > threshold {
		return &GuardResult{
			Action:             GuardActionStay,
			CurrentAccount:     activeEmail,
			CurrentLowestLimit: currentQuota.LowestLimit,
			CurrentGeminiFlash: currentFlash,
			ThresholdPct:       threshold,
			Message:            fmt.Sprintf("Active account %s has sufficient Gemini Flash quota (%.1f%% > %.1f%% threshold)", activeEmail, currentFlash, threshold),
			EvaluatedAccounts:  []AccountQuota{*currentQuota},
		}, nil
	}

	if len(vault.Accounts) <= 1 {
		return &GuardResult{
			Action:             GuardActionNoChange,
			CurrentAccount:     activeEmail,
			CurrentLowestLimit: currentQuota.LowestLimit,
			CurrentGeminiFlash: currentFlash,
			ThresholdPct:       threshold,
			DryRun:             opts.DryRun,
			Message:            fmt.Sprintf("Active account %s is low on Gemini Flash quota (%.1f%% <= %.1f%%), but no other accounts exist in vault.", activeEmail, currentFlash, threshold),
			EvaluatedAccounts:  []AccountQuota{*currentQuota},
		}, nil
	}

	evaluated := []AccountQuota{*currentQuota}
	var candidates []AccountQuota

	for _, acc := range vault.Accounts {
		if strings.EqualFold(acc.Email, activeEmail) {
			continue
		}

		q, err := inspect(acc.Email)
		if err != nil || q == nil {
			continue
		}
		evaluated = append(evaluated, *q)

		if opts.IsCooldown != nil && opts.IsCooldown(acc.Email) {
			continue
		}

		if effectiveGeminiFlashQuota(q) > threshold {
			candidates = append(candidates, *q)
		}
	}

	if len(candidates) > 0 {
		sort.Slice(candidates, func(i, j int) bool {
			fI := effectiveGeminiFlashQuota(&candidates[i])
			fJ := effectiveGeminiFlashQuota(&candidates[j])
			if fI != fJ {
				return fI > fJ
			}
			return candidates[i].CalculateWeightedPercentage() > candidates[j].CalculateWeightedPercentage()
		})

		best := candidates[0]
		bestFlash := effectiveGeminiFlashQuota(&best)

		if opts.DryRun {
			return &GuardResult{
				Action:             GuardActionDryRun,
				CurrentAccount:     activeEmail,
				CurrentLowestLimit: currentQuota.LowestLimit,
				CurrentGeminiFlash: currentFlash,
				ThresholdPct:       threshold,
				TargetAccount:      best.Email,
				TargetLowestLimit:  best.LowestLimit,
				TargetGeminiFlash:  bestFlash,
				DryRun:             true,
				Message:            fmt.Sprintf("[DRY-RUN] Gemini Flash exhausted (%.1f%% <= %.1f%%). Would switch to best account %s (%.1f%%)", currentFlash, threshold, best.Email, bestFlash),
				EvaluatedAccounts:  evaluated,
			}, nil
		}

		if opts.SwitchAccount != nil {
			if err := opts.SwitchAccount(best.Email); err != nil {
				return nil, fmt.Errorf("failed to switch to best account %s: %w", best.Email, err)
			}
		} else {
			runSwitchWithSource(vault, best.Email, false, "guard")
		}

		return &GuardResult{
			Action:             GuardActionSwitched,
			CurrentAccount:     activeEmail,
			CurrentLowestLimit: currentQuota.LowestLimit,
			CurrentGeminiFlash: currentFlash,
			ThresholdPct:       threshold,
			TargetAccount:      best.Email,
			TargetLowestLimit:  best.LowestLimit,
			TargetGeminiFlash:  bestFlash,
			DryRun:             false,
			Message:            fmt.Sprintf("Switched from %s (Gemini Flash: %.1f%%) to best account %s (Gemini Flash: %.1f%%)", activeEmail, currentFlash, best.Email, bestFlash),
			EvaluatedAccounts:  evaluated,
		}, nil
	}

	// All accounts are exhausted or under threshold. Find nearest reset time.
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}

	var nearestEmail string
	var nearestReset time.Time

	for _, eq := range evaluated {
		for _, g := range eq.Groups {
			for _, b := range g.Buckets {
				if b.ResetTime.IsZero() {
					continue
				}
				if b.ResetTime.After(now) {
					if nearestReset.IsZero() || b.ResetTime.Before(nearestReset) {
						nearestReset = b.ResetTime
						nearestEmail = eq.Email
					}
				}
			}
		}
	}

	var msg string
	if !nearestReset.IsZero() && nearestEmail != "" {
		msg = fmt.Sprintf("All accounts are exhausted (<= %.1f%%). Nearest reset is %s at %s (%s)",
			threshold, nearestEmail, nearestReset.Format(time.RFC3339), FormatTimeUntil(nearestReset))
	} else {
		msg = fmt.Sprintf("All accounts are exhausted (<= %.1f%%). No reset time information available.", threshold)
	}

	return &GuardResult{
		Action:              GuardActionExhausted,
		CurrentAccount:      activeEmail,
		CurrentLowestLimit:  currentQuota.LowestLimit,
		ThresholdPct:        threshold,
		DryRun:              opts.DryRun,
		NearestResetAccount: nearestEmail,
		NearestResetTime:    nearestReset,
		Message:             msg,
		EvaluatedAccounts:   evaluated,
	}, nil
}

var inspectLock sync.Mutex


func parseGuardFlags(args []string) (threshold float64, dryRun bool, isJSON bool) {
	threshold = 5.0
	for i := 0; i < len(args); i++ {
		arg := strings.ToLower(args[i])
		if arg == "--dry-run" {
			dryRun = true
		} else if arg == "--json" {
			isJSON = true
		} else if arg == "--threshold" && i+1 < len(args) {
			if val, err := strconv.ParseFloat(args[i+1], 64); err == nil && val > 0 {
				threshold = val
			}
			i++
		} else if strings.HasPrefix(arg, "--threshold=") {
			parts := strings.SplitN(args[i], "=", 2)
			if len(parts) == 2 {
				if val, err := strconv.ParseFloat(parts[1], 64); err == nil && val > 0 {
					threshold = val
				}
			}
		}
	}
	return
}

func RunGuardCommand(vault *Vault, args []string) {
	threshold, dryRun, isJSON := parseGuardFlags(args)

	if !isJSON {
		fmt.Printf("%s[GUARD]%s Evaluating quota guard (Threshold: %s%.1f%%%s)...\n",
			ColorBoldCyan, ColorReset, ColorBoldYellow, threshold, ColorReset)
	}

	opts := GuardOptions{
		ThresholdPct: threshold,
		DryRun:       dryRun,
	}

	res, err := EvaluateGuardWithOptions(vault, opts)
	if err != nil {
		if isJSON {
			out, _ := json.Marshal(map[string]interface{}{
				"status":  "error",
				"message": err.Error(),
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s %v\n", ColorBoldRed, ColorReset, err)
		}
		return
	}

	if isJSON {
		status := "ok"
		if res.Action == GuardActionExhausted {
			status = "warning"
		}
		resMap := map[string]interface{}{
			"status":               status,
			"action":               res.Action,
			"current_account":      res.CurrentAccount,
			"current_lowest_limit": res.CurrentLowestLimit,
			"threshold_pct":        res.ThresholdPct,
			"dry_run":              res.DryRun,
			"message":              res.Message,
		}
		if res.TargetAccount != "" {
			resMap["target_account"] = res.TargetAccount
			resMap["target_lowest_limit"] = res.TargetLowestLimit
		}
		if !res.NearestResetTime.IsZero() {
			resMap["nearest_reset_account"] = res.NearestResetAccount
			resMap["nearest_reset_time"] = res.NearestResetTime.Format(time.RFC3339)
		}
		out, _ := json.MarshalIndent(resMap, "", "  ")
		fmt.Println(string(out))
		return
	}

	// Formatted human-readable output
	switch res.Action {
	case GuardActionStay:
		bar := FormatProgressBar(res.CurrentLowestLimit, 10, true)
		fmt.Printf("  Active Account : %s%s%s\n", ColorBoldGreen, res.CurrentAccount, ColorReset)
		fmt.Printf("  Lowest Quota   : %s\n", bar)
		fmt.Printf("  Status         : %sHealthy (%.1f%% > %.1f%% threshold). No switch needed.%s\n\n",
			ColorGreen, res.CurrentLowestLimit, res.ThresholdPct, ColorReset)
	case GuardActionSwitched:
		fmt.Printf("  Active Account : %s%s%s (%.1f%% <= %.1f%%)\n",
			ColorYellow, res.CurrentAccount, ColorReset, res.CurrentLowestLimit, res.ThresholdPct)
		fmt.Printf("  Action         : %sAuto-switched to best account %s%s%s (%.1f%% available)%s\n\n",
			ColorBoldGreen, ColorBoldCyan, res.TargetAccount, ColorBoldGreen, res.TargetLowestLimit, ColorReset)
	case GuardActionDryRun:
		fmt.Printf("  Active Account : %s%s%s (%.1f%% <= %.1f%%)\n",
			ColorYellow, res.CurrentAccount, ColorReset, res.CurrentLowestLimit, res.ThresholdPct)
		fmt.Printf("  Target Account : %s%s%s (%.1f%% available)\n",
			ColorBoldCyan, res.TargetAccount, ColorReset, res.TargetLowestLimit)
		fmt.Printf("  %s[DRY-RUN]%s Would switch to %s%s%s (credentials not changed).\n\n",
			ColorBoldYellow, ColorReset, ColorBoldCyan, res.TargetAccount, ColorReset)
	case GuardActionExhausted:
		fmt.Printf("  Active Account : %s%s%s (%.1f%% <= %.1f%%)\n",
			ColorBoldRed, res.CurrentAccount, ColorReset, res.CurrentLowestLimit, res.ThresholdPct)
		fmt.Printf("  %s[WARNING]%s All accounts in vault are exhausted or below threshold!\n",
			ColorBoldRed, ColorReset)
		if !res.NearestResetTime.IsZero() {
			fmt.Printf("  Nearest Reset  : %s%s%s at %s (%s)\n\n",
				ColorBoldYellow, res.NearestResetAccount, ColorReset,
				res.NearestResetTime.Format("15:04:05"), FormatTimeUntil(res.NearestResetTime))
		} else {
			fmt.Printf("  Nearest Reset  : None detected.\n\n")
		}
	case GuardActionNoChange:
		fmt.Printf("  Active Account : %s%s%s (%.1f%% <= %.1f%%)\n",
			ColorBoldRed, res.CurrentAccount, ColorReset, res.CurrentLowestLimit, res.ThresholdPct)
		fmt.Printf("  %s[WARNING]%s No other accounts found in vault to switch to.\n\n",
			ColorBoldYellow, ColorReset)
	}
}

