package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type QuotaBucket struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description,omitempty"`
	Window            string    `json:"window"` // "5h", "weekly", etc.
	RemainingFraction float64   `json:"remaining_fraction"`
	Percentage        float64   `json:"percentage"` // derived: RemainingFraction * 100
	ResetTime         time.Time `json:"reset_time"`
}

type QuotaGroup struct {
	Name        string        `json:"name"` // e.g. "Gemini Models", "Claude and GPT models"
	Description string        `json:"description,omitempty"`
	Buckets     []QuotaBucket `json:"buckets"`
}

type AccountQuota struct {
	Email       string       `json:"email"`
	Groups      []QuotaGroup `json:"groups"`
	Gemini5h    float64      `json:"gemini_5h"`     // 0.0 - 100.0%
	GeminiWeek  float64      `json:"gemini_weekly"` // 0.0 - 100.0%
	ArgonWeek   float64      `json:"argon_weekly"`  // 0.0 - 100.0%
	Claude5h    float64      `json:"claude_5h"`     // 0.0 - 100.0%
	ClaudeWeek  float64      `json:"claude_weekly"` // 0.0 - 100.0%
	LowestLimit float64      `json:"lowest_limit"`  // Min percentage across all active buckets
	LastChecked time.Time    `json:"last_checked"`
}

// HasArgon reports whether the account has a Gemini 4 Argon quota group.
func (aq *AccountQuota) HasArgon() bool {
	if aq == nil {
		return false
	}
	if aq.ArgonWeek > 0 {
		return true
	}
	for _, g := range aq.Groups {
		if strings.Contains(strings.ToLower(g.Name), "argon") {
			return true
		}
	}
	return false
}

// CalculateWeightedPercentage computes a balanced composite availability percentage.
// Instead of letting Claude's small quota zero out an entire account,
// it weights models realistically according to practical daily developer workflows:
//   - Gemini 5-Hour Limit:  40% (Primary rapid coding/chat buffer)
//   - Gemini Weekly Limit:  30% (Primary weekly tier quota)
//   - Gemini 4 Argon:       15% (Dedicated reasoning buffer; re-weighted if not present)
//   - Claude & GPT 5-Hour:  10% (Secondary model burst)
//   - Claude & GPT Weekly:   5% (Secondary model weekly buffer)
func (aq *AccountQuota) CalculateWeightedPercentage() float64 {
	if aq == nil {
		return 0.0
	}

	// In sparse mocks or minimal records where secondary limits were not populated
	if aq.GeminiWeek == 0 && aq.Claude5h == 0 && aq.ClaudeWeek == 0 && aq.ArgonWeek == 0 {
		if aq.Gemini5h > 0 {
			return aq.Gemini5h
		}
		if aq.LowestLimit > 0 {
			return aq.LowestLimit
		}
	}

	var score float64
	if aq.HasArgon() {
		score = (aq.Gemini5h * 0.40) + (aq.GeminiWeek * 0.30) + (aq.ArgonWeek * 0.15) + (aq.Claude5h * 0.10) + (aq.ClaudeWeek * 0.05)
	} else {
		// Re-weight without Argon: Gemini 5h (45%), Gemini Week (35%), Claude 5h (15%), Claude Week (5%)
		score = (aq.Gemini5h * 0.45) + (aq.GeminiWeek * 0.35) + (aq.Claude5h * 0.15) + (aq.ClaudeWeek * 0.05)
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
	return math.Round(score*10) / 10.0
}

// agyQuotaRawResponse matches the JSON structure emitted by `agy -p "/quota" --output-format json`
type agyQuotaRawResponse struct {
	Status  string `json:"status"`
	Command struct {
		Name string `json:"name"`
		Data struct {
			Description string `json:"description"`
			Groups      []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Buckets     []struct {
					ID                string  `json:"id"`
					Name              string  `json:"name"`
					Description       string  `json:"description"`
					Window            string  `json:"window"`
					RemainingFraction float64 `json:"remaining_fraction"`
					ResetTime         string  `json:"reset_time"`
				} `json:"buckets"`
			} `json:"groups"`
		} `json:"data"`
	} `json:"command"`
}

// findAgyBinary locates the agy executable in standard locations or PATH
func findAgyBinary() string {
	if p, err := exec.LookPath("agy.exe"); err == nil {
		return p
	}
	if p, err := exec.LookPath("agy"); err == nil {
		return p
	}
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData != "" {
		p := filepath.Join(localAppData, "agy", "bin", "agy.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		p := filepath.Join(home, "AppData", "Local", "agy", "bin", "agy.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "agy"
}

// ParseQuotaJSON parses raw JSON bytes from agy /quota and computes summary percentages
func ParseQuotaJSON(data []byte, email string) (*AccountQuota, error) {
	var raw agyQuotaRawResponse
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal agy quota json: %w", err)
	}

	aq := &AccountQuota{
		Email:       email,
		Groups:      make([]QuotaGroup, 0, len(raw.Command.Data.Groups)),
		Gemini5h:    100.0,
		GeminiWeek:  100.0,
		ArgonWeek:   100.0,
		Claude5h:    100.0,
		ClaudeWeek:  100.0,
		LowestLimit: 100.0,
		LastChecked: time.Now(),
	}

	hasAnyBucket := false
	minLimit := 100.0

	for _, g := range raw.Command.Data.Groups {
		group := QuotaGroup{
			Name:        g.Name,
			Description: g.Description,
			Buckets:     make([]QuotaBucket, 0, len(g.Buckets)),
		}

		gNameLower := strings.ToLower(g.Name)
		isArgon := strings.Contains(gNameLower, "argon")
		isGemini := !isArgon && strings.Contains(gNameLower, "gemini")
		isClaude := strings.Contains(gNameLower, "claude") || strings.Contains(gNameLower, "gpt")

		for _, b := range g.Buckets {
			hasAnyBucket = true
			pct := math.Round(b.RemainingFraction*1000) / 10.0 // 1 decimal place, e.g. 51.6%
			if pct < minLimit {
				minLimit = pct
			}

			var resetT time.Time
			if b.ResetTime != "" {
				if parsedT, err := time.Parse(time.RFC3339, b.ResetTime); err == nil {
					resetT = parsedT
				}
			}

			bucket := QuotaBucket{
				ID:                b.ID,
				Name:              b.Name,
				Description:       b.Description,
				Window:            b.Window,
				RemainingFraction: b.RemainingFraction,
				Percentage:        pct,
				ResetTime:         resetT,
			}
			group.Buckets = append(group.Buckets, bucket)

			// Map to direct group limits
			w := strings.ToLower(b.Window)
			id := strings.ToLower(b.ID)
			if isArgon {
				if w == "weekly" || strings.Contains(id, "weekly") {
					aq.ArgonWeek = pct
				}
			} else if isGemini {
				if w == "5h" || strings.Contains(id, "5h") {
					aq.Gemini5h = pct
				} else if w == "weekly" || strings.Contains(id, "weekly") {
					aq.GeminiWeek = pct
				}
			} else if isClaude {
				if w == "5h" || strings.Contains(id, "5h") {
					aq.Claude5h = pct
				} else if w == "weekly" || strings.Contains(id, "weekly") {
					aq.ClaudeWeek = pct
				}
			}
		}

		aq.Groups = append(aq.Groups, group)
	}

	if hasAnyBucket {
		aq.LowestLimit = minLimit
	}

	return aq, nil
}

// FetchActiveQuota executes `agy -p "/quota" --output-format json` and returns parsed AccountQuota
func FetchActiveQuota(timeout time.Duration) (*AccountQuota, error) {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}

	bin := findAgyBinary()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-p", "/quota", "--output-format", "json")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW: prevent console window flicker
	}

	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("timeout waiting for agy /quota response (%v)", timeout)
		}
		return nil, fmt.Errorf("failed to run agy /quota: %w (output: %s)", err, string(out))
	}

	activeEmail := getActiveCLIEmail()
	return ParseQuotaJSON(out, activeEmail)
}

// FormatProgressBar creates an ANSI-colored or plain progress bar for quota display
func FormatProgressBar(pct float64, width int, withColor bool) string {
	if width <= 0 {
		width = 10
	}
	clamped := math.Max(0, math.Min(100, pct))
	filledLen := int(math.Round((clamped / 100.0) * float64(width)))
	if filledLen > width {
		filledLen = width
	}
	emptyLen := width - filledLen

	bar := strings.Repeat("█", filledLen) + strings.Repeat("░", emptyLen)

	if !withColor {
		return fmt.Sprintf("[%s] %5.1f%%", bar, pct)
	}

	var color string
	if pct >= 50.0 {
		color = ColorBoldGreen
	} else if pct >= 20.0 {
		color = ColorBoldYellow
	} else {
		color = ColorBoldRed
	}

	filledStr := color + strings.Repeat("█", filledLen) + ColorReset
	emptyStr := ColorDim + strings.Repeat("░", emptyLen) + ColorReset
	pctStr := color + fmt.Sprintf("%5.1f%%", pct) + ColorReset

	return fmt.Sprintf("%s[%s%s%s%s]%s %s", ColorDim, ColorReset, filledStr, emptyStr, ColorDim, ColorReset, pctStr)
}

// FormatTimeUntil returns human readable duration until reset timestamp
func FormatTimeUntil(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Until(t)
	if d <= 0 {
		return "Ready now"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

// formatBucketLabel formats a standardized display label for a quota bucket
func formatBucketLabel(b QuotaBucket) string {
	w := strings.ToLower(b.Window)
	id := strings.ToLower(b.ID)
	name := strings.ToLower(b.Name)

	if w == "5h" || strings.Contains(id, "5h") || strings.Contains(name, "five hour") || strings.Contains(name, "5-hour") {
		return "5-Hour Limit"
	}
	if w == "weekly" || strings.Contains(id, "weekly") || strings.Contains(name, "weekly") {
		return "Weekly Limit"
	}
	if b.Name != "" {
		return b.Name
	}
	return b.ID
}

// bucketSortKey returns sorting priority: 5h (1), weekly (2), others (3)
func bucketSortKey(b QuotaBucket) int {
	w := strings.ToLower(b.Window)
	id := strings.ToLower(b.ID)
	name := strings.ToLower(b.Name)

	if w == "5h" || strings.Contains(id, "5h") || strings.Contains(name, "five hour") || strings.Contains(name, "5-hour") {
		return 1
	}
	if w == "weekly" || strings.Contains(id, "weekly") || strings.Contains(name, "weekly") {
		return 2
	}
	return 3
}

// FormatQuotaDashboard renders a visual breakdown of active account quotas with progress bars and reset info
func FormatQuotaDashboard(quota *AccountQuota, withColor bool) string {
	if quota == nil {
		return ""
	}

	var sb strings.Builder

	accountLabel := "Active Account: "
	emailStr := quota.Email
	if withColor {
		sb.WriteString(fmt.Sprintf("%s%s%s%s%s\n", ColorBold, accountLabel, ColorReset, ColorBoldGreen, emailStr+ColorReset))
	} else {
		sb.WriteString(fmt.Sprintf("%s%s\n", accountLabel, emailStr))
	}

	for _, g := range quota.Groups {
		groupName := g.Name
		if withColor {
			sb.WriteString(fmt.Sprintf("%s%s:%s\n", ColorBoldCyan, groupName, ColorReset))
		} else {
			sb.WriteString(fmt.Sprintf("%s:\n", groupName))
		}

		// Sort buckets: 5h first, then weekly, then others
		buckets := make([]QuotaBucket, len(g.Buckets))
		copy(buckets, g.Buckets)
		sort.SliceStable(buckets, func(i, j int) bool {
			return bucketSortKey(buckets[i]) < bucketSortKey(buckets[j])
		})

		for _, b := range buckets {
			label := formatBucketLabel(b)
			bar := FormatProgressBar(b.Percentage, 10, withColor)

			resetSuffix := ""
			if b.Percentage < 100.0 && !b.ResetTime.IsZero() {
				durStr := FormatTimeUntil(b.ResetTime)
				if durStr != "-" && durStr != "Ready now" {
					if withColor {
						resetSuffix = fmt.Sprintf(" %s(Resets in %s)%s", ColorDim, durStr, ColorReset)
					} else {
						resetSuffix = fmt.Sprintf(" (Resets in %s)", durStr)
					}
				} else if durStr == "Ready now" {
					if withColor {
						resetSuffix = fmt.Sprintf(" %s(Ready now)%s", ColorDim, ColorReset)
					} else {
						resetSuffix = " (Ready now)"
					}
				}
			}

			sb.WriteString(fmt.Sprintf("  %-14s: %s%s\n", label, bar, resetSuffix))
		}
	}

	return sb.String()
}

// FormatCompactQuota formats a concise quota indicator for the interactive menu or status line
func FormatCompactQuota(quota *AccountQuota, withColor bool) string {
	if quota == nil {
		return ""
	}
	return FormatProgressBar(quota.LowestLimit, 5, withColor)
}

// FormatUsageTable generates a tabular summary of all vault accounts and their quotas
func FormatUsageTable(activeEmail string, accounts []*AccountQuota, withColor bool) string {
	var sb strings.Builder

	header := fmt.Sprintf("  %-3s %-28s %-20s %-20s %-8s %-10s\n",
		"#", "Account", "Gemini 5h", "Gemini Wk", "Lowest", "Status")
	divider := "  " + strings.Repeat("─", 88) + "\n"

	if withColor {
		sb.WriteString(fmt.Sprintf("%s%s%s", ColorBoldCyan, header, ColorReset))
		sb.WriteString(fmt.Sprintf("%s%s%s", ColorGray, divider, ColorReset))
	} else {
		sb.WriteString(header)
		sb.WriteString(divider)
	}

	for i, acc := range accounts {
		if acc == nil {
			continue
		}

		idxStr := fmt.Sprintf("%d", i+1)
		emailStr := acc.Email
		if len(emailStr) > 28 {
			emailStr = emailStr[:25] + "..."
		}

		isActive := strings.EqualFold(acc.Email, activeEmail)
		statusStr := ""
		if isActive {
			if withColor {
				statusStr = fmt.Sprintf("%s● Active%s", ColorBoldGreen, ColorReset)
			} else {
				statusStr = "● Active"
			}
		}

		gemini5hBar := FormatProgressBar(acc.Gemini5h, 8, withColor)
		geminiWkBar := FormatProgressBar(acc.GeminiWeek, 8, withColor)

		lowestStr := fmt.Sprintf("%5.1f%%", acc.LowestLimit)
		if withColor {
			if acc.LowestLimit >= 50.0 {
				lowestStr = ColorBoldGreen + lowestStr + ColorReset
			} else if acc.LowestLimit >= 20.0 {
				lowestStr = ColorBoldYellow + lowestStr + ColorReset
			} else {
				lowestStr = ColorBoldRed + lowestStr + ColorReset
			}
		}

		sb.WriteString(fmt.Sprintf("  %-3s %-28s %s   %s   %s  %s\n",
			idxStr, emailStr, gemini5hBar, geminiWkBar, lowestStr, statusStr))
	}

	if withColor {
		sb.WriteString(fmt.Sprintf("%s%s%s", ColorGray, divider, ColorReset))
	} else {
		sb.WriteString(divider)
	}

	return sb.String()
}

// UsageOptions holds flags and arguments parsed for the usage subcommand
type UsageOptions struct {
	All           bool
	JSON          bool
	TargetAccount string
}

// parseUsageFlags extracts options from usage command-line arguments
func parseUsageFlags(args []string) UsageOptions {
	var opts UsageOptions
	for _, a := range args {
		argLower := strings.ToLower(strings.TrimSpace(a))
		if argLower == "--all" || argLower == "-a" {
			opts.All = true
		} else if argLower == "--json" || argLower == "-j" {
			opts.JSON = true
		} else if !strings.HasPrefix(argLower, "-") && opts.TargetAccount == "" {
			opts.TargetAccount = a
		}
	}
	return opts
}

// FormatQuotaJSON serializes an AccountQuota to indented JSON format
func FormatQuotaJSON(quota *AccountQuota) ([]byte, error) {
	if quota == nil {
		return json.Marshal(map[string]string{
			"status":  "error",
			"message": "quota data is nil",
		})
	}

	payload := map[string]interface{}{
		"status":        "ok",
		"email":         quota.Email,
		"lowest_limit":  quota.LowestLimit,
		"weighted_pct":  quota.CalculateWeightedPercentage(),
		"gemini_5h":     quota.Gemini5h,
		"gemini_weekly": quota.GeminiWeek,
		"argon_weekly":  quota.ArgonWeek,
		"claude_5h":     quota.Claude5h,
		"claude_weekly": quota.ClaudeWeek,
		"last_checked":  quota.LastChecked.Format(time.RFC3339),
		"groups":        quota.Groups,
	}

	return json.MarshalIndent(payload, "", "  ")
}

// FormatUsageAllJSON serializes a summary of multiple account quotas to indented JSON format
func FormatUsageAllJSON(activeEmail string, accounts []*AccountQuota) ([]byte, error) {
	type AccSummary struct {
		Email        string    `json:"email"`
		Active       bool      `json:"active"`
		LowestLimit  float64   `json:"lowest_limit"`
		WeightedPct  float64   `json:"weighted_pct"`
		Gemini5h     float64   `json:"gemini_5h"`
		GeminiWeekly float64   `json:"gemini_weekly"`
		ArgonWeekly  float64   `json:"argon_weekly"`
		Claude5h     float64   `json:"claude_5h"`
		ClaudeWeekly float64   `json:"claude_weekly"`
		LastChecked  time.Time `json:"last_checked,omitempty"`
	}

	list := make([]AccSummary, 0, len(accounts))
	for _, acc := range accounts {
		if acc == nil {
			continue
		}
		list = append(list, AccSummary{
			Email:        acc.Email,
			Active:       strings.EqualFold(acc.Email, activeEmail),
			LowestLimit:  acc.LowestLimit,
			WeightedPct:  acc.CalculateWeightedPercentage(),
			Gemini5h:     acc.Gemini5h,
			GeminiWeekly: acc.GeminiWeek,
			ArgonWeekly:  acc.ArgonWeek,
			Claude5h:     acc.Claude5h,
			ClaudeWeekly: acc.ClaudeWeek,
			LastChecked:  acc.LastChecked,
		})
	}

	res := map[string]interface{}{
		"status":   "ok",
		"active":   activeEmail,
		"accounts": list,
	}

	return json.MarshalIndent(res, "", "  ")
}
