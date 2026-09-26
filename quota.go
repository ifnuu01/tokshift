package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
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
	Claude5h    float64      `json:"claude_5h"`     // 0.0 - 100.0%
	ClaudeWeek  float64      `json:"claude_weekly"` // 0.0 - 100.0%
	LowestLimit float64      `json:"lowest_limit"`  // Min percentage across all active buckets
	LastChecked time.Time    `json:"last_checked"`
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

		isGemini := strings.Contains(strings.ToLower(g.Name), "gemini")
		isClaude := strings.Contains(strings.ToLower(g.Name), "claude")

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
			if isGemini {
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
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}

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

	return fmt.Sprintf("%s[%s]%s %s%5.1f%%%s", color, bar, ColorReset, color, pct, ColorReset)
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
