package main

import (
	"strings"
	"testing"
	"time"
)

const sampleRawQuotaJSON = `{
  "conversation_id": "",
  "status": "SUCCESS",
  "response": "Gemini Models\tWeekly Limit Remaining\t52%\t2026-09-29T15:21:27Z\nGemini Models\tFive Hour Limit Remaining\t26%\t2026-09-26T08:44:48Z\nClaude and GPT models\tWeekly Limit Remaining\t100%\t2026-10-03T07:22:48Z\nClaude and GPT models\tFive Hour Limit Remaining\t100%\t2026-09-26T12:22:48Z\n",
  "duration_seconds": 0,
  "num_turns": 0,
  "usage": {
    "input_tokens": 0,
    "output_tokens": 0,
    "thinking_tokens": 0,
    "cache_read_tokens": 0,
    "total_tokens": 0
  },
  "command": {
    "name": "usage",
    "data": {
      "description": "Within each group, models share a weekly limit and a 5-hour limit.",
      "groups": [
        {
          "name": "Gemini Models",
          "description": "Models within this group: Gemini Flash, Gemini Pro",
          "buckets": [
            {
              "id": "gemini-weekly",
              "name": "Weekly Limit Remaining",
              "description": "You have used some of your weekly limit, it will fully refresh in 3 days, 7 hours.",
              "window": "weekly",
              "remaining_fraction": 0.5164148807525635,
              "reset_time": "2026-09-29T15:21:27Z"
            },
            {
              "id": "gemini-5h",
              "name": "Five Hour Limit Remaining",
              "description": "You have used some of your 5-hour limit, it will fully refresh in 1 hour, 21 minutes.",
              "window": "5h",
              "remaining_fraction": 0.048,
              "reset_time": "2026-09-26T08:44:48Z"
            }
          ]
        },
        {
          "name": "Claude and GPT models",
          "description": "Models within this group: Claude Opus, Claude Sonnet, GPT-OSS",
          "buckets": [
            {
              "id": "3p-weekly",
              "name": "Weekly Limit Remaining",
              "window": "weekly",
              "remaining_fraction": 1.0,
              "reset_time": "2026-10-03T07:22:48Z"
            },
            {
              "id": "3p-5h",
              "name": "Five Hour Limit Remaining",
              "window": "5h",
              "remaining_fraction": 0.95,
              "reset_time": "2026-09-26T12:22:48Z"
            }
          ]
        }
      ]
    }
  }
}`

func TestParseQuotaJSON(t *testing.T) {
	aq, err := ParseQuotaJSON([]byte(sampleRawQuotaJSON), "testuser@gmail.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if aq.Email != "testuser@gmail.com" {
		t.Errorf("expected email testuser@gmail.com, got %s", aq.Email)
	}

	if len(aq.Groups) != 2 {
		t.Errorf("expected 2 groups, got %d", len(aq.Groups))
	}

	// Check Gemini 5h (0.048 -> 4.8%)
	if aq.Gemini5h < 4.7 || aq.Gemini5h > 4.9 {
		t.Errorf("expected Gemini5h around 4.8, got %f", aq.Gemini5h)
	}

	// Check Gemini Weekly (0.5164 -> 51.6%)
	if aq.GeminiWeek < 51.5 || aq.GeminiWeek > 51.7 {
		t.Errorf("expected GeminiWeek around 51.6, got %f", aq.GeminiWeek)
	}

	// Check LowestLimit (should be 4.8%)
	if aq.LowestLimit < 4.7 || aq.LowestLimit > 4.9 {
		t.Errorf("expected LowestLimit around 4.8, got %f", aq.LowestLimit)
	}

	// Check Claude 5h (95.0%)
	if aq.Claude5h != 95.0 {
		t.Errorf("expected Claude5h 95.0, got %f", aq.Claude5h)
	}
}

func TestFormatProgressBar(t *testing.T) {
	// Plain formatting
	bar := FormatProgressBar(50.0, 10, false)
	if !strings.Contains(bar, "█████░░░░░") {
		t.Errorf("unexpected bar output: %s", bar)
	}
	if !strings.Contains(bar, "50.0%") {
		t.Errorf("expected 50.0%% in bar: %s", bar)
	}

	// Color formatting
	barColored := FormatProgressBar(15.0, 10, true)
	if !strings.Contains(barColored, ColorBoldRed) {
		t.Errorf("expected red color for <20%%, got %s", barColored)
	}
}

func TestFormatTimeUntil(t *testing.T) {
	// Future time in 2 hours
	future := time.Now().Add(2*time.Hour + 15*time.Minute)
	s := FormatTimeUntil(future)
	if !strings.Contains(s, "2h") {
		t.Errorf("expected 2h in formatted time, got %s", s)
	}

	// Zero time
	if FormatTimeUntil(time.Time{}) != "-" {
		t.Errorf("expected '-' for zero time")
	}

	// Past time
	past := time.Now().Add(-5 * time.Minute)
	if FormatTimeUntil(past) != "Ready now" {
		t.Errorf("expected 'Ready now' for past time")
	}
}

func TestFetchActiveQuotaLive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live test in short mode")
	}
	quota, err := FetchActiveQuota(15 * time.Second)
	if err != nil {
		t.Logf("FetchActiveQuota error (expected if agy not logged in): %v", err)
		return
	}
	t.Logf("Live Quota retrieved for: %s", quota.Email)
	t.Logf("Gemini 5h: %.1f%%, Weekly: %.1f%%, Lowest: %.1f%%", quota.Gemini5h, quota.GeminiWeek, quota.LowestLimit)
	if len(quota.Groups) == 0 {
		t.Errorf("expected at least one quota group")
	}
}

const sampleArgonQuotaJSON = `{
  "status": "SUCCESS",
  "command": {
    "name": "usage",
    "data": {
      "groups": [
        {
          "name": "Gemini Models",
          "buckets": [
            {
              "id": "gemini-weekly",
              "window": "weekly",
              "remaining_fraction": 0.792,
              "reset_time": "2026-11-14T10:04:14Z"
            },
            {
              "id": "gemini-5h",
              "window": "5h",
              "remaining_fraction": 0.30,
              "reset_time": "2026-11-07T15:04:14Z"
            }
          ]
        },
        {
          "name": "Claude and GPT models",
          "buckets": [
            {
              "id": "3p-weekly",
              "window": "weekly",
              "remaining_fraction": 0.124,
              "reset_time": "2026-11-10T03:35:40Z"
            },
            {
              "id": "3p-5h",
              "window": "5h",
              "remaining_fraction": 1.0,
              "reset_time": "2026-11-07T20:03:14Z"
            }
          ]
        },
        {
          "name": "Gemini 4 Argon",
          "buckets": [
            {
              "id": "gemini-argon-wtu-weekly",
              "window": "weekly",
              "remaining_fraction": 1.0,
              "reset_time": "2026-11-14T15:03:14Z"
            }
          ]
        }
      ]
    }
  }
}`

func TestParseQuotaJSON_Gemini4Argon(t *testing.T) {
	aq, err := ParseQuotaJSON([]byte(sampleArgonQuotaJSON), "argonuser@gmail.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify Gemini Weekly is NOT overwritten by Argon (79.2%, not 100%)
	if aq.GeminiWeek < 79.1 || aq.GeminiWeek > 79.3 {
		t.Errorf("expected GeminiWeek 79.2, got %f (was overwritten by Argon!)", aq.GeminiWeek)
	}

	// Verify ArgonWeek is parsed correctly (100.0%)
	if aq.ArgonWeek != 100.0 {
		t.Errorf("expected ArgonWeek 100.0, got %f", aq.ArgonWeek)
	}

	// Verify HasArgon is true
	if !aq.HasArgon() {
		t.Errorf("expected HasArgon() to be true")
	}

	// Verify Claude Weekly is parsed
	if aq.ClaudeWeek < 12.3 || aq.ClaudeWeek > 12.5 {
		t.Errorf("expected ClaudeWeek 12.4, got %f", aq.ClaudeWeek)
	}

	// Verify LowestLimit is 12.4% (Claude Weekly)
	if aq.LowestLimit < 12.3 || aq.LowestLimit > 12.5 {
		t.Errorf("expected LowestLimit 12.4, got %f", aq.LowestLimit)
	}

	// Verify CalculateWeightedPercentage gives a realistic availability (~61.4%)
	// instead of collapsing to Claude's lowest limit of 12.4%!
	weighted := aq.CalculateWeightedPercentage()
	if weighted < 60.0 || weighted > 65.0 {
		t.Errorf("expected weighted percentage ~61.4%%, got %.1f%%", weighted)
	}
}

func TestFormatProgressBar_EmptyBlocksDimmed(t *testing.T) {
	// At 0.6%, the filled length is 0, all 10 blocks are empty
	bar := FormatProgressBar(0.6, 10, true)

	// Must contain ColorDim for empty blocks
	if !strings.Contains(bar, ColorDim) {
		t.Errorf("expected ColorDim in bar to dim empty blocks, got: %s", bar)
	}

	// Must contain the red percentage
	if !strings.Contains(bar, ColorBoldRed) {
		t.Errorf("expected ColorBoldRed for percentage < 20%%, got: %s", bar)
	}

	// Empty blocks must NOT be immediately preceded by ColorBoldRed
	if strings.Contains(bar, ColorBoldRed+"░") {
		t.Errorf("empty block '░' must not be colored with ColorBoldRed, got: %s", bar)
	}
}

