package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseCLIArgs(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		wantCommand  string
		wantTarget   string
		wantIsSilent bool
		wantIsJSON   bool
		wantSource   string
	}{
		{
			name:        "subcommand best",
			args:        []string{"best"},
			wantCommand: "best",
			wantSource:  "cli",
		},
		{
			name:        "flag --best",
			args:        []string{"--best"},
			wantCommand: "best",
			wantSource:  "cli",
		},
		{
			name:         "flag --best with --silent",
			args:         []string{"--best", "--silent"},
			wantCommand:  "best",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:         "flag --silent before --best",
			args:         []string{"--silent", "--best"},
			wantCommand:  "best",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:        "subcommand best with --json",
			args:        []string{"best", "--json"},
			wantCommand: "best",
			wantIsJSON:  true,
			wantSource:  "cli",
		},
		{
			name:        "subcommand next",
			args:        []string{"next"},
			wantCommand: "next",
			wantSource:  "cli",
		},
		{
			name:        "flag --next",
			args:        []string{"--next"},
			wantCommand: "next",
			wantSource:  "cli",
		},
		{
			name:         "subcommand next with -s shorthand",
			args:         []string{"next", "-s"},
			wantCommand:  "next",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:        "subcommand to with index",
			args:        []string{"to", "2"},
			wantCommand: "to",
			wantTarget:  "2",
			wantSource:  "cli",
		},
		{
			name:        "flag --to with index",
			args:        []string{"--to", "2"},
			wantCommand: "to",
			wantTarget:  "2",
			wantSource:  "cli",
		},
		{
			name:        "flag --to=email",
			args:        []string{"--to=user@example.com"},
			wantCommand: "to",
			wantTarget:  "user@example.com",
			wantSource:  "cli",
		},
		{
			name:         "flag --silent --to=email",
			args:         []string{"--silent", "--to=user@example.com"},
			wantCommand:  "to",
			wantTarget:   "user@example.com",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:         "subcommand to with email and --silent",
			args:         []string{"to", "user@example.com", "--silent"},
			wantCommand:  "to",
			wantTarget:   "user@example.com",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:        "subcommand status with --json",
			args:        []string{"status", "--json"},
			wantCommand: "status",
			wantIsJSON:  true,
			wantSource:  "cli",
		},
		{
			name:        "flag --json alone defaults to status",
			args:        []string{"--json"},
			wantCommand: "status",
			wantIsJSON:  true,
			wantSource:  "cli",
		},
		{
			name:         "flag --silent alone",
			args:         []string{"--silent"},
			wantCommand:  "",
			wantIsSilent: true,
			wantSource:   "cli",
		},
		{
			name:        "switch with custom source",
			args:        []string{"switch", "1", "--source", "orca-worker-3"},
			wantCommand: "switch",
			wantTarget:  "1",
			wantSource:  "orca-worker-3",
		},
		{
			name:         "direct shorthand index with --silent",
			args:         []string{"1", "--silent"},
			wantCommand:  "direct",
			wantTarget:   "1",
			wantIsSilent: true,
			wantSource:   "cli",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := parseCLIArgs(tt.args)
			if opts.Command != tt.wantCommand {
				t.Errorf("Command = %q, want %q", opts.Command, tt.wantCommand)
			}
			if opts.Target != tt.wantTarget {
				t.Errorf("Target = %q, want %q", opts.Target, tt.wantTarget)
			}
			if opts.IsSilent != tt.wantIsSilent {
				t.Errorf("IsSilent = %v, want %v", opts.IsSilent, tt.wantIsSilent)
			}
			if opts.IsJSON != tt.wantIsJSON {
				t.Errorf("IsJSON = %v, want %v", opts.IsJSON, tt.wantIsJSON)
			}
			if opts.Source != tt.wantSource {
				t.Errorf("Source = %q, want %q", opts.Source, tt.wantSource)
			}
		})
	}
}

func setupTestEnvironment(t *testing.T) (*Vault, *TokenPayload, func()) {
	t.Helper()
	tempDir := t.TempDir()

	origActiveSwitchPath := activeSwitchPathOverride
	origQuotaCachePath := quotaCachePathOverride
	origVaultPath := vaultPathOverride
	origWriteCred := writeCurrentCred
	origReadCred := readCurrentCredFunc
	origSyncIDE := syncFromIDEFunc

	activeSwitchPathOverride = filepath.Join(tempDir, "active_switch.json")
	quotaCachePathOverride = filepath.Join(tempDir, "quota_cache.json")
	vaultPathOverride = filepath.Join(tempDir, "accounts.json")

	writeCurrentCred = func(payload *TokenPayload) error {
		return nil
	}

	activeCred := &TokenPayload{}
	activeCred.Token.AccessToken = "token-active"
	activeCred.Token.RefreshToken = "refresh-active"
	activeCred.Token.Expiry = time.Now().Add(1 * time.Hour)
	activeCred.IDToken = createMockIDToken("alpha@example.com")

	readCurrentCredFunc = func() (*TokenPayload, error) {
		return activeCred, nil
	}

	syncFromIDEFunc = func(v *Vault) (int, error) {
		return 0, nil
	}

	vault := &Vault{
		Accounts: []Account{
			{
				Email:        "alpha@example.com",
				AccessToken:  "token-alpha",
				RefreshToken: "refresh-alpha",
				Expiry:       time.Now().Add(1 * time.Hour),
				Source:       "ide",
			},
			{
				Email:        "beta@example.com",
				AccessToken:  "token-beta",
				RefreshToken: "refresh-beta",
				Expiry:       time.Now().Add(1 * time.Hour),
				Source:       "ide",
			},
			{
				Email:        "gamma@example.com",
				AccessToken:  "token-gamma",
				RefreshToken: "refresh-gamma",
				Expiry:       time.Now().Add(1 * time.Hour),
				Source:       "ide",
			},
		},
	}

	// Populate mock quota cache
	qc := NewQuotaCache(quotaCachePathOverride)
	qc.Set(AccountQuota{
		Email:       "alpha@example.com",
		Gemini5h:    10.0,
		Claude5h:    10.0,
		GeminiWeek:  20.0,
		LowestLimit: 10.0,
		LastChecked: time.Now(),
	})
	qc.Set(AccountQuota{
		Email:       "beta@example.com",
		Gemini5h:    95.0,
		Claude5h:    90.0,
		GeminiWeek:  95.0,
		LowestLimit: 90.0,
		LastChecked: time.Now(),
	})
	qc.Set(AccountQuota{
		Email:       "gamma@example.com",
		Gemini5h:    50.0,
		Claude5h:    50.0,
		GeminiWeek:  50.0,
		LowestLimit: 50.0,
		LastChecked: time.Now(),
	})
	_ = qc.Save()

	cleanup := func() {
		activeSwitchPathOverride = origActiveSwitchPath
		quotaCachePathOverride = origQuotaCachePath
		vaultPathOverride = origVaultPath
		writeCurrentCred = origWriteCred
		readCurrentCredFunc = origReadCred
		syncFromIDEFunc = origSyncIDE
	}

	return vault, activeCred, cleanup
}

func TestHeadlessBest_SelectsHighestQuota(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	var lastWritten *TokenPayload
	writeCurrentCred = func(payload *TokenPayload) error {
		lastWritten = payload
		return nil
	}

	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"best"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("runCLIWithVault('best') returned code %d, stderr: %s", code, errBuf.String())
	}

	if lastWritten == nil {
		t.Fatal("expected writeCurrentCred to be called")
	}
	if lastWritten.Token.AccessToken != "token-beta" {
		t.Errorf("expected best account token 'token-beta' (beta@example.com has 95%%), got %q", lastWritten.Token.AccessToken)
	}

	// Verify switch event emitted
	data, err := os.ReadFile(activeSwitchPathOverride)
	if err != nil {
		t.Fatalf("expected switch event file to exist: %v", err)
	}
	var event SwitchEvent
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("failed to parse switch event json: %v", err)
	}
	if event.Email != "beta@example.com" {
		t.Errorf("expected switch event for beta@example.com, got %s", event.Email)
	}
	if event.Source != "headless-best" {
		t.Errorf("expected source 'headless-best', got %s", event.Source)
	}
}

func TestHeadlessBest_Flag_Silent(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"--best", "--silent"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("runCLIWithVault('--best', '--silent') failed: %v, stderr: %s", code, errBuf.String())
	}

	if outBuf.Len() != 0 {
		t.Errorf("expected empty stdout with --silent, got %q", outBuf.String())
	}
}

func TestHeadlessBest_JSON(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"best", "--json"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("runCLIWithVault('best', '--json') failed: %v, stderr: %s", code, errBuf.String())
	}

	var res map[string]interface{}
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("failed to unmarshal JSON output: %v (raw: %s)", err, outBuf.String())
	}

	if res["status"] != "ok" {
		t.Errorf("expected status 'ok', got %v", res["status"])
	}
	if res["email"] != "beta@example.com" {
		t.Errorf("expected email 'beta@example.com', got %v", res["email"])
	}
	if res["access_token"] != "token-beta" {
		t.Errorf("expected access_token 'token-beta', got %v", res["access_token"])
	}
}

func TestHeadlessNext_RoundRobin(t *testing.T) {
	vault, activeCred, cleanup := setupTestEnvironment(t)
	defer cleanup()

	var lastWritten *TokenPayload
	writeCurrentCred = func(payload *TokenPayload) error {
		lastWritten = payload
		return nil
	}

	// 1. When Active is Alpha (index 0) -> next should be Beta (index 1)
	activeCred.IDToken = createMockIDToken("alpha@example.com")
	activeCred.Token.AccessToken = "token-alpha"

	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"next"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("next failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-beta" {
		t.Errorf("step 1: expected next to be Beta, got %q", lastWritten.Token.AccessToken)
	}

	// 2. When Active is Beta (index 1) -> next should be Gamma (index 2)
	activeCred.IDToken = createMockIDToken("beta@example.com")
	activeCred.Token.AccessToken = "token-beta"

	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"--next"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("--next failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-gamma" {
		t.Errorf("step 2: expected next to be Gamma, got %q", lastWritten.Token.AccessToken)
	}

	// 3. When Active is Gamma (index 2) -> next wraps around to Alpha (index 0)
	activeCred.IDToken = createMockIDToken("gamma@example.com")
	activeCred.Token.AccessToken = "token-gamma"

	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"next", "--silent"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("next --silent failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-alpha" {
		t.Errorf("step 3: expected wrap-around to Alpha, got %q", lastWritten.Token.AccessToken)
	}
	if outBuf.Len() != 0 {
		t.Errorf("expected 0 bytes stdout for --silent, got %q", outBuf.String())
	}
}

func TestHeadlessTo_ByIndexAndEmail(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	var lastWritten *TokenPayload
	writeCurrentCred = func(payload *TokenPayload) error {
		lastWritten = payload
		return nil
	}

	// 1. By 1-based index: "to 2" -> Beta
	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"to", "2"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("to 2 failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-beta" {
		t.Errorf("expected token-beta for index 2, got %q", lastWritten.Token.AccessToken)
	}

	// 2. By flag: "--to=gamma@example.com --silent"
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"--to=gamma@example.com", "--silent"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("--to=gamma@example.com --silent failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-gamma" {
		t.Errorf("expected token-gamma, got %q", lastWritten.Token.AccessToken)
	}
	if outBuf.Len() != 0 {
		t.Errorf("expected 0 bytes stdout for --silent, got %q", outBuf.String())
	}

	// 3. By flag: "--to 1 --json"
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"--to", "1", "--json"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("--to 1 --json failed: %d, stderr: %s", code, errBuf.String())
	}
	if lastWritten.Token.AccessToken != "token-alpha" {
		t.Errorf("expected token-alpha, got %q", lastWritten.Token.AccessToken)
	}
	var res map[string]interface{}
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
	if res["status"] != "ok" || res["email"] != "alpha@example.com" {
		t.Errorf("unexpected json result: %v", res)
	}
}

func TestHeadlessTo_Errors(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// 1. Missing target
	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"to"}, vault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for missing target, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "[ERROR]") {
		t.Errorf("expected [ERROR] on stderr, got %q", errBuf.String())
	}

	// 2. Out of range index
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"to", "99"}, vault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for out of range index, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "out of range") {
		t.Errorf("expected 'out of range' error, got %q", errBuf.String())
	}

	// 3. Non-existent email with --json
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"to", "nonexistent@domain.com", "--json"}, vault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for non-existent email, got %d", code)
	}
	var jsonErr map[string]string
	if err := json.Unmarshal(outBuf.Bytes(), &jsonErr); err != nil {
		t.Fatalf("expected valid JSON error on stdout with --json: %v (raw: %s)", err, outBuf.String())
	}
	if jsonErr["status"] != "error" {
		t.Errorf("expected status 'error', got %q", jsonErr["status"])
	}
}

func TestStatusJSON(t *testing.T) {
	vault, activeCred, cleanup := setupTestEnvironment(t)
	defer cleanup()

	activeCred.IDToken = createMockIDToken("beta@example.com")
	activeCred.Token.AccessToken = "token-beta"

	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"status", "--json"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("status --json failed: %d, stderr: %s", code, errBuf.String())
	}

	var resp StatusJSONResponse
	if err := json.Unmarshal(outBuf.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse StatusJSONResponse: %v (raw: %s)", err, outBuf.String())
	}

	if resp.Status != "ok" {
		t.Errorf("expected Status 'ok', got %q", resp.Status)
	}
	if resp.Active != "beta@example.com" {
		t.Errorf("expected Active 'beta@example.com', got %q", resp.Active)
	}
	if resp.Total != 3 || len(resp.Accounts) != 3 {
		t.Fatalf("expected 3 accounts, got Total=%d, len=%d", resp.Total, len(resp.Accounts))
	}

	// Verify account details
	alpha := resp.Accounts[0]
	if alpha.Email != "alpha@example.com" {
		t.Errorf("acc 0 email = %q, want alpha@example.com", alpha.Email)
	}
	if alpha.Active {
		t.Errorf("acc 0 should not be active")
	}
	if alpha.TokenHealth.Status != TokenHealthy {
		t.Errorf("acc 0 token health = %q, want healthy", alpha.TokenHealth.Status)
	}
	if alpha.Quota == nil || alpha.Quota.LowestLimit != 10.0 {
		t.Errorf("acc 0 quota lowest_limit = %v, want 10.0", alpha.Quota)
	}

	beta := resp.Accounts[1]
	if !beta.Active {
		t.Errorf("acc 1 (beta) should be active")
	}
	if beta.Quota == nil || beta.Quota.LowestLimit != 90.0 {
		t.Errorf("acc 1 quota lowest_limit = %v, want 90.0", beta.Quota)
	}

	// Verify standalone --json flag also invokes status --json
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"--json"}, vault, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("--json alone failed: %d, stderr: %s", code, errBuf.String())
	}
	var resp2 StatusJSONResponse
	if err := json.Unmarshal(outBuf.Bytes(), &resp2); err != nil {
		t.Fatalf("failed to parse standalone --json: %v", err)
	}
	if resp2.Status != "ok" || len(resp2.Accounts) != 3 {
		t.Errorf("unexpected response from standalone --json: %v", resp2)
	}
}

func TestHeadlessSilentSuppression(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	commands := [][]string{
		{"best", "--silent"},
		{"--best", "-s"},
		{"next", "--silent"},
		{"--next", "-s"},
		{"to", "1", "--silent"},
		{"--to", "2", "-s"},
		{"1", "--silent"},
	}

	for _, cmd := range commands {
		t.Run(strings.Join(cmd, " "), func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := runCLIWithVault(cmd, vault, &outBuf, &errBuf)
			if code != 0 {
				t.Fatalf("command failed with code %d, stderr: %s", code, errBuf.String())
			}
			if outBuf.Len() != 0 {
				t.Errorf("expected 0 bytes stdout, got %d bytes: %q", outBuf.Len(), outBuf.String())
			}
		})
	}
}

func TestHeadlessLatencyUnder500ms(t *testing.T) {
	vault, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	start := time.Now()
	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"best", "--silent"}, vault, &outBuf, &errBuf)
	elapsed := time.Since(start)

	if code != 0 {
		t.Fatalf("best failed with code %d", code)
	}
	if elapsed >= 500*time.Millisecond {
		t.Errorf("execution took %v, which exceeds acceptance criteria limit of 500ms", elapsed)
	}
	t.Logf("Headless best switch completed in %v (< 500ms criteria met)", elapsed)
}

func TestHeadlessError_EmptyVault(t *testing.T) {
	emptyVault := &Vault{Accounts: []Account{}}
	_, _, cleanup := setupTestEnvironment(t)
	defer cleanup()

	// 1. best with empty vault
	var outBuf, errBuf bytes.Buffer
	code := runCLIWithVault([]string{"best"}, emptyVault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for empty vault best, got %d", code)
	}

	// 2. best with --json and empty vault
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"best", "--json"}, emptyVault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1, got %d", code)
	}
	var res map[string]string
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("expected json error, got: %v", err)
	}
	if res["status"] != "error" {
		t.Errorf("expected status 'error', got %v", res["status"])
	}

	// 3. next with empty vault
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"next"}, emptyVault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for empty vault next, got %d", code)
	}

	// 4. to with empty vault
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"to", "1"}, emptyVault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for empty vault to, got %d", code)
	}

	// 5. silent flag alone with no command
	outBuf.Reset()
	errBuf.Reset()
	code = runCLIWithVault([]string{"--silent"}, emptyVault, &outBuf, &errBuf)
	if code != 1 {
		t.Errorf("expected exit code 1 for --silent alone, got %d", code)
	}
}

func TestShowHelp_ContainsHeadlessFlags(t *testing.T) {
	var outBuf bytes.Buffer
	showHelpTo(&outBuf)
	helpStr := outBuf.String()

	requiredPatterns := []string{
		"best [--silent] [--json]",
		"next [--silent] [--json]",
		"to <1 | email> [--silent] [--json]",
		"status --json",
		"--best",
		"--next",
		"--to",
		"--silent",
		"--json",
	}

	for _, pat := range requiredPatterns {
		if !strings.Contains(helpStr, pat) {
			t.Errorf("help output missing documentation for %q", pat)
		}
	}
}
