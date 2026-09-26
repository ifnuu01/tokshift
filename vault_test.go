package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureOutput captures stdout during function execution
func captureOutput(f func()) string {
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	f()

	_ = w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

func captureStderr(f func()) string {
	oldStderr := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	f()

	_ = w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

func stripANSI(s string) string {
	var b strings.Builder
	inEsc := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\033' {
			inEsc = true
			continue
		}
		if inEsc {
			if s[i] == 'm' {
				inEsc = false
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestVault_BasicSaveAndLoad(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	v1 := &Vault{
		Accounts: []Account{
			{
				Email:        "user1@example.com",
				RefreshToken: "refresh-token-1",
				AccessToken:  "access-token-1",
				Source:       "cli",
				LastUpdated:  time.Now(),
			},
		},
	}

	if err := v1.Save(); err != nil {
		t.Fatalf("v1.Save() failed: %v", err)
	}

	// Verify file was created
	if _, err := os.Stat(vaultPath); err != nil {
		t.Fatalf("vault file does not exist: %v", err)
	}

	// Load vault
	loaded, err := LoadVault()
	if err != nil {
		t.Fatalf("LoadVault() failed: %v", err)
	}

	if len(loaded.Accounts) != 1 {
		t.Fatalf("expected 1 account, got %d", len(loaded.Accounts))
	}
	if loaded.Accounts[0].Email != "user1@example.com" {
		t.Errorf("expected user1@example.com, got %s", loaded.Accounts[0].Email)
	}
}

func TestVault_AutomaticBackup(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	bakPath := vaultPath + ".bak"
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// 1. Initial write
	v1 := &Vault{
		Accounts: []Account{
			{Email: "initial@example.com", RefreshToken: "tok1", Source: "cli"},
		},
	}
	if err := v1.Save(); err != nil {
		t.Fatalf("initial Save() failed: %v", err)
	}

	// On first write, no backup should exist yet since there was no previous file content
	if _, err := os.Stat(bakPath); err == nil {
		t.Log("Note: initial backup check")
	}

	// 2. Second write (should backup initial version)
	v2 := &Vault{
		Accounts: []Account{
			{Email: "initial@example.com", RefreshToken: "tok1", Source: "cli"},
			{Email: "second@example.com", RefreshToken: "tok2", Source: "cli"},
		},
	}
	if err := v2.Save(); err != nil {
		t.Fatalf("second Save() failed: %v", err)
	}

	// Now .bak MUST exist
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("expected backup file %s to exist: %v", bakPath, err)
	}

	// Verify backup content matches initial vault
	bakBytes, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatalf("failed to read backup: %v", err)
	}
	bakVault, _, err := parseVaultData(bakBytes)
	if err != nil {
		t.Fatalf("failed to parse backup vault: %v", err)
	}
	if len(bakVault.Accounts) != 1 || bakVault.Accounts[0].Email != "initial@example.com" {
		t.Errorf("expected backup to have 1 account (initial@example.com), got %d accounts", len(bakVault.Accounts))
	}

	// 3. Third write (should overwrite backup, non-accumulating)
	v3 := &Vault{
		Accounts: []Account{
			{Email: "third@example.com", RefreshToken: "tok3", Source: "cli"},
		},
	}
	if err := v3.Save(); err != nil {
		t.Fatalf("third Save() failed: %v", err)
	}

	bakBytes3, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatalf("failed to read backup: %v", err)
	}
	bakVault3, _, err := parseVaultData(bakBytes3)
	if err != nil {
		t.Fatalf("failed to parse backup vault: %v", err)
	}
	if len(bakVault3.Accounts) != 2 {
		t.Errorf("expected backup to have 2 accounts from second save, got %d", len(bakVault3.Accounts))
	}
}

func TestVault_AutoRestoreOnEmpty(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	bakPath := vaultPath + ".bak"
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Setup: create a valid vault first
	v := &Vault{
		Accounts: []Account{
			{Email: "restorable@example.com", RefreshToken: "token-abc", Source: "cli"},
		},
	}
	if err := v.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	// Second save creates the .bak
	if err := v.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("expected backup to exist before corruption: %v", err)
	}

	// Corrupt the primary file by making it empty (0 bytes)
	if err := os.WriteFile(vaultPath, []byte(""), 0600); err != nil {
		t.Fatalf("failed to empty vault file: %v", err)
	}

	// LoadVault should detect empty file, restore from .bak, and print warning
	var loaded *Vault
	var loadErr error
	var stdout string
	out := captureStderr(func() {
		stdout = captureOutput(func() {
			loaded, loadErr = LoadVault()
		})
	})

	if loadErr != nil {
		t.Fatalf("LoadVault() failed: %v", loadErr)
	}
	if stdout != "" {
		t.Errorf("vault diagnostics must not go to stdout (breaks --json), got: %q", stdout)
	}
	if !strings.Contains(out, "[WARN] Vault was missing/corrupt, restored from backup") {
		t.Errorf("expected warning in output, got: %q", out)
	}
	if len(loaded.Accounts) != 1 || loaded.Accounts[0].Email != "restorable@example.com" {
		t.Errorf("expected 1 restored account, got %+v", loaded.Accounts)
	}

	// Check that accounts.json was restored on disk
	restoredData, err := os.ReadFile(vaultPath)
	if err != nil || len(restoredData) == 0 {
		t.Errorf("expected accounts.json to be restored on disk, got err: %v, len: %d", err, len(restoredData))
	}
}

func TestVault_AutoRestoreOnCorrupt(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	bakPath := vaultPath + ".bak"
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Setup: create a valid vault
	v := &Vault{
		Accounts: []Account{
			{Email: "safe@example.com", RefreshToken: "token-safe", Source: "cli"},
		},
	}
	_ = v.Save()
	_ = v.Save() // creates .bak
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("expected backup to exist before corruption: %v", err)
	}

	// Corrupt accounts.json with invalid JSON / junk bytes
	if err := os.WriteFile(vaultPath, []byte("corrupted JSON content {{{{{{"), 0600); err != nil {
		t.Fatalf("failed to write corrupted content: %v", err)
	}

	var loaded *Vault
	var loadErr error
	var stdout string
	out := captureStderr(func() {
		stdout = captureOutput(func() {
			loaded, loadErr = LoadVault()
		})
	})

	if loadErr != nil {
		t.Fatalf("LoadVault() failed: %v", loadErr)
	}
	if stdout != "" {
		t.Errorf("vault diagnostics must not go to stdout (breaks --json), got: %q", stdout)
	}
	if !strings.Contains(out, "[WARN] Vault was missing/corrupt, restored from backup") {
		t.Errorf("expected warning in output, got: %q", out)
	}
	if len(loaded.Accounts) != 1 || loaded.Accounts[0].Email != "safe@example.com" {
		t.Errorf("expected restored account safe@example.com, got %+v", loaded.Accounts)
	}
}

func TestVault_BothCorrupt(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	bakPath := vaultPath + ".bak"
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Write garbage to both accounts.json and accounts.json.bak
	_ = os.WriteFile(vaultPath, []byte("garbage 1"), 0600)
	_ = os.WriteFile(bakPath, []byte("garbage 2"), 0600)

	loaded, loadErr := LoadVault()

	// An empty vault here would be saved over the real file by callers, so it must be an error
	if loadErr == nil {
		t.Fatalf("expected error when both vault and backup are corrupt, got vault %+v", loaded)
	}
	if data, _ := os.ReadFile(vaultPath); string(data) != "garbage 1" {
		t.Errorf("corrupt vault file must be left untouched for recovery, got %q", data)
	}
}

func TestRunCLI_CorruptVaultNeverSaved(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	_ = os.WriteFile(vaultPath, []byte("garbage 1"), 0600)
	_ = os.WriteFile(vaultPath+".bak", []byte("garbage 2"), 0600)

	origSync := syncFromIDEFunc
	syncFromIDEFunc = func(v *Vault) (int, error) {
		v.Upsert(Account{Email: "ide-only@example.com", Source: "ide"})
		return 1, nil
	}
	defer func() { syncFromIDEFunc = origSync }()

	var out, errOut bytes.Buffer
	code := runCLIWithVault([]string{"status", "--json"}, nil, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for unreadable vault")
	}
	var res map[string]string
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res["status"] != "error" {
		t.Errorf("expected parseable JSON error on stdout, got %q", out.String())
	}
	if data, _ := os.ReadFile(vaultPath); string(data) != "garbage 1" {
		t.Errorf("vault must not be overwritten by auto-sync after a failed load, got %q", data)
	}
}

func TestVault_ConcurrentReadersNeverSeePartialFile(t *testing.T) {
	tempDir := t.TempDir()
	vaultPathOverride = filepath.Join(tempDir, "accounts.json")
	defer func() { vaultPathOverride = "" }()

	const saves = 40
	v := &Vault{Accounts: []Account{{Email: "seed@example.com", RefreshToken: "rt", Source: "cli"}}}
	if err := v.Save(); err != nil {
		t.Fatalf("initial Save failed: %v", err)
	}

	// Writer grows the vault by one account per save, so any stale read or stale
	// backup "restore" shows up as a shrinking account count or a lost final write.
	done := make(chan struct{})
	go func() {
		defer close(done)
		w := &Vault{Accounts: append([]Account(nil), v.Accounts...)}
		for i := 0; i < saves; i++ {
			w.Accounts = append(w.Accounts, Account{Email: fmt.Sprintf("acc%d@example.com", i), RefreshToken: "rt", Source: "cli"})
			if err := w.Save(); err != nil {
				t.Errorf("Save %d failed: %v", i, err)
				return
			}
		}
	}()

	lastSeen := 1
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		loaded, err := LoadVault()
		if err != nil {
			t.Fatalf("reader failed during concurrent saves: %v", err)
		}
		if len(loaded.Accounts) < lastSeen {
			t.Fatalf("reader saw vault shrink from %d to %d accounts", lastSeen, len(loaded.Accounts))
		}
		lastSeen = len(loaded.Accounts)
	}

	final, err := LoadVault()
	if err != nil || len(final.Accounts) != saves+1 {
		t.Fatalf("expected final vault with %d accounts, got %v (err %v)", saves+1, final, err)
	}
}

func TestVault_ConcurrentWrites(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Multiple concurrent goroutines saving to vault
	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				v := &Vault{
					Accounts: []Account{
						{
							Email:        "worker@example.com",
							RefreshToken: "tok",
							Source:       "cli",
							LastUpdated:  time.Now(),
						},
					},
				}
				_ = v.Save()
				time.Sleep(10 * time.Millisecond)
			}
		}(i)
	}

	wg.Wait()

	// Verify vault is intact and readable after concurrent access
	loaded, err := LoadVault()
	if err != nil {
		t.Fatalf("vault corrupted after concurrent writes: %v", err)
	}
	if len(loaded.Accounts) == 0 {
		t.Errorf("expected vault to contain account, got 0")
	}
}

func TestVault_LockTimeout(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Create and lock file externally
	f, err := os.OpenFile(vaultPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatalf("failed to open file: %v", err)
	}
	defer f.Close()

	if err := lockVaultFile(f, 1*time.Second); err != nil {
		t.Fatalf("failed to acquire initial lock: %v", err)
	}
	defer unlockVaultFile(f)

	// Attempting to lock with short timeout should fail
	f2, err := os.OpenFile(vaultPath, os.O_RDWR, 0600)
	if err != nil {
		t.Fatalf("failed to open file second handle: %v", err)
	}
	defer f2.Close()

	start := time.Now()
	err = lockVaultFile(f2, 200*time.Millisecond)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected lock error due to contention, but lock succeeded!")
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("expected timeout of at least 150ms, elapsed %v", elapsed)
	}
}

func TestVault_CheckSubcommand(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	v := &Vault{
		Accounts: []Account{
			{Email: "acc1@example.com", RefreshToken: "tok1", Source: "cli"},
			{Email: "acc2@example.com", RefreshToken: "tok2", Source: "ide"},
		},
	}
	_ = v.Save()
	_ = v.Save() // creates .bak

	// Test text output
	out := captureOutput(func() {
		runVaultCheck(v, []string{})
	})
	plainOut := stripANSI(out)

	if !strings.Contains(plainOut, "VAULT INTEGRITY REPORT") {
		t.Errorf("expected header in output, got: %s", plainOut)
	}
	if !strings.Contains(plainOut, "2 registered account(s)") {
		t.Errorf("expected 2 registered accounts, got: %s", plainOut)
	}
	if !strings.Contains(plainOut, "None detected") {
		t.Errorf("expected no duplicates, got: %s", plainOut)
	}
	if !strings.Contains(plainOut, "Present") {
		t.Errorf("expected backup status Present, got: %s", plainOut)
	}

	// Test with duplicate email
	vDup := &Vault{
		Accounts: []Account{
			{Email: "dup@example.com", Source: "cli"},
			{Email: "dup@example.com", Source: "ide"},
		},
	}
	outDup := captureOutput(func() {
		runVaultCheck(vDup, []string{})
	})
	if !strings.Contains(outDup, "1 duplicate(s) found") {
		t.Errorf("expected duplicate detected in output, got: %s", outDup)
	}

	// Test JSON output
	outJSON := captureOutput(func() {
		runVaultCheck(v, []string{"--json"})
	})
	if !strings.Contains(outJSON, `"status": "ok"`) || !strings.Contains(outJSON, `"backup_exists": true`) {
		t.Errorf("expected json output with status and backup_exists, got: %s", outJSON)
	}
}

func TestIDESync_MergeLogic(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "accounts.json")
	vaultPathOverride = vaultPath
	defer func() { vaultPathOverride = "" }()

	// Vault with an existing OAuth CLI account
	v := &Vault{
		Accounts: []Account{
			{
				Email:        "oauth-user@example.com",
				RefreshToken: "original-oauth-refresh-token",
				AccessToken:  "original-access-token",
				Source:       "cli",
			},
			{
				Email:        "ide-user@example.com",
				RefreshToken: "old-ide-token",
				Source:       "ide",
			},
		},
	}

	// 1. Sync attempting to overwrite existing OAuth user
	added, changed := mergeIDEItem(v, "oauth-user@example.com", "malicious-replacement-token", "malicious-access", time.Now())
	if added || changed {
		t.Errorf("expected mergeIDEItem to leave existing OAuth account untouched")
	}

	// Verify original OAuth account was NOT overwritten
	oauthAcc, err := v.FindByEmail("oauth-user@example.com")
	if err != nil {
		t.Fatalf("failed to find oauth-user: %v", err)
	}
	if oauthAcc.RefreshToken != "original-oauth-refresh-token" {
		t.Errorf("OAuth refresh token was overwritten! Got: %s", oauthAcc.RefreshToken)
	}
	if oauthAcc.Source != "cli" {
		t.Errorf("OAuth source changed! Got: %s", oauthAcc.Source)
	}

	// 2. Sync updating existing IDE user
	newExp := time.Now().Add(1 * time.Hour)
	added, changed = mergeIDEItem(v, "ide-user@example.com", "fresh-ide-token", "fresh-access", newExp)
	if added {
		t.Errorf("expected mergeIDEItem to return false (not a new account)")
	}
	if !changed {
		t.Errorf("expected changed=true so refreshed IDE tokens get saved")
	}
	ideAcc, _ := v.FindByEmail("ide-user@example.com")
	if ideAcc.RefreshToken != "fresh-ide-token" {
		t.Errorf("expected refreshed token for IDE user, got: %s", ideAcc.RefreshToken)
	}

	// 3. Sync adding a brand new IDE user
	added, changed = mergeIDEItem(v, "brand-new@example.com", "new-token", "new-access", time.Now())
	if !added || !changed {
		t.Errorf("expected mergeIDEItem to return true for brand new account")
	}
	if len(v.Accounts) != 3 {
		t.Fatalf("expected 3 accounts after merge, got %d", len(v.Accounts))
	}
	newAcc, _ := v.FindByEmail("brand-new@example.com")
	if newAcc == nil || newAcc.Source != "ide" {
		t.Errorf("expected brand-new account with source 'ide'")
	}
}
