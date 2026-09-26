package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEmitSwitchEvent_FileCreated(t *testing.T) {
	tempDir := t.TempDir()
	targetPath := filepath.Join(tempDir, ".agy-switch", "active_switch.json")
	activeSwitchPathOverride = targetPath
	defer func() { activeSwitchPathOverride = "" }()

	origVaultPath := vaultPathOverride
	vaultPathOverride = filepath.Join(tempDir, "accounts.json")
	defer func() { vaultPathOverride = origVaultPath }()

	email := "testuser@gmail.com"
	source := "cli"
	start := time.Now().UnixMilli()

	if err := EmitSwitchEvent(email, source); err != nil {
		t.Fatalf("EmitSwitchEvent failed: %v", err)
	}

	data, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("Failed to read emitted file: %v", err)
	}

	var event SwitchEvent
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("Failed to unmarshal emitted JSON: %v", err)
	}

	if event.Email != email {
		t.Errorf("expected email %q, got %q", email, event.Email)
	}
	if event.Source != source {
		t.Errorf("expected source %q, got %q", source, event.Source)
	}
	if event.Timestamp < start || event.Timestamp > time.Now().UnixMilli()+1000 {
		t.Errorf("expected timestamp around %d, got %d", start, event.Timestamp)
	}
}

func TestEmitSwitchEvent_DefaultSource(t *testing.T) {
	tempDir := t.TempDir()
	targetPath := filepath.Join(tempDir, "active_switch.json")
	activeSwitchPathOverride = targetPath
	defer func() { activeSwitchPathOverride = "" }()

	origVaultPath := vaultPathOverride
	vaultPathOverride = filepath.Join(tempDir, "accounts.json")
	defer func() { vaultPathOverride = origVaultPath }()

	if err := EmitSwitchEvent("user2@gmail.com", ""); err != nil {
		t.Fatalf("EmitSwitchEvent failed: %v", err)
	}

	data, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("Failed to read emitted file: %v", err)
	}

	var event SwitchEvent
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("Failed to unmarshal JSON: %v", err)
	}

	if event.Source != "cli" {
		t.Errorf("expected default source 'cli', got %q", event.Source)
	}
}

func TestRunSwitchWithSource_EmitsEvent(t *testing.T) {
	tempDir := t.TempDir()
	targetPath := filepath.Join(tempDir, "active_switch.json")
	activeSwitchPathOverride = targetPath
	defer func() { activeSwitchPathOverride = "" }()

	origVaultPath := vaultPathOverride
	vaultPathOverride = filepath.Join(tempDir, "accounts.json")
	defer func() { vaultPathOverride = origVaultPath }()

	origWrite := writeCurrentCred
	var writtenPayload *TokenPayload
	writeCurrentCred = func(payload *TokenPayload) error {
		writtenPayload = payload
		return nil
	}
	defer func() { writeCurrentCred = origWrite }()

	vault := &Vault{
		Accounts: []Account{
			{
				Email:        "switched@example.com",
				AccessToken:  "mock-access-token",
				RefreshToken: "mock-refresh-token",
				Expiry:       time.Now().Add(1 * time.Hour),
				Source:       "ide",
			},
		},
	}

	runSwitchWithSource(vault, "switched@example.com", true, "custom-source")

	if writtenPayload == nil {
		t.Fatal("expected writeCurrentCred to be called")
	}
	if writtenPayload.Token.AccessToken != "mock-access-token" {
		t.Errorf("expected access token 'mock-access-token', got %q", writtenPayload.Token.AccessToken)
	}

	data, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("expected active_switch.json to be created, err: %v", err)
	}

	var event SwitchEvent
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("failed to parse event json: %v", err)
	}

	if event.Email != "switched@example.com" {
		t.Errorf("expected email 'switched@example.com', got %q", event.Email)
	}
	if event.Source != "custom-source" {
		t.Errorf("expected source 'custom-source', got %q", event.Source)
	}
	if event.Timestamp <= 0 {
		t.Errorf("expected positive timestamp, got %d", event.Timestamp)
	}
}
