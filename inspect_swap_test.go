package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// isolateInspectSwap gives each test its own marker directory
func isolateInspectSwap(t *testing.T) {
	t.Helper()
	orig := activeSwitchPathOverride
	activeSwitchPathOverride = filepath.Join(t.TempDir(), "active_switch.json")
	t.Cleanup(func() { activeSwitchPathOverride = orig })
}

func writeTestMarker(t *testing.T, m inspectSwapMarker) {
	t.Helper()
	data, _ := json.Marshal(m)
	if err := os.WriteFile(getInspectSwapPath(), data, 0600); err != nil {
		t.Fatalf("failed to write marker: %v", err)
	}
}

func TestInspectSwap_StatusKeepsReportingRealAccount(t *testing.T) {
	isolateInspectSwap(t)
	cache := NewQuotaCache(filepath.Join(t.TempDir(), "quota_cache.json"))
	credStore := newMockCredStore("active@example.com")

	origRead := readCurrentCredFunc
	readCurrentCredFunc = credStore.Read
	defer func() { readCurrentCredFunc = origRead }()

	vault := &Vault{Accounts: []Account{
		{Email: "active@example.com", RefreshToken: "r1"},
		{Email: "other@example.com", RefreshToken: "r2", AccessToken: "a2", Expiry: time.Now().Add(time.Hour)},
	}}

	var seenDuringSwap string
	inspector := &QuotaInspector{
		Cache:     cache,
		ReadCred:  credStore.Read,
		WriteCred: credStore.Write,
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			seenDuringSwap = getActiveCLIEmail()
			return &AccountQuota{LowestLimit: 50}, nil
		},
	}

	if _, err := inspector.InspectAccountQuota(vault, "other@example.com"); err != nil {
		t.Fatalf("InspectAccountQuota failed: %v", err)
	}
	if seenDuringSwap != "active@example.com" {
		t.Errorf("observers must see the real account during a swap, got %q", seenDuringSwap)
	}
	if cur, _ := credStore.Read(); ExtractEmailFromIDToken(cur.IDToken) != "active@example.com" {
		t.Errorf("expected real account restored after inspection")
	}
	if readInspectSwapMarker() != nil {
		t.Errorf("expected marker removed after inspection")
	}
}

func TestInspectSwap_NoActiveAccountNeverSwaps(t *testing.T) {
	isolateInspectSwap(t)
	credStore := newMockCredStore("") // logged out
	writes := 0
	inspector := &QuotaInspector{
		Cache:    NewQuotaCache(filepath.Join(t.TempDir(), "quota_cache.json")),
		ReadCred: credStore.Read,
		WriteCred: func(p *TokenPayload) error {
			writes++
			return nil
		},
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) { return &AccountQuota{}, nil },
	}
	vault := &Vault{Accounts: []Account{{Email: "other@example.com", RefreshToken: "r2"}}}

	if _, err := inspector.InspectAccountQuota(vault, "other@example.com"); err == nil {
		t.Fatalf("expected an error when there is no active account to restore")
	}
	if writes != 0 {
		t.Errorf("credential must not be swapped without a restorable active account, got %d writes", writes)
	}
}

func TestInspectSwap_SecondProcessIsBusy(t *testing.T) {
	isolateInspectSwap(t)
	// The parent `go test` process is alive and is not us
	writeTestMarker(t, inspectSwapMarker{PID: os.Getppid(), OriginalEmail: "a@example.com", StartedAt: time.Now()})

	if err := claimInspectSwap("b@example.com"); err != ErrInspectSwapBusy {
		t.Fatalf("expected ErrInspectSwapBusy while another process swaps, got %v", err)
	}
}

func TestInspectSwap_UserSwitchIsNotReverted(t *testing.T) {
	isolateInspectSwap(t)
	writeTestMarker(t, inspectSwapMarker{PID: os.Getppid(), OriginalEmail: "a@example.com", StartedAt: time.Now()})

	noteSwitchDuringInspectSwap("chosen@example.com")

	if shouldRestoreAfterInspect("a@example.com") {
		t.Errorf("swap owner must not restore the old account after the user switched")
	}
	if m := readInspectSwapMarker(); m == nil || m.OriginalEmail != "chosen@example.com" {
		t.Errorf("expected marker to name the newly chosen account, got %+v", m)
	}
}

func TestInspectSwap_SwitchInSameProcessIsNotReverted(t *testing.T) {
	isolateInspectSwap(t)
	credStore := newMockCredStore("active@example.com")
	vault := &Vault{Accounts: []Account{
		{Email: "active@example.com", RefreshToken: "r1"},
		{Email: "other@example.com", RefreshToken: "r2", AccessToken: "a2", Expiry: time.Now().Add(time.Hour)},
		{Email: "chosen@example.com", RefreshToken: "r3"},
	}}
	inspector := &QuotaInspector{
		Cache:     NewQuotaCache(filepath.Join(t.TempDir(), "quota_cache.json")),
		ReadCred:  credStore.Read,
		WriteCred: credStore.Write,
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			// The user switches in the TUI while the background streamer is mid-inspection
			p := &TokenPayload{IDToken: createMockIDToken("chosen@example.com")}
			_ = credStore.Write(p)
			noteSwitchDuringInspectSwap("chosen@example.com")
			return &AccountQuota{LowestLimit: 10}, nil
		},
	}

	if _, err := inspector.InspectAccountQuota(vault, "other@example.com"); err == nil {
		t.Errorf("expected quota result discarded after a mid-inspection switch")
	}
	if cur, _ := credStore.Read(); ExtractEmailFromIDToken(cur.IDToken) != "chosen@example.com" {
		t.Errorf("user's switch was reverted by the inspection restore, active is %q", ExtractEmailFromIDToken(cur.IDToken))
	}
}

func TestInspectSwap_CrashedSwapIsRecovered(t *testing.T) {
	isolateInspectSwap(t)
	// A dead owner (PID that can't exist) left the credential swapped
	writeTestMarker(t, inspectSwapMarker{PID: 0x7FFFFFF0, OriginalEmail: "real@example.com", StartedAt: time.Now()})

	var restored *TokenPayload
	origWrite := writeCurrentCred
	writeCurrentCred = func(p *TokenPayload) error {
		restored = p
		return nil
	}
	defer func() { writeCurrentCred = origWrite }()

	vault := &Vault{Accounts: []Account{{Email: "real@example.com", RefreshToken: "rt-real", IDToken: createMockIDToken("real@example.com")}}}
	recoverInspectSwap(vault, io.Discard)

	if restored == nil || restored.Token.RefreshToken != "rt-real" {
		t.Fatalf("expected real account credential restored, got %+v", restored)
	}
	if readInspectSwapMarker() != nil {
		t.Errorf("expected stale marker removed after recovery")
	}
}
