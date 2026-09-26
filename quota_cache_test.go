package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestQuotaCache_GetSetTTL(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "quota_cache.json")

	qc := NewQuotaCache(cachePath)

	email := "dev1@example.com"
	quota := AccountQuota{
		Email:       email,
		LowestLimit: 75.5,
		Gemini5h:    80.0,
		GeminiWeek:  75.5,
		LastChecked: time.Now(),
	}

	// 1. Initially empty
	if _, ok := qc.Get(email, DefaultQuotaCacheTTL); ok {
		t.Fatalf("expected cache miss on empty cache")
	}

	// 2. Set quota and verify hit within TTL
	qc.Set(quota)
	got, ok := qc.Get(email, DefaultQuotaCacheTTL)
	if !ok {
		t.Fatalf("expected cache hit after Set")
	}
	if got.Email != email || got.LowestLimit != 75.5 {
		t.Errorf("got quota %+v, expected lowest_limit 75.5", got)
	}

	// 3. Case-insensitive email lookup
	gotUpper, ok := qc.Get("DEV1@EXAMPLE.COM", DefaultQuotaCacheTTL)
	if !ok || gotUpper.LowestLimit != 75.5 {
		t.Errorf("expected case-insensitive match for email")
	}

	// 4. Expired item (simulating 6 minutes ago)
	expiredEmail := "expired@example.com"
	qc.Set(AccountQuota{
		Email:       expiredEmail,
		LowestLimit: 10.0,
		LastChecked: time.Now().Add(-6 * time.Minute),
	})

	if _, ok := qc.Get(expiredEmail, 5*time.Minute); ok {
		t.Errorf("expected cache miss for expired quota (>5m old)")
	}
}

func TestQuotaCache_SaveLoadPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "quota_cache.json")

	qc1 := NewQuotaCache(cachePath)
	email := "persist@example.com"
	quota := AccountQuota{
		Email:       email,
		LowestLimit: 90.0,
		LastChecked: time.Now(),
	}
	qc1.Set(quota)

	if err := qc1.Save(); err != nil {
		t.Fatalf("failed to save quota cache: %v", err)
	}

	// Verify file was written
	if _, err := os.Stat(cachePath); os.IsNotExist(err) {
		t.Fatalf("cache file %s was not created", cachePath)
	}

	// Reload in a fresh instance
	qc2, err := LoadQuotaCache(cachePath)
	if err != nil {
		t.Fatalf("failed to load quota cache: %v", err)
	}

	got, ok := qc2.Get(email, DefaultQuotaCacheTTL)
	if !ok {
		t.Fatalf("expected cache hit after loading from disk")
	}
	if got.LowestLimit != 90.0 {
		t.Errorf("expected lowest limit 90.0, got %f", got.LowestLimit)
	}
}

// Mock credential store for deterministic testing without touching Windows Credential Manager
type mockCredStore struct {
	mu      sync.Mutex
	current *TokenPayload
	history []string // logs email written
}

func newMockCredStore(initialEmail string) *mockCredStore {
	store := &mockCredStore{}
	if initialEmail != "" {
		p := &TokenPayload{AuthMethod: "consumer"}
		p.Token.AccessToken = "access-" + initialEmail
		p.Token.RefreshToken = "refresh-" + initialEmail
		p.IDToken = createMockIDToken(initialEmail)
		store.current = p
	}
	return store
}

func (m *mockCredStore) Read() (*TokenPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return nil, os.ErrNotExist
	}
	copyPayload := *m.current
	return &copyPayload, nil
}

func (m *mockCredStore) Write(p *TokenPayload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p == nil {
		m.current = nil
		return nil
	}
	email := ExtractEmailFromIDToken(p.IDToken)
	m.history = append(m.history, email)
	copyPayload := *p
	m.current = &copyPayload
	return nil
}

func createMockIDToken(email string) string {
	// Simple mock JWT header.payload.sig with base64 encoded claims
	claims := `{"email":"` + email + `"}`
	enc := base64.RawURLEncoding.EncodeToString([]byte(claims))
	return "eyJhbGciOiJIUzI1NiJ9." + enc + ".sig"
}

func TestInspectAccountQuota_DeferRestoresCredOnSuccess(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	accA := Account{Email: "active@example.com", RefreshToken: "ref-a"}
	accB := Account{Email: "target@example.com", RefreshToken: "ref-b"}
	vault := &Vault{Accounts: []Account{accA, accB}}

	credStore := newMockCredStore(accA.Email)

	var inspectedTargetEmail string
	fetchQuota := func(timeout time.Duration) (*AccountQuota, error) {
		// When FetchActiveQuota is invoked, Credential Manager MUST currently hold target account
		currentCred, _ := credStore.Read()
		inspectedTargetEmail = ExtractEmailFromIDToken(currentCred.IDToken)
		return &AccountQuota{
			Email:       inspectedTargetEmail,
			LowestLimit: 62.0,
			Gemini5h:    70.0,
			LastChecked: time.Now(),
		}, nil
	}

	inspector := &QuotaInspector{
		Cache:      cache,
		ReadCred:   credStore.Read,
		WriteCred:  credStore.Write,
		FetchQuota: fetchQuota,
	}

	res, err := inspector.InspectAccountQuota(vault, "target@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.LowestLimit != 62.0 {
		t.Errorf("expected LowestLimit 62.0, got %f", res.LowestLimit)
	}
	if inspectedTargetEmail != "target@example.com" {
		t.Errorf("expected target account to be active during fetch, got %s", inspectedTargetEmail)
	}

	// VERIFY DEFER GUARANTEE: Active credential must be restored back to accA
	finalCred, err := credStore.Read()
	if err != nil {
		t.Fatalf("failed to read final cred: %v", err)
	}
	finalEmail := ExtractEmailFromIDToken(finalCred.IDToken)
	if finalEmail != "active@example.com" {
		t.Errorf("expected active credential to be restored to active@example.com, got %s", finalEmail)
	}

	// VERIFY CACHE: Cache now has target@example.com
	cached, ok := cache.Get("target@example.com", DefaultQuotaCacheTTL)
	if !ok || cached.LowestLimit != 62.0 {
		t.Errorf("expected target quota to be saved in cache")
	}
}

func TestInspectAccountQuota_DeferRestoresCredOnError(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	accA := Account{Email: "active@example.com", RefreshToken: "ref-a"}
	accB := Account{Email: "target@example.com", RefreshToken: "ref-b"}
	vault := &Vault{Accounts: []Account{accA, accB}}

	credStore := newMockCredStore(accA.Email)

	fetchQuota := func(timeout time.Duration) (*AccountQuota, error) {
		return nil, fmt.Errorf("agy CLI failed with exit code 1")
	}

	inspector := &QuotaInspector{
		Cache:      cache,
		ReadCred:   credStore.Read,
		WriteCred:  credStore.Write,
		FetchQuota: fetchQuota,
	}

	res, err := inspector.InspectAccountQuota(vault, "target@example.com")
	if err == nil {
		t.Fatalf("expected error from failed fetchQuota, got res: %+v", res)
	}

	// CRITICAL ACCEPTANCE CRITERIA:
	// Active credential must STILL be restored back to accA even after fetch error!
	finalCred, err := credStore.Read()
	if err != nil {
		t.Fatalf("failed to read final cred: %v", err)
	}
	finalEmail := ExtractEmailFromIDToken(finalCred.IDToken)
	if finalEmail != "active@example.com" {
		t.Errorf("defer guarantee failed: credential was not restored to active@example.com, got %s", finalEmail)
	}
}

func TestInspectAccountQuota_CacheHitServesInstantly(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	email := "cached@example.com"
	cache.Set(AccountQuota{
		Email:       email,
		LowestLimit: 85.0,
		LastChecked: time.Now(),
	})

	writeCallCount := 0
	credStore := newMockCredStore("other@example.com")
	inspector := &QuotaInspector{
		Cache: cache,
		ReadCred: credStore.Read,
		WriteCred: func(p *TokenPayload) error {
			writeCallCount++
			return credStore.Write(p)
		},
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			t.Fatalf("FetchQuota should NOT be called on cache hit")
			return nil, nil
		},
	}

	start := time.Now()
	res, err := inspector.InspectAccountQuota(&Vault{}, email)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.LowestLimit != 85.0 {
		t.Errorf("expected lowest limit 85.0, got %f", res.LowestLimit)
	}
	if elapsed > 10*time.Millisecond {
		t.Errorf("cache hit took %v, expected < 10ms", elapsed)
	}
	if writeCallCount != 0 {
		t.Errorf("expected 0 credential writes on cache hit, got %d", writeCallCount)
	}
}

func TestInspectAccountQuota_ConcurrentSafety(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	accounts := []Account{
		{Email: "user1@example.com", RefreshToken: "ref1"},
		{Email: "user2@example.com", RefreshToken: "ref2"},
		{Email: "user3@example.com", RefreshToken: "ref3"},
	}
	vault := &Vault{Accounts: accounts}
	credStore := newMockCredStore("user1@example.com")

	inspector := &QuotaInspector{
		Cache:     cache,
		ReadCred:  credStore.Read,
		WriteCred: credStore.Write,
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			time.Sleep(5 * time.Millisecond) // simulate work
			curr, _ := credStore.Read()
			email := ExtractEmailFromIDToken(curr.IDToken)
			return &AccountQuota{
				Email:       email,
				LowestLimit: 50.0,
				LastChecked: time.Now(),
			}, nil
		},
	}

	var wg sync.WaitGroup
	errCount := 0
	var errMu sync.Mutex

	for i := 0; i < 6; i++ {
		wg.Add(1)
		accEmail := accounts[i%len(accounts)].Email
		go func(e string) {
			defer wg.Done()
			_, err := inspector.InspectAccountQuota(vault, e)
			if err != nil {
				errMu.Lock()
				errCount++
				errMu.Unlock()
			}
		}(accEmail)
	}

	wg.Wait()

	if errCount > 0 {
		t.Errorf("got %d errors during concurrent inspection", errCount)
	}

	// Verify original active account is still intact
	curr, _ := credStore.Read()
	currEmail := ExtractEmailFromIDToken(curr.IDToken)
	if currEmail != "user1@example.com" {
		t.Errorf("expected final active account to be user1@example.com, got %s", currEmail)
	}
}

func TestInspectAccountQuota_AlreadyActiveAccount(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	email := "active@example.com"
	acc := Account{Email: email, RefreshToken: "ref-active"}
	vault := &Vault{Accounts: []Account{acc}}

	credStore := newMockCredStore(email)
	swapCallCount := 0

	inspector := &QuotaInspector{
		Cache:    cache,
		ReadCred: credStore.Read,
		WriteCred: func(p *TokenPayload) error {
			swapCallCount++
			return credStore.Write(p)
		},
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			return &AccountQuota{
				Email:       email,
				LowestLimit: 95.0,
				LastChecked: time.Now(),
			}, nil
		},
	}

	res, err := inspector.InspectAccountQuota(vault, email)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.LowestLimit != 95.0 {
		t.Errorf("expected lowest limit 95.0, got %f", res.LowestLimit)
	}
	// Because the account was already active, no credential swap should have been performed
	if swapCallCount != 0 {
		t.Errorf("expected 0 credential writes for already-active account, got %d", swapCallCount)
	}
}

func TestInspectAccountQuota_AccountNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))
	vault := &Vault{Accounts: []Account{
		{Email: "existing@example.com"},
	}}

	inspector := NewQuotaInspector(cache)
	_, err := inspector.InspectAccountQuota(vault, "nonexistent@example.com")
	if err == nil {
		t.Fatalf("expected error for nonexistent account")
	}
}

func TestInspectAll_MultipleAccounts(t *testing.T) {
	tmpDir := t.TempDir()
	cache := NewQuotaCache(filepath.Join(tmpDir, "quota_cache.json"))

	accounts := []Account{
		{Email: "acc1@example.com", RefreshToken: "ref1"},
		{Email: "acc2@example.com", RefreshToken: "ref2"},
	}
	vault := &Vault{Accounts: accounts}
	credStore := newMockCredStore("acc1@example.com")

	inspector := &QuotaInspector{
		Cache:     cache,
		ReadCred:  credStore.Read,
		WriteCred: credStore.Write,
		FetchQuota: func(timeout time.Duration) (*AccountQuota, error) {
			curr, _ := credStore.Read()
			email := ExtractEmailFromIDToken(curr.IDToken)
			limit := 80.0
			if email == "acc2@example.com" {
				limit = 45.0
			}
			return &AccountQuota{
				Email:       email,
				LowestLimit: limit,
				LastChecked: time.Now(),
			}, nil
		},
	}

	results, err := inspector.InspectAll(vault)
	if err != nil {
		t.Fatalf("unexpected error from InspectAll: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results["acc1@example.com"].LowestLimit != 80.0 {
		t.Errorf("expected acc1 lowest limit 80.0, got %f", results["acc1@example.com"].LowestLimit)
	}
	if results["acc2@example.com"].LowestLimit != 45.0 {
		t.Errorf("expected acc2 lowest limit 45.0, got %f", results["acc2@example.com"].LowestLimit)
	}

	// Verify active account is restored to acc1
	curr, _ := credStore.Read()
	currEmail := ExtractEmailFromIDToken(curr.IDToken)
	if currEmail != "acc1@example.com" {
		t.Errorf("expected active account to be restored to acc1@example.com, got %s", currEmail)
	}
}


