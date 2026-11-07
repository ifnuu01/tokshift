package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultQuotaCacheTTL is the standard duration (5m) cached quotas remain valid
	DefaultQuotaCacheTTL = 5 * time.Minute
)

// QuotaCache manages thread-safe in-memory and on-disk caching of AccountQuota metrics
type QuotaCache struct {
	mu       sync.RWMutex
	filePath string
	Entries  map[string]AccountQuota `json:"entries"`
}

// GetQuotaCachePath returns the standard path for %USERPROFILE%\.gemini\antigravity-cli\quota_cache.json
func GetQuotaCachePath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("USERPROFILE")
		if home == "" {
			home = os.Getenv("HOME")
		}
		if home == "" {
			home = "."
		}
	}
	dir := filepath.Join(home, ".gemini", "antigravity-cli")
	_ = os.MkdirAll(dir, 0755)
	return filepath.Join(dir, "quota_cache.json")
}

// NewQuotaCache creates an in-memory QuotaCache bound to a target file path
func NewQuotaCache(filePath string) *QuotaCache {
	if filePath == "" {
		filePath = GetQuotaCachePath()
	}
	return &QuotaCache{
		filePath: filePath,
		Entries:  make(map[string]AccountQuota),
	}
}

// LoadQuotaCache loads the cached quotas from disk, or returns a new empty cache if file does not exist
func LoadQuotaCache(customPath ...string) (*QuotaCache, error) {
	targetPath := GetQuotaCachePath()
	if len(customPath) > 0 && customPath[0] != "" {
		targetPath = customPath[0]
	}

	qc := NewQuotaCache(targetPath)

	data, err := os.ReadFile(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return qc, nil
		}
		return nil, fmt.Errorf("failed to read quota cache file: %w", err)
	}

	if len(data) == 0 {
		return qc, nil
	}

	// Try unmarshaling as direct map[string]AccountQuota
	var entries map[string]AccountQuota
	if err := json.Unmarshal(data, &entries); err == nil {
		qc.Entries = entries
		return qc, nil
	}

	// Fallback: try unmarshaling with wrapper object {"entries": ...}
	var wrapper struct {
		Entries map[string]AccountQuota `json:"entries"`
	}
	if err := json.Unmarshal(data, &wrapper); err == nil && wrapper.Entries != nil {
		qc.Entries = wrapper.Entries
		return qc, nil
	}

	return qc, nil
}

// Get retrieves an account's quota from cache if it exists and has not expired according to ttl
func (qc *QuotaCache) Get(email string, ttl time.Duration) (*AccountQuota, bool) {
	qc.mu.RLock()
	defer qc.mu.RUnlock()

	if qc.Entries == nil {
		return nil, false
	}

	emailLower := strings.ToLower(strings.TrimSpace(email))

	// Search case-insensitively
	for k, entry := range qc.Entries {
		if strings.EqualFold(k, emailLower) || strings.EqualFold(entry.Email, emailLower) {
			if ttl > 0 && time.Since(entry.LastChecked) > ttl {
				return nil, false // Expired
			}
			copyEntry := entry
			return &copyEntry, true
		}
	}

	return nil, false
}

// Set stores or updates an account quota entry in cache
func (qc *QuotaCache) Set(quota AccountQuota) {
	qc.mu.Lock()
	defer qc.mu.Unlock()

	if qc.Entries == nil {
		qc.Entries = make(map[string]AccountQuota)
	}

	if quota.LastChecked.IsZero() {
		quota.LastChecked = time.Now()
	}

	key := strings.ToLower(strings.TrimSpace(quota.Email))
	qc.Entries[key] = quota
}

// GetStale retrieves an account quota from cache regardless of whether it has expired
func (qc *QuotaCache) GetStale(email string) (*AccountQuota, bool) {
	return qc.Get(email, 0)
}

// IsExpired checks if an account quota in cache has exceeded the given ttl
func (qc *QuotaCache) IsExpired(email string, ttl time.Duration) bool {
	qc.mu.RLock()
	defer qc.mu.RUnlock()

	if qc.Entries == nil {
		return true
	}

	emailLower := strings.ToLower(strings.TrimSpace(email))
	for k, entry := range qc.Entries {
		if strings.EqualFold(k, emailLower) || strings.EqualFold(entry.Email, emailLower) {
			if ttl <= 0 {
				return false
			}
			return time.Since(entry.LastChecked) > ttl
		}
	}
	return true
}

// Delete removes an account quota from cache
func (qc *QuotaCache) Delete(email string) {
	qc.mu.Lock()
	defer qc.mu.Unlock()

	if qc.Entries == nil {
		return
	}

	emailLower := strings.ToLower(strings.TrimSpace(email))
	for k, entry := range qc.Entries {
		if strings.EqualFold(k, emailLower) || strings.EqualFold(entry.Email, emailLower) {
			delete(qc.Entries, k)
		}
	}
}

// InvalidateAll clears all cached quotas
func (qc *QuotaCache) InvalidateAll() {
	qc.mu.Lock()
	defer qc.mu.Unlock()

	qc.Entries = make(map[string]AccountQuota)
}

// Save writes the cache to disk
func (qc *QuotaCache) Save() error {
	qc.mu.RLock()
	defer qc.mu.RUnlock()

	if qc.filePath == "" {
		qc.filePath = GetQuotaCachePath()
	}

	dir := filepath.Dir(qc.filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create cache directory: %w", err)
	}

	data, err := json.MarshalIndent(qc.Entries, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal quota cache: %w", err)
	}

	return os.WriteFile(qc.filePath, data, 0644)
}

// QuotaInspector orchestrates quota inspection across multiple accounts with credential swapping, defer safety, and TTL caching
type QuotaInspector struct {
	mu           sync.Mutex
	Cache        *QuotaCache
	ReadCred     func() (*TokenPayload, error)
	WriteCred    func(*TokenPayload) error
	FetchQuota   func(timeout time.Duration) (*AccountQuota, error)
	RefreshOAuth func(refreshToken string) (*RefreshTokenResponse, error)
}

var (
	defaultInspectorOnce sync.Once
	defaultInspector     *QuotaInspector
)

// NewQuotaInspector creates a new QuotaInspector configured with the given cache
func NewQuotaInspector(cache *QuotaCache) *QuotaInspector {
	if cache == nil {
		cache = NewQuotaCache("")
	}
	return &QuotaInspector{
		Cache:        cache,
		ReadCred:     ReadCurrentCred,
		WriteCred:    WriteCurrentCred,
		FetchQuota:   FetchActiveQuota,
		RefreshOAuth: RefreshAccessToken,
	}
}

// GetDefaultInspector returns the shared singleton QuotaInspector
func GetDefaultInspector() *QuotaInspector {
	defaultInspectorOnce.Do(func() {
		cache, err := LoadQuotaCache()
		if err != nil {
			cache = NewQuotaCache("")
		}
		defaultInspector = NewQuotaInspector(cache)
	})
	return defaultInspector
}

// InspectAccountQuota queries quota for any account in vault, utilizing cache when valid or safely rotating credentials
func InspectAccountQuota(vault *Vault, email string) (*AccountQuota, error) {
	return GetDefaultInspector().InspectAccountQuota(vault, email)
}

// InspectAllAccountQuotas queries quotas for all accounts in the vault
func InspectAllAccountQuotas(vault *Vault) (map[string]*AccountQuota, error) {
	return GetDefaultInspector().InspectAll(vault)
}

// InspectAccountQuota evaluates an account's quota:
// 1. Returns cached result instantly if within TTL (< 10ms)
// 2. Acquires mutex lock to guard against simultaneous credential rotation
// 3. Saves active CLI credential
// 4. Swaps Windows Credential to target account
// 5. Calls FetchActiveQuota()
// 6. Guarantees restoration of original credential via defer
// 7. Caches fresh quota and persists to disk
func (qi *QuotaInspector) InspectAccountQuota(vault *Vault, email string) (*AccountQuota, error) {
	cleanEmail := strings.TrimSpace(email)

	// 1. Fast path: check cache without acquiring inspector lock
	if qi.Cache != nil {
		if cached, ok := qi.Cache.Get(cleanEmail, DefaultQuotaCacheTTL); ok {
			return cached, nil
		}
	}

	// 2. Concurrency guard: lock mutex to prevent simultaneous credential swapping
	qi.mu.Lock()
	defer qi.mu.Unlock()

	// Double-check cache in case another goroutine just refreshed it
	if qi.Cache != nil {
		if cached, ok := qi.Cache.Get(cleanEmail, DefaultQuotaCacheTTL); ok {
			return cached, nil
		}
	}

	if vault == nil {
		return nil, fmt.Errorf("vault cannot be nil")
	}

	// Find target account in vault
	targetAcc, err := vault.FindByEmail(cleanEmail)
	if err != nil {
		targetAcc, err = vault.Find(cleanEmail)
		if err != nil {
			return nil, fmt.Errorf("account '%s' not found in vault: %w", cleanEmail, err)
		}
	}

	// Read current active credential to preserve it
	var origCred *TokenPayload
	if qi.ReadCred != nil {
		origCred, _ = qi.ReadCred()
	}

	origEmail := emailFromCred(origCred)
	if origEmail == "" && origCred != nil && vault != nil {
		for _, a := range vault.Accounts {
			if a.RefreshToken != "" && origCred.Token.RefreshToken != "" && a.RefreshToken == origCred.Token.RefreshToken {
				origEmail = a.Email
				break
			}
			if a.AccessToken != "" && origCred.Token.AccessToken != "" && a.AccessToken == origCred.Token.AccessToken {
				origEmail = a.Email
				break
			}
		}
	}
	isAlreadyActive := origEmail != "" && strings.EqualFold(origEmail, targetAcc.Email)

	// If target account is active, ensure its token is refreshed if expiring
	if isAlreadyActive {
		needsRefresh := targetAcc.AccessToken == "" || targetAcc.Expiry.Before(time.Now().Add(2*time.Minute))
		if needsRefresh && targetAcc.RefreshToken != "" && qi.RefreshOAuth != nil {
			if ref, err := qi.RefreshOAuth(targetAcc.RefreshToken); err == nil && ref != nil {
				targetAcc.AccessToken = ref.AccessToken
				if ref.IDToken != "" {
					targetAcc.IDToken = ref.IDToken
				}
				targetAcc.Expiry = time.Now().Add(time.Duration(ref.ExpiresIn) * time.Second)
				vault.Upsert(*targetAcc)
				_ = vault.Save()
				if qi.WriteCred != nil {
					_ = qi.WriteCred(credPayloadFromAccount(targetAcc))
				}
			}
		}
	}

	// If target account is not already active, perform credential rotation with guaranteed defer restore
	if !isAlreadyActive {
		// Without an identifiable active account there is nothing to restore afterwards, and the
		// inspected account would silently stay active
		if origCred == nil || origEmail == "" {
			return nil, fmt.Errorf("cannot inspect %s: no identifiable active account to restore afterwards", targetAcc.Email)
		}
		// The marker hides the temporary swap from other processes and lets a crashed swap be undone
		if err := claimInspectSwap(origEmail); err != nil {
			return nil, err
		}
		defer func() {
			// Skip the restore if the user switched accounts meanwhile; their choice already holds
			if qi.WriteCred != nil && shouldRestoreAfterInspect(origEmail) {
				_ = qi.WriteCred(origCred)
			}
			releaseInspectSwap() // only after the real account is back
		}()

		// Refresh token if expired or about to expire
		needsRefresh := targetAcc.AccessToken == "" || targetAcc.Expiry.Before(time.Now().Add(2*time.Minute))
		if needsRefresh && targetAcc.RefreshToken != "" && qi.RefreshOAuth != nil {
			if ref, err := qi.RefreshOAuth(targetAcc.RefreshToken); err == nil && ref != nil {
				targetAcc.AccessToken = ref.AccessToken
				if ref.IDToken != "" {
					targetAcc.IDToken = ref.IDToken
				}
				targetAcc.Expiry = time.Now().Add(time.Duration(ref.ExpiresIn) * time.Second)
				vault.Upsert(*targetAcc)
				_ = vault.Save()
			}
		}

		// Prepare target credential payload
		idToken := targetAcc.IDToken
		if idToken == "" && targetAcc.Email != "" {
			claims := fmt.Sprintf(`{"email":"%s"}`, targetAcc.Email)
			enc := base64.RawURLEncoding.EncodeToString([]byte(claims))
			idToken = "eyJhbGciOiJub25lIn0." + enc + "."
		}

		var payload TokenPayload
		payload.Token.AccessToken = targetAcc.AccessToken
		payload.Token.TokenType = "Bearer"
		payload.Token.RefreshToken = targetAcc.RefreshToken
		payload.Token.Expiry = targetAcc.Expiry
		payload.AuthMethod = "consumer"
		payload.IDToken = idToken

		if qi.WriteCred != nil {
			if err := qi.WriteCred(&payload); err != nil {
				return nil, fmt.Errorf("failed to swap credential for %s: %w", targetAcc.Email, err)
			}
		}
	}

	if qi.FetchQuota == nil {
		return nil, fmt.Errorf("quota fetcher not configured")
	}

	// Fetch quota for active credential
	quota, err := qi.FetchQuota(15 * time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch quota for %s: %w", targetAcc.Email, err)
	}
	// A user switch during the swap means agy may have reported the newly chosen account's quota
	if !isAlreadyActive && !shouldRestoreAfterInspect(origEmail) {
		return nil, fmt.Errorf("account switched while inspecting %s; quota result discarded", targetAcc.Email)
	}

	// Ensure email is accurately set
	quota.Email = targetAcc.Email
	if quota.LastChecked.IsZero() {
		quota.LastChecked = time.Now()
	}

	// Cache fresh result and persist
	if qi.Cache != nil {
		qi.Cache.Set(*quota)
		_ = qi.Cache.Save()
	}

	return quota, nil
}

// InspectAll queries quota for all accounts in the vault
func (qi *QuotaInspector) InspectAll(vault *Vault) (map[string]*AccountQuota, error) {
	if vault == nil {
		return nil, fmt.Errorf("vault cannot be nil")
	}

	results := make(map[string]*AccountQuota)
	for _, acc := range vault.Accounts {
		q, err := qi.InspectAccountQuota(vault, acc.Email)
		if err != nil {
			continue
		}
		results[acc.Email] = q
	}

	return results, nil
}

// ForceInspectAccountQuota bypasses the cache and inspects live quota from network
func (qi *QuotaInspector) ForceInspectAccountQuota(vault *Vault, email string) (*AccountQuota, error) {
	if qi.Cache != nil {
		qi.Cache.Delete(email)
	}
	return qi.InspectAccountQuota(vault, email)
}
