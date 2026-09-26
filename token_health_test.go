package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCheckAccountTokenHealth(t *testing.T) {
	tests := []struct {
		name           string
		account        *Account
		expectedStatus TokenHealthStatus
	}{
		{
			name:           "Nil Account",
			account:        nil,
			expectedStatus: TokenUnknown,
		},
		{
			name: "No Refresh Token",
			account: &Account{
				Email: "test@example.com",
			},
			expectedStatus: TokenUnknown,
		},
		{
			name: "Token Already Expired",
			account: &Account{
				Email:        "test@example.com",
				RefreshToken: "rt_123",
				Expiry:       time.Now().Add(-15 * time.Minute),
			},
			expectedStatus: TokenExpired,
		},
		{
			name: "Token Expiring Soon (<10m)",
			account: &Account{
				Email:        "test@example.com",
				RefreshToken: "rt_123",
				Expiry:       time.Now().Add(5 * time.Minute),
			},
			expectedStatus: TokenExpiringSoon,
		},
		{
			name: "Token Healthy (>10m)",
			account: &Account{
				Email:        "test@example.com",
				RefreshToken: "rt_123",
				AccessToken:  "valid_at",
				Expiry:       time.Now().Add(45 * time.Minute),
			},
			expectedStatus: TokenHealthy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, _ := CheckAccountTokenHealth(tt.account)
			if status != tt.expectedStatus {
				t.Errorf("CheckAccountTokenHealth() = %v, want %v", status, tt.expectedStatus)
			}
			// Test alias GetTokenStatus
			aliasStatus, _ := GetTokenStatus(tt.account)
			if aliasStatus != tt.expectedStatus {
				t.Errorf("GetTokenStatus() = %v, want %v", aliasStatus, tt.expectedStatus)
			}
		})
	}
}

func TestFormatTokenHealthBadge(t *testing.T) {
	tests := []struct {
		name      string
		status    TokenHealthStatus
		remaining time.Duration
		contains  string
	}{
		{
			name:      "Healthy hours and mins",
			status:    TokenHealthy,
			remaining: 90 * time.Minute,
			contains:  "TOKEN: 1h 30m",
		},
		{
			name:      "Healthy mins only",
			status:    TokenHealthy,
			remaining: 45 * time.Minute,
			contains:  "TOKEN: 45m",
		},
		{
			name:      "Expiring Soon",
			status:    TokenExpiringSoon,
			remaining: 8 * time.Minute,
			contains:  "EXPIRING IN 8m",
		},
		{
			name:      "Expired",
			status:    TokenExpired,
			remaining: 0,
			contains:  "EXPIRED",
		},
		{
			name:      "Unknown",
			status:    TokenUnknown,
			remaining: 0,
			contains:  "UNKNOWN",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			badge := FormatTokenHealthBadge(tt.status, tt.remaining)
			if !strings.Contains(badge, tt.contains) {
				t.Errorf("FormatTokenHealthBadge() = %q, expected to contain %q", badge, tt.contains)
			}
		})
	}
}

func TestEnsureAccountTokenValid(t *testing.T) {
	// Mock the refresher
	originalRefresher := tokenRefresherFunc
	defer func() { tokenRefresherFunc = originalRefresher }()

	refreshedCount := 0
	tokenRefresherFunc = func(rt string) (*RefreshTokenResponse, error) {
		refreshedCount++
		return &RefreshTokenResponse{
			AccessToken: "new_access_token_xyz",
			ExpiresIn:   3600,
		}, nil
	}

	// Case 1: Healthy token should NOT refresh
	healthyAcc := &Account{
		Email:        "healthy@example.com",
		RefreshToken: "rt_healthy",
		AccessToken:  "existing_at",
		Expiry:       time.Now().Add(30 * time.Minute),
	}
	if err := EnsureAccountTokenValid(healthyAcc, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if refreshedCount != 0 {
		t.Errorf("expected 0 refreshes for healthy token, got %d", refreshedCount)
	}

	// Case 2: Expired token SHOULD refresh
	expiredAcc := &Account{
		Email:        "expired@example.com",
		RefreshToken: "rt_expired",
		Expiry:       time.Now().Add(-5 * time.Minute),
	}
	if err := EnsureAccountTokenValid(expiredAcc, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if refreshedCount != 1 {
		t.Errorf("expected 1 refresh for expired token, got %d", refreshedCount)
	}
	if expiredAcc.AccessToken != "new_access_token_xyz" {
		t.Errorf("expected updated access token, got %s", expiredAcc.AccessToken)
	}

	// Case 3: Error during refresh should bubble up
	tokenRefresherFunc = func(rt string) (*RefreshTokenResponse, error) {
		return nil, fmt.Errorf("oauth error: invalid_grant")
	}
	errAcc := &Account{
		Email:        "bad@example.com",
		RefreshToken: "bad_rt",
		Expiry:       time.Now().Add(-1 * time.Hour),
	}
	if err := EnsureAccountTokenValid(errAcc, nil); err == nil {
		t.Error("expected error for failed refresh, got nil")
	}

	// Case 4: Nil account error
	if err := EnsureAccountTokenValid(nil, nil); err == nil {
		t.Error("expected error for nil account, got nil")
	}

	// Case 5: Missing refresh token error on expired account
	noRtAcc := &Account{
		Email:  "nort@example.com",
		Expiry: time.Now().Add(-1 * time.Hour),
	}
	if err := EnsureAccountTokenValid(noRtAcc, nil); err == nil {
		t.Error("expected error for missing refresh token, got nil")
	}

	// Case 6: Alias EnsureValidToken
	tokenRefresherFunc = func(rt string) (*RefreshTokenResponse, error) {
		return &RefreshTokenResponse{AccessToken: "alias_at", ExpiresIn: 3600}, nil
	}
	aliasAcc := &Account{
		Email:        "alias@example.com",
		RefreshToken: "rt_alias",
		Expiry:       time.Now().Add(-10 * time.Minute),
	}
	if err := EnsureValidToken(aliasAcc, nil); err != nil {
		t.Fatalf("EnsureValidToken failed: %v", err)
	}
	if aliasAcc.AccessToken != "alias_at" {
		t.Errorf("expected access token 'alias_at', got %s", aliasAcc.AccessToken)
	}

	// Case 7: Update and save to vault
	tokenRefresherFunc = func(rt string) (*RefreshTokenResponse, error) {
		return &RefreshTokenResponse{AccessToken: "vault_saved_at", IDToken: "vault_id_token", ExpiresIn: 7200}, nil
	}
	vaultAcc := Account{
		Email:        "vault_test@example.com",
		RefreshToken: "rt_vault",
		Expiry:       time.Now().Add(-5 * time.Minute),
	}
	testVault := &Vault{
		Accounts: []Account{vaultAcc},
	}
	if err := EnsureAccountTokenValid(&testVault.Accounts[0], testVault); err != nil {
		t.Fatalf("unexpected error with vault: %v", err)
	}
	if testVault.Accounts[0].AccessToken != "vault_saved_at" {
		t.Errorf("expected updated access token in vault, got %s", testVault.Accounts[0].AccessToken)
	}
	if testVault.Accounts[0].IDToken != "vault_id_token" {
		t.Errorf("expected updated ID token in vault, got %s", testVault.Accounts[0].IDToken)
	}
}
