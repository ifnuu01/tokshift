package main

import (
	"fmt"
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
}