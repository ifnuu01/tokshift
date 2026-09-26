package main

import (
	"fmt"
	"time"
)

// TokenHealthStatus represents the operational status of an account token.
type TokenHealthStatus string

const (
	TokenHealthy      TokenHealthStatus = "healthy"
	TokenExpiringSoon TokenHealthStatus = "expiring_soon"
	TokenExpired      TokenHealthStatus = "expired"
	TokenUnknown      TokenHealthStatus = "unknown"
)

// DefaultTokenExpiryBuffer defines the lead time before actual expiration to trigger refresh.
const DefaultTokenExpiryBuffer = 10 * time.Minute

// CheckAccountTokenHealth inspects an account's token expiry timestamp and returns its health state.
func CheckAccountTokenHealth(acc *Account) (TokenHealthStatus, time.Duration) {
	if acc == nil {
		return TokenUnknown, 0
	}

	if acc.RefreshToken == "" {
		return TokenUnknown, 0
	}

	if acc.Expiry.IsZero() {
		if acc.AccessToken == "" {
			return TokenExpired, 0
		}
		return TokenUnknown, 0
	}

	now := time.Now()
	if now.After(acc.Expiry) {
		return TokenExpired, 0
	}

	remaining := acc.Expiry.Sub(now)
	if remaining <= DefaultTokenExpiryBuffer {
		return TokenExpiringSoon, remaining
	}

	return TokenHealthy, remaining
}

// GetTokenStatus is an alias for CheckAccountTokenHealth adhering to TICKET-11 specification.
func GetTokenStatus(acc *Account) (TokenHealthStatus, time.Duration) {
	return CheckAccountTokenHealth(acc)
}

// FormatTokenHealthBadge renders an ANSI-colored status indicator for TUI inspector.
func FormatTokenHealthBadge(status TokenHealthStatus, remaining time.Duration) string {
	switch status {
	case TokenHealthy:
		mins := int(remaining.Minutes())
		if mins >= 60 {
			hours := mins / 60
			remMins := mins % 60
			return fmt.Sprintf("%s🟢 [TOKEN: %dh %dm]%s", ColorBoldGreen, hours, remMins, ColorReset)
		}
		return fmt.Sprintf("%s🟢 [TOKEN: %dm]%s", ColorBoldGreen, mins, ColorReset)
	case TokenExpiringSoon:
		mins := int(remaining.Minutes())
		return fmt.Sprintf("%s🟡 [TOKEN: EXPIRING IN %dm]%s", ColorBoldYellow, mins, ColorReset)
	case TokenExpired:
		return fmt.Sprintf("%s🔴 [TOKEN: EXPIRED]%s", ColorBoldRed, ColorReset)
	default:
		return fmt.Sprintf("%s⚪ [TOKEN: UNKNOWN]%s", ColorGray, ColorReset)
	}
}

// tokenRefresherFunc allows dependency injection for tests
var tokenRefresherFunc = RefreshAccessToken

// EnsureAccountTokenValid checks if an account token needs refresh and executes auto-refresh before use.
// If refreshed, the account and vault are updated and saved.
func EnsureAccountTokenValid(acc *Account, vault *Vault) error {
	if acc == nil {
		return fmt.Errorf("account is nil")
	}

	status, _ := CheckAccountTokenHealth(acc)
	if status != TokenExpired && status != TokenExpiringSoon && acc.AccessToken != "" {
		return nil // Token is already healthy
	}

	if acc.RefreshToken == "" {
		return fmt.Errorf("account %s has no refresh token", acc.Email)
	}

	resp, err := tokenRefresherFunc(acc.RefreshToken)
	if err != nil {
		return fmt.Errorf("failed to refresh token for %s: %w", acc.Email, err)
	}

	acc.AccessToken = resp.AccessToken
	if resp.IDToken != "" {
		acc.IDToken = resp.IDToken
	}
	expiresIn := resp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600 // Default to 1 hour if not specified
	}
	acc.Expiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
	acc.LastUpdated = time.Now()

	if vault != nil {
		vault.Upsert(*acc)
		_ = vault.Save()
	}

	return nil
}

// EnsureValidToken is an alias for EnsureAccountTokenValid adhering to TICKET-11 specification.
func EnsureValidToken(acc *Account, vault *Vault) error {
	return EnsureAccountTokenValid(acc, vault)
}
