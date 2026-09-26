package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Account struct {
	Email        string    `json:"email"`
	Name         string    `json:"name,omitempty"`
	RefreshToken string    `json:"refresh_token"`
	AccessToken  string    `json:"access_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitempty"`
	Source       string    `json:"source"` // "ide" or "cli"
	LastUpdated  time.Time `json:"last_updated"`
}

type Vault struct {
	Accounts []Account `json:"accounts"`
}

// EncryptedVaultFile represents the on-disk storage format protected by Windows DPAPI
type EncryptedVaultFile struct {
	Version   int    `json:"version"`
	Protected string `json:"protected"` // Base64-encoded DPAPI blob
}

var vaultPathOverride string

func getVaultPath() string {
	if vaultPathOverride != "" {
		return vaultPathOverride
	}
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
	os.MkdirAll(dir, 0755)
	return filepath.Join(dir, "accounts.json")
}

func LoadVault() (*Vault, error) {
	p := getVaultPath()
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &Vault{Accounts: []Account{}}, nil
		}
		return nil, err
	}

	// 1. Try parsing as version 2 (DPAPI encrypted)
	var encFile EncryptedVaultFile
	if err := json.Unmarshal(data, &encFile); err == nil && encFile.Version >= 2 && encFile.Protected != "" {
		cipherBytes, err := base64.StdEncoding.DecodeString(encFile.Protected)
		if err != nil {
			return nil, fmt.Errorf("failed to decode encrypted vault: %w", err)
		}
		plainBytes, err := decryptDPAPI(cipherBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt vault via Windows DPAPI: %w", err)
		}
		var v Vault
		if err := json.Unmarshal(plainBytes, &v); err != nil {
			return nil, fmt.Errorf("failed to parse decrypted vault json: %w", err)
		}
		return &v, nil
	}

	// 2. Backward compatibility: Try parsing as version 1 (legacy plaintext)
	var legacy Vault
	if err := json.Unmarshal(data, &legacy); err == nil && len(legacy.Accounts) > 0 {
		// Auto-migrate to encrypted format immediately
		_ = legacy.Save()
		return &legacy, nil
	}

	return &Vault{Accounts: []Account{}}, nil
}

func (v *Vault) Save() error {
	p := getVaultPath()
	rawJson, err := json.Marshal(v)
	if err != nil {
		return err
	}

	encryptedBytes, err := encryptDPAPI(rawJson)
	if err != nil {
		return fmt.Errorf("failed to encrypt vault with DPAPI: %w", err)
	}

	encFile := EncryptedVaultFile{
		Version:   2,
		Protected: base64.StdEncoding.EncodeToString(encryptedBytes),
	}

	data, err := json.MarshalIndent(encFile, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0600)
}

func (v *Vault) Upsert(acc Account) {
	for i, existing := range v.Accounts {
		if strings.EqualFold(existing.Email, acc.Email) {
			if acc.RefreshToken != "" {
				v.Accounts[i].RefreshToken = acc.RefreshToken
			}
			if acc.AccessToken != "" {
				v.Accounts[i].AccessToken = acc.AccessToken
			}
			if acc.IDToken != "" {
				v.Accounts[i].IDToken = acc.IDToken
			}
			if !acc.Expiry.IsZero() {
				v.Accounts[i].Expiry = acc.Expiry
			}
			if acc.Name != "" {
				v.Accounts[i].Name = acc.Name
			}
			v.Accounts[i].LastUpdated = time.Now()
			return
		}
	}
	if acc.LastUpdated.IsZero() {
		acc.LastUpdated = time.Now()
	}
	v.Accounts = append(v.Accounts, acc)
}

func (v *Vault) Remove(identifier string) (*Account, error) {
	idx, err := strconv.Atoi(identifier)
	if err == nil {
		if idx >= 1 && idx <= len(v.Accounts) {
			removed := v.Accounts[idx-1]
			v.Accounts = append(v.Accounts[:idx-1], v.Accounts[idx:]...)
			return &removed, nil
		}
		return nil, fmt.Errorf("invalid account index (available: 1 - %d)", len(v.Accounts))
	}

	for i, acc := range v.Accounts {
		if strings.EqualFold(acc.Email, identifier) || strings.Contains(strings.ToLower(acc.Email), strings.ToLower(identifier)) {
			removed := acc
			v.Accounts = append(v.Accounts[:i], v.Accounts[i+1:]...)
			return &removed, nil
		}
	}
	return nil, fmt.Errorf("account '%s' not found", identifier)
}

func (v *Vault) Find(identifier string) (*Account, error) {
	idx, err := strconv.Atoi(identifier)
	if err == nil {
		if idx >= 1 && idx <= len(v.Accounts) {
			return &v.Accounts[idx-1], nil
		}
		return nil, fmt.Errorf("invalid account index (available: 1 - %d)", len(v.Accounts))
	}

	for i, acc := range v.Accounts {
		if strings.EqualFold(acc.Email, identifier) || strings.Contains(strings.ToLower(acc.Email), strings.ToLower(identifier)) {
			return &v.Accounts[i], nil
		}
	}
	return nil, fmt.Errorf("account '%s' not found in switcher vault", identifier)
}

// FindByEmail searches for an account by exact email address (case-insensitive)
func (v *Vault) FindByEmail(email string) (*Account, error) {
	target := strings.ToLower(strings.TrimSpace(email))
	for i, acc := range v.Accounts {
		if strings.EqualFold(strings.TrimSpace(acc.Email), target) {
			return &v.Accounts[i], nil
		}
	}
	return nil, fmt.Errorf("account '%s' not found in switcher vault", email)
}

