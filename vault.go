package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	vaultPathOverride string
	vaultIOMutex      sync.Mutex

	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
	LOCKFILE_EXCLUSIVE_LOCK   = 0x00000002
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

func lockVaultFile(f *os.File, timeout time.Duration) error {
	start := time.Now()
	var ol syscall.Overlapped
	for {
		r1, _, err := procLockFileEx.Call(
			f.Fd(),
			uintptr(LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY),
			0,
			1, 0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 != 0 {
			return nil
		}
		if time.Since(start) >= timeout {
			return fmt.Errorf("failed to acquire vault file lock within %v: %w", timeout, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func unlockVaultFile(f *os.File) error {
	var ol syscall.Overlapped
	r1, _, err := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1, 0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		return fmt.Errorf("failed to unlock vault file: %w", err)
	}
	return nil
}

func isLockError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "locked a portion of the file") || strings.Contains(msg, "lock violation")
}

func parseVaultData(data []byte) (*Vault, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, fmt.Errorf("vault file is empty")
	}

	// 1. Try parsing as version 2 (DPAPI encrypted)
	var encFile EncryptedVaultFile
	if err := json.Unmarshal(trimmed, &encFile); err == nil && encFile.Version >= 2 && encFile.Protected != "" {
		cipherBytes, err := base64.StdEncoding.DecodeString(encFile.Protected)
		if err != nil {
			return nil, false, fmt.Errorf("failed to decode encrypted vault: %w", err)
		}
		plainBytes, err := decryptDPAPI(cipherBytes)
		if err != nil {
			return nil, false, fmt.Errorf("failed to decrypt vault via Windows DPAPI: %w", err)
		}
		var v Vault
		if err := json.Unmarshal(plainBytes, &v); err != nil {
			return nil, false, fmt.Errorf("failed to parse decrypted vault json: %w", err)
		}
		if v.Accounts == nil {
			v.Accounts = []Account{}
		}
		return &v, false, nil
	}

	// 2. Backward compatibility: Try parsing as version 1 (legacy plaintext)
	if bytes.Contains(trimmed, []byte(`"accounts"`)) {
		var legacy Vault
		if err := json.Unmarshal(trimmed, &legacy); err == nil {
			if legacy.Accounts == nil {
				legacy.Accounts = []Account{}
			}
			return &legacy, true, nil
		}
	}

	return nil, false, fmt.Errorf("corrupt or unrecognized vault format")
}

func LoadVault() (*Vault, error) {
	p := getVaultPath()
	bakPath := p + ".bak"

	// 1. Read primary vault file (with retry if file is temporarily locked by active writer)
	var data []byte
	var err error
	start := time.Now()
	for {
		data, err = os.ReadFile(p)
		if err == nil || os.IsNotExist(err) {
			break
		}
		if isLockError(err) && time.Since(start) < 5*time.Second {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		break
	}

	// If primary file doesn't exist at all:
	if err != nil && os.IsNotExist(err) {
		// Check if .bak exists to restore from
		bakData, bakErr := os.ReadFile(bakPath)
		if bakErr == nil && len(bytes.TrimSpace(bakData)) > 0 {
			bakVault, _, parseBakErr := parseVaultData(bakData)
			if parseBakErr == nil {
				fmt.Println("[WARN] Vault was empty/corrupt, restored from backup")
				_ = os.WriteFile(p, bakData, 0600)
				return bakVault, nil
			}
		}
		return &Vault{Accounts: []Account{}}, nil
	}

	// If primary file exists or failed with non-IsNotExist error
	var v *Vault
	var isLegacy bool
	var parseErr error

	if err == nil {
		v, isLegacy, parseErr = parseVaultData(data)
	} else {
		parseErr = err
	}

	if parseErr != nil {
		// accounts.json is empty or corrupt! Check if backup exists
		bakData, bakErr := os.ReadFile(bakPath)
		if bakErr == nil && len(bytes.TrimSpace(bakData)) > 0 {
			bakVault, _, parseBakErr := parseVaultData(bakData)
			if parseBakErr == nil {
				fmt.Println("[WARN] Vault was empty/corrupt, restored from backup")
				_ = os.WriteFile(p, bakData, 0600)
				return bakVault, nil
			}
		}

		// Both are corrupt (or backup does not exist)
		fmt.Println("[ERROR] Both vault and backup are corrupt")
		return &Vault{Accounts: []Account{}}, nil
	}

	if isLegacy {
		// Auto-migrate legacy format
		_ = v.Save()
	}
	return v, nil
}

func (v *Vault) Save() error {
	vaultIOMutex.Lock()
	defer vaultIOMutex.Unlock()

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

	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	// Open or create file for read/write
	var f *os.File
	start := time.Now()
	for {
		f, err = os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0600)
		if err == nil {
			break
		}
		if isLockError(err) && time.Since(start) < 5*time.Second {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return fmt.Errorf("failed to open vault file for writing: %w", err)
	}
	defer f.Close()

	// Acquire Windows file lock (LockFileEx) with 5-second timeout
	if err := lockVaultFile(f, 5*time.Second); err != nil {
		return fmt.Errorf("failed to lock vault file: %w", err)
	}
	defer unlockVaultFile(f)

	// Automatic Backup: Before writing new content, copy current file content to accounts.json.bak
	existingData, err := io.ReadAll(f)
	if err == nil && len(bytes.TrimSpace(existingData)) > 0 {
		bakPath := p + ".bak"
		_ = os.WriteFile(bakPath, existingData, 0600)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}

	return nil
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
