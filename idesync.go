package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func getIDEMasterKey(localStatePath string) ([]byte, error) {
	data, err := os.ReadFile(localStatePath)
	if err != nil {
		return nil, err
	}
	var state struct {
		OsCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	rawKey, err := base64.StdEncoding.DecodeString(state.OsCrypt.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if len(rawKey) < 5 || string(rawKey[:5]) != "DPAPI" {
		return nil, fmt.Errorf("invalid DPAPI prefix in Local State")
	}
	return decryptDPAPI(rawKey[5:])
}

func decryptIDESecret(masterKey, buf []byte) (string, error) {
	if len(buf) < 3+12+16 {
		return "", fmt.Errorf("buffer too short")
	}
	nonce := buf[3 : 3+12]
	ciphertext := buf[15 : len(buf)-16]
	tag := buf[len(buf)-16:]

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	combined := append(ciphertext, tag...)
	plain, err := gcm.Open(nil, nonce, combined, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

type IDESecretDumpItem struct {
	Key  string `json:"key"`
	Data []byte `json:"data"`
}

// findIDEPaths locates state.vscdb and Local State dynamically across common Antigravity IDE directories
func findIDEPaths(appData string) (stateDB, localState string, err error) {
	candidates := []string{"Antigravity IDE", "Antigravity"}
	for _, folder := range candidates {
		db := filepath.Join(appData, folder, "User", "globalStorage", "state.vscdb")
		ls := filepath.Join(appData, folder, "Local State")
		if _, errDB := os.Stat(db); errDB == nil {
			if _, errLS := os.Stat(ls); errLS == nil {
				return db, ls, nil
			}
		}
	}
	return "", "", fmt.Errorf("Antigravity IDE storage (state.vscdb) not found in %%APPDATA%%")
}

// SyncFromIDE scans Antigravity IDE storage for accounts and updates the vault
func SyncFromIDE(v *Vault) (int, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		home, _ := os.UserHomeDir()
		if home == "" {
			home = os.Getenv("USERPROFILE")
		}
		appData = filepath.Join(home, "AppData", "Roaming")
	}

	ideStateDB, ideLocalState, err := findIDEPaths(appData)
	if err != nil {
		return 0, err
	}

	masterKey, err := getIDEMasterKey(ideLocalState)
	if err != nil {
		return 0, fmt.Errorf("failed to decrypt IDE master key: %w", err)
	}

	// Use node:sqlite to dump rows safely without locking or requiring cgo
	nodeScript := fmt.Sprintf(`
const { DatabaseSync } = require('node:sqlite');
try {
  const db = new DatabaseSync(%q, { readOnly: true });
  const rows = db.prepare("SELECT key, value FROM ItemTable WHERE key LIKE 'secret://%%ag.account%%'").all();
  const res = [];
  for (const r of rows) {
    try {
      const parsed = JSON.parse(r.value);
      if (parsed && parsed.data) {
        res.push({ key: r.key, data: parsed.data });
      }
    } catch(e) {}
  }
  process.stdout.write(JSON.stringify(res));
} catch(e) {
  process.stderr.write(e.message);
  process.exit(1);
}
`, ideStateDB)

	cmd := exec.Command("node", "-e", nodeScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW: 100% silent, no terminal flicker
	}
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("node reader execution failed (ensure Node.js is installed): %w", err)
	}

	var items []IDESecretDumpItem
	if err := json.Unmarshal(out, &items); err != nil {
		return 0, fmt.Errorf("failed to parse dumped IDE items: %w", err)
	}

	syncedCount := 0
	dirty := false
	for _, item := range items {
		decryptedText, err := decryptIDESecret(masterKey, item.Data)
		if err != nil {
			continue
		}

		var secretData struct {
			AccessToken     string `json:"access_token"`
			RefreshToken    string `json:"refresh_token"`
			ExpiryTimestamp int64  `json:"expiry_timestamp"`
		}
		if err := json.Unmarshal([]byte(decryptedText), &secretData); err != nil {
			continue
		}

		// Extract email from key: secret://{"extensionId":"...","key":"ag.account.<email>"}
		email := ""
		if idx := strings.Index(item.Key, "ag.account."); idx != -1 {
			raw := item.Key[idx+len("ag.account."):]
			email = strings.TrimRight(raw, `"} `)
		}
		if email == "" {
			continue
		}

		var exp time.Time
		if secretData.ExpiryTimestamp > 0 {
			exp = time.UnixMilli(secretData.ExpiryTimestamp)
		}

		added, changed := mergeIDEItem(v, email, secretData.RefreshToken, secretData.AccessToken, exp)
		if added {
			syncedCount++
		}
		if changed {
			dirty = true
		}
	}

	// Save refreshed tokens of existing IDE accounts too, not only newly added accounts
	if dirty {
		v.Save()
	}
	return syncedCount, nil
}

// mergeIDEItem merges an IDE account into the vault:
// - Never removes existing accounts
// - Never replaces or overwrites existing OAuth/CLI accounts
// - Only adds new accounts or refreshes existing IDE account tokens
// Returns added=true if a new account was added, changed=true if the vault was modified.
func mergeIDEItem(v *Vault, email, refreshToken, accessToken string, exp time.Time) (added bool, changed bool) {
	existing, _ := v.FindByEmail(email)
	if existing != nil {
		// Existing OAuth / CLI accounts must be preserved even if IDE sync returns fewer accounts
		if existing.Source == "cli" || existing.Source == "oauth" {
			return false, false
		}
		// If existing account is already from IDE, update refreshed tokens
		if refreshToken != "" && refreshToken != existing.RefreshToken {
			existing.RefreshToken = refreshToken
			changed = true
		}
		if accessToken != "" && accessToken != existing.AccessToken {
			existing.AccessToken = accessToken
			changed = true
		}
		if !exp.IsZero() && !exp.Equal(existing.Expiry) {
			existing.Expiry = exp
			changed = true
		}
		if changed {
			existing.LastUpdated = time.Now()
		}
		return false, changed
	}

	acc := Account{
		Email:        email,
		RefreshToken: refreshToken,
		AccessToken:  accessToken,
		Expiry:       exp,
		Source:       "ide",
		LastUpdated:  time.Now(),
	}
	v.Upsert(acc)
	return true, true
}
