package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Quota inspection of a non-active account temporarily swaps the global Windows credential,
// because `agy -p /quota` only reports the active account. While that swap is in progress the
// marker below records the user's real account so that:
//   - getActiveCLIEmail (and therefore `status --json`, which the IDE extension polls) keeps
//     reporting the real account instead of turning the temporary swap into a permanent switch
//   - a second process never starts its own swap and "restores" the wrong account
//   - a swap interrupted by a crash or a killed process is undone on the next run

// inspectSwapMaxAge bounds a swap: one agy /quota run times out after 15s, so anything older is stale
const inspectSwapMaxAge = 2 * time.Minute

type inspectSwapMarker struct {
	PID           int       `json:"pid"`
	OriginalEmail string    `json:"original_email"`
	StartedAt     time.Time `json:"started_at"`
}

// ErrInspectSwapBusy is returned when another live process is already inspecting via a swap
var ErrInspectSwapBusy = errors.New("another agy-switch process is inspecting quotas; try again shortly")

func getInspectSwapPath() string {
	return filepath.Join(filepath.Dir(GetActiveSwitchPath()), "inspect_swap.json")
}

func readInspectSwapMarker() *inspectSwapMarker {
	data, err := os.ReadFile(getInspectSwapPath())
	if err != nil {
		return nil
	}
	var m inspectSwapMarker
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	return &m
}

// isLive reports whether the marker belongs to a still-running swap
func (m *inspectSwapMarker) isLive() bool {
	if m == nil || time.Since(m.StartedAt) > inspectSwapMaxAge {
		return false
	}
	return processExists(m.PID)
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid) // on Windows this opens a process handle and fails for dead PIDs
	if err != nil {
		return false
	}
	_ = p.Release()
	return true
}

// claimInspectSwap atomically creates the marker. It fails with ErrInspectSwapBusy if a live swap
// exists, and replaces a stale one (whose credential was already restored by recoverInspectSwap).
func claimInspectSwap(originalEmail string) error {
	p := getInspectSwapPath()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.Marshal(inspectSwapMarker{PID: os.Getpid(), OriginalEmail: originalEmail, StartedAt: time.Now()})
	if err != nil {
		return err
	}

	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, werr := f.Write(data)
			cerr := f.Close()
			if werr != nil {
				return werr
			}
			return cerr
		}
		if !os.IsExist(err) {
			return err
		}
		if existing := readInspectSwapMarker(); existing.isLive() {
			return ErrInspectSwapBusy
		}
		_ = os.Remove(p)
	}
	return ErrInspectSwapBusy
}

// noteSwitchDuringInspectSwap records a real user switch made while a swap is in progress (in
// another process or in this one, e.g. the TUI's background quota streamer), so the swap owner
// restores nothing afterwards instead of reverting the user's choice.
func noteSwitchDuringInspectSwap(email string) {
	m := readInspectSwapMarker()
	if !m.isLive() {
		return
	}
	m.OriginalEmail = email
	if data, err := json.Marshal(m); err == nil {
		_ = writeFileAtomic(getInspectSwapPath(), data)
	}
}

// shouldRestoreAfterInspect reports whether the swap owner should still restore origEmail:
// false when a user switch happened meanwhile (the marker then names the newly chosen account)
func shouldRestoreAfterInspect(origEmail string) bool {
	m := readInspectSwapMarker()
	return m == nil || strings.EqualFold(m.OriginalEmail, origEmail)
}

func releaseInspectSwap() {
	if m := readInspectSwapMarker(); m != nil && m.PID != os.Getpid() {
		return // never delete another process's marker
	}
	_ = os.Remove(getInspectSwapPath())
}

// recoverInspectSwap undoes a swap whose process died before restoring the real account.
func recoverInspectSwap(vault *Vault, errOut io.Writer) {
	m := readInspectSwapMarker()
	if m == nil || m.isLive() {
		return
	}
	defer os.Remove(getInspectSwapPath())

	if m.OriginalEmail == "" || vault == nil {
		return
	}
	acc, err := vault.FindByEmail(m.OriginalEmail)
	if err != nil {
		fmt.Fprintf(errOut, "%s[WARN]%s An interrupted quota check left another account active and %s is not in the vault to restore.\n",
			ColorYellow, ColorReset, m.OriginalEmail)
		return
	}
	if err := writeCurrentCred(credPayloadFromAccount(acc)); err != nil {
		fmt.Fprintf(errOut, "%s[WARN]%s Failed to restore %s after an interrupted quota check: %v\n", ColorYellow, ColorReset, m.OriginalEmail, err)
		return
	}
	fmt.Fprintf(errOut, "%s[RESTORED]%s Active account restored to %s after an interrupted quota check.\n", ColorYellow, ColorReset, m.OriginalEmail)
}

// credPayloadFromAccount builds the Windows Credential Manager payload for an account
func credPayloadFromAccount(acc *Account) *TokenPayload {
	var payload TokenPayload
	payload.Token.AccessToken = acc.AccessToken
	payload.Token.TokenType = "Bearer"
	payload.Token.RefreshToken = acc.RefreshToken
	payload.Token.Expiry = acc.Expiry
	payload.AuthMethod = "consumer"
	payload.IDToken = acc.IDToken
	return &payload
}
