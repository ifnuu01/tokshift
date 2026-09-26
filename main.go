package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const Version = "1.0.0"

// ANSI Color Tokens
const (
	ColorReset     = "\033[0m"
	ColorBold      = "\033[1m"
	ColorDim       = "\033[2m"
	ColorGreen     = "\033[32m"
	ColorBoldGreen = "\033[1;32m"
	ColorCyan      = "\033[36m"
	ColorBoldCyan  = "\033[1;36m"
	ColorYellow    = "\033[33m"
	ColorBoldYellow= "\033[1;33m"
	ColorRed       = "\033[31m"
	ColorBoldRed   = "\033[1;31m"
	ColorGray      = "\033[90m"
	ColorMagenta   = "\033[35m"
)

// enableANSI enables virtual terminal processing in Windows console host
func enableANSI() {
	stdout := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode := kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode := kernel32.NewProc("SetConsoleMode")
	if r1, _, _ := procGetConsoleMode.Call(uintptr(stdout), uintptr(unsafe.Pointer(&mode))); r1 != 0 {
		const enableVirtualTerminalProcessing = 0x0004
		procSetConsoleMode.Call(uintptr(stdout), uintptr(mode|enableVirtualTerminalProcessing))
	}
}

func main() {
	enableANSI()
	args := os.Args[1:]

	vault, err := LoadVault()
	if err != nil {
		fmt.Printf("%s[WARN]%s Failed to read accounts vault: %v\n", ColorYellow, ColorReset, err)
		vault = &Vault{Accounts: []Account{}}
	}

	// Auto sync if vault has no accounts
	if len(vault.Accounts) == 0 {
		count, _ := SyncFromIDE(vault)
		if count > 0 {
			vault.Save()
		}
	}

	// Auto import currently active CLI credential if valid and not already in vault
	if cred, err := ReadCurrentCred(); err == nil && cred != nil && cred.Token.RefreshToken != "" {
		email := ""
		if cred.IDToken != "" {
			email = ExtractEmailFromIDToken(cred.IDToken)
		}
		if email == "" && cred.Token.AccessToken != "" {
			if info, err := FetchUserInfo(cred.Token.AccessToken); err == nil && info != nil {
				email = info.Email
			}
		}
		if email != "" {
			if _, err := vault.Find(email); err != nil {
				vault.Upsert(Account{
					Email:        email,
					RefreshToken: cred.Token.RefreshToken,
					AccessToken:  cred.Token.AccessToken,
					IDToken:      cred.IDToken,
					Expiry:       cred.Token.Expiry,
					Source:       "cli",
					LastUpdated:  time.Now(),
				})
				vault.Save()
			}
		}
	}

	if len(args) == 0 {
		runInteractiveMenu(vault)
		return
	}

	cmd := strings.ToLower(args[0])

	switch cmd {
	case "status", "list", "ls":
		if hasFlag(args, "--json") {
			showStatusJSON(vault)
			return
		}
		showStatus(vault)
	case "sync":
		runSync(vault)
	case "add":
		runAdd(vault, args[1:])
	case "remove", "rm", "del", "delete":
		if len(args) < 2 {
			fmt.Printf("%sUsage:%s agy-switch remove <number or email>\n", ColorYellow, ColorReset)
			return
		}
		runRemove(vault, args[1])
	case "help", "-h", "--help", "/?":
		showHelp()
	case "version", "-v", "--version":
		fmt.Printf("agy-switch %sv%s%s (Windows x86/x64)\n", ColorBoldCyan, Version, ColorReset)
	case "switch":
		if len(args) < 2 {
			fmt.Printf("%sUsage:%s agy-switch switch <number or email> [--json]\n", ColorYellow, ColorReset)
			return
		}
		isJSON := hasFlag(args, "--json")
		runSwitch(vault, args[1], isJSON)
	case "guard":
		RunGuardCommand(vault, args[1:])
	case "watch":
		RunWatchCommand(vault, args[1:])
	default:
		// Attempt direct switch: agy-switch 1 or agy-switch email@gmail.com
		isJSON := hasFlag(args, "--json")
		runSwitch(vault, args[0], isJSON)
	}
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if strings.EqualFold(a, flag) {
			return true
		}
	}
	return false
}

func showStatusJSON(vault *Vault) {
	activeEmail := getActiveCLIEmail()
	type AccSummary struct {
		Email  string `json:"email"`
		Name   string `json:"name,omitempty"`
		Source string `json:"source"`
		Active bool   `json:"active"`
	}
	res := struct {
		Status   string       `json:"status"`
		Active   string       `json:"active"`
		Accounts []AccSummary `json:"accounts"`
	}{
		Status:   "ok",
		Active:   activeEmail,
		Accounts: make([]AccSummary, 0, len(vault.Accounts)),
	}

	for _, acc := range vault.Accounts {
		res.Accounts = append(res.Accounts, AccSummary{
			Email:  acc.Email,
			Name:   acc.Name,
			Source: acc.Source,
			Active: strings.EqualFold(acc.Email, activeEmail),
		})
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
}

func printHeader() {
	fmt.Println()
	fmt.Printf("%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldCyan, ColorReset)
	fmt.Printf("%s│%s         ✦  %sAGY-SWITCH%s · %sACCOUNT CONTROLLER%s  ✦         %s│%s\n",
		ColorBoldCyan, ColorReset, ColorBoldGreen, ColorReset, ColorBold, ColorReset, ColorBoldCyan, ColorReset)
	fmt.Printf("%s│%s     Fast Multi-Account Switcher for Antigravity & Orca  %s│%s\n",
		ColorBoldCyan, ColorDim, ColorBoldCyan, ColorReset)
	fmt.Printf("%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldCyan, ColorReset)
}

func getActiveCLIEmail() string {
	cred, err := ReadCurrentCred()
	if err != nil || cred == nil {
		return ""
	}
	if cred.IDToken != "" {
		if email := ExtractEmailFromIDToken(cred.IDToken); email != "" {
			return email
		}
	}
	if cred.Token.AccessToken != "" {
		if info, err := FetchUserInfo(cred.Token.AccessToken); err == nil && info != nil {
			return info.Email
		}
	}
	return ""
}

func showStatus(vault *Vault) {
	activeEmail := getActiveCLIEmail()
	printHeader()

	if activeEmail != "" {
		fmt.Printf("  Active CLI Account : %s● %s%s\n", ColorBoldGreen, activeEmail, ColorReset)
	} else {
		fmt.Printf("  Active CLI Account : %s(none detected / logged out)%s\n", ColorYellow, ColorReset)
	}
	fmt.Printf("  Accounts in Vault  : %s%d account(s)%s\n", ColorBold, len(vault.Accounts), ColorReset)
	fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)

	for i, acc := range vault.Accounts {
		isActive := strings.EqualFold(acc.Email, activeEmail)
		statusBullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
		tag := ""
		if isActive {
			statusBullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
			tag = fmt.Sprintf(" %s[ACTIVE CLI]%s", ColorBoldGreen, ColorReset)
		}
		sourceTag := fmt.Sprintf("%s(%s)%s", ColorDim, acc.Source, ColorReset)
		fmt.Printf("  %s[%d]%s  %s  %-32s %s%s\n", ColorBold, i+1, ColorReset, statusBullet, acc.Email, sourceTag, tag)
	}
	fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n\n", ColorGray, ColorReset)
}

func runSync(vault *Vault) {
	fmt.Printf("%s[SYNC]%s Scanning Antigravity IDE storage (state.vscdb)...\n", ColorCyan, ColorReset)
	count, err := SyncFromIDE(vault)
	if err != nil {
		fmt.Printf("%s[ERROR]%s Sync failed: %v\n", ColorBoldRed, ColorReset, err)
		return
	}
	fmt.Printf("%s[SUCCESS]%s Synced %d account(s) from Antigravity IDE!\n", ColorBoldGreen, ColorReset, count)
	showStatus(vault)
}

func runAdd(vault *Vault, args []string) {
	if len(args) >= 2 && args[0] == "--token" {
		refreshToken := strings.TrimSpace(args[1])
		fmt.Printf("%s[OAUTH]%s Validating refresh token against Google OAuth...\n", ColorCyan, ColorReset)
		res, err := RefreshAccessToken(refreshToken)
		if err != nil {
			fmt.Printf("%s[ERROR]%s Token validation failed: %v\n", ColorBoldRed, ColorReset, err)
			return
		}
		info, err := FetchUserInfo(res.AccessToken)
		email := ""
		name := ""
		if err == nil && info != nil {
			email = info.Email
			name = info.Name
		}
		if email == "" && res.IDToken != "" {
			email = ExtractEmailFromIDToken(res.IDToken)
		}
		if email == "" {
			fmt.Print("Enter email address for this account: ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				email = strings.TrimSpace(scanner.Text())
			}
		}

		acc := Account{
			Email:        email,
			Name:         name,
			RefreshToken: refreshToken,
			AccessToken:  res.AccessToken,
			IDToken:      res.IDToken,
			Expiry:       time.Now().Add(time.Duration(res.ExpiresIn) * time.Second),
			Source:       "token",
			LastUpdated:  time.Now(),
		}
		vault.Upsert(acc)
		vault.Save()
		fmt.Printf("\n%s[SUCCESS]%s Account %s%s%s added successfully!\n", ColorBoldGreen, ColorReset, ColorBold, email, ColorReset)
		askToActivate(vault, acc)
		return
	}

	// Browser OAuth flow
	acc, err := StartBrowserOAuthFlow()
	if err != nil {
		fmt.Printf("\n%s[ERROR]%s OAuth login failed: %v\n", ColorBoldRed, ColorReset, err)
		return
	}

	vault.Upsert(*acc)
	vault.Save()
	fmt.Printf("\n%s[SUCCESS]%s Account %s%s%s added to vault!\n", ColorBoldGreen, ColorReset, ColorBold, acc.Email, ColorReset)
	askToActivate(vault, *acc)
}

func askToActivate(vault *Vault, acc Account) {
	fmt.Printf("Switch to this account in CLI right now? [Y/n]: ")
	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() {
		text := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if text == "" || text == "y" || text == "yes" {
			runSwitch(vault, acc.Email, false)
		}
	}
}

func runRemove(vault *Vault, identifier string) {
	removed, err := vault.Remove(identifier)
	if err != nil {
		fmt.Printf("%s[ERROR]%s Remove failed: %v\n", ColorBoldRed, ColorReset, err)
		return
	}
	vault.Save()
	fmt.Printf("%s[SUCCESS]%s Account '%s' removed from switcher vault.\n", ColorBoldGreen, ColorReset, removed.Email)
}

func runSwitch(vault *Vault, identifier string, isJSON bool) {
	acc, err := vault.Find(identifier)
	if err != nil {
		// If not found in vault, try one sync from IDE then retry
		SyncFromIDE(vault)
		acc, err = vault.Find(identifier)
		if err != nil {
			if isJSON {
				out, _ := json.Marshal(map[string]string{
					"status":  "error",
					"message": err.Error(),
				})
				fmt.Println(string(out))
			} else {
				fmt.Printf("%s[ERROR]%s %v\n", ColorBoldRed, ColorReset, err)
			}
			return
		}
	}

	if !isJSON {
		fmt.Printf("Preparing account: %s%s%s...\n", ColorBoldCyan, acc.Email, ColorReset)
	}

	// Check if token needs refresh (if expired or less than 2 minutes left)
	needsRefresh := acc.AccessToken == "" || acc.Expiry.Before(time.Now().Add(2*time.Minute))
	if needsRefresh && acc.RefreshToken != "" {
		if !isJSON {
			fmt.Printf("%s[OAUTH]%s Refreshing access token via Google OAuth...\n", ColorCyan, ColorReset)
		}
		ref, err := RefreshAccessToken(acc.RefreshToken)
		if err != nil {
			if !isJSON {
				fmt.Printf("%s[WARN]%s Token refresh failed (%v). Using cached token...\n", ColorYellow, ColorReset, err)
			}
		} else {
			acc.AccessToken = ref.AccessToken
			if ref.IDToken != "" {
				acc.IDToken = ref.IDToken
			}
			acc.Expiry = time.Now().Add(time.Duration(ref.ExpiresIn) * time.Second)
			vault.Upsert(*acc)
			vault.Save()
		}
	}

	// Prepare payload for Windows Credential Manager
	var payload TokenPayload
	payload.Token.AccessToken = acc.AccessToken
	payload.Token.TokenType = "Bearer"
	payload.Token.RefreshToken = acc.RefreshToken
	payload.Token.Expiry = acc.Expiry
	payload.AuthMethod = "consumer"
	payload.IDToken = acc.IDToken

	err = WriteCurrentCred(&payload)
	if err != nil {
		if isJSON {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": fmt.Sprintf("Failed to write Windows Credential: %v", err),
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s Failed to write Windows Credential: %v\n", ColorBoldRed, ColorReset, err)
		}
		return
	}

	if isJSON {
		res := map[string]interface{}{
			"status":           "ok",
			"email":            acc.Email,
			"name":             acc.Name,
			"access_token":     acc.AccessToken,
			"refresh_token":    acc.RefreshToken,
			"id_token":         acc.IDToken,
			"expiry_timestamp": acc.Expiry.Unix(),
		}
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
		return
	}

	fmt.Println()
	fmt.Printf("%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldGreen, ColorReset)
	fmt.Printf("%s│%s  ✓  ACTIVE CLI ACCOUNT SWITCHED TO:                       %s│%s\n", ColorBoldGreen, ColorBold, ColorBoldGreen, ColorReset)
	fmt.Printf("%s│%s     %s%-48s%s %s│%s\n", ColorBoldGreen, ColorReset, ColorBoldGreen, acc.Email, ColorReset, ColorBoldGreen, ColorReset)
	fmt.Printf("%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldGreen, ColorReset)
	fmt.Printf("%sAll 'agy' commands in terminal and Orca panes are now using this account.%s\n\n", ColorDim, ColorReset)
}

func runInteractiveMenu(vault *Vault) {
	activeEmail := getActiveCLIEmail()
	printHeader()

	if len(vault.Accounts) == 0 {
		fmt.Printf("  %s(No accounts found. Press 's' to sync from Antigravity IDE)%s\n\n", ColorYellow, ColorReset)
	}

	for i, acc := range vault.Accounts {
		isActive := strings.EqualFold(acc.Email, activeEmail)
		bullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
		tag := ""
		if isActive {
			bullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
			tag = fmt.Sprintf(" %s[ACTIVE CLI]%s", ColorBoldGreen, ColorReset)
		}
		sourceTag := fmt.Sprintf("%s(%s)%s", ColorDim, acc.Source, ColorReset)
		fmt.Printf("  %s[%d]%s  %s  %-32s %s%s\n", ColorBold, i+1, ColorReset, bullet, acc.Email, sourceTag, tag)
	}

	fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)
	fmt.Printf("  %s[w]%s  Start Background Quota Watcher Daemon\n", ColorCyan, ColorReset)
	fmt.Printf("  %s[a]%s  Add Account (Browser Login)\n", ColorCyan, ColorReset)
	fmt.Printf("  %s[s]%s  Sync Accounts from Antigravity IDE\n", ColorCyan, ColorReset)
	fmt.Printf("  %s[r]%s  Remove Account\n", ColorCyan, ColorReset)
	fmt.Printf("  %s[q]%s  Quit\n", ColorCyan, ColorReset)
	fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)

	maxIdx := len(vault.Accounts)
	prompt := fmt.Sprintf("Select an option [1-%d, w, a, s, r, q]: ", maxIdx)
	if maxIdx == 0 {
		prompt = "Select an option [w, a, s, q]: "
	}
	fmt.Printf("%s%s%s", ColorBold, prompt, ColorReset)

	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() {
		choice := strings.TrimSpace(scanner.Text())
		choiceLower := strings.ToLower(choice)

		if choiceLower == "q" || choiceLower == "0" || choiceLower == "" {
			return
		}
		if choiceLower == "w" {
			RunWatchCommand(vault, nil)
			return
		}
		if choiceLower == "a" {
			runAdd(vault, nil)
			return
		}
		if choiceLower == "s" {
			runSync(vault)
			return
		}
		if choiceLower == "r" {
			fmt.Printf("Enter account number [1-%d] or email to remove: ", maxIdx)
			if scanner.Scan() {
				runRemove(vault, strings.TrimSpace(scanner.Text()))
			}
			return
		}

		if num, err := strconv.Atoi(choice); err == nil && num >= 1 && num <= maxIdx {
			runSwitch(vault, choice, false)
			return
		}

		// Try by email
		runSwitch(vault, choice, false)
	}
}

func showHelp() {
	fmt.Printf(`%sagy-switch%s - Multi-Account CLI Switcher for Google Antigravity & Orca

%sUSAGE:%s
  agy-switch                         Open interactive TUI menu
  agy-switch <1 | 2 | ...>           Instantly switch to account number
  agy-switch <email>                 Instantly switch by email address
  agy-switch status                  Show active account and vault summary
  agy-switch list                    Alias for status
  agy-switch sync                    Auto-sync accounts from Antigravity IDE (state.vscdb)
  agy-switch add                     Add new Google account via browser OAuth
  agy-switch add --token <token>     Add new account by pasting refresh token
  agy-switch remove <1 | email>      Remove account from switcher vault
  agy-switch guard [--threshold 5]   Check quota & auto-switch if lowest limit <= threshold
  agy-switch guard --dry-run         Simulate auto-switch guard without changing credentials
  agy-switch guard --json            Output guard evaluation in JSON format
  agy-switch watch [--interval 3m] [--threshold 5]
                                     Run background daemon with native Windows toasts
  agy-switch watch --dry-run         Simulate watcher daemon without changing credentials
  agy-switch watch --once            Run single watch check and exit
  agy-switch watch --json            Output watcher events in JSON format
  agy-switch --version               Show version info

%sORCA INTEGRATION:%s
  Works seamlessly with Orca terminal panes, PowerShell, CMD, Git Bash,
  and Windows Terminal without needing logout/login or terminal restart.
`, ColorBoldGreen, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
}
