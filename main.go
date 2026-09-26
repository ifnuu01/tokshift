package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	writeCurrentCred         = WriteCurrentCred
	activeSwitchPathOverride string
)

type SwitchEvent struct {
	Email     string `json:"email"`
	Timestamp int64  `json:"timestamp"`
	Source    string `json:"source"`
}

func GetActiveSwitchPath() string {
	if activeSwitchPathOverride != "" {
		return activeSwitchPathOverride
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
	dir := filepath.Join(home, ".agy-switch")
	_ = os.MkdirAll(dir, 0755)
	return filepath.Join(dir, "active_switch.json")
}

func EmitSwitchEvent(email string, source string) error {
	if source == "" {
		source = "cli"
	}
	event := SwitchEvent{
		Email:     email,
		Timestamp: time.Now().UnixMilli(),
		Source:    source,
	}
	data, err := json.MarshalIndent(event, "", "  ")
	if err != nil {
		return err
	}
	targetPath := GetActiveSwitchPath()
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(targetPath, data, 0644)
}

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
	case "usage", "quota":
		RunUsageCommand(vault, args[1:])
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
			fmt.Printf("%sUsage:%s agy-switch switch <number or email> [--json] [--source <name>]\n", ColorYellow, ColorReset)
			return
		}
		isJSON := hasFlag(args, "--json")
		source := "cli"
		var targetIdentifier string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if strings.EqualFold(a, "--source") && i+1 < len(args) {
				source = args[i+1]
				i++
			} else if strings.HasPrefix(strings.ToLower(a), "--source=") {
				parts := strings.SplitN(a, "=", 2)
				if len(parts) == 2 {
					source = parts[1]
				}
			} else if !strings.HasPrefix(a, "-") && targetIdentifier == "" {
				targetIdentifier = a
			}
		}
		if targetIdentifier == "" {
			targetIdentifier = args[1]
		}
		runSwitchWithSource(vault, targetIdentifier, isJSON, source)
	case "guard":
		RunGuardCommand(vault, args[1:])
	case "watch":
		RunWatchCommand(vault, args[1:])
	case "vault":
		runVaultCommand(vault, args[1:])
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

func getCachedQuota(email string) *AccountQuota {
	if email == "" {
		return nil
	}
	qc, err := LoadQuotaCache()
	if err != nil {
		return nil
	}
	if q, ok := qc.Get(email, DefaultQuotaCacheTTL); ok {
		return q
	}
	return nil
}

func showStatus(vault *Vault) {
	activeEmail := getActiveCLIEmail()
	activeQuota := getCachedQuota(activeEmail)
	printHeader()

	if activeEmail != "" {
		quotaSuffix := ""
		if activeQuota != nil {
			quotaSuffix = " " + FormatCompactQuota(activeQuota, true)
		}
		fmt.Printf("  Active Account (IDE & CLI) : %s● %s%s%s\n", ColorBoldGreen, activeEmail, ColorReset, quotaSuffix)
	} else {
		fmt.Printf("  Active Account (IDE & CLI) : %s(none detected / logged out)%s\n", ColorYellow, ColorReset)
	}
	fmt.Printf("  Accounts in Vault          : %s%d account(s)%s\n", ColorBold, len(vault.Accounts), ColorReset)
	fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)

	for i, acc := range vault.Accounts {
		isActive := strings.EqualFold(acc.Email, activeEmail)
		statusBullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
		tag := ""
		if isActive {
			statusBullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
			tag = fmt.Sprintf(" %s[ACTIVE (IDE & CLI)]%s", ColorBoldGreen, ColorReset)
			if activeQuota != nil {
				tag += " " + FormatCompactQuota(activeQuota, true)
			}
		}
		sourceLabel := "oauth"
		if acc.Source == "ide" {
			sourceLabel = "ide-sync"
		}
		sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)
		fmt.Printf("  %s[%d]%s  %s  %-32s %-12s%s\n", ColorBold, i+1, ColorReset, statusBullet, acc.Email, sourceTag, tag)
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

func runVaultCommand(vault *Vault, args []string) {
	if len(args) == 0 || strings.EqualFold(args[0], "check") {
		checkArgs := args
		if len(args) > 0 && strings.EqualFold(args[0], "check") {
			checkArgs = args[1:]
		}
		runVaultCheck(vault, checkArgs)
		return
	}

	fmt.Printf("%sUsage:%s agy-switch vault check [--json]\n", ColorYellow, ColorReset)
}

func runVaultCheck(vault *Vault, args []string) {
	p := getVaultPath()
	bakPath := p + ".bak"

	isJSON := hasFlag(args, "--json")

	// 1. Account count
	accountCount := len(vault.Accounts)

	// 2. Duplicate check
	seen := make(map[string]int)
	var duplicates []string
	for _, acc := range vault.Accounts {
		normalized := strings.ToLower(strings.TrimSpace(acc.Email))
		if normalized != "" {
			seen[normalized]++
			if seen[normalized] == 2 {
				duplicates = append(duplicates, normalized)
			}
		}
	}

	// 3. Backup status
	bakFi, bakErr := os.Stat(bakPath)
	backupExists := (bakErr == nil)
	backupStatus := "Not Found (no backup created yet)"
	var backupLastMod string
	var backupSize int64
	if backupExists {
		backupLastMod = bakFi.ModTime().Format(time.RFC3339)
		backupSize = bakFi.Size()
		backupStatus = fmt.Sprintf("Present (%s, %d bytes)", bakFi.ModTime().Format("2006-01-02 15:04:05 MST"), backupSize)
	}

	// 4. Last modified time
	fi, statErr := os.Stat(p)
	lastModStr := "N/A"
	if statErr == nil {
		lastModStr = fi.ModTime().Format(time.RFC3339)
	}

	if isJSON {
		res := map[string]interface{}{
			"status":               "ok",
			"vault_path":           p,
			"account_count":        accountCount,
			"duplicates":           duplicates,
			"backup_exists":        backupExists,
			"backup_status":        backupStatus,
			"backup_path":          bakPath,
			"backup_last_modified": backupLastMod,
			"last_modified":        lastModStr,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}

	fmt.Println()
	fmt.Printf("%s╔══════════════════════════════════════════════════════════════╗%s\n", ColorCyan, ColorReset)
	fmt.Printf("%s║%s                  VAULT INTEGRITY REPORT                    %s║%s\n", ColorCyan, ColorBoldCyan, ColorCyan, ColorReset)
	fmt.Printf("%s╚══════════════════════════════════════════════════════════════╝%s\n\n", ColorCyan, ColorReset)

	fmt.Printf("  %sVault File:%s      %s\n", ColorBold, ColorReset, p)
	if statErr == nil {
		fmt.Printf("  %sStatus:%s          %sValid%s\n", ColorBold, ColorReset, ColorBoldGreen, ColorReset)
		fmt.Printf("  %sLast Modified:%s   %s\n", ColorBold, ColorReset, fi.ModTime().Format("2006-01-02 15:04:05 MST"))
	} else {
		fmt.Printf("  %sStatus:%s          %sMissing / Uninitialized%s\n", ColorBold, ColorReset, ColorYellow, ColorReset)
		fmt.Printf("  %sLast Modified:%s   N/A\n", ColorBold, ColorReset)
	}

	fmt.Printf("  %sAccount Count:%s   %s%d%s registered account(s)\n", ColorBold, ColorReset, ColorBoldGreen, accountCount, ColorReset)

	if len(duplicates) == 0 {
		fmt.Printf("  %sDuplicates:%s      %sNone detected%s\n", ColorBold, ColorReset, ColorGreen, ColorReset)
	} else {
		fmt.Printf("  %sDuplicates:%s      %s%d duplicate(s) found:%s %s\n", ColorBold, ColorReset, ColorBoldRed, len(duplicates), ColorReset, strings.Join(duplicates, ", "))
	}

	if backupExists {
		fmt.Printf("  %sBackup Status:%s   %sPresent%s (%s, %d bytes)\n", ColorBold, ColorReset, ColorGreen, ColorReset, bakFi.ModTime().Format("2006-01-02 15:04:05 MST"), backupSize)
	} else {
		fmt.Printf("  %sBackup Status:%s   %sNot Found%s (no backup created yet)\n", ColorBold, ColorReset, ColorYellow, ColorReset)
	}
	fmt.Println()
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
	runSwitchWithSource(vault, identifier, isJSON, "cli")
}

func runSwitchWithSource(vault *Vault, identifier string, isJSON bool, source string) {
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

	// Check if token needs refresh (if expired, less than 2 minutes left, or missing IDToken)
	needsRefresh := acc.AccessToken == "" || acc.IDToken == "" || acc.Expiry.Before(time.Now().Add(2*time.Minute))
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

	err = writeCurrentCred(&payload)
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

	// Emit active switch event for IDE session & model catalog resync (TICKET-07)
	if err := EmitSwitchEvent(acc.Email, source); err != nil {
		if !isJSON {
			fmt.Printf("%s[WARN]%s Failed to emit switch event: %v\n", ColorYellow, ColorReset, err)
		}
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
	fmt.Printf("%s│%s  ✓  ACTIVE ACCOUNT SWITCHED (IDE & CLI):                  %s│%s\n", ColorBoldGreen, ColorBold, ColorBoldGreen, ColorReset)
	fmt.Printf("%s│%s     %s%-48s%s %s│%s\n", ColorBoldGreen, ColorReset, ColorBoldGreen, acc.Email, ColorReset, ColorBoldGreen, ColorReset)
	fmt.Printf("%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldGreen, ColorReset)
	fmt.Printf("%sAll Antigravity IDE AI completions and new 'agy' CLI commands are now using this account.%s\n\n", ColorDim, ColorReset)

	runningPids := getRunningAGYProcesses()
	if len(runningPids) > 0 {
		fmt.Printf("%s[NOTICE]%s Sesi interaktif 'agy' terdeteksi sedang terbuka di terminal lain (PID: %v).\n", ColorYellow, ColorReset, runningPids)
		fmt.Printf("         Sesi interaktif menyimpan token akun di RAM saat pertama kali dijalankan.\n")
		fmt.Printf("         👉 Ketik %s/exit%s (atau tekan %sCtrl+C%s), lalu jalankan: %sagy -c%s\n",
			ColorBold, ColorReset, ColorBold, ColorReset, ColorBoldGreen, ColorReset)
		fmt.Printf("            (Flag %s-c%s otomatis melanjutkan riwayat chat, konteks plan, dan tugas sebelumnya!)\n",
			ColorBoldCyan, ColorReset)
		if source == "cli" {
			fmt.Printf("         Tutup paksa sesi 'agy' lama tersebut sekarang? [y/N]: ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				ans := strings.ToLower(strings.TrimSpace(scanner.Text()))
				if ans == "y" || ans == "yes" {
					for _, pid := range runningPids {
						if p, err := os.FindProcess(pid); err == nil {
							_ = p.Kill()
						}
					}
					fmt.Printf("         %s✓ Sesi agy lama telah ditutup. Ketik '%sagy -c%s' di terminal tersebut untuk lanjut!%s\n\n",
						ColorBoldGreen, ColorBoldCyan, ColorBoldGreen, ColorReset)
				} else {
					fmt.Println()
				}
			}
		} else {
			fmt.Println()
		}
	}
}

func getRunningAGYProcesses() []int {
	cmd := exec.Command("tasklist", "/FI", "IMAGENAME eq agy.exe", "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(string(out), "\n")
	var pids []int
	currentPid := os.Getpid()
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(line), "\"agy.exe\"") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			pidStr := strings.Trim(parts[1], "\" ")
			var pid int
			if n, _ := fmt.Sscanf(pidStr, "%d", &pid); n == 1 && pid != currentPid {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

func runInteractiveMenu(vault *Vault) {
	scanner := bufio.NewScanner(os.Stdin)

	for {
		clearScreen()
		// Reload vault to reflect any newly added/synced accounts
		if v, err := LoadVault(); err == nil && v != nil {
			vault = v
		}
		activeEmail := getActiveCLIEmail()
		activeQuota := getCachedQuota(activeEmail)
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
				tag = fmt.Sprintf(" %s[ACTIVE (IDE & CLI)]%s", ColorBoldGreen, ColorReset)
				if activeQuota != nil {
					tag += " " + FormatCompactQuota(activeQuota, true)
				}
			}
			sourceLabel := "oauth"
			if acc.Source == "ide" {
				sourceLabel = "ide-sync"
			}
			sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)
			fmt.Printf("  %s[%d]%s  %s  %-32s %-12s%s\n", ColorBold, i+1, ColorReset, bullet, acc.Email, sourceTag, tag)
		}

		fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)
		fmt.Printf("  %s[u]%s  Check Usage & Quotas\n", ColorCyan, ColorReset)
		fmt.Printf("  %s[w]%s  Start Background Quota Watcher Daemon\n", ColorCyan, ColorReset)
		fmt.Printf("  %s[a]%s  Add Account (Browser Login)\n", ColorCyan, ColorReset)
		fmt.Printf("  %s[s]%s  Sync Accounts from Antigravity IDE\n", ColorCyan, ColorReset)
		fmt.Printf("  %s[r]%s  Remove Account\n", ColorCyan, ColorReset)
		fmt.Printf("  %s[q]%s  Quit\n", ColorCyan, ColorReset)
		fmt.Printf("%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)

		maxIdx := len(vault.Accounts)
		prompt := fmt.Sprintf("Select an option [1-%d, u, w, a, s, r, q]: ", maxIdx)
		if maxIdx == 0 {
			prompt = "Select an option [u, w, a, s, q]: "
		}
		fmt.Printf("%s%s%s", ColorBold, prompt, ColorReset)

		if !scanner.Scan() {
			break
		}

		choice := strings.TrimSpace(scanner.Text())
		choiceLower := strings.ToLower(choice)

		if choiceLower == "q" || choiceLower == "quit" || choiceLower == "exit" {
			clearScreen()
			fmt.Printf("%s✦ agy-switch session ended. Happy coding!%s\n\n", ColorBoldGreen, ColorReset)
			return
		}
		if choiceLower == "" {
			continue
		}
		if choiceLower == "u" {
			clearScreen()
			RunUsageCommand(vault, nil)
			pausePrompt(scanner)
			continue
		}
		if choiceLower == "w" {
			clearScreen()
			RunWatchCommand(vault, nil)
			pausePrompt(scanner)
			continue
		}
		if choiceLower == "a" {
			clearScreen()
			runAdd(vault, nil)
			pausePrompt(scanner)
			continue
		}
		if choiceLower == "s" {
			clearScreen()
			runSync(vault)
			pausePrompt(scanner)
			continue
		}
		if choiceLower == "r" {
			clearScreen()
			fmt.Printf("Enter account number [1-%d] or email to remove (or 'c' to cancel): ", maxIdx)
			if scanner.Scan() {
				txt := strings.TrimSpace(scanner.Text())
				if txt != "" && strings.ToLower(txt) != "c" {
					runRemove(vault, txt)
				}
			}
			pausePrompt(scanner)
			continue
		}

		if num, err := strconv.Atoi(choice); err == nil && num >= 1 && num <= maxIdx {
			clearScreen()
			runSwitch(vault, choice, false)
			pausePrompt(scanner)
			continue
		}

		// Try by email
		clearScreen()
		runSwitch(vault, choice, false)
		pausePrompt(scanner)
	}
}

func clearScreen() {
	cmd := exec.Command("cmd", "/c", "cls")
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		fmt.Print("\033[H\033[2J\033[3J")
	} else {
		fmt.Print("\033[H")
	}
}

func pausePrompt(scanner *bufio.Scanner) {
	fmt.Printf("\n%sTekan [Enter] untuk kembali ke menu utama...%s", ColorDim, ColorReset)
	scanner.Scan()
}

func RunUsageCommand(vault *Vault, args []string) {
	opts := parseUsageFlags(args)

	if opts.All {
		if !opts.JSON {
			fmt.Printf("%s[USAGE]%s Inspecting quotas for all vault accounts...\n", ColorCyan, ColorReset)
		}

		accountMap, err := InspectAllAccountQuotas(vault)
		if err != nil {
			if opts.JSON {
				out, _ := json.Marshal(map[string]string{
					"status":  "error",
					"message": fmt.Sprintf("failed to inspect accounts: %v", err),
				})
				fmt.Println(string(out))
			} else {
				fmt.Printf("%s[ERROR]%s Failed to inspect accounts: %v\n", ColorBoldRed, ColorReset, err)
			}
			return
		}

		activeEmail := getActiveCLIEmail()
		accounts := make([]*AccountQuota, 0, len(vault.Accounts))
		for _, acc := range vault.Accounts {
			if q, ok := accountMap[acc.Email]; ok && q != nil {
				accounts = append(accounts, q)
			} else {
				accounts = append(accounts, &AccountQuota{
					Email: acc.Email,
				})
			}
		}

		if opts.JSON {
			data, err := FormatUsageAllJSON(activeEmail, accounts)
			if err != nil {
				out, _ := json.Marshal(map[string]string{
					"status":  "error",
					"message": err.Error(),
				})
				fmt.Println(string(out))
				return
			}
			fmt.Println(string(data))
			return
		}

		fmt.Println()
		fmt.Printf("%s╭──────────────────────────────────────────────────────────────────────────────────────────╮%s\n", ColorBoldCyan, ColorReset)
		fmt.Printf("%s│%s                         ✦  %sVAULT ACCOUNTS USAGE TABLE%s  ✦                          %s│%s\n",
			ColorBoldCyan, ColorReset, ColorBoldGreen, ColorReset, ColorBoldCyan, ColorReset)
		fmt.Printf("%s╰──────────────────────────────────────────────────────────────────────────────────────────╯%s\n", ColorBoldCyan, ColorReset)
		fmt.Print(FormatUsageTable(activeEmail, accounts, true))
		fmt.Println()
		return
	}

	target := opts.TargetAccount
	if target == "" {
		target = getActiveCLIEmail()
	} else if vault != nil {
		if idx, err := strconv.Atoi(target); err == nil && idx >= 1 && idx <= len(vault.Accounts) {
			target = vault.Accounts[idx-1].Email
		}
	}

	if target == "" {
		if opts.JSON {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": "no active account detected",
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s No active CLI account detected. Run 'agy-switch sync' or specify an account.\n", ColorBoldRed, ColorReset)
		}
		return
	}

	if !opts.JSON {
		fmt.Printf("%s[USAGE]%s Inspecting quota for %s%s%s...\n", ColorCyan, ColorReset, ColorBoldCyan, target, ColorReset)
	}

	var quota *AccountQuota
	var err error

	quota, err = InspectAccountQuota(vault, target)
	if err != nil {
		activeEmail := getActiveCLIEmail()
		if strings.EqualFold(target, activeEmail) {
			quota, err = FetchActiveQuota(15 * time.Second)
			if err == nil && quota != nil {
				quota.Email = target
				if qc, cErr := LoadQuotaCache(); cErr == nil {
					qc.Set(*quota)
					_ = qc.Save()
				}
			}
		}
	}

	if err != nil {
		if opts.JSON {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": fmt.Sprintf("Failed to fetch quota for %s: %v", target, err),
			})
			fmt.Println(string(out))
		} else {
			fmt.Printf("%s[ERROR]%s Failed to fetch quota for %s: %v\n", ColorBoldRed, ColorReset, target, err)
		}
		return
	}

	if opts.JSON {
		data, err := FormatQuotaJSON(quota)
		if err != nil {
			out, _ := json.Marshal(map[string]string{
				"status":  "error",
				"message": err.Error(),
			})
			fmt.Println(string(out))
			return
		}
		fmt.Println(string(data))
		return
	}

	fmt.Println()
	fmt.Printf("%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldCyan, ColorReset)
	fmt.Printf("%s│%s             ✦  %sACCOUNT QUOTA BREAKDOWN%s  ✦             %s│%s\n",
		ColorBoldCyan, ColorReset, ColorBoldGreen, ColorReset, ColorBoldCyan, ColorReset)
	fmt.Printf("%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldCyan, ColorReset)
	fmt.Print(FormatQuotaDashboard(quota, true))
	fmt.Println()
	fmt.Printf("%s(Tip: Run 'agy-switch usage --all' to inspect all accounts in vault)%s\n\n", ColorDim, ColorReset)
}

func showHelp() {
	fmt.Printf(`%sagy-switch%s - Multi-Account CLI Switcher for Google Antigravity & Orca

%sUSAGE:%s
  agy-switch                         Open interactive TUI menu
  agy-switch <1 | 2 | ...>           Instantly switch to account number
  agy-switch <email>                 Instantly switch by email address
  agy-switch status                  Show active account and vault summary
  agy-switch list                    Alias for status
  agy-switch usage                   Show visual quota dashboard for active account
  agy-switch usage --all             Show tabular quota summary for all vault accounts
  agy-switch usage --json            Output quota usage in JSON format
  agy-switch quota                   Alias for usage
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
  agy-switch vault check             Check vault integrity, backups, duplicates & timestamps
  agy-switch vault check --json      Output vault integrity check in JSON format
  agy-switch --version               Show version info

%sORCA INTEGRATION:%s
  Works seamlessly with Orca terminal panes, PowerShell, CMD, Git Bash,
  and Windows Terminal without needing logout/login or terminal restart.
`, ColorBoldGreen, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
}
