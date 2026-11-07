package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	writeCurrentCred         = WriteCurrentCred
	readCurrentCredFunc      = ReadCurrentCred
	syncFromIDEFunc          = SyncFromIDE
	activeSwitchPathOverride string
	quotaCachePathOverride   string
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
// Palette follows the agy CLI's "tokyo night" color scheme (24-bit color)
const (
	ColorReset      = "\033[0m"
	ColorBold       = "\033[1m"
	ColorDim        = "\033[38;2;115;122;162m"   // #737aa2 muted text
	ColorGreen      = "\033[38;2;158;206;106m"   // #9ece6a
	ColorBoldGreen  = "\033[1;38;2;158;206;106m" // #9ece6a
	ColorCyan       = "\033[38;2;125;207;255m"   // #7dcfff
	ColorBoldCyan   = "\033[1;38;2;125;207;255m" // #7dcfff
	ColorYellow     = "\033[38;2;224;175;104m"   // #e0af68
	ColorBoldYellow = "\033[1;38;2;224;175;104m" // #e0af68
	ColorRed        = "\033[38;2;247;118;142m"   // #f7768e
	ColorBoldRed    = "\033[1;38;2;247;118;142m" // #f7768e
	ColorGray       = "\033[38;2;86;95;137m"     // #565f89 comments
	ColorMagenta    = "\033[38;2;187;154;247m"   // #bb9af7

	ColorBorder = "\033[38;2;65;72;104m"     // #414868 subtle frame lines
	ColorTitle  = "\033[1;38;2;122;162;247m" // #7aa2f7 headings
	ColorAccent = "\033[1;38;2;187;154;247m" // #bb9af7 brand accents
)

// enableANSI enables virtual terminal processing and UTF-8 output in the Windows console host.
// It returns a function that restores the console's original output code page.
func enableANSI() (restore func()) {
	restore = useUTF8ConsoleOutput()
	stdout := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode := kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode := kernel32.NewProc("SetConsoleMode")
	if r1, _, _ := procGetConsoleMode.Call(uintptr(stdout), uintptr(unsafe.Pointer(&mode))); r1 != 0 {
		const enableVirtualTerminalProcessing = 0x0004
		procSetConsoleMode.Call(uintptr(stdout), uintptr(mode|enableVirtualTerminalProcessing))
	}
	return restore
}

type CLIOptions struct {
	Command   string
	Target    string
	IsSilent  bool
	IsJSON    bool
	IsASCII   bool
	Source    string
	Remaining []string
}

func parseCLIArgs(args []string) CLIOptions {
	opts := CLIOptions{
		Source: "cli",
	}

	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		lower := strings.ToLower(a)

		if lower == "--silent" || lower == "-s" {
			opts.IsSilent = true
		} else if lower == "--json" || lower == "-j" {
			opts.IsJSON = true
		} else if lower == "--ascii" {
			opts.IsASCII = true
		} else if lower == "--best" {
			opts.Command = "best"
		} else if lower == "--next" {
			opts.Command = "next"
		} else if lower == "--to" {
			opts.Command = "to"
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				opts.Target = args[i+1]
				i++
			}
		} else if strings.HasPrefix(lower, "--to=") {
			opts.Command = "to"
			parts := strings.SplitN(a, "=", 2)
			if len(parts) == 2 {
				opts.Target = parts[1]
			}
		} else if lower == "--source" {
			if i+1 < len(args) {
				opts.Source = args[i+1]
				i++
			}
		} else if strings.HasPrefix(lower, "--source=") {
			parts := strings.SplitN(a, "=", 2)
			if len(parts) == 2 {
				opts.Source = parts[1]
			}
		} else {
			positional = append(positional, a)
		}
	}

	if opts.Command == "" {
		if len(positional) > 0 {
			first := strings.ToLower(positional[0])
			switch first {
			case "best", "switch-best":
				opts.Command = "best"
				opts.Remaining = positional[1:]
			case "next":
				opts.Command = "next"
				opts.Remaining = positional[1:]
			case "to":
				opts.Command = "to"
				if len(positional) > 1 {
					opts.Target = positional[1]
					opts.Remaining = positional[2:]
				}
			case "status", "list", "ls":
				opts.Command = "status"
				opts.Remaining = positional[1:]
			case "usage", "quota":
				opts.Command = "usage"
				opts.Remaining = positional[1:]
			case "sync":
				opts.Command = "sync"
				opts.Remaining = positional[1:]
			case "add":
				opts.Command = "add"
				opts.Remaining = positional[1:]
			case "remove", "rm", "del", "delete":
				opts.Command = "remove"
				if len(positional) > 1 {
					opts.Target = positional[1]
					opts.Remaining = positional[2:]
				}
			case "switch":
				opts.Command = "switch"
				if len(positional) > 1 {
					opts.Target = positional[1]
					opts.Remaining = positional[2:]
				}
			case "guard":
				opts.Command = "guard"
				opts.Remaining = positional[1:]
			case "watch":
				opts.Command = "watch"
				opts.Remaining = positional[1:]
			case "vault":
				opts.Command = "vault"
				opts.Remaining = positional[1:]
			case "help", "-h", "--help", "/?":
				opts.Command = "help"
				opts.Remaining = positional[1:]
			case "version", "-v", "--version":
				opts.Command = "version"
				opts.Remaining = positional[1:]
			default:
				opts.Command = "direct"
				opts.Target = positional[0]
				opts.Remaining = positional[1:]
			}
		} else if opts.IsJSON {
			opts.Command = "status"
		}
	} else if opts.Command == "to" && opts.Target == "" && len(positional) > 0 {
		opts.Target = positional[0]
		opts.Remaining = positional[1:]
	}

	return opts
}

func getSubcommandArgs(args []string, cmd string) []string {
	for i, a := range args {
		if strings.EqualFold(a, cmd) {
			return args[i+1:]
		}
	}
	return nil
}

func emitError(msg string, isJSON bool, out, errOut io.Writer) int {
	if isJSON {
		res := map[string]string{
			"status":  "error",
			"message": msg,
		}
		data, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(out, string(data))
	} else {
		fmt.Fprintf(errOut, "%s[ERROR]%s %s\n", ColorBoldRed, ColorReset, msg)
	}
	return 1
}

func handleBest(vault *Vault, isJSON bool, isSilent bool, out, errOut io.Writer) int {
	if vault == nil || len(vault.Accounts) == 0 {
		return emitError("No accounts found in vault", isJSON, out, errOut)
	}

	quotas := getAllVaultQuotas(vault)
	activeEmail := getActiveCLIEmail()
	best, _, err := FindBestAccount(vault, quotas, activeEmail)
	if err != nil || best == nil {
		if err == nil {
			err = fmt.Errorf("no suitable account found")
		}
		return emitError(fmt.Sprintf("Failed to find best account: %v", err), isJSON, out, errOut)
	}

	_ = EnsureAccountTokenValid(best, vault)

	err = runSwitchWithOptions(vault, best.Email, SwitchOptions{
		IsJSON:   isJSON,
		IsSilent: isSilent,
		Source:   "headless-best",
		Out:      out,
		ErrOut:   errOut,
	})
	if err != nil {
		return 1
	}
	return 0
}

func handleNext(vault *Vault, isJSON bool, isSilent bool, out, errOut io.Writer) int {
	if vault == nil || len(vault.Accounts) == 0 {
		return emitError("No accounts found in vault", isJSON, out, errOut)
	}

	activeEmail := getActiveCLIEmail()
	currIdx := -1
	for i, acc := range vault.Accounts {
		if strings.EqualFold(acc.Email, activeEmail) {
			currIdx = i
			break
		}
	}

	nextIdx := 0
	if currIdx != -1 {
		nextIdx = (currIdx + 1) % len(vault.Accounts)
	}

	target := vault.Accounts[nextIdx]
	_ = EnsureAccountTokenValid(&target, vault)

	err := runSwitchWithOptions(vault, target.Email, SwitchOptions{
		IsJSON:   isJSON,
		IsSilent: isSilent,
		Source:   "headless-next",
		Out:      out,
		ErrOut:   errOut,
	})
	if err != nil {
		return 1
	}
	return 0
}

func handleTo(vault *Vault, target string, isJSON bool, isSilent bool, out, errOut io.Writer) int {
	target = strings.TrimSpace(target)
	if target == "" {
		return emitError("Missing target account. Usage: agy-switch to <index|email> [--silent] [--json]", isJSON, out, errOut)
	}

	if vault == nil || len(vault.Accounts) == 0 {
		return emitError("No accounts found in vault", isJSON, out, errOut)
	}

	targetEmail := target
	if idx, err := strconv.Atoi(target); err == nil {
		if idx < 1 || idx > len(vault.Accounts) {
			return emitError(fmt.Sprintf("Account index %d out of range (1-%d)", idx, len(vault.Accounts)), isJSON, out, errOut)
		}
		targetEmail = vault.Accounts[idx-1].Email
	}

	err := runSwitchWithOptions(vault, targetEmail, SwitchOptions{
		IsJSON:   isJSON,
		IsSilent: isSilent,
		Source:   "headless-to",
		Out:      out,
		ErrOut:   errOut,
	})
	if err != nil {
		return 1
	}
	return 0
}

func runCLI(args []string, out io.Writer, errOut io.Writer) int {
	return runCLIWithVault(args, nil, out, errOut)
}

func runCLIWithVault(args []string, vault *Vault, out io.Writer, errOut io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	if vault == nil {
		var err error
		vault, err = LoadVault()
		if err != nil {
			// Never continue with an empty vault: the auto-sync/import below would Save it over the real one
			return emitError(fmt.Sprintf("Failed to read accounts vault: %v", err), parseCLIArgs(args).IsJSON, out, errOut)
		}

		// Undo a quota-inspection swap left behind by a crashed or killed process
		recoverInspectSwap(vault, errOut)

		// Auto sync if vault has no accounts
		if len(vault.Accounts) == 0 && syncFromIDEFunc != nil {
			count, _ := syncFromIDEFunc(vault)
			if count > 0 {
				vault.Save()
			}
		}

		// Auto import currently active CLI credential if valid and not already in vault
		if cred, err := readCurrentCredFunc(); err == nil && cred != nil && cred.Token.RefreshToken != "" {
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
	}

	if len(args) == 0 {
		runInteractiveMenu(vault, false)
		return 0
	}

	opts := parseCLIArgs(args)

	if opts.IsASCII {
		ForceASCII = true
	}

	if opts.Command == "" {
		if opts.IsSilent {
			return emitError("No command or target specified with --silent. Usage: agy-switch [--best] [--next] [--to <index|email>] [--silent] [--json] [--ascii]", opts.IsJSON, out, errOut)
		}
		runInteractiveMenu(vault, opts.IsASCII)
		return 0
	}

	switch opts.Command {
	case "best":
		return handleBest(vault, opts.IsJSON, opts.IsSilent, out, errOut)
	case "next":
		return handleNext(vault, opts.IsJSON, opts.IsSilent, out, errOut)
	case "to":
		return handleTo(vault, opts.Target, opts.IsJSON, opts.IsSilent, out, errOut)
	case "status":
		if opts.IsJSON {
			showStatusJSONTo(vault, out)
			return 0
		}
		if opts.IsSilent {
			return 0
		}
		showStatusTo(vault, out)
		return 0
	case "usage":
		subArgs := getSubcommandArgs(args, "usage")
		if subArgs == nil {
			subArgs = getSubcommandArgs(args, "quota")
		}
		RunUsageCommand(vault, subArgs)
		return 0
	case "sync":
		runSync(vault)
		return 0
	case "add":
		subArgs := getSubcommandArgs(args, "add")
		runAdd(vault, subArgs)
		return 0
	case "remove":
		if opts.Target == "" {
			return emitError("Usage: agy-switch remove <number or email>", opts.IsJSON, out, errOut)
		}
		runRemove(vault, opts.Target)
		return 0
	case "switch":
		if opts.Target == "" {
			return emitError("Usage: agy-switch switch <number or email> [--silent] [--json] [--source <name>]", opts.IsJSON, out, errOut)
		}
		err := runSwitchWithOptions(vault, opts.Target, SwitchOptions{
			IsJSON:   opts.IsJSON,
			IsSilent: opts.IsSilent,
			Source:   opts.Source,
			Out:      out,
			ErrOut:   errOut,
		})
		if err != nil {
			return 1
		}
		return 0
	case "guard":
		subArgs := getSubcommandArgs(args, "guard")
		RunGuardCommand(vault, subArgs)
		return 0
	case "watch":
		subArgs := getSubcommandArgs(args, "watch")
		RunWatchCommand(vault, subArgs)
		return 0
	case "help":
		showHelpTo(out)
		return 0
	case "version":
		fmt.Fprintf(out, "agy-switch %sv%s%s (Windows x86/x64)\n", ColorBoldCyan, Version, ColorReset)
		return 0
	case "direct":
		err := runSwitchWithOptions(vault, opts.Target, SwitchOptions{
			IsJSON:   opts.IsJSON,
			IsSilent: opts.IsSilent,
			Source:   opts.Source,
			Out:      out,
			ErrOut:   errOut,
		})
		if err != nil {
			return 1
		}
		return 0
	case "vault":
		subArgs := getSubcommandArgs(args, "vault")
		runVaultCommand(vault, subArgs)
		return 0
	default:
		return emitError(fmt.Sprintf("Unknown command: %s", opts.Command), opts.IsJSON, out, errOut)
	}
}

func main() {
	restoreConsole := enableANSI()
	code := runCLI(os.Args[1:], os.Stdout, os.Stderr)
	restoreConsole()
	if code != 0 {
		os.Exit(code)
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

type TokenHealthJSON struct {
	Status           TokenHealthStatus `json:"status"`
	RemainingSeconds int64             `json:"remaining_seconds"`
}

type AccountQuotaJSONSummary struct {
	LowestLimit  float64 `json:"lowest_limit"`
	Gemini5h     float64 `json:"gemini_5h"`
	GeminiWeekly float64 `json:"gemini_weekly"`
	Claude5h     float64 `json:"claude_5h"`
	ClaudeWeekly float64 `json:"claude_weekly"`
}

type AccountStatusJSON struct {
	Index       int                      `json:"index"`
	Email       string                   `json:"email"`
	Name        string                   `json:"name,omitempty"`
	Source      string                   `json:"source"`
	Active      bool                     `json:"active"`
	TokenHealth TokenHealthJSON          `json:"token_health"`
	Quota       *AccountQuotaJSONSummary `json:"quota,omitempty"`
}

type StatusJSONResponse struct {
	Status   string              `json:"status"`
	Active   string              `json:"active"`
	Total    int                 `json:"total"`
	Accounts []AccountStatusJSON `json:"accounts"`
}

func showStatusJSON(vault *Vault) {
	showStatusJSONTo(vault, os.Stdout)
}

func showStatusJSONTo(vault *Vault, out io.Writer) {
	if vault == nil {
		vault = &Vault{Accounts: []Account{}}
	}
	activeEmail := getActiveCLIEmail()
	res := StatusJSONResponse{
		Status:   "ok",
		Active:   activeEmail,
		Total:    len(vault.Accounts),
		Accounts: make([]AccountStatusJSON, 0, len(vault.Accounts)),
	}

	for i, acc := range vault.Accounts {
		thStatus, remaining := CheckAccountTokenHealth(&acc)
		remSecs := int64(remaining.Seconds())
		if remSecs < 0 {
			remSecs = 0
		}

		item := AccountStatusJSON{
			Index:  i + 1,
			Email:  acc.Email,
			Name:   acc.Name,
			Source: acc.Source,
			Active: strings.EqualFold(acc.Email, activeEmail),
			TokenHealth: TokenHealthJSON{
				Status:           thStatus,
				RemainingSeconds: remSecs,
			},
		}

		if q := getCachedQuota(acc.Email); q != nil {
			item.Quota = &AccountQuotaJSONSummary{
				LowestLimit:  q.LowestLimit,
				Gemini5h:     q.Gemini5h,
				GeminiWeekly: q.GeminiWeek,
				Claude5h:     q.Claude5h,
				ClaudeWeekly: q.ClaudeWeek,
			}
		}

		res.Accounts = append(res.Accounts, item)
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
}

func printHeader() {
	printHeaderTo(os.Stdout)
}

func printHeaderTo(out io.Writer) {
	fmt.Fprintln(out)
	fmt.Fprintf(out, "%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldCyan, ColorReset)
	fmt.Fprintf(out, "%s│%s         ✦  %sAGY-SWITCH%s · %sACCOUNT CONTROLLER%s  ✦         %s│%s\n",
		ColorBoldCyan, ColorReset, ColorBoldGreen, ColorReset, ColorBold, ColorReset, ColorBoldCyan, ColorReset)
	fmt.Fprintf(out, "%s│%s     Fast Multi-Account Switcher for Antigravity & Orca  %s│%s\n",
		ColorBoldCyan, ColorDim, ColorBoldCyan, ColorReset)
	fmt.Fprintf(out, "%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldCyan, ColorReset)
}

func getActiveCLIEmail() string {
	// During a quota-inspection swap the credential temporarily belongs to another account;
	// report the user's real account so observers (e.g. the IDE extension) don't follow the swap
	if m := readInspectSwapMarker(); m.isLive() && m.OriginalEmail != "" {
		return m.OriginalEmail
	}
	cred, err := readCurrentCredFunc()
	if err != nil || cred == nil {
		return ""
	}
	email := emailFromCred(cred)
	if email != "" {
		return email
	}
	// Fallback: match by refresh token or access token against vault if available
	if v, vErr := LoadVault(); vErr == nil && v != nil {
		for _, a := range v.Accounts {
			if a.RefreshToken != "" && cred.Token.RefreshToken != "" && a.RefreshToken == cred.Token.RefreshToken {
				return a.Email
			}
			if a.AccessToken != "" && cred.Token.AccessToken != "" && a.AccessToken == cred.Token.AccessToken {
				return a.Email
			}
		}
	}
	return ""
}

// userInfoEmailCache remembers the userinfo lookup for the current access token, so accounts
// without an id_token (IDE-synced) don't cost a network request on every call
var userInfoEmailCache struct {
	sync.Mutex
	accessToken string
	email       string
}

// emailFromCred identifies the account behind a credential: id_token first, userinfo as fallback
func emailFromCred(cred *TokenPayload) string {
	if cred == nil {
		return ""
	}
	if cred.IDToken != "" {
		if email := ExtractEmailFromIDToken(cred.IDToken); email != "" {
			return email
		}
	}
	if cred.Token.AccessToken == "" {
		return ""
	}
	userInfoEmailCache.Lock()
	defer userInfoEmailCache.Unlock()
	if userInfoEmailCache.accessToken == cred.Token.AccessToken {
		return userInfoEmailCache.email
	}
	if info, err := FetchUserInfo(cred.Token.AccessToken); err == nil && info != nil {
		userInfoEmailCache.accessToken = cred.Token.AccessToken
		userInfoEmailCache.email = info.Email
		return info.Email
	}
	return ""
}

func getCachedQuota(email string) *AccountQuota {
	if email == "" {
		return nil
	}
	var qc *QuotaCache
	var err error
	if quotaCachePathOverride != "" {
		qc, err = LoadQuotaCache(quotaCachePathOverride)
	} else {
		qc, err = LoadQuotaCache()
	}
	if err != nil {
		return nil
	}
	if q, ok := qc.Get(email, DefaultQuotaCacheTTL); ok {
		return q
	}
	return nil
}

func showStatus(vault *Vault) {
	showStatusTo(vault, os.Stdout)
}

func showStatusTo(vault *Vault, out io.Writer) {
	if vault == nil {
		vault = &Vault{Accounts: []Account{}}
	}
	activeEmail := getActiveCLIEmail()
	activeQuota := getCachedQuota(activeEmail)
	printHeaderTo(out)

	if activeQuota != nil && IsQuotaCritical(activeQuota, DefaultCriticalQuotaThreshold) {
		fmt.Fprintf(out, "  %s⚠️  ACTIVE ACCOUNT QUOTA LOW (%.1f%%) • Run 'agy-switch best' to switch to best available%s\n\n",
			ColorBoldRed, activeQuota.LowestLimit, ColorReset)
	}

	if activeEmail != "" {
		quotaSuffix := ""
		if activeQuota != nil {
			quotaSuffix = " " + FormatCompactQuota(activeQuota, true)
		}
		fmt.Fprintf(out, "  Active Account (IDE & CLI) : %s● %s%s%s\n", ColorBoldGreen, activeEmail, ColorReset, quotaSuffix)
	} else {
		fmt.Fprintf(out, "  Active Account (IDE & CLI) : %s(none detected / logged out)%s\n", ColorYellow, ColorReset)
	}
	fmt.Fprintf(out, "  Accounts in Vault          : %s%d account(s)%s\n", ColorBold, len(vault.Accounts), ColorReset)
	fmt.Fprintf(out, "%s  ──────────────────────────────────────────────────────────%s\n", ColorGray, ColorReset)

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
		fmt.Fprintf(out, "  %s[%d]%s  %s  %-32s %-12s%s\n", ColorBold, i+1, ColorReset, statusBullet, acc.Email, sourceTag, tag)
	}
	fmt.Fprintf(out, "%s  ──────────────────────────────────────────────────────────%s\n\n", ColorGray, ColorReset)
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

func parseAddFlags(args []string) (browser string, token string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		argLower := strings.ToLower(arg)
		if (argLower == "--browser" || argLower == "-b") && i+1 < len(args) {
			browser = args[i+1]
			i++
		} else if strings.HasPrefix(argLower, "--browser=") {
			parts := strings.SplitN(arg, "=", 2)
			if len(parts) == 2 {
				browser = parts[1]
			}
		} else if argLower == "--token" && i+1 < len(args) {
			token = strings.TrimSpace(args[i+1])
			i++
		} else if strings.HasPrefix(argLower, "--token=") {
			parts := strings.SplitN(arg, "=", 2)
			if len(parts) == 2 {
				token = strings.TrimSpace(parts[1])
			}
		}
	}
	return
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
	browserChoice, token := parseAddFlags(args)

	if token != "" {
		refreshToken := token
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
	acc, err := StartBrowserOAuthFlow(browserChoice)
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

type SwitchOptions struct {
	IsJSON   bool
	IsSilent bool
	Source   string
	Out      io.Writer
	ErrOut   io.Writer
}

func runSwitch(vault *Vault, identifier string, isJSON bool) {
	runSwitchWithSource(vault, identifier, isJSON, "cli")
}

func runSwitchWithSource(vault *Vault, identifier string, isJSON bool, source string) {
	_ = runSwitchWithOptions(vault, identifier, SwitchOptions{
		IsJSON: isJSON,
		Source: source,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	})
}

func runSwitchWithOptions(vault *Vault, identifier string, opts SwitchOptions) error {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.ErrOut == nil {
		opts.ErrOut = os.Stderr
	}
	if opts.Source == "" {
		opts.Source = "cli"
	}

	acc, err := vault.Find(identifier)
	if err != nil {
		// If not found in vault, try one sync from IDE then retry
		if syncFromIDEFunc != nil {
			_, _ = syncFromIDEFunc(vault)
		}
		acc, err = vault.Find(identifier)
		if err != nil {
			if opts.IsJSON {
				out, _ := json.MarshalIndent(map[string]string{
					"status":  "error",
					"message": err.Error(),
				}, "", "  ")
				fmt.Fprintln(opts.Out, string(out))
			} else {
				fmt.Fprintf(opts.ErrOut, "%s[ERROR]%s %v\n", ColorBoldRed, ColorReset, err)
			}
			return err
		}
	}

	if !opts.IsJSON && !opts.IsSilent {
		fmt.Fprintf(opts.Out, "Preparing account: %s%s%s...\n", ColorBoldCyan, acc.Email, ColorReset)
	}

	// Check if token needs refresh (if expired, less than 2 minutes left, or missing IDToken)
	needsRefresh := acc.AccessToken == "" || acc.IDToken == "" || acc.Expiry.Before(time.Now().Add(2*time.Minute))
	if needsRefresh && acc.RefreshToken != "" {
		if !opts.IsJSON && !opts.IsSilent {
			fmt.Fprintf(opts.Out, "%s[OAUTH]%s Refreshing access token via Google OAuth...\n", ColorCyan, ColorReset)
		}
		ref, err := tokenRefresherFunc(acc.RefreshToken)
		if err != nil {
			if !opts.IsJSON && !opts.IsSilent {
				fmt.Fprintf(opts.Out, "%s[WARN]%s Token refresh failed (%v). Using cached token...\n", ColorYellow, ColorReset, err)
			}
		} else {
			acc.AccessToken = ref.AccessToken
			if ref.IDToken != "" {
				acc.IDToken = ref.IDToken
			}
			expiresIn := ref.ExpiresIn
			if expiresIn <= 0 {
				expiresIn = 3600
			}
			acc.Expiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
			vault.Upsert(*acc)
			_ = vault.Save()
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
		if opts.IsJSON {
			out, _ := json.MarshalIndent(map[string]string{
				"status":  "error",
				"message": fmt.Sprintf("Failed to write Windows Credential: %v", err),
			}, "", "  ")
			fmt.Fprintln(opts.Out, string(out))
		} else {
			fmt.Fprintf(opts.ErrOut, "%s[ERROR]%s Failed to write Windows Credential: %v\n", ColorBoldRed, ColorReset, err)
		}
		return err
	}

	// Keep a concurrent quota-inspection swap from reverting this switch when it restores
	noteSwitchDuringInspectSwap(acc.Email)

	// Emit active switch event for IDE session & model catalog resync (TICKET-07)
	if err := EmitSwitchEvent(acc.Email, opts.Source); err != nil {
		if !opts.IsJSON && !opts.IsSilent {
			fmt.Fprintf(opts.Out, "%s[WARN]%s Failed to emit switch event: %v\n", ColorYellow, ColorReset, err)
		}
	}

	if opts.IsJSON {
		res := map[string]interface{}{
			"status":           "ok",
			"email":            acc.Email,
			"name":             acc.Name,
			"access_token":     acc.AccessToken,
			"refresh_token":    acc.RefreshToken,
			"id_token":         acc.IDToken,
			"expiry_timestamp": acc.Expiry.Unix(),
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(opts.Out, string(out))
		return nil
	}

	if opts.IsSilent {
		return nil
	}

	fmt.Fprintln(opts.Out)
	fmt.Fprintf(opts.Out, "%s╭──────────────────────────────────────────────────────────╮%s\n", ColorBoldGreen, ColorReset)
	fmt.Fprintf(opts.Out, "%s│%s  ✓  ACTIVE ACCOUNT SWITCHED (IDE & CLI):                  %s│%s\n", ColorBoldGreen, ColorBold, ColorBoldGreen, ColorReset)
	fmt.Fprintf(opts.Out, "%s│%s     %s%-48s%s %s│%s\n", ColorBoldGreen, ColorReset, ColorBoldGreen, acc.Email, ColorReset, ColorBoldGreen, ColorReset)
	fmt.Fprintf(opts.Out, "%s╰──────────────────────────────────────────────────────────╯%s\n", ColorBoldGreen, ColorReset)
	fmt.Fprintf(opts.Out, "%sAll Antigravity IDE AI completions and new 'agy' CLI commands are now using this account.%s\n\n", ColorDim, ColorReset)

	if opts.Source == "cli" {
		runningPids := getRunningAGYProcesses()
		if len(runningPids) > 0 {
			fmt.Fprintf(opts.Out, "%s[NOTICE]%s Sesi interaktif 'agy' terdeteksi sedang terbuka di terminal lain (PID: %v).\n", ColorYellow, ColorReset, runningPids)
			fmt.Fprintf(opts.Out, "         Sesi interaktif menyimpan token akun di RAM saat pertama kali dijalankan.\n")
			fmt.Fprintf(opts.Out, "         👉 Ketik %s/exit%s (atau tekan %sCtrl+C%s), lalu jalankan: %sagy -c%s\n",
				ColorBold, ColorReset, ColorBold, ColorReset, ColorBoldGreen, ColorReset)
			fmt.Fprintf(opts.Out, "            (Flag %s-c%s otomatis melanjutkan riwayat chat, konteks plan, dan tugas sebelumnya!)\n",
				ColorBoldCyan, ColorReset)
			fmt.Fprintf(opts.Out, "         Tutup paksa sesi 'agy' lama tersebut sekarang? [y/N]: ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				ans := strings.ToLower(strings.TrimSpace(scanner.Text()))
				if ans == "y" || ans == "yes" {
					for _, pid := range runningPids {
						if p, err := os.FindProcess(pid); err == nil {
							_ = p.Kill()
						}
					}
					fmt.Fprintf(opts.Out, "         %s✓ Sesi agy lama telah ditutup. Ketik '%sagy -c%s' di terminal tersebut untuk lanjut!%s\n\n",
						ColorBoldGreen, ColorBoldCyan, ColorBoldGreen, ColorReset)
				} else {
					fmt.Fprintln(opts.Out)
				}
			}
		}
	}
	return nil
}

func getRunningAGYProcesses() []int {
	cmd := exec.Command("tasklist", "/FI", "IMAGENAME eq agy.exe", "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW: prevent console window flicker
	}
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

func clearScreen() {
	// Virtual Terminal ANSI clear
	fmt.Print("\033[H\033[2J")
}

func getAllVaultQuotas(vault *Vault) map[string]*AccountQuota {
	res := make(map[string]*AccountQuota)
	if vault == nil {
		return res
	}
	for _, acc := range vault.Accounts {
		if q := getCachedQuota(acc.Email); q != nil {
			res[acc.Email] = q
		}
	}
	return res
}

// tuiBannerDuration is how long an action banner (switch, sync, remove...) stays visible
const tuiBannerDuration = 4 * time.Second

func runInteractiveMenu(vault *Vault, isASCII ...bool) {
	EnableVirtualTerminal()
	// Enter alternate screen buffer & hide cursor for flicker-free TUI
	fmt.Print("\033[?1049h\033[?25l\033[H\033[2J")
	defer fmt.Print("\033[?25h\033[?1049l")
	focusedIdx := 0
	bannerMsg := ""
	var bannerUntil time.Time
	pendingRemove := ""
	activeEmail := ""
	var lastStateRefresh time.Time

	// Explicit --ascii forces ASCII; otherwise fall back to terminal auto-detection
	asciiMode := ForceASCII || !IsUnicodeSupported()
	if len(isASCII) > 0 && isASCII[0] {
		asciiMode = true
	}
	// Banner marks follow the charset so ASCII-mode terminals never get Unicode glyphs
	okMark, warnMark, infoMark := "●", "▲", "•"
	if asciiMode {
		okMark, warnMark, infoMark = "*", "!", "-"
	}

	streamer := NewQuotaStreamer(vault, nil, DefaultMaxConcurrentWorkers)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer streamer.Stop()
	streamer.Start(ctx)

	spinnerFrame := 0

	for {
		// Drain background quota update events
		for {
			select {
			case <-streamer.Events():
				// Event processed, will reflect in streamer.GetAllQuotas()
			default:
				goto EventsDrained
			}
		}
	EventsDrained:

		// Reload vault and active account at most once per second (and right after any key action):
		// both are expensive (DPAPI decrypt, Credential Manager, possibly a userinfo request)
		if time.Since(lastStateRefresh) >= time.Second {
			if v, err := LoadVault(); err == nil && v != nil {
				vault = v
				streamer.SetVault(vault)
			}
			activeEmail = getActiveCLIEmail()
			lastStateRefresh = time.Now()
		}

		quotas := streamer.GetAllQuotas()
		fetching := streamer.GetFetchingMap()

		if len(vault.Accounts) > 0 {
			if focusedIdx >= len(vault.Accounts) {
				focusedIdx = len(vault.Accounts) - 1
			}
			if focusedIdx < 0 {
				focusedIdx = 0
			}
		} else {
			focusedIdx = 0
		}

		// Keep action banners (e.g. "Switched to ...") on screen for a few seconds instead of a single frame
		if bannerMsg != "" {
			if bannerUntil.IsZero() {
				bannerUntil = time.Now().Add(tuiBannerDuration)
			} else if time.Now().After(bannerUntil) {
				bannerMsg, bannerUntil = "", time.Time{}
			}
		}
		shownBanner := bannerMsg
		if shownBanner == "" {
			if q := quotas[activeEmail]; q != nil && IsQuotaCritical(q, DefaultCriticalQuotaThreshold) {
				shownBanner = fmt.Sprintf("%s%s ACTIVE ACCOUNT QUOTA LOW (%.1f%%) - Press [b] to switch to best available%s",
					ColorBoldRed, warnMark, q.LowestLimit, ColorReset)
			}
		}

		RenderTUIDashboard(vault, activeEmail, focusedIdx, quotas, shownBanner, TUIRenderOptions{
			Fetching:     fetching,
			SpinnerFrame: spinnerFrame,
			ASCII:        asciiMode,
		})

		isFetchingAny := streamer.IsFetchingAny()

		pollTimeout := 150 * time.Millisecond
		if isFetchingAny {
			pollTimeout = 80 * time.Millisecond
		}

		action, num, hasKey := PollKeypress(pollTimeout)
		if !hasKey {
			if isFetchingAny {
				spinnerFrame++
			}
			continue
		}
		// A new keypress replaces the current banner and forces a fresh vault/active-account read
		bannerMsg, bannerUntil = "", time.Time{}
		lastStateRefresh = time.Time{}
		if action != ActionRemove {
			pendingRemove = ""
		}
		switch action {
		case ActionUp:
			if len(vault.Accounts) > 0 {
				focusedIdx = (focusedIdx - 1 + len(vault.Accounts)) % len(vault.Accounts)
			}
		case ActionDown:
			if len(vault.Accounts) > 0 {
				focusedIdx = (focusedIdx + 1) % len(vault.Accounts)
			}
		case ActionEnter:
			if len(vault.Accounts) > 0 && focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
				target := vault.Accounts[focusedIdx]
				_ = EnsureAccountTokenValid(&target, vault)
				runSwitch(vault, target.Email, false)
				bannerMsg = fmt.Sprintf("%s%s Switched to %s!%s", ColorBoldGreen, okMark, target.Email, ColorReset)
			}
		case ActionNumber:
			if num >= 0 && num < len(vault.Accounts) {
				focusedIdx = num
				target := vault.Accounts[num]
				_ = EnsureAccountTokenValid(&target, vault)
				runSwitch(vault, target.Email, false)
				bannerMsg = fmt.Sprintf("%s%s Switched to %s!%s", ColorBoldGreen, okMark, target.Email, ColorReset)
			}
		case ActionBest:
			best, score, err := FindBestAccount(vault, quotas, activeEmail)
			if err != nil {
				bannerMsg = fmt.Sprintf("%s[WARN] %v%s", ColorBoldYellow, err, ColorReset)
			} else {
				_ = EnsureAccountTokenValid(best, vault)
				runSwitch(vault, best.Email, false)
				for idx, a := range vault.Accounts {
					if strings.EqualFold(a.Email, best.Email) {
						focusedIdx = idx
						break
					}
				}
				bannerMsg = fmt.Sprintf("%s%s Switched to BEST account %s (Score: %.1f%%)!%s", ColorBoldGreen, okMark, best.Email, score, ColorReset)
			}
		case ActionRefresh:
			streamer.RefreshAll()
			bannerMsg = fmt.Sprintf("%s%s Refreshing all quotas in background...%s", ColorCyan, infoMark, ColorReset)
		case ActionSync:
			runSync(vault)
			if v, err := LoadVault(); err == nil && v != nil {
				vault = v
				streamer.SetVault(vault)
				streamer.EnqueueExpired(false)
			}
			bannerMsg = fmt.Sprintf("%s%s Synced accounts from IDE!%s", ColorBoldGreen, okMark, ColorReset)
		case ActionAdd:
			runAdd(vault, nil)
			if v, err := LoadVault(); err == nil && v != nil {
				vault = v
				streamer.SetVault(vault)
				streamer.EnqueueExpired(false)
			}
			bannerMsg = fmt.Sprintf("%s%s Added account successfully!%s", ColorBoldGreen, okMark, ColorReset)
		case ActionWatcher:
			RunWatchCommand(vault, nil)
		case ActionRemove:
			if len(vault.Accounts) > 0 && focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
				target := vault.Accounts[focusedIdx].Email
				// A single stray keypress must never delete an account: require [d] twice on the same account
				if !strings.EqualFold(pendingRemove, target) {
					pendingRemove = target
					bannerMsg = fmt.Sprintf("%s%s Press [d] again to remove %s (any other key cancels)%s", ColorBoldYellow, warnMark, target, ColorReset)
					break
				}
				pendingRemove = ""
				removed, err := vault.Remove(target)
				if err == nil {
					_ = vault.Save()
					bannerMsg = fmt.Sprintf("%s%s Removed %s from vault!%s", ColorBoldGreen, okMark, removed.Email, ColorReset)
				} else {
					bannerMsg = fmt.Sprintf("%s%s Remove failed: %v%s", ColorBoldRed, warnMark, err, ColorReset)
				}
				if focusedIdx >= len(vault.Accounts)-1 && focusedIdx > 0 {
					focusedIdx--
				}
				if v, err := LoadVault(); err == nil && v != nil {
					vault = v
					streamer.SetVault(vault)
				}
			}
		case ActionUsage:
			bannerMsg = fmt.Sprintf("%s%s All quotas are displayed live on the dashboard! Press 'r' to refresh.%s", ColorBoldCyan, infoMark, ColorReset)
		case ActionQuit:
			fmt.Printf("%s🚀 agy-switch session ended. Happy coding!%s\n\n", ColorBoldGreen, ColorReset)
			return
		}
	}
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
	showHelpTo(os.Stdout)
}

func showHelpTo(out io.Writer) {
	fmt.Fprintf(out, `%sagy-switch%s - Multi-Account CLI Switcher for Google Antigravity & Orca

%sUSAGE:%s
  agy-switch                         Open interactive TUI menu
  agy-switch <1 | 2 | ...>           Instantly switch to account number
  agy-switch <email>                 Instantly switch by email address
  agy-switch best [--silent] [--json]
                                     Instantly switch to best account (quota-based)
  agy-switch next [--silent] [--json]
                                     Switch to next account in round-robin order
  agy-switch to <1 | email> [--silent] [--json]
                                     Instantly switch to target account
  agy-switch status                  Show active account and vault summary
  agy-switch status --json           Snapshot all accounts, token health & quota in JSON
  agy-switch list                    Alias for status
  agy-switch usage                   Show visual quota dashboard for active account
  agy-switch usage --all             Show tabular quota summary for all vault accounts
  agy-switch usage --json            Output quota usage in JSON format
  agy-switch quota                   Alias for usage
  agy-switch sync                    Auto-sync accounts from Antigravity IDE (state.vscdb)
  agy-switch add [--browser <b|d>]   Add new Google account via OAuth (chrome, edge, default)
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
  agy-switch --best                  Headless flag to switch to best account
  agy-switch --next                  Headless flag to switch to next account
  agy-switch --to <1 | email>        Headless flag to switch to target account
  agy-switch --silent, -s            Silence non-essential stdout output
  agy-switch --json, -j              Output structured JSON
  agy-switch vault check             Check vault integrity, backups, duplicates & timestamps
  agy-switch vault check --json      Output vault integrity check in JSON format
  agy-switch --ascii                 Force plain ASCII charset in TUI (CMD/PowerShell safe)
  agy-switch --version               Show version info

%sORCA INTEGRATION:%s
  Works seamlessly with Orca terminal panes, PowerShell, CMD, Git Bash,
  and Windows Terminal without needing logout/login or terminal restart.
`, ColorBoldGreen, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
}
