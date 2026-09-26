package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var ansiRegex = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*[\x07\x1b\\]|[A-Za-z])`)

// KeyAction defines the action corresponding to a keyboard input event
type KeyAction int

const (
	ActionNone KeyAction = iota
	ActionUp
	ActionDown
	ActionEnter
	ActionNumber
	ActionBest
	ActionRefresh
	ActionSync
	ActionAdd
	ActionWatcher
	ActionRemove
	ActionUsage
	ActionQuit
)

const (
	enableVirtualTerminalProcessing = 0x0004
	enableVirtualTerminalInput      = 0x0200
)

var (
	msvcrt              = syscall.NewLazyDLL("msvcrt.dll")
	procGetch           = msvcrt.NewProc("_getch")
	procKbhit           = msvcrt.NewProc("_kbhit")
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procGetCSBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
	procGetConsoleMode  = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode  = kernel32.NewProc("SetConsoleMode")
)

type consoleCoord struct {
	X int16
	Y int16
}

type consoleSmallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type consoleScreenBufferInfo struct {
	Size       consoleCoord
	CursorPos  consoleCoord
	Attrs      uint16
	Window     consoleSmallRect
	MaxWinSize consoleCoord
}

// EnableVirtualTerminal activates Windows Virtual Terminal Processing for stdout and stdin
func EnableVirtualTerminal() {
	stdout := syscall.Handle(syscall.Stdout)
	var outMode uint32
	if r1, _, _ := procGetConsoleMode.Call(uintptr(stdout), uintptr(unsafe.Pointer(&outMode))); r1 != 0 {
		procSetConsoleMode.Call(uintptr(stdout), uintptr(outMode|enableVirtualTerminalProcessing))
	}

	stdin := syscall.Handle(syscall.Stdin)
	var inMode uint32
	if r1, _, _ := procGetConsoleMode.Call(uintptr(stdin), uintptr(unsafe.Pointer(&inMode))); r1 != 0 {
		procSetConsoleMode.Call(uintptr(stdin), uintptr(inMode|enableVirtualTerminalInput))
	}
}

// GetTerminalWidth retrieves the current terminal column width
func GetTerminalWidth() int {
	stdout := syscall.Handle(syscall.Stdout)
	var csbi consoleScreenBufferInfo
	r1, _, _ := procGetCSBufferInfo.Call(uintptr(stdout), uintptr(unsafe.Pointer(&csbi)))
	if r1 != 0 {
		w := int(csbi.Window.Right - csbi.Window.Left + 1)
		if w >= 40 {
			return w
		}
	}
	return 100 // Default fallback width
}

// GetTerminalHeight retrieves the current terminal row height
func GetTerminalHeight() int {
	stdout := syscall.Handle(syscall.Stdout)
	var csbi consoleScreenBufferInfo
	r1, _, _ := procGetCSBufferInfo.Call(uintptr(stdout), uintptr(unsafe.Pointer(&csbi)))
	if r1 != 0 {
		h := int(csbi.Window.Bottom - csbi.Window.Top + 1)
		if h >= 10 {
			return h
		}
	}
	return 25 // Default fallback height
}

// ReadKeypress blocks until a single keystroke is detected on Windows console
func ReadKeypress() (KeyAction, int) {
	r1, _, _ := procGetch.Call()
	char := int(r1)

	getNext := func() int {
		r, _, _ := procGetch.Call()
		return int(r)
	}

	hasMore := func() bool {
		r, _, _ := procKbhit.Call()
		return r != 0
	}

	return ParseKeyWithLookup(char, getNext, hasMore)
}

// HasKeypress checks if a key is waiting in the Windows console input buffer
func HasKeypress() bool {
	r, _, _ := procKbhit.Call()
	return r != 0
}

// PollKeypress checks for a keypress within timeout. Returns (action, num, true) if pressed, or (ActionNone, 0, false) if timed out.
func PollKeypress(timeout time.Duration) (KeyAction, int, bool) {
	deadline := time.Now().Add(timeout)
	for {
		if HasKeypress() {
			action, num := ReadKeypress()
			return action, num, true
		}
		if time.Now().After(deadline) {
			return ActionNone, 0, false
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// SpinnerFrames defines the 4-frame braille spinner animation (⠋⠙⠹⠸)
var SpinnerFrames = []rune{'⠋', '⠙', '⠹', '⠸'}

// GetSpinnerRune returns the spinner rune corresponding to frame index
func GetSpinnerRune(frame int) rune {
	if len(SpinnerFrames) == 0 {
		return '⠋'
	}
	idx := frame % len(SpinnerFrames)
	if idx < 0 {
		idx = -idx
	}
	return SpinnerFrames[idx]
}


// ParseKeyWithLookup parses keyboard codes into KeyAction and auxiliary values (e.g. number index)
func ParseKeyWithLookup(char int, getNext func() int, hasMore func() bool) (KeyAction, int) {
	// Special keys on Windows console emit 0 or 224 followed by a scan code
	if char == 0 || char == 224 {
		if getNext != nil {
			scan := getNext()
			switch scan {
			case 72: // Up arrow
				return ActionUp, 0
			case 80: // Down arrow
				return ActionDown, 0
			}
		}
		return ActionNone, 0
	}

	// Escape or ANSI escape sequences (e.g. \x1b[A, \x1b[B)
	if char == 27 { // 0x1B ESC
		if hasMore != nil && hasMore() && getNext != nil {
			seq1 := getNext()
			if seq1 == '[' || seq1 == 'O' {
				seq2 := getNext()
				switch seq2 {
				case 'A': // Up arrow
					return ActionUp, 0
				case 'B': // Down arrow
					return ActionDown, 0
				}
			}
		}
		return ActionQuit, 0
	}

	switch char {
	case 13, 10: // Enter (\r or \n)
		return ActionEnter, 0
	case 'q', 'Q':
		return ActionQuit, 0
	case 'k', 'K': // Vim up
		return ActionUp, 0
	case 'j', 'J': // Vim down
		return ActionDown, 0
	case 'b', 'B':
		return ActionBest, 0
	case 'r', 'R':
		return ActionRefresh, 0
	case 's', 'S':
		return ActionSync, 0
	case 'a', 'A':
		return ActionAdd, 0
	case 'w', 'W':
		return ActionWatcher, 0
	case 'd', 'D':
		return ActionRemove, 0
	case 'u', 'U':
		return ActionUsage, 0
	}

	// Direct number selection '1' to '9'
	if char >= '1' && char <= '9' {
		return ActionNumber, char - '1'
	}

	return ActionNone, 0
}

// StripANSI strips ANSI color and formatting escape sequences from string
func StripANSI(s string) string {
	return ansiRegex.ReplaceAllString(s, "")
}

// RuneWidth returns the display column width for a rune on terminal
func RuneWidth(r rune) int {
	if r == 0xFE0F || r == 0x200D || r < 32 {
		return 0
	}
	// Emojis and fullwidth characters
	if r == 0x1F7E2 || r == 0x26AA || r == 0x26A0 || r == 0x1F680 ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xFF01 && r <= 0xFF60) {
		return 2
	}
	return 1
}

// VisibleWidth calculates visual column width of string excluding ANSI escape codes
func VisibleWidth(s string) int {
	clean := StripANSI(s)
	w := 0
	for _, r := range clean {
		w += RuneWidth(r)
	}
	return w
}

// PadRight pads s with trailing spaces until it matches targetWidth visual columns.
// If s is wider than targetWidth, it truncates gracefully.
func PadRight(s string, targetWidth int) string {
	vw := VisibleWidth(s)
	if vw < targetWidth {
		return s + strings.Repeat(" ", targetWidth-vw)
	}
	if vw > targetWidth {
		return TruncateVisible(s, targetWidth)
	}
	return s
}

// TruncateVisible truncates string s visually to targetWidth, preserving ANSI codes
func TruncateVisible(s string, targetWidth int) string {
	if targetWidth <= 0 {
		return ""
	}
	if targetWidth <= 3 {
		return strings.Repeat(".", targetWidth)
	}

	clean := StripANSI(s)
	cleanWidth := 0
	for _, r := range clean {
		cleanWidth += RuneWidth(r)
	}
	if cleanWidth <= targetWidth {
		return s
	}

	// Truncate visible runes up to targetWidth-3, then append "..."
	maxVisible := targetWidth - 3
	var b strings.Builder
	currWidth := 0
	inEscape := false

	for i := 0; i < len(s); i++ {
		if s[i] == '\033' {
			inEscape = true
			b.WriteByte(s[i])
			continue
		}
		if inEscape {
			b.WriteByte(s[i])
			if s[i] >= 0x40 && s[i] <= 0x7E {
				inEscape = false
			}
			continue
		}

		// Decode UTF-8 rune
		r := rune(s[i])
		rw := 1
		if s[i] >= 0x80 {
			sub := s[i:]
			for _, decoded := range sub {
				r = decoded
				break
			}
			rw = RuneWidth(r)
		}

		if currWidth+rw > maxVisible {
			break
		}
		b.WriteRune(r)
		currWidth += rw
		if s[i] >= 0x80 {
			i += len(string(r)) - 1
		}
	}

	b.WriteString("...")
	b.WriteString(ColorReset)
	pad := targetWidth - (currWidth + 3)
	if pad > 0 {
		b.WriteString(strings.Repeat(" ", pad))
	}
	return b.String()
}

// ModelQuotaDetail stores parsed info for an individual model bucket
type ModelQuotaDetail struct {
	Percentage float64
	ResetTime  time.Time
	HasReset   bool
	Found      bool
}

// getModelQuotaDetail extracts bucket information for a given model and window
func getModelQuotaDetail(quota *AccountQuota, targetModel string, targetWindow string) ModelQuotaDetail {
	if quota == nil {
		return ModelQuotaDetail{}
	}

	targetModel = strings.ToLower(targetModel)
	targetWindow = strings.ToLower(targetWindow)

	// 1. Check inside QuotaGroup buckets
	for _, g := range quota.Groups {
		gName := strings.ToLower(g.Name)
		matchesModel := false
		if targetModel == "gemini" && strings.Contains(gName, "gemini") {
			matchesModel = true
		} else if (targetModel == "claude" || targetModel == "claude_gpt") && (strings.Contains(gName, "claude") || strings.Contains(gName, "gpt")) {
			matchesModel = true
		}

		if matchesModel {
			for _, b := range g.Buckets {
				bWin := strings.ToLower(b.Window)
				bID := strings.ToLower(b.ID)
				bName := strings.ToLower(b.Name)

				matchesWindow := false
				if targetWindow == "5h" && (bWin == "5h" || strings.Contains(bID, "5h") || strings.Contains(bName, "5h") || strings.Contains(bName, "5-hour")) {
					matchesWindow = true
				} else if targetWindow == "weekly" && (bWin == "weekly" || strings.Contains(bID, "weekly") || strings.Contains(bName, "weekly")) {
					matchesWindow = true
				}

				if matchesWindow {
					return ModelQuotaDetail{
						Percentage: b.Percentage,
						ResetTime:  b.ResetTime,
						HasReset:   !b.ResetTime.IsZero(),
						Found:      true,
					}
				}
			}
		}
	}

	// 2. Fallback to direct struct fields
	if targetModel == "gemini" && targetWindow == "5h" {
		return ModelQuotaDetail{Percentage: quota.Gemini5h, Found: true}
	}
	if targetModel == "gemini" && targetWindow == "weekly" {
		return ModelQuotaDetail{Percentage: quota.GeminiWeek, Found: true}
	}
	if (targetModel == "claude" || targetModel == "claude_gpt") && targetWindow == "5h" {
		return ModelQuotaDetail{Percentage: quota.Claude5h, Found: true}
	}

	return ModelQuotaDetail{}
}

// formatResetCountdown returns human-readable countdown string
func formatResetCountdown(detail ModelQuotaDetail) string {
	if !detail.Found {
		return fmt.Sprintf("%s(N/A)%s", ColorDim, ColorReset)
	}
	if detail.Percentage >= 100.0 {
		return fmt.Sprintf("%s(Ready)%s", ColorDim, ColorReset)
	}
	if detail.HasReset && !detail.ResetTime.IsZero() {
		durStr := FormatTimeUntil(detail.ResetTime)
		if durStr != "-" && durStr != "" {
			if durStr == "Ready now" {
				return fmt.Sprintf("%s(Ready now)%s", ColorBoldGreen, ColorReset)
			}
			return fmt.Sprintf("%s(resets in %s)%s", ColorDim, durStr, ColorReset)
		}
	}
	return fmt.Sprintf("%s(Active)%s", ColorDim, ColorReset)
}

// TUIRenderOptions provides extra rendering options such as async fetching spinner state and terminal dimensions
type TUIRenderOptions struct {
	Fetching     map[string]bool
	SpinnerFrame int
	TermHeight   int
}

// RenderTUIDashboard renders responsive dashboard directly to stdout
func RenderTUIDashboard(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, opts ...TUIRenderOptions) {
	termWidth := GetTerminalWidth()
	termHeight := GetTerminalHeight()
	var opt TUIRenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.TermHeight <= 0 {
		opt.TermHeight = termHeight
	}
	var sb strings.Builder
	sb.WriteString("\033[H")
	RenderTUIDashboardToWriter(&sb, vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, opt)
	sb.WriteString("\033[J")
	os.Stdout.WriteString(sb.String())
}

// RenderTUIDashboardString renders the dashboard to string for unit tests
func RenderTUIDashboardString(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, opts ...TUIRenderOptions) string {
	var sb strings.Builder
	RenderTUIDashboardToWriter(&sb, vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, opts...)
	return sb.String()
}

// RenderTUIDashboardWithHeightString renders dashboard with specific width and height for tests
func RenderTUIDashboardWithHeightString(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, termHeight int) string {
	return RenderTUIDashboardString(vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, TUIRenderOptions{
		TermHeight: termHeight,
	})
}

// RenderTUIDashboardWithSpinnerString renders dashboard with spinner state to string for unit tests
func RenderTUIDashboardWithSpinnerString(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int) string {
	return RenderTUIDashboardString(vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, TUIRenderOptions{
		Fetching:     fetching,
		SpinnerFrame: spinnerFrame,
	})
}

// RenderTUIDashboardToWriter outputs modern responsive dashboard to any io.Writer
func RenderTUIDashboardToWriter(w io.Writer, vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, opts ...TUIRenderOptions) {
	if termWidth < 40 {
		termWidth = 40
	}
	if termWidth > 125 {
		termWidth = 125
	}

	var fetching map[string]bool
	spinnerFrame := 0
	termHeight := 25
	if len(opts) > 0 {
		fetching = opts[0].Fetching
		spinnerFrame = opts[0].SpinnerFrame
		if opts[0].TermHeight > 0 {
			termHeight = opts[0].TermHeight
		} else {
			termHeight = GetTerminalHeight()
		}
	} else {
		termHeight = GetTerminalHeight()
	}

	// Status flags
	daemonRunning := len(getRunningAGYProcesses()) > 0
	daemonTag := fmt.Sprintf("%s[DAEMON: OFF]%s", ColorGray, ColorReset)
	if daemonRunning {
		daemonTag = fmt.Sprintf("%s[DAEMON: ACTIVE]%s", ColorBoldGreen, ColorReset)
	}

	activeDisp := activeEmail
	if activeDisp == "" {
		activeDisp = "None"
	}

	// 3-Tier Responsive Breakpoints:
	// 1) < 60 col: Ultra-compact mode (no inspector pane, single column list only)
	// 2) 60-79 col: Stacked mode (accounts list above inspector)
	// 3) >= 80 col: Split mode (side-by-side layout)
	if termWidth < 60 {
		renderUltraCompactView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight)
	} else if termWidth < 80 {
		renderStackedView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight)
	} else {
		renderSplitView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight)
	}
}

// renderSplitView renders side-by-side Accounts List and Inspector panes (termWidth >= 80)
func renderSplitView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int) {
	// If vertical height is severely limited (< 15 rows), hide inspector completely and show accounts list only
	if termHeight < 15 {
		renderStackedView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight)
		return
	}

	boxWidth := termWidth
	innerBoxWidth := boxWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s┌%s┐%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
	headerTitle := " ✦ AGY-SWITCH v2.0 · MULTI-ACCOUNT CONTROLLER ✦ "
	if len(headerTitle) > innerBoxWidth {
		headerTitle = headerTitle[:innerBoxWidth]
	}
	leftPad := (innerBoxWidth - len(headerTitle)) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	rightPad := innerBoxWidth - leftPad - len(headerTitle)
	if rightPad < 0 {
		rightPad = 0
	}
	fmt.Fprintf(w, "%s│%s%s%s%s%s│%s\n",
		ColorBoldCyan,
		strings.Repeat(" ", leftPad),
		ColorBoldGreen, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBoldCyan)

	infoLine := fmt.Sprintf(" ACTIVE: %s  •  AUTOSWITCH: ON (<10%%)  •  %s", activeDisp, daemonTag)
	fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(infoLine, innerBoxWidth), ColorBoldCyan)
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts found in vault. Press 's' to sync from IDE or 'a' to add.)"
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(emptyMsg, innerBoxWidth), ColorBoldCyan)
		fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
		return
	}

	// Calculate column split
	leftWidth := 60
	if boxWidth >= 115 {
		leftWidth = 64
	} else if boxWidth < 95 {
		leftWidth = 52
	}
	rightWidth := innerBoxWidth - leftWidth - 1 // 1 for column divider '│'

	// Titles
	leftTitle := fmt.Sprintf("  ACCOUNTS (%d) [↑/↓ to focus]", len(vault.Accounts))
	focusedEmail := ""
	if focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
		focusedEmail = vault.Accounts[focusedIdx].Email
	}
	rightTitle := fmt.Sprintf("  INSPECTOR: %s", focusedEmail)

	fmt.Fprintf(w, "%s│%s%s│%s%s│%s\n",
		ColorBoldCyan,
		ColorBold, PadRight(leftTitle, leftWidth),
		ColorBoldCyan,
		ColorBold+PadRight(rightTitle, rightWidth)+ColorBoldCyan,
		ColorReset)
	fmt.Fprintf(w, "%s├%s┼%s┤%s\n", ColorBoldCyan, strings.Repeat("─", leftWidth), strings.Repeat("─", rightWidth), ColorReset)

	var focusedAcc *Account
	var focusedQuota *AccountQuota
	focusedFetching := false
	if focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
		focusedAcc = &vault.Accounts[focusedIdx]
		if quotas != nil {
			focusedQuota = quotas[focusedAcc.Email]
		}
		if fetching != nil {
			focusedFetching = fetching[strings.ToLower(focusedAcc.Email)] || fetching[focusedAcc.Email]
		}
	}

	compactInspector := termHeight < 20
	inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, rightWidth, focusedFetching, spinnerFrame, compactInspector)

	totalRows := len(vault.Accounts)
	if len(inspectorLines) > totalRows {
		totalRows = len(inspectorLines)
	}
	minRows := 8
	if termHeight < 20 {
		minRows = 3
	}
	if totalRows < minRows {
		totalRows = minRows
	}

	for r := 0; r < totalRows; r++ {
		// Left column cell
		leftCell := ""
		if r < len(vault.Accounts) {
			acc := vault.Accounts[r]
			isActive := strings.EqualFold(acc.Email, activeDisp)
			isFocused := r == focusedIdx
			isFetching := fetching != nil && (fetching[strings.ToLower(acc.Email)] || fetching[acc.Email])

			pointer := " "
			pointerColor := ""
			if isFocused {
				pointer = ">"
				pointerColor = ColorBoldCyan
			}

			bullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
			if isActive {
				bullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
			}

			sourceLabel := "oauth"
			if acc.Source == "ide" {
				sourceLabel = "ide-sync"
			}
			sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)

			// Adaptive quota bar: 8 blocks in wide split mode
			quotaStr := fmt.Sprintf("%s[░░░░░░░░]  --.-%%%s", ColorDim, ColorReset)
			if quotas != nil && quotas[acc.Email] != nil {
				quotaStr = FormatProgressBar(quotas[acc.Email].LowestLimit, 8, true)
			}

			// Calculate space for email
			emailMax := leftWidth - 36
			if emailMax < 10 {
				emailMax = 10
			}
			emailDisp := acc.Email
			if isFetching {
				spinRune := GetSpinnerRune(spinnerFrame)
				spinStr := fmt.Sprintf("%s%c%s", ColorBoldCyan, spinRune, ColorReset)
				maxText := emailMax - 2
				if maxText < 6 {
					maxText = 6
				}
				if len(emailDisp) > maxText {
					emailDisp = emailDisp[:maxText-3] + "..."
				}
				emailDisp = fmt.Sprintf("%s %s", emailDisp, spinStr)
			} else {
				if len(emailDisp) > emailMax {
					emailDisp = emailDisp[:emailMax-3] + "..."
				}
			}

			paddedEmail := PadRight(emailDisp, emailMax)

			leftCell = fmt.Sprintf(" %s%s%s %s%d.%s %s %s %-8s %s",
				pointerColor, pointer, ColorReset,
				ColorBold, r+1, ColorReset,
				bullet,
				paddedEmail,
				sourceTag,
				quotaStr)
		}

		// Right column cell
		rightCell := ""
		if r < len(inspectorLines) {
			rightCell = inspectorLines[r]
		}

		fmt.Fprintf(w, "%s│%s%s│%s%s│%s\n",
			ColorBoldCyan,
			PadRight(leftCell, leftWidth),
			ColorBoldCyan,
			PadRight(rightCell, rightWidth),
			ColorBoldCyan,
			ColorReset)
	}

	// Bottom Box
	fmt.Fprintf(w, "%s├%s┴%s┤%s\n", ColorBoldCyan, strings.Repeat("─", leftWidth), strings.Repeat("─", rightWidth), ColorReset)

	// Critical quota warning if active account has < 10%
	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		critMsg := fmt.Sprintf(" ⚠️ CRITICAL: Active account quota is %.1f%%! Press [b] to switch to best available",
			quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s│%s%s%s│%s\n", ColorBoldCyan, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBoldCyan, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(" "+bannerMsg, innerBoxWidth), ColorBoldCyan)
	}

	// Navigation Legend
	navLegend := " [↑/↓] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [s] Sync  [a] Add  [w] Watcher  [q] Quit "
	if innerBoxWidth < 95 {
		navLegend = " [↑/↓] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [q] Quit "
	}
	fmt.Fprintf(w, "%s│%s%s%s│%s\n",
		ColorBoldCyan,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBoldCyan,
		ColorReset)
	fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
}

// renderStackedView renders single-column stacked view when terminal width is 60-79 columns
func renderStackedView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int) {
	innerBoxWidth := termWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s┌%s┐%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
	headerTitle := " ✦ AGY-SWITCH v2.0 · MULTI-ACCOUNT ✦ "
	if len(headerTitle) > innerBoxWidth {
		headerTitle = headerTitle[:innerBoxWidth]
	}
	leftPad := (innerBoxWidth - len(headerTitle)) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	rightPad := innerBoxWidth - leftPad - len(headerTitle)
	if rightPad < 0 {
		rightPad = 0
	}
	fmt.Fprintf(w, "%s│%s%s%s%s%s│%s\n",
		ColorBoldCyan,
		strings.Repeat(" ", leftPad),
		ColorBoldGreen, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBoldCyan)

	infoLine := fmt.Sprintf(" ACTIVE: %s  •  %s", activeDisp, daemonTag)
	fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(infoLine, innerBoxWidth), ColorBoldCyan)
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts in vault. Press 's' to sync or 'a' to add.)"
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(emptyMsg, innerBoxWidth), ColorBoldCyan)
		fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
		return
	}

	// Section 1: Accounts List
	accountsTitle := fmt.Sprintf("  ACCOUNTS (%d) [↑/↓ to focus, ENTER to switch]", len(vault.Accounts))
	if innerBoxWidth < 68 {
		accountsTitle = fmt.Sprintf("  ACCOUNTS (%d) [↑/↓ focus, ↵ switch]", len(vault.Accounts))
	}
	fmt.Fprintf(w, "%s│%s%s│%s\n", ColorBoldCyan, ColorBold+PadRight(accountsTitle, innerBoxWidth), ColorBoldCyan, ColorReset)
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	for r, acc := range vault.Accounts {
		isActive := strings.EqualFold(acc.Email, activeDisp)
		isFocused := r == focusedIdx
		isFetching := fetching != nil && (fetching[strings.ToLower(acc.Email)] || fetching[acc.Email])

		pointer := " "
		pointerColor := ""
		if isFocused {
			pointer = ">"
			pointerColor = ColorBoldCyan
		}

		bullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
		if isActive {
			bullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
		}

		sourceLabel := "oauth"
		if acc.Source == "ide" {
			sourceLabel = "ide-sync"
		}
		sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)

		// Adaptive quota bar: 4 blocks in narrow stacked mode
		quotaStr := fmt.Sprintf("%s[░░░░]  --.-%%%s", ColorDim, ColorReset)
		if quotas != nil && quotas[acc.Email] != nil {
			quotaStr = FormatProgressBar(quotas[acc.Email].LowestLimit, 4, true)
		}

		// Fixed width: prefix(8) + space(1) + sourceTag(10) + space(1) + quotaStr(13) = 33
		emailMax := innerBoxWidth - 34
		if emailMax < 10 {
			emailMax = 10
		}
		emailDisp := acc.Email
		if isFetching {
			spinRune := GetSpinnerRune(spinnerFrame)
			spinStr := fmt.Sprintf("%s%c%s", ColorBoldCyan, spinRune, ColorReset)
			maxText := emailMax - 2
			if maxText < 6 {
				maxText = 6
			}
			if len(emailDisp) > maxText {
				emailDisp = emailDisp[:maxText-3] + "..."
			}
			emailDisp = fmt.Sprintf("%s %s", emailDisp, spinStr)
		} else {
			if len(emailDisp) > emailMax {
				emailDisp = emailDisp[:emailMax-3] + "..."
			}
		}

		paddedEmail := PadRight(emailDisp, emailMax)

		row := fmt.Sprintf(" %s%s%s %s%d.%s %s %s %-10s %s",
			pointerColor, pointer, ColorReset,
			ColorBold, r+1, ColorReset,
			bullet,
			paddedEmail,
			sourceTag,
			quotaStr)

		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(row, innerBoxWidth), ColorBoldCyan)
	}

	// Section 2: Inspector Pane (hidden if termHeight < 15)
	if termHeight >= 15 {
		focusedEmail := ""
		var focusedAcc *Account
		var focusedQuota *AccountQuota
		focusedFetching := false
		if focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
			focusedAcc = &vault.Accounts[focusedIdx]
			focusedEmail = focusedAcc.Email
			if quotas != nil {
				focusedQuota = quotas[focusedAcc.Email]
			}
			if fetching != nil {
				focusedFetching = fetching[strings.ToLower(focusedAcc.Email)] || fetching[focusedAcc.Email]
			}
		}

		fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
		inspectorTitle := fmt.Sprintf("  INSPECTOR: %s", focusedEmail)
		fmt.Fprintf(w, "%s│%s%s│%s\n", ColorBoldCyan, ColorBold+PadRight(inspectorTitle, innerBoxWidth), ColorBoldCyan, ColorReset)
		fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

		compactInspector := termHeight < 20
		inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, innerBoxWidth, focusedFetching, spinnerFrame, compactInspector)
		for _, l := range inspectorLines {
			fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(l, innerBoxWidth), ColorBoldCyan)
		}
	}

	// Footer & Legend
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		critMsg := fmt.Sprintf(" ⚠️ CRITICAL: Quota %.1f%%! Press [b] for best", quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s│%s%s%s│%s\n", ColorBoldCyan, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBoldCyan, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(" "+bannerMsg, innerBoxWidth), ColorBoldCyan)
	}

	navLegend := " [↑/↓] Move  [ENTER] Switch  [b] Best  [r] Quota  [q] Quit "
	if innerBoxWidth >= 70 {
		navLegend = " [↑/↓] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [q] Quit "
	}
	fmt.Fprintf(w, "%s│%s%s%s│%s\n",
		ColorBoldCyan,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBoldCyan,
		ColorReset)
	fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
}

// renderUltraCompactView renders minimal single-column view when terminal width < 60 (< 60 col)
// No inspector pane, aggressive email truncation, adaptive quota bar (4 blocks)
func renderUltraCompactView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int) {
	innerBoxWidth := termWidth - 2
	if innerBoxWidth < 38 {
		innerBoxWidth = 38
	}

	// Header Box
	fmt.Fprintf(w, "%s┌%s┐%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
	headerTitle := " ✦ AGY-SWITCH v2.0 ✦ "
	if innerBoxWidth < 45 {
		headerTitle = " ✦ AGY-SWITCH ✦ "
	}
	if len(headerTitle) > innerBoxWidth {
		headerTitle = headerTitle[:innerBoxWidth]
	}
	leftPad := (innerBoxWidth - len(headerTitle)) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	rightPad := innerBoxWidth - leftPad - len(headerTitle)
	if rightPad < 0 {
		rightPad = 0
	}
	fmt.Fprintf(w, "%s│%s%s%s%s%s│%s\n",
		ColorBoldCyan,
		strings.Repeat(" ", leftPad),
		ColorBoldGreen, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBoldCyan)

	// Info Line
	infoLine := fmt.Sprintf(" ACT: %s • %s", activeDisp, daemonTag)
	if innerBoxWidth < 45 {
		infoLine = fmt.Sprintf(" %s • %s", activeDisp, daemonTag)
	}
	fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(infoLine, innerBoxWidth), ColorBoldCyan)
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts. Press 's' or 'a')"
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(emptyMsg, innerBoxWidth), ColorBoldCyan)
		fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
		return
	}

	// Section 1: Accounts List (No inspector pane in ultra-compact mode)
	accountsTitle := fmt.Sprintf("  ACCOUNTS (%d)", len(vault.Accounts))
	fmt.Fprintf(w, "%s│%s%s│%s\n", ColorBoldCyan, ColorBold+PadRight(accountsTitle, innerBoxWidth), ColorBoldCyan, ColorReset)
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	showSource := innerBoxWidth >= 52

	for r, acc := range vault.Accounts {
		isActive := strings.EqualFold(acc.Email, activeDisp)
		isFocused := r == focusedIdx
		isFetching := fetching != nil && (fetching[strings.ToLower(acc.Email)] || fetching[acc.Email])

		pointer := " "
		pointerColor := ""
		if isFocused {
			pointer = ">"
			pointerColor = ColorBoldCyan
		}

		bullet := fmt.Sprintf("%s⚪%s", ColorGray, ColorReset)
		if isActive {
			bullet = fmt.Sprintf("%s🟢%s", ColorBoldGreen, ColorReset)
		}

		// Adaptive quota bar: 4 blocks in ultra-compact mode
		quotaStr := fmt.Sprintf("%s[░░░░]  --.-%%%s", ColorDim, ColorReset)
		if quotas != nil && quotas[acc.Email] != nil {
			quotaStr = FormatProgressBar(quotas[acc.Email].LowestLimit, 4, true)
		}

		fixedWidth := 23
		if showSource {
			fixedWidth = 32
		}
		emailMax := innerBoxWidth - fixedWidth
		if emailMax < 10 {
			emailMax = 10
		}

		emailDisp := acc.Email
		if isFetching {
			spinRune := GetSpinnerRune(spinnerFrame)
			spinStr := fmt.Sprintf("%s%c%s", ColorBoldCyan, spinRune, ColorReset)
			maxText := emailMax - 2
			if maxText < 6 {
				maxText = 6
			}
			if len(emailDisp) > maxText {
				emailDisp = emailDisp[:maxText-3] + "..."
			}
			emailDisp = fmt.Sprintf("%s %s", emailDisp, spinStr)
		} else {
			if len(emailDisp) > emailMax {
				emailDisp = emailDisp[:emailMax-3] + "..."
			}
		}

		paddedEmail := PadRight(emailDisp, emailMax)

		var row string
		if showSource {
			sourceLabel := "oauth"
			if acc.Source == "ide" {
				sourceLabel = "ide"
			}
			sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)
			row = fmt.Sprintf(" %s%s%s %s%d.%s %s %s %-7s %s",
				pointerColor, pointer, ColorReset,
				ColorBold, r+1, ColorReset,
				bullet,
				paddedEmail,
				sourceTag,
				quotaStr)
		} else {
			row = fmt.Sprintf(" %s%s%s %s%d.%s %s %s %s",
				pointerColor, pointer, ColorReset,
				ColorBold, r+1, ColorReset,
				bullet,
				paddedEmail,
				quotaStr)
		}

		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(row, innerBoxWidth), ColorBoldCyan)
	}

	// Bottom Box
	fmt.Fprintf(w, "%s├%s┤%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)

	// Critical quota warning
	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		critMsg := fmt.Sprintf(" ⚠️ Quota %.1f%%! Press [b]", quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s│%s%s%s│%s\n", ColorBoldCyan, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBoldCyan, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s│%s│%s\n", ColorBoldCyan, PadRight(" "+bannerMsg, innerBoxWidth), ColorBoldCyan)
	}

	// Abbreviated Legend for narrow width
	navLegend := " [↑/↓] Sel  [↵] Switch  [b] Best  [q] Quit "
	if innerBoxWidth < 44 {
		navLegend = " [↑/↓] Sel  [↵] Switch  [q] Quit "
	}
	fmt.Fprintf(w, "%s│%s%s%s│%s\n",
		ColorBoldCyan,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBoldCyan,
		ColorReset)
	fmt.Fprintf(w, "%s└%s┘%s\n", ColorBoldCyan, strings.Repeat("─", innerBoxWidth), ColorReset)
}

// buildInspectorLines generates detailed status, limits, and countdown lines for focused account
func buildInspectorLines(acc *Account, quota *AccountQuota, width int, fetchingAndFrame ...interface{}) []string {
	var lines []string
	if acc == nil {
		lines = append(lines, "  (No account selected)")
		return lines
	}

	fetching := false
	spinnerFrame := 0
	compact := false
	if len(fetchingAndFrame) > 0 {
		if f, ok := fetchingAndFrame[0].(bool); ok {
			fetching = f
		}
	}
	if len(fetchingAndFrame) > 1 {
		if sf, ok := fetchingAndFrame[1].(int); ok {
			spinnerFrame = sf
		}
	}
	if len(fetchingAndFrame) > 2 {
		if c, ok := fetchingAndFrame[2].(bool); ok {
			compact = c
		}
	}

	barWidth := 8
	if width < 35 {
		barWidth = 4
	}

	if compact {
		// Compact inspector mode (terminal height < 20): show only top 3 quota lines
		if quota == nil {
			if fetching {
				spinRune := GetSpinnerRune(spinnerFrame)
				lines = append(lines, fmt.Sprintf("  %s⏳ Fetching quota... %c%s", ColorCyan, spinRune, ColorReset))
			} else {
				lines = append(lines, fmt.Sprintf("  %s⏳ Quota not cached. Press 'r'%s", ColorDim, ColorReset))
			}
			return lines
		}

		g5hDetail := getModelQuotaDetail(quota, "gemini", "5h")
		g5hBar := buildMiniBar(g5hDetail.Percentage, barWidth)
		gWkDetail := getModelQuotaDetail(quota, "gemini", "weekly")
		gWkBar := buildMiniBar(gWkDetail.Percentage, barWidth)
		c5hDetail := getModelQuotaDetail(quota, "claude_gpt", "5h")
		c5hBar := buildMiniBar(c5hDetail.Percentage, barWidth)

		if width < 35 {
			lines = append(lines, fmt.Sprintf("  Gem 5h:    %s %5.1f%%", g5hBar, g5hDetail.Percentage))
			lines = append(lines, fmt.Sprintf("  Gem Wk:    %s %5.1f%%", gWkBar, gWkDetail.Percentage))
			lines = append(lines, fmt.Sprintf("  Claude 5h: %s %5.1f%%", c5hBar, c5hDetail.Percentage))
		} else {
			lines = append(lines, fmt.Sprintf("  Gemini 5-Hour:   %s %5.1f%% %s", g5hBar, g5hDetail.Percentage, formatResetCountdown(g5hDetail)))
			lines = append(lines, fmt.Sprintf("  Gemini Weekly:   %s %5.1f%% %s", gWkBar, gWkDetail.Percentage, formatResetCountdown(gWkDetail)))
			lines = append(lines, fmt.Sprintf("  Claude & GPT 5h: %s %5.1f%% %s", c5hBar, c5hDetail.Percentage, formatResetCountdown(c5hDetail)))
		}
		return lines
	}

	// Full inspector mode:
	// Line 1: Source & Token Health
	sourceTag := fmt.Sprintf("[%s]", acc.Source)
	status, remaining := CheckAccountTokenHealth(acc)
	tokenBadge := FormatTokenHealthBadge(status, remaining)
	lines = append(lines, fmt.Sprintf("  Source: %s%-10s%s  %s", ColorDim, sourceTag, ColorReset, tokenBadge))

	// Line 2: Separator
	lines = append(lines, "")

	if quota == nil {
		if fetching {
			spinRune := GetSpinnerRune(spinnerFrame)
			lines = append(lines, fmt.Sprintf("  %s⏳ Fetching live quota from network... %c%s", ColorCyan, spinRune, ColorReset))
		} else {
			lines = append(lines, fmt.Sprintf("  %s⏳ Quota details not cached yet.%s", ColorDim, ColorReset))
			lines = append(lines, fmt.Sprintf("  %sPress 'r' to fetch live quotas for all accounts.%s", ColorCyan, ColorReset))
		}
		return lines
	}

	// Line 3: Gemini 5-Hour Limit + Progress bar + Reset countdown
	g5hDetail := getModelQuotaDetail(quota, "gemini", "5h")
	g5hBar := buildMiniBar(g5hDetail.Percentage, barWidth)
	g5hCountdown := formatResetCountdown(g5hDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Gem 5h:    %s %5.1f%%", g5hBar, g5hDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Gemini 5-Hour:   %s %5.1f%% %s", g5hBar, g5hDetail.Percentage, g5hCountdown))
	}

	// Line 4: Gemini Weekly Limit + Progress bar + Reset countdown
	gWkDetail := getModelQuotaDetail(quota, "gemini", "weekly")
	gWkBar := buildMiniBar(gWkDetail.Percentage, barWidth)
	gWkCountdown := formatResetCountdown(gWkDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Gem Wk:    %s %5.1f%%", gWkBar, gWkDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Gemini Weekly:   %s %5.1f%% %s", gWkBar, gWkDetail.Percentage, gWkCountdown))
	}

	// Line 5: Claude & GPT 5-Hour Limit + Progress bar + Reset countdown
	c5hDetail := getModelQuotaDetail(quota, "claude_gpt", "5h")
	c5hBar := buildMiniBar(c5hDetail.Percentage, barWidth)
	c5hCountdown := formatResetCountdown(c5hDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Claude 5h: %s %5.1f%%", c5hBar, c5hDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Claude & GPT 5h: %s %5.1f%% %s", c5hBar, c5hDetail.Percentage, c5hCountdown))
	}

	// Line 6: Separator
	lines = append(lines, "")

	// Line 7: Composite Availability Score & Last Checked
	score := CalculateAccountScore(quota)
	scoreBadge := FormatScoreBadge(score)
	checkedTime := quota.LastChecked.Format("15:04:05")
	if quota.LastChecked.IsZero() {
		checkedTime = "N/A"
	}
	statusNote := fmt.Sprintf("(Checked %s)", checkedTime)
	if fetching {
		statusNote = fmt.Sprintf("(Refreshing %c)", GetSpinnerRune(spinnerFrame))
	}
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Score: %s", scoreBadge))
	} else {
		lines = append(lines, fmt.Sprintf("  Availability:    %s  %s%s%s", scoreBadge, ColorDim, statusNote, ColorReset))
	}

	return lines
}

// buildMiniBar renders compact colored progress bar (defaults to 8 blocks, or custom block count)
func buildMiniBar(fraction float64, numBars ...int) string {
	totalBars := 8
	if len(numBars) > 0 && numBars[0] > 0 {
		totalBars = numBars[0]
	}
	filled := int((fraction / 100.0) * float64(totalBars))
	if filled < 0 {
		filled = 0
	}
	if filled > totalBars {
		filled = totalBars
	}

	color := ColorBoldGreen
	if fraction < 20.0 {
		color = ColorBoldRed
	} else if fraction < 50.0 {
		color = ColorBoldYellow
	}

	return fmt.Sprintf("%s[%s%s]%s",
		color,
		strings.Repeat("█", filled),
		strings.Repeat("░", totalBars-filled),
		ColorReset)
}