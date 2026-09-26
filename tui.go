package main

import (
	"fmt"
	"io"
	"math"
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

// BoxChars represents a set of box-drawing border characters for TUI rendering
type BoxChars struct {
	TopLeft     string
	TopRight    string
	BottomLeft  string
	BottomRight string
	Horizontal  string
	Vertical    string
	TeeLeft     string
	TeeRight    string
	TeeTop      string
	TeeBottom   string
	Cross       string
}

// UnicodeBoxChars contains standard UTF-8 box-drawing characters
var UnicodeBoxChars = BoxChars{
	TopLeft:     "┌",
	TopRight:    "┐",
	BottomLeft:  "└",
	BottomRight: "┘",
	Horizontal:  "─",
	Vertical:    "│",
	TeeLeft:     "├",
	TeeRight:    "┤",
	TeeTop:      "┬",
	TeeBottom:   "┴",
	Cross:       "┼",
}

// ASCIIBoxChars contains plain ASCII equivalents for legacy/incompatible terminals
var ASCIIBoxChars = BoxChars{
	TopLeft:     "+",
	TopRight:    "+",
	BottomLeft:  "+",
	BottomRight: "+",
	Horizontal:  "-",
	Vertical:    "|",
	TeeLeft:     "+",
	TeeRight:    "+",
	TeeTop:      "+",
	TeeBottom:   "+",
	Cross:       "+",
}

// ForceASCII allows forcing ASCII mode programmatically or via CLI flag
var ForceASCII bool

// IsUnicodeSupported checks terminal capability via environment variables (WT_SESSION, ConEmuPID)
func IsUnicodeSupported() bool {
	if os.Getenv("WT_SESSION") != "" || os.Getenv("ConEmuPID") != "" {
		return true
	}
	return false
}

// GetBoxChars returns the active BoxChars (Unicode or ASCII) based on capability and options
func GetBoxChars(isASCII ...bool) BoxChars {
	if len(isASCII) > 0 {
		if isASCII[0] {
			return ASCIIBoxChars
		}
		return UnicodeBoxChars
	}
	if ForceASCII || !IsUnicodeSupported() {
		return ASCIIBoxChars
	}
	return UnicodeBoxChars
}

// formatTUIProgressBar renders a progress bar using either Unicode block chars or ASCII #=- fallback
func formatTUIProgressBar(pct float64, width int, withColor bool, isASCII bool) string {
	if !isASCII {
		return FormatProgressBar(pct, width, withColor)
	}

	if width <= 0 {
		width = 10
	}
	clamped := math.Max(0, math.Min(100, pct))
	filledLen := int(math.Round((clamped / 100.0) * float64(width)))
	if filledLen > width {
		filledLen = width
	}
	emptyLen := width - filledLen

	fillChar := "#"
	if pct < 50.0 {
		fillChar = "="
	}
	emptyChar := "-"

	bar := strings.Repeat(fillChar, filledLen) + strings.Repeat(emptyChar, emptyLen)

	if !withColor {
		return fmt.Sprintf("[%s] %5.1f%%", bar, pct)
	}

	var color string
	if pct >= 50.0 {
		color = ColorBoldGreen
	} else if pct >= 20.0 {
		color = ColorBoldYellow
	} else {
		color = ColorBoldRed
	}

	return fmt.Sprintf("%s[%s]%s %s%5.1f%%%s", color, bar, ColorReset, color, pct, ColorReset)
}

// TUIRenderOptions provides extra rendering options such as async fetching spinner state
type TUIRenderOptions struct {
	Fetching     map[string]bool
	SpinnerFrame int
	ASCII        bool
	UseUnicode   bool
}

// RenderTUIDashboard renders responsive dashboard directly to stdout
func RenderTUIDashboard(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, opts ...TUIRenderOptions) {
	termWidth := GetTerminalWidth()
	var sb strings.Builder
	sb.WriteString("\033[H" )
	RenderTUIDashboardToWriter(&sb, vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, opts...)
	sb.WriteString("\033[J" )
	os.Stdout.WriteString(sb.String())
}

// RenderTUIDashboardString renders the dashboard to string for unit tests
func RenderTUIDashboardString(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, opts ...TUIRenderOptions) string {
	var sb strings.Builder
	RenderTUIDashboardToWriter(&sb, vault, activeEmail, focusedIdx, quotas, bannerMsg, termWidth, opts...)
	return sb.String()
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
	if termWidth < 50 {
		termWidth = 50
	}
	if termWidth > 125 {
		termWidth = 125
	}

	var fetching map[string]bool
	spinnerFrame := 0
	asciiMode := false

	if len(opts) > 0 {
		fetching = opts[0].Fetching
		spinnerFrame = opts[0].SpinnerFrame
		if opts[0].ASCII {
			asciiMode = true
		} else if opts[0].UseUnicode {
			asciiMode = false
		} else if ForceASCII {
			asciiMode = true
		} else {
			asciiMode = !IsUnicodeSupported()
		}
	} else {
		if ForceASCII {
			asciiMode = true
		} else {
			asciiMode = !IsUnicodeSupported()
		}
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

	// Check if terminal is narrow (< 80 columns) -> switch to Stacked View
	if termWidth < 80 {
		renderStackedView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, asciiMode)
	} else {
		renderSplitView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, asciiMode)
	}
}

// renderSplitView renders side-by-side Accounts List and Inspector panes
func renderSplitView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, isASCII ...bool) {
	asciiMode := false
	if len(isASCII) > 0 {
		asciiMode = isASCII[0]
	} else if ForceASCII || !IsUnicodeSupported() {
		asciiMode = true
	}
	box := GetBoxChars(asciiMode)

	boxWidth := termWidth
	innerBoxWidth := boxWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TopLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TopRight, ColorReset)
	headerTitle := " ✦ AGY-SWITCH v2.0 · MULTI-ACCOUNT CONTROLLER ✦ "
	if asciiMode {
		headerTitle = " * AGY-SWITCH v2.0 - MULTI-ACCOUNT CONTROLLER * "
	}
	titleW := VisibleWidth(headerTitle)
	leftPad := (innerBoxWidth - titleW) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	rightPad := innerBoxWidth - leftPad - titleW
	if rightPad < 0 {
		rightPad = 0
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s%s%s%s\n",
		ColorBoldCyan, box.Vertical,
		strings.Repeat(" ", leftPad),
		ColorBoldGreen, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBoldCyan, box.Vertical)

	infoSep := "  •  "
	if asciiMode {
		infoSep = "  -  "
	}
	infoLine := fmt.Sprintf(" ACTIVE: %s%sAUTOSWITCH: ON (<10%%)%s%s", activeDisp, infoSep, infoSep, daemonTag)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(infoLine, innerBoxWidth), box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts found in vault. Press 's' to sync from IDE or 'a' to add.)"
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(emptyMsg, innerBoxWidth), box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
		return
	}

	// Calculate column split
	leftWidth := 60
	if boxWidth >= 115 {
		leftWidth = 64
	} else if boxWidth < 95 {
		leftWidth = 52
	}
	rightWidth := innerBoxWidth - leftWidth - 1 // 1 for column divider box.Vertical

	// Titles
	navKey := "↑/↓"
	if asciiMode {
		navKey = "Up/Dn"
	}
	leftTitle := fmt.Sprintf("  ACCOUNTS (%d) [%s to focus]", len(vault.Accounts), navKey)
	focusedEmail := ""
	if focusedIdx >= 0 && focusedIdx < len(vault.Accounts) {
		focusedEmail = vault.Accounts[focusedIdx].Email
	}
	rightTitle := fmt.Sprintf("  INSPECTOR: %s", focusedEmail)

	fmt.Fprintf(w, "%s%s%s%s%s%s%s%s%s\n",
		ColorBoldCyan, box.Vertical,
		ColorBold, PadRight(leftTitle, leftWidth),
		ColorBoldCyan, box.Vertical,
		ColorBold+PadRight(rightTitle, rightWidth)+ColorBoldCyan,
		box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, leftWidth), box.Cross, strings.Repeat(box.Horizontal, rightWidth), box.TeeRight, ColorReset)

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

	inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, rightWidth, focusedFetching, spinnerFrame, asciiMode)

	totalRows := len(vault.Accounts)
	if len(inspectorLines) > totalRows {
		totalRows = len(inspectorLines)
	}
	if totalRows < 8 {
		totalRows = 8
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
			if asciiMode {
				bullet = fmt.Sprintf("%s[ ]%s", ColorGray, ColorReset)
				if isActive {
					bullet = fmt.Sprintf("%s[*]%s", ColorBoldGreen, ColorReset)
				}
			}

			sourceLabel := "oauth"
			if acc.Source == "ide" {
				sourceLabel = "ide-sync"
			}
			sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)

			// Progress bar quota terpadu: [████████░░] 78.5% or [########--] 78.5%
			quotaStr := fmt.Sprintf("%s[░░░░░░░░░░] --.-%%%s", ColorDim, ColorReset)
			if asciiMode {
				quotaStr = fmt.Sprintf("%s[----------] --.-%%%s", ColorDim, ColorReset)
			}
			if quotas != nil && quotas[acc.Email] != nil {
				quotaStr = formatTUIProgressBar(quotas[acc.Email].LowestLimit, 10, true, asciiMode)
			}

			// Calculate space for email
			emailMax := leftWidth - 36
			if asciiMode {
				emailMax = leftWidth - 37
			}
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

			leftCell = fmt.Sprintf(" %s%s%s %s%d.%s %s %s %-10s %s",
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

		fmt.Fprintf(w, "%s%s%s%s%s%s%s%s\n",
			ColorBoldCyan, box.Vertical,
			PadRight(leftCell, leftWidth),
			ColorBoldCyan, box.Vertical,
			PadRight(rightCell, rightWidth),
			ColorBoldCyan+box.Vertical,
			ColorReset)
	}

	// Bottom Box
	fmt.Fprintf(w, "%s%s%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, leftWidth), box.TeeBottom, strings.Repeat(box.Horizontal, rightWidth), box.TeeRight, ColorReset)

	// Critical quota warning if active account has < 10%
	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		warnIcon := "⚠️"
		if asciiMode {
			warnIcon = "[!]"
		}
		critMsg := fmt.Sprintf(" %s CRITICAL: Active account quota is %.1f%%! Press [b] to switch to best available",
			warnIcon, quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBoldCyan+box.Vertical, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(" "+bannerMsg, innerBoxWidth), ColorBoldCyan+box.Vertical, ColorReset)
	}

	// Navigation Legend
	navLegend := " [↑/↓] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [s] Sync  [a] Add  [w] Watcher  [q] Quit "
	if asciiMode {
		navLegend = " [Up/Dn] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [s] Sync  [a] Add  [w] Watcher  [q] Quit "
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s\n",
		ColorBoldCyan, box.Vertical,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBoldCyan+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
}

// renderStackedView renders single-column stacked view when terminal width < 80
func renderStackedView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, isASCII ...bool) {
	asciiMode := false
	if len(isASCII) > 0 {
		asciiMode = isASCII[0]
	} else if ForceASCII || !IsUnicodeSupported() {
		asciiMode = true
	}
	box := GetBoxChars(asciiMode)

	innerBoxWidth := termWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TopLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TopRight, ColorReset)
	headerTitle := " ✦ AGY-SWITCH v2.0 · MULTI-ACCOUNT ✦ "
	if asciiMode {
		headerTitle = " * AGY-SWITCH v2.0 - MULTI-ACCOUNT * "
	}
	titleW := VisibleWidth(headerTitle)
	leftPad := (innerBoxWidth - titleW) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	rightPad := innerBoxWidth - leftPad - titleW
	if rightPad < 0 {
		rightPad = 0
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s%s%s%s\n",
		ColorBoldCyan, box.Vertical,
		strings.Repeat(" ", leftPad),
		ColorBoldGreen, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBoldCyan, box.Vertical)

	infoSep := "  •  "
	if asciiMode {
		infoSep = "  -  "
	}
	infoLine := fmt.Sprintf(" ACTIVE: %s%s%s", activeDisp, infoSep, daemonTag)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(infoLine, innerBoxWidth), box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts in vault. Press 's' to sync or 'a' to add.)"
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(emptyMsg, innerBoxWidth), box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
		return
	}

	// Section 1: Accounts List
	navKey := "↑/↓"
	if asciiMode {
		navKey = "Up/Dn"
	}
	accountsTitle := fmt.Sprintf("  ACCOUNTS (%d) [%s to focus, ENTER to switch]", len(vault.Accounts), navKey)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, ColorBold+PadRight(accountsTitle, innerBoxWidth), box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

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
		if asciiMode {
			bullet = fmt.Sprintf("%s[ ]%s", ColorGray, ColorReset)
			if isActive {
				bullet = fmt.Sprintf("%s[*]%s", ColorBoldGreen, ColorReset)
			}
		}

		sourceLabel := "oauth"
		if acc.Source == "ide" {
			sourceLabel = "ide-sync"
		}
		sourceTag := fmt.Sprintf("%s[%s]%s", ColorDim, sourceLabel, ColorReset)

		quotaStr := fmt.Sprintf("%s[░░░░░░░░] --.-%%%s", ColorDim, ColorReset)
		if asciiMode {
			quotaStr = fmt.Sprintf("%s[--------] --.-%%%s", ColorDim, ColorReset)
		}
		if quotas != nil && quotas[acc.Email] != nil {
			quotaStr = formatTUIProgressBar(quotas[acc.Email].LowestLimit, 8, true, asciiMode)
		}

		emailMax := innerBoxWidth - 34
		if asciiMode {
			emailMax = innerBoxWidth - 35
		}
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

		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(row, innerBoxWidth), box.Vertical, ColorReset)
	}

	// Section 2: Inspector Pane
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

	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)
	inspectorTitle := fmt.Sprintf("  INSPECTOR: %s", focusedEmail)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, ColorBold+PadRight(inspectorTitle, innerBoxWidth), box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, innerBoxWidth, focusedFetching, spinnerFrame, asciiMode)
	for _, l := range inspectorLines {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(l, innerBoxWidth), box.Vertical, ColorReset)
	}

	// Footer & Legend
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		warnIcon := "⚠️"
		if asciiMode {
			warnIcon = "[!]"
		}
		critMsg := fmt.Sprintf(" %s CRITICAL: Quota %.1f%%! Press [b] for best", warnIcon, quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, ColorBoldRed, PadRight(critMsg, innerBoxWidth), box.Vertical, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.Vertical, PadRight(" "+bannerMsg, innerBoxWidth), ColorBoldCyan+box.Vertical, ColorReset)
	}

	navLegend := " [↑/↓] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [q] Quit "
	if asciiMode {
		navLegend = " [Up/Dn] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [q] Quit "
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s\n",
		ColorBoldCyan, box.Vertical,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBoldCyan+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBoldCyan, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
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
	asciiMode := false
	boolCount := 0
	for _, arg := range fetchingAndFrame {
		switch v := arg.(type) {
		case bool:
			if boolCount == 0 {
				fetching = v
			} else {
				asciiMode = v
			}
			boolCount++
		case int:
			spinnerFrame = v
		}
	}
	if ForceASCII {
		asciiMode = true
	}

	// Line 1: Source & Token Health
	sourceTag := fmt.Sprintf("[%s]", acc.Source)
	status, remaining := CheckAccountTokenHealth(acc)
	tokenBadge := FormatTokenHealthBadge(status, remaining)
	if asciiMode {
		tokenBadge = strings.ReplaceAll(tokenBadge, "🟢", "[*]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "🟡", "[!]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "🔴", "[x]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "⚪", "[ ]")
	}
	lines = append(lines, fmt.Sprintf("  Source: %s%-10s%s  %s", ColorDim, sourceTag, ColorReset, tokenBadge))

	// Line 2: Separator
	lines = append(lines, "")

	if quota == nil {
		hourglass := "⏳"
		if asciiMode {
			hourglass = "[~]"
		}
		if fetching {
			spinRune := GetSpinnerRune(spinnerFrame)
			lines = append(lines, fmt.Sprintf("  %s%s Fetching live quota from network... %c%s", ColorCyan, hourglass, spinRune, ColorReset))
		} else {
			lines = append(lines, fmt.Sprintf("  %s%s Quota details not cached yet.%s", ColorDim, hourglass, ColorReset))
			lines = append(lines, fmt.Sprintf("  %sPress 'r' to fetch live quotas for all accounts.%s", ColorCyan, ColorReset))
		}
		return lines
	}

	// Line 3: Gemini 5-Hour Limit + Progress bar + Reset countdown
	g5hDetail := getModelQuotaDetail(quota, "gemini", "5h")
	g5hBar := buildMiniBar(g5hDetail.Percentage, asciiMode)
	g5hCountdown := formatResetCountdown(g5hDetail)
	lines = append(lines, fmt.Sprintf("  Gemini 5-Hour:   %s %5.1f%% %s", g5hBar, g5hDetail.Percentage, g5hCountdown))

	// Line 4: Gemini Weekly Limit + Progress bar + Reset countdown
	gWkDetail := getModelQuotaDetail(quota, "gemini", "weekly")
	gWkBar := buildMiniBar(gWkDetail.Percentage, asciiMode)
	gWkCountdown := formatResetCountdown(gWkDetail)
	lines = append(lines, fmt.Sprintf("  Gemini Weekly:   %s %5.1f%% %s", gWkBar, gWkDetail.Percentage, gWkCountdown))

	// Line 5: Claude & GPT 5-Hour Limit + Progress bar + Reset countdown
	c5hDetail := getModelQuotaDetail(quota, "claude_gpt", "5h")
	c5hBar := buildMiniBar(c5hDetail.Percentage, asciiMode)
	c5hCountdown := formatResetCountdown(c5hDetail)
	lines = append(lines, fmt.Sprintf("  Claude & GPT 5h: %s %5.1f%% %s", c5hBar, c5hDetail.Percentage, c5hCountdown))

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
	lines = append(lines, fmt.Sprintf("  Availability:    %s  %s%s%s", scoreBadge, ColorDim, statusNote, ColorReset))

	return lines
}

// buildMiniBar renders compact 8-block colored progress bar
func buildMiniBar(fraction float64, isASCII ...bool) string {
	totalBars := 8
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

	ascii := false
	if len(isASCII) > 0 {
		ascii = isASCII[0]
	} else if ForceASCII || !IsUnicodeSupported() {
		ascii = true
	}

	if ascii {
		fillChar := "#"
		if fraction < 50.0 {
			fillChar = "="
		}
		emptyChar := "-"
		return fmt.Sprintf("%s[%s%s]%s",
			color,
			strings.Repeat(fillChar, filled),
			strings.Repeat(emptyChar, totalBars-filled),
			ColorReset)
	}

	return fmt.Sprintf("%s[%s%s]%s",
		color,
		strings.Repeat("█", filled),
		strings.Repeat("░", totalBars-filled),
		ColorReset)
}