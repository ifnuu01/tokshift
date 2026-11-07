package main

import (
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strings"
	"sync"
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
	// main() already switched to UTF-8 via enableANSI and restores the original code page on exit
	_ = useUTF8ConsoleOutput()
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

// escSequenceWait is how long to wait for the rest of an escape sequence after ESC
const escSequenceWait = 30 * time.Millisecond

// ReadKeypress blocks until a single keystroke is detected on Windows console
func ReadKeypress() (KeyAction, int) {
	r1, _, _ := procGetch.Call()
	char := int(r1)

	getNext := func() int {
		r, _, _ := procGetch.Call()
		return int(r)
	}

	// Bytes of an escape sequence can arrive a few ms apart; wait briefly instead of
	// assuming a lone ESC, otherwise "\x1b[B" (Down) is misread as ESC + 'B' ([b] Best switch)
	hasMore := func() bool {
		deadline := time.Now().Add(escSequenceWait)
		for {
			if r, _, _ := procKbhit.Call(); r != 0 {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(2 * time.Millisecond)
		}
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

	// Escape or ANSI escape sequences (e.g. \x1b[A, \x1b[B, \x1b[3~)
	if char == 27 { // 0x1B ESC
		if hasMore == nil || getNext == nil || !hasMore() {
			return ActionQuit, 0 // lone ESC key
		}
		seq1 := getNext()
		if seq1 != '[' && seq1 != 'O' {
			return ActionNone, 0 // Alt+key: never treat the trailing key as a hotkey
		}
		// Consume the whole CSI/SS3 sequence up to its final byte (0x40-0x7E) so parameter
		// bytes like the '3' in "\x1b[3~" (Delete) can't leak out as a number-key switch
		for i := 0; i < 16 && hasMore(); i++ {
			b := getNext()
			if b >= 0x40 && b <= 0x7E {
				switch b {
				case 'A': // Up arrow
					return ActionUp, 0
				case 'B': // Down arrow
					return ActionDown, 0
				}
				return ActionNone, 0
			}
		}
		return ActionNone, 0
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

	for i := 0; i < len(s); i++ {
		if s[i] == '\033' {
			// Copy the whole escape sequence verbatim (zero width): ESC '[' params... final byte (0x40-0x7E).
			// The '[' introducer must not be mistaken for the final byte, otherwise params count as visible.
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && (s[j] < 0x40 || s[j] > 0x7E) {
					j++
				}
			}
			if j < len(s) {
				j++
			}
			b.WriteString(s[i:j])
			i = j - 1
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
		if targetModel == "argon" && strings.Contains(gName, "argon") {
			matchesModel = true
		} else if targetModel == "gemini" && strings.Contains(gName, "gemini") && !strings.Contains(gName, "argon") {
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
	if targetModel == "argon" && targetWindow == "weekly" {
		found := quota.ArgonWeek > 0 || quota.HasArgon()
		return ModelQuotaDetail{Percentage: quota.ArgonWeek, Found: found}
	}
	if (targetModel == "claude" || targetModel == "claude_gpt") && targetWindow == "5h" {
		return ModelQuotaDetail{Percentage: quota.Claude5h, Found: true}
	}
	if (targetModel == "claude" || targetModel == "claude_gpt") && targetWindow == "weekly" {
		return ModelQuotaDetail{Percentage: quota.ClaudeWeek, Found: true}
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
	if os.Getenv("WT_SESSION") != "" || os.Getenv("ConEmuPID") != "" || os.Getenv("TERM_PROGRAM") != "" {
		return true
	}
	// xterm-style terminals (Git Bash/mintty, Orca and IDE panes) set TERM and render UTF-8
	if term := os.Getenv("TERM"); term != "" && term != "dumb" {
		return true
	}
	// The classic console host draws box characters correctly once its output code page is UTF-8,
	// which EnableVirtualTerminal/enableANSI switch on; only legacy code pages produce mojibake
	return consoleOutputCPFunc() == utf8CodePage
}

const utf8CodePage = 65001

var (
	procGetConsoleOutputCP = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")

	// consoleOutputCPFunc is swappable for tests
	consoleOutputCPFunc = func() uint32 {
		r1, _, _ := procGetConsoleOutputCP.Call()
		return uint32(r1)
	}
)

// useUTF8ConsoleOutput switches the console output code page to UTF-8 so box drawing,
// block and bullet characters render instead of mojibake on legacy code pages (437/850).
// The code page belongs to the shared console, so callers must run the returned restore on exit.
func useUTF8ConsoleOutput() (restore func()) {
	orig := consoleOutputCPFunc()
	if orig == 0 || orig == utf8CodePage {
		return func() {} // no console attached, or already UTF-8
	}
	if r1, _, _ := procSetConsoleOutputCP.Call(uintptr(utf8CodePage)); r1 == 0 {
		return func() {}
	}
	return func() { procSetConsoleOutputCP.Call(uintptr(orig)) }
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

	filledStr := color + strings.Repeat(fillChar, filledLen) + ColorReset
	emptyStr := ColorDim + strings.Repeat(emptyChar, emptyLen) + ColorReset
	pctStr := color + fmt.Sprintf("%5.1f%%", pct) + ColorReset

	return fmt.Sprintf("%s[%s%s%s%s]%s %s", ColorDim, ColorReset, filledStr, emptyStr, ColorDim, ColorReset, pctStr)
}

// agySessionCache throttles the tasklist lookup, which is far too slow to run on every frame
var agySessionCache struct {
	sync.Mutex
	count     int
	checkedAt time.Time
}

func cachedAgySessionCount() int {
	agySessionCache.Lock()
	defer agySessionCache.Unlock()
	if time.Since(agySessionCache.checkedAt) >= 5*time.Second {
		agySessionCache.count = len(getRunningAGYProcesses())
		agySessionCache.checkedAt = time.Now()
	}
	return agySessionCache.count
}

// TUIRenderOptions provides extra rendering options such as async fetching spinner state, charset and terminal dimensions
type TUIRenderOptions struct {
	Fetching     map[string]bool
	SpinnerFrame int
	ASCII        bool
	UseUnicode   bool
	TermHeight   int
}

// RenderTUIDashboard renders responsive dashboard directly to stdout
func RenderTUIDashboard(vault *Vault, activeEmail string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, opts ...TUIRenderOptions) {
	termWidth := GetTerminalWidth()
	var opt TUIRenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.TermHeight <= 0 {
		opt.TermHeight = GetTerminalHeight()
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
	asciiMode := false
	termHeight := 0

	if len(opts) > 0 {
		fetching = opts[0].Fetching
		spinnerFrame = opts[0].SpinnerFrame
		termHeight = opts[0].TermHeight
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

	// Status flags: number of running agy CLI sessions (these keep their old token until restarted)
	daemonTag := fmt.Sprintf("%s[agy: idle]%s", ColorGray, ColorReset)
	if n := cachedAgySessionCount(); n > 0 {
		daemonTag = fmt.Sprintf("%s[agy: %d running]%s", ColorGreen, n, ColorReset)
	}

	activeDisp := activeEmail
	if activeDisp == "" {
		activeDisp = "None"
	}

	if termHeight <= 0 {
		termHeight = GetTerminalHeight()
	}

	// 3-Tier Responsive Breakpoints:
	// 1) < 60 col: Ultra-compact mode (no inspector pane, single column list only)
	// 2) 60-79 col: Stacked mode (accounts list above inspector)
	// 3) >= 80 col: Split mode (side-by-side layout)
	if termWidth < 60 {
		renderUltraCompactView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight, asciiMode)
	} else if termWidth < 80 {
		renderStackedView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight, asciiMode)
	} else {
		renderSplitView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight, asciiMode)
	}
}

// renderSplitView renders side-by-side Accounts List and Inspector panes (termWidth >= 80)
func renderSplitView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int, asciiMode bool) {
	// If vertical height is severely limited (< 15 rows), hide inspector completely and show accounts list only
	if termHeight < 15 {
		renderStackedView(w, vault, activeDisp, daemonTag, focusedIdx, quotas, bannerMsg, termWidth, fetching, spinnerFrame, termHeight, asciiMode)
		return
	}
	box := GetBoxChars(asciiMode)

	boxWidth := termWidth
	innerBoxWidth := boxWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TopLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TopRight, ColorReset)
	headerTitle := " AGY-SWITCH v2.0 · MULTI-ACCOUNT CONTROLLER "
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
		ColorBorder+box.Vertical, ColorReset,
		strings.Repeat(" ", leftPad),
		ColorAccent, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBorder, box.Vertical)

	infoSep := "  •  "
	if asciiMode {
		infoSep = "  -  "
	}
	infoLine := fmt.Sprintf(" ACTIVE: %s%s%s%s%s", ColorBoldGreen, activeDisp, ColorReset, infoSep, daemonTag)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(infoLine, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts found in vault. Press 's' to sync from IDE or 'a' to add.)"
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(emptyMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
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
		ColorBorder+box.Vertical, ColorReset,
		ColorTitle, PadRight(leftTitle, leftWidth),
		ColorBorder+box.Vertical, ColorReset,
		ColorTitle+PadRight(rightTitle, rightWidth)+ColorReset,
		ColorBorder+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, leftWidth), box.Cross, strings.Repeat(box.Horizontal, rightWidth), box.TeeRight, ColorReset)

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
	inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, rightWidth, focusedFetching, spinnerFrame, asciiMode, compactInspector)

	totalRows := len(vault.Accounts)
	if len(inspectorLines) > totalRows {
		totalRows = len(inspectorLines)
	}
	minRows := 8
	if compactInspector {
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

			bullet := fmt.Sprintf("%s○%s", ColorGray, ColorReset)
			if isActive {
				bullet = fmt.Sprintf("%s●%s", ColorBoldGreen, ColorReset)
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

			// Adaptive quota bar: 8 blocks in wide split mode ([████████] 78.5% or [########] 78.5%)
			quotaStr := fmt.Sprintf("%s[░░░░░░░░]  --.-%%%s", ColorDim, ColorReset)
			if asciiMode {
				quotaStr = fmt.Sprintf("%s[--------]  --.-%%%s", ColorDim, ColorReset)
			}
			if quotas != nil && quotas[acc.Email] != nil {
				dispPct := quotas[acc.Email].CalculateWeightedPercentage()
				quotaStr = formatTUIProgressBar(dispPct, 8, true, asciiMode)
			}

			// Email gets whatever the rest of the row leaves: prefix + " " + sourceTag + " " + quotaStr
			fixedWidth := VisibleWidth(fmt.Sprintf(" %s %d. %s ", pointer, r+1, bullet)) + 1 + VisibleWidth(sourceTag) + 1 + VisibleWidth(quotaStr)
			emailMax := leftWidth - fixedWidth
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

		fmt.Fprintf(w, "%s%s%s%s%s%s%s%s\n",
			ColorBorder+box.Vertical, ColorReset,
			PadRight(leftCell, leftWidth),
			ColorBorder+box.Vertical, ColorReset,
			PadRight(rightCell, rightWidth),
			ColorBorder+box.Vertical,
			ColorReset)
	}

	// Bottom Box
	fmt.Fprintf(w, "%s%s%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, leftWidth), box.TeeBottom, strings.Repeat(box.Horizontal, rightWidth), box.TeeRight, ColorReset)

	// Critical quota warning if active account has < 10%
	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		warnIcon := "▲"
		if asciiMode {
			warnIcon = "[!]"
		}
		critMsg := fmt.Sprintf(" %s CRITICAL: Active account quota is %.1f%%! Press [b] to switch to best available",
			warnIcon, quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(" "+bannerMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	// Navigation Legend
	navKey = "↑/↓"
	if asciiMode {
		navKey = "Up/Dn"
	}
	navLegend := fmt.Sprintf(" [%s] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [s] Sync  [d] Delete  [a] Add  [w] Watcher  [q] Quit ", navKey)
	if innerBoxWidth < 105 {
		navLegend = fmt.Sprintf(" [%s] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [d] Delete  [q] Quit ", navKey)
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s\n",
		ColorBorder+box.Vertical, ColorReset,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBorder+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
}

// renderStackedView renders single-column stacked view when terminal width is 60-79 columns
func renderStackedView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int, asciiMode bool) {
	box := GetBoxChars(asciiMode)

	innerBoxWidth := termWidth - 2

	// Header Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TopLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TopRight, ColorReset)
	headerTitle := " AGY-SWITCH v2.0 · MULTI-ACCOUNT "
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
		ColorBorder+box.Vertical, ColorReset,
		strings.Repeat(" ", leftPad),
		ColorAccent, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBorder, box.Vertical)

	infoSep := "  •  "
	if asciiMode {
		infoSep = "  -  "
	}
	infoLine := fmt.Sprintf(" ACTIVE: %s%s%s%s%s", ColorBoldGreen, activeDisp, ColorReset, infoSep, daemonTag)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(infoLine, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts in vault. Press 's' to sync or 'a' to add.)"
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(emptyMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
		return
	}

	// Section 1: Accounts List
	navKey := "↑/↓"
	if asciiMode {
		navKey = "Up/Dn"
	}
	accountsTitle := fmt.Sprintf("  ACCOUNTS (%d) [%s to focus, ENTER to switch]", len(vault.Accounts), navKey)
	if innerBoxWidth < 68 {
		accountsTitle = fmt.Sprintf("  ACCOUNTS (%d) [%s focus, ENTER switch]", len(vault.Accounts), navKey)
	}
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorTitle+PadRight(accountsTitle, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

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

		bullet := fmt.Sprintf("%s○%s", ColorGray, ColorReset)
		if isActive {
			bullet = fmt.Sprintf("%s●%s", ColorBoldGreen, ColorReset)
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

		// Adaptive quota bar: 4 blocks in narrow stacked mode
		quotaStr := fmt.Sprintf("%s[░░░░]  --.-%%%s", ColorDim, ColorReset)
		if asciiMode {
			quotaStr = fmt.Sprintf("%s[----]  --.-%%%s", ColorDim, ColorReset)
		}
		if quotas != nil && quotas[acc.Email] != nil {
			dispPct := quotas[acc.Email].CalculateWeightedPercentage()
			quotaStr = formatTUIProgressBar(dispPct, 4, true, asciiMode)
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

		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(row, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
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

		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)
		inspectorTitle := fmt.Sprintf("  INSPECTOR: %s", focusedEmail)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorTitle+PadRight(inspectorTitle, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

		compactInspector := termHeight < 20
		inspectorLines := buildInspectorLines(focusedAcc, focusedQuota, innerBoxWidth, focusedFetching, spinnerFrame, asciiMode, compactInspector)
		for _, l := range inspectorLines {
			fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(l, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
		}
	}

	// Footer & Legend
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		warnIcon := "▲"
		if asciiMode {
			warnIcon = "[!]"
		}
		critMsg := fmt.Sprintf(" %s CRITICAL: Quota %.1f%%! Press [b] for best", warnIcon, quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(" "+bannerMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	navLegend := fmt.Sprintf(" [%s] Move  [ENTER] Switch  [b] Best  [d] Delete  [q] Quit ", navKey)
	if innerBoxWidth >= 70 {
		navLegend = fmt.Sprintf(" [%s] Focus  [ENTER/1-9] Switch  [b] Best  [r] Refresh  [d] Delete  [q] Quit ", navKey)
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s\n",
		ColorBorder+box.Vertical, ColorReset,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBorder+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
}

// renderUltraCompactView renders minimal single-column view when terminal width < 60
// No inspector pane, aggressive email truncation, adaptive quota bar (4 blocks)
func renderUltraCompactView(w io.Writer, vault *Vault, activeDisp, daemonTag string, focusedIdx int, quotas map[string]*AccountQuota, bannerMsg string, termWidth int, fetching map[string]bool, spinnerFrame int, termHeight int, asciiMode bool) {
	box := GetBoxChars(asciiMode)

	innerBoxWidth := termWidth - 2
	if innerBoxWidth < 38 {
		innerBoxWidth = 38
	}

	// Header Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TopLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TopRight, ColorReset)
	headerTitle := " AGY-SWITCH v2.0 "
	if innerBoxWidth < 45 {
		headerTitle = " AGY-SWITCH "
	}
	if asciiMode {
		headerTitle = " * AGY-SWITCH v2.0 * "
		if innerBoxWidth < 45 {
			headerTitle = " * AGY-SWITCH * "
		}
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
		ColorBorder+box.Vertical, ColorReset,
		strings.Repeat(" ", leftPad),
		ColorAccent, headerTitle, ColorReset,
		strings.Repeat(" ", rightPad),
		ColorBorder, box.Vertical)

	// Info Line
	infoSep := " • "
	if asciiMode {
		infoSep = " - "
	}
	infoLine := fmt.Sprintf(" ACT: %s%s%s%s%s", ColorBoldGreen, activeDisp, ColorReset, infoSep, daemonTag)
	if innerBoxWidth < 45 {
		infoLine = fmt.Sprintf(" %s%s%s%s%s", ColorBoldGreen, activeDisp, ColorReset, infoSep, daemonTag)
	}
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(infoLine, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	if vault == nil || len(vault.Accounts) == 0 {
		emptyMsg := " (No accounts. Press 's' or 'a')"
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(emptyMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
		return
	}

	// Section 1: Accounts List (No inspector pane in ultra-compact mode)
	accountsTitle := fmt.Sprintf("  ACCOUNTS (%d)", len(vault.Accounts))
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorTitle+PadRight(accountsTitle, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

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

		bullet := fmt.Sprintf("%s○%s", ColorGray, ColorReset)
		if isActive {
			bullet = fmt.Sprintf("%s●%s", ColorBoldGreen, ColorReset)
		}
		if asciiMode {
			bullet = fmt.Sprintf("%s[ ]%s", ColorGray, ColorReset)
			if isActive {
				bullet = fmt.Sprintf("%s[*]%s", ColorBoldGreen, ColorReset)
			}
		}

		// Adaptive quota bar: 4 blocks in ultra-compact mode
		quotaStr := fmt.Sprintf("%s[░░░░]  --.-%%%s", ColorDim, ColorReset)
		if asciiMode {
			quotaStr = fmt.Sprintf("%s[----]  --.-%%%s", ColorDim, ColorReset)
		}
		if quotas != nil && quotas[acc.Email] != nil {
			dispPct := quotas[acc.Email].CalculateWeightedPercentage()
			quotaStr = formatTUIProgressBar(dispPct, 4, true, asciiMode)
		}

		fixedWidth := 23
		if showSource {
			fixedWidth = 32
		}
		if asciiMode {
			fixedWidth++ // "[ ]" bullet is one column wider than the emoji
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

		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(row, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	// Bottom Box
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.TeeLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.TeeRight, ColorReset)

	// Critical quota warning
	if quotas != nil && quotas[activeDisp] != nil && IsQuotaCritical(quotas[activeDisp], DefaultCriticalQuotaThreshold) {
		warnIcon := "▲"
		if asciiMode {
			warnIcon = "[!]"
		}
		critMsg := fmt.Sprintf(" %s Quota %.1f%%! Press [b]", warnIcon, quotas[activeDisp].LowestLimit)
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, ColorBoldRed, PadRight(critMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	if bannerMsg != "" {
		fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder+box.Vertical, ColorReset, PadRight(" "+bannerMsg, innerBoxWidth), ColorBorder+box.Vertical, ColorReset)
	}

	// Abbreviated Legend for narrow width
	navKey := "↑/↓"
	enterKey := "↵"
	if asciiMode {
		navKey = "Up/Dn"
		enterKey = "Enter"
	}
	navLegend := fmt.Sprintf(" [%s] Sel  [%s] Switch  [b] Best  [q] Quit ", navKey, enterKey)
	if innerBoxWidth < 44 {
		navLegend = fmt.Sprintf(" [%s] Sel  [%s] Switch  [q] Quit ", navKey, enterKey)
	}
	fmt.Fprintf(w, "%s%s%s%s%s%s\n",
		ColorBorder+box.Vertical, ColorReset,
		ColorDim, PadRight(navLegend, innerBoxWidth), ColorBorder+box.Vertical,
		ColorReset)
	fmt.Fprintf(w, "%s%s%s%s%s\n", ColorBorder, box.BottomLeft, strings.Repeat(box.Horizontal, innerBoxWidth), box.BottomRight, ColorReset)
}

// buildInspectorLines generates detailed status, limits, and countdown lines for focused account.
// compact mode (terminal height < 20) shows only the top 3 quota lines.
func buildInspectorLines(acc *Account, quota *AccountQuota, width int, fetching bool, spinnerFrame int, asciiMode bool, compact bool) []string {
	var lines []string
	if acc == nil {
		lines = append(lines, "  (No account selected)")
		return lines
	}

	barWidth := 8
	if width < 35 {
		barWidth = 4
	}

	hourglass := "…"
	if asciiMode {
		hourglass = "[~]"
	}

	if compact {
		if quota == nil {
			if fetching {
				spinRune := GetSpinnerRune(spinnerFrame)
				lines = append(lines, fmt.Sprintf("  %s%s Fetching quota... %c%s", ColorCyan, hourglass, spinRune, ColorReset))
			} else {
				lines = append(lines, fmt.Sprintf("  %s%s Quota not cached. Press 'r'%s", ColorDim, hourglass, ColorReset))
			}
			return lines
		}

		g5hDetail := getModelQuotaDetail(quota, "gemini", "5h")
		g5hBar := buildMiniBar(g5hDetail.Percentage, barWidth, asciiMode)
		gWkDetail := getModelQuotaDetail(quota, "gemini", "weekly")
		gWkBar := buildMiniBar(gWkDetail.Percentage, barWidth, asciiMode)
		argonDetail := getModelQuotaDetail(quota, "argon", "weekly")
		c5hDetail := getModelQuotaDetail(quota, "claude_gpt", "5h")
		c5hBar := buildMiniBar(c5hDetail.Percentage, barWidth, asciiMode)

		if width < 35 {
			lines = append(lines, fmt.Sprintf("  Gem 5h:    %s %5.1f%%", g5hBar, g5hDetail.Percentage))
			lines = append(lines, fmt.Sprintf("  Gem Wk:    %s %5.1f%%", gWkBar, gWkDetail.Percentage))
			if argonDetail.Found || quota.HasArgon() {
				argonBar := buildMiniBar(argonDetail.Percentage, barWidth, asciiMode)
				lines = append(lines, fmt.Sprintf("  Argon Wk:  %s %5.1f%%", argonBar, argonDetail.Percentage))
			}
			lines = append(lines, fmt.Sprintf("  Claude 5h: %s %5.1f%%", c5hBar, c5hDetail.Percentage))
		} else {
			lines = append(lines, fmt.Sprintf("  Gemini 5-Hour:   %s %5.1f%% %s", g5hBar, g5hDetail.Percentage, formatResetCountdown(g5hDetail)))
			lines = append(lines, fmt.Sprintf("  Gemini Weekly:   %s %5.1f%% %s", gWkBar, gWkDetail.Percentage, formatResetCountdown(gWkDetail)))
			if argonDetail.Found || quota.HasArgon() {
				argonBar := buildMiniBar(argonDetail.Percentage, barWidth, asciiMode)
				lines = append(lines, fmt.Sprintf("  Gemini 4 Argon:  %s %5.1f%% %s", argonBar, argonDetail.Percentage, formatResetCountdown(argonDetail)))
			}
			lines = append(lines, fmt.Sprintf("  Claude & GPT 5h: %s %5.1f%% %s", c5hBar, c5hDetail.Percentage, formatResetCountdown(c5hDetail)))
		}
		return lines
	}

	// Full inspector mode:
	// Line 1: Source & Token Health
	// Same label as the accounts list: IDE-synced vs OAuth-added
	sourceLabel := "oauth"
	if acc.Source == "ide" {
		sourceLabel = "ide-sync"
	}
	sourceTag := fmt.Sprintf("[%s]", sourceLabel)
	status, remaining := CheckAccountTokenHealth(acc)
	tokenBadge := FormatTokenHealthBadge(status, remaining)
	if asciiMode {
		tokenBadge = strings.ReplaceAll(tokenBadge, "🟢", "[*]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "🟡", "[!]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "🔴", "[x]")
		tokenBadge = strings.ReplaceAll(tokenBadge, "⚪", "[ ]")
	} else {
		// Emoji widths vary between terminals and shift the right border; use single-width dots
		tokenBadge = strings.NewReplacer("🟢", "●", "🟡", "●", "🔴", "●", "⚪", "○").Replace(tokenBadge)
	}
	lines = append(lines, fmt.Sprintf("  Source: %s%-10s%s  %s", ColorDim, sourceTag, ColorReset, tokenBadge))

	// Line 2: Separator
	lines = append(lines, "")

	if quota == nil {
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
	g5hBar := buildMiniBar(g5hDetail.Percentage, barWidth, asciiMode)
	g5hCountdown := formatResetCountdown(g5hDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Gem 5h:    %s %5.1f%%", g5hBar, g5hDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Gemini 5-Hour:   %s %5.1f%% %s", g5hBar, g5hDetail.Percentage, g5hCountdown))
	}

	// Line 4: Gemini Weekly Limit + Progress bar + Reset countdown
	gWkDetail := getModelQuotaDetail(quota, "gemini", "weekly")
	gWkBar := buildMiniBar(gWkDetail.Percentage, barWidth, asciiMode)
	gWkCountdown := formatResetCountdown(gWkDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Gem Wk:    %s %5.1f%%", gWkBar, gWkDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Gemini Weekly:   %s %5.1f%% %s", gWkBar, gWkDetail.Percentage, gWkCountdown))
	}

	// Line 5: Gemini 4 Argon Weekly Limit (if available on plan)
	argonDetail := getModelQuotaDetail(quota, "argon", "weekly")
	if argonDetail.Found || quota.HasArgon() {
		argonBar := buildMiniBar(argonDetail.Percentage, barWidth, asciiMode)
		argonCountdown := formatResetCountdown(argonDetail)
		if width < 35 {
			lines = append(lines, fmt.Sprintf("  Argon Wk:  %s %5.1f%%", argonBar, argonDetail.Percentage))
		} else {
			lines = append(lines, fmt.Sprintf("  Gemini 4 Argon:  %s %5.1f%% %s", argonBar, argonDetail.Percentage, argonCountdown))
		}
	}

	// Line 6: Claude & GPT 5-Hour Limit + Progress bar + Reset countdown
	c5hDetail := getModelQuotaDetail(quota, "claude_gpt", "5h")
	c5hBar := buildMiniBar(c5hDetail.Percentage, barWidth, asciiMode)
	c5hCountdown := formatResetCountdown(c5hDetail)
	if width < 35 {
		lines = append(lines, fmt.Sprintf("  Claude 5h: %s %5.1f%%", c5hBar, c5hDetail.Percentage))
	} else {
		lines = append(lines, fmt.Sprintf("  Claude & GPT 5h: %s %5.1f%% %s", c5hBar, c5hDetail.Percentage, c5hCountdown))
	}

	// Line 7: Claude & GPT Weekly Limit
	cWkDetail := getModelQuotaDetail(quota, "claude_gpt", "weekly")
	if cWkDetail.Found {
		cWkBar := buildMiniBar(cWkDetail.Percentage, barWidth, asciiMode)
		cWkCountdown := formatResetCountdown(cWkDetail)
		if width < 35 {
			lines = append(lines, fmt.Sprintf("  Claude Wk: %s %5.1f%%", cWkBar, cWkDetail.Percentage))
		} else {
			lines = append(lines, fmt.Sprintf("  Claude Weekly:   %s %5.1f%% %s", cWkBar, cWkDetail.Percentage, cWkCountdown))
		}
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

// buildMiniBar renders compact colored progress bar with numBars blocks (8 when numBars <= 0)
func buildMiniBar(fraction float64, numBars int, ascii bool) string {
	totalBars := 8
	if numBars > 0 {
		totalBars = numBars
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

	if ascii {
		fillChar := "#"
		if fraction < 50.0 {
			fillChar = "="
		}
		emptyChar := "-"
		filledStr := color + strings.Repeat(fillChar, filled) + ColorReset
		emptyStr := ColorDim + strings.Repeat(emptyChar, totalBars-filled) + ColorReset
		return fmt.Sprintf("%s[%s%s%s%s]%s", ColorDim, ColorReset, filledStr, emptyStr, ColorDim, ColorReset)
	}

	filledStr := color + strings.Repeat("█", filled) + ColorReset
	emptyStr := ColorDim + strings.Repeat("░", totalBars-filled) + ColorReset
	return fmt.Sprintf("%s[%s%s%s%s]%s", ColorDim, ColorReset, filledStr, emptyStr, ColorDim, ColorReset)
}
