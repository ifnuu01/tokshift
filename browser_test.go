package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestFindChromePath(t *testing.T) {
	path := findChromePath()
	if path != "" {
		if !isValidExecutable(path) {
			t.Errorf("findChromePath returned non-executable path: %q", path)
		}
		if !strings.Contains(strings.ToLower(path), "chrome.exe") {
			t.Errorf("expected path containing chrome.exe, got: %q", path)
		}
	} else {
		t.Log("Chrome is not installed on this machine (findChromePath returned empty)")
	}
}

func TestFindEdgePath(t *testing.T) {
	path := findEdgePath()
	if path != "" {
		if !isValidExecutable(path) {
			t.Errorf("findEdgePath returned non-executable path: %q", path)
		}
		if !strings.Contains(strings.ToLower(path), "msedge.exe") {
			t.Errorf("expected path containing msedge.exe, got: %q", path)
		}
	} else {
		t.Log("Edge is not installed on this machine (findEdgePath returned empty)")
	}
}

func TestFindBrowserPath(t *testing.T) {
	chromeExpected := findChromePath()
	edgeExpected := findEdgePath()

	// Default should always return empty string
	if p := findBrowserPath("default"); p != "" {
		t.Errorf("expected findBrowserPath(\"default\") to be empty, got: %q", p)
	}

	// Chrome lookup
	if p := findBrowserPath("chrome"); p != chromeExpected {
		t.Errorf("findBrowserPath(\"chrome\") = %q; want %q", p, chromeExpected)
	}
	if p := findBrowserPath("google-chrome"); p != chromeExpected {
		t.Errorf("findBrowserPath(\"google-chrome\") = %q; want %q", p, chromeExpected)
	}

	// Edge lookup
	if p := findBrowserPath("edge"); p != edgeExpected {
		t.Errorf("findBrowserPath(\"edge\") = %q; want %q", p, edgeExpected)
	}
	if p := findBrowserPath("msedge"); p != edgeExpected {
		t.Errorf("findBrowserPath(\"msedge\") = %q; want %q", p, edgeExpected)
	}

	// Non-existent browser
	if p := findBrowserPath("non_existent_browser_404_test"); p != "" {
		t.Errorf("expected empty path for non-existent browser, got: %q", p)
	}
}

func TestFindBrowserPath_EnvVar(t *testing.T) {
	edgeExpected := findEdgePath()

	// AGY_BROWSER=edge
	t.Setenv("AGY_BROWSER", "edge")
	if p := findBrowserPath(""); p != edgeExpected {
		t.Errorf("findBrowserPath(\"\") with AGY_BROWSER=edge = %q; want %q", p, edgeExpected)
	}

	// AGY_BROWSER=default
	t.Setenv("AGY_BROWSER", "default")
	if p := findBrowserPath(""); p != "" {
		t.Errorf("findBrowserPath(\"\") with AGY_BROWSER=default = %q; want empty string", p)
	}

	// AGY_BROWSER with quotes
	t.Setenv("AGY_BROWSER", "\"edge\"")
	if p := findBrowserPath(""); p != edgeExpected {
		t.Errorf("findBrowserPath(\"\") with quoted AGY_BROWSER = %q; want %q", p, edgeExpected)
	}
}

func TestParseAddFlags(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantBrowser string
		wantToken   string
	}{
		{
			name:        "empty args",
			args:        []string{},
			wantBrowser: "",
			wantToken:   "",
		},
		{
			name:        "--browser chrome",
			args:        []string{"--browser", "chrome"},
			wantBrowser: "chrome",
			wantToken:   "",
		},
		{
			name:        "-b edge",
			args:        []string{"-b", "edge"},
			wantBrowser: "edge",
			wantToken:   "",
		},
		{
			name:        "--browser=default",
			args:        []string{"--browser=default"},
			wantBrowser: "default",
			wantToken:   "",
		},
		{
			name:        "--token test_token",
			args:        []string{"--token", "test_token"},
			wantBrowser: "",
			wantToken:   "test_token",
		},
		{
			name:        "--token=test_token_2",
			args:        []string{"--token=test_token_2"},
			wantBrowser: "",
			wantToken:   "test_token_2",
		},
		{
			name:        "both --browser and --token",
			args:        []string{"--browser", "edge", "--token", "abc123token"},
			wantBrowser: "edge",
			wantToken:   "abc123token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, tok := parseAddFlags(tt.args)
			if b != tt.wantBrowser {
				t.Errorf("parseAddFlags() browser = %v, want %v", b, tt.wantBrowser)
			}
			if tok != tt.wantToken {
				t.Errorf("parseAddFlags() token = %v, want %v", tok, tt.wantToken)
			}
		})
	}
}

func TestOpenBrowserForOAuth_Default(t *testing.T) {
	var capturedCmd string
	var capturedArgs []string

	oldExec := execCommand
	defer func() { execCommand = oldExec }()

	execCommand = func(name string, arg ...string) *exec.Cmd {
		capturedCmd = name
		capturedArgs = arg
		return exec.Command("cmd", "/c", "exit", "0")
	}

	testURL := "http://127.0.0.1:19876/callback?state=xyz"
	err := openBrowserForOAuth(testURL, "default")
	if err != nil {
		t.Fatalf("openBrowserForOAuth error: %v", err)
	}

	if capturedCmd != "rundll32" {
		t.Errorf("capturedCmd = %q; want \"rundll32\"", capturedCmd)
	}
	if len(capturedArgs) < 2 || capturedArgs[0] != "url.dll,FileProtocolHandler" || capturedArgs[1] != testURL {
		t.Errorf("capturedArgs = %v; want [\"url.dll,FileProtocolHandler\", %q]", capturedArgs, testURL)
	}
}

func TestOpenBrowserForOAuth_Chrome(t *testing.T) {
	chromePath := findChromePath()
	if chromePath == "" {
		t.Skip("Chrome not installed, skipping Chrome launch verification")
	}

	var capturedCmd string
	var capturedArgs []string

	oldExec := execCommand
	defer func() { execCommand = oldExec }()

	execCommand = func(name string, arg ...string) *exec.Cmd {
		capturedCmd = name
		capturedArgs = arg
		return exec.Command("cmd", "/c", "exit", "0")
	}

	testURL := "http://127.0.0.1:19876/callback?state=xyz"
	err := openBrowserForOAuth(testURL, "chrome")
	if err != nil {
		t.Fatalf("openBrowserForOAuth error: %v", err)
	}

	if capturedCmd != chromePath {
		t.Errorf("capturedCmd = %q; want %q", capturedCmd, chromePath)
	}
	if len(capturedArgs) != 1 || capturedArgs[0] != testURL {
		t.Errorf("capturedArgs = %v; want [%q]", capturedArgs, testURL)
	}
}

func TestOpenBrowserForOAuth_Edge(t *testing.T) {
	edgePath := findEdgePath()
	if edgePath == "" {
		t.Skip("Edge not installed, skipping Edge launch verification")
	}

	var capturedCmd string
	var capturedArgs []string

	oldExec := execCommand
	defer func() { execCommand = oldExec }()

	execCommand = func(name string, arg ...string) *exec.Cmd {
		capturedCmd = name
		capturedArgs = arg
		return exec.Command("cmd", "/c", "exit", "0")
	}

	testURL := "http://127.0.0.1:19876/callback?state=xyz"
	err := openBrowserForOAuth(testURL, "edge")
	if err != nil {
		t.Fatalf("openBrowserForOAuth error: %v", err)
	}

	if capturedCmd != edgePath {
		t.Errorf("capturedCmd = %q; want %q", capturedCmd, edgePath)
	}
	if len(capturedArgs) != 1 || capturedArgs[0] != testURL {
		t.Errorf("capturedArgs = %v; want [%q]", capturedArgs, testURL)
	}
}

func TestOpenBrowserForOAuth_FallbackWhenNotFound(t *testing.T) {
	var capturedCmd string
	var capturedArgs []string

	oldExec := execCommand
	defer func() { execCommand = oldExec }()

	execCommand = func(name string, arg ...string) *exec.Cmd {
		capturedCmd = name
		capturedArgs = arg
		return exec.Command("cmd", "/c", "exit", "0")
	}

	testURL := "http://127.0.0.1:19876/callback?state=xyz"
	// Request non-existent browser
	err := openBrowserForOAuth(testURL, "non_existent_browser_999")
	if err != nil {
		t.Fatalf("openBrowserForOAuth error: %v", err)
	}

	// Should fallback to rundll32
	if capturedCmd != "rundll32" {
		t.Errorf("capturedCmd = %q; want \"rundll32\" on fallback", capturedCmd)
	}
	if len(capturedArgs) < 2 || capturedArgs[0] != "url.dll,FileProtocolHandler" || capturedArgs[1] != testURL {
		t.Errorf("capturedArgs = %v; want rundll32 fallback args", capturedArgs)
	}
}

func TestOpenBrowserForOAuth_EnvVarResolution(t *testing.T) {
	edgePath := findEdgePath()
	if edgePath == "" {
		t.Skip("Edge not installed, skipping test")
	}

	var capturedCmd string
	var capturedArgs []string

	oldExec := execCommand
	defer func() { execCommand = oldExec }()

	execCommand = func(name string, arg ...string) *exec.Cmd {
		capturedCmd = name
		capturedArgs = arg
		return exec.Command("cmd", "/c", "exit", "0")
	}

	t.Setenv("AGY_BROWSER", "edge")
	testURL := "http://127.0.0.1:19876/callback?state=xyz"
	err := openBrowserForOAuth(testURL, "")
	if err != nil {
		t.Fatalf("openBrowserForOAuth error: %v", err)
	}

	if capturedCmd != edgePath {
		t.Errorf("capturedCmd = %q; want %q from AGY_BROWSER=edge", capturedCmd, edgePath)
	}
	if len(capturedArgs) != 1 || capturedArgs[0] != testURL {
		t.Errorf("capturedArgs = %v; want [%q]", capturedArgs, testURL)
	}
}
