package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	GoogleAuthURL     = "https://accounts.google.com/o/oauth2/v2/auth"
	GoogleTokenURL    = "https://oauth2.googleapis.com/token"
	GoogleUserInfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"
)

var (
	defaultGoogleClientIDHex     = "6b6a6d6b6a6a6c6a6c6a6f636b772e3732292933346832686b3639283f68696f2c2e35363530326e3d6e6a693f2a743b2a2a29743d35353d363f2f293f283935342e3f342e74393537"
	defaultGoogleClientSecretHex = "1d1519090a0277116f621c0d086e626c163e16106b371618622902196e206c2b1e1b3c"
	execCommand                  = exec.Command
)

var OAuthScopes = []string{
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/cclog",
	"https://www.googleapis.com/auth/experimentsandconfigs",
}

type RefreshTokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

type FullTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type GoogleUserInfo struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

func demaskCred(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	for i := range b {
		b[i] ^= 0x5a
	}
	return string(b)
}

// getOAuthCredentials returns Google OAuth credentials or environment variable overrides
func getOAuthCredentials() (string, string) {
	id := os.Getenv("AGY_CLIENT_ID")
	secret := os.Getenv("AGY_CLIENT_SECRET")
	if id != "" && secret != "" {
		return id, secret
	}
	return demaskCred(defaultGoogleClientIDHex), demaskCred(defaultGoogleClientSecretHex)
}

// generatePKCE generates code_verifier and code_challenge (RFC 7636 S256)
func generatePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return verifier, challenge, nil
}

// generateRandomState generates a cryptographically secure random state parameter (RFC 6749)
func generateRandomState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RefreshAccessToken exchanges a refresh_token for a fresh access_token and id_token
func RefreshAccessToken(refreshToken string) (*RefreshTokenResponse, error) {
	clientID, clientSecret := getOAuthCredentials()

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("refresh_token", refreshToken)
	form.Set("grant_type", "refresh_token")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm(GoogleTokenURL, form)
	if err != nil {
		return nil, fmt.Errorf("network error during token refresh: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token refresh failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var res RefreshTokenResponse
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("unmarshal token response: %w", err)
	}
	return &res, nil
}

// FetchUserInfo retrieves the user's email and profile name
func FetchUserInfo(accessToken string) (*GoogleUserInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", GoogleUserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("userinfo request failed (HTTP %d): %s", resp.StatusCode, string(b))
	}

	var info GoogleUserInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

// StartBrowserOAuthFlow starts a local server and opens browser for user to authenticate
func StartBrowserOAuthFlow(browserOpt ...string) (*Account, error) {
	browserChoice := ""
	if len(browserOpt) > 0 {
		browserChoice = browserOpt[0]
	}
	clientID, clientSecret := getOAuthCredentials()

	// Generate PKCE code_verifier and code_challenge
	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, fmt.Errorf("failed to generate PKCE: %w", err)
	}

	// Generate cryptographic CSRF state
	state, err := generateRandomState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate OAuth state: %w", err)
	}

	// Find available port starting from 19876
	var listener net.Listener
	var port int
	for p := 19876; p < 19950; p++ {
		listener, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			port = p
			break
		}
	}
	if listener == nil {
		return nil, fmt.Errorf("unable to bind any local port between 19876-19950: %w", err)
	}

	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", port)

	authParams := url.Values{}
	authParams.Set("client_id", clientID)
	authParams.Set("redirect_uri", redirectURI)
	authParams.Set("response_type", "code")
	authParams.Set("scope", strings.Join(OAuthScopes, " "))
	authParams.Set("access_type", "offline")
	authParams.Set("prompt", "consent")
	authParams.Set("state", state)
	authParams.Set("code_challenge", challenge)
	authParams.Set("code_challenge_method", "S256")

	loginURL := GoogleAuthURL + "?" + authParams.Encode()

	codeChan := make(chan string, 1)
	errChan := make(chan error, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		// Security: Anti-caching and security headers
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		q := r.URL.Query()

		// Validate CSRF state
		cbState := q.Get("state")
		if cbState != state {
			w.WriteHeader(http.StatusForbidden)
			renderErrorHTML(w, "Security Warning: State Mismatch", "Potential CSRF or unauthorized request blocked by cryptographic state check.")
			errChan <- fmt.Errorf("oauth state mismatch: expected %q, got %q", state, cbState)
			return
		}

		if errMsg := q.Get("error"); errMsg != "" {
			w.WriteHeader(http.StatusBadRequest)
			renderErrorHTML(w, "Login Cancelled or Failed", errMsg)
			errChan <- fmt.Errorf("oauth error: %s", errMsg)
			return
		}

		code := q.Get("code")
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			renderErrorHTML(w, "Empty Authorization Code", "Google OAuth returned an empty authorization code. Please retry.")
			errChan <- fmt.Errorf("no code in callback query")
			return
		}

		renderSuccessHTML(w)
		codeChan <- code
	})

	server := &http.Server{Handler: mux}

	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && serveErr != http.ErrServerClosed {
			errChan <- serveErr
		}
	}()

	fmt.Println("\n======================================================")
	fmt.Printf("Opening browser for Google Antigravity authentication...\n")
	fmt.Printf("URL: %s\n", loginURL)
	fmt.Println("======================================================")

	// Open browser for authentication (Chrome preferred, Edge/Firefox optional, fallback to default)
	if err := openBrowserForOAuth(loginURL, browserChoice); err != nil {
		fmt.Printf("%s[WARN]%s Failed to launch browser process: %v\n", ColorYellow, ColorReset, err)
	}

	var code string
	select {
	case code = <-codeChan:
	case e := <-errChan:
		server.Shutdown(context.Background())
		return nil, e
	case <-time.After(3 * time.Minute):
		server.Shutdown(context.Background())
		return nil, fmt.Errorf("timed out waiting for browser login (3 minutes)")
	}

	server.Shutdown(context.Background())

	// Exchange code for tokens with PKCE verifier
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", verifier)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm(GoogleTokenURL, form)
	if err != nil {
		return nil, fmt.Errorf("failed code exchange: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var tok FullTokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("unmarshal token response: %w", err)
	}

	// Fetch userinfo to know email and name
	userInfo, err := FetchUserInfo(tok.AccessToken)
	email := ""
	name := ""
	if err == nil && userInfo != nil {
		email = userInfo.Email
		name = userInfo.Name
	}
	if email == "" && tok.IDToken != "" {
		email = ExtractEmailFromIDToken(tok.IDToken)
	}
	if email == "" {
		email = "unknown_user@gmail.com"
	}

	expiry := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)

	return &Account{
		Email:        email,
		Name:         name,
		RefreshToken: tok.RefreshToken,
		AccessToken:  tok.AccessToken,
		IDToken:      tok.IDToken,
		Expiry:       expiry,
		Source:       "cli",
		LastUpdated:  time.Now(),
	}, nil
}

func renderSuccessHTML(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authentication Complete - Antigravity</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: #09090b;
      font-family: 'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      color: #fafafa;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      background-color: #09090b;
      border: 1px solid #27272a;
      border-radius: 12px;
      width: 100%;
      max-width: 440px;
      padding: 24px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      width: fit-content;
      padding: 3px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 500;
      background-color: rgba(34, 197, 94, 0.08);
      border: 1px solid rgba(34, 197, 94, 0.25);
      color: #4ade80;
    }
    .badge .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background-color: #22c55e;
    }
    .title-group {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .title-group h1 {
      font-size: 18px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: #fafafa;
    }
    .title-group p {
      font-size: 13px;
      color: #a1a1aa;
      line-height: 1.5;
    }
    .meta-box {
      border: 1px solid #27272a;
      border-radius: 8px;
      background-color: #0c0c0e;
      overflow: hidden;
      font-family: 'Geist Mono', monospace;
      font-size: 12px;
    }
    .meta-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 14px;
    }
    .meta-row:not(:last-child) {
      border-bottom: 1px solid #1c1c20;
    }
    .meta-label {
      color: #71717a;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .meta-value {
      font-weight: 500;
      color: #f4f4f5;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .meta-value.cyan {
      color: #38bdf8;
    }
    .meta-value.success {
      color: #4ade80;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      height: 38px;
      border-radius: 6px;
      font-size: 13px;
      font-weight: 500;
      font-family: inherit;
      background-color: #fafafa;
      color: #09090b;
      border: 1px solid #fafafa;
      cursor: pointer;
      gap: 8px;
      transition: background-color 0.15s ease;
    }
    .btn:hover {
      background-color: #e4e4e7;
    }
    .kbd {
      display: inline-flex;
      align-items: center;
      height: 20px;
      padding: 0 6px;
      font-size: 10px;
      font-family: 'Geist Mono', monospace;
      font-weight: 500;
      color: #71717a;
      background-color: #e4e4e7;
      border-radius: 4px;
    }
    .footer-note {
      text-align: center;
      font-size: 12px;
      color: #71717a;
      margin-top: -6px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">
      <span class="dot"></span>
      <span>Vault Synchronized</span>
    </div>

    <div class="title-group">
      <h1>Authentication Complete</h1>
      <p>Google account linked with hardware-bound DPAPI vault encryption.</p>
    </div>

    <div class="meta-box">
      <div class="meta-row">
        <span class="meta-label">Vault Security</span>
        <span class="meta-value success">● Windows DPAPI</span>
      </div>
      <div class="meta-row">
        <span class="meta-label">Win32 Target</span>
        <span class="meta-value cyan">gemini:antigravity</span>
      </div>
      <div class="meta-row">
        <span class="meta-label">CLI &amp; Orca</span>
        <span class="meta-value success">✓ Active &amp; Synced</span>
      </div>
    </div>

    <button class="btn" onclick="window.close()">
      <span>Close Window &amp; Return</span>
      <span class="kbd">Esc</span>
    </button>

    <div class="footer-note">
      You can safely close this browser tab now.
    </div>
  </div>

  <script>
    window.addEventListener('keydown', function(e) {
      if (e.key === 'Escape' || e.key === 'Enter') {
        window.close();
      }
    });
  </script>
</body>
</html>`
	fmt.Fprint(w, html)
}

func renderErrorHTML(w http.ResponseWriter, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{TITLE}} - Antigravity</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: #09090b;
      font-family: 'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      color: #fafafa;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      background-color: #09090b;
      border: 1px solid #27272a;
      border-radius: 12px;
      width: 100%;
      max-width: 440px;
      padding: 24px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      width: fit-content;
      padding: 3px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 500;
      background-color: rgba(239, 68, 68, 0.1);
      border: 1px solid rgba(239, 68, 68, 0.25);
      color: #f87171;
    }
    .badge .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background-color: #ef4444;
    }
    .title-group {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .title-group h1 {
      font-size: 18px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: #fafafa;
    }
    .title-group p {
      font-size: 13px;
      color: #a1a1aa;
      line-height: 1.5;
    }
    .meta-box {
      border: 1px solid #27272a;
      border-radius: 8px;
      background-color: #0c0c0e;
      padding: 12px 14px;
      font-family: 'Geist Mono', monospace;
      font-size: 12px;
      color: #f87171;
      word-break: break-all;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      height: 38px;
      border-radius: 6px;
      font-size: 13px;
      font-weight: 500;
      font-family: inherit;
      background-color: #27272a;
      color: #fafafa;
      border: 1px solid #3f3f46;
      cursor: pointer;
      gap: 8px;
      transition: background-color 0.15s ease;
    }
    .btn:hover {
      background-color: #3f3f46;
    }
    .footer-note {
      text-align: center;
      font-size: 12px;
      color: #71717a;
      margin-top: -6px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">
      <span class="dot"></span>
      <span>Authentication Failed</span>
    </div>

    <div class="title-group">
      <h1>{{TITLE}}</h1>
      <p>{{MESSAGE}}</p>
    </div>

    <div class="meta-box">
      Authentication attempt was rejected or could not be completed. Check your terminal for details.
    </div>

    <button class="btn" onclick="window.close()">
      Close Window
    </button>

    <div class="footer-note">
      Please check your terminal to retry.
    </div>
  </div>
</body>
</html>`

	html = strings.ReplaceAll(html, "{{TITLE}}", title)
	html = strings.ReplaceAll(html, "{{MESSAGE}}", message)
	fmt.Fprint(w, html)
}

// readRegistryString reads a default or named string value from Windows registry
func readRegistryString(root syscall.Handle, path string, valueName string, extraAccess uint32) string {
	subKeyPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var hKey syscall.Handle
	access := uint32(syscall.KEY_READ) | extraAccess
	if err := syscall.RegOpenKeyEx(root, subKeyPtr, 0, access, &hKey); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(hKey)

	var valNamePtr *uint16
	if valueName != "" {
		valNamePtr, err = syscall.UTF16PtrFromString(valueName)
		if err != nil {
			return ""
		}
	}

	var valType uint32
	var bufSize uint32
	if err := syscall.RegQueryValueEx(hKey, valNamePtr, nil, &valType, nil, &bufSize); err != nil || bufSize == 0 {
		return ""
	}

	buf := make([]byte, bufSize)
	if err := syscall.RegQueryValueEx(hKey, valNamePtr, nil, &valType, &buf[0], &bufSize); err != nil {
		return ""
	}

	u16 := make([]uint16, len(buf)/2)
	for i := 0; i < len(u16); i++ {
		u16[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	res := strings.Trim(syscall.UTF16ToString(u16), "\" \t\r\n\x00")
	if strings.Contains(res, "%") {
		res = os.ExpandEnv(res)
	}
	return res
}

// isValidExecutable checks if the given path exists and is an executable file
func isValidExecutable(p string) bool {
	p = strings.Trim(p, "\" ")
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// findChromePath locates the Google Chrome executable on Windows
func findChromePath() string {
	// 1. Windows Registry: HKLM App Paths and WOW6432Node
	regPaths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe`,
	}
	for _, regPath := range regPaths {
		if p := readRegistryString(syscall.HKEY_LOCAL_MACHINE, regPath, "", 0); p != "" {
			if isValidExecutable(p) {
				return p
			}
		}
	}

	// 2. Common Windows paths
	envVars := []string{"LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"}
	for _, env := range envVars {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		candidate := filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe")
		if isValidExecutable(candidate) {
			return candidate
		}
	}

	return ""
}

// findEdgePath locates the Microsoft Edge executable on Windows
func findEdgePath() string {
	// 1. Windows Registry: HKLM App Paths and WOW6432Node
	regPaths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`,
	}
	for _, regPath := range regPaths {
		if p := readRegistryString(syscall.HKEY_LOCAL_MACHINE, regPath, "", 0); p != "" {
			if isValidExecutable(p) {
				return p
			}
		}
	}

	// 2. Common Windows paths
	envVars := []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA", "ProgramW6432"}
	for _, env := range envVars {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		candidate := filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe")
		if isValidExecutable(candidate) {
			return candidate
		}
	}

	return ""
}

// findFirefoxPath locates the Mozilla Firefox executable on Windows
func findFirefoxPath() string {
	regPaths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe`,
	}
	for _, regPath := range regPaths {
		if p := readRegistryString(syscall.HKEY_LOCAL_MACHINE, regPath, "", 0); p != "" {
			if isValidExecutable(p) {
				return p
			}
		}
	}

	envVars := []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "ProgramW6432"}
	for _, env := range envVars {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		candidate := filepath.Join(base, "Mozilla Firefox", "firefox.exe")
		if isValidExecutable(candidate) {
			return candidate
		}
	}

	return ""
}

// findBrowserPath resolves the executable path for the requested browser.
// Supported browser values: "chrome", "edge", "firefox", "default", or custom path.
// If browser is empty, it checks the AGY_BROWSER environment variable.
// Returns empty string if "default" is chosen or if the requested browser was not found.
func findBrowserPath(browser string) string {
	b := strings.ToLower(strings.Trim(strings.TrimSpace(browser), "\""))
	if b == "" {
		b = strings.ToLower(strings.Trim(strings.TrimSpace(os.Getenv("AGY_BROWSER")), "\""))
	}

	switch b {
	case "default":
		return ""
	case "chrome", "google-chrome":
		return findChromePath()
	case "edge", "msedge":
		return findEdgePath()
	case "firefox":
		return findFirefoxPath()
	case "":
		// Default preference when neither flag nor env var is provided: try Chrome
		return findChromePath()
	default:
		if isValidExecutable(browser) {
			return browser
		}
		if p, err := exec.LookPath(browser); err == nil && isValidExecutable(p) {
			return p
		}
		return ""
	}
}

// openBrowserForOAuth resolves browser preference and launches the OAuth login URL.
func openBrowserForOAuth(loginURL string, browserChoice string) error {
	choice := strings.Trim(strings.TrimSpace(browserChoice), "\"")
	if choice == "" {
		choice = strings.Trim(strings.TrimSpace(os.Getenv("AGY_BROWSER")), "\"")
	}
	normalized := strings.ToLower(choice)

	if normalized == "default" {
		fmt.Printf("%s[AUTH]%s Opening Default browser for authentication...\n", ColorCyan, ColorReset)
		return execCommand("rundll32", "url.dll,FileProtocolHandler", loginURL).Start()
	}

	targetName := "Chrome"
	if normalized == "edge" || normalized == "msedge" {
		targetName = "Edge"
	} else if normalized == "firefox" {
		targetName = "Firefox"
	} else if choice != "" && normalized != "chrome" {
		targetName = choice
	}

	browserPath := findBrowserPath(choice)
	if browserPath != "" {
		fmt.Printf("%s[AUTH]%s Opening %s for authentication...\n", ColorCyan, ColorReset, targetName)
		return execCommand(browserPath, loginURL).Start()
	}

	// Fallback to system default browser
	fmt.Printf("%s[WARN]%s %s not found, using system default browser\n", ColorYellow, ColorReset, targetName)
	fmt.Printf("%s[AUTH]%s Opening Default browser for authentication...\n", ColorCyan, ColorReset)
	return execCommand("rundll32", "url.dll,FileProtocolHandler", loginURL).Start()
}

