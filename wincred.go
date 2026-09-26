package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	procCredReadW  = advapi32.NewProc("CredReadW")
	procCredWriteW = advapi32.NewProc("CredWriteW")
	procCredFree   = advapi32.NewProc("CredFree")
)

const (
	TargetName = "gemini:antigravity"
	UserName   = "antigravity"
)

type FILETIME struct {
	DwLowDateTime  uint32
	DwHighDateTime uint32
}

type CREDENTIAL struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        FILETIME
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type TokenPayload struct {
	Token struct {
		AccessToken  string    `json:"access_token"`
		TokenType    string    `json:"token_type"`
		RefreshToken string    `json:"refresh_token"`
		Expiry       time.Time `json:"expiry"`
	} `json:"token"`
	AuthMethod string `json:"auth_method"`
	IDToken    string `json:"id_token,omitempty"`
}

// ReadCurrentCred reads the active token from Windows Credential Manager
func ReadCurrentCred() (*TokenPayload, error) {
	target, err := syscall.UTF16PtrFromString(TargetName)
	if err != nil {
		return nil, err
	}

	var credPtr *CREDENTIAL
	r1, _, err := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		1, // CRED_TYPE_GENERIC
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CredReadW failed: %v", err)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(credPtr)))

	blob := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
	var payload TokenPayload
	if err := json.Unmarshal(blob, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal cred json: %w", err)
	}
	return &payload, nil
}

// WriteCurrentCred writes a token payload to Windows Credential Manager
func WriteCurrentCred(payload *TokenPayload) error {
	blob, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal cred json: %w", err)
	}

	t, err := syscall.UTF16PtrFromString(TargetName)
	if err != nil {
		return err
	}
	u, err := syscall.UTF16PtrFromString(UserName)
	if err != nil {
		return err
	}

	var cred CREDENTIAL
	cred.Type = 1 // CRED_TYPE_GENERIC
	cred.TargetName = t
	cred.UserName = u
	cred.CredentialBlobSize = uint32(len(blob))
	if len(blob) > 0 {
		cred.CredentialBlob = &blob[0]
	}
	cred.Persist = 2 // CRED_PERSIST_LOCAL_MACHINE

	r1, _, err := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		return fmt.Errorf("CredWriteW failed: %v", err)
	}
	return nil
}

// ExtractEmailFromIDToken decodes the email claim from a JWT id_token
func ExtractEmailFromIDToken(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return ""
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return ""
	}
	return claims.Email
}
