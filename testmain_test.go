package main

import (
	"fmt"
	"os"
	"testing"
)

// TestMain points the home directory at a throwaway folder for the whole test binary,
// so no test can overwrite the developer's live accounts vault, backups or quota cache.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "agy-switch-test-home-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create isolated test home: %v\n", err)
		os.Exit(1)
	}
	os.Setenv("USERPROFILE", home)
	os.Setenv("HOME", home)

	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
