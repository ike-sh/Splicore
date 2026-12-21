package testkit

import (
	"os"
	"runtime"
	"testing"
)

// SocketDir keeps Unix socket paths short even when the test name and the
// private checkout temp root would together exhaust sockaddr_un.sun_path.
func SocketDir(t testing.TB) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp(os.Getenv("GOTMPDIR"), "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove socket fixture: %v", err)
		}
	})
	return dir
}
