package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGUIManifestIsAsInvoker(t *testing.T) {
	manifestPath := filepath.Join("build", "windows", "wails.exe.manifest")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("failed reading %s: %v", manifestPath, err)
	}
	content := string(data)
	if !strings.Contains(content, `level="asInvoker"`) {
		t.Fatalf("GUI manifest must use level=\"asInvoker\", got:\n%s", content)
	}
	if strings.Contains(content, "requireAdministrator") {
		t.Fatalf("GUI manifest must NOT requireAdministrator")
	}
}
