package baselinetest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractWritesTheBaselineTree(t *testing.T) {
	// The package directory is two levels below the repository root.
	repo := filepath.Join("..", "..")
	present := exec.Command("git", "cat-file", "-e", Revision+"^{commit}")
	present.Dir = repo
	if err := present.Run(); err != nil {
		t.Skip("baseline commit is not in this clone (shallow history)")
	}
	target := filepath.Join(t.TempDir(), "source")
	if err := Extract(repo, target); err != nil {
		t.Fatal(err)
	}
	module, err := os.ReadFile(filepath.Join(target, "go.mod"))
	if err != nil || !strings.HasPrefix(string(module), "module github.com/Infinimesh-ai/ISCP\n") {
		t.Fatalf("baseline go.mod: %v %q", err, module)
	}
	for _, name := range []string{"cmd/iscp-public-relay/main.go", "extensions/sparkclaw/iscpnodeissuer/issuer.go"} {
		if info, err := os.Stat(filepath.Join(target, filepath.FromSlash(name))); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("baseline tree lacks %s: %v", name, err)
		}
	}
	// A target that exists is not overwritten.
	if err := Extract(repo, target); err == nil {
		t.Fatal("extracted over an existing directory")
	}
}
