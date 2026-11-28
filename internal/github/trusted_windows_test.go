//go:build windows

package github

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keeldock-platform/ci-kit/internal/config"
)

// TestTrustedExecutableDiagnostic records bounded evidence for the fixed
// signature tools when native CI refuses them. It deliberately omits paths,
// ACL contents, and environment values.
func TestTrustedExecutableDiagnostic(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"git", "ssh-keygen"} {
		path := signatureTool(name)
		_, statErr := os.Stat(path)
		exists := statErr == nil
		links := config.NoLinks(path)
		assessment, phase := trustedPathAssessment(path)
		_, trustErr := TrustedExecutable(name, root)
		t.Logf("tool=%s exists=%t no_links=%t assessment=%t phase=%d trusted_executable=%t", name, exists, links, assessment, phase, trustErr == nil)
		if !exists || !links || !assessment || trustErr != nil {
			t.Errorf("trusted tool diagnostic failed: tool=%s exists=%t no_links=%t assessment=%t phase=%d trusted_executable=%t", name, exists, links, assessment, phase, trustErr == nil)
		}
		if filepath.IsAbs(path) == false {
			t.Errorf("trusted tool diagnostic invalid fixed selection: tool=%s", name)
		}
	}
}
