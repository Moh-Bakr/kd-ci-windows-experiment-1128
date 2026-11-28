//go:build windows

package process

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A junction is reported by Go as irregular, not as a symlink. SafePath and SafePathFrom must
// still refuse it at, above (no trusted base) or below the base.
func TestSafePathRefusesJunctions(t *testing.T) {
	top := physicalTemp(t)
	real := filepath.Join(top, "real")
	if e := os.MkdirAll(filepath.Join(real, "sub"), 0o700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(top, "junction")
	if out, e := exec.Command("cmd", "/c", "mklink", "/J", link, real).CombinedOutput(); e != nil {
		t.Skipf("cannot create junction: %v %s", e, out)
	}
	if st, e := os.Lstat(link); e != nil || !IsLinkMode(st.Mode()) {
		t.Fatalf("junction not classified as a link: %v %v", st, e)
	}
	if _, e := SafePath(link, "sub"); e == nil {
		t.Fatal("junction root accepted")
	}
	if _, e := SafePathFrom(top, link, "sub"); e == nil {
		t.Fatal("junction below base accepted")
	}
}
