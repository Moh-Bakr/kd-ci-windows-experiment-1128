package process

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRegArgvPolicyIsExactShapeOnly(t *testing.T) {
	root := physicalTemp(t)
	reg := filepath.Join(root, "Windows", "System32", "reg.exe")
	good := []string{reg, "query", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"}
	if e := ValidateArgv(good); e != nil {
		t.Fatalf("exact reg query refused: %v", e)
	}
	bad := map[string][]string{
		"add":         {reg, "add", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"},
		"delete":      {reg, "delete", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"},
		"other key":   {reg, "query", `HKLM\SOFTWARE`, "/v", "PROCESSOR_ARCHITECTURE"},
		"other value": {reg, "query", NativeArchRegistryKey, "/v", "Path"},
		"no value":    {reg, "query", NativeArchRegistryKey},
		"extra":       {reg, "query", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE", "/s"},
		"outside sys": {filepath.Join(root, "Temp", "reg.exe"), "query", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"},
		"wrong exe":   {filepath.Join(root, "Windows", "System32", "reg.cmd"), "query", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"},
		"relative":    {"reg.exe", "query", NativeArchRegistryKey, "/v", "PROCESSOR_ARCHITECTURE"},
	}
	for name, argv := range bad {
		if ValidateArgv(argv) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if ValidateArgv([]string{filepath.Join(root, "Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "x"}) == nil {
		t.Fatal("powershell -Command still accepted")
	}
}

func TestSafePathFromStopsAtTrustedBase(t *testing.T) {
	top := physicalTemp(t)
	real := filepath.Join(top, "real")
	if e := os.MkdirAll(filepath.Join(real, "a", "_temp", "kd", "run"), 0700); e != nil {
		t.Skip("cannot create fixture:", e)
	}
	link := filepath.Join(top, "link")
	if e := os.Symlink(real, link); e != nil {
		t.Skip("symlink unavailable:", e)
	}
	base := filepath.Join(link, "a", "_temp") // an ancestor ABOVE the base is a symlink (provider-owned)
	run := filepath.Join(base, "kd", "run")
	if _, e := SafePath(run, "."); e == nil {
		t.Fatal("volume-root walk must refuse a link ancestor")
	}
	if _, e := SafePathFrom(base, run, "."); e != nil {
		t.Fatalf("link above the trusted base must not refuse: %v", e)
	}
	// A link at or below the base is still refused.
	if e := os.Symlink(filepath.Join(real, "a"), filepath.Join(real, "a", "_temp", "kd", "lnk")); e != nil {
		t.Fatal(e)
	}
	if _, e := SafePathFrom(base, filepath.Join(base, "kd", "lnk"), "."); e == nil {
		t.Fatal("link below the base accepted")
	}
	if _, e := SafePathFrom(filepath.Join(base, "kd"), filepath.Join(link, "a", "_temp", "kd", "run"), "."); e != nil {
		t.Fatalf("base kd: %v", e)
	}
	// The base itself must be a real directory.
	if e := os.Symlink(filepath.Join(real, "a", "_temp"), filepath.Join(real, "a", "tl")); e != nil {
		t.Fatal(e)
	}
	lb := filepath.Join(real, "a", "tl")
	if _, e := SafePathFrom(lb, filepath.Join(lb, "kd", "run"), "."); e == nil {
		t.Fatal("linked base accepted")
	}
	// Invalid bases and targets outside the base.
	for name, b := range map[string]string{"relative": "a/_temp", "unclean": base + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "_temp", "volume root": filepath.VolumeName(base) + string(os.PathSeparator), "sibling": filepath.Join(real, "a", "other")} {
		if _, e := SafePathFrom(b, run, "."); e == nil {
			t.Fatalf("%s base accepted", name)
		}
	}
	if _, e := SafePathFrom(base, filepath.Join(real, "a"), "."); e == nil {
		t.Fatal("target above the base accepted")
	}
	if _, e := SafePathFrom(base, base, "."); e != nil {
		t.Fatalf("target equal to base: %v", e)
	}
}
