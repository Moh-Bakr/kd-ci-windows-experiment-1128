package process

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func npmArgv(root string) []string {
	node := filepath.Join(root, "node", "node.exe")
	cli := filepath.Join(root, "node", "node_modules", "npm", "bin", "npm-cli.js")
	return []string{node, cli, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}
}

func npmEnvFor(root string) map[string]string {
	return map[string]string{
		"npm_config_registry":     NPMRegistry,
		"npm_config_cache":        filepath.Join(root, "res", "npm-cache"),
		"npm_config_userconfig":   filepath.Join(root, "res", "npm-userconfig"),
		"npm_config_globalconfig": filepath.Join(root, "res", "npm-globalconfig"),
		"PATH":                    "x",
	}
}

func TestNPMCIArgvPolicyIsExactShapeOnly(t *testing.T) {
	root := physicalTemp(t)
	good := npmArgv(root)
	if e := ValidateArgv(good); e != nil || !IsNPMCIArgv(good) {
		t.Fatalf("exact npm ci refused: %v", e)
	}
	mutate := func(f func(a []string) []string) []string { return f(append([]string(nil), good...)) }
	bad := map[string][]string{
		"install verb":   mutate(func(a []string) []string { a[2] = "install"; return a }),
		"no ignore":      mutate(func(a []string) []string { return append(a[:3], a[4:]...) }),
		"extra arg":      mutate(func(a []string) []string { return append(a, "--foreground-scripts") }),
		"script flag":    mutate(func(a []string) []string { a[3] = "--ignore-scripts=false"; return a }),
		"order":          mutate(func(a []string) []string { a[3], a[4] = a[4], a[3]; return a }),
		"other cli name": mutate(func(a []string) []string { a[1] = filepath.Join(filepath.Dir(a[1]), "npx-cli.js"); return a }),
		"cli elsewhere": mutate(func(a []string) []string {
			a[1] = filepath.Join(root, "elsewhere", "node_modules", "npm", "bin", "npm-cli.js")
			return a
		}),
		"cli not in pkg": mutate(func(a []string) []string {
			a[1] = filepath.Join(root, "node", "node_modules", "other", "bin", "npm-cli.js")
			return a
		}),
		"relative cli": mutate(func(a []string) []string { a[1] = "npm-cli.js"; return a }),
		"not node":     mutate(func(a []string) []string { a[0] = filepath.Join(root, "node", "deno.exe"); return a }),
	}
	for name, argv := range bad {
		if IsNPMCIArgv(argv) {
			t.Fatalf("%s accepted by IsNPMCIArgv", name)
		}
		if strings.HasSuffix(argv[1], "npm-cli.js") && filepath.IsAbs(argv[0]) && filepath.Base(argv[0]) == "node.exe" && ValidateArgv(argv) == nil {
			t.Fatalf("%s accepted by the argv policy", name)
		}
	}
	// Plain node test runs are unaffected.
	if e := ValidateArgv([]string{good[0], "--test", "--test-reporter=tap", "planner/adapter.test.cjs"}); e != nil {
		t.Fatalf("plain node refused: %v", e)
	}
}

func TestNPMInstallEnvAdmittedOnlyWithExactArgv(t *testing.T) {
	root := physicalTemp(t)
	argv := npmArgv(root)
	rest, npm, e := splitNPMInstallEnv(argv, npmEnvFor(root))
	if e != nil || len(npm) != 4 || len(rest) != 1 || rest["PATH"] != "x" {
		t.Fatalf("exact env refused: %v %v %v", rest, npm, e)
	}
	// The ordinary Environment still refuses the keys: they never leak into another spec.
	if _, e := Environment(map[string]string{"npm_config_registry": NPMRegistry}); e == nil {
		t.Fatal("Environment admits npm_config_registry")
	}
	// Any other argv with any of the keys is refused.
	other := []string{argv[0], "--test", "x.cjs"}
	for _, k := range npmInstallEnvKeys {
		if _, _, e := splitNPMInstallEnv(other, map[string]string{k: npmEnvFor(root)[k]}); e == nil {
			t.Fatalf("%s admitted for another argv", k)
		}
	}
	if _, _, e := splitNPMInstallEnv(other, map[string]string{"NPM_CONFIG_REGISTRY": NPMRegistry}); e == nil {
		t.Fatal("upper-case spelling admitted for another argv")
	}
	badEnv := map[string]func(m map[string]string){
		"missing registry":   func(m map[string]string) { delete(m, "npm_config_registry") },
		"missing cache":      func(m map[string]string) { delete(m, "npm_config_cache") },
		"missing userconfig": func(m map[string]string) { delete(m, "npm_config_userconfig") },
		"missing global":     func(m map[string]string) { delete(m, "npm_config_globalconfig") },
		"other registry":     func(m map[string]string) { m["npm_config_registry"] = "https://registry.npmjs.org" },
		"http registry":      func(m map[string]string) { m["npm_config_registry"] = "http://registry.npmjs.org/" },
		"mirror":             func(m map[string]string) { m["npm_config_registry"] = "https://example.invalid/" },
		"relative cache":     func(m map[string]string) { m["npm_config_cache"] = "cache" },
		"unclean cache": func(m map[string]string) {
			m["npm_config_cache"] = root + string(filepath.Separator) + ".." + string(filepath.Separator) + "b"
		},
		"newline":        func(m map[string]string) { m["npm_config_userconfig"] += "\nx" },
		"extra npm key":  func(m map[string]string) { m["npm_config_proxy"] = "http://p" },
		"upper registry": func(m map[string]string) { delete(m, "npm_config_registry"); m["NPM_CONFIG_REGISTRY"] = NPMRegistry },
		"token":          func(m map[string]string) { m["NPM_TOKEN"] = "x" },
	}
	for name, f := range badEnv {
		m := npmEnvFor(root)
		f(m)
		r, n, e := splitNPMInstallEnv(argv, m)
		if e == nil {
			// extra keys outside the four are decided by Environment, not the splitter.
			if name == "extra npm key" || name == "token" {
				if _, ee := Environment(r); ee == nil {
					t.Fatalf("%s admitted by split and Environment (%v)", name, n)
				}
				continue
			}
			t.Fatalf("%s admitted", name)
		}
	}
}

func TestRunRefusesNPMEnvForOtherArgvBeforeLaunch(t *testing.T) {
	root := physicalTemp(t)
	res := filepath.Join(root, "res")
	_, e := Run(t.Context(), Spec{Argv: []string{filepath.Join(root, "node.exe"), "x.js"}, Root: root, Cwd: ".", ResultDir: res, Env: map[string]string{"npm_config_registry": NPMRegistry}, Timeout: 1e9})
	if e != ErrInvalid {
		t.Fatalf("got %v", e)
	}
	if _, se := os.Lstat(res); se == nil {
		t.Fatal("result dir created before refusal")
	}
}

func TestIsLinkModeCoversWindowsJunctionsAsIrregular(t *testing.T) {
	for m, want := range map[os.FileMode]bool{
		os.ModeSymlink: true, os.ModeIrregular | os.ModeDir: true, os.ModeDir: false, 0: false, os.ModeDir | 0o755: false,
	} {
		if IsLinkMode(m) != want {
			t.Fatalf("mode %v want %v", m, want)
		}
	}
}
