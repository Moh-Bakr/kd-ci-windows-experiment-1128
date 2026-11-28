package process

import (
	"path/filepath"
	"strings"
)

// NativeArchRegistryKey is the only registry key the reg.exe policy admits.
const NativeArchRegistryKey = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

// NPMRegistry is the only registry the planner dependency install may use.
const NPMRegistry = "https://registry.npmjs.org/"

// npmCIArgs is the fixed tail of the one admitted npm invocation.
var npmCIArgs = []string{"ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}

// IsNPMCIArgv reports whether argv is exactly the one admitted npm invocation:
// <node> <same-dir>\node_modules\npm\bin\npm-cli.js ci --ignore-scripts --no-audit --no-fund --no-update-notifier.
// npm is never run through a shell or a .cmd shim; the CLI script sits in the pinned
// Node toolchain directory next to the node executable.
func IsNPMCIArgv(argv []string) bool {
	if len(argv) != 2+len(npmCIArgs) || !filepath.IsAbs(argv[0]) || !filepath.IsAbs(argv[1]) {
		return false
	}
	if strings.TrimSuffix(strings.ToLower(filepath.Base(argv[0])), ".exe") != "node" {
		return false
	}
	cli := argv[1]
	bin := filepath.Dir(cli)
	pkg := filepath.Dir(bin)
	mods := filepath.Dir(pkg)
	if filepath.Base(cli) != "npm-cli.js" || filepath.Base(bin) != "bin" || filepath.Base(pkg) != "npm" || filepath.Base(mods) != "node_modules" || !strings.EqualFold(filepath.Dir(mods), filepath.Dir(argv[0])) {
		return false
	}
	for i, a := range npmCIArgs {
		if argv[2+i] != a {
			return false
		}
	}
	return true
}

// ValidateArgv is the exported entry to the argv policy, so a caller's real argv can
// be tested against the same validator that Run applies (never a stub).
func ValidateArgv(argv []string) error { return validateArgv(argv) }

// validateArgv rejects interpreters' dynamic command forms. Trusted committed
// script files remain ordinary argv; the catalogue validates their source paths.
func validateArgv(argv []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return ErrInvalid
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return ErrInvalid
		}
	}
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(argv[0])), ".exe")
	switch name {
	case "cmd":
		return ErrInvalid
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		script := false
		for _, arg := range argv[1:] {
			if script {
				break
			}
			if !strings.HasPrefix(arg, "-") {
				script = true
				break
			}
			switch arg {
			case "--noprofile", "--norc", "-e", "-u", "-eu", "-ue", "--":
			default:
				return ErrInvalid
			}
		}
		if !script {
			return ErrInvalid
		}
	case "node":
		// Any node run of an npm-cli.js script is refused unless it is the exact npm ci shape.
		if len(argv) > 1 && strings.EqualFold(filepath.Base(argv[1]), "npm-cli.js") && !IsNPMCIArgv(argv) {
			return ErrInvalid
		}
	case "reg":
		// Exact shape only: <dir>\System32\reg.exe query <machine environment key> /v PROCESSOR_ARCHITECTURE.
		// Every other reg verb, key, value or extra argument is refused.
		if len(argv) != 5 || !strings.EqualFold(filepath.Base(filepath.Dir(argv[0])), "system32") || strings.ToLower(filepath.Base(argv[0])) != "reg.exe" || argv[1] != "query" || argv[2] != NativeArchRegistryKey || argv[3] != "/v" || argv[4] != "PROCESSOR_ARCHITECTURE" {
			return ErrInvalid
		}
	case "powershell", "pwsh":
		profile, file := false, false
		for i := 1; i < len(argv); i++ {
			switch strings.ToLower(argv[i]) {
			case "-noprofile":
				profile = true
			case "-noninteractive", "-nologo":
			case "-file":
				if i+1 >= len(argv) || argv[i+1] == "" {
					return ErrInvalid
				}
				file = true
			default:
				return ErrInvalid
			}
			if file {
				break
			}
		}
		if !profile || !file {
			return ErrInvalid
		}
	}
	ext := strings.ToLower(filepath.Ext(argv[0]))
	if ext == ".cmd" || ext == ".bat" {
		return ErrInvalid
	}
	return nil
}
