package process

import (
	"path/filepath"
	"strings"
)

// npmInstallEnvKeys are the only npm configuration variables ever admitted, and only
// together with the exact npm ci argv (IsNPMCIArgv). Environment itself still refuses them.
var npmInstallEnvKeys = []string{"npm_config_registry", "npm_config_cache", "npm_config_userconfig", "npm_config_globalconfig"}

func isNPMInstallEnvKey(k string) bool {
	for _, n := range npmInstallEnvKeys {
		if strings.EqualFold(k, n) {
			return true
		}
	}
	return false
}

// splitNPMInstallEnv separates the four npm install variables from the ordinary extra
// environment. For the exact npm ci argv all four must be present with exact lower-case
// names, the registry must be NPMRegistry and the other three absolute clean paths without
// control characters. For every other argv none of them may be present.
func splitNPMInstallEnv(argv []string, extra map[string]string) (map[string]string, []string, error) {
	npm := map[string]string{}
	rest := make(map[string]string, len(extra))
	for k, v := range extra {
		if isNPMInstallEnvKey(k) {
			npm[k] = v
			continue
		}
		rest[k] = v
	}
	if !IsNPMCIArgv(argv) {
		if len(npm) != 0 {
			return nil, nil, ErrInvalid
		}
		return rest, nil, nil
	}
	if len(npm) != len(npmInstallEnvKeys) {
		return nil, nil, ErrInvalid
	}
	out := make([]string, 0, len(npmInstallEnvKeys))
	for _, k := range npmInstallEnvKeys {
		v, ok := npm[k]
		if !ok || v == "" || strings.ContainsAny(v, "\x00\r\n") {
			return nil, nil, ErrInvalid
		}
		if k == "npm_config_registry" {
			if v != NPMRegistry {
				return nil, nil, ErrInvalid
			}
		} else if !filepath.IsAbs(v) || filepath.Clean(v) != v {
			return nil, nil, ErrInvalid
		}
		out = append(out, k+"="+v)
	}
	return rest, out, nil
}

// ValidateNPMInstallEnv applies the same environment rule that Run applies, so a caller's
// real argv and environment can be tested against the production check (never a stub).
func ValidateNPMInstallEnv(argv []string, env map[string]string) error {
	_, _, e := splitNPMInstallEnv(argv, env)
	return e
}
