//go:build ci_experiment

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/keeldock-platform/ci-kit/internal/process"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ---------------------------------------------------------------------------
// Inert acquisition fixture: a fake Git runner over local file fixtures. No
// network, no real Git, no Windows API. It records every Spec it is asked to run.
// ---------------------------------------------------------------------------

type acqEnv struct {
	t        *testing.T
	root     string
	r        *Runner
	calls    []string
	subs     []string
	specs    []process.Spec
	files    map[string]string // remote tree content (repo path -> bytes)
	extra    []string          // extra raw ls-tree records
	treeOut  *string           // whole ls-tree output override
	hook     func(name, sub string, res *process.Result, err *error)
	mutate   func(srcDir string) // after fake checkout
	fetchOut *string             // FETCH_HEAD rev-parse stdout override
	headOut  *string
	fhFile   *string
	headFile *string
	status   string
	version  string

	plannerStdout *string
	noInstall     bool // the fake npm ci exits 0 but installs nothing

	manifestBytes, invBytes, driverBytes []byte
}

const fixtureSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newAcq(t *testing.T) *acqEnv {
	t.Helper()
	e := &acqEnv{t: t, root: t.TempDir(), version: "git version 2.51.0.windows.1"}
	e.files = map[string]string{
		"go.mod": "module example\n", "go.sum": "", driverSourcePath: "package main\n", driverTestPath: "package main\n",
		".github/workflows/windows-experiment.yml": "name: x\n", "internal/process/p.go": "package process\n", "README.md": "readme\n",
		".experiment-tools/windows-amd64/driver.exe": "amd64-driver", ".experiment-tools/windows-arm64/driver.exe": "arm64-driver",
		"planner/package.json": "{}\n", "planner/package-lock.json": "{}\n",
	}
	// Inventory (excludes the five fixed paths), manifest, canonical map and their bound copies.
	inv := Inventory{Schema: 1, Repository: experimentRepo, KitBase: kitBase, FixtureTree: strings.Repeat("b", 40),
		Limits:   Limits{MaxFiles: 100, MaxPathBytes: 120, MaxFileBytes: 1 << 20, MaxTotalBytes: 8 << 20},
		Excluded: append([]string(nil), fixedExcluded...), Files: map[string]string{}}
	for _, p := range []string{"go.mod", "go.sum", driverSourcePath, driverTestPath, ".github/workflows/windows-experiment.yml", "internal/process/p.go", "README.md", "planner/package.json", "planner/package-lock.json"} {
		inv.Files[p] = sum([]byte(e.files[p]))
	}
	inv.ExecutablePaths = []string{".github/workflows/windows-experiment.yml", driverSourcePath, driverTestPath, goModPath, goSumPath, "internal/process/p.go"}
	sort.Strings(inv.ExecutablePaths)
	invBytes, _ := json.Marshal(inv)
	execMap := map[string]string{}
	for _, p := range inv.ExecutablePaths {
		execMap[p] = inv.Files[p]
	}
	canon := canonicalMap(execMap)
	f := false
	mk := func(arch, body string) ManifestBinary {
		return ManifestBinary{BuildArch: "arm64", BuildOS: "darwin", NativeQualification: &f, Path: ".experiment-tools/windows-" + arch + "/driver.exe", SHA256: sum([]byte(body)), Size: int64(len(body)), TargetArch: arch, TargetOS: "windows"}
	}
	man := Manifest{Schema: 2, AcquisitionMode: acquisitionMode, Binaries: map[string]ManifestBinary{"windows-amd64": mk("amd64", "amd64-driver"), "windows-arm64": mk("arm64", "arm64-driver")},
		Source: ManifestSource{DiagnosticSHA256: strings.Repeat("c", 64), DriverSourceSHA256: inv.Files[driverSourcePath], DriverTestSHA256: inv.Files[driverTestPath], FixtureTree: inv.FixtureTree, GoModSHA256: inv.Files[goModPath], GoSumSHA256: inv.Files[goSumPath], InventorySHA256: sum(invBytes), KitBase: kitBase}}
	manBytes, _ := json.Marshal(man)
	e.files[manifestRepoPath] = string(manBytes)
	e.files[inventoryRepoPath] = string(invBytes)
	e.files[scaffoldMapPath] = string(canon)
	e.invBytes, e.manifestBytes, e.driverBytes = invBytes, manBytes, []byte("amd64-driver")

	a := Args{ID: Identity{Repo: experimentRepo, SHA: fixtureSHA, Ref: "refs/heads/experiment/ci-windows-a", RunID: "17", Attempt: "1", Arch: "amd64", FixtureTree: inv.FixtureTree, DiagnosticSHA256: strings.Repeat("c", 64), ScaffoldSHA256: sum(canon)},
		Root: e.root, TrustedBase: filepath.Dir(e.root), Receipt: filepath.Join(e.root, "bootstrap.json"), Go: "/fake/go", Node: "/fake/node", Git: "/fake/git", GitSHA256: strings.Repeat("d", 64), GitVersion: e.version,
		ManifestSHA256: sum(manBytes), BinarySHA256: sum(e.driverBytes), InventorySHA256: sum(invBytes), Deadline: time.Now().Add(10 * time.Minute).Format(time.RFC3339)}
	e.r = &Runner{A: a, Now: time.Now, Native: func(*Runner) NativeCheck { return NativeCheck{Allowed: true, Reason: "INERT_NO_QUERY"} }, result: e.root, source: e.root, Run: e.run}
	parsed, err := parseInventory(invBytes, a)
	if err != nil {
		t.Fatal(err)
	}
	e.r.inv = parsed
	e.r.manifest = man
	return e
}
func tapSummary(tests, pass, fail, cancelled, skipped, todo int) string {
	return fmt.Sprintf("TAP version 13\n1..%d\n# tests %d\n# suites 0\n# pass %d\n# fail %d\n# cancelled %d\n# skipped %d\n# todo %d\n# duration_ms 12.5\n", tests, tests, pass, fail, cancelled, skipped, todo)
}
func (e *acqEnv) plannerOut(def string) string {
	if e.plannerStdout != nil {
		return *e.plannerStdout
	}
	return def
}
func gitSub(argv []string) string {
	i := 1
	for i+1 < len(argv) && argv[i] == "-c" {
		i += 2
	}
	if i < len(argv) {
		return argv[i]
	}
	return ""
}
func (e *acqEnv) paths() []string {
	p := []string{}
	for k := range e.files {
		p = append(p, k)
	}
	sort.Strings(p)
	return p
}
func (e *acqEnv) lsTree() string {
	if e.treeOut != nil {
		return *e.treeOut
	}
	var b strings.Builder
	for _, p := range e.paths() {
		fmt.Fprintf(&b, "100644 blob %s %7d\t%s\x00", strings.Repeat("e", 40), len(e.files[p]), p)
	}
	for _, x := range e.extra {
		b.WriteString(x + "\x00")
	}
	return b.String()
}
func (e *acqEnv) run(_ context.Context, s process.Spec) (process.Result, error) {
	e.specs = append(e.specs, s)
	name, sub := "unknown", ""
	if len(s.Argv) > 0 && s.Argv[0] == e.r.A.Git {
		name, sub = "source_identity", gitSub(s.Argv)
	} else if len(s.Argv) > 1 {
		switch {
		case s.Argv[1] == "test" && strings.Contains(strings.Join(s.Argv, " "), "TestTrustedExecutableDiagnostic"):
			name = "trusted_tool_diagnostic"
		case s.Argv[1] == "test":
			name = "go_test"
		case s.Argv[1] == "vet":
			name = "go_vet"
		case s.Argv[1] == "build":
			name = "go_build"
		case s.Argv[1] == "--test":
			name = "planner"
		case strings.HasSuffix(filepath.ToSlash(s.Argv[1]), "/node_modules/npm/bin/npm-cli.js"):
			name = "planner_deps"
		}
	}
	e.calls = append(e.calls, name)
	e.subs = append(e.subs, sub)
	_ = os.MkdirAll(s.ResultDir, 0700)
	out, errout := filepath.Join(s.ResultDir, "stdout"), filepath.Join(s.ResultDir, "stderr")
	content := ""
	override := func(p *string, def string) string {
		if p != nil {
			return *p
		}
		return def
	}
	switch name {
	case "trusted_tool_diagnostic":
		content = successfulDiagnostic()
	case "planner_deps":
		if !e.noInstall {
			dk := filepath.Join(s.Root, "planner", "node_modules", "@nx", "devkit")
			_ = os.MkdirAll(dk, 0700)
			_ = os.WriteFile(filepath.Join(dk, "package.json"), []byte("{}"), 0600)
		}
	case "planner":
		content = e.plannerOut(tapSummary(1, 1, 0, 0, 0, 0))
	case "source_identity":
		switch sub {
		case "--version":
			content = e.version + "\n"
		case "init":
			_ = os.Mkdir(filepath.Join(s.Root, ".git"), 0700)
		case "fetch":
			_ = os.WriteFile(filepath.Join(s.Root, ".git", "FETCH_HEAD"), []byte(override(e.fhFile, fixtureSHA+"\t\t"+acquisitionURL+"\n")), 0600)
		case "rev-parse":
			if strings.HasPrefix(s.Argv[len(s.Argv)-1], "FETCH_HEAD") {
				content = override(e.fetchOut, fixtureSHA+"\n")
			} else {
				content = override(e.headOut, fixtureSHA+"\n")
			}
		case "ls-tree":
			content = e.lsTree()
		case "checkout":
			for p, c := range e.files {
				full := filepath.Join(s.Root, filepath.FromSlash(p))
				_ = os.MkdirAll(filepath.Dir(full), 0700)
				_ = os.WriteFile(full, []byte(c), 0600)
			}
			_ = os.WriteFile(filepath.Join(s.Root, ".git", "HEAD"), []byte(override(e.headFile, fixtureSHA+"\n")), 0600)
			if e.mutate != nil {
				e.mutate(s.Root)
			}
		case "status":
			content = e.status
		}
	}
	_ = os.WriteFile(out, []byte(content), 0600)
	_ = os.WriteFile(errout, nil, 0600)
	res := process.Result{ExitCode: 0, ExitObserved: true, CaptureComplete: true, CleanupComplete: true, StdoutPath: out, StderrPath: errout, Started: time.Now(), Ended: time.Now()}
	var err error
	if e.hook != nil {
		e.hook(name, sub, &res, &err)
	}
	return res, err
}
func (e *acqEnv) stage(name string) Stage {
	for _, s := range e.r.L.Stages {
		if s.Name == name {
			return s
		}
	}
	e.t.Fatalf("stage %s missing", name)
	return Stage{}
}
func (e *acqEnv) gitCalls() []string {
	out := []string{}
	for i, c := range e.calls {
		if c == "source_identity" {
			out = append(out, e.subs[i])
		}
	}
	return out
}

// collapse folds the acquisition sub-commands into the single source_identity stage.
func collapse(calls []string) []string {
	out := []string{}
	for _, c := range calls {
		if c == "source_identity" && len(out) > 0 && out[len(out)-1] == "source_identity" {
			continue
		}
		out = append(out, c)
	}
	return out
}
func injectUnsafe(res *process.Result, err *error, kind string) {
	switch kind {
	case "cleanup":
		res.CleanupComplete = false
	case "capture":
		res.CaptureComplete = false
	case "timeout":
		res.TimedOut = true
	case "overflow":
		res.Overflow = true
	case "ordinary":
		res.ExitCode = 9
	}
	*err = errors.New("injected " + kind)
}

func TestIdentityAndNativePolicy(t *testing.T) {
	if safeID.MatchString("../x") || safeID.MatchString("a/b") || !safeID.MatchString("run_1") {
		t.Fatal("identifier policy")
	}
	for _, c := range []struct {
		want, os, native string
		emu, ok          bool
	}{{"amd64", "windows", "amd64", false, true}, {"arm64", "windows", "amd64", false, false}, {"amd64", "linux", "amd64", false, false}, {"arm64", "windows", "arm64", true, false}} {
		got, _ := nativeQuery(c.want, c.os, c.native, c.emu)
		if got != c.ok {
			t.Fatalf("native policy %+v got %t", c, got)
		}
	}
}
func TestEnvironmentBuilderRejectsCredentialsAndHooks(t *testing.T) {
	if e := validateParentEnv([]string{"Path=C:\\Windows", "SYSTEMROOT=C:\\Windows", "TEMP=C:\\Temp"}); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"GITHUB_TOKEN", "Gh_Token", "ACTIONS_ID_TOKEN_REQUEST_URL", "SOURCE_READ_01", "GOFLAGS", "GOENV", "SSH_PRIVATE_KEY", "HTTPS_PROXY", "GIT_ASKPASS", "GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "ALL_PROXY"} {
		if validateParentEnv([]string{"PATH=x", k + "=sentinel"}) == nil {
			t.Fatalf("accepted %s", k)
		}
	}
	r := Runner{result: t.TempDir()}
	env := r.childEnv()
	if _, e := process.Environment(env); e != nil {
		t.Fatal(e)
	}
	for k := range env {
		if !map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "TEMP": true, "TMP": true, "HOME": true, "USERPROFILE": true, "GOCACHE": true, "GOMODCACHE": true}[k] {
			t.Fatalf("child environment key %s outside admitted set", k)
		}
	}
}
func TestDiagnosticRequiresRunAndTerminal(t *testing.T) {
	d := t.TempDir()
	cases := map[string]bool{"": false, "not-json\n": false, "{\"Action\":\"run\",\"Test\":\"TestTrustedExecutableDiagnostic\"}\n": false, "{\"Action\":\"run\",\"Test\":\"TestTrustedExecutableDiagnostic\"}\n{\"Action\":\"pass\",\"Test\":\"TestTrustedExecutableDiagnostic\"}\n": false, "{\"Action\":\"run\",\"Test\":\"TestTrustedExecutableDiagnostic\"}\n{\"Action\":\"output\",\"Test\":\"TestTrustedExecutableDiagnostic\",\"Output\":\"tool=git exists=true no_links=true assessment=true phase=1 trusted_executable=true\"}\n{\"Action\":\"output\",\"Test\":\"TestTrustedExecutableDiagnostic\",\"Output\":\"tool=ssh-keygen exists=true no_links=true assessment=true phase=1 trusted_executable=true\"}\n{\"Action\":\"pass\",\"Test\":\"TestTrustedExecutableDiagnostic\"}\n": true}
	n := 0
	for i, v := range cases {
		n++
		p := filepath.Join(d, fmt.Sprintf("case-%d", n))
		_ = os.WriteFile(p, []byte(i), 0600)
		r := Runner{}
		_, got := r.diagnosticRecords(p)
		if got != v {
			t.Fatalf("diagnostic result mismatch %q", i)
		}
	}
}
func TestOrchestratedFailureAndPendingCleanup(t *testing.T) {
	e := newAcq(t)
	e.hook = func(name, sub string, res *process.Result, err *error) {
		if name == "go_test" {
			injectUnsafe(res, err, "ordinary")
		}
	}
	e.r.stages()
	if len(e.r.L.Stages) != 7 {
		t.Fatalf("missing stage rows: %d", len(e.r.L.Stages))
	}
	if e.r.L.Stages[3].Outcome == nil || e.r.L.Stages[3].Outcome.ExitCode != 9 || e.r.L.Stages[4].State != "PASS" {
		t.Fatalf("ordinary failure did not continue: %+v", e.r.L.Stages)
	}
	e.r.setVerdict()
	if e.r.L.TestVerdict != "FAIL" || e.r.L.OwnerCleanup != "PENDING" {
		t.Fatalf("aggregate %+v", e.r.L)
	}
}
func TestUnsafeCleanupBlocksDescendants(t *testing.T) {
	e := newAcq(t)
	e.hook = func(name, sub string, res *process.Result, err *error) {
		res.CaptureComplete, res.CleanupComplete = false, false
		*err = errors.New("capture")
	}
	e.r.stages()
	if len(e.calls) != 1 {
		t.Fatalf("commands launched after unsafe first acquisition command: %v", e.gitCalls())
	}
	for _, s := range e.r.L.Stages[2:] {
		if s.State != "BLOCKED" {
			t.Fatalf("unsafe stage ran: %+v", s)
		}
	}
}
func TestLedgerExclusiveNoReuse(t *testing.T) {
	d := t.TempDir()
	r := Runner{result: d, L: Ledger{Schema: 1, TestVerdict: "INCOMPLETE"}}
	if e := r.publish(); e != nil {
		t.Fatal(e)
	}
	if e := r.publish(); e == nil {
		t.Fatal("reused ledger accepted")
	}
}
func TestTrustFailureBlocksDescendants(t *testing.T) {
	e := newAcq(t)
	e.hook = func(name, sub string, res *process.Result, err *error) {
		if name == "trusted_tool_diagnostic" {
			injectUnsafe(res, err, "ordinary")
		}
	}
	e.r.stages()
	if got := collapse(e.calls); !reflect.DeepEqual(got, []string{"source_identity", "trusted_tool_diagnostic"}) {
		t.Fatalf("descendants ran after trust fail: %v", got)
	}
	for _, s := range e.r.L.Stages[3:] {
		if s.State != "BLOCKED" {
			t.Fatalf("stage not blocked %+v", s)
		}
	}
}
func TestClockReservesFinalizationAndLedgerFailures(t *testing.T) {
	d := t.TempDir()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := Runner{A: Args{Deadline: now.Add(time.Minute).Format(time.RFC3339)}, Now: func() time.Time { return now }, result: d, L: Ledger{Stages: []Stage{{Name: "native_host", State: "PASS"}, {Name: "source_identity", State: "PASS"}, {Name: "trusted_tool_diagnostic", State: "PASS"}}}}
	r.command("late", "/bin/true", nil, time.Minute, false, false)
	if r.L.Stages[3].State != "BLOCKED" || r.L.Stages[3].Reason != "FINALIZATION_RESERVE" {
		t.Fatalf("no reserve: %+v", r.L.Stages)
	}
	if e := os.WriteFile(filepath.Join(d, "ledger.json.tmp"), []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	r.L = Ledger{TestVerdict: "FAIL"}
	if r.publish() == nil {
		t.Fatal("accepted existing temp ledger")
	}
	if _, e := os.Stat(filepath.Join(d, "ledger.json")); !os.IsNotExist(e) {
		t.Fatal("stale published ledger exists")
	}
}
func TestArgsValidation(t *testing.T) {
	e := newAcq(t)
	base := e.r.A
	base.Root, base.TrustedBase, base.Receipt, base.Go, base.Node, base.Git = "/tmp/b/kd-windows-experiment/17-1-amd64", "/tmp/b", "/tmp/r", "/tmp/go", "/tmp/node", "/tmp/git"
	if err := validateArgs(base); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Args){
		"traversal":           func(a *Args) { a.Root = "/tmp/../x" },
		"no base":             func(a *Args) { a.TrustedBase = "" },
		"base volume":         func(a *Args) { a.TrustedBase = "/" },
		"base unclean":        func(a *Args) { a.TrustedBase = "/tmp/b/../b" },
		"root not under base": func(a *Args) { a.TrustedBase = "/tmp/other" },
		"root too deep":       func(a *Args) { a.Root = "/tmp/b/kd-windows-experiment/x/17-1-amd64" },
		"repo":                func(a *Args) { a.ID.Repo = "Moh-Bakr/other" },
		"git hash":            func(a *Args) { a.GitSHA256 = "" },
		"manifest":            func(a *Args) { a.ManifestSHA256 = "xyz" },
		"binary":              func(a *Args) { a.BinarySHA256 = strings.ToUpper(a.BinarySHA256) },
		"inventory":           func(a *Args) { a.InventorySHA256 = a.InventorySHA256[:63] },
		"git version":         func(a *Args) { a.GitVersion = "git version 2.51.0; rm" },
	}
	for name, m := range mut {
		a := base
		m(&a)
		if validateArgs(a) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
func TestVerdictSeparatesTestsFromOwnerCleanup(t *testing.T) {
	r := Runner{L: Ledger{OwnerCleanup: "PENDING", Stages: []Stage{{Name: "all", State: "PASS"}}}}
	r.setVerdict()
	if r.L.TestVerdict != "PASS" || r.L.Overall != "PENDING_OWNER_CLEANUP" || r.L.OwnerCleanup != "PENDING" {
		t.Fatalf("pass verdict %+v", r.L)
	}
	r.L.Stages = append(r.L.Stages, Stage{Name: "blocked", State: "BLOCKED"})
	r.setVerdict()
	if r.L.TestVerdict != "FAIL" || r.L.Overall != "FAIL" || r.L.OwnerCleanup != "PENDING" {
		t.Fatalf("failure verdict %+v", r.L)
	}
}
func TestNoLinkResultPathAndTruncatedCapture(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if e := os.Mkdir(real, 0700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(base, "link")
	if e := os.Symlink(real, link); e != nil {
		t.Skip("symlink unavailable")
	}
	if _, e := process.SafePath(link, "."); e == nil {
		t.Fatal("reparse/symlink result accepted")
	}
	p := filepath.Join(base, "large")
	_ = os.WriteFile(p, []byte(strings.Repeat("x", 1025)), 0600)
	if _, e := readBounded(p, 1024); e == nil {
		t.Fatal("truncated capture accepted")
	}
}

func diagnosticJSON(action, output string) string {
	v := map[string]string{"Action": action, "Test": "TestTrustedExecutableDiagnostic"}
	if output != "" {
		v["Output"] = output
	}
	b, _ := json.Marshal(v)
	return string(b) + "\n"
}
func successfulDiagnostic() string {
	return diagnosticJSON("run", "") + diagnosticJSON("output", "tool=git exists=true no_links=true assessment=true phase=1 trusted_executable=true") + diagnosticJSON("output", "tool=ssh-keygen exists=true no_links=true assessment=true phase=2 trusted_executable=true") + diagnosticJSON("pass", "")
}

// fixtureRunner keeps the revision 3 scheduler tests: target selects one stage
// and injects an unsafe or ordinary outcome.
func fixtureRunner(t *testing.T, target string, unsafe string, ordinary bool) (*Runner, *acqEnv) {
	t.Helper()
	e := newAcq(t)
	e.hook = func(name, sub string, res *process.Result, err *error) {
		if name == target {
			if ordinary {
				injectUnsafe(res, err, "ordinary")
			} else {
				injectUnsafe(res, err, unsafe)
			}
		}
	}
	return e.r, e
}
func TestUnsafeVetAndBuildOutcomesStopEveryDescendant(t *testing.T) {
	for _, target := range []string{"go_vet", "go_build"} {
		for _, kind := range []string{"cleanup", "capture", "timeout", "overflow"} {
			t.Run(target+"_"+kind, func(t *testing.T) {
				r, e := fixtureRunner(t, target, kind, false)
				r.stages()
				want := []string{"source_identity", "trusted_tool_diagnostic", "go_test", "go_vet"}
				if target == "go_build" {
					want = append(want, "go_build")
				}
				if got := collapse(e.calls); !reflect.DeepEqual(got, want) {
					t.Fatalf("descendant process launched: calls=%v", got)
				}
				for _, s := range r.L.Stages {
					if s.Name == "go_build" && target == "go_vet" || s.Name == "planner" {
						if s.State != "BLOCKED" || s.Outcome != nil {
							t.Fatalf("descendant not blocked: %+v", s)
						}
					}
				}
			})
		}
	}
}
func TestOrdinaryVetAndBuildFailureContinueWhenOwned(t *testing.T) {
	for _, target := range []string{"go_vet", "go_build"} {
		t.Run(target, func(t *testing.T) {
			r, e := fixtureRunner(t, target, "", true)
			r.stages()
			want := []string{"source_identity", "trusted_tool_diagnostic", "go_test", "go_vet", "go_build", "planner_deps", "planner"}
			if got := collapse(e.calls); !reflect.DeepEqual(got, want) {
				t.Fatalf("ordinary failure continuation=%v, want %v", got, want)
			}
		})
	}
}
func TestNativeQueryOutcomeIsRetainedAndBlocksSourceOnFailure(t *testing.T) {
	now := time.Now()
	bad := []struct {
		name string
		res  process.Result
	}{{"exit", process.Result{ExitCode: 7, ExitObserved: true, CaptureComplete: true, CleanupComplete: true, Signal: "exit", Started: now, Ended: now}}, {"capture", process.Result{ExitCode: 0, ExitObserved: true, CaptureComplete: false, CleanupComplete: true, Started: now, Ended: now}}, {"cleanup", process.Result{ExitCode: 0, ExitObserved: true, CaptureComplete: true, CleanupComplete: false, Started: now, Ended: now}}, {"timeout", process.Result{ExitCode: 124, ExitObserved: true, CaptureComplete: true, CleanupComplete: true, TimedOut: true, Started: now, Ended: now}}, {"overflow", process.Result{ExitCode: 0, ExitObserved: true, CaptureComplete: true, CleanupComplete: true, Overflow: true, Started: now, Ended: now}}}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			e := newAcq(t)
			e.r.Native = func(*Runner) NativeCheck {
				return NativeCheck{Allowed: false, Reason: "NATIVE_QUERY_FAILED", Commanded: true, Result: tc.res, Err: errors.New("native query")}
			}
			e.r.stages()
			host := e.r.L.Stages[0]
			if host.Outcome == nil {
				t.Fatal("launched query outcome missing")
			}
			if host.Outcome.ExitCode != tc.res.ExitCode || host.Outcome.Interrupted != tc.res.Interrupted || host.Outcome.ExitObserved != tc.res.ExitObserved || host.Outcome.Signal != tc.res.Signal || host.Outcome.TimedOut != tc.res.TimedOut || host.Outcome.Overflow != tc.res.Overflow || host.Outcome.CaptureComplete != tc.res.CaptureComplete || host.Outcome.CleanupComplete != tc.res.CleanupComplete || !host.Outcome.Started.Equal(tc.res.Started) || !host.Outcome.Ended.Equal(tc.res.Ended) {
				t.Fatalf("native original outcome lost: %+v", host.Outcome)
			}
			if len(e.calls) != 0 || e.r.L.Stages[1].State != "BLOCKED" || e.r.L.Stages[1].Outcome != nil || len(e.r.L.Stages[1].Subrecords) != 0 {
				t.Fatalf("acquisition was not refused: calls=%d stages=%+v", len(e.calls), e.r.L.Stages)
			}
			if _, err := os.Lstat(filepath.Join(e.root, "source")); !os.IsNotExist(err) {
				t.Fatal("source directory created after native refusal")
			}
		})
	}
}
func TestNativeSuccessfulQueryOutcomeIsRetainedBeforeSource(t *testing.T) {
	started := time.Date(2026, 2, 3, 4, 5, 6, 7, time.UTC)
	ended := started.Add(37 * time.Millisecond)
	res := process.Result{ExitCode: 0, ExitObserved: true, CaptureComplete: true, CleanupComplete: true, Started: started, Ended: ended, StdoutPath: filepath.Join(t.TempDir(), "native.stdout"), StderrPath: filepath.Join(t.TempDir(), "native.stderr")}
	r, e := fixtureRunner(t, "", "", false)
	r.Native = func(*Runner) NativeCheck { return NativeCheck{Allowed: true, Commanded: true, Result: res} }
	r.stages()
	host := r.L.Stages[0]
	if host.State != "PASS" || host.Outcome == nil {
		t.Fatalf("successful query evidence missing: %+v", host)
	}
	got := host.Outcome
	if got.ExitCode != res.ExitCode || got.Interrupted != res.Interrupted || got.ExitObserved != res.ExitObserved || got.Signal != res.Signal || got.TimedOut != res.TimedOut || got.Overflow != res.Overflow || got.CaptureComplete != res.CaptureComplete || got.CleanupComplete != res.CleanupComplete || !got.Started.Equal(res.Started) || !got.Ended.Equal(res.Ended) || got.Stdout != res.StdoutPath || got.Stderr != res.StderrPath {
		t.Fatalf("native successful process result changed: got=%+v want=%+v", got, res)
	}
	if len(e.calls) == 0 || e.calls[0] != "source_identity" || e.subs[0] != "--version" {
		t.Fatalf("source stage did not follow successful native admission: %v", e.calls)
	}
}
func TestNativeNoCommandHasNoFabricatedOutcome(t *testing.T) {
	e := newAcq(t)
	e.r.Native = func(*Runner) NativeCheck { return NativeCheck{Allowed: false, Reason: "OS_MISMATCH", Commanded: false} }
	e.r.stages()
	if e.r.L.Stages[0].Outcome != nil || e.r.L.Stages[0].Reason != "OS_MISMATCH" || len(e.calls) != 0 || e.r.L.Stages[1].State != "BLOCKED" {
		t.Fatalf("no-command evidence fabricated or source launched: %+v", e.r.L.Stages)
	}
}
func TestFailedDiagnosticKeepsSafeDuplicateObservationsAndBlocks(t *testing.T) {
	git := "tool=git exists=false no_links=true assessment=false phase=3 trusted_executable=false"
	ssh := "tool=ssh-keygen exists=true no_links=true assessment=true phase=4 trusted_executable=true"
	capture := diagnosticJSON("run", "") + diagnosticJSON("output", git) + diagnosticJSON("output", git) + diagnosticJSON("output", ssh) + diagnosticJSON("fail", "")
	e := newAcq(t)
	e.hook = func(name, sub string, res *process.Result, err *error) {
		if name == "trusted_tool_diagnostic" {
			_ = os.WriteFile(res.StdoutPath, []byte(capture), 0600)
			injectUnsafe(res, err, "ordinary")
			res.ExitCode = 1
		}
	}
	e.r.stages()
	d := e.r.L.Stages[2]
	if d.State != "FAIL" || d.Outcome == nil || len(d.Outcome.SafeDiagnostic) != 3 || d.Outcome.SafeDiagnostic[0] != d.Outcome.SafeDiagnostic[1] || !strings.Contains(d.Outcome.SafeDiagnostic[0], "phase=3") || !strings.Contains(d.Outcome.SafeDiagnostic[2], "phase=4") {
		t.Fatalf("safe failed observations lost: %+v", d)
	}
	if e.r.L.Stages[3].State != "BLOCKED" {
		t.Fatalf("source tests ran after trust failure: %+v", e.r.L.Stages)
	}
	e.r.setVerdict()
	if e.r.L.TestVerdict != "FAIL" || e.r.L.OwnerCleanup != "PENDING" {
		t.Fatalf("bad aggregate: %+v", e.r.L)
	}
}
func TestConflictingOrMalformedDiagnosticPreservesEarlierRows(t *testing.T) {
	good := "tool=git exists=true no_links=true assessment=true phase=1 trusted_executable=true"
	for _, tail := range []string{diagnosticJSON("output", "tool=git exists=false no_links=true assessment=false phase=2 trusted_executable=false"), "not-json\n"} {
		p := filepath.Join(t.TempDir(), "stdout")
		_ = os.WriteFile(p, []byte(diagnosticJSON("run", "")+diagnosticJSON("output", good)+tail), 0600)
		r := Runner{}
		rows, ok := r.diagnosticRecords(p)
		if ok || len(rows) != 1 || !strings.Contains(rows[0], "phase=1") {
			t.Fatalf("earlier safe row erased or conflict accepted: %#v %t", rows, ok)
		}
	}
}

// ---------------------------------------------------------------------------
// Revision 4: fixed anonymous public acquisition inside source_identity.
// ---------------------------------------------------------------------------

func TestAcquisitionHappyPathUsesFixedIsolatedGit(t *testing.T) {
	e := newAcq(t)
	e.r.stages()
	st := e.stage("source_identity")
	if st.State != "PASS" || st.Reason != "" || st.Outcome != nil {
		t.Fatalf("source_identity %+v", st)
	}
	names := []string{}
	for _, s := range st.Subrecords {
		names = append(names, s.Name)
		if s.State != "PASS" {
			t.Fatalf("subrecord %+v", s)
		}
		isProc := s.Name != "tree_inspection" && s.Name != "worktree_verification"
		if isProc != (s.Outcome != nil) {
			t.Fatalf("original outcome retention wrong for %s", s.Name)
		}
	}
	if !reflect.DeepEqual(names, acquisitionSteps) {
		t.Fatalf("subrecords %v", names)
	}
	wantSubs := []string{"--version", "init", "fetch", "rev-parse", "ls-tree", "checkout", "rev-parse", "status"}
	if got := e.gitCalls(); !reflect.DeepEqual(got, wantSubs) {
		t.Fatalf("git sequence %v want %v", got, wantSubs)
	}
	if e.r.source != filepath.Join(e.root, "source") {
		t.Fatalf("stage cwd not switched after verification: %s", e.r.source)
	}
	last := e.specs[len(e.specs)-1]
	if last.Root != e.r.source {
		t.Fatalf("later stages not run in verified source: %s", last.Root)
	}
	template := filepath.ToSlash(filepath.Join(e.root, "git-template"))
	hooks := filepath.ToSlash(filepath.Join(e.root, "git-hooks"))
	for _, d := range []string{template, hooks} {
		ents, err := os.ReadDir(filepath.FromSlash(d))
		if err != nil || len(ents) != 0 {
			t.Fatalf("template/hooks directory must be empty and driver-owned: %v %v", err, ents)
		}
	}
	required := []string{"core.hooksPath=" + hooks, "credential.helper=", "core.askPass=", "protocol.allow=never", "protocol.https.allow=always", "http.followRedirects=false", "http.sslVerify=true", "http.proxy=", "http.extraHeader=", "core.fsmonitor=false", "fetch.recurseSubmodules=false", "gc.auto=0", "transfer.fsckObjects=true"}
	urls := 0
	for i, s := range e.specs {
		if e.calls[i] != "source_identity" {
			continue
		}
		if s.Argv[0] != "/fake/git" || s.Root != filepath.Join(e.root, "source") || s.Cwd != "." {
			t.Fatalf("spec %+v", s)
		}
		cfg := map[string]bool{}
		for j := 1; j+1 < len(s.Argv) && s.Argv[j] == "-c"; j += 2 {
			cfg[s.Argv[j+1]] = true
		}
		for _, k := range required {
			if !cfg[k] {
				t.Fatalf("%s missing config %s", e.subs[i], k)
			}
		}
		for _, a := range s.Argv {
			if strings.Contains(a, "ssh") || strings.Contains(a, "git@") || strings.HasPrefix(a, "http://") || a == "--recurse-submodules" {
				t.Fatalf("forbidden argument %q", a)
			}
			if strings.Contains(a, "://") {
				urls++
				if a != acquisitionURL {
					t.Fatalf("unexpected URL %q", a)
				}
			}
		}
		for k := range s.Env {
			if !map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "TEMP": true, "TMP": true, "HOME": true, "USERPROFILE": true, "GOCACHE": true, "GOMODCACHE": true}[k] {
				t.Fatalf("environment key %s", k)
			}
		}
		pe, err := process.Environment(s.Env)
		if err != nil {
			t.Fatal(err)
		}
		joined := "\n" + strings.Join(pe, "\n") + "\n"
		for _, must := range []string{"\nGIT_CONFIG_NOSYSTEM=1\n", "\nGIT_CONFIG_GLOBAL=" + os.DevNull + "\n", "\nGIT_TERMINAL_PROMPT=0\n"} {
			if !strings.Contains(joined, must) {
				t.Fatalf("isolation variable absent: %s", must)
			}
		}
		for _, k := range []string{"GITHUB", "GH_", "ACTIONS", "SSH", "GIT_ASKPASS", "GIT_SSH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"} {
			if strings.Contains(strings.ToUpper(joined), "\n"+k) {
				t.Fatalf("ambient variable %s reaches git", k)
			}
		}
	}
	if urls != 1 {
		t.Fatalf("fetch URL appeared %d times", urls)
	}
	var fetch process.Spec
	for i, s := range e.specs {
		if e.subs[i] == "fetch" {
			fetch = s
		}
	}
	tail := fetch.Argv[len(fetch.Argv)-6:]
	if !reflect.DeepEqual(tail, []string{"fetch", "--no-tags", "--depth=1", "--no-recurse-submodules", "https://github.com/Moh-Bakr/kd-ci-windows-experiment-1128.git", fixtureSHA}) {
		t.Fatalf("fixed fetch argv %v", tail)
	}
	for _, d := range collapse(e.calls) {
		if d == "unknown" {
			t.Fatal("unclassified command")
		}
	}
	e.r.setVerdict()
	if e.r.L.TestVerdict != "PASS" || e.r.L.OwnerCleanup != "PENDING" || e.r.L.Overall != "PENDING_OWNER_CLEANUP" {
		t.Fatalf("cleanup must remain pending: %+v", e.r.L)
	}
}

func TestAcquisitionRefusalsBlockDependentStagesAndMaterialization(t *testing.T) {
	huge := fmt.Sprintf("100644 blob %s %7d\tbig.bin", strings.Repeat("e", 40), 5<<20)
	rec := func(mode, typ, path string) string {
		return fmt.Sprintf("%s %s %s %7d\t%s", mode, typ, strings.Repeat("e", 40), 1, path)
	}
	cases := []struct {
		name, reason, lastSub string
		prep                  func(*acqEnv)
	}{
		{"git version mismatch", "GIT_VERSION_MISMATCH", "--version", func(e *acqEnv) { e.version = "git version 2.40.0.windows.1" }},
		{"init fails", "ACQUISITION_PROCESS_FAILED", "init", func(e *acqEnv) { e.hook = failSub("init") }},
		{"fetch fails", "ACQUISITION_PROCESS_FAILED", "fetch", func(e *acqEnv) { e.hook = failSub("fetch") }},
		{"FETCH_HEAD resolves to another commit", "FETCH_HEAD_MISMATCH", "rev-parse", func(e *acqEnv) { s := strings.Repeat("f", 40) + "\n"; e.fetchOut = &s }},
		{"FETCH_HEAD output has extra identity", "FETCH_HEAD_MISMATCH", "rev-parse", func(e *acqEnv) { s := fixtureSHA + "\n" + strings.Repeat("f", 40) + "\n"; e.fetchOut = &s }},
		{"FETCH_HEAD empty", "FETCH_HEAD_MISMATCH", "rev-parse", func(e *acqEnv) { s := ""; e.fetchOut = &s }},
		{"FETCH_HEAD file has two lines", "FETCH_HEAD_FILE_MISMATCH", "rev-parse", func(e *acqEnv) {
			s := fixtureSHA + "\t\tx\n" + strings.Repeat("f", 40) + "\tnot-for-merge\ty\n"
			e.fhFile = &s
		}},
		{"FETCH_HEAD file other commit", "FETCH_HEAD_FILE_MISMATCH", "rev-parse", func(e *acqEnv) { s := strings.Repeat("f", 40) + "\t\tx\n"; e.fhFile = &s }},
		{"tree output overflow", "ACQUISITION_PROCESS_FAILED", "ls-tree", func(e *acqEnv) { e.hook = unsafeSub("ls-tree", "overflow") }},
		{"tree output empty", "TREE_OUTPUT_MALFORMED", "ls-tree", func(e *acqEnv) { s := ""; e.treeOut = &s }},
		{"tree truncated record", "TREE_OUTPUT_MALFORMED", "ls-tree", func(e *acqEnv) { s := "100644 blob abc"; e.treeOut = &s }},
		{"tree symlink", "TREE_SYMLINK_REFUSED", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("120000", "blob", "link")} }},
		{"tree gitlink", "TREE_GITLINK_REFUSED", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("160000", "commit", "vendor/sub")} }},
		{"tree nonregular mode", "TREE_NONREGULAR_REFUSED", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100664", "blob", "odd")} }},
		{"tree reserved device name", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "docs/CON.txt")} }},
		{"tree colon stream", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "a:b")} }},
		{"tree trailing dot", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "dir./x")} }},
		{"tree dotdot", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "a/../b")} }},
		{"tree dot git", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "x/.GIT/config")} }},
		{"tree short name", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "GIT~1/x")} }},
		{"tree non-git short name", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "ABCDEF~1.TXT")} }},
		{"tree gitmodules", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", ".gitmodules")} }},
		{"tree absolute path", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "/etc/x")} }},
		{"tree backslash", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", `a\b`)} }},
		{"tree case alias file", "TREE_CASE_ALIAS", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "readme.md")} }},
		{"tree case alias directory", "TREE_CASE_ALIAS", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "Internal/process/q.go")} }},
		{"tree unlisted file", "TREE_UNLISTED_PATH", "ls-tree", func(e *acqEnv) { e.extra = []string{rec("100644", "blob", "extra/new.go")} }},
		{"tree missing inventory file", "TREE_INVENTORY_MISSING", "ls-tree", func(e *acqEnv) { delete(e.files, "README.md") }},
		{"tree oversize file", "TREE_FILE_TOO_LARGE", "ls-tree", func(e *acqEnv) { e.extra = []string{huge}; e.r.inv.Files["big.bin"] = strings.Repeat("0", 64) }},
		{"tree too many files", "TREE_FILE_COUNT", "ls-tree", func(e *acqEnv) { e.r.inv.Limits.MaxFiles = 3 }},
		{"tree total too large", "TREE_TOTAL_TOO_LARGE", "ls-tree", func(e *acqEnv) { e.r.inv.Limits.MaxTotalBytes = 20 }},
		{"tree path too long", "TREE_UNSAFE_PATH", "ls-tree", func(e *acqEnv) { e.r.inv.Limits.MaxPathBytes = 10 }},
		{"checkout fails", "ACQUISITION_PROCESS_FAILED", "checkout", func(e *acqEnv) { e.hook = failSub("checkout") }},
		{"HEAD resolves elsewhere", "HEAD_MISMATCH", "rev-parse", func(e *acqEnv) { s := strings.Repeat("f", 40) + "\n"; e.headOut = &s }},
		{"HEAD is a branch not detached", "HEAD_MISMATCH", "rev-parse", func(e *acqEnv) { s := "ref: refs/heads/main\n"; e.headFile = &s }},
		{"status reports a dirty tracked file", "WORKTREE_NOT_CLEAN", "status", func(e *acqEnv) { e.status = " M go.mod\x00" }},
		{"status reports untracked file", "WORKTREE_NOT_CLEAN", "status", func(e *acqEnv) { e.status = "?? stray.txt\x00" }},
		{"unconfirmed status process", "ACQUISITION_PROCESS_FAILED", "status", func(e *acqEnv) { e.hook = unsafeSub("status", "cleanup") }},
		{"worktree untracked file", "WORKTREE_UNEXPECTED_FILE", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.WriteFile(filepath.Join(d, "stray.txt"), []byte("x"), 0600) }
		}},
		{"worktree ignored stray file", "WORKTREE_UNEXPECTED_FILE", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.WriteFile(filepath.Join(d, ".hidden-ignored"), []byte("x"), 0600) }
		}},
		{"worktree missing file", "WORKTREE_FILE_MISSING", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.Remove(filepath.Join(d, "README.md")) }
		}},
		{"worktree extra directory", "WORKTREE_UNEXPECTED_DIRECTORY", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.Mkdir(filepath.Join(d, "emptydir"), 0700) }
		}},
		{"worktree symlink", "WORKTREE_ENTRY_REFUSED", "status", func(e *acqEnv) {
			e.mutate = func(d string) {
				_ = os.Remove(filepath.Join(d, "README.md"))
				_ = os.Symlink("go.mod", filepath.Join(d, "README.md"))
			}
		}},
		{"worktree modified bytes", "WORKTREE_HASH_MISMATCH", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.WriteFile(filepath.Join(d, "README.md"), []byte("READMe\n"), 0600) }
		}},
		{"worktree size changed", "WORKTREE_SIZE_MISMATCH", "status", func(e *acqEnv) {
			e.mutate = func(d string) { _ = os.WriteFile(filepath.Join(d, "README.md"), []byte("longer than before\n"), 0600) }
		}},
		{"deployed binary differs from bound hash", "BOUND_COPY_MISMATCH", "status", func(e *acqEnv) { e.files[amd64BinaryRepoPath] = "amd64-drivr" }},
		{"manifest copy differs", "BOUND_COPY_MISMATCH", "status", func(e *acqEnv) { e.files[manifestRepoPath] += " " }},
		{"inventory copy differs", "BOUND_COPY_MISMATCH", "status", func(e *acqEnv) { e.files[inventoryRepoPath] += " " }},
		{"scaffold map copy differs", "EXECUTABLE_MAP_COPY_MISMATCH", "status", func(e *acqEnv) { e.files[scaffoldMapPath] = "{}" }},
		{"manifest source hash differs from tree", "MANIFEST_SOURCE_MISMATCH", "status", func(e *acqEnv) { e.r.manifest.Source.GoModSHA256 = strings.Repeat("9", 64) }},
		{"root canonical map differs", "EXECUTABLE_MAP_MISMATCH", "status", func(e *acqEnv) { e.r.A.ID.ScaffoldSHA256 = strings.Repeat("9", 64) }},
		{"workflow bytes differ from inventory", "WORKTREE_HASH_MISMATCH", "status", func(e *acqEnv) { e.files[".github/workflows/windows-experiment.yml"] = "name: changed\n" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAcq(t)
			tc.prep(e)
			e.r.stages()
			st := e.stage("source_identity")
			if st.State != "FAIL" || st.Reason != tc.reason {
				t.Fatalf("stage %+v want reason %s", st, tc.reason)
			}
			if e.r.source != e.root {
				t.Fatal("unverified source adopted as working directory")
			}
			if len(st.Subrecords) != len(acquisitionSteps) {
				t.Fatalf("subrecord count %d", len(st.Subrecords))
			}
			if got := collapse(e.calls); !reflect.DeepEqual(got, []string{"source_identity"}) {
				t.Fatalf("dependent source stage ran: %v", got)
			}
			for _, s := range e.r.L.Stages[2:] {
				if s.State != "BLOCKED" || s.Outcome != nil {
					t.Fatalf("descendant not blocked: %+v", s)
				}
			}
			if got := e.gitCalls(); len(got) == 0 || got[len(got)-1] != tc.lastSub {
				t.Fatalf("last git command %v want %s", got, tc.lastSub)
			}
			sawFail := false
			for _, s := range st.Subrecords {
				if sawFail && (s.State != "BLOCKED" || s.Outcome != nil) {
					t.Fatalf("subrecord after failure: %+v", s)
				}
				if s.State == "FAIL" {
					sawFail = true
				}
			}
			if !sawFail {
				t.Fatalf("no failing subrecord: %+v", st.Subrecords)
			}
			if strings.HasPrefix(tc.reason, "TREE_") {
				for _, g := range e.gitCalls() {
					if g == "checkout" {
						t.Fatal("checkout launched after tree refusal")
					}
				}
				ents, _ := os.ReadDir(filepath.Join(e.root, "source"))
				if len(ents) != 1 || ents[0].Name() != ".git" {
					t.Fatalf("source materialized after tree refusal: %v", ents)
				}
			}
			e.r.setVerdict()
			if e.r.L.TestVerdict != "FAIL" || e.r.L.OwnerCleanup != "PENDING" {
				t.Fatalf("aggregate %+v", e.r.L)
			}
		})
	}
}
func failSub(sub string) func(string, string, *process.Result, *error) {
	return unsafeSub(sub, "ordinary")
}
func unsafeSub(sub, kind string) func(string, string, *process.Result, *error) {
	return func(name, s string, res *process.Result, err *error) {
		if name == "source_identity" && s == sub {
			injectUnsafe(res, err, kind)
		}
	}
}
func TestUnsafeAcquisitionOutcomesStopAllCommands(t *testing.T) {
	for _, sub := range []string{"--version", "init", "fetch", "rev-parse", "ls-tree", "checkout", "status"} {
		for _, kind := range []string{"cleanup", "capture", "timeout", "overflow"} {
			t.Run(sub+"_"+kind, func(t *testing.T) {
				e := newAcq(t)
				e.hook = unsafeSub(sub, kind)
				e.r.stages()
				got := e.gitCalls()
				if got[len(got)-1] != sub || len(collapse(e.calls)) != 1 {
					t.Fatalf("commands after unsafe %s/%s: %v %v", sub, kind, got, collapse(e.calls))
				}
				if e.r.safeOwned() {
					t.Fatal("unsafe acquisition outcome considered owned")
				}
				if st := e.stage("source_identity"); st.State != "FAIL" || e.r.source != e.root {
					t.Fatalf("stage %+v", st)
				}
			})
		}
	}
}
func TestAcquisitionDeadlineReserveStopsBeforeGit(t *testing.T) {
	e := newAcq(t)
	e.r.A.Deadline = time.Now().Add(30 * time.Second).Format(time.RFC3339)
	e.r.stages()
	st := e.stage("source_identity")
	if st.State != "FAIL" || st.Reason != "FINALIZATION_RESERVE" || len(e.calls) != 0 {
		t.Fatalf("%+v calls=%v", st, e.calls)
	}
}
func TestWorktreeVerificationRefusesLinkedGitMetadata(t *testing.T) {
	e := newAcq(t)
	src := filepath.Join(e.root, "source")
	_ = os.Mkdir(src, 0700)
	e.r.sourceDir = src
	if err := os.Symlink(src, filepath.Join(src, ".git")); err != nil {
		t.Skip("symlink unavailable")
	}
	if got := e.r.verifyWorktree(map[string]treeEntry{}); got != "GIT_METADATA_REFUSED" {
		t.Fatalf("got %q", got)
	}
}

func TestSafeRepoPathPolicy(t *testing.T) {
	good := []string{"a", "a/b.go", ".github/workflows/x.yml", "internal/process/process_windows.go", "go.mod", "a-b_c.d/e+f@1", ".gitignore", ".gitattributes", "a~b", "x~/y"}
	for _, p := range good {
		if !safeRepoPath(p, 120) {
			t.Fatalf("rejected %q", p)
		}
	}
	bad := []string{"", "/a", "a/", "a//b", "a/./b", "a/../b", "..", ".", "a b", "a\\b", "a:b", "a*", "a?", "a\"b", "a<b", "a|b", "ünï", "con", "CON.txt", "nul", "dir/Aux.go", "com1", "LPT9.x", "x.", "x/y.", ".git", "a/.GIT/b", ".gitmodules", "GIT~1", "ABCDEF~1.TXT", "a/b~2/c", "x~9", "a\x00b", "a\nb", strings.Repeat("a", 121)}
	for _, p := range bad {
		if safeRepoPath(p, 120) {
			t.Fatalf("accepted %q", p)
		}
	}
}
func TestCanonicalMapVector(t *testing.T) {
	m := map[string]string{"a/b.go": strings.Repeat("1", 64), "c.txt": strings.Repeat("2", 64), "A": strings.Repeat("3", 64)}
	b := canonicalMap(m)
	if string(b) != `{"A":"`+strings.Repeat("3", 64)+`","a/b.go":"`+strings.Repeat("1", 64)+`","c.txt":"`+strings.Repeat("2", 64)+`"}` {
		t.Fatalf("canonical form %s", b)
	}
	if sum(b) != "f7caf4b88ebaea3224e26c7fb07519b322638c0db4d973da67c8f7a3b391543a" {
		t.Fatal("canonical digest differs from independent vector")
	}
}

// ---------------------------------------------------------------------------
// Strict anonymous-acquisition receipt contract.
// ---------------------------------------------------------------------------

func validReceipt(e *acqEnv) Receipt {
	zero := 0
	a := e.r.A
	return Receipt{Schema: 2, Contract: contractID, AcquisitionMode: acquisitionMode, Identity: a.ID, Tools: map[string]string{"go": a.Go, "node": a.Node, "git": a.Git}, ResultRoot: a.Root, TrustedBase: a.TrustedBase, Deadline: a.Deadline,
		Bootstrap: BootstrapEvidence{Origin: bootstrapOrigin + a.ID.SHA + "/",
			Manifest: FileEvidence{Path: "bootstrap/bootstrap-binaries.json", SHA256: a.ManifestSHA256, Size: int64(len(e.manifestBytes))}, Driver: FileEvidence{Path: "bootstrap/driver.exe", SHA256: a.BinarySHA256, Size: int64(len(e.driverBytes))}, Inventory: FileEvidence{Path: "bootstrap/source-inventory.json", SHA256: a.InventorySHA256, Size: int64(len(e.invBytes))}},
		Credentials:      CredentialPolicy{CustomSecrets: &zero, SSHKey: "NOT_CREATED", DeployKey: "NOT_CREATED", EnvironmentSecret: "NOT_CREATED", StatusWrite: "NOT_CREATED", ChildTokenForwarding: "EXCLUDED"},
		BootstrapVerdict: "PASS", SourceVerification: "PENDING_DRIVER", OwnerCleanup: "PENDING", ProviderIdentityCleanup: "PENDING"}
}
func TestReceiptContractIsStrictAndVersioned(t *testing.T) {
	e := newAcq(t)
	good, _ := json.Marshal(validReceipt(e))
	write := func(b []byte) *Runner {
		p := filepath.Join(t.TempDir(), "bootstrap.json")
		_ = os.WriteFile(p, b, 0600)
		r := *e.r
		r.A.Receipt = p
		return &r
	}
	if err := write(good).validateReceipt(); err != nil {
		t.Fatalf("valid anonymous receipt refused: %v", err)
	}
	clone := func() map[string]any {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		return m
	}
	sub := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	mutations := map[string]func(map[string]any){
		"legacy key id":                 func(m map[string]any) { m["key_id"] = "key-1" },
		"legacy owner evidence":         func(m map[string]any) { m["owner_evidence"] = map[string]any{"status": "success"} },
		"legacy owner cleanup VERIFIED": func(m map[string]any) { m["owner_cleanup"] = "VERIFIED" },
		"unknown extra field":           func(m map[string]any) { m["extra"] = 1 },
		"schema 1":                      func(m map[string]any) { m["schema_version"] = 1 },
		"contract":                      func(m map[string]any) { m["contract"] = "other" },
		"mode ssh":                      func(m map[string]any) { m["acquisition_mode"] = "ssh_deploy_key" },
		"missing mode":                  func(m map[string]any) { delete(m, "acquisition_mode") },
		"missing credentials":           func(m map[string]any) { delete(m, "credentials") },
		"custom secrets 1":              func(m map[string]any) { sub(m, "credentials")["custom_secrets"] = 1 },
		"custom secrets omitted":        func(m map[string]any) { delete(sub(m, "credentials"), "custom_secrets") },
		"ssh key created":               func(m map[string]any) { sub(m, "credentials")["ssh_key"] = "CREATED" },
		"deploy key empty claim":        func(m map[string]any) { sub(m, "credentials")["deploy_key"] = "" },
		"status write":                  func(m map[string]any) { sub(m, "credentials")["status_write"] = "USED" },
		"token forwarded":               func(m map[string]any) { sub(m, "credentials")["child_token_forwarding"] = "FORWARDED" },
		"source verified in advance":    func(m map[string]any) { m["source_verification"] = "PASS" },
		"bootstrap verdict":             func(m map[string]any) { m["bootstrap_verdict"] = "FAIL" },
		"provider cleanup verified":     func(m map[string]any) { m["provider_identity_cleanup"] = "VERIFIED" },
		"provider cleanup missing":      func(m map[string]any) { delete(m, "provider_identity_cleanup") },
		"origin branch not commit":      func(m map[string]any) { sub(m, "bootstrap")["origin"] = bootstrapOrigin + "main/" },
		"origin other host": func(m map[string]any) {
			sub(m, "bootstrap")["origin"] = "https://example.invalid/" + e.r.A.ID.SHA + "/"
		},
		"driver hash":        func(m map[string]any) { sub(sub(m, "bootstrap"), "driver")["sha256"] = strings.Repeat("0", 64) },
		"manifest size zero": func(m map[string]any) { sub(sub(m, "bootstrap"), "manifest")["size"] = 0 },
		"inventory oversize": func(m map[string]any) { sub(sub(m, "bootstrap"), "inventory")["size"] = maxSmallBootstrap + 1 },
		"driver path":        func(m map[string]any) { sub(sub(m, "bootstrap"), "driver")["path"] = "../driver.exe" },
		"identity run":       func(m map[string]any) { sub(m, "identity")["run_id"] = "18" },
		"extra tool":         func(m map[string]any) { sub(m, "tools")["ssh"] = "/usr/bin/ssh" },
		"deadline":           func(m map[string]any) { m["deadline"] = "2000-01-01T00:00:00Z" },
		"result root":        func(m map[string]any) { m["result_root"] = "/elsewhere" },
	}
	for name, mut := range mutations {
		m := clone()
		mut(m)
		b, _ := json.Marshal(m)
		if write(b).validateReceipt() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if write(append(append([]byte{}, good...), []byte(" {}")...)).validateReceipt() == nil {
		t.Fatal("trailing JSON accepted")
	}
	if write([]byte("{}")).validateReceipt() == nil || write(nil).validateReceipt() == nil {
		t.Fatal("empty receipt accepted")
	}
	// Reserve: a valid receipt too close to the deadline is still refused.
	late := write(good)
	late.Now = func() time.Time { return mustTime(e.r.A.Deadline).Add(-30 * time.Second) }
	if late.validateReceipt() == nil {
		t.Fatal("receipt accepted inside finalization reserve")
	}
}

// ---------------------------------------------------------------------------
// Bootstrap file verification, manifest and inventory contracts.
// ---------------------------------------------------------------------------

func writeBootstrap(t *testing.T, e *acqEnv) (string, *Runner) {
	t.Helper()
	dir := filepath.Join(e.root, bootstrapDirName)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string][]byte{manifestFileName: e.manifestBytes, inventoryFileName: e.invBytes, driverFileName: e.driverBytes} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := *e.r
	r.inv, r.manifest = Inventory{}, Manifest{}
	r.Self = func() (string, error) { return filepath.Join(dir, driverFileName), nil }
	return dir, &r
}
func TestBootstrapFilesAreReverifiedBeforeAnyStage(t *testing.T) {
	e := newAcq(t)
	dir, r := writeBootstrap(t, e)
	if err := r.validateBootstrap(); err != nil {
		t.Fatal(err)
	}
	if len(r.inv.Files) == 0 || r.manifest.Schema != 2 {
		t.Fatal("verified contracts not retained")
	}
	reset := func(name string, content []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(label string, mod func(), restore func()) {
		t.Helper()
		mod()
		if r.validateBootstrap() == nil {
			t.Fatalf("%s accepted", label)
		}
		restore()
		if err := r.validateBootstrap(); err != nil {
			t.Fatalf("restore after %s: %v", label, err)
		}
	}
	refuse("manifest bytes", func() { reset(manifestFileName, append(append([]byte{}, e.manifestBytes...), ' ')) }, func() { reset(manifestFileName, e.manifestBytes) })
	refuse("inventory bytes", func() { reset(inventoryFileName, append(append([]byte{}, e.invBytes...), ' ')) }, func() { reset(inventoryFileName, e.invBytes) })
	refuse("driver bytes", func() { reset(driverFileName, []byte("amd64-drivex")) }, func() { reset(driverFileName, e.driverBytes) })
	refuse("missing driver", func() { _ = os.Remove(filepath.Join(dir, driverFileName)) }, func() { reset(driverFileName, e.driverBytes) })
	refuse("oversize manifest", func() { reset(manifestFileName, bytes.Repeat([]byte("x"), maxSmallBootstrap+1)) }, func() { reset(manifestFileName, e.manifestBytes) })
	refuse("group readable file", func() { _ = os.Chmod(filepath.Join(dir, inventoryFileName), 0644) }, func() { _ = os.Chmod(filepath.Join(dir, inventoryFileName), 0600) })
	refuse("symlinked inventory", func() {
		_ = os.Remove(filepath.Join(dir, inventoryFileName))
		other := filepath.Join(e.root, "other.json")
		_ = os.WriteFile(other, e.invBytes, 0600)
		_ = os.Symlink(other, filepath.Join(dir, inventoryFileName))
	}, func() { _ = os.Remove(filepath.Join(dir, inventoryFileName)); reset(inventoryFileName, e.invBytes) })
	// Running executable must be the verified bootstrap binary.
	other := filepath.Join(e.root, "other.exe")
	_ = os.WriteFile(other, e.driverBytes, 0600)
	selfSave := r.Self
	r.Self = func() (string, error) { return other, nil }
	if r.validateBootstrap() == nil {
		t.Fatal("different running executable accepted")
	}
	r.Self = func() (string, error) { return "", errors.New("self") }
	if r.validateBootstrap() == nil {
		t.Fatal("unresolved running executable accepted")
	}
	r.Self = nil
	if r.validateBootstrap() == nil {
		t.Fatal("missing self binding accepted")
	}
	r.Self = selfSave
	// Directory protection.
	_ = os.Chmod(dir, 0755)
	if r.validateBootstrap() == nil {
		t.Fatal("open bootstrap directory accepted")
	}
	_ = os.Chmod(dir, 0700)
}
func TestManifestAndInventoryContractsAreStrict(t *testing.T) {
	e := newAcq(t)
	a := e.r.A
	sub := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	manMut := map[string]func(map[string]any){
		"schema 1":             func(m map[string]any) { m["schema_version"] = 1 },
		"mode":                 func(m map[string]any) { m["acquisition_mode"] = "ssh" },
		"unknown field":        func(m map[string]any) { m["extra"] = true },
		"native qualification": func(m map[string]any) { sub(sub(m, "binaries"), "windows-amd64")["native_qualification"] = true },
		"binary hash vs root":  func(m map[string]any) { sub(sub(m, "binaries"), "windows-amd64")["sha256"] = strings.Repeat("1", 64) },
		"third binary":         func(m map[string]any) { sub(m, "binaries")["windows-386"] = sub(m, "binaries")["windows-arm64"] },
		"binary path":          func(m map[string]any) { sub(sub(m, "binaries"), "windows-arm64")["path"] = "x/driver.exe" },
		"inventory digest":     func(m map[string]any) { sub(m, "source")["inventory_sha256"] = strings.Repeat("2", 64) },
		"kit base":             func(m map[string]any) { sub(m, "source")["kit_base"] = strings.Repeat("3", 40) },
		"fixture tree":         func(m map[string]any) { sub(m, "source")["fixture_tree"] = strings.Repeat("4", 40) },
		"diagnostic":           func(m map[string]any) { sub(m, "source")["diagnostic_sha256"] = strings.Repeat("5", 64) },
		"driver source hash":   func(m map[string]any) { sub(m, "source")["driver_source_sha256"] = "short" },
	}
	for name, mut := range manMut {
		var m map[string]any
		_ = json.Unmarshal(e.manifestBytes, &m)
		mut(m)
		b, _ := json.Marshal(m)
		var parsed Manifest
		if decodeStrict(b, &parsed) == nil && checkManifest(parsed, a) == nil {
			t.Fatalf("manifest %s accepted", name)
		}
	}
	invMut := map[string]func(map[string]any){
		"schema":            func(m map[string]any) { m["schema_version"] = 2 },
		"repository":        func(m map[string]any) { m["repository"] = "Moh-Bakr/other" },
		"kit base":          func(m map[string]any) { m["kit_base"] = strings.Repeat("0", 40) },
		"fixture tree":      func(m map[string]any) { m["fixture_tree"] = strings.Repeat("0", 40) },
		"unknown":           func(m map[string]any) { m["extra"] = 1 },
		"limits zero":       func(m map[string]any) { sub(m, "limits")["max_files"] = 0 },
		"limits over hard":  func(m map[string]any) { sub(m, "limits")["max_total_bytes"] = hardMaxTotalBytes + 1 },
		"limits file>total": func(m map[string]any) { sub(m, "limits")["max_file_bytes"] = 9 << 20 },
		"excluded list":     func(m map[string]any) { m["excluded_from_inventory"] = []string{"a"} },
		"binary in files":   func(m map[string]any) { sub(m, "files")[amd64BinaryRepoPath] = strings.Repeat("a", 64) },
		"unsafe path":       func(m map[string]any) { sub(m, "files")["a/CON.txt"] = strings.Repeat("a", 64) },
		"bad file hash":     func(m map[string]any) { sub(m, "files")["README.md"] = "xyz" },
		"unsorted exec":     func(m map[string]any) { m["executable_source_paths"] = []string{"go.mod", "README.md"} },
		"exec not in files": func(m map[string]any) {
			m["executable_source_paths"] = append(m["executable_source_paths"].([]any), "zzz.go")
		},
		"missing driver": func(m map[string]any) {
			m["executable_source_paths"] = []string{".github/workflows/windows-experiment.yml", "go.mod", "go.sum"}
		},
		"no files": func(m map[string]any) { m["files"] = map[string]any{} },
	}
	for name, mut := range invMut {
		var m map[string]any
		_ = json.Unmarshal(e.invBytes, &m)
		mut(m)
		b, _ := json.Marshal(m)
		if _, err := parseInventory(b, a); err == nil {
			t.Fatalf("inventory %s accepted", name)
		}
	}
	// Cross-check: the excluded constant is sorted and complete.
	if !sort.StringsAreSorted(fixedExcluded) || len(fixedExcluded) != 5 {
		t.Fatalf("excluded %v", fixedExcluded)
	}
}
func TestGitToolBindingIsHashBound(t *testing.T) {
	dir := t.TempDir()
	git := filepath.Join(dir, "git.exe")
	_ = os.WriteFile(git, []byte("git-bytes"), 0700)
	for _, n := range []string{"go.exe", "node.exe"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte(n), 0700)
	}
	r := Runner{A: Args{Go: filepath.Join(dir, "go.exe"), Node: filepath.Join(dir, "node.exe"), Git: git, GitSHA256: sum([]byte("git-bytes"))}}
	if err := r.checkTools(); err != nil {
		t.Fatal(err)
	}
	r.A.GitSHA256 = sum([]byte("other"))
	if r.checkTools() == nil {
		t.Fatal("wrong git hash accepted")
	}
	link := filepath.Join(dir, "link.exe")
	if os.Symlink(git, link) == nil {
		r.A.GitSHA256, r.A.Git = sum([]byte("git-bytes")), link
		if r.checkTools() == nil {
			t.Fatal("linked git accepted")
		}
	}
}
func TestLedgerCarriesAcquisitionModeAndSubrecords(t *testing.T) {
	e := newAcq(t)
	e.r.L = Ledger{Schema: 1, AcquisitionMode: acquisitionMode, Identity: e.r.A.ID, TestVerdict: "INCOMPLETE", OwnerCleanup: "PENDING", Overall: "PENDING_OWNER_CLEANUP"}
	e.r.stages()
	e.r.setVerdict()
	b, err := json.Marshal(e.r.L)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	_ = json.Unmarshal(b, &back)
	if back["acquisition_mode"] != "anonymous_https" || back["owner_cleanup"] != "PENDING" || back["schema_version"].(float64) != 1 {
		t.Fatalf("ledger header %v", back)
	}
	src := back["stages"].([]any)[1].(map[string]any)
	if src["name"] != "source_identity" || len(src["subrecords"].([]any)) != len(acquisitionSteps) {
		t.Fatalf("subrecords not serialized: %v", src)
	}
	for _, k := range []string{"key_id", "owner_evidence"} {
		if strings.Contains(string(b), k) {
			t.Fatalf("legacy field %s in ledger", k)
		}
	}
}

// TestComposedSourceMatchesBoundArtifacts is an offline check of the deployed
// composed source against independently computed root-supplied hashes. It is
// skipped unless KD_COMPOSED_SOURCE is provided.
func TestComposedSourceMatchesBoundArtifacts(t *testing.T) {
	dir := os.Getenv("KD_COMPOSED_SOURCE")
	if dir == "" {
		t.Skip("composed source not supplied")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s not supplied", k)
		}
		return v
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(manifestRepoPath)))
	if err != nil {
		t.Fatal(err)
	}
	invBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(inventoryRepoPath)))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]treeEntry{}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if d != nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			info, _ := d.Info()
			entries[filepath.ToSlash(rel)] = treeEntry{mode: "100644", size: info.Size()}
		}
		return nil
	})
	for _, arch := range []string{"amd64", "arm64"} {
		a := Args{ID: Identity{Repo: experimentRepo, SHA: strings.Repeat("a", 40), Arch: arch, FixtureTree: env("KD_FIXTURE_TREE"), DiagnosticSHA256: env("KD_DIAGNOSTIC_SHA256"), ScaffoldSHA256: env("KD_SCAFFOLD_SHA256")},
			ManifestSHA256: env("KD_MANIFEST_SHA256"), InventorySHA256: env("KD_INVENTORY_SHA256"), BinarySHA256: env("KD_BINARY_SHA256_" + strings.ToUpper(arch))}
		if sum(manifestBytes) != a.ManifestSHA256 || sum(invBytes) != a.InventorySHA256 {
			t.Fatal("bound manifest or inventory bytes differ from supplied hashes")
		}
		var m Manifest
		if err := decodeStrict(manifestBytes, &m); err != nil || checkManifest(m, a) != nil {
			t.Fatalf("manifest contract for %s: %v", arch, err)
		}
		inv, err := parseInventory(invBytes, a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inspectTree(lsTreeFor(entries), inv); err != "" {
			t.Fatalf("tree inspection %s: %s", arch, err)
		}
		r := &Runner{A: a, inv: inv, manifest: m, sourceDir: dir}
		if got := r.verifyFiles(entries); got != "" {
			t.Fatalf("composed source verification %s: %s", arch, got)
		}
	}
}
func lsTreeFor(entries map[string]treeEntry) []byte {
	keys := []string{}
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&b, "100644 blob %s %7d\t%s\x00", strings.Repeat("e", 40), entries[k].size, k)
	}
	return b.Bytes()
}

// ---------------------------------------------------------------------------
// Revision 6 regressions.
// ---------------------------------------------------------------------------

const regOut = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\r\n    PROCESSOR_ARCHITECTURE    REG_SZ    %s\r\n\r\n"

// The real native argv must pass the real process-owner argv validator (no stub): this is
// the class of mismatch that failed native_host on the first Windows run.
func TestNativeArgvPassesRealArgvValidator(t *testing.T) {
	sysRoot := t.TempDir()
	argv, ok := nativeArgv(sysRoot)
	if !ok {
		t.Fatal("native argv unavailable")
	}
	want := []string{filepath.Join(sysRoot, "System32", "reg.exe"), "query", `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "/v", "PROCESSOR_ARCHITECTURE"}
	if !reflect.DeepEqual(argv, want) {
		t.Fatalf("native argv %v", argv)
	}
	if e := process.ValidateArgv(argv); e != nil {
		t.Fatalf("real validator refuses the real native argv: %v", e)
	}
	for _, bad := range []string{"", "relative", sysRoot + string(os.PathSeparator) + ".."} {
		if _, ok := nativeArgv(bad); ok {
			t.Fatalf("system root %q accepted", bad)
		}
	}
	// The retired PowerShell -Command form is refused by the same validator.
	ps := []string{filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()"}
	if process.ValidateArgv(ps) == nil {
		t.Fatal("powershell -Command accepted")
	}
}

// nativeQueryHost sends its argv through the real validator before the inert launch.
func TestNativeQueryHostLaunchesValidatedArgvAndClassifiesOutput(t *testing.T) {
	cases := []struct {
		name, out, arch string
		allowed         bool
		reason          string
	}{
		{"amd64 on amd64", fmt.Sprintf(regOut, "AMD64"), "amd64", true, ""},
		{"arm64 on arm64", fmt.Sprintf(regOut, "ARM64"), "arm64", true, ""},
		{"x86 unknown", fmt.Sprintf(regOut, "x86"), "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"lowercase unknown", fmt.Sprintf(regOut, "amd64"), "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"empty", "", "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"wrong value type", strings.Replace(fmt.Sprintf(regOut, "AMD64"), "REG_SZ", "REG_DWORD", 1), "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"extra field", fmt.Sprintf(regOut, "AMD64 X"), "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"extra line", fmt.Sprintf(regOut, "AMD64") + "junk\r\n", "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"wrong key header", strings.Replace(fmt.Sprintf(regOut, "AMD64"), "Session Manager", "Other", 1), "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"two values", fmt.Sprintf(regOut, "AMD64") + "    PROCESSOR_ARCHITECTURE    REG_SZ    ARM64\r\n", "amd64", false, "NATIVE_ARCH_UNKNOWN"},
		{"arch mismatch", fmt.Sprintf(regOut, "ARM64"), "amd64", false, "ARCH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAcq(t)
			e.r.A.ID.Arch = tc.arch
			e.r.A.Deadline = time.Now().Add(10 * time.Minute).Format(time.RFC3339)
			var seen []string
			e.r.Run = func(_ context.Context, s process.Spec) (process.Result, error) {
				seen = s.Argv
				if err := process.ValidateArgv(s.Argv); err != nil {
					return process.Result{ExitCode: -1, CleanupComplete: true}, err
				}
				_ = os.MkdirAll(s.ResultDir, 0700)
				out := filepath.Join(s.ResultDir, "stdout")
				_ = os.WriteFile(out, []byte(tc.out), 0600)
				return process.Result{ExitObserved: true, CaptureComplete: true, CleanupComplete: true, StdoutPath: out}, nil
			}
			got := e.r.nativeQueryHost(t.TempDir())
			if len(seen) == 0 || !got.Commanded {
				t.Fatalf("query was not launched through the validator: %+v", got)
			}
			if got.Err != nil {
				t.Fatalf("real validator refused the real argv: %v", got.Err)
			}
			if tc.reason == "ARCH" {
				// the host arch is the Go test host here; only the policy outcome matters
				if got.Allowed {
					t.Fatalf("arch mismatch allowed: %+v", got)
				}
				return
			}
			if tc.allowed {
				// Allowed also requires the emulation check against runtime.GOARCH (the test host).
				if got.Reason == "NATIVE_ARCH_UNKNOWN" || got.Reason == "NATIVE_QUERY_FAILED" {
					t.Fatalf("parse refused valid output: %+v", got)
				}
				return
			}
			if got.Allowed || got.Reason != tc.reason {
				t.Fatalf("got %+v want reason %s", got, tc.reason)
			}
		})
	}
	// A missing SYSTEMROOT never launches anything.
	e := newAcq(t)
	e.r.Run = func(context.Context, process.Spec) (process.Result, error) {
		t.Fatal("launched")
		return process.Result{}, nil
	}
	if got := e.r.nativeQueryHost(""); got.Commanded || got.Reason != "SYSTEMROOT_PATH_UNAVAILABLE" {
		t.Fatalf("%+v", got)
	}
}

func TestParseNativeArchOutcomes(t *testing.T) {
	for in, want := range map[string]string{
		fmt.Sprintf(regOut, "AMD64"):                                   "amd64",
		fmt.Sprintf(regOut, "ARM64"):                                   "arm64",
		strings.ReplaceAll(fmt.Sprintf(regOut, "ARM64"), "\r\n", "\n"): "arm64",
		fmt.Sprintf(regOut, "X86"):                                     "",
		fmt.Sprintf(regOut, "IA64"):                                    "",
		"":                                                             "",
		"ERROR: The system was unable to find the specified registry key or value.\r\n": "",
	} {
		if got := parseNativeArch([]byte(in)); got != want {
			t.Fatalf("parse %q = %q want %q", in, got, want)
		}
	}
}

func TestParentEnvDriveCwdPseudoVariables(t *testing.T) {
	base := []string{"PATH=x", "SystemRoot=C:\\Windows", "windir=C:\\Windows", "TEMP=C:\\t", "Tmp=C:\\t"}
	for _, ok := range [][]string{
		{"=C:=C:\\Users\\runner\\work"}, {"=c:=C:\\x"}, {"=D:=D:\\"}, {"=C:=C:\\a", "=D:=D:\\b"},
	} {
		if e := validateParentEnv(append(append([]string{}, base...), ok...)); e != nil {
			t.Fatalf("drive cwd pseudo-variable %q refused: %v", ok, e)
		}
	}
	for _, tc := range []struct{ entry, key string }{
		{"=C:=D:\\x", "=C:"}, {"=C:=C:relative", "=C:"}, {"=C:=C:", "=C:"}, {"=C:=\\\\srv\\share", "=C:"},
		{"=C:=C:/fwd", "=C:"}, {"=CC:=C:\\x", "=CC:"}, {"=1:=1:\\x", "=1:"}, {"=C=C:\\x", "=C"},
		{"=ExitCode=00000000", "=EXITCODE"}, {"=C:", "=C:"}, {"=", "="}, {"=:=C:\\x", "=:"},
		{"", "UNNAMED"}, {"C:=C:\\x", "C:"}, {"=C:=C:\\x\ny", "=C:"}, {"GITHUB_TOKEN=ghp_secretvalue", "GITHUB_TOKEN"},
		{"=Z:=Y:\\x", "=Z:"},
	} {
		e := validateParentEnv(append(append([]string{}, base...), tc.entry))
		var pe *parentEnvError
		if !errors.As(e, &pe) || pe.Key != tc.key {
			t.Fatalf("entry %q: err=%v want key %q", tc.entry, e, tc.key)
		}
	}
}

func TestParentEnvOSArchVariables(t *testing.T) {
	base := []string{"PATH=x", "SystemRoot=C:\\Windows", "windir=C:\\Windows", "TEMP=C:\\t", "Tmp=C:\\t"}
	for _, ok := range [][]string{
		{"PROCESSOR_ARCHITECTURE=ARM64"},
		{"PROCESSOR_ARCHITECTURE=AMD64"},
		{"PROCESSOR_ARCHITECTURE=x86"},
		{"PROCESSOR_ARCHITECTURE=X86"},
		{"PROCESSOR_ARCHITECTURE=IA64"},
		{"PROCESSOR_ARCHITECTURE=arm64"},
		{"PROCESSOR_ARCHITEW6432=AMD64"},
		{"PROCESSOR_ARCHITEW6432=ARM64"},
		{"processor_architecture=ARM64"},
		{"processor_architew6432=x86"},
		{"PROCESSOR_ARCHITECTURE=ARM64", "PROCESSOR_ARCHITEW6432=AMD64"},
	} {
		if e := validateParentEnv(append(append([]string{}, base...), ok...)); e != nil {
			t.Fatalf("OS arch variable %q refused: %v", ok, e)
		}
	}
	for _, tc := range []struct{ entry, key string }{
		{"PROCESSOR_ARCHITECTURE=", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=ARM64 ", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE= ARM64", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=ARM64\n", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=ARM64\r", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=ARM64\x00", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=MIPS", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=ARM64;calc", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITEW6432=", "PROCESSOR_ARCHITEW6432"},
		{"PROCESSOR_ARCHITEW6432=MIPS", "PROCESSOR_ARCHITEW6432"},
		{"PROCESSOR_ARCHITEW6432=AMD64\n", "PROCESSOR_ARCHITEW6432"},
		{"PROCESSOR_IDENTIFIER=ARMv8 (64-bit) Family 8", "PROCESSOR_IDENTIFIER"},
		{"PROCESSOR_LEVEL=8", "PROCESSOR_LEVEL"},
		{"PROCESSOR_REVISION=0001", "PROCESSOR_REVISION"},
		{"NUMBER_OF_PROCESSORS=4", "NUMBER_OF_PROCESSORS"},
		{"PROCE\u017fSOR_ARCHITECTURE=ARM64", "PROCESSOR_ARCHITECTURE"},
		{"PROCESSOR_ARCHITECTURE=\u0131A64", "PROCESSOR_ARCHITECTURE"},
	} {
		e := validateParentEnv(append(append([]string{}, base...), tc.entry))
		var pe *parentEnvError
		if !errors.As(e, &pe) || pe.Key != tc.key {
			t.Fatalf("entry %q: err=%v want key %q", tc.entry, e, tc.key)
		}
	}
	// OS-injected architecture variables are never forwarded to child processes.
	t.Setenv("PROCESSOR_ARCHITECTURE", "ARM64")
	t.Setenv("PROCESSOR_ARCHITEW6432", "AMD64")
	r := Runner{result: t.TempDir()}
	got := r.childEnv()
	for _, forbidden := range []string{"PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432"} {
		if _, exists := got[forbidden]; exists {
			t.Fatalf("childEnv must not forward %s: %+v", forbidden, got)
		}
	}
}

func TestParentEnvRefusalLineNamesKeyOnly(t *testing.T) {
	line := regexp.MustCompile(`^DRIVER_SETUP_REFUSAL:PARENT_ENV:[A-Z0-9_=:]{1,64}$`)
	for _, tc := range []struct{ entry, want string }{
		{"GITHUB_TOKEN=ghp_secretvalue", "DRIVER_SETUP_REFUSAL:PARENT_ENV:GITHUB_TOKEN"},
		{"npm_config_x=v", "DRIVER_SETUP_REFUSAL:PARENT_ENV:NPM_CONFIG_X"},
		{"=ExitCode=0000", "DRIVER_SETUP_REFUSAL:PARENT_ENV:=EXITCODE"},
		{"a-b.c d=1", "DRIVER_SETUP_REFUSAL:PARENT_ENV:ABCD"},
		{"\u00e9\u00e8=1", "DRIVER_SETUP_REFUSAL:PARENT_ENV:UNNAMED"},
		{strings.Repeat("A", 200) + "=1", "DRIVER_SETUP_REFUSAL:PARENT_ENV:" + strings.Repeat("A", 64)},
	} {
		got := reasonLine(refuse("PARENT_ENV", validateParentEnv([]string{"PATH=x", tc.entry})))
		if got != tc.want || !line.MatchString(got) || strings.Contains(got, "secret") || strings.Contains(got, "ghp_") {
			t.Fatalf("entry %q: %q want %q", tc.entry, got, tc.want)
		}
	}
	// Other codes never get a key suffix, even with a parentEnvError wrapped.
	if got := reasonLine(refuse("TOOL_PATH", &parentEnvError{Key: "X"})); got != "DRIVER_SETUP_REFUSAL:TOOL_PATH" {
		t.Fatal(got)
	}
}

func TestRefusalLinesAreFixedAndPathFree(t *testing.T) {
	if got := reasonLine(refuse("RECEIPT_ACL", errors.New(`C:\secret\path`))); got != "DRIVER_SETUP_REFUSAL:RECEIPT_ACL" {
		t.Fatal(got)
	}
	if got := reasonLine(refuse("PUBLISH_RENAME", &os.LinkError{Op: "rename", Old: `C:\x`, New: `C:\y`, Err: syscall.Errno(5)})); got != "DRIVER_SETUP_REFUSAL:PUBLISH_RENAME:E5" {
		t.Fatal(got)
	}
	if reasonLine(errors.New("stage failure")) != "" || reasonLine(refuse("bad code!", errors.New("x"))) != "" || refuse("X", nil) != nil {
		t.Fatal("untagged or malformed codes must print nothing")
	}
}

// shapeRoot moves the fixture to the production root shape <base>/kd-windows-experiment/<run>.
func shapeRoot(t *testing.T, e *acqEnv) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "kd-windows-experiment", "17-1-amd64")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Dir(root), 0700)
	e.root = root
	e.r.A.Root, e.r.A.TrustedBase, e.r.A.Receipt = root, base, filepath.Join(root, "bootstrap.json")
	e.r.result, e.r.source = root, root
}
func writeReceipt(t *testing.T, e *acqEnv, mut func(map[string]any)) {
	t.Helper()
	b, _ := json.Marshal(validReceipt(e))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if mut != nil {
		mut(m)
	}
	b, _ = json.Marshal(m)
	if err := os.WriteFile(e.r.A.Receipt, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// Every driver setup refusal prints one fixed, path-free reason line and keeps the same
// line in the minimal bootstrap-side record (written even though no ledger can be).
func TestEverySetupRefusalCarriesAFixedReasonAndRecord(t *testing.T) {
	line := regexp.MustCompile(`^DRIVER_SETUP_REFUSAL:[A-Z0-9_]+(:E[0-9]+|:[A-Z0-9_=:]{1,64})?$`)
	clearEnv := func(t *testing.T) {
		saved := os.Environ()
		os.Clearenv()
		t.Cleanup(func() {
			os.Clearenv()
			for _, kv := range saved {
				k, v, _ := strings.Cut(kv, "=")
				_ = os.Setenv(k, v)
			}
		})
	}
	tool := func(t *testing.T, e *acqEnv, name, body string) string {
		p := filepath.Join(e.root, name)
		if err := os.WriteFile(p, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		code  string
		setup func(t *testing.T, e *acqEnv)
	}{
		{"RECEIPT_PATH", func(t *testing.T, e *acqEnv) { e.r.A.Receipt = filepath.Join(e.root, "other.json") }},
		{"RECEIPT_ACL", func(t *testing.T, e *acqEnv) {}},
		{"RECEIPT_CONTRACT", func(t *testing.T, e *acqEnv) { writeReceipt(t, e, func(m map[string]any) { m["contract"] = "x" }) }},
		{"RECEIPT_CONTRACT", func(t *testing.T, e *acqEnv) {
			writeReceipt(t, e, func(m map[string]any) { m["trusted_base"] = "/elsewhere" })
		}},
		{"FINALIZATION_RESERVE", func(t *testing.T, e *acqEnv) {
			writeReceipt(t, e, nil)
			e.r.Now = func() time.Time { return time.Now().Add(time.Hour) }
		}},
		{"RESULT_ROOT_ACL", func(t *testing.T, e *acqEnv) {
			writeReceipt(t, e, nil)
			_ = os.Chmod(e.root, 0755)
		}},
		{"UNSAFE_RESULT_PATH", func(t *testing.T, e *acqEnv) {
			e.r.A.TrustedBase = t.TempDir() // not an ancestor of the root
			writeReceipt(t, e, nil)
		}},
		{"STALE_LEDGER", func(t *testing.T, e *acqEnv) {
			writeReceipt(t, e, nil)
			_ = os.WriteFile(filepath.Join(e.root, "ledger.json"), []byte("{}"), 0600)
		}},
		{"PARENT_ENV", func(t *testing.T, e *acqEnv) {
			writeReceipt(t, e, nil)
			clearEnv(t)
			t.Setenv("KD_UNEXPECTED_VARIABLE", "1")
		}},
		{"TOOL_PATH", func(t *testing.T, e *acqEnv) { writeReceipt(t, e, nil); clearEnv(t) }},
		{"GIT_BINDING", func(t *testing.T, e *acqEnv) {
			e.r.A.Go, e.r.A.Node, e.r.A.Git = tool(t, e, "go", "g"), tool(t, e, "node", "n"), tool(t, e, "git", "x")
			writeReceipt(t, e, nil)
			clearEnv(t)
		}},
		{"BOOTSTRAP_FILES", func(t *testing.T, e *acqEnv) {
			e.r.A.Go, e.r.A.Node, e.r.A.Git = tool(t, e, "go", "g"), tool(t, e, "node", "n"), tool(t, e, "git", "x")
			e.r.A.GitSHA256 = sum([]byte("x"))
			writeReceipt(t, e, nil)
			clearEnv(t)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			e := newAcq(t)
			shapeRoot(t, e)
			tc.setup(t, e)
			err := e.r.execute()
			want := "DRIVER_SETUP_REFUSAL:" + tc.code
			if tc.code == "PARENT_ENV" {
				want += ":KD_UNEXPECTED_VARIABLE"
			}
			if got := reasonLine(err); got != want || !line.MatchString(got) {
				t.Fatalf("reason line %q want %q (err=%v)", got, want, err)
			}
			rec, rerr := os.ReadFile(filepath.Join(e.root, refusalRecordName))
			if rerr != nil || string(rec) != want+"\n" {
				t.Fatalf("bootstrap-side record %q (%v)", rec, rerr)
			}
			if _, lerr := os.Lstat(filepath.Join(e.root, "ledger.json")); tc.code != "STALE_LEDGER" && !os.IsNotExist(lerr) {
				t.Fatal("a ledger was written for a setup refusal")
			}
		})
	}
	t.Run("no record into a linked root", func(t *testing.T) {
		e := newAcq(t)
		real := t.TempDir()
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(real, link); err != nil {
			t.Skip("symlink unavailable")
		}
		e.r.A.Root = link
		e.r.recordRefusal("DRIVER_SETUP_REFUSAL:X")
		if _, err := os.Lstat(filepath.Join(real, refusalRecordName)); !os.IsNotExist(err) {
			t.Fatal("record written through a link")
		}
	})
}

func TestTrustedRunStampsBaseOnEverySpec(t *testing.T) {
	var got process.Spec
	run := trustedRun("/base", func(_ context.Context, s process.Spec) (process.Result, error) { got = s; return process.Result{}, nil })
	_, _ = run(context.Background(), process.Spec{Root: "/base/kd/r", TrustedBase: "/forged"})
	if got.TrustedBase != "/base" {
		t.Fatalf("trusted base %q", got.TrustedBase)
	}
}

func TestPublishRenameIsRetriedThenReportedFallbackNeverSilent(t *testing.T) {
	ledger := func(d string) string { return filepath.Join(d, "ledger.json") }
	mk := func(d string) *Runner {
		return &Runner{result: d, L: Ledger{Schema: 1, TestVerdict: "INCOMPLETE"}, Pause: func(time.Duration) {}}
	}
	want := func(r *Runner) []byte { b, _ := json.MarshalIndent(r.L, "", "  "); return b }
	t.Run("transient sharing violation succeeds on retry", func(t *testing.T) {
		d := t.TempDir()
		r, calls, pauses := mk(d), 0, 0
		r.Pause = func(time.Duration) { pauses++ }
		r.Rename = func(a, b string) error {
			calls++
			if calls < 3 {
				return &os.LinkError{Op: "rename", Old: a, New: b, Err: syscall.Errno(32)}
			}
			return os.Rename(a, b)
		}
		if err := r.publish(); err != nil || calls != 3 || pauses != 2 || len(r.Notes) != 0 {
			t.Fatalf("err=%v calls=%d pauses=%d notes=%v", err, calls, pauses, r.Notes)
		}
		got, _ := os.ReadFile(ledger(d))
		if !bytes.Equal(got, want(r)) {
			t.Fatal("ledger bytes")
		}
		if _, err := os.Lstat(ledger(d) + ".tmp"); !os.IsNotExist(err) {
			t.Fatal("temp left behind")
		}
	})
	t.Run("rename always fails, fallback reported with its code", func(t *testing.T) {
		d := t.TempDir()
		r := mk(d)
		r.Rename = func(a, b string) error {
			return &os.LinkError{Op: "rename", Old: a, New: b, Err: syscall.Errno(32)}
		}
		if err := r.publish(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.Notes, []string{"DRIVER_SETUP_NOTE:PUBLISH_RENAME_FALLBACK:E32"}) {
			t.Fatalf("fallback not reported: %v", r.Notes)
		}
		got, _ := os.ReadFile(ledger(d))
		if !bytes.Equal(got, want(r)) {
			t.Fatal("fallback ledger bytes")
		}
		if _, err := os.Lstat(ledger(d) + ".tmp"); !os.IsNotExist(err) {
			t.Fatal("temp left behind")
		}
	})
	t.Run("rename and fallback fail, refusal with errno, no overwrite", func(t *testing.T) {
		d := t.TempDir()
		r := mk(d)
		r.Rename = func(a, b string) error {
			_ = os.WriteFile(ledger(d), []byte("foreign"), 0600) // appears between the attempts
			return &os.LinkError{Op: "rename", Old: a, New: b, Err: syscall.Errno(5)}
		}
		err := r.publish()
		if got := reasonLine(err); got != "DRIVER_SETUP_REFUSAL:PUBLISH_RENAME:E5" {
			t.Fatalf("%q %v", got, err)
		}
		if b, _ := os.ReadFile(ledger(d)); string(b) != "foreign" {
			t.Fatal("foreign ledger overwritten")
		}
	})
	t.Run("existing ledger and temp are refused with codes", func(t *testing.T) {
		d := t.TempDir()
		r := mk(d)
		_ = os.WriteFile(ledger(d)+".tmp", []byte("old"), 0600)
		if got := reasonLine(r.publish()); !strings.HasPrefix(got, "DRIVER_SETUP_REFUSAL:PUBLISH_CREATE") {
			t.Fatal(got)
		}
		_ = os.Remove(ledger(d) + ".tmp")
		_ = os.WriteFile(ledger(d), []byte("old"), 0600)
		if got := reasonLine(r.publish()); got != "DRIVER_SETUP_REFUSAL:PUBLISH_EXISTS" {
			t.Fatal(got)
		}
	})
}

func TestGitBasePinsSchannelWithVerificationOn(t *testing.T) {
	e := newAcq(t)
	argv := e.r.gitBase()
	pairs := map[string]bool{}
	for i := 1; i+1 < len(argv); i += 2 {
		if argv[i] != "-c" {
			t.Fatalf("not a -c pair at %d: %v", i, argv[i])
		}
		pairs[argv[i+1]] = true
	}
	for _, want := range []string{"http.sslBackend=schannel", "http.sslVerify=true"} {
		if !pairs[want] {
			t.Fatalf("missing %s", want)
		}
	}
	for p := range pairs {
		if strings.HasPrefix(p, "http.sslVerify=") && p != "http.sslVerify=true" || strings.HasPrefix(p, "http.sslCAInfo") || strings.HasPrefix(p, "http.sslCAPath") {
			t.Fatalf("TLS verification weakened: %s", p)
		}
	}
	e.r.stages()
	for _, s := range e.specs {
		if len(s.Argv) > 0 && s.Argv[0] == e.r.A.Git {
			ok := false
			for i := 1; i+1 < len(s.Argv); i++ {
				ok = ok || (s.Argv[i] == "-c" && s.Argv[i+1] == "http.sslBackend=schannel")
			}
			if !ok {
				t.Fatalf("git command without schannel: %v", s.Argv)
			}
		}
	}
}

func TestPlannerNeverPassesOnSkippedOrUnparseableResult(t *testing.T) {
	str := func(s string) *string { return &s }
	cases := []struct {
		name, out, state, reason string
	}{
		{"all passed", tapSummary(1, 1, 0, 0, 0, 0), "PASS", ""},
		{"skipped only (exit 0)", tapSummary(1, 0, 0, 0, 1, 0), "FAIL", "PLANNER_TEST_SKIPPED"},
		{"one passed one skipped", tapSummary(2, 1, 0, 0, 1, 0), "FAIL", "PLANNER_TEST_SKIPPED"},
		{"failed", tapSummary(1, 0, 1, 0, 0, 0), "FAIL", "PLANNER_TEST_NOT_PASSED"},
		{"cancelled", tapSummary(1, 0, 0, 1, 0, 0), "FAIL", "PLANNER_TEST_NOT_PASSED"},
		{"todo", tapSummary(1, 0, 0, 0, 0, 1), "FAIL", "PLANNER_TEST_NOT_PASSED"},
		{"no tests ran", tapSummary(0, 0, 0, 0, 0, 0), "FAIL", "PLANNER_TEST_NOT_PASSED"},
		{"empty output", "", "FAIL", "PLANNER_RESULT_UNPARSEABLE"},
		{"missing skipped line", "# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# todo 0\n", "FAIL", "PLANNER_RESULT_UNPARSEABLE"},
		{"non numeric", "# tests x\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n", "FAIL", "PLANNER_RESULT_UNPARSEABLE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAcq(t)
			e.plannerStdout = str(tc.out)
			e.r.stages()
			st := e.stage("planner")
			if st.State != tc.state || st.Reason != tc.reason || st.Outcome == nil {
				t.Fatalf("planner %+v", st)
			}
			e.r.setVerdict()
			if tc.state == "FAIL" && (e.r.L.TestVerdict != "FAIL" || e.r.L.Overall != "FAIL") {
				t.Fatalf("a skipped or failed planner must fail the run: %+v", e.r.L)
			}
		})
	}
	// The planner argv selects the machine-readable reporter, and a failing exit is still FAIL.
	e := newAcq(t)
	e.r.stages()
	var argv []string
	for _, s := range e.specs {
		if len(s.Argv) > 1 && s.Argv[1] == "--test" {
			argv = s.Argv
		}
	}
	if !reflect.DeepEqual(argv, []string{"/fake/node", "--test", "--test-reporter=tap", "planner/adapter.test.cjs"}) {
		t.Fatalf("planner argv %v", argv)
	}
	f := newAcq(t)
	f.hook = func(name, sub string, res *process.Result, err *error) {
		if name == "planner" {
			res.ExitCode = 1
		}
	}
	f.r.stages()
	if st := f.stage("planner"); st.State != "FAIL" || st.Reason != "PROCESS_OR_DIAGNOSTIC" {
		t.Fatalf("%+v", st)
	}
}

// ---------------------------------------------------------------------------
// Revision 7: planner dependency install (sub-step planner_deps of the planner stage).
// ---------------------------------------------------------------------------

func depsSpec(e *acqEnv) (process.Spec, bool) {
	for _, s := range e.specs {
		if len(s.Argv) > 1 && strings.HasSuffix(filepath.ToSlash(s.Argv[1]), "/npm-cli.js") {
			return s, true
		}
	}
	return process.Spec{}, false
}

func TestPlannerDepsRunsExactNpmCiBeforeThePlannerTest(t *testing.T) {
	e := newAcq(t)
	e.r.stages()
	s, ok := depsSpec(e)
	if !ok {
		t.Fatal("npm ci never launched")
	}
	want := []string{"/fake/node", "/fake/node_modules/npm/bin/npm-cli.js", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}
	if got := filepath.ToSlash(strings.Join(s.Argv, "\x00")); got != strings.Join(want, "\x00") {
		t.Fatalf("argv %q", s.Argv)
	}
	if s.Root != e.r.source || s.Cwd != "planner" {
		t.Fatalf("npm ci must run in the planner package dir of the verified source: %+v", s)
	}
	if s.Timeout <= 0 || s.Timeout > 5*time.Minute || s.OutputLimit != 1<<20 {
		t.Fatalf("unbounded install: %v %d", s.Timeout, s.OutputLimit)
	}
	// Exact environment: child env + the four npm variables, nothing else, no token.
	base := e.r.childEnv()
	for k, v := range s.Env {
		if bv, in := base[k]; in {
			if bv != v {
				t.Fatalf("child env %s changed", k)
			}
			continue
		}
		switch k {
		case "npm_config_registry":
			if v != "https://registry.npmjs.org/" {
				t.Fatalf("registry %q", v)
			}
		case "npm_config_cache", "npm_config_userconfig", "npm_config_globalconfig":
			if !strings.HasPrefix(v, e.r.result+string(filepath.Separator)) {
				t.Fatalf("%s outside the driver-owned result root: %s", k, v)
			}
		default:
			t.Fatalf("unexpected variable %s", k)
		}
	}
	if len(s.Env) != len(base)+4 {
		t.Fatalf("env size %d", len(s.Env))
	}
	for _, k := range []string{"npm_config_userconfig", "npm_config_globalconfig"} {
		b, err := os.ReadFile(s.Env[k])
		if err != nil || len(b) != 0 {
			t.Fatalf("%s must be an empty driver-owned file: %v %q", k, err, b)
		}
	}
	if st, err := os.Stat(s.Env["npm_config_cache"]); err != nil || !st.IsDir() {
		t.Fatalf("cache dir: %v", err)
	}
	// The same checks that process.Run applies pass for the real spec and fail for tampering.
	if err := process.ValidateArgv(s.Argv); err != nil {
		t.Fatal(err)
	}
	if err := process.ValidateNPMInstallEnv(s.Argv, s.Env); err != nil {
		t.Fatal(err)
	}
	tampered := map[string]string{}
	for k, v := range s.Env {
		tampered[k] = v
	}
	tampered["npm_config_registry"] = "https://example.invalid/"
	if process.ValidateNPMInstallEnv(s.Argv, tampered) == nil {
		t.Fatal("other registry admitted")
	}
	// Order and record: planner_deps first, then the planner test, ledger keeps seven stages.
	if got := collapse(e.calls); !reflect.DeepEqual(got[len(got)-2:], []string{"planner_deps", "planner"}) {
		t.Fatalf("calls %v", got)
	}
	st := e.stage("planner")
	if st.State != "PASS" || len(st.Subrecords) != 1 || st.Subrecords[0].Name != "planner_deps" || st.Subrecords[0].State != "PASS" || st.Subrecords[0].Outcome == nil {
		t.Fatalf("planner %+v", st)
	}
	if len(e.r.L.Stages) != 7 {
		t.Fatalf("stage count %d", len(e.r.L.Stages))
	}
	// Installed or not, a skipped test still fails (no skip-as-pass).
	f := newAcq(t)
	f.plannerStdout = func() *string { x := tapSummary(1, 0, 0, 0, 1, 0); return &x }()
	f.r.stages()
	if p := f.stage("planner"); p.State != "FAIL" || p.Reason != "PLANNER_TEST_SKIPPED" {
		t.Fatalf("%+v", p)
	}
}

func TestPlannerDepsFailuresAreFixedReasonsAndNeverSkipOrPass(t *testing.T) {
	cases := []struct {
		name, reason string
		hook         func(res *process.Result, err *error)
		noInstall    bool
	}{
		{"exit 1", "PLANNER_DEPS_FAILED", func(res *process.Result, _ *error) { res.ExitCode = 1 }, false},
		{"not observed", "PLANNER_DEPS_FAILED", func(res *process.Result, _ *error) { res.ExitObserved = false }, false},
		{"capture incomplete", "PLANNER_DEPS_FAILED", func(res *process.Result, _ *error) { res.CaptureComplete = false }, false},
		{"cleanup incomplete", "PLANNER_DEPS_FAILED", func(res *process.Result, _ *error) { res.CleanupComplete = false }, false},
		{"run error", "PLANNER_DEPS_FAILED", func(_ *process.Result, err *error) { *err = process.ErrCapture }, false},
		{"refused", "PLANNER_DEPS_REFUSED", func(_ *process.Result, err *error) { *err = process.ErrInvalid }, false},
		{"timeout", "PLANNER_DEPS_TIMEOUT", func(res *process.Result, _ *error) { res.TimedOut = true }, false},
		{"output limit", "PLANNER_DEPS_OUTPUT_LIMIT", func(res *process.Result, _ *error) { res.Overflow = true }, false},
		{"exit 0 but nothing installed", "PLANNER_DEPS_INCOMPLETE", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAcq(t)
			e.noInstall = tc.noInstall
			e.hook = func(name, sub string, res *process.Result, err *error) {
				if name == "planner_deps" && tc.hook != nil {
					tc.hook(res, err)
				}
			}
			e.r.stages()
			st := e.stage("planner")
			if st.State != "FAIL" || st.Reason != tc.reason || len(st.Subrecords) != 1 || st.Subrecords[0].Name != "planner_deps" || st.Subrecords[0].State != "FAIL" || st.Subrecords[0].Reason != tc.reason {
				t.Fatalf("planner %+v", st)
			}
			if !regexp.MustCompile(`^[A-Z_]{1,40}$`).MatchString(st.Reason) {
				t.Fatalf("reason shape %q", st.Reason)
			}
			for _, c := range e.calls {
				if c == "planner" {
					t.Fatal("the planner test ran after a failed install")
				}
			}
			e.r.setVerdict()
			if e.r.L.TestVerdict != "FAIL" || e.r.L.Overall != "FAIL" {
				t.Fatalf("a failed install must fail the run: %+v", e.r.L)
			}
		})
	}
}

func TestPlannerDepsNotLaunchedWhenUnsafeOrOutOfTime(t *testing.T) {
	// An unsafe earlier outcome blocks planner and its install (existing continuation rule).
	r, e := fixtureRunner(t, "go_build", "cleanup", false)
	r.stages()
	if _, ok := depsSpec(e); ok {
		t.Fatal("npm ci launched after an unsafe outcome")
	}
	// Past the finalization reserve nothing is launched either.
	f := newAcq(t)
	f.r.A.Deadline = time.Now().Add(-time.Minute).Format(time.RFC3339)
	f.r.stages()
	if _, ok := depsSpec(f); ok {
		t.Fatal("npm ci launched past the deadline")
	}
	// The install budget never exceeds what is left before the reserve.
	g := newAcq(t)
	g.r.A.Deadline = time.Now().Add(settlementReserve + 40*time.Second).Format(time.RFC3339)
	g.r.stages()
	if s, ok := depsSpec(g); ok && s.Timeout > 40*time.Second {
		t.Fatalf("install budget %v exceeds the remaining time", s.Timeout)
	}
}

func TestPlannerDepsRequiresTheCommittedLockfileAndNeverCreatesOne(t *testing.T) {
	for _, drop := range []string{"package-lock.json", "package.json"} {
		e := newAcq(t)
		src := t.TempDir()
		_ = os.MkdirAll(filepath.Join(src, "planner"), 0700)
		for _, f := range []string{"package-lock.json", "package.json"} {
			if f != drop {
				_ = os.WriteFile(filepath.Join(src, "planner", f), []byte("{}"), 0600)
			}
		}
		e.r.source = src
		sub := e.r.plannerDeps(time.Hour)
		if sub.State != "FAIL" || sub.Reason != "PLANNER_LOCKFILE_MISSING" || sub.Outcome != nil || len(e.specs) != 0 {
			t.Fatalf("%s missing: %+v specs=%d", drop, sub, len(e.specs))
		}
		if _, err := os.Lstat(filepath.Join(src, "planner", drop)); err == nil {
			t.Fatalf("%s was invented", drop)
		}
	}
}

func TestPlannerDepsRebindsLockfilesToInventoryAndRefusesNpmrc(t *testing.T) {
	good := map[string]string{"package.json": "{\"a\":1}\n", "package-lock.json": "{\"b\":2}\n"}
	setup := func(mutate func(src string)) (*acqEnv, Subrecord) {
		e := newAcq(t)
		src := t.TempDir()
		_ = os.MkdirAll(filepath.Join(src, "planner"), 0700)
		for f, c := range good {
			_ = os.WriteFile(filepath.Join(src, "planner", f), []byte(c), 0600)
			e.r.inv.Files["planner/"+f] = sum([]byte(c))
		}
		e.r.source = src
		if mutate != nil {
			mutate(src)
		}
		return e, e.r.plannerDeps(time.Hour)
	}
	if e, sub := setup(nil); sub.State == "FAIL" && (sub.Reason == "PLANNER_LOCKFILE_CHANGED" || sub.Reason == "PLANNER_NPMRC_REFUSED" || sub.Reason == "PLANNER_SHRINKWRAP_REFUSED") || len(e.specs) != 1 {
		t.Fatalf("matching files must reach npm ci: %+v specs=%d", sub, len(e.specs))
	}
	for name, tc := range map[string]struct {
		mutate func(src string)
		reason string
	}{
		"package.json changed": {func(s string) { _ = os.WriteFile(filepath.Join(s, "planner", "package.json"), []byte("{}"), 0600) }, "PLANNER_LOCKFILE_CHANGED"},
		"lockfile changed":     {func(s string) { _ = os.WriteFile(filepath.Join(s, "planner", "package-lock.json"), []byte("{}"), 0600) }, "PLANNER_LOCKFILE_CHANGED"},
		"lockfile appended": {func(s string) {
			f, _ := os.OpenFile(filepath.Join(s, "planner", "package-lock.json"), os.O_APPEND|os.O_WRONLY, 0600)
			_, _ = f.WriteString(" ")
			_ = f.Close()
		}, "PLANNER_LOCKFILE_CHANGED"},
		".npmrc file": {func(s string) {
			_ = os.WriteFile(filepath.Join(s, "planner", ".npmrc"), []byte("registry=https://x/\n"), 0600)
		}, "PLANNER_NPMRC_REFUSED"},
		".npmrc empty":         {func(s string) { _ = os.WriteFile(filepath.Join(s, "planner", ".npmrc"), nil, 0600) }, "PLANNER_NPMRC_REFUSED"},
		".npmrc dir":           {func(s string) { _ = os.Mkdir(filepath.Join(s, "planner", ".npmrc"), 0700) }, "PLANNER_NPMRC_REFUSED"},
		".npmrc dangling link": {func(s string) { _ = os.Symlink("nowhere", filepath.Join(s, "planner", ".npmrc")) }, "PLANNER_NPMRC_REFUSED"},
		"shrinkwrap file": {func(s string) {
			_ = os.WriteFile(filepath.Join(s, "planner", "npm-shrinkwrap.json"), []byte("{}"), 0600)
		}, "PLANNER_SHRINKWRAP_REFUSED"},
		"shrinkwrap empty":         {func(s string) { _ = os.WriteFile(filepath.Join(s, "planner", "npm-shrinkwrap.json"), nil, 0600) }, "PLANNER_SHRINKWRAP_REFUSED"},
		"shrinkwrap dir":           {func(s string) { _ = os.Mkdir(filepath.Join(s, "planner", "npm-shrinkwrap.json"), 0700) }, "PLANNER_SHRINKWRAP_REFUSED"},
		"shrinkwrap dangling link": {func(s string) { _ = os.Symlink("nowhere", filepath.Join(s, "planner", "npm-shrinkwrap.json")) }, "PLANNER_SHRINKWRAP_REFUSED"},
	} {
		e, sub := setup(tc.mutate)
		if sub.State != "FAIL" || sub.Reason != tc.reason || sub.Outcome != nil || len(e.specs) != 0 {
			t.Fatalf("%s: %+v specs=%d", name, sub, len(e.specs))
		}
	}
	// A file missing from the inventory is refused too.
	e := newAcq(t)
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "planner"), 0700)
	for f, c := range good {
		_ = os.WriteFile(filepath.Join(src, "planner", f), []byte(c), 0600)
	}
	delete(e.r.inv.Files, "planner/package-lock.json")
	e.r.source = src
	if sub := e.r.plannerDeps(time.Hour); sub.Reason != "PLANNER_LOCKFILE_CHANGED" || len(e.specs) != 0 {
		t.Fatalf("unlisted lockfile: %+v", sub)
	}
}
