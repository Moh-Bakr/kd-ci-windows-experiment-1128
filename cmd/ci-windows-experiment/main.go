//go:build ci_experiment

// Experiment-only stage driver. Copy into public Kit and compile with ci_experiment.
//
// Revision 4: anonymous public HTTPS acquisition. The driver owns the fixed Git
// acquisition of one root-supplied commit inside source_identity, using the same
// process.Run owner as every other stage. There is no SSH, deploy key, custom
// secret, commit-status or key-cleanup evidence on this route and no fallback to it.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/keeldock-platform/ci-kit/internal/process"
)

const (
	experimentRepo       = "Moh-Bakr/kd-ci-windows-experiment-1128"
	acquisitionURL       = "https://github.com/" + experimentRepo + ".git"
	bootstrapOrigin      = "https://raw.githubusercontent.com/" + experimentRepo + "/"
	contractID           = "keeldock.windows-experiment.anonymous-acquisition.v1"
	acquisitionMode      = "anonymous_https"
	kitBase              = "0d5b59ec236ac00aff2f173657adaa1e3c73ceb7"
	bootstrapDirName     = "bootstrap"
	manifestFileName     = "bootstrap-binaries.json"
	driverFileName       = "driver.exe"
	inventoryFileName    = "source-inventory.json"
	maxSmallBootstrap    = 1 << 20
	maxBootstrapBinary   = 64 << 20
	hardMaxFiles         = 5000
	hardMaxPathBytes     = 240
	hardMaxFileBytes     = 64 << 20
	hardMaxTotalBytes    = 256 << 20
	driverSourcePath     = "cmd/ci-windows-experiment/main.go"
	driverTestPath       = "cmd/ci-windows-experiment/main_test.go"
	goModPath            = "go.mod"
	goSumPath            = "go.sum"
	scaffoldMapPath      = "experiment/scaffold-map.json"
	manifestRepoPath     = "experiment/bootstrap-binaries.json"
	inventoryRepoPath    = "experiment/source-inventory.json"
	amd64BinaryRepoPath  = ".experiment-tools/windows-amd64/driver.exe"
	arm64BinaryRepoPath  = ".experiment-tools/windows-arm64/driver.exe"
	treeOutputLimit      = 4 << 20
	smallOutputLimit     = 1 << 20
	settlementReserve    = 90 * time.Second
	receiptSchemaVersion = 2
)

// fixedExcluded are the only repository paths that the source inventory leaves out
// to avoid self reference. Each is verified separately when present in the tree.
// The list is bytewise sorted.
var fixedExcluded = []string{
	amd64BinaryRepoPath,
	arm64BinaryRepoPath,
	manifestRepoPath,
	scaffoldMapPath,
	inventoryRepoPath,
}

// acquisitionSteps is the complete ordered subrecord list of source_identity.
var acquisitionSteps = []string{"git_version", "git_init", "git_fetch", "fetch_head_identity", "git_ls_tree", "tree_inspection", "git_checkout", "head_identity", "git_status", "worktree_verification"}

type Identity struct {
	Repo             string `json:"repo"`
	SHA              string `json:"sha"`
	Ref              string `json:"ref"`
	RunID            string `json:"run_id"`
	Attempt          string `json:"attempt"`
	Arch             string `json:"arch"`
	FixtureTree      string `json:"fixture_tree"`
	DiagnosticSHA256 string `json:"diagnostic_sha256"`
	ScaffoldSHA256   string `json:"scaffold_sha256"`
}

// Receipt is the strict, versioned anonymous-acquisition contract written by the
// trusted workflow. Unknown fields (for example the retired key, status or
// owner-evidence fields) are refused, and every required field must be present.
type Receipt struct {
	Schema                  int               `json:"schema_version"`
	Contract                string            `json:"contract"`
	AcquisitionMode         string            `json:"acquisition_mode"`
	Identity                Identity          `json:"identity"`
	Tools                   map[string]string `json:"tools"`
	ResultRoot              string            `json:"result_root"`
	TrustedBase             string            `json:"trusted_base"`
	Deadline                string            `json:"deadline"`
	Bootstrap               BootstrapEvidence `json:"bootstrap"`
	Credentials             CredentialPolicy  `json:"credentials"`
	BootstrapVerdict        string            `json:"bootstrap_verdict"`
	SourceVerification      string            `json:"source_verification"`
	OwnerCleanup            string            `json:"owner_cleanup"`
	ProviderIdentityCleanup string            `json:"provider_identity_cleanup"`
}
type FileEvidence struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type BootstrapEvidence struct {
	Origin    string       `json:"origin"`
	Manifest  FileEvidence `json:"manifest"`
	Driver    FileEvidence `json:"driver"`
	Inventory FileEvidence `json:"inventory"`
}
type CredentialPolicy struct {
	CustomSecrets        *int   `json:"custom_secrets"`
	SSHKey               string `json:"ssh_key"`
	DeployKey            string `json:"deploy_key"`
	EnvironmentSecret    string `json:"environment_secret"`
	StatusWrite          string `json:"status_write"`
	ChildTokenForwarding string `json:"child_token_forwarding"`
}

type Manifest struct {
	Schema          int                       `json:"schema_version"`
	AcquisitionMode string                    `json:"acquisition_mode"`
	Binaries        map[string]ManifestBinary `json:"binaries"`
	Source          ManifestSource            `json:"source"`
}
type ManifestBinary struct {
	BuildArch           string `json:"build_arch"`
	BuildOS             string `json:"build_os"`
	NativeQualification *bool  `json:"native_qualification"`
	Path                string `json:"path"`
	SHA256              string `json:"sha256"`
	Size                int64  `json:"size"`
	TargetArch          string `json:"target_arch"`
	TargetOS            string `json:"target_os"`
}
type ManifestSource struct {
	DiagnosticSHA256   string `json:"diagnostic_sha256"`
	DriverSourceSHA256 string `json:"driver_source_sha256"`
	DriverTestSHA256   string `json:"driver_test_sha256"`
	FixtureTree        string `json:"fixture_tree"`
	GoModSHA256        string `json:"go_mod_sha256"`
	GoSumSHA256        string `json:"go_sum_sha256"`
	InventorySHA256    string `json:"inventory_sha256"`
	KitBase            string `json:"kit_base"`
}

type Limits struct {
	MaxFiles      int   `json:"max_files"`
	MaxPathBytes  int   `json:"max_path_bytes"`
	MaxFileBytes  int64 `json:"max_file_bytes"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
}

// Inventory is the independently bound public build/source inventory. Binaries,
// the manifest, the map and the inventory itself are excluded from Files.
type Inventory struct {
	Schema          int               `json:"schema_version"`
	Repository      string            `json:"repository"`
	KitBase         string            `json:"kit_base"`
	FixtureTree     string            `json:"fixture_tree"`
	Limits          Limits            `json:"limits"`
	Excluded        []string          `json:"excluded_from_inventory"`
	ExecutablePaths []string          `json:"executable_source_paths"`
	Files           map[string]string `json:"files"`
}

type Outcome struct {
	ExitCode        int       `json:"exit_code"`
	Interrupted     bool      `json:"interrupted"`
	ExitObserved    bool      `json:"exit_observed"`
	Signal          string    `json:"signal"`
	TimedOut        bool      `json:"timed_out"`
	Overflow        bool      `json:"overflow"`
	CaptureComplete bool      `json:"capture_complete"`
	CleanupComplete bool      `json:"cleanup_complete"`
	Started         time.Time `json:"started"`
	Ended           time.Time `json:"ended"`
	Stdout          string    `json:"stdout,omitempty"`
	Stderr          string    `json:"stderr,omitempty"`
	SafeDiagnostic  []string  `json:"safe_diagnostic,omitempty"`
}

// Subrecord retains one acquisition command (or logical check) of source_identity
// with its original process outcome; it is never collapsed into the stage verdict.
type Subrecord struct {
	Name    string   `json:"name"`
	State   string   `json:"state"`
	Reason  string   `json:"reason,omitempty"`
	Outcome *Outcome `json:"outcome,omitempty"`
}
type Stage struct {
	Name       string      `json:"name"`
	State      string      `json:"state"`
	Reason     string      `json:"reason,omitempty"`
	Outcome    *Outcome    `json:"outcome,omitempty"`
	Subrecords []Subrecord `json:"subrecords,omitempty"`
}
type Ledger struct {
	Schema          int      `json:"schema_version"`
	AcquisitionMode string   `json:"acquisition_mode"`
	Identity        Identity `json:"identity"`
	Stages          []Stage  `json:"stages"`
	TestVerdict     string   `json:"test_verdict"`
	OwnerCleanup    string   `json:"owner_cleanup"`
	Overall         string   `json:"overall"`
}
type Args struct {
	ID                                     Identity
	Root, Receipt, Go, Node, Git, Deadline string
	// TrustedBase is the provider-supplied runner temp directory (RUNNER_TEMP). The no-link
	// ancestor walk stops here (inclusive); provider-owned ancestors above it are not checked.
	TrustedBase                  string
	GitSHA256, GitVersion        string
	ManifestSHA256, BinarySHA256 string
	InventorySHA256              string
}
type Runner struct {
	A      Args
	L      Ledger
	Now    func() time.Time
	Run    func(context.Context, process.Spec) (process.Result, error)
	Native func(*Runner) NativeCheck
	Self   func() (string, error)
	// Rename and Pause are the ledger-publish seams (production: os.Rename, time.Sleep).
	Rename func(oldPath, newPath string) error
	Pause  func(time.Duration)
	// Notes are fixed non-fatal reason lines (also printed to stderr).
	Notes  []string
	result string
	source string
	// sourceDir is the owned acquisition directory; source becomes sourceDir only
	// after every source_identity check passed.
	sourceDir string
	inv       Inventory
	manifest  Manifest
}

// NativeCheck distinguishes a real query process from policy refusals before launch.
// Result is present only when Commanded is true; this preserves original process
// evidence without inventing a synthetic process result for no-command cases.
type NativeCheck struct {
	Allowed   bool
	Reason    string
	Commanded bool
	Result    process.Result
	Err       error
}

var hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var gitVersionRE = regexp.MustCompile(`^git version [0-9]+\.[0-9]+\.[0-9]+(\.windows\.[0-9]+)?$`)
var repoPathRE = regexp.MustCompile(`^[A-Za-z0-9._@+=,~-]+(/[A-Za-z0-9._@+=,~-]+)*$`)

// shortNameRE matches any NTFS 8.3 short-name alias marker (a tilde followed by a
// digit) in a single path component; such components are refused anywhere.
var shortNameRE = regexp.MustCompile(`~[0-9]`)
var reservedDeviceNames = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "com0": true, "com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true, "lpt0": true, "lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true}

func main() {
	if e := entry(); e != nil {
		// One fixed, path-free reason line (only [A-Z0-9_=:]) precedes the generic token.
		if c := reasonLine(e); c != "" {
			fmt.Fprintln(os.Stderr, c)
		}
		fmt.Fprintln(os.Stderr, "EXPERIMENT_DRIVER_FAILED")
		os.Exit(2)
	}
}
func entry() error {
	a, e := parseArgs()
	if e != nil {
		return refuse("ARGS", e)
	}
	r := Runner{A: a, Now: time.Now, Run: trustedRun(a.TrustedBase, process.Run), Native: nativeHost, Self: os.Executable, Rename: os.Rename, Pause: time.Sleep}
	return r.execute()
}

// trustedRun stamps the provider-supplied trusted base on every owned process, which only
// narrows the no-link ancestor walk of its Root and ResultDir.
func trustedRun(base string, run func(context.Context, process.Spec) (process.Result, error)) func(context.Context, process.Spec) (process.Result, error) {
	return func(ctx context.Context, s process.Spec) (process.Result, error) {
		s.TrustedBase = base
		return run(ctx, s)
	}
}

// refusal is one fixed, path-free driver setup refusal. Code is drawn from a constant
// set; Errno is the bare OS error number of an underlying syscall error, or 0.
type refusal struct {
	Code  string
	Errno uintptr
	Err   error
}

func (f *refusal) Error() string { return "driver refusal " + f.Code }
func (f *refusal) Unwrap() error { return f.Err }

// refuse tags err with a fixed reason code. A nil err stays nil.
func refuse(code string, err error) error {
	if err == nil {
		return nil
	}
	f := &refusal{Code: code, Err: err}
	var en syscall.Errno
	if errors.As(err, &en) {
		f.Errno = uintptr(en)
	}
	return f
}

// reasonLine renders DRIVER_SETUP_REFUSAL:<CODE>[:E<errno>][:<KEY>], or "" for an untagged error.
func reasonLine(err error) string {
	var f *refusal
	if !errors.As(err, &f) || !refusalCodeRE.MatchString(f.Code) {
		return ""
	}
	line := "DRIVER_SETUP_REFUSAL:" + f.Code
	if f.Errno != 0 && f.Errno < 1<<20 {
		line += ":E" + strconv.FormatUint(uint64(f.Errno), 10)
	}
	var pe *parentEnvError
	if f.Code == "PARENT_ENV" && errors.As(f.Err, &pe) {
		line += ":" + sanitizeEnvKey(pe.Key)
	}
	return line
}

var refusalCodeRE = regexp.MustCompile(`^[A-Z0-9_]{1,40}$`)

func parseArgs() (Args, error) {
	var a Args
	flag.StringVar(&a.ID.Repo, "repo", "", "")
	flag.StringVar(&a.ID.SHA, "sha", "", "")
	flag.StringVar(&a.ID.Ref, "ref", "", "")
	flag.StringVar(&a.ID.RunID, "run-id", "", "")
	flag.StringVar(&a.ID.Attempt, "attempt", "", "")
	flag.StringVar(&a.ID.Arch, "arch", "", "")
	flag.StringVar(&a.Root, "result-root", "", "")
	flag.StringVar(&a.Receipt, "bootstrap-receipt", "", "")
	flag.StringVar(&a.Go, "go", "", "")
	flag.StringVar(&a.Node, "node", "", "")
	flag.StringVar(&a.Git, "git", "", "")
	flag.StringVar(&a.GitSHA256, "git-sha256", "", "")
	flag.StringVar(&a.GitVersion, "git-version", "", "")
	flag.StringVar(&a.ID.FixtureTree, "fixture-tree", "", "")
	flag.StringVar(&a.ID.DiagnosticSHA256, "diagnostic-sha256", "", "")
	flag.StringVar(&a.ID.ScaffoldSHA256, "scaffold-sha256", "", "")
	flag.StringVar(&a.ManifestSHA256, "manifest-sha256", "", "")
	flag.StringVar(&a.BinarySHA256, "binary-sha256", "", "")
	flag.StringVar(&a.InventorySHA256, "inventory-sha256", "", "")
	flag.StringVar(&a.Deadline, "deadline", "", "")
	flag.StringVar(&a.TrustedBase, "trusted-base", "", "")
	flag.Parse()
	return a, validateArgs(a)
}
func validateArgs(a Args) error {
	if a.ID.Repo != experimentRepo || !hex40.MatchString(a.ID.SHA) || !strings.HasPrefix(a.ID.Ref, "refs/heads/experiment/ci-windows-") || !safeID.MatchString(a.ID.RunID) || !safeID.MatchString(a.ID.Attempt) || (a.ID.Arch != "amd64" && a.ID.Arch != "arm64") || !hex40.MatchString(a.ID.FixtureTree) || !hex64.MatchString(a.ID.DiagnosticSHA256) || !hex64.MatchString(a.ID.ScaffoldSHA256) {
		return errors.New("identity")
	}
	for _, h := range []string{a.GitSHA256, a.ManifestSHA256, a.BinarySHA256, a.InventorySHA256} {
		if !hex64.MatchString(h) {
			return errors.New("bound hash")
		}
	}
	if !gitVersionRE.MatchString(a.GitVersion) {
		return errors.New("git version binding")
	}
	for _, p := range []string{a.Root, a.Receipt, a.Go, a.Node, a.Git, a.TrustedBase} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errors.New("absolute path")
		}
	}
	// The result root is exactly <trusted base>/kd-windows-experiment/<run>; the base is never a volume root.
	if a.TrustedBase == filepath.Dir(a.TrustedBase) || filepath.Dir(filepath.Dir(a.Root)) != a.TrustedBase {
		return errors.New("trusted base")
	}
	_, e := time.Parse(time.RFC3339, a.Deadline)
	return e
}
func (r *Runner) childEnv() map[string]string {
	out := map[string]string{}
	for _, k := range []string{"PATH", "SYSTEMROOT", "WINDIR"} {
		if v := os.Getenv(k); v != "" {
			out[k] = v
		}
	}
	out["TEMP"] = filepath.Join(r.result, "tmp")
	out["TMP"] = out["TEMP"]
	out["HOME"] = filepath.Join(r.result, "home")
	out["USERPROFILE"] = out["HOME"]
	out["GOCACHE"] = filepath.Join(r.result, "go-cache")
	out["GOMODCACHE"] = filepath.Join(r.result, "go-mod-cache")
	return out
}
func (r *Runner) makeChildHomes() error {
	for _, n := range []string{"tmp", "home", "go-cache", "go-mod-cache"} {
		if e := process.MakePrivateDir(filepath.Join(r.result, n)); e != nil {
			return e
		}
	}
	return nil
}
func (r *Runner) checkEnvironment() error { return validateParentEnv(os.Environ()) }

// parentEnvError names the offending inherited variable. Only the NAME is kept, never the value.
type parentEnvError struct{ Key string }

func (e *parentEnvError) Error() string { return "unexpected inherited environment" }

// envEntryKey splits "K=V". A leading '=' belongs to the key (Windows per-drive cwd
// pseudo-variables such as "=C:=C:\dir"), so the separator is searched after index 0 then.
func envEntryKey(p string) (key, val string) {
	from := 0
	if strings.HasPrefix(p, "=") {
		from = 1
	}
	i := strings.IndexByte(p[from:], '=')
	if i < 0 {
		return p, ""
	}
	return p[:from+i], p[from+i+1:]
}

// isDriveCwdEntry matches exactly the Windows per-drive current-directory pseudo-variable:
// key "=X:" (X an ASCII letter) and a value that is an absolute path on that same drive.
func isDriveCwdEntry(key, val string) bool {
	if len(key) != 3 || key[0] != '=' || key[2] != ':' || !isASCIILetter(key[1]) {
		return false
	}
	if len(val) < 3 || val[1] != ':' || val[2] != '\\' || !strings.EqualFold(val[:1], key[1:2]) {
		return false
	}
	return !strings.ContainsAny(val, "\x00\r\n")
}

func isASCIILetter(b byte) bool { return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }

// asciiEqualFold reports whether s equals the ASCII upper-case token upper using
// ASCII-only case folding (exact byte length; no whitespace, control bytes, or Unicode folds).
func asciiEqualFold(s, upper string) bool {
	if len(s) != len(upper) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != upper[i] {
			return false
		}
	}
	return true
}

// isOSArchEnvEntry matches only OS-injected PROCESSOR_ARCHITECTURE or PROCESSOR_ARCHITEW6432
// whose value is an exact known ASCII Windows architecture token. Never forwarded to children.
func isOSArchEnvEntry(key, val string) bool {
	if !asciiEqualFold(key, "PROCESSOR_ARCHITECTURE") && !asciiEqualFold(key, "PROCESSOR_ARCHITEW6432") {
		return false
	}
	return asciiEqualFold(val, "AMD64") || asciiEqualFold(val, "ARM64") || asciiEqualFold(val, "X86") || asciiEqualFold(val, "IA64")
}

// sanitizeEnvKey keeps only [A-Z0-9_=:] of the upper-cased name, at most 64 characters.
func sanitizeEnvKey(k string) string {
	var b strings.Builder
	for _, c := range []byte(strings.ToUpper(k)) {
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '=' || c == ':' {
			b.WriteByte(c)
			if b.Len() == 64 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "UNNAMED"
	}
	return b.String()
}

func validateParentEnv(env []string) error {
	allowed := map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "TEMP": true, "TMP": true}
	for _, p := range env {
		k, v := envEntryKey(p)
		if isDriveCwdEntry(k, v) || isOSArchEnvEntry(k, v) || allowed[strings.ToUpper(k)] {
			continue
		}
		return &parentEnvError{Key: sanitizeEnvKey(k)}
	}
	return nil
}

// checkTools verifies the three tool paths and binds the Git executable to the
// root-supplied SHA-256 (path/version/hash are root provisioning evidence).
func (r *Runner) checkTools() error {
	for _, p := range []string{r.A.Go, r.A.Node, r.A.Git} {
		st, e := os.Lstat(p)
		if e != nil || !st.Mode().IsRegular() || process.IsLinkMode(st.Mode()) {
			return refuse("TOOL_PATH", errors.New("invalid tool path"))
		}
	}
	h, _, e := hashFile(r.A.Git, hardMaxFileBytes)
	if e != nil || h != r.A.GitSHA256 {
		return refuse("GIT_BINDING", errors.New("git binding"))
	}
	return nil
}

// execute runs the driver. Every setup refusal is tagged with a fixed reason code and,
// when the result root itself is a plain directory, also recorded in a minimal
// bootstrap-side record so the finalizer can report it when no ledger exists.
func (r *Runner) execute() error {
	e := r.executeInner()
	var f *refusal
	if errors.As(e, &f) {
		r.recordRefusal(reasonLine(e))
	}
	return e
}

// refusalRecordName is the minimal bootstrap-side record: one line, [A-Z0-9_=:] only.
const refusalRecordName = "driver-refusal.txt"

func (r *Runner) recordRefusal(line string) {
	if line == "" || r.A.Root == "" {
		return
	}
	st, e := os.Lstat(r.A.Root)
	if e != nil || !st.IsDir() || process.IsLinkMode(st.Mode()) {
		return
	}
	f, e := process.CreatePrivateFile(filepath.Join(r.A.Root, refusalRecordName))
	if e != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

func (r *Runner) executeInner() error {
	r.L = Ledger{Schema: 1, AcquisitionMode: acquisitionMode, Identity: r.A.ID, TestVerdict: "INCOMPLETE", OwnerCleanup: "PENDING", Overall: "PENDING_OWNER_CLEANUP"}
	r.result = r.A.Root
	// Before source verification the only working directory is the protected root.
	r.source = r.A.Root
	if r.A.Receipt != filepath.Join(r.result, "bootstrap.json") {
		return refuse("RECEIPT_PATH", errors.New("receipt path"))
	}
	if e := r.validateReceipt(); e != nil {
		return e
	}
	if filepath.Base(r.result) != r.A.ID.RunID+"-"+r.A.ID.Attempt+"-"+r.A.ID.Arch || filepath.Base(filepath.Dir(r.result)) != "kd-windows-experiment" || !process.UserOnly(r.result, true) {
		return refuse("RESULT_ROOT_ACL", errors.New("result root ACL"))
	}
	// The ancestor walk covers the result root and every component up to and including the
	// provider-supplied trusted base (RUNNER_TEMP); provider-owned ancestors above it are not walked.
	if _, e := process.SafePathFrom(r.A.TrustedBase, r.result, "."); e != nil {
		return refuse("UNSAFE_RESULT_PATH", errors.New("unsafe result path"))
	}
	if _, e := os.Lstat(filepath.Join(r.result, "ledger.json")); !os.IsNotExist(e) {
		return refuse("STALE_LEDGER", errors.New("stale ledger"))
	}
	if e := r.checkEnvironment(); e != nil {
		return refuse("PARENT_ENV", e)
	}
	if e := r.checkTools(); e != nil {
		return e
	}
	if e := r.validateBootstrap(); e != nil {
		return refuse("BOOTSTRAP_FILES", e)
	}
	if e := r.makeChildHomes(); e != nil {
		return refuse("CHILD_HOMES", e)
	}
	r.stages()
	r.setVerdict()
	if e := r.publish(); e != nil {
		return e
	}
	if r.L.TestVerdict == "FAIL" {
		return errors.New("stage failure")
	}
	return nil
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra json.RawMessage
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
func decodeReceipt(b []byte) (Receipt, error) {
	var q Receipt
	return q, decodeStrict(b, &q)
}
func (r *Runner) validateReceipt() error {
	st, se := os.Lstat(r.A.Receipt)
	if se != nil || !st.Mode().IsRegular() || process.IsLinkMode(st.Mode()) || !process.UserOnly(r.A.Receipt, false) {
		return refuse("RECEIPT_ACL", errors.New("receipt ACL or type"))
	}
	b, e := readBounded(r.A.Receipt, 1<<20)
	if e != nil {
		return refuse("RECEIPT_READ", e)
	}
	q, e := decodeReceipt(b)
	if e != nil || checkReceipt(q, r.A) != nil {
		return refuse("RECEIPT_CONTRACT", errors.New("bootstrap evidence incomplete"))
	}
	end, e := time.Parse(time.RFC3339, r.A.Deadline)
	if e != nil || r.Now().After(end.Add(-settlementReserve)) {
		return refuse("FINALIZATION_RESERVE", errors.New("insufficient finalization reserve"))
	}
	return nil
}

// checkReceipt is the positive anonymous-acquisition contract. The absence of a
// retired key field is never accepted as evidence; each required value is checked.
func checkReceipt(q Receipt, a Args) error {
	bad := errors.New("receipt contract")
	if q.Schema != receiptSchemaVersion || q.Contract != contractID || q.AcquisitionMode != acquisitionMode || q.Identity != a.ID || q.ResultRoot != a.Root || q.TrustedBase != a.TrustedBase || q.Deadline != a.Deadline {
		return bad
	}
	if len(q.Tools) != 3 || q.Tools["go"] != a.Go || q.Tools["node"] != a.Node || q.Tools["git"] != a.Git {
		return bad
	}
	if q.BootstrapVerdict != "PASS" || q.SourceVerification != "PENDING_DRIVER" || q.OwnerCleanup != "PENDING" || q.ProviderIdentityCleanup != "PENDING" {
		return bad
	}
	c := q.Credentials
	if c.CustomSecrets == nil || *c.CustomSecrets != 0 || c.SSHKey != "NOT_CREATED" || c.DeployKey != "NOT_CREATED" || c.EnvironmentSecret != "NOT_CREATED" || c.StatusWrite != "NOT_CREATED" || c.ChildTokenForwarding != "EXCLUDED" {
		return bad
	}
	b := q.Bootstrap
	small := func(f FileEvidence, name, sum string) bool {
		return f.Path == bootstrapDirName+"/"+name && f.SHA256 == sum && f.Size > 0 && f.Size <= maxSmallBootstrap
	}
	if b.Origin != bootstrapOrigin+a.ID.SHA+"/" || !small(b.Manifest, manifestFileName, a.ManifestSHA256) || !small(b.Inventory, inventoryFileName, a.InventorySHA256) {
		return bad
	}
	if b.Driver.Path != bootstrapDirName+"/"+driverFileName || b.Driver.SHA256 != a.BinarySHA256 || b.Driver.Size <= 0 || b.Driver.Size > maxBootstrapBinary {
		return bad
	}
	return nil
}

func hashFile(p string, limit int64) (string, int64, error) {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	f, e := os.Open(p)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, limit+1))
	if e != nil {
		return "", 0, e
	}
	if n > limit {
		return "", n, errors.New("file too large")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// validateBootstrap re-verifies the three root-bound public files that the
// trusted workflow downloaded, parses the manifest and inventory strictly, and
// binds the running executable to the verified bootstrap binary.
func (r *Runner) validateBootstrap() error {
	bad := errors.New("bootstrap files")
	dir := filepath.Join(r.A.Root, bootstrapDirName)
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() || process.IsLinkMode(st.Mode()) || !process.UserOnly(dir, true) {
		return bad
	}
	read := func(name, want string) ([]byte, error) {
		p := filepath.Join(dir, name)
		st, e := os.Lstat(p)
		if e != nil || !st.Mode().IsRegular() || process.IsLinkMode(st.Mode()) || !process.UserOnly(p, false) {
			return nil, bad
		}
		b, e := readBounded(p, maxSmallBootstrap)
		if e != nil {
			return nil, bad
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != want {
			return nil, bad
		}
		return b, nil
	}
	mb, e := read(manifestFileName, r.A.ManifestSHA256)
	if e != nil {
		return e
	}
	ib, e := read(inventoryFileName, r.A.InventorySHA256)
	if e != nil {
		return e
	}
	driverPath := filepath.Join(dir, driverFileName)
	dh, _, e := hashFile(driverPath, maxBootstrapBinary)
	if e != nil || dh != r.A.BinarySHA256 || !process.UserOnly(driverPath, false) {
		return bad
	}
	if r.Self == nil {
		return bad
	}
	self, e := r.Self()
	if e != nil {
		return bad
	}
	a, ea := os.Stat(self)
	b, eb := os.Stat(driverPath)
	if ea != nil || eb != nil || !os.SameFile(a, b) {
		return bad
	}
	var m Manifest
	if decodeStrict(mb, &m) != nil || checkManifest(m, r.A) != nil {
		return bad
	}
	inv, e := parseInventory(ib, r.A)
	if e != nil {
		return bad
	}
	r.manifest = m
	r.inv = inv
	return nil
}
func checkManifest(m Manifest, a Args) error {
	bad := errors.New("manifest contract")
	if m.Schema != 2 || m.AcquisitionMode != acquisitionMode {
		return bad
	}
	for _, arch := range []string{"amd64", "arm64"} {
		b, ok := m.Binaries["windows-"+arch]
		if !ok || b.TargetOS != "windows" || b.TargetArch != arch || b.NativeQualification == nil || *b.NativeQualification || b.BuildOS == "" || b.BuildArch == "" || !hex64.MatchString(b.SHA256) || b.Size <= 0 || b.Size > maxBootstrapBinary || b.Path != ".experiment-tools/windows-"+arch+"/driver.exe" {
			return bad
		}
	}
	if len(m.Binaries) != 2 {
		return bad
	}
	mine := m.Binaries["windows-"+a.ID.Arch]
	s := m.Source
	if mine.SHA256 != a.BinarySHA256 || s.InventorySHA256 != a.InventorySHA256 || s.KitBase != kitBase || s.FixtureTree != a.ID.FixtureTree || s.DiagnosticSHA256 != a.ID.DiagnosticSHA256 {
		return bad
	}
	for _, h := range []string{s.DriverSourceSHA256, s.DriverTestSHA256, s.GoModSHA256, s.GoSumSHA256} {
		if !hex64.MatchString(h) {
			return bad
		}
	}
	return nil
}

// safeRepoPath is the single Windows-safe repository path policy applied to the
// tree and to the inventory. It is deliberately a small ASCII allowlist.
func safeRepoPath(p string, maxBytes int) bool {
	if p == "" || len(p) > maxBytes || !repoPathRE.MatchString(p) {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if c == "." || c == ".." || strings.HasSuffix(c, ".") {
			return false
		}
		l := strings.ToLower(c)
		if l == ".git" || l == ".gitmodules" || shortNameRE.MatchString(l) {
			return false
		}
		base := l
		if i := strings.IndexByte(l, '.'); i >= 0 {
			base = l[:i]
		}
		if reservedDeviceNames[base] {
			return false
		}
	}
	return true
}
func parseInventory(b []byte, a Args) (Inventory, error) {
	bad := errors.New("inventory contract")
	var inv Inventory
	if decodeStrict(b, &inv) != nil {
		return inv, bad
	}
	l := inv.Limits
	if inv.Schema != 1 || inv.Repository != experimentRepo || inv.KitBase != kitBase || inv.FixtureTree != a.ID.FixtureTree {
		return inv, bad
	}
	if l.MaxFiles <= 0 || l.MaxFiles > hardMaxFiles || l.MaxPathBytes <= 0 || l.MaxPathBytes > hardMaxPathBytes || l.MaxFileBytes <= 0 || l.MaxFileBytes > hardMaxFileBytes || l.MaxTotalBytes <= 0 || l.MaxTotalBytes > hardMaxTotalBytes || l.MaxFileBytes > l.MaxTotalBytes {
		return inv, bad
	}
	if !equalStrings(inv.Excluded, fixedExcluded) || len(inv.Files) == 0 || len(inv.Files) > l.MaxFiles {
		return inv, bad
	}
	excluded := map[string]bool{}
	for _, p := range fixedExcluded {
		excluded[p] = true
	}
	for p, h := range inv.Files {
		if !safeRepoPath(p, l.MaxPathBytes) || excluded[p] || !hex64.MatchString(h) {
			return inv, bad
		}
	}
	if len(inv.ExecutablePaths) == 0 || !sort.StringsAreSorted(inv.ExecutablePaths) {
		return inv, bad
	}
	seen := map[string]bool{}
	for _, p := range inv.ExecutablePaths {
		if _, ok := inv.Files[p]; !ok || seen[p] {
			return inv, bad
		}
		seen[p] = true
	}
	for _, need := range []string{driverSourcePath, driverTestPath, goModPath, goSumPath, ".github/workflows/windows-experiment.yml"} {
		if !seen[need] {
			return inv, bad
		}
	}
	return inv, nil
}
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// canonicalMap is the canonical path=>raw-SHA-256 JSON: keys sorted bytewise,
// compact separators, no HTML escaping. Its SHA-256 is the root-supplied scaffold hash.
func canonicalMap(m map[string]string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(m)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func (r *Runner) stages() {
	host := r.Native(r)
	nativeStage := Stage{Name: "native_host", State: state(host.Allowed), Reason: host.Reason}
	if host.Commanded {
		o := processOutcome(host.Result)
		nativeStage.Outcome = &o
		if host.Err != nil || host.Result.ExitCode != 0 || !host.Result.ExitObserved || !host.Result.CaptureComplete || !host.Result.CleanupComplete || host.Result.TimedOut || host.Result.Overflow {
			nativeStage.State = "FAIL"
			if nativeStage.Reason == "" {
				nativeStage.Reason = "NATIVE_QUERY_FAILED"
			}
		}
	} else if nativeStage.Reason == "" {
		nativeStage.Reason = "NATIVE_QUERY_NOT_LAUNCHED"
	}
	r.append(nativeStage)
	unsafe := nativeStage.State != "PASS"
	r.sourceIdentity(unsafe)
	unsafe = unsafe || r.L.Stages[len(r.L.Stages)-1].State != "PASS"
	r.command("trusted_tool_diagnostic", r.A.Go, []string{"test", "-json", "./internal/github", "-run", "^TestTrustedExecutableDiagnostic$", "-count=1"}, 4*time.Minute, unsafe, true)
	diag := r.L.Stages[len(r.L.Stages)-1]
	unsafe = unsafe || diag.State != "PASS"
	r.command("go_test", r.A.Go, []string{"test", "./..."}, 7*time.Minute, unsafe, false)
	// Each launch recomputes ownership safety centrally in command: fully owned
	// ordinary failures can continue, but any unsafe preceding outcome blocks.
	r.command("go_vet", r.A.Go, []string{"vet", "./..."}, 3*time.Minute, false, false)
	r.command("go_build", r.A.Go, []string{"build", "./..."}, 3*time.Minute, false, false)
	r.planner()
}

const (
	// plannerDepsBudget bounds the one npm ci. Stage caps (about 20 minutes) plus this fit
	// the 40-minute launch window; the remaining deadline always caps it further.
	plannerDepsBudget      = 5 * time.Minute
	plannerDepsOutputLimit = 1 << 20
)

// Fixed reason codes of the planner dependency install (sub-step planner_deps of the
// planner stage). Any of them fails the planner stage; none is ever a skip-as-pass.
const (
	reasonDepsLockfile   = "PLANNER_LOCKFILE_MISSING"
	reasonDepsChanged    = "PLANNER_LOCKFILE_CHANGED"
	reasonDepsNPMRC      = "PLANNER_NPMRC_REFUSED"
	reasonDepsShrinkwrap = "PLANNER_SHRINKWRAP_REFUSED"
	reasonDepsSetup      = "PLANNER_DEPS_SETUP"
	reasonDepsRefused    = "PLANNER_DEPS_REFUSED"
	reasonDepsTimeout    = "PLANNER_DEPS_TIMEOUT"
	reasonDepsOutput     = "PLANNER_DEPS_OUTPUT_LIMIT"
	reasonDepsFailed     = "PLANNER_DEPS_FAILED"
	reasonDepsIncomplete = "PLANNER_DEPS_INCOMPLETE"
)

// planner installs the committed planner lockfile (npm ci, owned by process.Run) and then
// runs the Node test, so the adapter test genuinely executes. The install is a recorded
// sub-step of the planner stage, which keeps the seven-stage ledger contract unchanged.
func (r *Runner) planner() {
	const name = "planner"
	if !r.prerequisitePassed(name) || !r.safeOwned() {
		r.append(Stage{Name: name, State: "BLOCKED", Reason: "UNSAFE_PREREQUISITE"})
		return
	}
	limit := mustTime(r.A.Deadline).Sub(r.Now()) - settlementReserve
	if limit <= 0 {
		r.append(Stage{Name: name, State: "BLOCKED", Reason: "FINALIZATION_RESERVE"})
		return
	}
	sub := r.plannerDeps(limit)
	if sub.State != "PASS" {
		r.append(Stage{Name: name, State: "FAIL", Reason: sub.Reason, Subrecords: []Subrecord{sub}})
		return
	}
	r.commandChecked(name, r.A.Node, []string{"--test", "--test-reporter=tap", "planner/adapter.test.cjs"}, 3*time.Minute, false, false, plannerVerdict)
	last := &r.L.Stages[len(r.L.Stages)-1]
	last.Subrecords = append([]Subrecord{sub}, last.Subrecords...)
}

// npmCLIPath is the npm CLI script inside the pinned Node toolchain directory.
func (r *Runner) npmCLIPath() string {
	return filepath.Join(filepath.Dir(r.A.Node), "node_modules", "npm", "bin", "npm-cli.js")
}

// plannerDepsSpec is the exact process specification of the install. Its environment is the
// minimal child environment plus only the four admitted npm variables: the public registry,
// a driver-owned cache directory and two empty driver-owned config files. No token is set.
func (r *Runner) plannerDepsSpec(budget time.Duration, resultDir string) process.Spec {
	env := r.childEnv()
	env["npm_config_registry"] = process.NPMRegistry
	env["npm_config_cache"] = filepath.Join(r.result, "npm-cache")
	env["npm_config_userconfig"] = filepath.Join(r.result, "npm-userconfig")
	env["npm_config_globalconfig"] = filepath.Join(r.result, "npm-globalconfig")
	return process.Spec{
		Argv: []string{r.A.Node, r.npmCLIPath(), "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"},
		Root: r.source, Cwd: "planner", ResultDir: resultDir, Env: env, Timeout: budget, OutputLimit: plannerDepsOutputLimit,
	}
}

func (r *Runner) plannerDeps(limit time.Duration) Subrecord {
	const name = "planner_deps"
	fail := func(reason string, o *Outcome) Subrecord {
		return Subrecord{Name: name, State: "FAIL", Reason: reason, Outcome: o}
	}
	// The committed lockfile is the only input; none is ever created here.
	for _, f := range []string{"package.json", "package-lock.json"} {
		st, e := os.Lstat(filepath.Join(r.source, "planner", f))
		if e != nil || !st.Mode().IsRegular() || process.IsLinkMode(st.Mode()) {
			return fail(reasonDepsLockfile, nil)
		}
	}
	// Re-bind both files to the verified inventory immediately before npm ci (the tree was
	// verified earlier, other stages ran since), and refuse any project .npmrc or npm-shrinkwrap.json.
	for _, f := range []string{"package.json", "package-lock.json"} {
		want, listed := r.inv.Files["planner/"+f]
		h, _, e := hashFile(filepath.Join(r.source, "planner", f), r.inv.Limits.MaxFileBytes)
		if !listed || e != nil || h != want {
			return fail(reasonDepsChanged, nil)
		}
	}
	if _, e := os.Lstat(filepath.Join(r.source, "planner", ".npmrc")); !errors.Is(e, fs.ErrNotExist) {
		return fail(reasonDepsNPMRC, nil)
	}
	if _, e := os.Lstat(filepath.Join(r.source, "planner", "npm-shrinkwrap.json")); !errors.Is(e, fs.ErrNotExist) {
		return fail(reasonDepsShrinkwrap, nil)
	}
	budget := plannerDepsBudget
	if budget > limit {
		budget = limit
	}
	dir := filepath.Join(r.result, "stage-planner_deps")
	if e := process.MakePrivateDir(dir); e != nil {
		return fail(reasonDepsSetup, nil)
	}
	if e := process.MakePrivateDir(filepath.Join(r.result, "npm-cache")); e != nil {
		return fail(reasonDepsSetup, nil)
	}
	for _, f := range []string{"npm-userconfig", "npm-globalconfig"} {
		fh, e := process.CreatePrivateFile(filepath.Join(r.result, f))
		if e != nil {
			return fail(reasonDepsSetup, nil)
		}
		if fh.Close() != nil {
			return fail(reasonDepsSetup, nil)
		}
	}
	res, e := r.Run(context.Background(), r.plannerDepsSpec(budget, filepath.Join(dir, "capture")))
	o := processOutcome(res)
	switch {
	case e != nil && errors.Is(e, process.ErrInvalid):
		return fail(reasonDepsRefused, &o)
	case res.TimedOut:
		return fail(reasonDepsTimeout, &o)
	case res.Overflow:
		return fail(reasonDepsOutput, &o)
	case e != nil || res.ExitCode != 0 || !res.ExitObserved || !res.CaptureComplete || !res.CleanupComplete:
		return fail(reasonDepsFailed, &o)
	}
	// Postcondition: the package the adapter test requires is really installed.
	st, se := os.Lstat(filepath.Join(r.source, "planner", "node_modules", "@nx", "devkit", "package.json"))
	if se != nil || !st.Mode().IsRegular() || process.IsLinkMode(st.Mode()) {
		return fail(reasonDepsIncomplete, &o)
	}
	return Subrecord{Name: name, State: "PASS", Outcome: &o}
}
func state(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}
func (r *Runner) append(s Stage) { r.L.Stages = append(r.L.Stages, s) }
func unsafeOutcome(o *Outcome) bool {
	return o != nil && (!o.CleanupComplete || !o.CaptureComplete || o.TimedOut || o.Overflow)
}
func (r *Runner) safeOwned() bool {
	for _, s := range r.L.Stages {
		if s.Outcome == nil && s.State != "PASS" {
			return false
		}
		if unsafeOutcome(s.Outcome) {
			return false
		}
		for _, sub := range s.Subrecords {
			if unsafeOutcome(sub.Outcome) {
				return false
			}
		}
	}
	return true
}

func (r *Runner) prerequisitePassed(next string) bool {
	required := []string{"native_host"}
	if next != "source_identity" {
		required = append(required, "source_identity")
	}
	if next != "source_identity" && next != "trusted_tool_diagnostic" {
		required = append(required, "trusted_tool_diagnostic")
	}
	for _, name := range required {
		found := false
		for _, s := range r.L.Stages {
			if s.Name == name {
				found = true
				if s.State != "PASS" {
					return false
				}
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func (r *Runner) command(name, tool string, args []string, budget time.Duration, blocked, diagnostic bool) {
	r.commandChecked(name, tool, args, budget, blocked, diagnostic, nil)
}

// plannerVerdict reads the TAP summary of the Node test run. node --test exits 0 when the
// only test is skipped (the reviewed dependencies are not provisioned in this experiment),
// so a clean exit alone is never a PASS: at least one test must have passed and none may
// be skipped, failed, cancelled, todo or missing from the summary.
func plannerVerdict(stdout []byte) string {
	n := map[string]int{}
	for _, l := range strings.Split(string(stdout), "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) == 3 && f[0] == "#" {
			if v, e := strconv.Atoi(f[2]); e == nil && v >= 0 {
				n[f[1]] = v
			}
		}
	}
	for _, k := range []string{"tests", "pass", "fail", "cancelled", "skipped", "todo"} {
		if _, ok := n[k]; !ok {
			return "PLANNER_RESULT_UNPARSEABLE"
		}
	}
	switch {
	case n["skipped"] > 0:
		return "PLANNER_TEST_SKIPPED"
	case n["fail"] > 0 || n["cancelled"] > 0 || n["todo"] > 0 || n["pass"] < 1 || n["pass"] != n["tests"]:
		return "PLANNER_TEST_NOT_PASSED"
	}
	return ""
}

// commandChecked is command plus an optional verdict over the captured stdout. A non-empty
// verdict reason turns an otherwise clean process outcome into FAIL with that reason; the
// original process outcome is still retained.
func (r *Runner) commandChecked(name, tool string, args []string, budget time.Duration, blocked, diagnostic bool, verdict func([]byte) string) {
	// Re-evaluate all required boundaries and every previous process outcome
	// before every command, including immediately after vet and build.
	if blocked || !r.prerequisitePassed(name) || !r.safeOwned() {
		r.append(Stage{Name: name, State: "BLOCKED", Reason: "UNSAFE_PREREQUISITE"})
		return
	}
	limit := mustTime(r.A.Deadline).Sub(r.Now()) - settlementReserve
	if limit <= 0 {
		r.append(Stage{Name: name, State: "BLOCKED", Reason: "FINALIZATION_RESERVE"})
		return
	}
	if budget > limit {
		budget = limit
	}
	dir := filepath.Join(r.result, "stage-"+name)
	if e := process.MakePrivateDir(dir); e != nil {
		r.append(Stage{Name: name, State: "FAIL", Reason: "RESULT_DIR"})
		return
	}
	extra := r.childEnv()
	res, e := r.Run(context.Background(), process.Spec{Argv: append([]string{tool}, args...), Root: r.source, Cwd: ".", ResultDir: filepath.Join(dir, "capture"), Env: extra, Timeout: budget, OutputLimit: 1 << 20})
	o := processOutcome(res)
	ok := e == nil && res.ExitCode == 0 && res.CaptureComplete && res.CleanupComplete && !res.TimedOut && !res.Overflow
	if diagnostic {
		var records []string
		records, ok = r.diagnosticRecords(res.StdoutPath)
		o.SafeDiagnostic = records
		ok = ok && e == nil && res.ExitCode == 0 && res.CaptureComplete && res.CleanupComplete && !res.TimedOut && !res.Overflow
	}
	reason := ""
	if ok && verdict != nil {
		out, ve := readBounded(res.StdoutPath, 1<<20)
		if ve != nil {
			reason = "PLANNER_RESULT_UNPARSEABLE"
		} else {
			reason = verdict(out)
		}
		ok = reason == ""
	} else if !ok {
		reason = "PROCESS_OR_DIAGNOSTIC"
	}
	st := Stage{Name: name, State: state(ok), Outcome: &o, Reason: reason}
	r.append(st)
}

// gitBase is the fixed, isolated Git argv prefix. Process environment comes from
// process.Environment (no system config, empty global config, no prompts, only
// the admitted variables); these -c items additionally disable credential
// helpers, askpass, proxies, extra headers, redirects, hooks, filters through
// fsmonitor, submodule recursion and every non-HTTPS protocol.
func (r *Runner) gitBase() []string {
	hooks := filepath.ToSlash(filepath.Join(r.result, "git-hooks"))
	return []string{r.A.Git,
		"-c", "core.hooksPath=" + hooks,
		"-c", "credential.helper=",
		"-c", "core.askPass=",
		"-c", "core.fsmonitor=false",
		"-c", "core.untrackedCache=false",
		"-c", "core.autocrlf=false",
		"-c", "core.symlinks=false",
		"-c", "core.protectNTFS=true",
		"-c", "core.protectHFS=true",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.version=2",
		"-c", "http.followRedirects=false",
		"-c", "http.sslBackend=schannel",
		"-c", "http.sslVerify=true",
		"-c", "http.proxy=",
		"-c", "http.extraHeader=",
		"-c", "http.emptyAuth=false",
		"-c", "http.saveCookies=false",
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"-c", "fetch.recurseSubmodules=false",
		"-c", "submodule.recurse=false",
		"-c", "gc.auto=0",
		"-c", "maintenance.auto=false",
		"-c", "advice.detachedHead=false",
	}
}

func (r *Runner) sourceIdentity(blocked bool) {
	const name = "source_identity"
	if blocked || !r.prerequisitePassed(name) || !r.safeOwned() {
		r.append(Stage{Name: name, State: "BLOCKED", Reason: "UNSAFE_PREREQUISITE"})
		return
	}
	st := Stage{Name: name}
	reason := r.acquire(&st)
	have := map[string]bool{}
	for _, s := range st.Subrecords {
		have[s.Name] = true
	}
	for _, n := range acquisitionSteps {
		if !have[n] {
			st.Subrecords = append(st.Subrecords, Subrecord{Name: n, State: "BLOCKED", Reason: "PRIOR_STEP_FAILED"})
		}
	}
	if reason == "" {
		st.State = "PASS"
		r.source = r.sourceDir
	} else {
		st.State = "FAIL"
		st.Reason = reason
	}
	r.append(st)
}

// acquire performs the fixed anonymous public acquisition and returns a failure
// reason, or "" when every check passed. Dependent source stages never see a
// partial or unverified source directory.
func (r *Runner) acquire(st *Stage) string {
	S := r.A.ID.SHA
	r.sourceDir = filepath.Join(r.result, "source")
	stageDir := filepath.Join(r.result, "stage-source_identity")
	template := filepath.Join(r.result, "git-template")
	for _, d := range []string{stageDir, r.sourceDir, template, filepath.Join(r.result, "git-hooks")} {
		if process.MakePrivateDir(d) != nil {
			return "RESULT_DIR"
		}
	}
	failLast := func(reason string) {
		st.Subrecords[len(st.Subrecords)-1].State = "FAIL"
		st.Subrecords[len(st.Subrecords)-1].Reason = reason
	}
	step := func(name string, args []string, budget time.Duration, limit int64) ([]byte, string) {
		remaining := mustTime(r.A.Deadline).Sub(r.Now()) - settlementReserve
		if remaining <= 0 {
			st.Subrecords = append(st.Subrecords, Subrecord{Name: name, State: "BLOCKED", Reason: "FINALIZATION_RESERVE"})
			return nil, "FINALIZATION_RESERVE"
		}
		if budget > remaining {
			budget = remaining
		}
		resultDir := filepath.Join(stageDir, fmt.Sprintf("%02d-%s", len(st.Subrecords)+1, name))
		res, e := r.Run(context.Background(), process.Spec{Argv: append(r.gitBase(), args...), Root: r.sourceDir, Cwd: ".", ResultDir: resultDir, Env: r.childEnv(), Timeout: budget, OutputLimit: limit})
		o := processOutcome(res)
		ok := e == nil && res.ExitCode == 0 && res.ExitObserved && res.CaptureComplete && res.CleanupComplete && !res.TimedOut && !res.Overflow
		st.Subrecords = append(st.Subrecords, Subrecord{Name: name, State: state(ok), Outcome: &o})
		if !ok {
			failLast("PROCESS_OUTCOME")
			return nil, "ACQUISITION_PROCESS_FAILED"
		}
		b, be := readBounded(res.StdoutPath, limit)
		if be != nil {
			failLast("CAPTURE_UNREADABLE")
			return nil, "ACQUISITION_CAPTURE_UNREADABLE"
		}
		return b, ""
	}
	logic := func(name string, f func() string) string {
		reason := f()
		st.Subrecords = append(st.Subrecords, Subrecord{Name: name, State: state(reason == ""), Reason: reason})
		return reason
	}
	commitOutput := func(b []byte) bool { return string(b) == S+"\n" }

	b, bad := step("git_version", []string{"--version"}, 20*time.Second, 4096)
	if bad != "" {
		return bad
	}
	if strings.TrimSpace(string(b)) != r.A.GitVersion {
		failLast("GIT_VERSION_MISMATCH")
		return "GIT_VERSION_MISMATCH"
	}
	if _, bad = step("git_init", []string{"init", "--quiet", "--template=" + filepath.ToSlash(template)}, 20*time.Second, smallOutputLimit); bad != "" {
		return bad
	}
	if _, bad = step("git_fetch", []string{"fetch", "--no-tags", "--depth=1", "--no-recurse-submodules", acquisitionURL, S}, 2*time.Minute, smallOutputLimit); bad != "" {
		return bad
	}
	b, bad = step("fetch_head_identity", []string{"rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}"}, 20*time.Second, 4096)
	if bad != "" {
		return bad
	}
	if !commitOutput(b) {
		failLast("FETCH_HEAD_MISMATCH")
		return "FETCH_HEAD_MISMATCH"
	}
	if fh, e := readBounded(filepath.Join(r.sourceDir, ".git", "FETCH_HEAD"), 4096); e != nil || !singleFetchHead(fh, S) {
		failLast("FETCH_HEAD_FILE_MISMATCH")
		return "FETCH_HEAD_FILE_MISMATCH"
	}
	treeOut, bad := step("git_ls_tree", []string{"ls-tree", "-r", "-z", "-l", "--full-tree", S}, 30*time.Second, treeOutputLimit)
	if bad != "" {
		return bad
	}
	var entries map[string]treeEntry
	if bad = logic("tree_inspection", func() string {
		var reason string
		entries, reason = inspectTree(treeOut, r.inv)
		return reason
	}); bad != "" {
		return bad
	}
	if _, bad = step("git_checkout", []string{"checkout", "--quiet", "--detach", "--no-recurse-submodules", S, "--"}, time.Minute, smallOutputLimit); bad != "" {
		return bad
	}
	b, bad = step("head_identity", []string{"rev-parse", "--verify", "--quiet", "HEAD^{commit}"}, 20*time.Second, 4096)
	if bad != "" {
		return bad
	}
	if hf, e := readBounded(filepath.Join(r.sourceDir, ".git", "HEAD"), 256); !commitOutput(b) || e != nil || string(hf) != S+"\n" {
		failLast("HEAD_MISMATCH")
		return "HEAD_MISMATCH"
	}
	b, bad = step("git_status", []string{"status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=no"}, 30*time.Second, smallOutputLimit)
	if bad != "" {
		return bad
	}
	if len(b) != 0 {
		failLast("WORKTREE_NOT_CLEAN")
		return "WORKTREE_NOT_CLEAN"
	}
	return logic("worktree_verification", func() string { return r.verifyWorktree(entries) })
}

func singleFetchHead(b []byte, sha string) bool {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	return len(lines) == 1 && strings.HasPrefix(lines[0], sha+"\t")
}

type treeEntry struct {
	mode string
	size int64
}

// inspectTree refuses every unsafe or unlisted entry before any file is materialized.
func inspectTree(b []byte, inv Inventory) (map[string]treeEntry, string) {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return nil, "TREE_OUTPUT_MALFORMED"
	}
	allowed := map[string]bool{}
	for p := range inv.Files {
		allowed[p] = true
	}
	for _, p := range fixedExcluded {
		allowed[p] = true
	}
	entries := map[string]treeEntry{}
	lower := map[string]string{}
	var total int64
	for _, rec := range bytes.Split(b[:len(b)-1], []byte{0}) {
		meta, path, ok := strings.Cut(string(rec), "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 4 || !hex40.MatchString(f[2]) {
			return nil, "TREE_ENTRY_MALFORMED"
		}
		size, e := strconv.ParseInt(f[3], 10, 64)
		if e != nil || size < 0 {
			return nil, "TREE_ENTRY_MALFORMED"
		}
		switch {
		case f[0] == "120000":
			return nil, "TREE_SYMLINK_REFUSED"
		case f[0] == "160000" || f[1] == "commit":
			return nil, "TREE_GITLINK_REFUSED"
		case (f[0] != "100644" && f[0] != "100755") || f[1] != "blob":
			return nil, "TREE_NONREGULAR_REFUSED"
		}
		if !safeRepoPath(path, inv.Limits.MaxPathBytes) {
			return nil, "TREE_UNSAFE_PATH"
		}
		if _, dup := entries[path]; dup {
			return nil, "TREE_DUPLICATE_PATH"
		}
		parts := strings.Split(path, "/")
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			key := strings.ToLower(prefix)
			if prior, seen := lower[key]; seen && prior != prefix {
				return nil, "TREE_CASE_ALIAS"
			}
			lower[key] = prefix
		}
		if !allowed[path] {
			return nil, "TREE_UNLISTED_PATH"
		}
		if size > inv.Limits.MaxFileBytes {
			return nil, "TREE_FILE_TOO_LARGE"
		}
		total += size
		if total > inv.Limits.MaxTotalBytes {
			return nil, "TREE_TOTAL_TOO_LARGE"
		}
		entries[path] = treeEntry{mode: f[0], size: size}
		if len(entries) > inv.Limits.MaxFiles+len(fixedExcluded) {
			return nil, "TREE_FILE_COUNT"
		}
	}
	for p := range inv.Files {
		if _, ok := entries[p]; !ok {
			return nil, "TREE_INVENTORY_MISSING"
		}
	}
	return entries, ""
}

// verifyWorktree proves the materialized directory equals the inspected tree,
// then verifies every raw file byte against the independently bound inventory
// and the root-supplied canonical executable-source map.
func (r *Runner) verifyWorktree(entries map[string]treeEntry) string {
	if st, e := os.Lstat(filepath.Join(r.sourceDir, ".git")); e != nil || !st.IsDir() || process.IsLinkMode(st.Mode()) {
		return "GIT_METADATA_REFUSED"
	}
	return r.verifyFiles(entries)
}

// verifyFiles is the file-level part of verifyWorktree. It ignores a root .git
// directory and is also used to check the deployed composed source offline.
func (r *Runner) verifyFiles(entries map[string]treeEntry) string {
	root := r.sourceDir
	files := map[string]int64{}
	dirs := map[string]bool{}
	e := filepath.WalkDir(root, func(p string, d fs.DirEntry, we error) error {
		if we != nil {
			return we
		}
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if rel == ".git" {
			return filepath.SkipDir
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0 || info.Mode()&fs.ModeIrregular != 0:
			return errors.New("link")
		case info.IsDir():
			dirs[rel] = true
		case info.Mode().IsRegular():
			files[rel] = info.Size()
		default:
			return errors.New("nonregular")
		}
		return nil
	})
	if e != nil {
		return "WORKTREE_ENTRY_REFUSED"
	}
	wantDirs := map[string]bool{}
	for p := range entries {
		if _, ok := files[p]; !ok {
			return "WORKTREE_FILE_MISSING"
		}
		for d := filepath.ToSlash(filepath.Dir(filepath.FromSlash(p))); d != "."; d = filepath.ToSlash(filepath.Dir(filepath.FromSlash(d))) {
			wantDirs[d] = true
		}
	}
	if len(files) != len(entries) {
		return "WORKTREE_UNEXPECTED_FILE"
	}
	if len(dirs) != len(wantDirs) {
		return "WORKTREE_UNEXPECTED_DIRECTORY"
	}
	for d := range dirs {
		if !wantDirs[d] {
			return "WORKTREE_UNEXPECTED_DIRECTORY"
		}
	}
	limits := r.inv.Limits
	actual := map[string]string{}
	var total int64
	for p, size := range files {
		total += size
		if size != entries[p].size || size > limits.MaxFileBytes || total > limits.MaxTotalBytes {
			return "WORKTREE_SIZE_MISMATCH"
		}
		h, _, e := hashFile(filepath.Join(root, filepath.FromSlash(p)), limits.MaxFileBytes)
		if e != nil {
			return "WORKTREE_READ_FAILED"
		}
		actual[p] = h
		if want, listed := r.inv.Files[p]; listed && want != h {
			return "WORKTREE_HASH_MISMATCH"
		}
	}
	other := map[string]string{"amd64": "arm64", "arm64": "amd64"}[r.A.ID.Arch]
	bound := map[string]string{
		manifestRepoPath:  r.A.ManifestSHA256,
		inventoryRepoPath: r.A.InventorySHA256,
		".experiment-tools/windows-" + r.A.ID.Arch + "/driver.exe": r.A.BinarySHA256,
		".experiment-tools/windows-" + other + "/driver.exe":       r.manifest.Binaries["windows-"+other].SHA256,
	}
	for p, want := range bound {
		if h, present := actual[p]; present && h != want {
			return "BOUND_COPY_MISMATCH"
		}
	}
	src := r.manifest.Source
	for p, want := range map[string]string{driverSourcePath: src.DriverSourceSHA256, driverTestPath: src.DriverTestSHA256, goModPath: src.GoModSHA256, goSumPath: src.GoSumSHA256} {
		if actual[p] != want {
			return "MANIFEST_SOURCE_MISMATCH"
		}
	}
	execMap := map[string]string{}
	for _, p := range r.inv.ExecutablePaths {
		execMap[p] = actual[p]
	}
	canon := canonicalMap(execMap)
	sum := sha256.Sum256(canon)
	if hex.EncodeToString(sum[:]) != r.A.ID.ScaffoldSHA256 {
		return "EXECUTABLE_MAP_MISMATCH"
	}
	if _, present := actual[scaffoldMapPath]; present {
		mb, e := readBounded(filepath.Join(root, filepath.FromSlash(scaffoldMapPath)), maxSmallBootstrap)
		if e != nil || !bytes.Equal(mb, canon) {
			return "EXECUTABLE_MAP_COPY_MISMATCH"
		}
	}
	return ""
}

func processOutcome(res process.Result) Outcome {
	return Outcome{ExitCode: res.ExitCode, Interrupted: res.Interrupted, ExitObserved: res.ExitObserved, Signal: res.Signal, TimedOut: res.TimedOut, Overflow: res.Overflow, CaptureComplete: res.CaptureComplete, CleanupComplete: res.CleanupComplete, Started: res.Started, Ended: res.Ended, Stdout: res.StdoutPath, Stderr: res.StderrPath}
}
func (r *Runner) diagnosticRecords(path string) ([]string, bool) {
	b, e := readBounded(path, 1<<20)
	if e != nil {
		return nil, false
	}
	found, passed, failed := false, false, false
	seen := map[string]string{}
	records := []string{}
	row := regexp.MustCompile(`tool=(git|ssh-keygen) exists=(true|false) no_links=(true|false) assessment=(true|false) phase=([0-9]+) trusted_executable=(true|false)`)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var v struct {
			Action string `json:"Action"`
			Test   string `json:"Test"`
			Output string `json:"Output"`
		}
		if json.Unmarshal([]byte(line), &v) != nil {
			return records, false
		}
		if v.Test != "TestTrustedExecutableDiagnostic" {
			continue
		}
		switch v.Action {
		case "run":
			found = true
		case "skip":
			return records, false
		case "pass":
			passed = true
		case "fail":
			failed = true
		case "output":
			if strings.Contains(v.Output, "tool=") {
				m := row.FindStringSubmatch(v.Output)
				if m == nil {
					return records, false
				}
				if prior, exists := seen[m[1]]; exists && prior != m[0] {
					return records, false
				}
				seen[m[1]] = m[0]
				// Identical Logf/Errorf duplicate rows are safe observations, not
				// a trust pass; retain both so a failure stays inspectable.
				records = append(records, m[0])
			}
		}
	}
	return records, found && passed && !failed && seen["git"] != "" && seen["ssh-keygen"] != ""
}
func readBounded(p string, n int64) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, n+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > n {
		return nil, errors.New("truncated")
	}
	return b, nil
}
func (r *Runner) setVerdict() {
	if r.anyFail() {
		r.L.TestVerdict = "FAIL"
		r.L.Overall = "FAIL"
	} else {
		r.L.TestVerdict = "PASS"
		r.L.Overall = "PENDING_OWNER_CLEANUP"
	}
	r.L.OwnerCleanup = "PENDING"
}
func (r *Runner) anyFail() bool {
	for _, s := range r.L.Stages {
		if s.State != "PASS" {
			return true
		}
	}
	return false
}

const (
	publishRenameAttempts = 3
	publishRenamePause    = 250 * time.Millisecond
)

func (r *Runner) rename(from, to string) error {
	if r.Rename != nil {
		return r.Rename(from, to)
	}
	return os.Rename(from, to)
}
func (r *Runner) pause(d time.Duration) {
	if r.Pause != nil {
		r.Pause(d)
		return
	}
	time.Sleep(d)
}

// note reports one fixed, path-free, non-fatal reason line (also kept for tests).
func (r *Runner) note(line string) {
	r.Notes = append(r.Notes, line)
	fmt.Fprintln(os.Stderr, line)
}

// publish writes the ledger exclusively: same-directory private temp file, synced and
// closed before it is renamed. A failed rename is retried (a scanner or indexer can hold
// the fresh file briefly on Windows); if every rename fails the bytes are written with an
// exclusive create and read back, and the fallback is always reported as a reason line.
// Nothing here succeeds silently on a degraded path, and a failed path never leaves a
// partial ledger.json behind.
func (r *Runner) publish() error {
	p := filepath.Join(r.result, "ledger.json")
	if _, e := os.Lstat(p); !os.IsNotExist(e) {
		return refuse("PUBLISH_EXISTS", errors.New("ledger exists"))
	}
	tmp := p + ".tmp"
	f, e := process.CreatePrivateFile(tmp)
	if e != nil {
		return refuse("PUBLISH_CREATE", e)
	}
	b, e := json.MarshalIndent(r.L, "", "  ")
	if e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		_ = os.Remove(tmp)
		return refuse("PUBLISH_WRITE", e)
	}
	if ce != nil {
		_ = os.Remove(tmp)
		return refuse("PUBLISH_CLOSE", ce)
	}
	var re error
	for i := 0; i < publishRenameAttempts; i++ {
		if re = r.rename(tmp, p); re == nil {
			return nil
		}
		if i+1 < publishRenameAttempts {
			r.pause(publishRenamePause)
		}
	}
	// Fallback: exclusive create of the final name, write, sync, close, read back.
	fb := func() error {
		out, e := process.CreatePrivateFile(p)
		if e != nil {
			return e
		}
		_, e = out.Write(b)
		if e == nil {
			e = out.Sync()
		}
		if ce := out.Close(); e == nil {
			e = ce
		}
		if e != nil {
			_ = os.Remove(p)
			return e
		}
		got, e := os.ReadFile(p)
		if e != nil || !bytes.Equal(got, b) {
			_ = os.Remove(p)
			return errors.New("ledger readback")
		}
		return nil
	}
	if e := fb(); e != nil {
		return refuse("PUBLISH_RENAME", re)
	}
	_ = os.Remove(tmp)
	line := "DRIVER_SETUP_NOTE:PUBLISH_RENAME_FALLBACK"
	var en syscall.Errno
	if errors.As(re, &en) && en != 0 && en < 1<<20 {
		line += ":E" + strconv.FormatUint(uint64(en), 10)
	}
	r.note(line)
	return nil
}
func mustTime(s string) time.Time { t, _ := time.Parse(time.RFC3339, s); return t }
func nativeQuery(want, goos, native string, emulated bool) (bool, string) {
	if goos != "windows" {
		return false, "OS"
	}
	if emulated {
		return false, "EMULATED"
	}
	if want != native {
		return false, "ARCH"
	}
	return true, ""
}

// nativeRegisterKey is the machine-level registry key whose PROCESSOR_ARCHITECTURE value
// names the real hardware architecture; emulation does not change it.
const nativeRegisterKey = process.NativeArchRegistryKey

// nativeArgv is the one fixed native-architecture query: reg.exe by absolute path under
// SYSTEMROOT\System32 with fixed arguments. It is exactly the shape that the process
// owner's argv policy admits for reg.exe (tests push this very argv through the real validator).
func nativeArgv(systemRoot string) ([]string, bool) {
	if systemRoot == "" || !filepath.IsAbs(systemRoot) || filepath.Clean(systemRoot) != systemRoot {
		return nil, false
	}
	reg := filepath.Join(systemRoot, "System32", "reg.exe")
	return []string{reg, "query", nativeRegisterKey, "/v", "PROCESSOR_ARCHITECTURE"}, true
}

// parseNativeArch parses reg.exe query output strictly. Accepted output is exactly the
// key header line followed by one value line of three whitespace-separated fields
// PROCESSOR_ARCHITECTURE, REG_SZ, <value>; blank lines are ignored and nothing else
// is. AMD64 maps to amd64, ARM64 to arm64; anything else returns "".
func parseNativeArch(out []byte) string {
	lines := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 || !strings.EqualFold(lines[0], `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`) {
		return ""
	}
	f := strings.Fields(lines[1])
	if len(f) != 3 || f[0] != "PROCESSOR_ARCHITECTURE" || f[1] != "REG_SZ" {
		return ""
	}
	return map[string]string{"AMD64": "amd64", "ARM64": "arm64"}[f[2]]
}

func nativeHost(r *Runner) NativeCheck {
	if runtime.GOOS != "windows" {
		return NativeCheck{Reason: "OS_MISMATCH"}
	}
	return r.nativeQueryHost(os.Getenv("SYSTEMROOT"))
}

// nativeQueryHost launches the fixed reg.exe query through the process owner and
// classifies the outcome; separated from nativeHost so tests drive it on any OS.
func (r *Runner) nativeQueryHost(systemRoot string) NativeCheck {
	argv, ok := nativeArgv(systemRoot)
	if !ok {
		return NativeCheck{Reason: "SYSTEMROOT_PATH_UNAVAILABLE"}
	}
	dir := filepath.Join(r.result, "stage-native-host")
	if process.MakePrivateDir(dir) != nil {
		return NativeCheck{Reason: "NATIVE_RESULT_DIR"}
	}
	budget := 20 * time.Second
	left := mustTime(r.A.Deadline).Sub(r.Now()) - settlementReserve
	if left <= 0 {
		return NativeCheck{Reason: "FINALIZATION_RESERVE"}
	}
	if budget > left {
		budget = left
	}
	res, e := r.Run(context.Background(), process.Spec{Argv: argv, Root: r.source, Cwd: ".", ResultDir: filepath.Join(dir, "capture"), Env: r.childEnv(), Timeout: budget, OutputLimit: 1024})
	check := NativeCheck{Commanded: true, Result: res, Err: e}
	if e != nil || res.ExitCode != 0 || !res.ExitObserved || !res.CaptureComplete || !res.CleanupComplete || res.TimedOut || res.Overflow {
		check.Reason = "NATIVE_QUERY_FAILED"
		return check
	}
	b, e := readBounded(res.StdoutPath, 1024)
	if e != nil {
		check.Reason = "NATIVE_CAPTURE_FAILED"
		return check
	}
	native := parseNativeArch(b)
	if native == "" {
		check.Reason = "NATIVE_ARCH_UNKNOWN"
		return check
	}
	check.Allowed, check.Reason = nativeQuery(r.A.ID.Arch, "windows", native, runtime.GOARCH != native)
	return check
}

var _ = fmt.Sprint
