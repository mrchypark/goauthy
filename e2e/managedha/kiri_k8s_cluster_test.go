//go:build e2e

package managedha_e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/operator"
)

type kiriK8sClusterEnv struct {
	t                 *testing.T
	root              string
	kiriCLI           string
	kiriContainer     string
	dockerContext     string
	kubeContext       string
	kubeconfig        string
	namespace         string
	hostDataDir       string
	image             string
	ownsImage         bool
	operatorInstalled bool
	guarded           bool
	basePort          int
	manifestDir       string
	tempDir           string
	created           bool
	forwardPids       []*exec.Cmd
	podNames          []string
	podURLs           []string
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func resolveKiriDockerContext() string {
	if v, ok := os.LookupEnv("GOAUTHY_E2E_DOCKER_CONTEXT"); ok {
		return strings.TrimSpace(v)
	}
	return defaultKiriDockerContext
}

func resolveKiriKubeContext() string {
	if v := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_KUBE_CONTEXT")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_KIRI_CONTEXT")); v != "" {
		return v
	}
	return defaultKiriKubeContext
}

func resolveKiriCLI() string {
	if p, err := exec.LookPath("kiri"); err == nil && p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".kiri", "bin", "kiri")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func resolveKiriKubeconfig(kubeContext string) string {
	if v := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_KUBECONFIG")); v != "" {
		return v
	}
	if strings.TrimSpace(os.Getenv("KUBECONFIG")) != "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "kubectl", "--context", kubeContext, "get", "nodes", "-o", "name").Run() == nil {
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".kiri", "kubeconfig")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func dockerCmdArgs(dockerContext string, args ...string) []string {
	if dockerContext != "" {
		return append([]string{"--context", dockerContext}, args...)
	}
	return args
}

func kubectlCmdArgs(kubeconfig, kubeContext string, args ...string) []string {
	out := make([]string, 0, len(args)+4)
	if kubeconfig != "" {
		out = append(out, "--kubeconfig", kubeconfig)
	}
	out = append(out, "--context", kubeContext)
	return append(out, args...)
}

func verifyKiriK8sPreflight(t *testing.T, root, kiriCLI, dockerContext, kiriContainer, kubeconfig, kubeContext string) {
	t.Helper()

	runCmdOut(t, 20*time.Second, root, filepath.Join(root, "scripts", "e2e-preflight.sh"), "host-capacity")

	if kiriCLI != "" {
		// Kiri writes kubeconfig notices to stderr alongside JSON on stdout.
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		statusOut, err := exec.CommandContext(ctx, kiriCLI, "k8s", "status", "--json").Output()
		if err != nil {
			t.Fatalf("kiri k8s status: %v", err)
		}
		var status struct {
			State   string `json:"state"`
			Context string `json:"context"`
		}
		if err := json.Unmarshal(statusOut, &status); err != nil {
			t.Fatalf("parse kiri k8s status --json output %q: %v", statusOut, err)
		}
		if status.State != "running" {
			t.Fatalf("kiri k8s is not running (state=%q); run `kiri k8s start` first", status.State)
		}
	}

	inspectArgs := dockerCmdArgs(dockerContext, "inspect", "-f", "{{.State.Running}}", kiriContainer)
	inspectCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	inspectOut, inspectErr := exec.CommandContext(inspectCtx, "docker", inspectArgs...).CombinedOutput()
	if inspectErr != nil || strings.TrimSpace(string(inspectOut)) != "true" {
		if kiriCLI == "" {
			t.Fatalf("neither `kiri` CLI nor running container %q is available (inspect err=%v, out=%q); install Kiri and run `kiri k8s start`",
				kiriContainer, inspectErr, strings.TrimSpace(string(inspectOut)))
		}
		t.Fatalf("kiri-k8s container %q is not running (inspect err=%v, out=%q); run `kiri k8s start`",
			kiriContainer, inspectErr, strings.TrimSpace(string(inspectOut)))
	}

	nodesArgs := kubectlCmdArgs(kubeconfig, kubeContext, "get", "nodes", "-o", `jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}`)
	nodesOut := runCmdOut(t, 15*time.Second, root, "kubectl", nodesArgs...)
	if !slices.Contains(strings.Fields(nodesOut), "True") {
		t.Fatalf("kiri-k8s node in context %q is not Ready: %q", kubeContext, strings.TrimSpace(nodesOut))
	}

	// Prefer scripts/e2e-preflight.sh kiri-inotify when present; fall back safely to direct container sysctl read.
	inotifyCtx, inotifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer inotifyCancel()
	preflightCmd := exec.CommandContext(inotifyCtx, filepath.Join(root, "scripts", "e2e-preflight.sh"), "kiri-inotify")
	preflightCmd.Dir = root
	preflightCmd.Env = append(os.Environ(),
		"GOAUTHY_E2E_KIRI_CONTAINER="+kiriContainer,
		"GOAUTHY_E2E_DOCKER_CONTEXT="+dockerContext,
	)
	if err := preflightCmd.Run(); err != nil {
		execArgs := dockerCmdArgs(dockerContext, "exec", kiriContainer, "cat", "/proc/sys/fs/inotify/max_user_instances")
		raw := strings.TrimSpace(runCmdOut(t, 15*time.Second, root, "docker", execArgs...))
		val, convErr := strconv.Atoi(raw)
		if convErr != nil || val < 256 {
			t.Fatalf("kiri-k8s container %q fs.inotify.max_user_instances=%q (want >= 256, err=%v)", kiriContainer, raw, convErr)
		}
	}
}

func runKiriK8sDockerBuild(ctx context.Context, root, dockerContext, image string) error {
	args := dockerCmdArgs(dockerContext, "buildx", "build", "--load", "--tag", image, root)
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	return fmt.Errorf("docker %s failed: %w\n%s", strings.Join(args, " "), err, out)
}

func buildKiriK8sGoauthyImage(t *testing.T, timeout time.Duration, root, dockerContext, image string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := runKiriK8sDockerBuild(ctx, root, dockerContext, image); err != nil {
		t.Fatal(err)
	}
}

func importImageToKiriK8s(t *testing.T, timeout time.Duration, root, dockerContext, kiriContainer, image string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	saveCmd := exec.CommandContext(ctx, "docker", dockerCmdArgs(dockerContext, "save", image)...)
	saveCmd.Dir = root
	var saveErr bytes.Buffer
	saveCmd.Stderr = &saveErr

	pr, pw := io.Pipe()
	saveCmd.Stdout = pw

	importCmd := exec.CommandContext(ctx, "docker", dockerCmdArgs(
		dockerContext,
		"exec", "-i", kiriContainer,
		"ctr", "-a", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images", "import", "-",
	)...)
	importCmd.Dir = root
	importCmd.Stdin = pr
	var importOut bytes.Buffer
	importCmd.Stdout = &importOut
	importCmd.Stderr = &importOut

	if err := saveCmd.Start(); err != nil {
		t.Fatalf("start docker save %s: %v", image, err)
	}
	if err := importCmd.Start(); err != nil {
		_ = pw.Close()
		_ = saveCmd.Wait()
		t.Fatalf("start kiri-k8s ctr import %s: %v", image, err)
	}

	saveWaitErr := saveCmd.Wait()
	_ = pw.Close()
	importWaitErr := importCmd.Wait()
	_ = pr.Close()

	if saveWaitErr != nil {
		t.Fatalf("docker save %s failed: %v\n%s", image, saveWaitErr, saveErr.String())
	}
	if importWaitErr != nil {
		t.Fatalf("kiri-k8s ctr import %s failed: %v\n%s", image, importWaitErr, importOut.String())
	}
}

func hostDataDirForNamespace(t *testing.T, namespace string) string {
	t.Helper()
	runID := strings.TrimPrefix(namespace, "goauthy-e2e-")
	runID = strings.Trim(runID, "/ ")
	if runID == "" || strings.Contains(runID, "/") || strings.Contains(runID, "..") {
		runID = randomHex(t, 4)
	}
	return "/var/lib/goauthy-versity-data-" + runID
}

func splitYAMLDocuments(rendered string) [][]string {
	lines := strings.Split(rendered, "\n")
	var docs [][]string
	var cur []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "---" {
			if len(cur) > 0 {
				docs = append(docs, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		docs = append(docs, cur)
	}
	return docs
}

func yamlLeadingIndent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

type yamlScalarLine struct {
	prefix   string
	key      string
	unquoted string
	quote    byte
	suffix   string
}

func parseYAMLScalarLine(line string) (yamlScalarLine, bool) {
	leadingLen := yamlLeadingIndent(line)
	prefix := line[:leadingLen]
	rest := line[leadingLen:]
	if strings.HasPrefix(rest, "- ") || strings.HasPrefix(rest, "-\t") {
		extra := rest[2:]
		ws := len(extra) - len(strings.TrimLeft(extra, " \t"))
		prefix += rest[:2+ws]
		rest = extra[ws:]
	}
	colonIdx := strings.IndexByte(rest, ':')
	if colonIdx <= 0 {
		return yamlScalarLine{}, false
	}
	key := rest[:colonIdx]
	if strings.ContainsAny(key, " \t\"'") {
		return yamlScalarLine{}, false
	}
	afterColon := rest[colonIdx+1:]
	wsAfterLen := len(afterColon) - len(strings.TrimLeft(afterColon, " \t"))
	if wsAfterLen == 0 {
		return yamlScalarLine{}, false
	}
	prefix += key + ":" + afterColon[:wsAfterLen]
	valAndComment := afterColon[wsAfterLen:]
	if valAndComment == "" || strings.HasPrefix(valAndComment, "#") {
		return yamlScalarLine{}, false
	}

	if valAndComment[0] == '"' || valAndComment[0] == '\'' {
		q := valAndComment[0]
		endIdx := -1
		for i := 1; i < len(valAndComment); i++ {
			if q == '"' && valAndComment[i] == '\\' {
				i++
				continue
			}
			if q == '\'' && valAndComment[i] == '\'' && i+1 < len(valAndComment) && valAndComment[i+1] == '\'' {
				i++
				continue
			}
			if valAndComment[i] == q {
				endIdx = i
				break
			}
		}
		if endIdx < 0 {
			return yamlScalarLine{}, false
		}
		suffix := valAndComment[endIdx+1:]
		trimmedSuffix := strings.TrimLeft(suffix, " \t")
		if trimmedSuffix != "" && !strings.HasPrefix(trimmedSuffix, "#") {
			return yamlScalarLine{}, false
		}
		return yamlScalarLine{
			prefix:   prefix,
			key:      key,
			unquoted: valAndComment[1:endIdx],
			quote:    q,
			suffix:   suffix,
		}, true
	}

	commentIdx := -1
	for i := 0; i < len(valAndComment); i++ {
		if valAndComment[i] == '#' && i > 0 && (valAndComment[i-1] == ' ' || valAndComment[i-1] == '\t') {
			commentIdx = i
			break
		}
	}
	var valPart, suffix string
	if commentIdx >= 0 {
		valPart = valAndComment[:commentIdx]
		suffix = valAndComment[commentIdx:]
	} else {
		valPart = valAndComment
	}
	trimmedVal := strings.TrimRight(valPart, " \t\r")
	suffix = valPart[len(trimmedVal):] + suffix
	return yamlScalarLine{
		prefix:   prefix,
		key:      key,
		unquoted: trimmedVal,
		suffix:   suffix,
	}, true
}

func formatYAMLScalar(val string, quote byte) string {
	if quote == '"' || quote == '\'' {
		return string(quote) + val + string(quote)
	}
	return val
}

func yamlDocKindAndName(doc []string) (kind, name string) {
	inMetadata := false
	metaIndent := -1
	for _, line := range doc {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := yamlLeadingIndent(line)
		if indent == 0 {
			inMetadata = false
			metaIndent = -1
			if s, ok := parseYAMLScalarLine(line); ok && s.key == "kind" {
				kind = s.unquoted
				continue
			}
			keyPart := strings.TrimSpace(strings.SplitN(trimmed, "#", 2)[0])
			if keyPart == "metadata:" {
				inMetadata = true
			}
			continue
		}
		if inMetadata {
			if metaIndent < 0 {
				metaIndent = indent
			}
			if indent == metaIndent {
				if s, ok := parseYAMLScalarLine(line); ok && s.key == "name" {
					name = s.unquoted
				}
			}
		}
	}
	return kind, name
}

func stripCRDAndPlaceholderSecrets(rendered string) string {
	docs := splitYAMLDocuments(rendered)
	kept := make([]string, 0, len(docs))
	for _, doc := range docs {
		hasContent := false
		for _, line := range doc {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				hasContent = true
				break
			}
		}
		if !hasContent {
			continue
		}
		kind, name := yamlDocKindAndName(doc)
		if kind == "CustomResourceDefinition" {
			continue
		}
		if kind == "Secret" && (name == "goauthy-secrets" || name == "goauthy-software-statement-trust") {
			continue
		}
		kept = append(kept, strings.Join(doc, "\n"))
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n---\n") + "\n"
}

func isTokenIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
}

func replaceBoundedToken(input, oldTok, newTok string, checkPrev, checkNext func(byte) bool) string {
	if oldTok == "" || oldTok == newTok {
		return input
	}
	var b strings.Builder
	start := 0
	for {
		idx := strings.Index(input[start:], oldTok)
		if idx < 0 {
			b.WriteString(input[start:])
			break
		}
		abs := start + idx
		end := abs + len(oldTok)
		prevOK := abs == 0 || checkPrev == nil || checkPrev(input[abs-1])
		nextOK := end == len(input) || checkNext == nil || checkNext(input[end])
		if prevOK && nextOK {
			b.WriteString(input[start:abs])
			b.WriteString(newTok)
		} else {
			b.WriteString(input[start:end])
		}
		start = end
	}
	return b.String()
}

func normalizeManifestsForNamespace(rendered, namespace string) string {
	if namespace == "" || namespace == "goauthy" {
		return rendered
	}
	docs := splitYAMLDocuments(rendered)
	outDocs := make([]string, 0, len(docs))
	for _, doc := range docs {
		kind, _ := yamlDocKindAndName(doc)
		inMetadata := false
		metaIndent := -1
		outLines := make([]string, len(doc))
		for i, line := range doc {
			trimmed := strings.TrimSpace(line)
			indent := yamlLeadingIndent(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				if indent == 0 {
					inMetadata = false
					metaIndent = -1
					keyPart := strings.TrimSpace(strings.SplitN(trimmed, "#", 2)[0])
					if keyPart == "metadata:" {
						inMetadata = true
					}
				} else if inMetadata && metaIndent < 0 {
					metaIndent = indent
				}
			}

			updated := line
			if s, ok := parseYAMLScalarLine(updated); ok {
				if s.key == "namespace" && s.unquoted == "goauthy" {
					updated = s.prefix + formatYAMLScalar(namespace, s.quote) + s.suffix
				} else if kind == "Namespace" && inMetadata && indent == metaIndent && s.key == "name" && s.unquoted == "goauthy" {
					updated = s.prefix + formatYAMLScalar(namespace, s.quote) + s.suffix
				}
			}

			updated = strings.ReplaceAll(updated, "versity.goauthy.svc.cluster.local", "versity."+namespace+".svc.cluster.local")
			updated = strings.ReplaceAll(updated, ".goauthy.svc.cluster.local", "."+namespace+".svc.cluster.local")
			updated = replaceBoundedToken(
				updated,
				"goauthy.svc.cluster.local",
				namespace+".svc.cluster.local",
				func(prev byte) bool {
					return !((prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '-')
				},
				func(next byte) bool { return !isTokenIdentChar(next) },
			)
			outLines[i] = updated
		}
		outDocs = append(outDocs, strings.Join(outLines, "\n"))
	}
	if len(outDocs) == 0 {
		return ""
	}
	return strings.Join(outDocs, "\n---\n") + "\n"
}

func setupKiriK8sManagedHACluster(t *testing.T) *kiriK8sClusterEnv {
	t.Helper()
	return setupKiriCluster(t, "")
}

func setupKiriCluster(t *testing.T, guardImage string) *kiriK8sClusterEnv {
	t.Helper()
	requireDockerAvailable(t)
	root := repoRoot(t)
	manifestDir := discoverManagedHAManifestDir(t)

	for _, tool := range []string{"docker", "kubectl", "kustomize", "helm", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("missing required tool %q: %v", tool, err)
		}
	}

	basePort := 18980
	if p := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_PORT")); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1024 || parsed > 65532 {
			t.Fatalf("invalid GOAUTHY_E2E_PORT=%q", p)
		}
		basePort = parsed
	}
	for offset := 0; offset < 3; offset++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", basePort+offset))
		if err != nil {
			t.Fatalf("port %d in use: %v", basePort+offset, err)
		}
		_ = ln.Close()
	}

	kiriCLI := resolveKiriCLI()
	dockerContext := resolveKiriDockerContext()
	kubeContext := resolveKiriKubeContext()
	kiriContainer := envOrDefault("GOAUTHY_E2E_KIRI_CONTAINER", defaultKiriK8sContainer)
	kubeconfig := resolveKiriKubeconfig(kubeContext)

	nsPrefix := envOrDefault("GOAUTHY_E2E_NAMESPACE_PREFIX", "goauthy-e2e")
	namespace := envOrDefault("GOAUTHY_E2E_NAMESPACE", nsPrefix+"-"+randomHex(t, 4))
	hostDataDir := hostDataDirForNamespace(t, namespace)

	image := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_IMAGE"))
	ownsImage := false
	if image == "" {
		image = "goauthy:e2e-" + randomHex(t, 4)
		ownsImage = true
	}

	if guardImage != "" {
		image, ownsImage = guardImage, false
		manifestDir = filepath.Join(root, "deploy", "managed-ha-guard")
	}
	verifyKiriK8sPreflight(t, root, kiriCLI, dockerContext, kiriContainer, kubeconfig, kubeContext)

	if exec.Command("kubectl", kubectlCmdArgs(kubeconfig, kubeContext, "get", "namespace", namespace)...).Run() == nil {
		t.Fatalf("refusing to reuse existing namespace %q in context %q", namespace, kubeContext)
	}

	env := &kiriK8sClusterEnv{
		guarded:       guardImage != "",
		t:             t,
		root:          root,
		kiriCLI:       kiriCLI,
		kiriContainer: kiriContainer,
		dockerContext: dockerContext,
		kubeContext:   kubeContext,
		kubeconfig:    kubeconfig,
		namespace:     namespace,
		hostDataDir:   hostDataDir,
		image:         image,
		ownsImage:     ownsImage,
		basePort:      basePort,
		manifestDir:   manifestDir,
		tempDir:       t.TempDir(),
	}
	t.Cleanup(env.cleanup)

	if !env.guarded {
		if strings.TrimSpace(os.Getenv("GOAUTHY_E2E_IMAGE")) == "" || exec.Command("docker", dockerCmdArgs(dockerContext, "image", "inspect", image)...).Run() != nil {
			buildKiriK8sGoauthyImage(t, 6*time.Minute, root, dockerContext, image)
		}
		importImageToKiriK8s(t, 3*time.Minute, root, dockerContext, kiriContainer, image)
	}

	if exec.Command("docker", dockerCmdArgs(dockerContext, "image", "inspect", defaultVersityImage)...).Run() == nil {
		importImageToKiriK8s(t, 2*time.Minute, root, dockerContext, kiriContainer, defaultVersityImage)
	}

	env.deployManagedCluster()
	return env
}

func (k *kiriK8sClusterEnv) deployManagedCluster() {
	k.t.Helper()

	nsYAML := runCmdOut(k.t, 15*time.Second, k.root, "kubectl", kubectlCmdArgs(
		k.kubeconfig, k.kubeContext, "create", "namespace", k.namespace, "--dry-run=client", "-o", "yaml",
	)...)
	k.created = true
	k.kubectlWithStdin(nsYAML, "apply", "-f", "-")

	// Use the chart shipped in the pinned Go module. Helm leaves shared CRDs intact.
	moduleDir := strings.TrimSpace(runCmdOut(k.t, 30*time.Second, k.root, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/mrchypark/rhiza"))
	chart := filepath.Join(moduleDir, "deploy", "helm", "rhiza-operator")
	k.operatorInstalled = true
	install := k.helmArgs("install", "rhiza", chart, "--wait", "--timeout", "2m")
	if os.Getenv("GOAUTHY_E2E_USE_EXISTING_CRDS") == "1" {
		install = append(install, "--skip-crds")
	}
	const pinnedRhizaOperatorImage = "ghcr.io/mrchypark/rhiza-operator@sha256:22d67207b08f823ea8af599318515c547615377d8687cbb5cdfdd555dfd5be1f"
	opImg := strings.TrimSpace(os.Getenv("GOAUTHY_E2E_OPERATOR_IMAGE"))
	if k.guarded {
		if opImg != "" {
			name, digest, hasDigest := strings.Cut(opImg, "@")
			repo, tag := name, "local"
			if slash := strings.LastIndex(name, "/"); slash < strings.LastIndex(name, ":") {
				idx := strings.LastIndex(name, ":")
				repo, tag = name[:idx], name[idx+1:]
			}
			if hasDigest {
				install = append(install, "--set-string", "image.repository="+repo, "--set-string", "image.tag="+tag+"@"+digest)
			} else {
				install = append(install, "--set-string", "image.repository="+repo, "--set-string", "image.tag="+tag)
			}
		} else {
			install = append(install, "--set-string", "image.tag=v0.49.1@sha256:22d67207b08f823ea8af599318515c547615377d8687cbb5cdfdd555dfd5be1f")
		}
	}
	runCmdOut(k.t, 150*time.Second, k.root, "helm", install...)
	k.waitForCRDEstablished("rhizaclusters.rhiza.mrchypark.dev", 60*time.Second)

	phcCmd := exec.Command("go", "run", "./cmd/goauthy-password")
	phcCmd.Dir = k.root
	phcCmd.Stdin = strings.NewReader("correct-horse-browser-staple\n")
	phcOut, err := phcCmd.CombinedOutput()
	if err != nil {
		k.t.Fatalf("goauthy-password failed: %v\n%s", err, phcOut)
	}
	phc := strings.TrimSpace(string(phcOut))

	apiKeysPath := filepath.Join(k.tempDir, "api-keys.json")
	apiKeysJSON := `[{"name":"retirement-operator","secret":{"Plain":"RetirementOperatorKey0000000000000000000000000000000000000000000"},"access":[{"group":"Secrets","access_rights":["read","create","update","delete"]}]}]`
	if err := os.WriteFile(apiKeysPath, []byte(apiKeysJSON), 0600); err != nil {
		k.t.Fatal(err)
	}

	trustPath := filepath.Join(k.tempDir, "trust.json")
	trustJSON := buildTrustConfigJSON(k.t, statementIssuer, fmt.Sprintf("http://127.0.0.1:%d/oidc/register", k.basePort), 1)
	if err := os.WriteFile(trustPath, trustJSON, 0600); err != nil {
		k.t.Fatal(err)
	}

	secretsYAML := runCmdOut(k.t, 15*time.Second, k.root, "kubectl", kubectlCmdArgs(
		k.kubeconfig, k.kubeContext,
		"-n", k.namespace, "create", "secret", "generic", "goauthy-secrets",
		"--from-literal=dev-1=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
		"--from-literal=dev-2=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
		"--from-literal=oauth-hmac=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
		"--from-literal=bootstrap-client=correct-horse-battery-staple",
		"--from-literal=dcr-registration-token=ha-software-statement-registration-token-0123456789",
		"--from-literal=bootstrap-user-password-phc="+phc,
		"--from-literal=rhiza-admin-token=goauthy-e2e-admin-token",
		"--from-literal=versity-root-user=goauthy-e2e",
		"--from-literal=versity-root-password=goauthy-e2e-versity-password",
		"--from-file=api-key-bootstrap="+apiKeysPath,
		"--dry-run=client", "-o", "yaml",
	)...)
	trustYAML := runCmdOut(k.t, 15*time.Second, k.root, "kubectl", kubectlCmdArgs(
		k.kubeconfig, k.kubeContext,
		"-n", k.namespace, "create", "secret", "generic", "goauthy-software-statement-trust",
		"--from-file=trust.json="+trustPath,
		"--dry-run=client", "-o", "yaml",
	)...)
	k.kubectlWithStdin(secretsYAML, "apply", "-f", "-")
	k.kubectlWithStdin(trustYAML, "apply", "-f", "-")

	rendered := runCmdOut(k.t, 30*time.Second, k.root, "kustomize", "build", k.manifestDir)
	rendered = stripCRDAndPlaceholderSecrets(rendered)
	rendered = normalizeManifestsForNamespace(rendered, k.namespace)
	if k.guarded {
		rendered = strings.NewReplacer("GUARD_ADMIN_TOKEN", randomHex(k.t, 32), "GUARD_ARCHIVE_ROOT", "guard-"+randomHex(k.t, 12)).Replace(rendered)
	}
	rendered = strings.ReplaceAll(rendered, `node-role.kubernetes.io/control-plane: ""`, `node-role.kubernetes.io/control-plane: "true"`)
	rendered = replaceBoundedToken(rendered, "/var/lib/goauthy-versity-data", k.hostDataDir, nil, func(next byte) bool { return !isTokenIdentChar(next) })
	rendered = replaceBoundedToken(rendered, "goauthy:e2e", k.image, nil, func(next byte) bool { return !isTokenIdentChar(next) })
	if k.guarded && opImg != "" {
		rendered = strings.ReplaceAll(rendered, pinnedRhizaOperatorImage, opImg)
	}
	rendered = replaceBoundedToken(rendered, "http://127.0.0.1:18080", fmt.Sprintf("http://127.0.0.1:%d", k.basePort), nil, func(next byte) bool { return next < '0' || next > '9' })

	if k.t.Name() == "TestKiriManagedOAuthWorkload" {
		rendered = strings.Replace(rendered, fmt.Sprintf("http://127.0.0.1:%d", k.basePort), "https://issuer.example.test", 1)
		rendered = strings.Replace(rendered, "- name: GOAUTHY_ISSUER", "- name: GOAUTHY_CONNECTIONS_RESOURCE\n            value: https://api.example.test/v1\n          - name: GOAUTHY_ISSUER", 1)
	}
	manifestFile := filepath.Join(k.tempDir, "rendered-managed-ha.yaml")
	if err := os.WriteFile(manifestFile, []byte(rendered), 0600); err != nil {
		k.t.Fatal(err)
	}
	k.kubectl("apply", "-f", manifestFile)

	// Wait for VersityGW (if deployed) and any bootstrap Job, then wait for 3 GoAuthy managed pods.
	if exec.Command("kubectl", kubectlCmdArgs(k.kubeconfig, k.kubeContext, "-n", k.namespace, "get", "statefulset/versity")...).Run() == nil {
		k.kubectl("-n", k.namespace, "rollout", "status", "statefulset/versity", "--timeout=180s")
	}
	if exec.Command("kubectl", kubectlCmdArgs(k.kubeconfig, k.kubeContext, "-n", k.namespace, "get", "job/versity-init")...).Run() == nil {
		k.kubectl("-n", k.namespace, "wait", "--for=condition=complete", "job/versity-init", "--timeout=180s")
	}
	jobsOut := k.kubectlAllowFail("-n", k.namespace, "get", "jobs", "-o", "name")
	for _, jobName := range strings.Fields(jobsOut) {
		if jobName == "job.batch/versity-init" {
			continue
		}
		k.kubectl("-n", k.namespace, "wait", "--for=condition=complete", jobName, "--timeout=180s")
	}
	k.waitForThreeManagedPodsReady(5 * time.Minute)
	if k.guarded {
		k.createGuardService()
	}
	k.refreshPortForwards()
}

func (k *kiriK8sClusterEnv) waitForThreeManagedPodsReady(timeout time.Duration) {
	k.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("kubectl", kubectlCmdArgs(
			k.kubeconfig, k.kubeContext, "-n", k.namespace,
			"get", "pods", "-l", "rhiza.mrchypark.dev/generation=0", "-o", "json",
		)...).CombinedOutput()
		if err == nil {
			var list struct {
				Items []struct {
					Metadata struct {
						Name              string  `json:"name"`
						UID               string  `json:"uid"`
						DeletionTimestamp *string `json:"deletionTimestamp"`
					} `json:"metadata"`
					Status struct {
						Conditions []struct {
							Type   string `json:"type"`
							Status string `json:"status"`
						} `json:"conditions"`
					} `json:"status"`
				} `json:"items"`
			}
			if json.Unmarshal(out, &list) == nil && len(list.Items) == 3 {
				readyNames := make([]string, 0, 3)
				for _, p := range list.Items {
					if p.Metadata.DeletionTimestamp != nil {
						continue
					}
					for _, c := range p.Status.Conditions {
						if c.Type == "Ready" && c.Status == "True" {
							readyNames = append(readyNames, p.Metadata.Name)
						}
					}
				}
				if len(readyNames) == 3 {
					slices.Sort(readyNames)
					k.podNames = readyNames
					return
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	diag := k.kubectlAllowFail("get", "pods", "-A", "-o", "wide") + "\n" + k.kubectlAllowFail("-n", k.namespace, "get", "rhizacluster", "-o", "yaml")
	k.t.Fatalf("timed out waiting for 3 Ready managed HA pods:\n%s", diag)
}

type kiriRhizaClusterRepairStatus struct {
	State string `json:"state"`
	Plan  struct {
		Sequence      string   `json:"sequence"`
		OldNodeID     string   `json:"oldNodeID"`
		FinalVoterIDs []string `json:"finalVoterIDs"`
	} `json:"plan"`
	Completion *struct {
		Kind          string   `json:"kind"`
		FinalVoterIDs []string `json:"finalVoterIDs"`
	} `json:"completion"`
}

func (k *kiriK8sClusterEnv) waitForRepairCompleted(timeout time.Duration) kiriRhizaClusterRepairStatus {
	k.t.Helper()
	deadline := time.Now().Add(timeout)
	var lastOut string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := exec.CommandContext(ctx, "kubectl", kubectlCmdArgs(
			k.kubeconfig, k.kubeContext, "-n", k.namespace, "get", "rhizacluster", "-o", "json",
		)...).CombinedOutput()
		cancel()
		lastOut = string(out)
		lastErr = err
		if err == nil {
			var resp struct {
				Items []struct {
					Status struct {
						Repair *kiriRhizaClusterRepairStatus `json:"repair"`
					} `json:"status"`
				} `json:"items"`
				Status struct {
					Repair *kiriRhizaClusterRepairStatus `json:"repair"`
				} `json:"status"`
			}
			if json.Unmarshal(out, &resp) == nil {
				var repair *kiriRhizaClusterRepairStatus
				if len(resp.Items) > 0 {
					repair = resp.Items[0].Status.Repair
				} else {
					repair = resp.Status.Repair
				}
				if repair != nil && repair.State == "Completed" && repair.Completion != nil {
					return *repair
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	k.t.Fatalf("timed out after %s waiting for RhizaCluster repair state=Completed (err=%v):\n%s", timeout, lastErr, lastOut)
	return kiriRhizaClusterRepairStatus{}
}

func (k *kiriK8sClusterEnv) waitForPodsDeleted(labelSelector string, timeout time.Duration) {
	k.t.Helper()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), timeout)
	_ = exec.CommandContext(waitCtx, "kubectl", kubectlCmdArgs(
		k.kubeconfig, k.kubeContext, "-n", k.namespace,
		"wait", "--for=delete", "pod", "-l", labelSelector, fmt.Sprintf("--timeout=%ds", max(1, int(timeout.Seconds()))),
	)...).Run()
	waitCancel()

	deadline := time.Now().Add(timeout)
	var lastOut string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := exec.CommandContext(ctx, "kubectl", kubectlCmdArgs(
			k.kubeconfig, k.kubeContext, "-n", k.namespace,
			"get", "pods", "-l", labelSelector, "-o", "name",
		)...).CombinedOutput()
		cancel()
		lastOut = strings.TrimSpace(string(out))
		lastErr = err
		if err == nil && lastOut == "" {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	k.t.Fatalf("timed out after %s waiting for pods (%s) in namespace %s deletion (err=%v, remaining=%q)",
		timeout, labelSelector, k.namespace, lastErr, lastOut)
}

func (k *kiriK8sClusterEnv) refreshPortForwards() {
	k.t.Helper()
	k.stopPortForwards()
	k.podURLs = make([]string, len(k.podNames))
	for i, name := range k.podNames {
		port := k.basePort + i
		args := kubectlCmdArgs(k.kubeconfig, k.kubeContext, "-n", k.namespace,
			"port-forward", "--address=127.0.0.1", "pod/"+name, fmt.Sprintf("%d:8080", port))
		cmd := exec.Command("kubectl", args...)
		if err := cmd.Start(); err != nil {
			k.t.Fatalf("start port-forward %s: %v", name, err)
		}
		k.forwardPids = append(k.forwardPids, cmd)
		k.podURLs[i] = fmt.Sprintf("http://127.0.0.1:%d", port)
	}
	for i := range k.podURLs {
		port := k.basePort + i
		deadline := time.Now().Add(60 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				ready = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if !ready {
			k.t.Fatalf("port-forward on 127.0.0.1:%d failed to open", port)
		}
	}
}

func (k *kiriK8sClusterEnv) stopPortForwards() {
	for _, cmd := range k.forwardPids {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	k.forwardPids = nil
}

func (k *kiriK8sClusterEnv) kubectl(args ...string) string {
	k.t.Helper()
	return runCmdOut(k.t, 60*time.Second, k.root, "kubectl", kubectlCmdArgs(k.kubeconfig, k.kubeContext, args...)...)
}

func (k *kiriK8sClusterEnv) kubectlWithStdin(stdin string, args ...string) string {
	k.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	all := kubectlCmdArgs(k.kubeconfig, k.kubeContext, args...)
	cmd := exec.CommandContext(ctx, "kubectl", all...)
	cmd.Dir = k.root
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		k.t.Fatalf("kubectl %s failed: %v\n%s", strings.Join(all, " "), err, out)
	}
	return string(out)
}

func (k *kiriK8sClusterEnv) kubectlAllowFail(args ...string) string {
	out, _ := exec.Command("kubectl", kubectlCmdArgs(k.kubeconfig, k.kubeContext, args...)...).CombinedOutput()
	return string(out)
}

func pollCRDEstablished(ctx context.Context, kubeconfig, kubeContext, crdName string, interval, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastOut string
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		pollCtx, cancel := context.WithTimeout(ctx, min(15*time.Second, remaining))
		cmd := exec.CommandContext(pollCtx, "kubectl", kubectlCmdArgs(
			kubeconfig, kubeContext,
			"get", "crd", crdName,
			"-o", `jsonpath={.status.conditions[?(@.type=="Established")].status}`,
		)...)
		cmd.WaitDelay = 50 * time.Millisecond
		out, err := cmd.CombinedOutput()
		cancel()
		if trimmed := strings.TrimSpace(string(out)); trimmed != "" || pollCtx.Err() == nil {
			lastOut = trimmed
		}
		lastErr = err
		if err == nil && lastOut == "True" {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		remaining = time.Until(deadline)
		if remaining <= 0 {
			break
		}
		sleepDur := min(interval, remaining)
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("timed out after %s waiting for CRD %s condition Established=True (lastErr=%v, lastOut=%q)",
		timeout, crdName, lastErr, lastOut)
}

func (k *kiriK8sClusterEnv) waitForCRDEstablished(crdName string, timeout time.Duration) {
	k.t.Helper()
	if err := pollCRDEstablished(context.Background(), k.kubeconfig, k.kubeContext, crdName, 500*time.Millisecond, timeout); err != nil {
		k.t.Fatal(err)
	}
}

func (k *kiriK8sClusterEnv) helmArgs(args ...string) []string {
	opts := []string{"--kube-context", k.kubeContext, "--namespace", k.namespace}
	if k.kubeconfig != "" {
		opts = append(opts, "--kubeconfig", k.kubeconfig)
	}
	return append(opts, args...)
}

func (k *kiriK8sClusterEnv) cleanup() {
	k.stopPortForwards()
	if k.operatorInstalled {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		if out, err := exec.CommandContext(ctx, "helm", k.helmArgs("uninstall", "rhiza", "--ignore-not-found", "--timeout", "1m")...).CombinedOutput(); err != nil {
			k.t.Errorf("uninstall operator: %v: %s", err, out)
		}
		cancel()
		k.operatorInstalled = false
	}
	if k.created {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		_ = exec.CommandContext(ctx, "kubectl", kubectlCmdArgs(
			k.kubeconfig, k.kubeContext, "delete", "namespace", k.namespace, "--ignore-not-found", "--wait=true", "--timeout=180s",
		)...).Run()
		cancel()

		if k.hostDataDir != "" {
			rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = exec.CommandContext(rmCtx, "docker", dockerCmdArgs(
				k.dockerContext, "exec", k.kiriContainer, "rm", "-rf", k.hostDataDir,
			)...).Run()
			rmCancel()
		}
		k.created = false
	}
	if k.ownsImage {
		_ = exec.Command("docker", dockerCmdArgs(
			k.dockerContext, "exec", k.kiriContainer,
			"ctr", "-a", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images", "rm",
			"docker.io/library/"+k.image, k.image,
		)...).Run()
		_ = exec.Command("docker", dockerCmdArgs(k.dockerContext, "rmi", "-f", k.image)...).Run()
		k.ownsImage = false
	}
}

func runCmdOut(t *testing.T, timeout time.Duration, dir, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// S1: 3-Pod kiri-k8s Managed HA Bootstrap & JWKS Convergence
func TestManagedHAKiriK8sS1BootstrapAndJWKS(t *testing.T) {
	env := setupKiriK8sManagedHACluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Assert RhizaCluster status, append-only protocol, and emptyDir (zero PVCs on goauthy pods).
	crJSON := env.kubectl("-n", env.namespace, "get", "rhizacluster", "-o", "json")
	if !strings.Contains(crJSON, managedProtocolAppendOnly) || !strings.Contains(crJSON, `"Consumed"`) {
		t.Fatalf("RhizaCluster missing Consumed/%s:\n%s", managedProtocolAppendOnly, crJSON)
	}
	podsJSON := env.kubectl("-n", env.namespace, "get", "pods", "-l", "rhiza.mrchypark.dev/generation=0", "-o", "json")
	if strings.Contains(podsJSON, "persistentVolumeClaim") || !strings.Contains(podsJSON, "emptyDir") {
		t.Fatalf("GoAuthy managed pods must use emptyDir and zero PVCs:\n%s", podsJSON)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	for i, base := range env.podURLs {
		waitHTTPStatus(t, ctx, base+"/readyz", http.StatusNoContent, nil)
		if i == 0 {
			continue
		}
		baseJWKS, _ := fetchJWKS(t, client, env.podURLs[0])
		otherJWKS, _ := fetchJWKS(t, client, base)
		if string(baseJWKS) != string(otherJWKS) {
			t.Fatalf("pod %d JWKS mismatch vs pod 0:\n%s\nvs\n%s", i, otherJWKS, baseJWKS)
		}
	}
}

// S2: emptyDir Pod Deletion & Replacement Recovery on kiri-k8s
func TestManagedHAKiriK8sS2EmptyDirPodReplacement(t *testing.T) {
	env := setupKiriK8sManagedHACluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	client := &http.Client{Timeout: 10 * time.Second}
	baselineJWKS, _ := fetchJWKS(t, client, env.podURLs[0])

	victim := env.podNames[0]
	oldUID := strings.TrimSpace(env.kubectl("-n", env.namespace, "get", "pod", victim, "-o", "jsonpath={.metadata.uid}"))
	oldNodeID := string(managedNodeID(t, oldUID))

	env.stopPortForwards()
	env.kubectl("-n", env.namespace, "delete", "pod", victim, "--wait=true", "--timeout=180s")
	env.waitForThreeManagedPodsReady(5 * time.Minute)
	env.refreshPortForwards()

	// Verify addThenRemove completed and no Pod hit permanent ErrVoterStateLost.
	repair := env.waitForRepairCompleted(90 * time.Second)
	if repair.Plan.Sequence != string(operator.V1Alpha2RepairAddThenRemove) {
		t.Fatalf("RhizaCluster repair plan.sequence=%q, want %q", repair.Plan.Sequence, operator.V1Alpha2RepairAddThenRemove)
	}
	if repair.Completion == nil || repair.Completion.Kind != "Terminal" {
		t.Fatalf("RhizaCluster repair completion missing Terminal proof: %+v", repair)
	}
	if len(repair.Completion.FinalVoterIDs) != 3 || slices.Contains(repair.Completion.FinalVoterIDs, oldNodeID) {
		t.Fatalf("RhizaCluster repair completion.finalVoterIDs=%v (oldNodeID=%s), want 3 voters excluding oldNodeID", repair.Completion.FinalVoterIDs, oldNodeID)
	}
	liveNodeIDs := make([]string, 0, len(env.podNames))
	for _, name := range env.podNames {
		uid := strings.TrimSpace(env.kubectl("-n", env.namespace, "get", "pod", name, "-o", "jsonpath={.metadata.uid}"))
		liveNodeIDs = append(liveNodeIDs, string(managedNodeID(t, uid)))
	}
	slices.Sort(liveNodeIDs)
	gotFinal := slices.Clone(repair.Completion.FinalVoterIDs)
	slices.Sort(gotFinal)
	if !slices.Equal(gotFinal, liveNodeIDs) {
		t.Fatalf("RhizaCluster repair completion.finalVoterIDs=%v != live pod NodeIDs=%v", gotFinal, liveNodeIDs)
	}
	for _, name := range env.podNames {
		logs := env.kubectlAllowFail("-n", env.namespace, "logs", "pod/"+name)
		if strings.Contains(logs, "voter_state") || strings.Contains(logs, "ErrVoterStateLost") {
			t.Fatalf("pod %s hit ErrVoterStateLost:\n%s", name, logs)
		}
	}
	for i, base := range env.podURLs {
		waitHTTPStatus(t, ctx, base+"/readyz", http.StatusNoContent, nil)
		otherJWKS, _ := fetchJWKS(t, client, base)
		if string(otherJWKS) != string(baselineJWKS) {
			t.Fatalf("pod %d JWKS diverged after replacement:\n%s\nvs\n%s", i, otherJWKS, baselineJWKS)
		}
	}
}

// S3: ResolveExecute / RequestStatus Recovery Verification in Live Cluster Flow
func TestManagedHAKiriK8sS3ResolveExecuteRecovery(t *testing.T) {
	env := setupKiriK8sManagedHACluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	client := &http.Client{Timeout: 30 * time.Second}
	outageClient := &http.Client{Timeout: 15 * time.Second}
	dcrToken := "ha-software-statement-registration-token-0123456789"
	aud := fmt.Sprintf("http://127.0.0.1:%d/oidc/register", env.basePort)
	stmt := signSoftwareStatement(t, statementIssuer, aud, 1)

	// Scale VersityGW to 0 and wait for pod deletion to simulate transient S3 outage (before-ack).
	env.kubectl("-n", env.namespace, "scale", "statefulset/versity", "--replicas=0")
	env.waitForPodsDeleted("app.kubernetes.io/name=versity", 2*time.Minute)

	outagePayload, err := json.Marshal(map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if err != nil {
		t.Fatal(err)
	}
	outageReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(env.podURLs[0], "/")+dcrRegisterPath, bytes.NewReader(outagePayload))
	if err != nil {
		t.Fatal(err)
	}
	outageReq.Header.Set("Authorization", "Bearer "+dcrToken)
	outageReq.Header.Set("Content-Type", "application/json")
	outageReq.Header.Set("Idempotency-Key", "kiri-s3-outage")
	if outageResp, outageErr := outageClient.Do(outageReq); outageErr == nil {
		_ = outageResp.Body.Close()
		if outageResp.StatusCode == http.StatusCreated {
			t.Fatal("DCR mutation returned 201 Created during before-ack S3 outage")
		}
		if outageResp.StatusCode < 400 {
			t.Fatalf("DCR mutation during S3 outage returned unexpected status=%d", outageResp.StatusCode)
		}
	}

	// Restore VersityGW and verify idempotent DCR creation & readiness across all 3 pods.
	env.kubectl("-n", env.namespace, "scale", "statefulset/versity", "--replicas=1")
	env.kubectl("-n", env.namespace, "rollout", "status", "statefulset/versity", "--timeout=180s")
	for _, base := range env.podURLs {
		waitHTTPStatus(t, ctx, base+"/readyz", http.StatusNoContent, nil)
	}

	okCode, okBody := doDCRRegister(t, client, env.podURLs[0], dcrToken, "kiri-s3-recover", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if okCode != http.StatusCreated {
		t.Fatalf("post-S3-restore DCR status=%d body=%s", okCode, okBody)
	}
	// Replay same Idempotency-Key must return exact same client without duplicate creation.
	replayCode, replayBody := doDCRRegister(t, client, env.podURLs[1], dcrToken, "kiri-s3-recover", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if replayCode != http.StatusCreated && replayCode != http.StatusOK {
		t.Fatalf("idempotent replay status=%d body=%s", replayCode, replayBody)
	}
	var reg1, reg2 dcrRegistration
	_ = json.Unmarshal(okBody, &reg1)
	_ = json.Unmarshal(replayBody, &reg2)
	if reg1.ClientID == "" || reg1.ClientID != reg2.ClientID {
		t.Fatalf("idempotent replay mismatch: %s vs %s", okBody, replayBody)
	}
	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestHostResolveExecuteBeforeAckDurabilityFaultAndReopen$|^TestDatabaseResolveExecuteOutcomeMapping$", 150*time.Second)
}

// S4: Live DCR Software-Statement Trust, OIDC/JWKS & Master-Key Retirement Across Dynamic Membership
func TestManagedHAKiriK8sS4DCRAndRetirementDynamicMembership(t *testing.T) {
	env := setupKiriK8sManagedHACluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Replace Pod 0 first so cluster membership has a post-startup Pod UID.
	victim := env.podNames[0]
	oldUID := strings.TrimSpace(env.kubectl("-n", env.namespace, "get", "pod", victim, "-o", "jsonpath={.metadata.uid}"))
	oldNodeID := string(managedNodeID(t, oldUID))

	env.stopPortForwards()
	env.kubectl("-n", env.namespace, "delete", "pod", victim, "--wait=true", "--timeout=180s")
	env.waitForThreeManagedPodsReady(5 * time.Minute)
	env.refreshPortForwards()

	// Wait for addThenRemove to reach Completed so TransitionActive is false before DCR/retirement mutations.
	repair := env.waitForRepairCompleted(90 * time.Second)
	if repair.Plan.Sequence != string(operator.V1Alpha2RepairAddThenRemove) {
		t.Fatalf("RhizaCluster repair plan.sequence=%q, want %q", repair.Plan.Sequence, operator.V1Alpha2RepairAddThenRemove)
	}
	if repair.Completion == nil || repair.Completion.Kind != "Terminal" {
		t.Fatalf("RhizaCluster repair completion missing Terminal proof: %+v", repair)
	}
	if len(repair.Completion.FinalVoterIDs) != 3 || slices.Contains(repair.Completion.FinalVoterIDs, oldNodeID) {
		t.Fatalf("RhizaCluster repair completion.finalVoterIDs=%v (oldNodeID=%s), want 3 voters excluding oldNodeID", repair.Completion.FinalVoterIDs, oldNodeID)
	}

	liveUIDs := make([]string, 0, 3)
	liveNodeIDs := make([]string, 0, 3)
	for _, name := range env.podNames {
		uid := strings.TrimSpace(env.kubectl("-n", env.namespace, "get", "pod", name, "-o", "jsonpath={.metadata.uid}"))
		liveUIDs = append(liveUIDs, uid)
		liveNodeIDs = append(liveNodeIDs, string(managedNodeID(t, uid)))
	}
	if slices.Contains(liveNodeIDs, oldNodeID) {
		t.Fatalf("replaced pod UID still present: %v", liveUIDs)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	dcrToken := "ha-software-statement-registration-token-0123456789"
	aud := fmt.Sprintf("http://127.0.0.1:%d/oidc/register", env.basePort)
	stmt := signSoftwareStatement(t, statementIssuer, aud, 1)

	code, body := doDCRRegister(t, client, env.podURLs[0], dcrToken, "kiri-s4-valid", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if code != http.StatusCreated {
		t.Fatalf("post-replacement DCR register status=%d body=%s", code, body)
	}
	var reg dcrRegistration
	_ = json.Unmarshal(body, &reg)
	for i, base := range env.podURLs {
		gCode, gBody := doDCRGet(t, client, base, reg.ClientID, reg.RegistrationAccessToken)
		if gCode != http.StatusOK {
			t.Fatalf("pod %d GET client status=%d body=%s", i, gCode, gBody)
		}
	}

	// Negative software statement check.
	badCode, badBody := doDCRRegister(t, client, env.podURLs[0], dcrToken, "kiri-s4-bad-sig", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         corruptJWTSignature(stmt),
	})
	if badCode != http.StatusBadRequest {
		t.Fatalf("corrupted software statement status=%d body=%s, want 400", badCode, badBody)
	}

	// Master-key retirement prepare must report exact live post-replacement 3 NodeIDs.
	apiKey := "retirement-operator$RetirementOperatorKey0000000000000000000000000000000000000000000"
	pCode, pBody := doRetirementPost(t, client, env.podURLs[0], "prepare", apiKey, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if pCode != http.StatusOK {
		t.Fatalf("retirement prepare status=%d body=%s", pCode, pBody)
	}
	var barrier retirementBarrierJSON
	if err := json.Unmarshal(pBody, &barrier); err != nil {
		t.Fatal(err)
	}
	slices.Sort(liveNodeIDs)
	gotMembers := slices.Clone(barrier.Membership)
	slices.Sort(gotMembers)
	if !slices.Equal(gotMembers, liveNodeIDs) {
		t.Fatalf("retirement membership=%v, want live post-replacement %v", gotMembers, liveNodeIDs)
	}
	_ = ctx
	_ = io.Discard
}

// S5: Guaranteed Namespace & Resource Cleanup Verification on kiri-k8s
func TestManagedHAKiriK8sS5GuaranteedCleanup(t *testing.T) {
	requireDockerAvailable(t)
	root := repoRoot(t)
	for _, tool := range []string{"docker", "kubectl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("missing required tool %q: %v", tool, err)
		}
	}

	kiriCLI := resolveKiriCLI()
	dockerContext := resolveKiriDockerContext()
	kubeContext := resolveKiriKubeContext()
	kiriContainer := envOrDefault("GOAUTHY_E2E_KIRI_CONTAINER", defaultKiriK8sContainer)
	kubeconfig := resolveKiriKubeconfig(kubeContext)

	verifyKiriK8sPreflight(t, root, kiriCLI, dockerContext, kiriContainer, kubeconfig, kubeContext)

	nsPrefix := envOrDefault("GOAUTHY_E2E_NAMESPACE_PREFIX", "goauthy-e2e")
	nonce := randomHex(t, 4)
	ns := nsPrefix + "-cleanup-" + nonce
	hostDataDir := hostDataDirForNamespace(t, ns)
	if exec.Command("kubectl", kubectlCmdArgs(kubeconfig, kubeContext, "get", "namespace", ns)...).Run() == nil {
		t.Fatalf("refusing to reuse existing namespace %q", ns)
	}

	tempWork, err := os.MkdirTemp("", "goauthy-s5-cleanup-*")
	if err != nil {
		t.Fatal(err)
	}

	cleanupResources := func() {
		_ = exec.Command("kubectl", kubectlCmdArgs(
			kubeconfig, kubeContext, "delete", "namespace", ns, "--ignore-not-found", "--wait=true", "--timeout=180s",
		)...).Run()
		_ = exec.Command("docker", dockerCmdArgs(
			dockerContext, "exec", kiriContainer, "rm", "-rf", hostDataDir,
		)...).Run()
		_ = os.RemoveAll(tempWork)
	}
	t.Cleanup(cleanupResources)

	// Create disposable namespace + Secret + ConfigMap + isolated hostPath + temp dir, then invoke cleanup.
	runCmdOut(t, 20*time.Second, root, "kubectl", kubectlCmdArgs(kubeconfig, kubeContext, "create", "namespace", ns)...)
	runCmdOut(t, 20*time.Second, root, "kubectl", kubectlCmdArgs(
		kubeconfig, kubeContext, "-n", ns, "create", "secret", "generic", "cleanup-secret", "--from-literal=k=v",
	)...)
	runCmdOut(t, 20*time.Second, root, "kubectl", kubectlCmdArgs(
		kubeconfig, kubeContext, "-n", ns, "create", "configmap", "cleanup-cm", "--from-literal=k=v",
	)...)
	runCmdOut(t, 15*time.Second, root, "docker", dockerCmdArgs(
		dockerContext, "exec", kiriContainer, "mkdir", "-p", hostDataDir,
	)...)

	cleanupResources()

	if exec.Command("kubectl", kubectlCmdArgs(kubeconfig, kubeContext, "get", "namespace", ns)...).Run() == nil {
		t.Fatalf("disposable namespace %q leaked after cleanup", ns)
	}
	nsList := runCmdOut(t, 15*time.Second, root, "kubectl", kubectlCmdArgs(
		kubeconfig, kubeContext, "get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}",
	)...)
	for _, existingNS := range strings.Fields(nsList) {
		if strings.HasPrefix(existingNS, "goauthy-e2e-") || (nsPrefix != "goauthy-e2e" && strings.HasPrefix(existingNS, nsPrefix+"-")) {
			t.Fatalf("leftover goauthy-e2e namespace %q detected after cleanup", existingNS)
		}
	}
	if !slices.Contains(strings.Fields(nsList), "default") || !slices.Contains(strings.Fields(nsList), "kube-system") {
		t.Fatalf("shared kiri-k8s core namespaces missing after cleanup: %q", nsList)
	}

	pvRefs := runCmdOut(t, 15*time.Second, root, "kubectl", kubectlCmdArgs(
		kubeconfig, kubeContext, "get", "pv", "-o", "jsonpath={.items[*].spec.claimRef.namespace}",
	)...)
	for _, pvNS := range strings.Fields(pvRefs) {
		if pvNS == ns {
			t.Fatalf("PersistentVolume still bound to cleaned-up namespace %q", ns)
		}
	}

	if exec.Command("docker", dockerCmdArgs(dockerContext, "exec", kiriContainer, "test", "-e", hostDataDir)...).Run() == nil {
		t.Fatalf("isolated hostPath %q inside %q leaked after cleanup", hostDataDir, kiriContainer)
	}
	if _, err := os.Stat(tempWork); !os.IsNotExist(err) {
		t.Fatalf("temp directory %s leaked after cleanup", tempWork)
	}

	// Verify shared kiri-k8s cluster remains healthy and untouched.
	nodesOut := runCmdOut(t, 15*time.Second, root, "kubectl", kubectlCmdArgs(
		kubeconfig, kubeContext, "get", "nodes", "-o", `jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}`,
	)...)
	if !slices.Contains(strings.Fields(nodesOut), "True") {
		t.Fatalf("kiri-k8s node not Ready after cleanup: %q", nodesOut)
	}
}

func TestKiriK8sImageBuildFallbackAndCRDWaitUnit(t *testing.T) {
	writeExec := func(dir, name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}

	restoreEnv := func(key string) {
		prevVal, had := os.LookupEnv(key)
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(key, prevVal)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}

	t.Run("buildx metadata failure stops the build", func(t *testing.T) {
		dir := t.TempDir()
		writeExec(dir, "docker", `printf '%s\n' "$*" >> calls
echo "failed to resolve source metadata" >&2
exit 1`)
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		if err := runKiriK8sDockerBuild(t.Context(), dir, "kiri", "goauthy:test"); err == nil || !strings.Contains(err.Error(), "failed to resolve source metadata") {
			t.Fatalf("unexpected build result: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "calls"))
		if err != nil || string(got) != "--context kiri buildx build --load --tag goauthy:test "+dir+"\n" {
			t.Fatalf("unexpected build commands %q: %v", got, err)
		}
	})

	t.Run("crd established polling tolerates empty and transient states", func(t *testing.T) {
		binDir := t.TempDir()
		countPath := filepath.Join(binDir, "kubectl.count")
		writeExec(binDir, "kubectl", fmt.Sprintf(`
n=0
if [ -f %q ]; then
	n=$(cat %q)
fi
n=$((n + 1))
printf '%%s' "$n" > %q
case "$n" in
	1) exit 0 ;; # nil .status.conditions -> empty output
	2) printf 'False\n'; exit 0 ;;
	*) printf 'True\n'; exit 0 ;;
esac
`, countPath, countPath, countPath))

		restoreEnv("PATH")
		_ = os.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		if err := pollCRDEstablished(context.Background(), "", "kiri", "rhizaclusters.rhiza.mrchypark.dev", 10*time.Millisecond, 2*time.Second); err != nil {
			t.Fatalf("pollCRDEstablished() unexpected err: %v", err)
		}
		rawCount, err := os.ReadFile(countPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(rawCount)) != "3" {
			t.Fatalf("expected 3 kubectl polls, got %q", string(rawCount))
		}
	})

	t.Run("crd established polling fails cleanly on timeout", func(t *testing.T) {
		binDir := t.TempDir()
		writeExec(binDir, "kubectl", "printf 'False\\n'\nexit 0\n")

		restoreEnv("PATH")
		_ = os.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		err := pollCRDEstablished(context.Background(), "", "kiri", "rhizaclusters.rhiza.mrchypark.dev", 50*time.Millisecond, time.Second)
		if err == nil {
			t.Fatal("expected timeout error from pollCRDEstablished")
		}
		if !strings.Contains(err.Error(), "rhizaclusters.rhiza.mrchypark.dev") || !strings.Contains(err.Error(), `lastOut="False"`) {
			t.Fatalf("unexpected timeout error: %v", err)
		}
	})

	t.Run("crd established polling aborts stalled kubectl within deadline", func(t *testing.T) {
		binDir := t.TempDir()
		writeExec(binDir, "kubectl", "if [ \"${STUB_WARMUP:-}\" = \"1\" ]; then exit 0; fi\nsleep 2\nprintf 'True\\n'\nexit 0\n")
		warmCmd := exec.Command(filepath.Join(binDir, "kubectl"))
		warmCmd.Env = append(os.Environ(), "STUB_WARMUP=1")
		if err := warmCmd.Run(); err != nil {
			t.Fatalf("warm kubectl stub: %v", err)
		}

		restoreEnv("PATH")
		_ = os.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		start := time.Now()
		err := pollCRDEstablished(context.Background(), "", "kiri", "rhizaclusters.rhiza.mrchypark.dev", 10*time.Millisecond, 60*time.Millisecond)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected timeout error from stalled kubectl, got nil in %s", elapsed)
		}
		if !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "rhizaclusters.rhiza.mrchypark.dev") {
			t.Fatalf("unexpected stalled timeout error: %v", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollCRDEstablished blocked for %s (>= 500ms) on stalled kubectl", elapsed)
		}
	})
}

// Exercise the actual scale subresource and the Host proof across distinct Pod IPs.
func TestManagedHAKiriK8sS6CertifiedScale(t *testing.T) {
	k := setupKiriK8sManagedHACluster(t)
	verifyCertifiedScale(t, k)
}

func verifyCertifiedScale(t *testing.T, k *kiriK8sClusterEnv) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	original, _ := fetchJWKS(t, client, k.podURLs[0])
	k.stopPortForwards()
	for _, n := range []int{4, 3} {
		k.kubectl("-n", k.namespace, "scale", "rhizacluster/goauthy", fmt.Sprintf("--replicas=%d", n))
		deadline := time.Now().Add(5 * time.Minute)
		var last string
		for {
			last = k.kubectl("-n", k.namespace, "get", "rhizacluster/goauthy", "-o", "jsonpath={.status.appliedVoterCount} {.status.replicas} {.status.repair.state} {.status.repair.plan.sequence} {.status.repair.completion.finalVoterIDs}")
			sequence := "add"
			if n == 3 {
				sequence = "leave"
			}
			prefix := fmt.Sprintf("%d %d Completed %s ", n, n, sequence)
			var ids []string
			if strings.HasPrefix(last, prefix) && json.Unmarshal([]byte(strings.TrimPrefix(last, prefix)), &ids) == nil && len(ids) == n {
				t.Logf("certified %s completed with %d voters", sequence, n)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("scale to %d did not converge: %s", n, last)
			}
			time.Sleep(2 * time.Second)
		}
	}
	k.waitForThreeManagedPodsReady(3 * time.Minute)
	k.refreshPortForwards()
	for _, base := range k.podURLs {
		got, _ := fetchJWKS(t, client, base)
		if !bytes.Equal(got, original) {
			t.Fatal("JWKS changed across scale")
		}
	}
}
