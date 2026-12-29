package deployer_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/agent/internal/deployer"
	"github.com/releasevault/releasevault/pkg/protocol"
)

const composeTestImage = "alpine:3"

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Needs Docker, starts real containers: RV_TEST_DOCKER=1 go test ./agent/internal/deployer
func TestComposeTargetsDoNotShareAStack(t *testing.T) {
	if os.Getenv("RV_TEST_DOCKER") == "" {
		t.Skip("RV_TEST_DOCKER is not set")
	}
	base := t.TempDir()
	id := strings.ToLower(filepath.Base(filepath.Dir(base)))
	label := "rvtest=" + id
	t.Cleanup(func() {
		for _, kind := range [][]string{{"ps", "-aq"}, {"network", "ls", "-q"}, {"volume", "ls", "-q"}} {
			ids := strings.Fields(dockerOut(t, append(kind, "--filter", "label="+label)...))
			rm := map[string][]string{"ps": {"rm", "-f"}, "network": {"network", "rm"}, "volume": {"volume", "rm"}}[kind[0]]
			if len(ids) > 0 {
				dockerOut(t, append(rm, ids...)...)
			}
		}
	})

	release := func(name, service string) (string, string) {
		if name != "" {
			name = "name: " + name + "\n"
		}
		return makeReleaseArchive(t, map[string]string{"docker-compose.yml": fmt.Sprintf(
			"%sservices:\n  %s:\n    image: %s\n    command: sleep 600\n    stop_grace_period: 0s\n    labels: [%q]\n    volumes: [\"data:/data\"]\n"+
				"volumes:\n  data:\n    labels: [%q]\nnetworks:\n  default:\n    labels: [%q]\n",
			name, service, composeTestImage, label, label, label)})
	}
	rollout := func(target, version, name, service, health string) (protocol.DeployResultPayload, string) {
		arc, sha := release(name, service)
		var log strings.Builder
		cfg := protocol.TargetConfig{Strategy: "docker_compose", DeployRoot: filepath.Join(base, target), AutoRollback: true, KeepReleases: 5}
		if health != "" {
			cfg.HealthcheckType, cfg.HealthcheckTarget, cfg.HealthcheckRetries = "command", health, 1
		}
		res := deployer.Execute(protocol.DeployCommandPayload{
			DeploymentID: "d", Action: "deploy", ReleaseID: target + "-" + version, VersionTag: version,
			ArchivePath: "/a", ArchiveSHA256: sha, Config: cfg,
		}, copyDownload(map[string]string{"/a": arc}), func(level, msg string) { log.WriteString(level + ": " + msg + "\n") })
		return res, log.String()
	}
	running := func() string {
		return dockerOut(t, "ps", "--filter", "label="+label, "--format", `{{.Label "com.docker.compose.service"}}`)
	}
	expect := func(step string, res protocol.DeployResultPayload, log, status string, services ...string) {
		t.Helper()
		got := strings.Fields(running())
		if res.Status != status || len(got) != len(services) {
			t.Fatalf("%s: status %s (want %s), running %v (want %v)\n%s", step, res.Status, status, got, services, log)
		}
		for _, s := range services {
			if !strings.Contains(" "+strings.Join(got, " ")+" ", " "+s+" ") {
				t.Fatalf("%s: %s is not running: %v\n%s", step, s, got, log)
			}
		}
	}

	res, log := rollout("a", "v1", "", "web-a", "")
	expect("a v1", res, log, "active", "web-a")
	res, log = rollout("b", "v1", "", "web-b", "")
	expect("b v1 beside a", res, log, "active", "web-a", "web-b")

	// The next version keeps the stack and its volumes; a service that is gone is removed
	res, log = rollout("a", "v2", "", "web-a2", "docker compose ps --status running -q web-a2")
	expect("a v2", res, log, "active", "web-a2", "web-b")
	if v := strings.Fields(dockerOut(t, "volume", "ls", "-q", "--filter", "label="+label)); len(v) != 2 {
		t.Fatalf("expected one volume per target: %v", v)
	}
	res, log = rollout("a", "v3", "", "web-a3", "exit 1")
	expect("a v3 rolls back", res, log, "rolled_back", "web-a2", "web-b")
	if v := strings.Fields(dockerOut(t, "volume", "ls", "-q", "--filter", "label="+label)); len(v) != 2 {
		t.Fatalf("rollback used another stack: %v", v)
	}

	// Targets of an older agent have the name "current": kept, but never at the cost of another stack
	legacy := func(target string) {
		dir := filepath.Join(base, target, "current")
		if err := os.Remove(filepath.Join(base, target, ".releasevault-compose-name")); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"down"}, {"up", "-d"}} {
			c := exec.Command("docker", append([]string{"compose", "-p", "current"}, args...)...)
			c.Dir = dir
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		}
	}
	project := os.Getenv("RV_TEST_LEGACY") // only on a host without a stack called "current"
	if project == "" {
		return
	}
	stop := func(target string) {
		c := exec.Command("docker", "compose", "down")
		c.Dir = filepath.Join(base, target, "current")
		c.Env = append(c.Environ(), "COMPOSE_PROJECT_NAME="+strings.TrimSpace(readFile(t, filepath.Join(base, target, ".releasevault-compose-name"))))
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	stop("a")
	legacy("a")
	res, log = rollout("a", "v4", "", "web-a4", "")
	expect("a v4 keeps current", res, log, "active", "web-a4", "web-b")
	if !strings.Contains(log, "Docker-Stack: current") {
		t.Fatal(log)
	}
	if err := os.Remove(filepath.Join(base, "b", ".releasevault-compose-name")); err != nil {
		t.Fatal(err)
	}
	res, log = rollout("b", "v2", "", "web-b2", "")
	expect("b v2 is blocked", res, log, "failed", "web-a4", "web-b")
	if !strings.Contains(res.ErrorMessage, "'current'") {
		t.Fatal(res.ErrorMessage)
	}
	res, log = rollout("b", "v3", "rvtest-"+strings.ReplaceAll(id, "_", ""), "web-b3", "")
	expect("b v3 with its own name", res, log, "active", "web-a4", "web-b", "web-b3")
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
