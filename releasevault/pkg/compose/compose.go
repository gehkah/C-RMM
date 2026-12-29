// Package compose chooses the Docker Compose project name of a target.
//
// Without a name, Docker Compose takes the name of the folder. That is "current" for every target, so two
// targets on one host shared a project and a rollout removed the containers of the other one.
package compose

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// EnvName is the variable that overrides the project name.
const EnvName = "COMPOSE_PROJECT_NAME"

// NameFile keeps the name in the deploy root, for the agent and for SSH.
const NameFile = ".releasevault-compose-name"

// Host gives access to the target system.
type Host struct {
	Run      func(dir, command string) (string, error)
	ReadFile func(path string) (string, error)
	Quote    func(string) string
}

// Request describes the rollout. All paths are absolute.
type Request struct {
	Root        string   // deploy root
	RootAliases []string // the same folder with resolved links
	ReleaseDir  string   // folder with the files of the release, before the switch
	File        string   // Compose file, relative to ReleaseDir
	HadRelease  bool     // the target already has an active release
}

// Project is the result. Name is always set.
type Project struct {
	Name     string
	Explicit bool     // set in the release itself (name: or COMPOSE_PROJECT_NAME)
	Previous string   // name of the active release, empty at the first rollout
	Others   []string // folders of other stacks with the same name
}

// Env returns the variable for hooks and Docker Compose, empty if the release sets the name itself.
func (p Project) Env() string {
	if p.Explicit || p.Name == "" {
		return ""
	}
	return EnvName + "=" + p.Name
}

var (
	invalidRx  = regexp.MustCompile(`[^a-z0-9_-]`)
	validRx    = regexp.MustCompile(`\A[a-z0-9][a-z0-9_-]*\z`)
	configRx   = regexp.MustCompile(`(?m)^name:[ \t]*["']?([a-z0-9][a-z0-9_-]*)["']?[ \t]*\r?$`)
	explicitRx = regexp.MustCompile(`(?m)^(?:name|"name"|'name')[ \t]*:`)
)

// normalize turns a folder name into a project name like Docker Compose does.
func normalize(s string) string {
	return strings.TrimLeft(invalidRx.ReplaceAllString(strings.ToLower(s), ""), "_-")
}

func slashed(p string) string { return path.Clean(strings.ReplaceAll(p, `\`, "/")) }

// folderName is the name Docker Compose uses for file in dir if nothing else is set.
func folderName(dir, file string) string {
	return normalize(path.Base(path.Dir(path.Join(slashed(dir), slashed(file)))))
}

// uniqueName depends only on the deploy root, so it is the same for every rollout.
func uniqueName(root string) string {
	root = slashed(root)
	if len(root) > 1 && root[1] == ':' { // Windows ignores case
		root = strings.ToLower(root)
	}
	base := normalize(path.Base(root))
	if len(base) > 30 {
		base = base[:30]
	}
	sum := sha256.Sum256([]byte(root))
	return strings.ReplaceAll("rv-"+base+"-"+hex.EncodeToString(sum[:4]), "--", "-")
}

// Resolve checks the Compose file and chooses the name:
// set in the release > used by this target so far > new and unique for this target.
func Resolve(h Host, r Request) (Project, error) {
	name, err := configName(h, r.ReleaseDir, r.File)
	if err != nil {
		return Project{}, err
	}
	content, _ := h.ReadFile(path.Join(slashed(r.ReleaseDir), slashed(r.File)))

	var p Project
	if saved, err := h.ReadFile(path.Join(slashed(r.Root), NameFile)); err == nil && validRx.MatchString(strings.TrimSpace(saved)) {
		p.Previous = strings.TrimSpace(saved)
	} else {
		// Rolled out by an older version: keep its name, a new one would start with empty volumes
		current := path.Join(slashed(r.Root), "current")
		if r.HadRelease {
			p.Previous, _ = configName(h, current, r.File)
		}
		if p.Previous == "" { // only a failed rollout so far
			own, _, err := stacks(h, r, folderName(current, r.File))
			if err != nil {
				return Project{}, err
			}
			if own {
				p.Previous = folderName(current, r.File)
			}
		}
	}

	switch {
	case name != folderName(r.ReleaseDir, r.File) || explicitRx.MatchString(content):
		p.Name, p.Explicit = name, true
	case p.Previous != "":
		p.Name = p.Previous
	default:
		p.Name = uniqueName(r.Root)
	}
	_, p.Others, err = stacks(h, r, p.Name)
	return p, err
}

// configName checks the Compose file and returns the name Docker Compose would use in dir.
// The output can contain passwords, so it is only shown if the command fails.
func configName(h Host, dir, file string) (string, error) {
	out, err := h.Run(dir, "docker compose -f "+h.Quote(file)+" config")
	if err != nil {
		return "", fmt.Errorf("docker compose config ungültig: %w (%s)", err, strings.TrimSpace(out))
	}
	m := configRx.FindStringSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("docker compose config nennt keinen Projektnamen")
	}
	return m[1], nil
}

// stacks reports whether containers of the project belong to this target, and the folders of all others.
func stacks(h Host, r Request, name string) (own bool, others []string, err error) {
	out, err := h.Run(r.ReleaseDir, `docker ps -a --filter "label=com.docker.compose.project=`+name+
		`" --format "dir={{.Label \"com.docker.compose.project.working_dir\"}}"`)
	if err != nil {
		return false, nil, fmt.Errorf("docker ps fehlgeschlagen: %w (%s)", err, strings.TrimSpace(out))
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		dir, ok := strings.CutPrefix(strings.TrimSpace(line), "dir=")
		if !ok || dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		if belongsTo(dir, append([]string{r.Root}, r.RootAliases...)) {
			own = true
		} else {
			others = append(others, dir)
		}
	}
	return own, others, nil
}

func belongsTo(dir string, roots []string) bool {
	for _, root := range roots {
		if root == "" {
			continue
		}
		for _, sub := range []string{"current", "releases"} {
			d, base := slashed(dir), path.Join(slashed(root), sub)
			if len(base) > 1 && base[1] == ':' {
				d, base = strings.ToLower(d), strings.ToLower(base)
			}
			if d == base || strings.HasPrefix(d, base+"/") {
				return true
			}
		}
	}
	return false
}

// Check returns an error if the rollout could remove containers of another stack.
// A name set in the release is a decision of its author, there it is only a warning.
func (p Project) Check() (warnings []string, err error) {
	if len(p.Others) > 0 {
		msg := fmt.Sprintf("Der Docker-Stack-Name '%s' wird auch in %s verwendet", p.Name, strings.Join(p.Others, ", "))
		if !p.Explicit {
			return nil, fmt.Errorf("%s. Der Rollout könnte dessen Container entfernen und wurde abgebrochen. Bitte in der Compose-Datei einen eigenen Namen setzen (name: ...). Achtung: Unter dem neuen Namen beginnen auch die Volumes leer", msg)
		}
		warnings = append(warnings, msg+". Der Rollout kann dessen Container ersetzen oder entfernen.")
	}
	if p.Previous != "" && p.Previous != p.Name {
		warnings = append(warnings, fmt.Sprintf("Der Docker-Stack heisst neu '%s' statt '%s'. Der alte Stack läuft weiter und behält seine Volumes, bitte von Hand beenden.", p.Name, p.Previous))
	}
	return warnings, nil
}
