package compose

import (
	"errors"
	"strings"
	"testing"
)

type fake struct {
	config string // name in the new release
	active string // name in the active release, default "current"
	files  map[string]string
	stacks map[string]string // project name -> working folders
}

func (f fake) host() Host {
	return Host{
		Quote: func(s string) string { return `"` + s + `"` },
		ReadFile: func(p string) (string, error) {
			if c, ok := f.files[p]; ok {
				return c, nil
			}
			return "", errors.New("missing")
		},
		Run: func(dir, command string) (string, error) {
			if strings.HasPrefix(command, "docker compose") {
				name := f.config
				if strings.HasSuffix(dir, "/current") {
					if name = f.active; name == "" {
						name = "current"
					}
				}
				return "time=\"x\" level=warning msg=\"y\"\nname: " + name + "\nservices:\n  name: other\n", nil
			}
			for name, dirs := range f.stacks {
				if strings.Contains(command, "project="+name+`"`) {
					return "dir=" + strings.ReplaceAll(dirs, ",", "\ndir=") + "\n", nil
				}
			}
			return "", nil
		},
	}
}

func TestResolve(t *testing.T) {
	const root, rel = "/srv/shop", "/srv/shop/releases/v1.0_abc"
	unique := uniqueName(root)
	for name, c := range map[string]struct {
		f        fake
		had      bool
		want     string
		explicit bool
		blocked  bool
		warnings int
	}{
		"new target":               {f: fake{config: "v10_abc"}, want: unique},
		"new target beside others": {f: fake{config: "v10_abc", stacks: map[string]string{"current": "/srv/b/current"}}, want: unique},
		"existing target":          {f: fake{config: "v10_abc"}, had: true, want: "current"},
		"existing after a failure": {f: fake{config: "v10_abc", stacks: map[string]string{"current": root + "/current"}}, want: "current"},
		"existing shared name":     {f: fake{config: "v10_abc", stacks: map[string]string{"current": root + "/current,/srv/b/current"}}, had: true, want: "current", blocked: true},
		"similar folder":           {f: fake{config: "v10_abc", stacks: map[string]string{"current": "/srv/shop2/current"}}, had: true, want: "current", blocked: true},
		"saved name":               {f: fake{config: "v10_abc", files: map[string]string{root + "/" + NameFile: "web\n"}}, had: true, want: "web"},
		"invalid saved name":       {f: fake{config: "v10_abc", files: map[string]string{root + "/" + NameFile: "a; rm"}}, had: true, want: "current"},
		"same name as before":      {f: fake{config: "website", active: "website"}, had: true, want: "website", explicit: true},
		"name removed":             {f: fake{config: "v10_abc", active: "website"}, had: true, want: "website"},
		"name in release":          {f: fake{config: "website"}, want: "website", explicit: true},
		"name like folder":         {f: fake{config: "v10_abc", files: map[string]string{rel + "/docker-compose.yml": "name: v10_abc\n"}}, want: "v10_abc", explicit: true},
		"new name, other stack":    {f: fake{config: "website", stacks: map[string]string{"website": "/opt/x"}}, had: true, want: "website", explicit: true, warnings: 2},
	} {
		p, err := Resolve(c.f.host(), Request{Root: root, ReleaseDir: rel, File: "docker-compose.yml", HadRelease: c.had})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		warnings, err := p.Check()
		if p.Name != c.want || p.Explicit != c.explicit || (err != nil) != c.blocked || len(warnings) != c.warnings {
			t.Errorf("%s: %+v, warnings %q, err %v", name, p, warnings, err)
		}
		if (p.Env() == "") != c.explicit {
			t.Errorf("%s: env %q", name, p.Env())
		}
	}
}

func TestNames(t *testing.T) {
	if uniqueName("/srv/a/web") == uniqueName("/srv/b/web") || uniqueName("/srv/web/") != uniqueName("/srv/web") {
		t.Fatal("name must depend on the folder only")
	}
	if uniqueName(`C:\Apps\Web`) != uniqueName(`c:\apps\web`) {
		t.Fatal("case matters on Windows")
	}
	for _, r := range []string{"/", "/srv/Über uns", "/srv/" + strings.Repeat("x", 90), `D:\`} {
		if n := uniqueName(r); !validRx.MatchString(n) || len(n) > 50 {
			t.Fatalf("%q -> %q", r, n)
		}
	}
	if folderName("/srv/a/current", "docker/compose.yml") != "docker" {
		t.Fatal("folder of the Compose file")
	}
	if !belongsTo(`C:\Apps\Web\Current`, []string{`c:\apps\web`}) {
		t.Fatal("Windows path not recognised")
	}
}
