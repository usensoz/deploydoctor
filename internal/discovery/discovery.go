// Package discovery describes declarations found on disk. No project code is evaluated.
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	"github.com/usensoz/deploydoctor/internal/security"
)

const maxEntries = 4096
const maxManifests = 128
const maxDepth = 8
const maxFacts = 4096

type Fact struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Source     string `json:"source"`
	Detail     string `json:"detail,omitempty"`
	Confidence string `json:"confidence"`
}
type Issue struct {
	Source  string `json:"source"`
	Message string `json:"message"`
}
type Inventory struct {
	Schema   int     `json:"schema_version"`
	Facts    []Fact  `json:"facts"`
	Issues   []Issue `json:"issues"`
	Complete bool    `json:"complete"`
}

var packageName = regexp.MustCompile(`^@?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$`)
var credentialMarker = regexp.MustCompile(`-----BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[0-9A-Z]{16}`)
var markers = map[string]string{
	"deploydoctor.yaml": "diagnostic-config",
	"package.json":      "node", "package-lock.json": "npm", "pnpm-workspace.yaml": "pnpm workspace", ".nvmrc": "node", ".node-version": "node",
	"requirements.txt": "python", "pyproject.toml": "python", ".python-version": "python", "go.mod": "go", "Cargo.toml": "rust", "rust-toolchain.toml": "rust",
	"pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle", "global.json": "dotnet", "composer.json": "php", "Dockerfile": "docker",
	"compose.yaml": "compose", "compose.yml": "compose", "docker-compose.yml": "compose", "docker-compose.yaml": "compose", ".env.example": "dotenv",
}
var ignored = strings.Fields("node_modules vendor dist build target bin obj .git .venv venv __pycache__ .next .nuxt .gradle .terraform coverage")
var label = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
var frameworks = map[string]string{"next": "Next.js", "react": "React", "vue": "Vue", "nuxt": "Nuxt", "express": "Express", "@nestjs/core": "NestJS", "laravel/framework": "Laravel", "django": "Django", "flask": "Flask", "fastapi": "FastAPI"}

func Inspect(ctx context.Context, root *os.Root) Inventory {
	inv := Inventory{Schema: 1, Complete: true, Facts: []Fact{}, Issues: []Issue{}}
	remaining, manifests := maxEntries, 0
	var visit func(string, int) error
	visit = func(dir string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxDepth {
			inv.issue(dir, "directory depth limit reached")
			return nil
		}
		handle, err := openDirectory(root, dir)
		if err != nil {
			inv.issue(dir, "directory inaccessible")
			return nil
		}
		entries, err := handle.ReadDir(remaining + 1)
		handle.Close()
		if err != nil && err != io.EOF {
			inv.issue(dir, "directory enumeration failed")
			return nil
		}
		if len(entries) > remaining {
			return errors.New("directory entry limit reached")
		}
		remaining -= len(entries)
		slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			if entry.Type()&os.ModeSymlink != 0 || slices.Contains(ignored, name) {
				continue
			}
			if !label.MatchString(name) {
				if entry.IsDir() {
					inv.issue(dir, "unsupported directory name omitted")
				}
				continue
			}
			filename := path.Join(dir, name)
			if entry.IsDir() {
				if strings.HasPrefix(name, ".") {
					continue
				}
				if err := visit(filename, depth+1); err != nil {
					return err
				}
				continue
			}
			ecosystem := markers[name]
			if strings.HasSuffix(name, ".csproj") {
				ecosystem = "dotnet"
			}
			if ecosystem == "" {
				continue
			}
			manifests++
			if manifests > maxManifests {
				return errors.New("manifest limit reached")
			}
			data, err := security.Read(root, filename)
			if err != nil {
				inv.issue(filename, "manifest unreadable or oversized")
				continue
			}
			inv.add("manifest", ecosystem, filename, "")
			if credentialMarker.Match(data) {
				inv.add("security", "manifest", filename, "credential-like pattern in supported manifest")
			}
			inv.parse(name, filename, data)
		}
		return nil
	}
	if err := visit(".", 0); err != nil {
		inv.issue(".", err.Error())
	}
	slices.SortFunc(inv.Facts, func(a, b Fact) int {
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Detail, b.Detail)
	})
	inv.Facts = slices.Compact(inv.Facts)
	slices.SortFunc(inv.Issues, func(a, b Issue) int {
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		return strings.Compare(a.Message, b.Message)
	})
	inv.Issues = slices.Compact(inv.Issues)
	return inv
}
func (i *Inventory) issue(src, msg string) {
	i.Complete = false
	if len(i.Issues) < 256 {
		i.Issues = append(i.Issues, Issue{src, msg})
	}
}
func (i *Inventory) add(kind, name, src, detail string) {
	if len(i.Facts) >= maxFacts {
		if i.Complete || len(i.Issues) == 0 || i.Issues[len(i.Issues)-1].Message != "fact limit reached" {
			i.issue(src, "fact limit reached")
		}
		return
	}
	i.Facts = append(i.Facts, Fact{kind, name, src, detail, "declared"})
}
func (i *Inventory) require(runtime, raw, src string) {
	if config.ValidRequirement(raw) {
		i.add("runtime", runtime, src, raw)
	} else {
		i.issue(src, "unsupported "+runtime+" version constraint")
	}
}
func (i *Inventory) parse(name, src string, data []byte) {
	switch name {
	case "package.json", "composer.json":
		var m struct {
			Dependencies, DevDependencies, Require map[string]json.RawMessage
			Engines                                map[string]string
		}
		if json.Unmarshal(data, &m) != nil {
			i.issue(src, "invalid manifest")
			return
		}
		for _, group := range []struct {
			kind     string
			packages map[string]json.RawMessage
		}{{"dependency", m.Dependencies}, {"dev-dependency", m.DevDependencies}, {"dependency", m.Require}} {
			for _, pkg := range slices.Sorted(maps.Keys(group.packages)) {
				if packageName.MatchString(pkg) {
					i.add(group.kind, pkg, src, "")
				}
				if framework, ok := frameworks[pkg]; ok {
					i.add("framework", framework, src, "")
				}
			}
		}
		if req, ok := m.Engines["node"]; ok {
			// A bare partial npm version is a range, unlike DeployDoctor's numeric equality.
			if !supportedNodeRange(req) {
				i.issue(src, "unsupported npm version range")
			} else {
				i.require("node", req, src)
			}
		}
	case ".node-version", ".nvmrc", ".python-version":
		v := strings.TrimSpace(string(data))
		if strings.Count(v, ".") != 2 {
			i.issue(src, "version selector requires manual interpretation")
			return
		}
		i.require(markers[name], strings.TrimPrefix(v, "v"), src)
	case "go.mod", "requirements.txt", ".env.example":
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			switch name {
			case "go.mod":
				f := strings.Fields(line)
				if len(f) >= 2 && f[0] == "go" {
					i.require("go", ">="+f[1], src)
				}
			case ".env.example":
				key, _, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
				if ok && config.EnvName(key) {
					i.add("env-example", key, src, "")
				}
			case "requirements.txt":
				p := strings.FieldsFunc(strings.ToLower(line), func(r rune) bool { return strings.ContainsRune("=<>~! [;", r) })
				if len(p) > 0 {
					if f, ok := frameworks[p[0]]; ok {
						i.add("framework", f, src, "")
					}
				}
			}
		}
		if sc.Err() != nil {
			i.issue(src, "line length limit reached")
		}
	case "deploydoctor.yaml":
		cfg, e := config.Parse(data)
		if e != nil {
			i.issue(src, "invalid deployment configuration")
			return
		}
		if cfg.Process != "" {
			i.add("process", cfg.Process, src, "configured expectation")
		}
		for _, k := range cfg.RequiredEnv {
			i.add("required-env", k, src, "presence expected")
		}
		for n := range cfg.Endpoints {
			i.add("health-endpoint", "endpoint["+strconv.Itoa(n+1)+"]", src, "configured")
		}
		for n, v := range cfg.Databases {
			i.add("database", v.Kind+"["+strconv.Itoa(n+1)+"]", src, "configured")
		}
	case "global.json":
		var m struct{ SDK struct{ Version string } }
		if json.Unmarshal(data, &m) != nil {
			i.issue(src, "invalid SDK manifest")
		} else if m.SDK.Version != "" {
			if exactVersion.MatchString(m.SDK.Version) {
				i.add("sdk-selection", "dotnet", src, m.SDK.Version)
			} else {
				i.issue(src, "unsupported SDK selection")
			}
		}
	case "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml":
		i.compose(src, data)
	default:
		i.languageManifest(name, src, data)
	}
}

// Suggested applies unambiguous project-root runtime constraints only. Examples do not establish required secrets.
func (i Inventory) Suggested(c config.Config) config.Config {
	if !i.Complete {
		return c
	}
	choices := map[string]string{}
	for _, f := range i.Facts {
		if f.Kind != "runtime" || path.Dir(f.Source) != "." {
			continue
		}
		if prior, ok := choices[f.Name]; ok && prior != f.Detail {
			choices[f.Name] = ""
		} else {
			choices[f.Name] = f.Detail
		}
	}
	if c.Runtime == nil {
		c.Runtime = map[string]string{}
	}
	for name, v := range choices {
		if _, set := c.Runtime[name]; !set && v != "" {
			c.Runtime[name] = v
		}
	}
	return c
}

func supportedNodeRange(value string) bool {
	if !config.ValidRequirement(value) {
		return false
	}
	for _, part := range strings.Fields(value) {
		// >=major and <major have the same lower boundary as a padded numeric version.
		if strings.HasPrefix(part, ">=") || strings.HasPrefix(part, "<") && !strings.HasPrefix(part, "<=") {
			continue
		}
		if !exactVersion.MatchString(strings.TrimLeft(part, "=<>")) {
			return false
		}
	}
	return true
}
