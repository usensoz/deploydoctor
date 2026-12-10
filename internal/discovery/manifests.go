package discovery

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/usensoz/deploydoctor/internal/config"
)

var dependencyName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]{0,75})(?:$|[<>=!~ ;\[])`)
var javaPlugin = regexp.MustCompile(`^\s*id\s*(?:\(\s*)?['"]org\.springframework\.boot['"]`)
var exactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

func (i *Inventory) languageManifest(name, src string, data []byte) {
	switch name {
	case "pyproject.toml", "Cargo.toml", "rust-toolchain.toml":
		var m struct {
			Project struct {
				Dependencies []string
				Requires     string `toml:"requires-python"`
			}
			Package struct {
				Rust string `toml:"rust-version"`
			}
			Toolchain struct{ Channel string }
		}
		if _, e := toml.Decode(string(data), &m); e != nil {
			i.issue(src, "invalid or unsupported TOML manifest")
			return
		}
		for _, dep := range m.Project.Dependencies {
			parts := dependencyName.FindStringSubmatch(dep)
			if len(parts) > 0 {
				if fw, ok := frameworks[strings.ToLower(parts[1])]; ok {
					i.add("framework", fw, src, "")
				}
			}
		}
		if m.Project.Requires != "" {
			i.require("python", strings.ReplaceAll(m.Project.Requires, ",", " "), src)
		}
		if config.ValidRequirement(m.Package.Rust) {
			i.add("toolchain", "rust", src, ">="+m.Package.Rust)
		}
		if exactVersion.MatchString(m.Toolchain.Channel) {
			i.add("toolchain", "rust", src, m.Toolchain.Channel)
		}
	case "pom.xml":
		type artifact struct {
			Group string `xml:"groupId"`
			Name  string `xml:"artifactId"`
		}
		var p struct {
			XMLName xml.Name   `xml:"project"`
			Parent  artifact   `xml:"parent"`
			Deps    []artifact `xml:"dependencies>dependency"`
		}
		if xml.Unmarshal(data, &p) != nil {
			i.issue(src, "invalid Maven manifest")
			return
		}
		i.add("language", "java", src, "")
		for _, dep := range append(p.Deps, p.Parent) {
			if dep.Group == "org.springframework.boot" {
				i.add("framework", "Spring Boot", src, "")
				break
			}
		}
	case "build.gradle", "build.gradle.kts":
		i.add("language", "java", src, "")
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			if javaPlugin.Match(sc.Bytes()) {
				i.add("framework", "Spring Boot", src, "literal plugin declaration")
			}
		}
		if sc.Err() != nil {
			i.issue(src, "oversized Gradle line")
		}
	case "Dockerfile":
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			words := strings.Fields(sc.Text())
			if len(words) == 0 || !strings.EqualFold(words[0], "expose") {
				continue
			}
			for _, w := range words[1:] {
				if strings.HasPrefix(w, "#") {
					break
				}
				p, proto, _ := strings.Cut(w, "/")
				n, e := strconv.Atoi(p)
				if e == nil && n > 0 && n <= 65535 && (proto == "" || proto == "tcp") {
					i.add("container-port", strconv.Itoa(n), src, "TCP")
				}
			}
		}
	default:
		if strings.HasSuffix(name, ".csproj") {
			var p struct {
				XMLName xml.Name `xml:"Project"`
				SDK     string   `xml:"Sdk,attr"`
			}
			if xml.Unmarshal(data, &p) != nil {
				i.issue(src, "invalid project XML")
			} else if p.SDK == "Microsoft.NET.Sdk.Web" {
				i.add("framework", "ASP.NET Core", src, "")
			}
		}
	}
}
