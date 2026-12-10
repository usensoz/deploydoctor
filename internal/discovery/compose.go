package discovery

import (
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	"go.yaml.in/yaml/v3"
)

func (i *Inventory) compose(src string, data []byte) {
	tree, err := config.YAMLTree(data)
	if err != nil {
		i.issue(src, "invalid or unsupported Compose YAML")
		return
	}
	var model struct {
		Include  yaml.Node
		Services map[string]struct {
			Depends     yaml.Node `yaml:"depends_on"`
			Extends     yaml.Node
			Privileged  bool
			Volumes     []yaml.Node
			Image       string
			Ports       []yaml.Node
			Environment yaml.Node
			Healthcheck yaml.Node
			User        string
			CapAdd      []string `yaml:"cap_add"`
		}
	}
	if tree.Decode(&model) != nil || len(model.Services) > 128 || len(model.Services) == 0 {
		i.issue(src, "invalid or oversized services mapping")
		return
	}
	if model.Include.Kind != 0 {
		i.issue(src, "includes are unresolved")
	}
	names := make([]string, 0, len(model.Services))
	for n := range model.Services {
		names = append(names, n)
	}
	slices.Sort(names)
	serviceLines := map[string]int{}
	for j := 0; j+1 < len(tree.Content); j += 2 {
		if tree.Content[j].Value == "services" {
			svc := tree.Content[j+1]
			for k := 0; k+1 < len(svc.Content); k += 2 {
				serviceLines[svc.Content[k].Value] = svc.Content[k].Line
			}
		}
	}
	bindings := map[string]string{}
	for _, n := range names {
		s := model.Services[n]
		if !label.MatchString(n) {
			i.issue(src, "unsupported service identifier")
			continue
		}
		i.add("service", n, src, "")
		if s.Healthcheck.Kind == 0 && len(s.Ports) > 0 {
			i.add("audit", n, location(src, serviceLines[n]), "published service lacks a local health-check declaration; image defaults are unknown")
		}
		if s.Healthcheck.Kind != 0 {
			i.add("healthcheck", n, src, "service health check declared")
		}
		if s.User == "0" || s.User == "root" {
			i.add("security", n, location(src, serviceLines[n]), "explicit root user")
		}
		if slices.Contains(s.CapAdd, "ALL") || slices.Contains(s.CapAdd, "SYS_ADMIN") {
			i.add("security", n, location(src, serviceLines[n]), "broad Linux capability declared")
		}
		for _, p := range s.Ports {
			var host, published, proto string
			if p.Kind == yaml.MappingNode {
				var v struct {
					Host      string `yaml:"host_ip"`
					Published string
					Protocol  string
				}
				if p.Decode(&v) != nil {
					continue
				}
				host, published, proto = v.Host, v.Published, v.Protocol
			} else if p.Kind == yaml.ScalarNode {
				port, pr, _ := strings.Cut(p.Value, "/")
				proto = pr
				parts := strings.Split(port, ":")
				if len(parts) == 2 {
					published = parts[0]
				} else if len(parts) >= 3 {
					host = strings.Trim(strings.Join(parts[:len(parts)-2], ":"), "[]")
					published = parts[len(parts)-2]
				} else {
					continue
				}
			}
			num, e := strconv.Atoi(published)
			if e != nil || num < 1 || num > 65535 || proto != "" && proto != "tcp" {
				continue
			}
			bind := "unspecified"
			if host != "" {
				ip := net.ParseIP(host)
				if ip == nil {
					continue
				}
				if ip.IsLoopback() {
					bind = "loopback"
				} else if ip.IsUnspecified() {
					bind = "wildcard"
				} else {
					bind = "specific"
				}
			}
			if bind == "unspecified" || bind == "wildcard" {
				i.add("security", n, location(src, serviceLines[n]), "published port has no interface restriction in declaration")
			}
			socket := host + ":" + strconv.Itoa(num)
			if other, ok := bindings[socket]; ok && other != n {
				i.add("audit", n, location(src, serviceLines[n]), "conflicting TCP port declaration with "+other)
			}
			bindings[socket] = n
			i.add("published-port", n, src, strconv.Itoa(num)+"/tcp "+bind)
		}
		for j, field := range s.Environment.Content {
			var key, value string
			if s.Environment.Kind == yaml.MappingNode {
				if j%2 == 1 {
					continue
				}
				key = field.Value
				value = s.Environment.Content[j+1].Value
			} else if s.Environment.Kind == yaml.SequenceNode {
				key, value, _ = strings.Cut(field.Value, "=")
			} else {
				continue
			}
			if config.EnvName(key) {
				i.add("service-env", n, src, key)
			}
			if key == "NODE_TLS_REJECT_UNAUTHORIZED" && value == "0" || key == "GIT_SSL_NO_VERIFY" && strings.EqualFold(value, "true") {
				i.add("security", n, location(src, serviceLines[n]), "TLS verification disabled")
			}
			if key == "SESSION_COOKIE_SECURE" && strings.EqualFold(value, "false") {
				i.add("security", n, location(src, serviceLines[n]), "session cookie secure flag disabled")
			}
			if (key == "DATABASE_URL" || key == "REDIS_URL") && strings.HasPrefix(value, "redis://") {
				i.add("security", n, location(src, serviceLines[n]), "plaintext Redis transport declared")
			}
			if key == "FLASK_DEBUG" && (value == "1" || strings.EqualFold(value, "true")) {
				i.add("security", n, location(src, serviceLines[n]), "Flask debugging enabled")
			}
		}
		if s.Extends.Kind != 0 {
			i.issue(src, "service inheritance is unresolved")
		}
		if s.Privileged {
			i.add("security", n, location(src, serviceLines[n]), "privileged container declared")
		}
		for _, v := range s.Volumes {
			var mount struct{ Source string }
			if v.Kind == yaml.MappingNode {
				_ = v.Decode(&mount)
			}
			if mount.Source == "/var/run/docker.sock" || v.Kind == yaml.ScalarNode && strings.HasPrefix(v.Value, "/var/run/docker.sock:") {
				i.add("security", n, location(src, serviceLines[n]), "Docker socket mount declared")
			}
		}
		image := strings.SplitN(path.Base(s.Image), ":", 2)[0]
		switch image {
		case "postgres", "mysql", "mariadb", "redis", "nginx", "caddy":
			i.add("image-family", n, src, image)
		}
		step := 1
		switch s.Depends.Kind {
		case 0:
			continue
		case yaml.SequenceNode:
		case yaml.MappingNode:
			step = 2
		default:
			i.issue(src, "unsupported dependency declaration")
			continue
		}
		for j := 0; j < len(s.Depends.Content); j += step {
			dep := s.Depends.Content[j]
			if dep.Kind != yaml.ScalarNode || !label.MatchString(dep.Value) {
				i.issue(src, "unsupported dependency identifier")
				continue
			}
			i.add("depends-on", n, src, dep.Value)
		}
	}
}
