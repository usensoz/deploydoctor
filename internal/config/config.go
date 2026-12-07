package config

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/usensoz/deploydoctor/internal/security"
	"go.yaml.in/yaml/v3"
)

var Categories = []string{"system", "runtime", "network", "tls", "env", "database", "smtp", "docker"}
var Runtimes = []string{"node", "python", "java", "go", "dotnet"}
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var dnsName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var processName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func EnvName(name string) bool { return envName.MatchString(name) }

type Port struct {
	Number int    `yaml:"port"`
	Expect string `yaml:"expect"`
}
type Endpoint struct {
	URL           string `yaml:"url"`
	RedirectHTTPS bool   `yaml:"redirect_https"`
}
type Database struct {
	Kind      string `yaml:"kind"`
	TargetEnv string `yaml:"target_env"`
}
type SMTP struct {
	Address     string `yaml:"address"`
	Mode        string `yaml:"mode"`
	UsernameEnv string `yaml:"username_env"`
	PasswordEnv string `yaml:"password_env"`
}
type Config struct {
	Timeout     time.Duration     `yaml:"timeout"`
	ScanTimeout time.Duration     `yaml:"scan_timeout"`
	Workers     int               `yaml:"workers"`
	Runtime     map[string]string `yaml:"runtime"`
	Ports       []Port            `yaml:"ports"`
	Process     string            `yaml:"process"`
	DNS         []string          `yaml:"dns"`
	TCP         []string          `yaml:"tcp"`
	Endpoints   []Endpoint        `yaml:"endpoints"`
	TLS         []string          `yaml:"tls"`
	RequiredEnv []string          `yaml:"required_env"`
	Enabled     []string          `yaml:"enabled"`
	Disabled    []string          `yaml:"disabled"`
	Databases   []Database        `yaml:"databases"`
	SMTP        []SMTP            `yaml:"smtp"`
	Docker      bool              `yaml:"docker"`
}

func Defaults() Config {
	return Config{Timeout: 3 * time.Second, ScanTimeout: 30 * time.Second, Workers: 6}
}
func Load(root *os.Root) (Config, error) {
	c := Defaults()
	data, err := security.Read(root, "deploydoctor.yaml")
	if security.Missing(err) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("cannot safely read deploydoctor.yaml")
	}
	return Parse(data)
}
func Parse(data []byte) (Config, error) {
	c := Defaults()
	if len(data) > security.MaxFile {
		return c, fmt.Errorf("configuration exceeds size limit")
	}
	_, err := YAMLTree(data)
	if err != nil {
		return c, err
	}
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	if strict.Decode(&c) != nil {
		return c, fmt.Errorf("unknown, duplicate or invalid configuration field")
	}
	return c, c.Validate()
}

func YAMLTree(data []byte) (*yaml.Node, error) {
	if len(data) > security.MaxFile {
		return nil, fmt.Errorf("YAML exceeds size limit")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var node yaml.Node
	if err := decoder.Decode(&node); err != nil {
		return nil, fmt.Errorf("invalid YAML configuration")
	}
	if len(node.Content) != 1 || node.Content[0].Kind != yaml.MappingNode || !safeNode(&node, 0) {
		return nil, fmt.Errorf("configuration must be a mapping without aliases, tags or merge keys")
	}
	var trailing yaml.Node
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fmt.Errorf("expected one YAML document")
	}
	return node.Content[0], nil
}
func safeNode(node *yaml.Node, depth int) bool {
	if depth > 12 || node.Kind == yaml.AliasNode || node.Anchor != "" || node.Style&yaml.TaggedStyle != 0 || node.Tag == "!!merge" {
		return false
	}
	for _, child := range node.Content {
		if !safeNode(child, depth+1) {
			return false
		}
	}
	return true
}
func ValidTimeout(t time.Duration) bool { return t >= time.Millisecond && t <= 2*time.Minute }
func (c Config) Validate() error {
	if !ValidTimeout(c.Timeout) || !ValidTimeout(c.ScanTimeout) || c.Workers < 1 || c.Workers > 16 {
		return fmt.Errorf("invalid timeout or worker limit")
	}
	if len(c.Ports)+len(c.Endpoints)+len(c.DNS)+len(c.TCP)+len(c.TLS)+len(c.Databases)+len(c.SMTP) > 64 || len(c.RequiredEnv) > 128 {
		return fmt.Errorf("too many configured targets")
	}
	if c.Process != "" && !processName.MatchString(c.Process) {
		return fmt.Errorf("invalid process name")
	}
	for key, value := range c.Runtime {
		if !slices.Contains(Runtimes, key) || !ValidRequirement(value) {
			return fmt.Errorf("invalid runtime requirement")
		}
	}
	categorySeen := map[string]bool{}
	for _, list := range [][]string{c.Enabled, c.Disabled} {
		for _, category := range list {
			if !slices.Contains(Categories, category) || categorySeen[category] {
				return fmt.Errorf("invalid or repeated check category")
			}
			categorySeen[category] = true
		}
	}
	ports := map[int]bool{}
	for _, p := range c.Ports {
		if p.Number < 1 || p.Number > 65535 || (p.Expect != "free" && p.Expect != "listening") || ports[p.Number] {
			return fmt.Errorf("invalid or repeated required port")
		}
		ports[p.Number] = true
	}
	for _, target := range c.DNS {
		if !Hostname(target) {
			return fmt.Errorf("invalid DNS target")
		}
	}
	for _, targets := range [][]string{c.TCP, c.TLS} {
		for _, target := range targets {
			if !Address(target) {
				return fmt.Errorf("invalid TCP or TLS target")
			}
		}
	}
	for _, ep := range c.Endpoints {
		u, ok := HTTPURL(ep.URL)
		if !ok || (ep.RedirectHTTPS && u.Scheme != "http") {
			return fmt.Errorf("invalid HTTP endpoint")
		}
	}
	for _, name := range c.RequiredEnv {
		if !EnvName(name) {
			return fmt.Errorf("invalid required environment variable name")
		}
	}
	for _, db := range c.Databases {
		if !slices.Contains([]string{"postgres", "mysql", "redis", "sqlite"}, db.Kind) || !EnvName(db.TargetEnv) {
			return fmt.Errorf("invalid database reference")
		}
	}
	for _, smtp := range c.SMTP {
		if !Address(smtp.Address) || !slices.Contains([]string{"starttls", "tls"}, smtp.Mode) || (smtp.UsernameEnv == "") != (smtp.PasswordEnv == "") ||
			(smtp.UsernameEnv != "" && (!EnvName(smtp.UsernameEnv) || !EnvName(smtp.PasswordEnv))) {
			return fmt.Errorf("invalid SMTP target")
		}
	}
	return nil
}
func Hostname(name string) bool {
	if address, err := netip.ParseAddr(name); err == nil {
		return address.Zone() == ""
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsName.MatchString(label) {
			return false
		}
	}
	return true
}
func Address(target string) bool {
	host, port, err := net.SplitHostPort(target)
	number, numberErr := strconv.Atoi(port)
	return err == nil && numberErr == nil && number > 0 && number <= 65535 && strconv.Itoa(number) == port && Hostname(host)
}
func HTTPURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 {
		return nil, false
	}
	ok := (u.Scheme == "http" || u.Scheme == "https") && u.User == nil && !u.ForceQuery && u.RawQuery == "" && !strings.Contains(raw, "#") && Hostname(u.Hostname())
	if u.Port() != "" {
		ok = ok && Address(net.JoinHostPort(u.Hostname(), u.Port()))
	}
	return u, ok && !strings.HasSuffix(u.Host, ":")
}
