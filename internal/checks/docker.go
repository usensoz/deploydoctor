package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/security"
	"go.yaml.in/yaml/v3"
)

const composeDirLabel = "com.docker.compose.project.working_dir"

var containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var containerLabel = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var composeVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:\?|\?)[^}]*)?\}`)

type dockerContainer struct {
	ID     string `json:"Id"`
	Labels map[string]string
	Ports  []struct {
		PublicPort int
		Type       string
	}
}
type dockerState struct {
	RestartCount *int
	State        struct {
		Status   string
		ExitCode int
		Health   *struct{ Status string }
	}
}

func (i Inputs) Docker(ctx context.Context) []d.Finding {
	out, ports := i.compose()
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768, DialContext: dockerDial}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if _, err := dockerGet(ctx, client, "/_ping", 256); err != nil {
		return append(out, d.New("DKR001", d.Skip, "Local Docker daemon unavailable", "The local Engine socket or pipe did not answer the ping.", "Docker may be stopped or inaccessible to this account.", "Check Docker status and access using the existing user account."))
	}
	out = append(out, d.New("DKR001", d.Pass, "Local Docker daemon reachable", "The Engine ping request succeeded.", "", ""))
	root := filepath.Clean(i.Root.Name())
	if canonical, err := filepath.EvalSymlinks(root); err == nil {
		root = canonical
	}
	filters, _ := json.Marshal(map[string][]string{"label": {composeDirLabel + "=" + root}})
	body, err := dockerGet(ctx, client, "/containers/json?all=1&limit=16&filters="+url.QueryEscape(string(filters)), 256*1024)
	var containers []dockerContainer
	if err != nil || json.Unmarshal(body, &containers) != nil || len(containers) > 16 {
		return append(out, d.New("DKR003", d.Skip, "Compose containers unavailable for inspection", "The scoped Engine response was missing, invalid or oversized.", "", "Inspect the current project's container status from the Docker host."))
	}
	claimed := map[int]bool{}
	matched := 0
	for _, container := range containers {
		if container.Labels[composeDirLabel] != root || !containerID.MatchString(container.ID) {
			continue
		}
		matched++
		state, findings := i.inspectContainer(ctx, client, container)
		service := container.Labels["com.docker.compose.service"]
		if containerLabel.MatchString(service) {
			for k := range findings {
				findings[k].Target = "service:" + service
			}
		}
		out = append(out, findings...)
		if state == "running" {
			for _, port := range container.Ports {
				if port.Type == "tcp" {
					claimed[port.PublicPort] = true
				}
			}
		}
		if ctx.Err() != nil {
			return out
		}
	}
	if matched == 0 {
		out = append(out, d.New("DKR003", d.Skip, "No matching Compose containers observed", "No container matched the exact Compose working-directory label.", "", "Check the working directory and whether Compose has created the services."))
	}
	for _, port := range ports {
		if claimed[port] || ctx.Err() != nil {
			continue
		}
		for _, finding := range i.Port(ctx, config.Port{Number: port, Expect: "free"}) {
			if finding.Severity == d.Fail {
				finding.Code = "DKR004"
				finding.Title = "Compose published port is occupied"
				finding.Group, finding.Kind = "", ""
				out = append(out, finding)
			}
		}
	}
	return out
}
func dockerGet(ctx context.Context, client *http.Client, path string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, errors.New("Docker Engine request failed")
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if int64(len(content)) > limit {
		return nil, errors.New("Docker Engine response exceeded limit")
	}
	return content, err
}
func (i Inputs) inspectContainer(ctx context.Context, client *http.Client, container dockerContainer) (string, []d.Finding) {
	path := "/containers/" + container.ID
	body, err := dockerGet(ctx, client, path+"/json", 512*1024)
	var details dockerState
	if err != nil || json.Unmarshal(body, &details) != nil {
		return "", one(d.New("DKR003", d.Skip, "Container state unavailable", "The Engine inspect response could not be read.", "", "Check container state from the Docker host."))
	}
	state := details.State
	status := state.Status
	switch status {
	case "running", "created", "restarting", "exited", "dead", "paused", "removing":
	default:
		return "", one(d.New("DKR003", d.Skip, "Container state unrecognized", "The Engine returned an unsupported state.", "", "Inspect the container in Docker."))
	}
	evidence := fmt.Sprintf("Container ID prefix %s. State: %s. Exit code: %d.", container.ID[:12], status, state.ExitCode)
	health := ""
	if state.Health != nil {
		health = state.Health.Status
	}
	if health == "healthy" || health == "unhealthy" || health == "starting" {
		evidence += " Health: " + health + "."
	}
	if status == "running" && (health == "" || health == "healthy") {
		return status, one(d.New("DKR003", d.Pass, "Compose container running", evidence, "", ""))
	}
	sev := d.Warn
	if health == "unhealthy" || status == "dead" || state.ExitCode != 0 {
		sev = d.Fail
	}
	findings := one(d.New("DKR003", sev, "Compose container is not ready", evidence, "The container may be starting, stopped or failing its health check.", "Inspect the relevant service startup and health checks."))
	if status == "restarting" && details.RestartCount != nil && *details.RestartCount >= 2 {
		findings = append(findings, d.New("DKR006", d.Warn, "Container is restarting after repeated restarts", fmt.Sprintf("Docker reports restarting state and %d cumulative restarts.", *details.RestartCount), "An ongoing startup failure may be triggering the restart policy.", "Inspect the same container's recent transitions and restart policy."))
	}
	logs, err := dockerGet(ctx, client, path+"/logs?stdout=1&stderr=1&tail=20", 32*1024)
	if err != nil {
		return status, findings
	}
	evidence = logEvidence(logs)
	return status, append(findings, d.New("DKR005", d.Pass, "Container log tail inspected", evidence, "", "Inspect full logs locally if further detail is needed."))
}
func logEvidence(raw []byte) string {
	if len(raw) == 0 {
		return "The log tail was empty."
	}
	evidence := "Log text was withheld."
	lower := bytes.ToLower(raw)
	for _, pattern := range []struct{ input, output string }{
		{"address already in use", "address-in-use text"},
		{"connection refused", "connection-refused text"},
		{"permission denied", "permission-denied text"},
		{"out of memory", "out-of-memory text"},
	} {
		if bytes.Contains(lower, []byte(pattern.input)) {
			evidence += " Matched " + pattern.output + "."
		}
	}
	return evidence
}

func (i Inputs) compose() ([]d.Finding, []int) {
	var content []byte
	for _, name := range []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"} {
		data, err := security.Read(i.Root, name)
		if security.Missing(err) {
			continue
		}
		if err != nil {
			return one(d.New("DKR002", d.Fail, "Compose file could not be read safely", "The Compose file was unreadable, oversized or unsafe.", "The file may be inaccessible or a symlink.", "Inspect the Compose file permissions and location.")), nil
		}
		content = data
		break
	}
	if content == nil {
		return nil, nil
	}
	tree, err := config.YAMLTree(content)
	if err != nil {
		return one(d.New("DKR002", d.Warn, "Compose YAML could not be inspected", "The file contains invalid or unsupported YAML.", "Static inspection does not expand anchors, includes or extensions.", "Validate the complete Compose model in a trusted local environment.")), nil
	}
	var model struct {
		Include  yaml.Node
		Services map[string]struct {
			DependsOn yaml.Node `yaml:"depends_on"`
			Ports     []yaml.Node
			Extends   yaml.Node
		}
	}
	err = tree.Decode(&model)
	if err != nil || len(model.Services) == 0 || len(model.Services) > 128 {
		return one(d.New("DKR002", d.Fail, "Compose services mapping is invalid", "Expected a services mapping with 1–128 decodable entries.", "The Compose service definitions are missing or invalid.", "Review the local Compose file.")), nil
	}
	if model.Include.Kind != 0 {
		return one(d.New("DKR002", d.Skip, "Compose includes require full validation", "The selected file declares includes.", "Static inspection cannot resolve included definitions.", "Validate the merged Compose model in a trusted local environment.")), nil
	}
	fileValues, _ := dotenv(i.Root, ".env")
	missingVars := map[string]bool{}
	unsetVars := map[string]bool{}
	walkComposeScalars(tree, func(value string) {
		for _, match := range composeVar.FindAllStringSubmatchIndex(value, -1) {
			if match[0] > 0 && value[match[0]-1] == '$' {
				continue
			}
			key := value[match[2]:match[3]]
			val, set := os.LookupEnv(key)
			nonEmpty := val != ""
			if !set {
				nonEmpty, set = fileValues.values[key]
			}
			required := match[4] >= 0
			nonEmptyRequired := required && value[match[4]:match[5]] == ":?"
			if required && (!set || (nonEmptyRequired && !nonEmpty)) {
				missingVars[key] = true
			} else if !set {
				unsetVars[key] = true
			}
		}
	})
	badDeps, repeated, partial := 0, 0, false
	ports := map[int]bool{}
	graph := map[string][]string{}
	for name, service := range model.Services {
		if !containerLabel.MatchString(name) {
			partial = true
		}
		if service.Extends.Kind != 0 {
			partial = true
		}
		names, supported := dependencyNames(service.DependsOn)
		if !supported {
			badDeps++
		}
		for _, dep := range names {
			if _, exists := model.Services[dep]; !exists {
				if service.Extends.Kind == 0 {
					badDeps++
				}
				continue
			}
			graph[name] = append(graph[name], dep)
		}
		for _, node := range service.Ports {
			p := composePort(node)
			if p == 0 {
				partial = true
				continue
			}
			if ports[p] {
				repeated++
			}
			ports[p] = true
		}
	}
	sorted := make([]int, 0, len(ports))
	for port := range ports {
		sorted = append(sorted, port)
	}
	slices.Sort(sorted)
	if len(sorted) > 16 {
		sorted = sorted[:16]
		partial = true
	}

	cyclic := hasDependencyCycle(graph)
	evidence := fmt.Sprintf("%d services, %d missing or invalid dependency references, %d unresolved required variables, %d unset interpolation variables.", len(model.Services), badDeps, len(missingVars), len(unsetVars))
	if cyclic {
		evidence += " Local dependency graph contains a cycle."
	}

	sev, cause, fix := d.Pass, "", ""
	if badDeps > 0 || cyclic || len(missingVars) > 0 {
		sev, cause, fix = d.Fail, "Dependencies or interpolation inputs are missing.", "Review depends_on and provide the environment variables required by this Compose file."
	}
	if len(unsetVars) > 0 && sev == d.Pass {
		sev, cause, fix = d.Warn, "Unset interpolation variables can produce empty values.", "Provide the interpolation values or use explicit defaults."
	}
	if partial && sev == d.Pass {
		sev, cause, fix = d.Warn, "Some published ports or extension syntax was outside the static checks.", "Validate the resolved Compose configuration in a trusted local environment."
	}
	if partial {
		evidence += " Some entries were outside the static checks."
	}
	result := one(d.New("DKR002", sev, "Compose static configuration checked", evidence, cause, fix))
	if repeated > 0 {
		result = append(result, d.New("DKR004", d.Warn, "Compose services repeat a published TCP port", fmt.Sprintf("%d duplicate host-port declarations with unspecified bind address.", repeated), "Services may try to claim the same host socket.", "Check the published host ports and assign distinct values."))
	}
	return result, sorted
}

func dependencyNames(node yaml.Node) ([]string, bool) {
	names := []string{}
	switch node.Kind {
	case 0:
		return names, true
	case yaml.SequenceNode:
		for _, dep := range node.Content {
			if dep.Kind != yaml.ScalarNode {
				return names, false
			}
			names = append(names, dep.Value)
		}
	case yaml.MappingNode:
		for index := 0; index < len(node.Content); index += 2 {

			options := node.Content[index+1]
			if options.Kind != yaml.MappingNode {
				return names, false
			}
			optional := false
			for i := 0; i < len(options.Content); i += 2 {
				if options.Content[i].Value == "required" && options.Content[i+1].Tag == "!!bool" {
					var required bool
					if options.Content[i+1].Decode(&required) == nil {
						optional = !required
					}
				}
			}
			if !optional {
				names = append(names, node.Content[index].Value)
			}

		}
	default:
		return names, false
	}
	return names, true
}
func hasDependencyCycle(graph map[string][]string) bool {
	visiting := map[string]bool{}
	done := map[string]bool{}
	var hasCycle func(string) bool
	hasCycle = func(name string) bool {
		if done[name] {
			return false
		}
		if visiting[name] {
			return true
		}
		visiting[name] = true
		for _, dependency := range graph[name] {
			if hasCycle(dependency) {
				return true
			}
		}
		delete(visiting, name)
		done[name] = true
		return false
	}
	for name := range graph {
		if hasCycle(name) {
			return true
		}
	}
	return false
}

func composePort(node yaml.Node) int {
	raw := ""
	switch node.Kind {
	case yaml.ScalarNode:
		value := strings.TrimSuffix(node.Value, "/tcp")
		if strings.Count(value, ":") != 1 {
			return 0
		}
		raw, _, _ = strings.Cut(value, ":")
	case yaml.MappingNode:
		var entry struct {
			Published string
			Protocol  string
			HostIP    string `yaml:"host_ip"`
		}
		if node.Decode(&entry) != nil || entry.HostIP != "" || (entry.Protocol != "" && entry.Protocol != "tcp") {
			return 0
		}
		raw = entry.Published
	}
	port, _ := strconv.Atoi(raw)
	if port < 1 || port > 65535 {
		return 0
	}
	return port
}

func walkComposeScalars(node *yaml.Node, visit func(string)) {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		visit(node.Value)
		return
	}
	for index, child := range node.Content {
		if node.Kind == yaml.MappingNode && index%2 == 0 {
			continue
		}
		walkComposeScalars(child, visit)
	}
}
