package rules

import (
	"slices"
	"strings"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

type Hypothesis struct {
	ID           string   `json:"id"`
	Cause        string   `json:"suspected_root_cause"`
	Confidence   string   `json:"confidence"`
	Support      []string `json:"supporting_evidence"`
	Against      []string `json:"contradictory_evidence"`
	Components   []string `json:"affected_components"`
	Alternatives []string `json:"alternative_explanations"`
	Verify       string   `json:"verification"`
	Remediation  string   `json:"recommended_remediation"`
}
type rule struct{ id, cause, alternative, verify string }

var candidates = map[string]rule{
	"NET001": {"ROOT003", "An existing socket may block application startup.", "The intended service may already own the socket.", "Compare the listener PID with the intended service."},
	"NET003": {"ROOT004", "Name resolution may prevent connections.", "Only one address family may be configured.", "Resolve the configured name from the application namespace."},
	"TLS001": {"ROOT005", "TLS negotiation or trust may block the connection.", "The peer may be unavailable before TLS negotiation.", "Inspect the chain, hostname and host clock from the service account."},
	"DB002":  {"ROOT006", "Database authentication may prevent application startup.", "The application may use a different database identity.", "Compare the configured credential reference with server-side authentication events."},
	"DB003":  {"ROOT007", "The configured database may be unreachable.", "The probe and application may use different routes.", "Verify the database listener from the application namespace."},
	"ENV001": {"ROOT008", "Missing configuration may block startup.", "The service manager may inject the required variables.", "Check variable presence under the service identity without dumping values."},
	"RUN001": {"ROOT009", "A required runtime may be unavailable.", "The application may bundle its own runtime.", "Check the runtime under the deployment identity."},
	"RUN002": {"ROOT010", "A runtime version may be incompatible.", "The service may resolve a different executable.", "Compare the service runtime version with the manifest."},
	"DKR006": {"ROOT018", "The container may be in a restart loop.", "Previous restarts may have occurred during planned maintenance.", "Observe the same container across intervals and compare exit reasons."},
	"DKR003": {"ROOT011", "A container may be failing its startup or health checks.", "The container may be intentionally stopped.", "Inspect lifecycle and health transitions for the same container."},
	"SYS002": {"ROOT012", "Low available memory may constrain the application.", "A short-lived allocation may explain this sample.", "Compare multiple samples with the application's memory requirements."},
	"SYS003": {"ROOT013", "Low disk capacity may prevent deployment writes.", "Deployment data may use a different volume.", "Measure free bytes on the application's actual write volume."},
	"SYS004": {"ROOT014", "Access restrictions may prevent deployment file reads.", "The probe may run under a different identity.", "Verify read permissions under the service identity."},
	"DKR002": {"ROOT015", "Compose dependency declarations may prevent startup.", "The deployment may use a merged or generated Compose file.", "Compare declarations with the effective deployment configuration."},
}

func init() {
	Catalog["DKR006"] = "Docker reports a currently restarting container with multiple cumulative restarts."
	Catalog["ROOT017"] = "A gateway failure coincided with a configured TCP failure. Verify the upstream identity."
	Catalog["ROOT016"] = "A finding worsened under the same configured scope since a recorded baseline."
	for _, r := range candidates {
		Catalog[r.id] = r.cause + " " + r.verify
	}
}
func Investigate(findings, roots []d.Finding) []Hypothesis {
	out := []Hypothesis{}
	for _, f := range roots {
		out = append(out, Hypothesis{f.Code, f.Cause, f.Confidence, f.Evidence, []string{}, []string{"configured application"}, []string{"An independent failure could produce the same observations."}, f.Resolution, f.Resolution})
	}
	for _, f := range findings {
		r, ok := candidates[f.Code]
		if !ok || f.Severity != d.Fail && !(f.Severity == d.Warn && (f.Code == "SYS002" || f.Code == "SYS003" || f.Code == "DKR006")) {
			continue
		}
		if f.Code == "ENV001" && f.Kind != "environment" {
			continue
		}
		component := f.Target
		if component == "" {
			component = f.Title
		}
		h := Hypothesis{r.id, r.cause, "suspected_low", []string{evidence(f)}, []string{}, []string{component}, []string{r.alternative}, r.verify, f.Resolution}
		if f.Target != "" {
			for _, other := range findings {
				if other.Target == f.Target && other.Code == f.Code && other.Severity == d.Pass {
					h.Against = append(h.Against, evidence(other))
				}
			}
		}
		out = append(out, h)
	}
	out = append(out, GatewayEvidence(findings)...)
	slices.SortStableFunc(out, func(a, b Hypothesis) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// GatewayEvidence requires an observed gateway response and a separate failed
// configured connection. Neither observation identifies the proxy's upstream.
func GatewayEvidence(findings []d.Finding) []Hypothesis {
	var endpoint, upstream *d.Finding
	for j := range findings {
		f := &findings[j]
		if f.Severity != d.Fail {
			continue
		}
		if f.Code == "NET005" && (slices.Contains(f.Evidence, "HTTP status 502.") || slices.Contains(f.Evidence, "HTTP status 504.")) {
			endpoint = f
		}
		if f.Code == "NET004" {
			upstream = f
		}
	}
	if endpoint == nil || upstream == nil {
		return nil
	}
	return []Hypothesis{{ID: "ROOT017", Cause: "An unavailable upstream may explain the gateway response.", Confidence: "suspected_low", Support: []string{evidence(*endpoint), evidence(*upstream)}, Against: []string{}, Components: []string{endpoint.Target, upstream.Target}, Alternatives: []string{"The failed TCP probe may refer to a different service."}, Verify: "Match the proxy route to the configured TCP target and inspect upstream logs.", Remediation: "Correct the upstream route or restore the verified dependency."}}
}
