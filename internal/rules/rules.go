package rules

import (
	"fmt"
	"strings"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

// Correlate treats findings as evidence. It never changes a probe's verdict.
func Correlate(findings []d.Finding) []d.Finding {
	roots := []d.Finding{}
	byPort := map[string]d.Finding{}
	var process *d.Finding
	upstream := []d.Finding{}
	for _, f := range findings {
		if f.Severity != d.Fail {
			continue
		}
		switch f.Kind {
		case "port-conflict":
			byPort[f.Group] = f
		case "process":
			process = &f
		case "database", "environment", "runtime":
			upstream = append(upstream, f)
		}
	}
	reportedPort := map[string]bool{}
	for _, f := range findings {
		if f.Severity != d.Fail || f.Kind != "local-http" || reportedPort[f.Group] {
			continue
		}
		conflict, ok := byPort[f.Group]
		if !ok {
			continue
		}
		root := d.New("ROOT001", d.Warn, "Local HTTP failure and an occupied application port", evidence(conflict), "A competing socket may prevent the application from binding its port or route the request to a different server.", "Check the listener PID against the intended service and review the application's bind configuration.")
		root.Evidence = append(root.Evidence, evidence(f))
		root.Confidence = "suspected_medium"
		roots = append(roots, root)
		reportedPort[f.Group] = true
	}
	if process == nil {
		return roots
	}
	for _, f := range findings {
		if f.Severity != d.Fail || f.Kind != "local-http" {
			continue
		}
		for _, cause := range upstream {
			var title, explanation string
			switch cause.Kind {
			case "database":
				title, explanation = "Database failure may block application startup", "The application may stop during startup if it depends on this database."
			case "environment":
				title, explanation = "Missing environment configuration may block startup", "The service may require the missing dotenv declarations at startup."
			case "runtime":
				title, explanation = "Runtime incompatibility may block startup", "The service may fail under the detected runtime version."
			}
			root := d.New("ROOT002", d.Warn, title, evidence(cause), explanation, "Verify the dependency reported by the check, then compare the service startup logs and retry the scan.")
			root.Evidence = append(root.Evidence, evidence(*process), evidence(f))
			root.Confidence = "suspected_low"
			roots = append(roots, root)
		}
		break
	}
	return roots
}
func evidence(f d.Finding) string {
	target := ""
	if f.Target != "" {
		target = " (" + f.Target + ")"
	}
	return fmt.Sprintf("%s%s — %s", f.Code, target, strings.Join(f.Evidence, " "))
}

var Catalog = map[string]string{
	"CFG002":  "The category has no configured targets or is disabled.",
	"CFG001":  "A configured network probe was skipped pending --allow-network.",
	"SYS000":  "A probe deadline elapsed. Increase --timeout or inspect the affected check.",
	"SYS001":  "OS, architecture and available logical CPUs.",
	"SYS002":  "Available physical memory as reported by the OS.",
	"SYS003":  "Free filesystem capacity at the project path.",
	"SYS004":  "Read access to the selected project directory.",
	"SYS005":  "Visibility of the configured application process.",
	"SYS006":  "Visibility of supported reverse proxy processes.",
	"RUN001":  "A runtime version could not be obtained.",
	"RUN002":  "Observed runtime version and configured compatibility.",
	"NET001":  "A configured free TCP port could not be bound because an address is already in use.",
	"NET002":  "An observed TCP port availability or listener result.",
	"NET003":  "DNS resolution outcome for an address family.",
	"NET004":  "Connection outcome for an explicitly configured TCP target.",
	"NET005":  "HTTP endpoint health based on the observed HTTP response.",
	"TLS001":  "Verified TLS handshake, trust, hostname and certificate expiration.",
	"TLS002":  "HTTP redirect to HTTPS on the same hostname.",
	"ENV001":  "Required dotenv declarations and file accessibility.",
	"ENV002":  "Duplicate dotenv declarations.",
	"ENV003":  "Unsupported or malformed dotenv declarations.",
	"ENV004":  "Git index inspection for sensitive filename patterns.",
	"DB001":   "Database TCP or authenticated protocol connectivity.",
	"DB002":   "The database server reported authentication rejection.",
	"DB003":   "Database network, TLS or protocol verification failed.",
	"DB004":   "Invalid local database reference or server database configuration.",
	"DB005":   "SQLite file header check.",
	"SMTP001": "SMTP TCP connectivity or greeting exchange.",
	"SMTP002": "SMTP TLS or STARTTLS verification.",
	"SMTP003": "Optional SMTP authentication or credential configuration.",
	"DKR001":  "Docker Engine local daemon connectivity.",
	"DKR002":  "Static Compose configuration inspection.",
	"DKR003":  "Compose container state, health and exit status.",
	"DKR004":  "Potential or observed Compose host TCP port conflict.",
	"DKR005":  "Bounded log sample with only predefined indicators reported.",
	"ROOT001": "A configured free port is occupied and a loopback HTTP endpoint on that port failed.",
	"ROOT002": "A loopback HTTP endpoint failed, the configured process was not observed and a candidate startup dependency failed.",
}
