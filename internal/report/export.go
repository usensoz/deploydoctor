package report

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"strings"
	"time"

	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

var reportHTML = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DeployDoctor report</title><main><h1>Deployment investigation</h1><p>{{.At}} · DeployDoctor {{.Version}} · schema {{.SchemaVersion}} · complete {{.Complete}}</p><p>Scope: selected local and authorized probes. Skipped checks provide no verdict.</p>{{range .Findings}}<section><h2>{{.Code}} · {{.Severity}} · {{.Title}}</h2><p>{{.Target}}</p>{{range .Evidence}}<p>{{.}}</p>{{end}}<p>{{.Resolution}}</p></section>{{end}}<h2>Hypotheses</h2>{{range .RootCauses}}<p>{{.Title}} · {{.Confidence}} · {{.Cause}}</p>{{end}}</main></html>`))

func Export(w io.Writer, r Report, format string, at time.Time) error {
	switch format {
	case "html":
		return reportHTML.Execute(w, struct {
			Report
			At time.Time
		}{r, at})
	case "json":
		return json.NewEncoder(w).Encode(struct {
			Report
			At          time.Time `json:"generated_at"`
			Scope       string    `json:"scope"`
			Limitations string    `json:"limitations"`
		}{r, at, "Selected local and explicitly authorized probes.", "Skipped and incomplete checks provide no verdict."})
	case "terminal":
		if _, e := fmt.Fprintf(w, "Generated %s · report schema %d · selected probes only. Skipped checks provide no verdict.\n", at.UTC().Format(time.RFC3339), r.SchemaVersion); e != nil {
			return e
		}
		return r.Write(w, false, false)
	case "markdown":
		var b strings.Builder
		fmt.Fprintf(&b, "# Deployment investigation\n\n%s · DeployDoctor %s · schema %d · complete %t\n\nScope: selected probes. Skipped checks provide no verdict.\n", at.Format(time.RFC3339), md(r.Version), r.SchemaVersion, r.Complete)
		for _, f := range append(append([]d.Finding{}, r.Findings...), r.RootCauses...) {
			fmt.Fprintf(&b, "\n## %s · %s\n\n%s %s\n", md(f.Code), md(f.Title), md(string(f.Severity)), md(f.Target))
			for _, s := range f.Evidence {
				fmt.Fprintf(&b, "\n- %s\n", md(s))
			}
			fmt.Fprintf(&b, "\n%s\n", md(f.Resolution))
		}
		_, e := io.WriteString(w, b.String())
		return e
	case "sarif":
		results := []any{}
		for _, f := range r.Findings {
			if f.Severity != d.Warn && f.Severity != d.Fail {
				continue
			}
			if f.Code != "ENV002" && f.Code != "ENV003" && f.Code != "ENV004" && f.Code != "DKR002" {
				continue
			}
			level := "warning"
			if f.Severity == d.Fail {
				level = "error"
			}
			results = append(results, map[string]any{"ruleId": f.Code, "level": level, "message": map[string]string{"text": f.Title + ". " + strings.Join(f.Evidence, " ")}})
		}
		return json.NewEncoder(w).Encode(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]string{"name": "DeployDoctor", "version": r.Version}}, "invocations": []any{map[string]any{"executionSuccessful": r.Complete, "endTimeUtc": at.UTC().Format(time.RFC3339)}}, "results": results}}})
	}
	return fmt.Errorf("unknown report format")
}
func md(s string) string {
	return strings.NewReplacer("\\", "\\\\", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "!", "\\!", "#", "\\#", "`", "\\`", "\n", " ", "\r", " ", "|", "\\|").Replace(html.EscapeString(s))
}
