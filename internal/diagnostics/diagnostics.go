package diagnostics

import "context"

type Severity string

const (
	Pass Severity = "pass"
	Fail Severity = "fail"
	Warn Severity = "warn"
	Skip Severity = "skip"
)

type Finding struct {
	Code       string   `json:"code"`
	Severity   Severity `json:"severity"`
	Target     string   `json:"target,omitempty"`
	Title      string   `json:"title"`
	Evidence   []string `json:"evidence"`
	Cause      string   `json:"probable_cause"`
	Resolution string   `json:"recommended_resolution"`
	Confidence string   `json:"confidence"`
	LatencyUS  *int64   `json:"latency_us,omitempty"`
	Group      string   `json:"-"`
	Kind       string   `json:"-"`
}

func New(code string, severity Severity, title, evidence, cause, resolution string) Finding {
	return Finding{Code: code, Severity: severity, Title: title, Evidence: []string{evidence}, Cause: cause, Resolution: resolution, Confidence: "confirmed"}
}

type Check interface {
	Category() string
	Run(context.Context) []Finding
}

type Task struct {
	Name  string
	Probe func(context.Context) []Finding
}

func (t Task) Category() string                  { return t.Name }
func (t Task) Run(ctx context.Context) []Finding { return t.Probe(ctx) }
