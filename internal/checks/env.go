package checks

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/security"
)

type declarations struct {
	values     map[string]bool
	duplicates int
	malformed  int
	present    bool
}

func dotenv(root *os.Root, name string) (declarations, error) {
	out := declarations{values: map[string]bool{}}
	data, err := security.Read(root, name)
	if security.Missing(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.present = true
	for line := range strings.SplitSeq(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(line[len("export "):])
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !config.EnvName(key) {
			out.malformed++
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "'") || strings.HasPrefix(value, "\"") {
			quote := value[0]
			end := quotedEnd(value, quote)
			if end < 0 {
				out.malformed++
				continue
			}
			trailing := strings.TrimSpace(value[end+1:])
			if trailing != "" && !strings.HasPrefix(trailing, "#") {
				out.malformed++
				continue
			}
			value = value[1:end]
		} else {
			for index, r := range value {
				if r == '#' && (index == 0 || value[index-1] == ' ' || value[index-1] == '\t') {
					value = value[:index]
					break
				}
			}
		}
		if _, exists := out.values[key]; exists {
			out.duplicates++
		}
		out.values[key] = strings.TrimSpace(value) != ""
	}
	return out, nil
}
func quotedEnd(value string, quote byte) int {
	for i := 1; i < len(value); i++ {
		if value[i] == '\\' && quote == '"' {
			i++
			continue
		}
		if value[i] == quote {
			return i
		}
	}
	return -1
}

func (i Inputs) environment(ctx context.Context, required []string) []d.Finding {
	actual, actualErr := dotenv(i.Root, ".env")
	example, exampleErr := dotenv(i.Root, ".env.example")
	out := []d.Finding{}
	switch {
	case actualErr != nil || exampleErr != nil:
		out = append(out, d.New("ENV001", d.Fail, "Environment files could not be inspected", "A configured dotenv file was unreadable, oversized or unsafe.", "The file may be a link or inaccessible.", "Use readable regular dotenv files inside the project directory."))
	case actual.malformed+example.malformed > 0:
		out = append(out, d.New("ENV003", d.Warn, "Unsupported dotenv syntax observed", fmt.Sprintf("%d declarations could not be parsed.", actual.malformed+example.malformed), "The file may contain invalid or multiline declarations.", "Check syntax or verify the entries in the application configuration."))
	default:
		expected := map[string]bool{}
		for _, key := range required {
			expected[key] = true
		}
		for key := range example.values {
			expected[key] = true
		}
		missing, empty := 0, 0
		for key := range expected {
			nonEmpty, present := actual.values[key]
			if !present {
				missing++
			} else if !nonEmpty {
				empty++
			}
		}
		evidence := fmt.Sprintf("%d expected, %d absent, %d empty.", len(expected), missing, empty)
		switch {
		case missing+empty > 0:
			out = append(out, related(d.New("ENV001", d.Fail, "Required environment variables missing or empty", evidence, "The project dotenv file lacks required values.", "Complete the required declarations using the example and your secret store."), "application", "environment"))
		case actual.present || example.present || len(expected) > 0:
			out = append(out, d.New("ENV001", d.Pass, "Required environment declarations present", evidence, "", ""))
		default:
			out = append(out, d.New("ENV001", d.Skip, "No dotenv contract found", "Neither dotenv file nor required variables were configured.", "", "Add a .env.example or configure required_env."))
		}
	}
	if duplicates := actual.duplicates + example.duplicates; duplicates > 0 {
		out = append(out, d.New("ENV002", d.Warn, "Duplicate dotenv declarations", fmt.Sprintf("%d repeated declarations across dotenv files.", duplicates), "A later declaration may override an earlier one.", "Keep one declaration per variable in each file."))
	}
	tracked, err := security.SensitiveTrackedPaths(ctx, i.Root)
	switch {
	case err != nil:
		out = append(out, d.New("ENV004", d.Skip, "Git tracking could not be checked", "No readable standard Git index was available.", "", "Scan the root of a standard Git checkout to inspect tracked files."))
	case tracked > 0:
		out = append(out, d.New("ENV004", d.Warn, "Potentially sensitive files tracked by Git", fmt.Sprintf("%d tracked paths matched sensitive filename patterns.", tracked), "The Git index contains files that often hold credentials or private keys.", "Inspect the matched file types locally and rotate credentials if any were committed."))
	default:
		out = append(out, d.New("ENV004", d.Pass, "No tracked files matched sensitive filename patterns", "The standard Git index contained no matching paths.", "", ""))
	}
	return out
}
