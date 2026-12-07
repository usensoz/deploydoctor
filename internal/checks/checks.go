package checks

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"slices"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/platform"
)

type System interface {
	Resources(context.Context) platform.Resources
	Processes(context.Context) ([]platform.Process, bool)
	Command(context.Context, string, ...string) (string, error)
	PortOwners(context.Context, int) []int32
}

type Network struct {
	Lookup func(context.Context, string, string) ([]net.IP, error)
	Dial   func(context.Context, string, string) (net.Conn, error)
	Listen func(context.Context, string, string) (net.Listener, error)
}

func DefaultNetwork() Network {
	var dialer net.Dialer
	var listen net.ListenConfig
	return Network{net.DefaultResolver.LookupIP, dialer.DialContext, listen.Listen}
}

type Inputs struct {
	Root         *os.Root
	Host         System
	Net          Network
	AllowNetwork bool
	RootCAs      *x509.CertPool
}

func Tasks(c config.Config, i Inputs, only []string) []d.Check {
	tasks := []d.Check{}
	add := func(category string, probe func(context.Context) []d.Finding) {
		if (len(only) == 0 || slices.Contains(only, category)) &&
			(len(c.Enabled) == 0 || slices.Contains(c.Enabled, category)) && !slices.Contains(c.Disabled, category) {
			tasks = append(tasks, d.Task{Name: category, Probe: probe})
		}
	}
	remote := func(category string, probe func(context.Context) []d.Finding) {
		add(category, func(ctx context.Context) []d.Finding {
			if !i.AllowNetwork {
				return one(d.New("CFG001", d.Skip, "Configured network check skipped", "Network targets require explicit authorization.", "", "Review the targets and run again with --allow-network."))
			}
			return probe(ctx)
		})
	}
	add("system", i.system)
	add("system", func(ctx context.Context) []d.Finding { return i.processes(ctx, c.Process) })
	for _, runtime := range config.Runtimes {
		add("runtime", func(ctx context.Context) []d.Finding { return i.runtime(ctx, runtime, c.Runtime[runtime]) })
	}
	add("env", func(ctx context.Context) []d.Finding { return i.environment(ctx, c.RequiredEnv) })
	for _, p := range c.Ports {
		add("network", func(ctx context.Context) []d.Finding { return i.Port(ctx, p) })
	}
	for index, host := range c.DNS {
		remote("network", func(ctx context.Context) []d.Finding { return identify(i.DNS(ctx, host), "dns", index) })
	}
	for index, address := range c.TCP {
		remote("network", func(ctx context.Context) []d.Finding { return identify(i.TCP(ctx, address), "tcp", index) })
	}
	for index, endpoint := range c.Endpoints {
		remote("network", func(ctx context.Context) []d.Finding { return identify(i.HTTP(ctx, endpoint), "endpoint", index) })
	}
	for index, address := range c.TLS {
		remote("tls", func(ctx context.Context) []d.Finding { return identify(i.TLS(ctx, address), "tls", index) })
	}
	for index, db := range c.Databases {
		if db.Kind == "sqlite" {
			add("database", func(ctx context.Context) []d.Finding { return identify(i.Database(ctx, db), "database", index) })
		} else {
			remote("database", func(ctx context.Context) []d.Finding { return identify(i.Database(ctx, db), "database", index) })
		}
	}
	for index, server := range c.SMTP {
		remote("smtp", func(ctx context.Context) []d.Finding { return identify(i.SMTP(ctx, server), "smtp", index) })
	}
	if c.Docker {
		add("docker", i.Docker)
	}
	for _, category := range only {
		if !slices.ContainsFunc(tasks, func(task d.Check) bool { return task.Category() == category }) {
			tasks = append(tasks, d.Task{Name: category, Probe: func(context.Context) []d.Finding {
				return one(d.New("CFG002", d.Skip, "No "+category+" probes selected", "The category has no configured targets or is disabled.", "", "Review deploydoctor.yaml."))
			}})
		}
	}
	return tasks
}
func one(f d.Finding) []d.Finding                       { return []d.Finding{f} }
func related(f d.Finding, group, kind string) d.Finding { f.Group, f.Kind = group, kind; return f }

func identify(findings []d.Finding, kind string, index int) []d.Finding {
	for i := range findings {
		findings[i].Target = fmt.Sprintf("%s[%d]", kind, index+1)
	}
	return findings
}
