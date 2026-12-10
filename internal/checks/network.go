package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

func errorClass(err error) string {
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return "Operation canceled."
	case errors.Is(err, context.DeadlineExceeded):
		return "Deadline exceeded."
	case connectionRefused(err):
		return "Connection refused."
	case errors.As(err, &dns) && dns.IsNotFound:
		return "DNS returned no matching record."
	case errors.As(err, &op) && op.Timeout():
		return "Connection timed out."
	default:
		return "Operation failed."
	}
}

func (i Inputs) Port(ctx context.Context, p config.Port) []d.Finding {
	port := strconv.Itoa(p.Number)
	var busy, available, unknown int
	for _, family := range []struct{ network, host, loopback string }{{"tcp4", "0.0.0.0", "127.0.0.1"}, {"tcp6", "::", "::1"}} {
		listener, err := i.Net.Listen(ctx, family.network, net.JoinHostPort(family.host, port))
		// Some kernels allow a wildcard bind alongside an interface-specific
		// listener. Check the concrete loopback address before declaring it free.
		if err == nil {
			listener.Close()
			listener, err = i.Net.Listen(ctx, family.network, net.JoinHostPort(family.loopback, port))
		}
		switch {
		case err == nil:
			listener.Close()
			available++
		case addressInUse(err):
			busy++
		case unsupportedFamily(err):
		default:
			unknown++
		}
	}
	evidence := fmt.Sprintf("TCP %s: %d occupied, %d bindable, %d inconclusive address families.", port, busy, available, unknown)
	if busy > 0 {
		if p.Expect == "listening" {
			for _, host := range []string{"127.0.0.1", "::1"} {
				conn, err := i.Net.Dial(ctx, "tcp", net.JoinHostPort(host, port))
				if err == nil {
					conn.Close()
					return one(d.New("NET002", d.Pass, "Expected TCP listener reachable", evidence+" A loopback connection succeeded.", "", ""))
				}
			}
		}
		owners := i.Host.PortOwners(ctx, p.Number)
		if len(owners) > 0 {
			labels := []string{}
			for _, pid := range owners[:min(len(owners), 16)] {
				labels = append(labels, strconv.FormatInt(int64(pid), 10))
			}
			evidence += " Visible listener PIDs: " + strings.Join(labels, ", ") + "."
		}
		if p.Expect == "free" {
			return one(related(d.New("NET001", d.Fail, "Application port is occupied", evidence, "A socket already occupies at least one address family.", "Inspect the existing listener and change the application port or its bind address."), port, "port-conflict"))
		}
		if len(owners) > 0 {
			return one(d.New("NET002", d.Pass, "Expected TCP listener found", evidence, "", ""))
		}
		return one(d.New("NET002", d.Warn, "Port occupied but listener unverified", evidence, "The socket may be bound without listening, or only reachable on a specific interface.", "Check listener state and bind address."))
	}
	if unknown > 0 || available == 0 {
		return one(d.New("NET002", d.Warn, "Port availability inconclusive", evidence, "The OS did not confirm availability on all supported families.", "Check privileges, port reservations, and the configured bind address."))
	}
	if p.Expect == "listening" {
		return one(related(d.New("NET002", d.Fail, "Expected TCP listener is missing", evidence, "The service may not have bound its port.", "Check service startup and listen configuration."), port, "listener-missing"))
	}
	return one(d.New("NET002", d.Pass, "Application port is available", evidence, "", ""))
}

func (i Inputs) DNS(ctx context.Context, host string) []d.Finding {
	out := []d.Finding{}
	for _, family := range []struct{ network, label string }{{"ip4", "IPv4"}, {"ip6", "IPv6"}} {
		addresses, err := i.Net.Lookup(ctx, family.network, host)
		if err != nil || len(addresses) == 0 {
			evidence := "No addresses returned."
			if err != nil {
				evidence = errorClass(err)
			}
			out = append(out, d.New("NET003", d.Warn, family.label+" DNS unavailable", evidence, "No usable record was resolved for this family.", "Check the resolver and the A or AAAA record if this family is required."))
		} else {
			out = append(out, d.New("NET003", d.Pass, family.label+" DNS resolved", fmt.Sprintf("%d address records.", len(addresses)), "", ""))
		}
	}
	if out[0].Severity == d.Warn && out[1].Severity == d.Warn {
		out[0].Severity = d.Fail
		out[1].Severity = d.Fail
	}
	return out
}
func (i Inputs) TCP(ctx context.Context, address string) []d.Finding {
	conn, err := i.Net.Dial(ctx, "tcp", address)
	if err != nil {
		return one(d.New("NET004", d.Fail, "TCP target unreachable", errorClass(err), "The target or network path may be unavailable.", "Check the listener, firewall and routing."))
	}
	conn.Close()
	return one(d.New("NET004", d.Pass, "TCP target reachable", "A TCP connection succeeded.", "", ""))
}
func localEndpoint(u *url.URL) bool {
	return strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()
}
func (i Inputs) HTTP(ctx context.Context, ep config.Endpoint) []d.Finding {
	u, _ := config.HTTPURL(ep.URL)
	transport := &http.Transport{DialContext: i.Net.Dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 * 1024, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: i.RootCAs}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.URL, nil)
	if err != nil {
		return one(d.New("NET005", d.Fail, "HTTP request is invalid", "The request could not be constructed.", "The configured URL is invalid.", "Review the endpoint configuration."))
	}
	started := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(started).Microseconds()
	var result d.Finding
	switch {
	case err != nil:
		result = d.New("NET005", d.Fail, "HTTP endpoint unavailable", errorClass(err), "The connection or HTTP exchange failed.", "Check listener, routing and TLS configuration.")
	default:
		defer resp.Body.Close()
		evidence := fmt.Sprintf("HTTP status %d.", resp.StatusCode)
		if ep.RedirectHTTPS {
			location, locationErr := resp.Location()
			if locationErr == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 && location.Scheme == "https" && strings.EqualFold(location.Hostname(), u.Hostname()) && location.User == nil {
				return one(d.New("TLS002", d.Pass, "HTTP redirects to HTTPS", evidence+" HTTPS Location on the same hostname.", "", ""))
			}
			return one(d.New("TLS002", d.Fail, "Expected HTTPS redirect was not observed", evidence, "The response did not redirect to HTTPS on the same hostname.", "Check the reverse proxy redirect configuration."))
		}
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			result = d.New("NET005", d.Pass, "HTTP endpoint healthy", evidence, "", "")
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			result = d.New("NET005", d.Warn, "HTTP endpoint returned a redirect", evidence, "The configured URL may redirect to another location.", "Use the final health endpoint as an explicit target.")
		default:
			result = d.New("NET005", d.Fail, "HTTP endpoint returned an unhealthy status", evidence, "The endpoint may be unavailable or require a different URL or authentication.", "Inspect application logs and the health endpoint configuration.")
		}
	}
	if localEndpoint(u) && result.Severity == d.Fail {
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		result = related(result, port, "local-http")
	}
	result.LatencyUS = &elapsed
	return one(result)
}

func (i Inputs) TLS(ctx context.Context, target string) []d.Finding {
	host, _, _ := net.SplitHostPort(target)
	conn, err := i.Net.Dial(ctx, "tcp", target)
	if err != nil {
		return one(d.New("TLS001", d.Fail, "TLS target unreachable", errorClass(err), "The TCP connection failed.", "Check the TLS listener and routing."))
	}
	defer conn.Close()
	session := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: i.RootCAs})
	if err := session.HandshakeContext(ctx); err != nil {
		evidence := errorClass(err)
		var hostname x509.HostnameError
		var invalid x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		switch {
		case errors.As(err, &hostname):
			evidence = "Certificate does not cover the requested hostname."
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			evidence = fmt.Sprintf("Certificate validity window: %s through %s UTC.", invalid.Cert.NotBefore.UTC().Format(time.RFC3339), invalid.Cert.NotAfter.UTC().Format(time.RFC3339))
		case errors.As(err, &unknown):
			evidence = "Certificate chain is not trusted by the local trust store."
		}
		return one(d.New("TLS001", d.Fail, "TLS verification failed", evidence, "The endpoint could not establish a verified TLS session.", "Check certificate validity, hostname, trust chain and supported TLS versions."))
	}
	cert := session.ConnectionState().PeerCertificates[0]
	evidence := "Verified hostname and chain. Certificate expires " + cert.NotAfter.UTC().Format(time.RFC3339) + "."
	if time.Until(cert.NotAfter) < 14*24*time.Hour {
		return one(d.New("TLS001", d.Warn, "TLS certificate expires soon", evidence, "The certificate has less than 14 days remaining.", "Verify automated renewal or renew the certificate."))
	}
	return one(d.New("TLS001", d.Pass, "TLS certificate verified", evidence, "", ""))
}

type boundedConn struct {
	net.Conn
	remaining int
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.remaining == 0 {
		return 0, errors.New("protocol input limit reached")
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remaining)])
	c.remaining -= n
	return n, err
}
