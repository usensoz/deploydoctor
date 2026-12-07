package checks

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/platform"
)

type fixtureHost struct {
	args   []string
	output string
	err    error
}

func (f *fixtureHost) Resources(context.Context) platform.Resources         { return platform.Resources{} }
func (f *fixtureHost) Processes(context.Context) ([]platform.Process, bool) { return nil, true }
func (f *fixtureHost) Command(_ context.Context, name string, args ...string) (string, error) {
	f.args = append([]string{name}, args...)
	return f.output, f.err
}
func (f *fixtureHost) PortOwners(context.Context, int) []int32 { return []int32{42} }

func localContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func fixtureProject(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
func fixtureWrite(t *testing.T, root *os.Root, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root.Name(), name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRuntime(t *testing.T) {
	host := &fixtureHost{output: "20.1.2 [/example]\n22.0.1 [/example]\n"}
	i := Inputs{Host: host}
	if got := i.runtime(context.Background(), "dotnet", ">=21 <23")[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
	if got := i.runtime(context.Background(), "dotnet", ">=23")[0]; got.Severity != d.Fail || got.Code != "RUN002" {
		t.Fatal(got)
	}
	host.output = "openjdk version \"1.8.0_442\"\n"
	if got := i.runtime(context.Background(), "java", ">=8 <9")[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
	host.output = "error includes DO_NOT_PRINT_09"
	host.err = errors.New(host.output)
	if got := i.runtime(context.Background(), "go", ">=1.25")[0]; got.Severity != d.Fail || strings.Contains(fmt.Sprint(got), "DO_NOT_PRINT_09") {
		t.Fatal("runtime error was mishandled")
	}
}

func TestLocalPort(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	i := Inputs{Net: DefaultNetwork(), Host: &fixtureHost{}}
	ctx := localContext(t)
	if got := i.Port(ctx, config.Port{Number: port, Expect: "free"})[0]; got.Code != "NET001" || got.Severity != d.Fail || !strings.Contains(got.Evidence[0], "42") {
		t.Fatal(got)
	}
	if got := i.Port(ctx, config.Port{Number: port, Expect: "listening"})[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
	h := platform.Host{}
	if owners := h.PortOwners(ctx, port); len(owners) == 0 {
		t.Log("platform did not expose process ownership to this account")
	}
}

func TestDNSFamiliesAndTCP(t *testing.T) {
	i := Inputs{Net: DefaultNetwork()}
	i.Net.Lookup = func(_ context.Context, family, host string) ([]net.IP, error) {
		if host != "demo.test" {
			t.Fatal("unexpected DNS target")
		}
		if family == "ip4" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, &net.DNSError{IsNotFound: true, Err: "fixture error"}
	}
	results := i.DNS(localContext(t), "demo.test")
	if results[0].Severity != d.Pass || results[1].Severity != d.Warn {
		t.Fatal(results)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if got := i.TCP(localContext(t), address)[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
	listener.Close()
	if got := i.TCP(localContext(t), address)[0]; got.Severity != d.Fail {
		t.Fatal(got)
	}
}

func TestHTTPAndTLS(t *testing.T) {
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://"+r.Host+"/private-canary", http.StatusMovedPermanently)
			return
		}
		if r.URL.Path == "/bad" {
			http.Error(w, "private-canary", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer redirect.Close()
	i := Inputs{Net: DefaultNetwork()}
	ctx := localContext(t)
	for _, item := range []struct {
		path     string
		redirect bool
		want     d.Severity
	}{
		{"/", false, d.Pass}, {"/bad", false, d.Fail}, {"/redirect", true, d.Pass}, {"/redirect", false, d.Warn}, {"/", true, d.Fail},
	} {
		f := i.HTTP(ctx, config.Endpoint{URL: redirect.URL + item.path, RedirectHTTPS: item.redirect})[0]
		if f.Severity != item.want || strings.Contains(fmt.Sprint(f), "private-canary") {
			t.Fatal(f)
		}
	}
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	tlsServer.Config.ErrorLog = nil
	tlsServer.StartTLS()
	defer tlsServer.Close()
	address := strings.TrimPrefix(tlsServer.URL, "https://")
	if got := i.TLS(ctx, address)[0]; got.Severity != d.Fail {
		t.Fatal(got)
	}
	i.RootCAs = x509.NewCertPool()
	i.RootCAs.AddCert(tlsServer.Certificate())
	if got := i.TLS(ctx, address)[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
}
func TestHTTPTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	i := Inputs{Net: DefaultNetwork()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got := i.HTTP(ctx, config.Endpoint{URL: server.URL})[0]; got.Severity != d.Fail || ctx.Err() != context.DeadlineExceeded {
		t.Fatal(got)
	}
}

func TestDotenvAndLogRedaction(t *testing.T) {
	root := fixtureProject(t)
	fixtureWrite(t, root, ".env", "API_KEY='secret-string-a'\nEMPTY=\"\" # secret-string-b\nDUP=v1\nDUP=v2\n")
	fixtureWrite(t, root, ".env.example", "API_KEY=\nEMPTY=\nMISSING=\n")
	i := Inputs{Root: root, Host: &fixtureHost{}}
	result := i.environment(context.Background(), nil)
	if len(result) != 3 || result[0].Code != "ENV001" || result[0].Severity != d.Fail || !strings.Contains(result[0].Evidence[0], "1 absent, 1 empty") ||
		result[1].Code != "ENV002" || result[2].Code != "ENV004" {
		t.Fatal(result)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "secret-string") || strings.Contains(string(raw), "API_KEY") {
		t.Fatal("dotenv data was emitted")
	}
	if got := logEvidence([]byte("password=secret-string-c; connection refused")); strings.Contains(got, "secret-string") || !strings.Contains(got, "connection-refused text") {
		t.Fatal("log sample was mishandled")
	}
	vals, err := dotenv(root, ".env")
	if err != nil || !vals.values["API_KEY"] || vals.values["EMPTY"] {
		t.Fatal("dotenv presence parsing failed")
	}
}

func TestSQLiteAndDatabaseTCP(t *testing.T) {
	root := fixtureProject(t)
	fixtureWrite(t, root, "test.db", "SQLite format 3\x00"+strings.Repeat("\x00", 84))
	i := Inputs{Root: root, Net: DefaultNetwork()}
	t.Setenv("DD_SQLITE_TEST", "test.db")
	if got := i.Database(localContext(t), config.Database{Kind: "sqlite", TargetEnv: "DD_SQLITE_TEST"})[0]; got.Code != "DB005" || got.Severity != d.Pass {
		t.Fatal(got)
	}
	t.Setenv("DD_SQLITE_TEST", "../test.db")
	if got := i.Database(localContext(t), config.Database{Kind: "sqlite", TargetEnv: "DD_SQLITE_TEST"})[0]; got.Code != "DB004" {
		t.Fatal(got)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("DD_DB_TEST", listener.Addr().String())
	for _, kind := range []string{"postgres", "mysql", "redis"} {
		if got := i.Database(localContext(t), config.Database{Kind: kind, TargetEnv: "DD_DB_TEST"})[0]; got.Code != "DB001" || got.Severity != d.Pass {
			t.Fatal(got)
		}
	}
}

func localTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server.TLS.Clone(), pool
}
func protocolEndpoint(t *testing.T, serve func(net.Conn) error) (string, <-chan error) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			err = serve(conn)
		}
		done <- err
	}()
	return l.Addr().String(), done
}
func TestPostgresAuthRejection(t *testing.T) {
	cfg, pool := localTLS(t)
	for _, key := range []string{"PGSERVICE", "PGSSLCERT", "PGSSLKEY", "PGSSLROOTCERT", "PGSSLNEGOTIATION", "PGTARGETSESSIONATTRS"} {
		old, present := os.LookupEnv(key)
		if present {
			t.Setenv(key, old)
			_ = os.Unsetenv(key)
		}
	}
	address, done := protocolEndpoint(t, func(conn net.Conn) error {
		backend := pgproto3.NewBackend(conn, conn)
		if _, err := backend.ReceiveStartupMessage(); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "S"); err != nil {
			return err
		}
		session := tls.Server(conn, cfg)
		backend = pgproto3.NewBackend(session, session)
		if _, err := backend.ReceiveStartupMessage(); err != nil {
			return err
		}
		backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "fixture-credential-canary"})
		return backend.Flush()
	})
	u := url.URL{Scheme: "postgresql", Host: address, User: url.UserPassword("fixture", "postgres-credential")}
	t.Setenv("DD_POSTGRES_TEST", u.String())
	i := Inputs{Net: DefaultNetwork(), RootCAs: pool}
	got := i.Database(localContext(t), config.Database{Kind: "postgres", TargetEnv: "DD_POSTGRES_TEST"})[0]
	if got.Code != "DB002" || strings.Contains(fmt.Sprint(got), "fixture-credential-canary") {
		t.Fatalf("unexpected finding code %s", got.Code)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRedisAuthOverTLS(t *testing.T) {
	cfg, pool := localTLS(t)
	address, done := protocolEndpoint(t, func(conn net.Conn) error {
		session := tls.Server(conn, cfg)
		r := bufio.NewReader(session)
		for index := 0; index < 7; index++ {
			if _, err := r.ReadString('\n'); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(session, "+OK\r\n"); err != nil {
			return err
		}
		for index := 0; index < 3; index++ {
			if _, err := r.ReadString('\n'); err != nil {
				return err
			}
		}
		_, err := io.WriteString(session, "+PONG\r\n")
		return err
	})
	u := url.URL{Scheme: "rediss", Host: address, User: url.UserPassword("fixture", "redis-credential")}
	t.Setenv("DD_REDIS_TEST", u.String())
	i := Inputs{Net: DefaultNetwork(), RootCAs: pool}
	if got := i.Database(localContext(t), config.Database{Kind: "redis", TargetEnv: "DD_REDIS_TEST"})[0]; got.Code != "DB001" || got.Severity != d.Pass {
		t.Fatal(got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestSMTPStartTLSAndAuthentication(t *testing.T) {
	cfg, pool := localTLS(t)
	address, done := protocolEndpoint(t, func(conn net.Conn) error {
		if _, err := io.WriteString(conn, "220 fixture ESMTP\r\n"); err != nil {
			return err
		}
		rd := bufio.NewReader(conn)
		if command, err := rd.ReadString('\n'); err != nil || !strings.HasPrefix(command, "EHLO ") {
			return errors.New("expected EHLO")
		}
		if _, err := io.WriteString(conn, "250-fixture\r\n250 STARTTLS\r\n"); err != nil {
			return err
		}
		if command, err := rd.ReadString('\n'); err != nil || command != "STARTTLS\r\n" {
			return errors.New("expected STARTTLS")
		}
		if _, err := io.WriteString(conn, "220 go ahead\r\n"); err != nil {
			return err
		}
		session := tls.Server(conn, cfg)
		rd = bufio.NewReader(session)
		if command, err := rd.ReadString('\n'); err != nil || !strings.HasPrefix(command, "EHLO ") {
			return errors.New("expected second EHLO")
		}
		if _, err := io.WriteString(session, "250-fixture\r\n250 AUTH PLAIN\r\n"); err != nil {
			return err
		}
		if command, err := rd.ReadString('\n'); err != nil || !strings.HasPrefix(command, "AUTH PLAIN ") {
			return errors.New("expected AUTH PLAIN")
		}
		if _, err := io.WriteString(session, "235 authenticated\r\n"); err != nil {
			return err
		}
		if _, err := rd.ReadString('\n'); !errors.Is(err, io.EOF) {
			return errors.New("unexpected SMTP command after auth")
		}
		return nil
	})
	t.Setenv("DD_SMTP_USER", "fixture")
	t.Setenv("DD_SMTP_PASSWORD", "smtp-credential")
	i := Inputs{Net: DefaultNetwork(), RootCAs: pool}
	if got := i.SMTP(localContext(t), config.SMTP{Address: address, Mode: "starttls", UsernameEnv: "DD_SMTP_USER", PasswordEnv: "DD_SMTP_PASSWORD"})[0]; got.Severity != d.Pass {
		t.Fatal(got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestComposeAndDockerEvidence(t *testing.T) {
	root := fixtureProject(t)
	fixtureWrite(t, root, "compose.yaml", "services:\n  app:\n    image: demo:\x24{DD_COMPOSE_VERSION:?set version}\n    depends_on: [missing]\n    ports: ['8080:80']\n  proxy:\n    image: demo\n    ports: ['8080:80']\n")
	t.Setenv("DD_COMPOSE_VERSION", "")
	i := Inputs{Root: root}
	got, ports := i.compose()
	if len(got) != 2 || got[0].Severity != d.Fail || got[1].Code != "DKR004" || len(ports) != 1 || ports[0] != 8080 {
		t.Fatal(got, ports)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/json") {
			_, _ = io.WriteString(w, `{"State":{"ExitCode":1,"Status":"exited"},"Config":{"Env":["MY_SECRET=fixture-canary"]}}`)
		} else {
			_, _ = io.WriteString(w, "api_key=fixture-canary; permission denied")
		}
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return DefaultNetwork().Dial(ctx, "tcp", address)
	}}
	defer transport.CloseIdleConnections()
	_, got = i.inspectContainer(localContext(t), &http.Client{Transport: transport}, dockerContainer{ID: strings.Repeat("a", 64)})
	if len(got) != 2 || got[0].Severity != d.Fail || strings.Contains(fmt.Sprint(got), "fixture-canary") {
		t.Fatal("invalid container findings")
	}
}
