package checks

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
	"github.com/usensoz/deploydoctor/internal/security"
)

func (i Inputs) Database(ctx context.Context, db config.Database) []d.Finding {
	raw := os.Getenv(db.TargetEnv)
	if raw == "" || len(raw) > 4096 {
		return databaseConfig(db.Kind, "The referenced process environment variable is absent, empty or oversized.")
	}
	if db.Kind == "sqlite" {
		return i.sqlite(raw)
	}
	if config.Address(raw) {
		conn, err := i.Net.Dial(ctx, "tcp", raw)
		if err != nil {
			return databaseNetwork(db.Kind, err)
		}
		conn.Close()
		return one(d.New("DB001", d.Pass, db.Kind+" TCP connection established", "The TCP handshake succeeded.", "", "Use a supported TLS URL to validate credentials."))
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || !config.Address(u.Host) ||
		(db.Kind == "postgres" && u.Scheme != "postgresql") || (db.Kind == "mysql" && u.Scheme != "mysql") || (db.Kind == "redis" && u.Scheme != "rediss") {
		return databaseConfig(db.Kind, "Use an explicit host:port or the documented TLS URL format.")
	}
	login, userOK := u.User.Password()
	if u.User.Username() == "" || !userOK || login == "" ||
		strings.Contains(strings.TrimPrefix(u.Path, "/"), "/") || (db.Kind == "redis" && u.Path != "" && u.Path != "/") {
		return databaseConfig(db.Kind, "The TLS URL has incomplete credentials or an unsupported database path.")
	}
	tlsConfig := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: i.RootCAs}
	switch db.Kind {
	case "postgres":
		// Parse an explicit base to initialize pgx defaults. Clear environment-derived
		// configuration before connecting and use only the configured network target.
		pc, e := pgconn.ParseConfigWithOptions("postgresql://deploydoctor@127.0.0.1:1/deploydoctor?sslmode=disable&sslcertmode=disable&sslnegotiation=postgres&target_session_attrs=any&connect_timeout=0&passfile="+url.QueryEscape(os.DevNull)+"&servicefile="+url.QueryEscape(os.DevNull), pgconn.ParseConfigOptions{})
		if e != nil {
			return databaseConfig(db.Kind, "PostgreSQL client initialization failed.")
		}
		port, _ := strconv.Atoi(u.Port())
		pc.Host, pc.Port, pc.User, pc.Password, pc.Database = u.Hostname(), uint16(port), u.User.Username(), login, strings.TrimPrefix(u.Path, "/")
		pc.TLSConfig, pc.Fallbacks, pc.RuntimeParams, pc.DialFunc = tlsConfig, nil, nil, i.Net.Dial
		pc.MaxProtocolMessageBodyLen = 256 * 1024
		pc.LookupFunc = func(ctx context.Context, host string) ([]string, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return []string{host}, nil
		}
		conn, e := pgconn.ConnectConfig(ctx, pc)
		if e == nil {
			defer conn.Close(ctx)
			e = conn.Ping(ctx)
		}
		err = e
	case "mysql":
		mc := mysqldriver.NewConfig()
		mc.User, mc.Passwd = u.User.Username(), login
		mc.Net, mc.Addr, mc.DBName, mc.TLS = "tcp", u.Host, strings.TrimPrefix(u.Path, "/"), tlsConfig
		mc.Logger = discardDatabaseLog{}
		mc.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := i.Net.Dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &boundedConn{Conn: conn, remaining: 512 * 1024}, nil
		}
		connector, e := mysqldriver.NewConnector(mc)
		if e != nil {
			return databaseConfig(db.Kind, "MySQL client initialization failed.")
		}
		connection := sql.OpenDB(connector)
		defer connection.Close()
		err = connection.PingContext(ctx)
	case "redis":
		err = i.redis(ctx, u, tlsConfig, login)
	}
	if err == nil {
		return one(d.New("DB001", d.Pass, db.Kind+" authenticated connection verified", "Verified TLS and a database response.", "", ""))
	}
	var pg *pgconn.PgError
	var mysql *mysqldriver.MySQLError
	if errors.Is(err, errRedisAuth) || (errors.As(err, &pg) && strings.HasPrefix(pg.Code, "28")) || (errors.As(err, &mysql) && (mysql.Number == 1045 || mysql.Number == 1698)) {
		return one(related(d.New("DB002", d.Fail, db.Kind+" authentication rejected", "The server rejected authentication.", "Credentials or server authentication policy may be incorrect.", "Verify the credentials and authentication policy."), "application", "database"))
	}
	if (errors.As(err, &pg) && pg.Code == "3D000") || (errors.As(err, &mysql) && mysql.Number == 1049) {
		return databaseConfig(db.Kind, "The server reported that the configured database does not exist.")
	}
	var op *net.OpError
	if errors.As(err, &op) || ctx.Err() != nil {
		return databaseNetwork(db.Kind, err)
	}
	return one(related(d.New("DB003", d.Fail, db.Kind+" protocol or TLS check failed", "A verified database response was not obtained.", "The target may use a different protocol, TLS policy or server configuration.", "Verify the service protocol, trust chain and database configuration."), "application", "database"))
}

func databaseConfig(kind, evidence string) []d.Finding {
	return one(d.New("DB004", d.Fail, kind+" target configuration is invalid", evidence, "The database reference or server-side database is misconfigured.", "Review the environment reference and database settings."))
}
func databaseNetwork(kind string, err error) []d.Finding {
	return one(related(d.New("DB003", d.Fail, kind+" database connection failed", errorClass(err), "The target or network path may be unavailable.", "Check the database listener, DNS, firewall and routing."), "application", "database"))
}
func (i Inputs) sqlite(path string) []d.Finding {
	path = filepath.Clean(path)
	if !filepath.IsLocal(path) || path == "." {
		return databaseConfig("sqlite", "Expected a project-relative file path.")
	}
	file, err := security.Open(i.Root, path)
	if err != nil {
		return databaseConfig("sqlite", "Could not safely open the referenced database file.")
	}
	defer file.Close()
	header := make([]byte, 100)
	if _, err := io.ReadFull(file, header); err != nil || string(header[:16]) != "SQLite format 3\x00" {
		return databaseConfig("sqlite", "The file has no complete SQLite format 3 header.")
	}
	return one(d.New("DB005", d.Pass, "SQLite file header verified", "Read a complete SQLite format 3 header.", "", "Run a separate integrity check when the deployment requires it."))
}

type discardDatabaseLog struct{}

func (discardDatabaseLog) Print(...any) {}

var errRedisAuth = errors.New("redis authentication rejected")

func (i Inputs) redis(ctx context.Context, u *url.URL, cfg *tls.Config, password string) error {
	conn, err := i.Net.Dial(ctx, "tcp", u.Host)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(immediate) })
	defer stop()
	session := tls.Client(conn, cfg)
	if err = session.HandshakeContext(ctx); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(session, 4096)
	username := u.User.Username()
	if _, err = fmt.Fprintf(session, "*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(username), username, len(password), password); err != nil {
		return err
	}
	response, err := reader.ReadSlice('\n')
	if err != nil {
		return err
	}
	if string(response) != "+OK\r\n" {
		return errRedisAuth
	}
	if _, err = io.WriteString(session, "*1\r\n$4\r\nPING\r\n"); err != nil {
		return err
	}
	response, err = reader.ReadSlice('\n')
	if err != nil {
		return err
	}
	if string(response) != "+PONG\r\n" {
		return errors.New("unexpected Redis response")
	}
	return nil
}
