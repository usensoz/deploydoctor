package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"time"

	"github.com/usensoz/deploydoctor/internal/config"
	d "github.com/usensoz/deploydoctor/internal/diagnostics"
)

var immediate = time.Unix(1, 0)

func (i Inputs) SMTP(ctx context.Context, target config.SMTP) []d.Finding {
	bad := func(code, title, evidence, cause, fix string) []d.Finding {
		return one(d.New(code, d.Fail, title, evidence, cause, fix))
	}
	host, _, _ := net.SplitHostPort(target.Address)
	username, password := "", ""
	if target.UsernameEnv != "" {
		username, password = os.Getenv(target.UsernameEnv), os.Getenv(target.PasswordEnv)
		if username == "" || password == "" || len(username)+len(password) > 4096 || strings.ContainsAny(username+password, "\x00\r\n") {
			return bad("SMTP003", "SMTP credential references invalid", "Credentials are missing or invalid.", "The configured environment references could not provide valid inputs.", "Set the referenced variables in the process environment.")
		}
	}
	conn, err := i.Net.Dial(ctx, "tcp", target.Address)
	if err != nil {
		return bad("SMTP001", "SMTP server unreachable", errorClass(err), "DNS resolution or TCP connectivity failed.", "Check DNS, firewall and SMTP listener settings.")
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return bad("SMTP001", "SMTP deadline failed", "The connection deadline could not be applied.", "The socket could not be configured.", "Retry the connection.")
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(immediate) })
	defer stop()
	// Bound greeting, EHLO, authentication and TLS input independently of time.
	conn = &boundedConn{Conn: conn, remaining: 128 * 1024}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: i.RootCAs}
	if target.Mode == "tls" {
		session := tls.Client(conn, cfg)
		if err = session.HandshakeContext(ctx); err != nil {
			return bad("SMTP002", "SMTP TLS handshake failed", errorClass(err), "The connection could not establish verified TLS.", "Check the SMTP TLS mode and certificate chain.")
		}
		conn = session
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return bad("SMTP001", "SMTP greeting failed", errorClass(err), "A valid SMTP greeting was not received.", "Check the SMTP server and encryption mode.")
	}
	defer client.Close()
	if target.Mode == "starttls" {
		if err = client.StartTLS(cfg); err != nil {
			return bad("SMTP002", "SMTP STARTTLS failed", errorClass(err), "The server did not establish verified STARTTLS.", "Check STARTTLS support and certificate chain.")
		}
	} else if err = client.Hello("localhost"); err != nil {
		return bad("SMTP001", "SMTP greeting exchange failed", errorClass(err), "The server did not accept EHLO or HELO.", "Check SMTP service policy.")
	}
	if target.UsernameEnv != "" {
		if err = client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			var reply *textproto.Error
			if errors.As(err, &reply) && (reply.Code == 534 || reply.Code == 535) {
				return bad("SMTP003", "SMTP authentication rejected", "The server rejected the authentication exchange.", "Credentials or server authentication policy may be incorrect.", "Verify SMTP credentials and AUTH PLAIN policy.")
			}
			return bad("SMTP003", "SMTP authentication could not be verified", errorClass(err), "The server or client did not complete AUTH PLAIN.", "Check AUTH PLAIN support and SMTP service policy.")
		}
	}
	evidence := "Verified TLS and an SMTP greeting."
	if target.UsernameEnv != "" {
		evidence += " AUTH PLAIN succeeded."
	}
	return one(d.New("SMTP002", d.Pass, "SMTP endpoint verified", evidence, "", ""))
}
