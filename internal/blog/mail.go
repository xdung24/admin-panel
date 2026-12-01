// Adapted from GoBlog's mail/mail.go.
// Copyright the GoBlog contributors.
// Modified to remain an internal Blog extension capability. Licensed under the
// Apache License, Version 2.0.

package blog

import (
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

type Mailer interface {
	Send(to, subject, body string) error
}

type SMTPConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	From     string
}

type SMTPSender struct {
	SMTPConfig
}

func NewSMTPSender(config SMTPConfig) (*SMTPSender, bool, error) {
	config.Host = strings.TrimSpace(config.Host)
	config.Port = strings.TrimSpace(config.Port)
	config.User = strings.TrimSpace(config.User)
	config.From = strings.TrimSpace(config.From)
	if config.Host == "" && config.From == "" && config.User == "" && config.Password == "" {
		return nil, false, nil
	}
	if config.Host == "" || config.From == "" {
		return nil, false, errors.New("SMTP host and sender address must both be configured")
	}
	if config.Port == "" {
		config.Port = "587"
	}
	return &SMTPSender{SMTPConfig: config}, true, nil
}

func MailMessage(from, to, subject, body string, now time.Time) ([]byte, error) {
	for _, value := range []string{from, to, subject} {
		if strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("mail header contains a line break")
		}
	}
	var message strings.Builder
	fmt.Fprintf(&message, "From: %s\r\n", from)
	fmt.Fprintf(&message, "To: %s\r\n", to)
	fmt.Fprintf(&message, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&message, "Date: %s\r\n", now.Format(time.RFC1123Z))
	message.WriteString("MIME-Version: 1.0\r\n")
	message.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	message.WriteString("\r\n")
	message.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	return []byte(message.String()), nil
}

func (s *SMTPSender) auth() smtp.Auth {
	if s.User == "" {
		return nil
	}
	return smtp.PlainAuth("", s.User, s.Password, s.Host)
}

func (s *SMTPSender) Send(to, subject, body string) error {
	message, err := MailMessage(s.From, to, subject, body, time.Now())
	if err != nil {
		return err
	}
	address := net.JoinHostPort(s.Host, s.Port)
	if s.Port != "465" {
		return smtp.SendMail(address, s.auth(), s.From, []string{to}, message)
	}
	connection, err := tls.Dial("tcp", address, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: s.Host,
	})
	if err != nil {
		return err
	}
	defer connection.Close()
	client, err := smtp.NewClient(connection, s.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if auth := s.auth(); auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(s.From); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}
