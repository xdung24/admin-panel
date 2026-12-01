package blog

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func fakeSMTP(t *testing.T) (port string, data <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		reply := func(value string) { _, _ = connection.Write([]byte(value + "\r\n")) }
		reply("220 fake smtp")
		var body strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch command := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
				reply("250-fake")
				reply("250 8BITMIME")
			case strings.HasPrefix(command, "DATA"):
				reply("354 continue")
				for {
					dataLine, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					if dataLine == ".\r\n" {
						break
					}
					body.WriteString(dataLine)
				}
				messages <- body.String()
				reply("250 accepted")
			case strings.HasPrefix(command, "QUIT"):
				reply("221 bye")
				return
			default:
				reply("250 ok")
			}
		}
	}()
	_, port, err = net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port, messages
}

func TestMailMessageUsesRFCHeadersAndRejectsInjection(t *testing.T) {
	now := time.Date(2026, 12, 1, 20, 0, 0, 0, time.UTC)
	message, err := MailMessage("blog@example.test", "reader@example.test", "Café update", "line one\nline two", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"From: blog@example.test\r\n",
		"To: reader@example.test\r\n",
		"Subject: =?utf-8?q?",
		"line one\r\nline two",
	} {
		if !strings.Contains(string(message), expected) {
			t.Errorf("message missing %q", expected)
		}
	}
	if _, err := MailMessage("blog@example.test", "reader@example.test\r\nBcc: x", "subject", "body", now); err == nil {
		t.Fatal("expected header injection error")
	}
}

func TestSMTPSenderUsesFakeServer(t *testing.T) {
	port, messages := fakeSMTP(t)
	sender, configured, err := NewSMTPSender(SMTPConfig{
		Host: "127.0.0.1",
		Port: port,
		From: "blog@example.test",
	})
	if err != nil || !configured {
		t.Fatalf("NewSMTPSender = configured %t, error %v", configured, err)
	}
	if err := sender.Send("reader@example.test", "Test message", "SQLite-only delivery"); err != nil {
		t.Fatal(err)
	}
	message := <-messages
	if !strings.Contains(message, "To: reader@example.test\r\n") ||
		!strings.HasSuffix(message, "SQLite-only delivery\r\n") {
		t.Fatalf("unexpected SMTP message:\n%s", message)
	}
}

func TestNewSMTPSenderRequiresHostAndFromTogether(t *testing.T) {
	_, configured, err := NewSMTPSender(SMTPConfig{Host: "smtp.example.test"})
	if configured || err == nil {
		t.Fatalf("NewSMTPSender = configured %t, error %v", configured, err)
	}
}
