package notify

import (
	"net"
	"testing"
)

func TestValidateWebhookURLAndIP(t *testing.T) {
	if _, err := ValidateWebhookURL("https://hooks.slack.com/services/T00/B00/XXX"); err != nil {
		t.Fatalf("expected valid https webhook URL, got %v", err)
	}
	if _, err := ValidateWebhookURL("http://192.168.1.50:8080/hook"); err != nil {
		t.Fatalf("expected self-hosted LAN webhook URL allowed, got %v", err)
	}
	for _, bad := range []string{
		"",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"http://127.0.0.1:8080/admin",
		"http://[::1]:8080/",
		"http://localhost:9000/hook",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if _, err := ValidateWebhookURL(bad); err == nil {
			t.Fatalf("expected webhook URL %q to be rejected", bad)
		}
	}
	if err := ValidateWebhookIP(net.ParseIP("169.254.169.254")); err == nil {
		t.Fatalf("expected metadata IP to be rejected")
	}
	if err := ValidateWebhookIP(net.ParseIP("127.0.0.1")); err == nil {
		t.Fatalf("expected loopback IP to be rejected")
	}
}
