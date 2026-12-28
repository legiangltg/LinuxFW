package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"linuxfw/internal/model"
)

type Notifier struct {
	mu       sync.Mutex
	lastSent map[string]time.Time
	client   *http.Client
}

func NewNotifier() *Notifier {
	return &Notifier{
		lastSent: make(map[string]time.Time),
		client:   newSafeHttpClient(6 * time.Second),
	}
}

func newSafeHttpClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("invalid resolved webhook IP")
			}
			return ValidateWebhookIP(ip)
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many webhook redirects")
			}
			_, err := ValidateWebhookURL(req.URL.String())
			return err
		},
	}
}

func ValidateWebhookIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("empty IP")
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("webhook target IP %s is blocked (loopback/link-local/metadata)", ip.String())
	}
	return nil
}

func ValidateWebhookURL(rawUrl string) (*url.URL, error) {
	u := strings.TrimSpace(rawUrl)
	if u == "" {
		return nil, fmt.Errorf("empty webhook URL")
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid webhook URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported webhook URL scheme %q (only http/https allowed)", parsed.Scheme)
	}
	hostName := parsed.Hostname()
	if strings.EqualFold(hostName, "localhost") || strings.HasSuffix(strings.ToLower(hostName), ".localhost") {
		return nil, fmt.Errorf("webhook host %q is blocked", hostName)
	}
	if ip := net.ParseIP(hostName); ip != nil {
		if err := ValidateWebhookIP(ip); err != nil {
			return nil, err
		}
	}
	return parsed, nil
}

func (n *Notifier) SendAsync(cfg model.WebhookConfig, eventKey, title, detail string) {
	if !cfg.Enabled || strings.TrimSpace(cfg.Url) == "" {
		return
	}
	cooldown := cfg.MinIntervalSec
	if cooldown <= 0 {
		cooldown = 30
	}
	n.mu.Lock()
	if prev, ok := n.lastSent[eventKey]; ok && time.Since(prev) < time.Duration(cooldown)*time.Second {
		n.mu.Unlock()
		return
	}
	n.lastSent[eventKey] = time.Now()
	n.mu.Unlock()

	go func() {
		_ = PostWebhook(n.client, cfg.Url, eventKey, title, detail)
	}()
}

func SendTest(webhookUrl string) error {
	return PostWebhook(newSafeHttpClient(8*time.Second), webhookUrl, "TEST", "LinuxFW Security Alert Test", "Webhook connectivity verified from Linux host.")
}

func PostWebhook(client *http.Client, rawUrl, eventKey, title, detail string) error {
	parsed, err := ValidateWebhookURL(rawUrl)
	if err != nil {
		return err
	}
	u := parsed.String()
	host, _ := os.Hostname()
	if host == "" {
		host = "linux-server"
	}
	fullText := fmt.Sprintf("[LinuxFW @ %s] %s: %s", host, title, detail)

	var body map[string]interface{}
	lo := strings.ToLower(u)
	if strings.Contains(lo, "api.telegram.org") {
		chatId := ""
		if parsed, err := url.Parse(u); err == nil {
			chatId = parsed.Query().Get("chat_id")
		}
		body = map[string]interface{}{
			"text": fullText,
		}
		if chatId != "" {
			body["chat_id"] = chatId
		}
	} else if strings.Contains(lo, "discord.com/api/webhooks") || strings.Contains(lo, "discordapp.com/api/webhooks") {
		body = map[string]interface{}{
			"content": fullText,
		}
	} else {
		body = map[string]interface{}{
			"text":         fullText,
			"content":      fullText,
			"event":        eventKey,
			"host":         host,
			"title":        title,
			"detail":       detail,
			"timestampUtc": time.Now().UTC().Format(time.RFC3339),
		}
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("webhook HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
