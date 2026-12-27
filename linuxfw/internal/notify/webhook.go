package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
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
		client:   &http.Client{Timeout: 6 * time.Second},
	}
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
	return PostWebhook(&http.Client{Timeout: 8 * time.Second}, webhookUrl, "TEST", "LinuxFW Security Alert Test", "Webhook connectivity verified from Linux host.")
}

func PostWebhook(client *http.Client, rawUrl, eventKey, title, detail string) error {
	u := strings.TrimSpace(rawUrl)
	if u == "" {
		return fmt.Errorf("empty webhook URL")
	}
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
