package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Environment variables of the watcher's own bot. It is a different bot
// from every host's bot: a host that lost its bot can still be reported.
const (
	// EnvToken is the watcher's bot token. Empty: alerts are logged only.
	EnvToken = "WEA_WATCH_BOT_TOKEN"
	// EnvChat is the chat the alerts go to.
	EnvChat = "WEA_WATCH_CHAT_ID"
)

// telegramAPI is the only address the bot calls.
const telegramAPI = "https://api.telegram.org"

const (
	sendTime      = 20 * time.Second
	maxReply      = 64 << 10
	defaultPause  = 5 * time.Second
	maxPause      = 10 * time.Minute
	maxAlertBytes = 2048
)

// Bot sends alerts with sendMessage. It never calls getUpdates: the watcher
// takes no taps and no commands from a chat.
type Bot struct {
	token string
	chat  int64
	// HTTP makes the calls. Tests replay recorded replies through it.
	HTTP *http.Client
	Now  func() time.Time

	mu sync.Mutex
	// pausedUntil is the end of the wait a 429 reply asked for.
	pausedUntil time.Time
}

// BotFromEnv reads the bot's configuration. With no token it returns nil and
// no error: alerts are then logged. A token without a chat id is an error.
func BotFromEnv(getenv func(string) string) (*Bot, error) {
	token := strings.TrimSpace(getenv(EnvToken))
	if token == "" {
		return nil, nil
	}
	chat, err := strconv.ParseInt(strings.TrimSpace(getenv(EnvChat)), 10, 64)
	if err != nil || chat == 0 {
		return nil, fmt.Errorf("%s is set but %s is not a chat id", EnvToken, EnvChat)
	}
	return NewBot(token, chat)
}

// NewBot returns a bot that sends to chat.
func NewBot(token string, chat int64) (*Bot, error) {
	if token == "" || strings.ContainsAny(token, "/?# \t\r\n") {
		return nil, errors.New("the watcher's bot token is malformed")
	}
	return &Bot{token: token, chat: chat,
		HTTP: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (b *Bot) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

type botMessage struct {
	ChatID             int64  `json:"chat_id"`
	Text               string `json:"text"`
	LinkPreviewOptions struct {
		IsDisabled bool `json:"is_disabled"`
	} `json:"link_preview_options"`
}

// Send sends one plain-text message: no parse mode, no button, link previews
// off. An error never carries the token.
func (b *Bot) Send(ctx context.Context, text string) error {
	b.mu.Lock()
	wait := b.pausedUntil.Sub(b.now())
	b.mu.Unlock()
	if wait > 0 {
		return fmt.Errorf("telegram asked for a pause; %s of it are left", wait.Round(time.Second))
	}
	if len(text) > maxAlertBytes {
		text = text[:maxAlertBytes]
	}
	msg := botMessage{ChatID: b.chat, Text: text}
	msg.LinkPreviewOptions.IsDisabled = true
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+b.token+"/sendMessage", bytes.NewReader(data))
	if err != nil {
		return errors.New("telegram: request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.HTTP.Do(req)
	if err != nil {
		// The error text carries the address, and the address the token.
		return errors.New("telegram: sendMessage: call failed")
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusTooManyRequests:
		pause := pauseOf(reply, resp.Header.Get("Retry-After"))
		b.mu.Lock()
		b.pausedUntil = b.now().Add(pause)
		b.mu.Unlock()
		return fmt.Errorf("telegram: sendMessage: status 429, retry after %s", pause)
	}
	return fmt.Errorf("telegram: sendMessage: status %d", resp.StatusCode)
}

// pauseOf reads the wait a 429 reply names: "retry_after" seconds in the
// reply's parameters, else the Retry-After header, else five seconds.
func pauseOf(reply []byte, header string) time.Duration {
	var body struct {
		Parameters struct {
			RetryAfter int64 `json:"retry_after"`
		} `json:"parameters"`
	}
	seconds := int64(0)
	if json.Unmarshal(reply, &body) == nil {
		seconds = body.Parameters.RetryAfter
	}
	if seconds <= 0 {
		seconds, _ = strconv.ParseInt(strings.TrimSpace(header), 10, 64)
	}
	switch {
	case seconds <= 0:
		return defaultPause
	case seconds > int64(maxPause/time.Second):
		return maxPause
	}
	return time.Duration(seconds) * time.Second
}
