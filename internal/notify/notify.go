// Package notify is the unprivileged half of cmd/agent (SPEC.md sections 4,
// 13 and 14): "agent notify". It is the only process that talks to Telegram
// and to Ollama. It receives typed notices, digests and backlog summaries
// from the root agent over the local socket, sends one plain-text Telegram
// message for each, long-polls getUpdates, and hands back only the queue ids
// Telegram took and the taps it verified: a case id and a button id. It
// opens no listener and sets no webhook.
//
// It is also the host's voice to the fleet watcher (SPEC.md section 13.1):
// it forwards the agent's heartbeat every minute over mutual TLS
// (watchlink.go), sends a needs_help or approval case again while nobody
// taps and then to the escalation chat, and raises one notice when another
// poller holds its bot (remind.go).
//
// A message the agent sent is acknowledged only after Telegram took it;
// until then the agent keeps it on disk. Sends are paced and a text is cut
// to the length Telegram takes. A 429 reply is waited out for the time
// Telegram names; a network failure or a 5xx is tried again. A message
// Telegram refuses for good (400 or 403) does not hold up the ones behind
// it: it is logged, a short fixed notice that names the case is sent in its
// place, and it is acknowledged. When that short notice is refused too, the
// chat itself is the trouble: nothing is acknowledged, and the heartbeat
// report tells the fleet watcher, as it does when Telegram rejects the bot
// token (401).
//
// A tap is kept until the agent answers "tapped": it is sent again on the
// next connection, and the case keeps its reminders until then. A tap that
// arrives while the agent is not connected is not applied; the operator's
// client is told so with a fixed text and the button stays valid.
//
// The bot token, the chat id, the allowlisted user ids, the Ollama endpoint,
// the model id and the Ollama key come from environment variables and from
// nowhere else. With no token, notices are logged locally and nothing is
// sent.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/summary"
	"web-edge-agent/internal/telegram"
)

// Environment variables of the notifier service. They are the whole
// configuration.
const (
	// EnvToken is the host's own bot token. Empty: nothing is sent.
	EnvToken = "WEA_TELEGRAM_BOT_TOKEN"
	// EnvChat is the chat id messages go to and taps must come from.
	EnvChat = "WEA_TELEGRAM_CHAT_ID"
	// EnvAllow lists the Telegram user ids whose taps count, separated by
	// commas.
	EnvAllow = "WEA_TELEGRAM_ALLOW_USER_IDS"
	// EnvEndpoint is the chat completions address. Empty means the
	// endpoint of SPEC.md section 14.
	EnvEndpoint = "WEA_OLLAMA_ENDPOINT"
	// EnvModel is the model id. Empty or "off" turns the model off; cases
	// are then summarized by the fixed template.
	EnvModel = "WEA_OLLAMA_MODEL"
	// EnvKey is the Ollama key.
	EnvKey = "OLLAMA_API_KEY"
	// EnvPace is the least time between two messages to the chat, as a
	// duration such as "3s". Empty means 3 seconds.
	EnvPace = "WEA_TELEGRAM_SEND_INTERVAL"
	// EnvEscalationChat is the chat a needs_help or approval case is also
	// sent to when no operator tapped within the escalation delay. Empty:
	// no escalation.
	EnvEscalationChat = "WEA_TELEGRAM_ESCALATION_CHAT_ID"
	// EnvEscalateAfter is the escalation delay, as a duration such as "1h".
	// Empty means 1 hour.
	EnvEscalateAfter = "WEA_ESCALATE_AFTER"
	// EnvStateDir is a directory only the notifier's account can read. It
	// holds the cases that wait for a tap and the client key and
	// certificate for the fleet watcher. Empty: reminders do not survive a
	// restart and no watcher can be configured.
	EnvStateDir = "WEA_NOTIFY_STATE_DIR"
	// EnvWatchURL is the fleet watcher's address, such as
	// https://watch.internal:8444. Empty: heartbeats are not forwarded.
	EnvWatchURL = "WEA_WATCH_URL"
	// EnvWatchCA is the file that holds the watcher's certificate
	// authority (its ca.crt). It is the only root the notifier trusts for
	// the watcher.
	EnvWatchCA = "WEA_WATCH_CA"
	// EnvWatchToken is the one-time enrollment token "watch token" minted
	// for this host. It is used once, when the state directory holds no
	// client certificate yet.
	EnvWatchToken = "WEA_WATCH_ENROLL_TOKEN"
	// EnvEnvFile is the path to the notifier's env file. After enrollment
	// the token line is cleared so the spent token does not persist on disk.
	EnvEnvFile = "WEA_NOTIFY_ENV_FILE"
	// EnvRulesToken is the optional subscriber bearer token for real-time
	// Pro rules updates from https://in.waf.ad/v1/pro/rules. Empty uses the
	// public Community rules channel.
	EnvRulesToken = "WEA_RULES_TOKEN"
)

// telegramAPI is the only Telegram address the notifier calls.
const telegramAPI = "https://api.telegram.org"

const (
	pollSeconds = 50
	callTime    = 20 * time.Second
	pollTime    = (pollSeconds + 20) * time.Second
	retryAfter  = 5 * time.Second

	// defaultPace is the least time between two messages to the chat.
	defaultPace = 3 * time.Second
	// maxRetryAfter bounds one wait Telegram asks for. After it the message
	// is sent again, and Telegram may ask again.
	maxRetryAfter = 10 * time.Minute
	// maxBackoff bounds the wait between two tries of a message that failed
	// for another reason.
	maxBackoff = 5 * time.Minute
	// remembered is how many delivered messages are remembered, so that one
	// the agent sends again after a lost ack is not sent to Telegram twice.
	remembered = 512
	// tokenRetry is the wait between two polls while Telegram rejects the
	// bot token.
	tokenRetry = time.Minute
	// maxHeld bounds the taps kept until the agent confirms them, and
	// tapKeep is how long one is kept: an approval is not applied by a
	// connection that comes back long after the operator gave it. The case
	// still waits then, and its reminder asks again.
	maxHeld = 64
	tapKeep = 10 * time.Minute

	// tapNotApplied answers a tap that arrived while the agent is not
	// connected, and tapKept one whose line could not be written. Both are
	// fixed texts; Telegram shows them to the operator who tapped.
	tapNotApplied = "Not applied: the host agent did not take the tap. Tap again in a minute."
	tapKept       = "Received. The host agent is reconnecting; the tap is applied when it is back."
)

// Config is the notifier's configuration.
type Config struct {
	Token  string
	ChatID int64
	Allow  []int64
	// Endpoint, Model and Key configure the summary call.
	Endpoint, Model, Key string

	// HTTP makes every outbound call. Nil means a client of the notifier's
	// own. No redirect is followed with either. Tests replay recorded
	// replies through it.
	HTTP *http.Client
	// Rand is the source of button ids. Nil means crypto/rand.
	Rand io.Reader
	Log  io.Writer
	Now  func() time.Time
	// Pace is the least time between two messages to the chat. Zero means
	// 3 seconds.
	Pace time.Duration
	// Sleep waits for d or until ctx ends. Nil means the real clock. Tests
	// replace it.
	Sleep func(ctx context.Context, d time.Duration)

	// EscalationChat is the chat a case with no tap is also sent to after
	// EscalateAfter. Zero: no escalation. EscalateAfter zero means 1 hour.
	EscalationChat int64
	EscalateAfter  time.Duration
	// StateDir holds the waiting cases and the watcher client key.
	StateDir string
	// WatchURL, WatchCA and WatchToken configure the fleet watcher.
	WatchURL, WatchCA, WatchToken string
	// EnvFile is the path to the notifier's env file. After enrollment
	// the token line is cleared so the spent token does not persist.
	EnvFile string
	// RulesToken is the optional subscriber bearer token for real-time Pro
	// rules updates from https://in.waf.ad/v1/pro/rules.
	RulesToken string
}

// FromEnv reads the configuration from the environment. A token without a
// chat id or without an allowlist is an error: a bot nobody may answer is a
// mistake, not a quiet state.
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Token:    strings.TrimSpace(getenv(EnvToken)),
		Endpoint: strings.TrimSpace(getenv(EnvEndpoint)),
		Model:    strings.TrimSpace(getenv(EnvModel)),
		Key:      strings.TrimSpace(getenv(EnvKey)),
	}
	if c.Model == "off" {
		c.Model = ""
	}
	if v := strings.TrimSpace(getenv(EnvPace)); v != "" {
		pace, err := time.ParseDuration(v)
		if err != nil || pace <= 0 || pace > time.Hour {
			return Config{}, fmt.Errorf("%s is not a duration between 0 and 1h, such as 3s", EnvPace)
		}
		c.Pace = pace
	}
	c.StateDir = strings.TrimSpace(getenv(EnvStateDir))
	c.WatchURL = strings.TrimSpace(getenv(EnvWatchURL))
	c.WatchCA = strings.TrimSpace(getenv(EnvWatchCA))
	c.WatchToken = strings.TrimSpace(getenv(EnvWatchToken))
	c.EnvFile = strings.TrimSpace(getenv(EnvEnvFile))
	c.RulesToken = strings.TrimSpace(getenv(EnvRulesToken))
	if c.WatchURL != "" {
		if _, err := watchBase(c.WatchURL); err != nil {
			return Config{}, err
		}
		if c.StateDir == "" || c.WatchCA == "" {
			return Config{}, fmt.Errorf("%s is set but %s or %s is not", EnvWatchURL, EnvStateDir, EnvWatchCA)
		}
	}
	if v := strings.TrimSpace(getenv(EnvEscalateAfter)); v != "" {
		after, err := time.ParseDuration(v)
		if err != nil || after <= 0 || after > 7*24*time.Hour {
			return Config{}, fmt.Errorf("%s is not a duration between 0 and 168h, such as 1h", EnvEscalateAfter)
		}
		c.EscalateAfter = after
	}
	escalation := strings.TrimSpace(getenv(EnvEscalationChat))
	if c.Token == "" {
		if escalation != "" {
			return Config{}, fmt.Errorf("%s is set but %s is not", EnvEscalationChat, EnvToken)
		}
		return c, nil
	}
	if escalation != "" {
		id, err := strconv.ParseInt(escalation, 10, 64)
		if err != nil || id == 0 {
			return Config{}, fmt.Errorf("%s is not a chat id", EnvEscalationChat)
		}
		c.EscalationChat = id
	}
	chat, err := strconv.ParseInt(strings.TrimSpace(getenv(EnvChat)), 10, 64)
	if err != nil || chat == 0 {
		return Config{}, fmt.Errorf("%s is set but %s is not a chat id", EnvToken, EnvChat)
	}
	c.ChatID = chat
	for _, v := range strings.Split(getenv(EnvAllow), ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return Config{}, fmt.Errorf("%s holds a value that is not a user id", EnvAllow)
		}
		c.Allow = append(c.Allow, id)
	}
	if len(c.Allow) == 0 {
		return Config{}, fmt.Errorf("%s is set but %s names no user id", EnvToken, EnvAllow)
	}
	return c, nil
}

// Notifier holds the button registry and makes the calls.
type Notifier struct {
	cfg  Config
	reg  *telegram.Registry // nil when there is no token
	http *http.Client
	mu   sync.Mutex // guards writes to the log

	// sendMu makes sendMessage calls one at a time; nextSend is the earliest
	// time of the next one.
	sendMu   sync.Mutex
	nextSend time.Time
	// delivered holds the lines of the last messages Telegram took, oldest
	// first.
	delivered []string

	// noticeMu makes the message of a case and its reminder one at a time,
	// so the buttons in the chat are the ones of the case's last message.
	noticeMu sync.Mutex
	// waits holds the cases that wait for an operator's tap, by host and
	// case id.
	waitMu sync.Mutex
	waits  map[string]*waiting

	// conflict is the state of the long poll; host is the host name the
	// agent's messages carry.
	conflictMu sync.Mutex
	conflict   conflict
	host       string
	flushMu    sync.Mutex

	// draftMu makes the model calls for fixes one at a time.
	draftMu sync.Mutex

	// telemetryMu makes the telemetry posts one at a time, and bareHTTP is
	// the client they are made with (telemetry.go).
	telemetryMu sync.Mutex
	bareOnce    sync.Once
	bareHTTP    *http.Client

	// advice is the public security data read for the agent (advise.go).
	advice advice
	// nvd is the public vulnerability data read for the agent (nvd.go).
	nvd nvd

	// watch is the link to the fleet watcher. Nil: none is configured.
	watchMu sync.Mutex
	watch   *watchLink

	// tokenBad is true while Telegram rejects the bot token, chatBad while
	// it refuses every message to the host's chat. The heartbeat report
	// carries them.
	botMu             sync.Mutex
	tokenBad, chatBad bool

	// link writes one line to the agent; nil while no agent is connected.
	// linkN counts the connections. held holds the taps the agent has not
	// confirmed, oldest first, and tapSeq is the id of the last one.
	linkMu sync.Mutex
	link   func([]byte) error
	linkN  uint64
	held   []*heldTap
	tapSeq uint64
	// pollMu makes getUpdates calls one at a time. serving is true when
	// Serve polls for the whole life of the notifier, connected or not.
	pollMu  sync.Mutex
	serving bool
}

// heldTap is a verified tap the agent has not confirmed yet.
type heldTap struct {
	id     uint64
	host   string
	caseID uint64
	line   []byte
	at     time.Time
	// wait is the waiting entry of the case when the operator tapped. It is
	// the one the agent's confirmation ends; a newer one is left alone.
	wait *waiting
}

// noRedirect is the redirect policy of every call the notifier makes: the
// answer with the redirect is the answer, and the address it names is not
// asked.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// New returns a notifier. With no token it only logs.
func New(cfg Config) (*Notifier, error) {
	n := &Notifier{cfg: cfg, http: cfg.HTTP, waits: map[string]*waiting{}, advice: newAdvice(), nvd: newNVD()}
	if n.cfg.Now == nil {
		n.cfg.Now = time.Now
	}
	// Tap ids of this notifier do not repeat the ids of the one before it.
	n.tapSeq = uint64(n.cfg.Now().UnixNano())
	if n.cfg.EscalateAfter <= 0 {
		n.cfg.EscalateAfter = DefaultEscalateAfter
	}
	if cfg.WatchURL != "" {
		base, err := watchBase(cfg.WatchURL)
		if err != nil {
			return nil, err
		}
		if cfg.StateDir == "" || cfg.WatchCA == "" {
			return nil, errors.New("the fleet watcher needs a state directory and the watcher's authority")
		}
		n.watch = &watchLink{base: base}
	}
	if n.cfg.Pace <= 0 {
		n.cfg.Pace = defaultPace
	}
	if n.http == nil {
		// A proxy named in the environment carries https only, as a
		// tunnel: a plain-http request (an Ollama endpoint on http, with
		// its key in a header) never goes through it.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = httpsProxyOnly
		n.http = &http.Client{Transport: tr, CheckRedirect: noRedirect}
	} else {
		// A client that was given follows no redirect either, whatever
		// policy it came with: the copy is the notifier's own.
		c := *n.http
		c.CheckRedirect = noRedirect
		n.http = &c
	}
	if tokenSpent(cfg.StateDir, cfg.WatchToken) {
		n.cfg.WatchToken = ""
		n.logf("the enrollment token in %s was already spent by this notifier and is not used; remove it from the env file", EnvWatchToken)
	}
	n.checkEnvFile()
	if cfg.Token == "" {
		return n, nil
	}
	if strings.ContainsAny(cfg.Token, "/?# \t\r\n") {
		return nil, errors.New("the bot token is malformed")
	}
	reg, err := telegram.New(telegram.Config{Allow: cfg.Allow, ChatID: cfg.ChatID, Rand: cfg.Rand})
	if err != nil {
		return nil, err
	}
	n.reg = reg
	n.loadWaits()
	return n, nil
}

// httpsProxyOnly is the proxy of the notifier's own client: the one the
// environment names, for an https request only.
func httpsProxyOnly(req *http.Request) (*url.URL, error) {
	if req.URL.Scheme != "https" {
		return nil, nil
	}
	return http.ProxyFromEnvironment(req)
}

// checkEnvFile logs when the notifier's env file, which holds the bot token
// and the model key, can be read by every account. The file is
// root's; the notifier cannot change it, only say so.
func (n *Notifier) checkEnvFile() {
	if n.cfg.EnvFile == "" || runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(n.cfg.EnvFile)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o007 != 0 {
		n.logf("needs_help: %s can be read by every account (mode %o); it holds the bot token: make it 0640 root:wea-notify",
			n.cfg.EnvFile, info.Mode().Perm())
	}
}

// Sending reports whether the notifier has a token and sends to Telegram.
func (n *Notifier) Sending() bool { return n.reg != nil }

// logf writes one local log line. The token and the key are never in it.
func (n *Notifier) logf(format string, args ...any) {
	if n.cfg.Log == nil {
		return
	}
	text := fmt.Sprintf(format, args...)
	for _, secret := range []string{n.cfg.Token, n.cfg.Key} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	fmt.Fprintln(n.cfg.Log, "notify: "+text)
}

// call makes one Bot API call and returns the reply body.
func (n *Notifier) call(ctx context.Context, method string, body any, limit time.Duration) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+n.cfg.Token+"/"+method, bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("telegram: request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.http.Do(req)
	if err != nil {
		// The error text carries the address, and the address carries the
		// token: report the kind of failure only.
		if ctx.Err() != nil {
			return nil, fmt.Errorf("telegram: %s: %w", method, ctx.Err())
		}
		return nil, fmt.Errorf("telegram: %s: call failed", method)
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, telegram.MaxReplyBytes+1))
	if err != nil || len(reply) > telegram.MaxReplyBytes {
		return nil, fmt.Errorf("telegram: %s: unreadable reply", method)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &rateLimited{method: method, after: retryAfterOf(reply, resp.Header.Get("Retry-After"))}
	}
	if resp.StatusCode == http.StatusConflict && method == "getUpdates" {
		return nil, errPollConflict
	}
	if resp.StatusCode != http.StatusOK {
		err := &apiError{method: method, status: resp.StatusCode}
		if tokenRejected(err) {
			n.tokenState(true)
		}
		return nil, err
	}
	n.tokenState(false)
	return reply, nil
}

// apiError is a reply of the Bot API with a status that is not 200, 429 or
// the 409 of getUpdates.
type apiError struct {
	method string
	status int
}

func (e *apiError) Error() string { return fmt.Sprintf("telegram: %s: status %d", e.method, e.status) }

// refused reports whether err is Telegram's answer that it will never take
// this message: 400 (a text or a markup it does not accept, no such chat) or
// 403 (the bot is not in the chat). Sending the same message again cannot
// help. Everything else, a broken connection, a timeout, a 5xx, may pass.
func refused(err error) bool {
	var api *apiError
	return errors.As(err, &api) && (api.status == http.StatusBadRequest || api.status == http.StatusForbidden)
}

// tokenRejected reports whether err is Telegram's answer that the bot token
// is not one it knows: 401, or 404 for a token that names no bot.
func tokenRejected(err error) bool {
	var api *apiError
	return errors.As(err, &api) && (api.status == http.StatusUnauthorized || api.status == http.StatusNotFound)
}

// errChatRefused means Telegram refused a message and the short fixed notice
// sent in its place as well: the chat takes nothing from this bot.
var errChatRefused = errors.New("telegram: the chat refuses this bot's messages")

// tokenState records whether Telegram rejects the bot token. The change is
// logged once; the next heartbeat report tells the fleet watcher.
func (n *Notifier) tokenState(bad bool) {
	n.botMu.Lock()
	changed := n.tokenBad != bad
	n.tokenBad = bad
	n.botMu.Unlock()
	switch {
	case changed && bad:
		n.logf("needs_help: Telegram rejects this host's bot token (HTTP 401): nothing is sent and no tap arrives until the token in the notifier's environment is replaced")
	case changed:
		n.logf("Telegram accepts the bot token again")
	}
}

// chatState records whether the host's chat refuses this bot's messages.
func (n *Notifier) chatState(bad bool) {
	n.botMu.Lock()
	changed := n.chatBad != bad
	n.chatBad = bad
	n.botMu.Unlock()
	switch {
	case changed && bad:
		n.logf("needs_help: Telegram refuses this bot's messages to the host's chat (HTTP 400 or 403): notices stay queued until the chat id is right and the bot is in the chat")
	case changed:
		n.logf("the host's chat takes messages again")
	}
}

// BotState is what the heartbeat report says of the bot: empty while
// Telegram takes the host's messages, else wire.BotTokenRejected or
// wire.BotChatRefused.
func (n *Notifier) BotState() string {
	n.botMu.Lock()
	defer n.botMu.Unlock()
	switch {
	case n.tokenBad:
		return wire.BotTokenRejected
	case n.chatBad:
		return wire.BotChatRefused
	}
	return ""
}

// rateLimited is Telegram's 429 reply: the call may be made again after the
// time it names.
type rateLimited struct {
	method string
	after  time.Duration
}

func (r *rateLimited) Error() string {
	return fmt.Sprintf("telegram: %s: status 429, retry after %s", r.method, r.after)
}

// retryAfterOf reads the wait a 429 reply names: "retry_after" seconds in
// the reply's parameters, else the Retry-After header, else five seconds.
func retryAfterOf(reply []byte, header string) time.Duration {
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
		return retryAfter
	case seconds > int64(maxRetryAfter/time.Second):
		return maxRetryAfter
	}
	return time.Duration(seconds) * time.Second
}

// wait waits for d. It returns an error only when ctx ended.
func (n *Notifier) wait(ctx context.Context, d time.Duration) error {
	if n.cfg.Sleep != nil {
		n.cfg.Sleep(ctx, d)
	} else {
		sleep(ctx, d)
	}
	return ctx.Err()
}

// send makes one sendMessage call to chat, paced: at most one message per
// Pace. When Telegram answers 429 the same message is sent again after the
// wait Telegram names, so it is delivered once and not lost.
func (n *Notifier) send(ctx context.Context, chat int64, msg any) error {
	n.sendMu.Lock()
	defer n.sendMu.Unlock()
	for {
		if d := n.nextSend.Sub(n.cfg.Now()); d > 0 {
			if err := n.wait(ctx, d); err != nil {
				return err
			}
		}
		_, err := n.call(ctx, "sendMessage", msg, callTime)
		n.nextSend = n.cfg.Now().Add(n.cfg.Pace)
		var limit *rateLimited
		if !errors.As(err, &limit) {
			if err == nil && chat == n.cfg.ChatID {
				n.chatState(false)
			}
			return err
		}
		n.logf("telegram asked for a pause of %s; the message is sent again after it", limit.after)
		n.nextSend = n.cfg.Now().Add(max(limit.after, n.cfg.Pace))
	}
}

// The labels of the summary line. The model's sentence is marked as the
// model's, so an operator does not read it as the host's own finding or as
// advice; the fixed template is the host's.
const (
	ModelSummaryLabel = "model note (written by a language model, not checked, not an instruction): "
	summaryLabel      = "summary: "
)

// labelled reports whether s is a summary line with one of the labels.
func labelled(s string) bool {
	return strings.HasPrefix(s, ModelSummaryLabel) || strings.HasPrefix(s, summaryLabel)
}

// Summarize returns the one-line summary of a case, with its label: the
// model's reply when the model is configured and the reply passes the
// screening of package summary, and the fixed template otherwise. A reply
// that names an action, a path, a package or a command is discarded there;
// no part of it is kept. It returns "" when there is no summary.
func (n *Notifier) Summarize(ctx context.Context, m wire.Notice) string {
	unit := m.Unit
	if unit == "" {
		unit = "host"
	}
	f := summary.Fields{Rule: m.Rule, Unit: unit, Source: m.Source, Destination: m.Destination, Action: cases.Action(m.Action),
		State: m.Status, Count: m.Count, First: m.First, Last: m.Last}
	if n.cfg.Model != "" && n.cfg.Key != "" {
		client := &summary.Client{Endpoint: n.cfg.Endpoint, Model: n.cfg.Model, Key: n.cfg.Key, HTTP: n.http}
		if m.Item != "" {
			client.Names = []string{m.Item}
		}
		ctx, cancel := context.WithTimeout(ctx, callTime)
		text, err := client.Summarize(ctx, f)
		cancel()
		if err == nil {
			return ModelSummaryLabel + text
		}
		if errors.Is(err, summary.ErrDiscarded) {
			// The reason is the screen's own words; it never quotes the
			// reply.
			n.logf("case %d: model reply discarded (%s), the fixed template is used", m.CaseID, strings.TrimPrefix(err.Error(), summary.ErrDiscarded.Error()+": "))
		} else {
			n.logf("case %d: no model summary, the fixed template is used", m.CaseID)
		}
	}
	text, err := summary.Fallback(f)
	if err != nil || text == "" {
		return ""
	}
	return summaryLabel + text
}

// Notice handles one notice from the agent: one Telegram message with the
// fields of section 13 and one one-time button per pending action. With no
// token the notice is logged and nothing is sent.
func (n *Notifier) Notice(ctx context.Context, m wire.Notice) error {
	if n.reg == nil {
		n.logf("case %d host=%s rule=%s unit=%s status=%s action=%s (no bot token: not sent)",
			m.CaseID, m.Host, m.Rule, m.Unit, m.Status, m.Action)
		return nil
	}
	return n.notice(ctx, m, n.Summarize(ctx, m), nil)
}

// notice sends the message of one case with the summary already made, and
// records whether the case now waits for an operator. With again set it is
// the reminder of that waiting case: the same message under a line that says
// how long there has been no tap, with new buttons, and nothing is sent when
// the case no longer waits. A text longer than Telegram takes is cut. When
// Telegram refuses the message for good, a short fixed notice that names the
// case is sent in its place and counts as the message.
func (n *Notifier) notice(ctx context.Context, m wire.Notice, text string, again *waiting) error {
	n.noticeMu.Lock()
	defer n.noticeMu.Unlock()
	if again != nil {
		n.waitMu.Lock()
		current := n.waits[waitKey(m.Host, m.CaseID)] == again
		n.waitMu.Unlock()
		if !current {
			return errGone
		}
	}
	offer := make([]telegram.Kind, len(m.Offer))
	for i, id := range m.Offer {
		offer[i] = telegram.Kind(id)
	}
	// The case changed: buttons of its earlier message no longer stand for
	// its pending action.
	n.reg.Drop(m.Host, m.CaseID)
	msg, err := n.reg.Compose(n.cfg.ChatID, noticeFields(m), m.CaseID, m.Item, offer...)
	if err != nil {
		// No message of the case's current state can be shown, so no
		// reminder of an earlier one is sent either.
		n.forget(m.Host, m.CaseID)
		return &uncomposable{caseID: m.CaseID, err: err}
	}
	msg.Text += extraLines(m)
	if text != "" {
		msg.Text += "\n" + text
	}
	if again != nil {
		msg.Text = "reminder: no operator tap for " + span(n.cfg.Now().Sub(again.First)) + "\n" + msg.Text
	}
	msg.Text = telegram.Clip(msg.Text)
	if err := n.send(ctx, n.cfg.ChatID, msg); err != nil {
		// The buttons were not shown.
		n.reg.Drop(m.Host, m.CaseID)
		if !refused(err) {
			return err
		}
		if err := n.replace(ctx, fmt.Sprintf("case %d", m.CaseID), m.Host, err); err != nil {
			return err
		}
	}
	if again == nil {
		n.track(m, text)
	}
	return nil
}

// noticeFields are the fields of section 13 a notice shows, with the version
// an install button installs.
func noticeFields(m wire.Notice) telegram.Notice {
	return telegram.Notice{Host: m.Host, Rule: m.Rule, Unit: m.Unit, Status: m.Status, Action: m.Action, Version: m.Version}
}

// uncomposable is a notice the wire took but the composer cannot make a
// message of. Sending it again cannot help, as with a message Telegram
// refused for good: it is replaced by the short notice, and the queue goes
// on.
type uncomposable struct {
	caseID uint64
	err    error
}

func (u *uncomposable) Error() string {
	return fmt.Sprintf("case %d: the message could not be composed: %v", u.caseID, u.err)
}

func (u *uncomposable) Unwrap() error { return u.err }

func isUncomposable(err error) bool {
	var u *uncomposable
	return errors.As(err, &u)
}

// plainMessage is a sendMessage body with no button: plain text, no parse
// mode, link previews off.
type plainMessage struct {
	ChatID             int64  `json:"chat_id"`
	Text               string `json:"text"`
	LinkPreviewOptions struct {
		IsDisabled bool `json:"is_disabled"`
	} `json:"link_preview_options"`
}

func (n *Notifier) plain(ctx context.Context, lines []string) error {
	return n.plainTo(ctx, n.cfg.ChatID, lines)
}

func (n *Notifier) plainTo(ctx context.Context, chat int64, lines []string) error {
	msg := plainMessage{ChatID: chat, Text: telegram.Clip(strings.Join(lines, "\n"))}
	msg.LinkPreviewOptions.IsDisabled = true
	return n.send(ctx, chat, msg)
}

// replace stands in for a message to the host's chat that Telegram refused
// for good. The refusal is logged with what the message was, and a short
// notice of fixed text that names it is sent in its place, so the operator
// knows to look at the host. A nil result means that notice was taken and
// the refused message is done with. When it is refused too, no message is
// the trouble but the chat: the result is errChatRefused, the caller keeps
// its message, and the heartbeat report says so.
func (n *Notifier) replace(ctx context.Context, what, host string, cause error) error {
	why := "Telegram refused the full message"
	if isUncomposable(cause) {
		why = "the full message could not be composed"
		n.logf("%s: the message could not be composed (%v); a short notice is sent in its place", what, errors.Unwrap(cause))
	} else {
		n.logf("%s: Telegram refused the message and will not take it as it is (%v); a short notice is sent in its place", what, cause)
	}
	lines := []string{"notice not shown: " + what}
	if host != "" {
		lines = append(lines, "host: "+host)
	}
	lines = append(lines, why, "see it on the host: agent status")
	err := n.plain(ctx, lines)
	if refused(err) {
		n.chatState(true)
		return fmt.Errorf("%w: %v", errChatRefused, err)
	}
	return err
}

func stamp(seconds int64) string {
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

// Digest sends the one message that stands for the contained hits of one
// source in one digest window: host, source, the counts per rule category,
// the first and last time and the requests rejected. The message has no
// request path and no body; the digest has no field for them.
func (n *Notifier) Digest(ctx context.Context, d wire.Digest) error {
	if n.reg == nil {
		n.logf("digest host=%s source=%s cases=%d requests=%d (no bot token: not sent)", d.Host, d.Source, d.Cases, d.Requests)
		return nil
	}
	lines := []string{"digest: hits already rejected", "host: " + d.Host, "source: " + d.Source,
		fmt.Sprintf("cases: %d", d.Cases), fmt.Sprintf("requests rejected: %d", d.Requests),
		"first: " + stamp(d.First), "last: " + stamp(d.Last)}
	for _, c := range d.Categories {
		lines = append(lines, fmt.Sprintf("%s: %d", c.Name, c.N))
	}
	return n.plain(ctx, lines)
}

// Summary sends the one message that stands for the notices of a summary
// window that needed no action: how many, by case state and by rule
// category. The summary has no field for a source, a path or a body.
func (n *Notifier) Summary(ctx context.Context, s wire.Summary) error {
	if n.reg == nil {
		n.logf("summary host=%s notices=%d (no bot token: not sent)", s.Host, s.Notices)
		return nil
	}
	lines := []string{"summary: alerts that needed no action", "host: " + s.Host,
		fmt.Sprintf("alerts: %d", s.Notices), "first: " + stamp(s.First), "last: " + stamp(s.Last)}
	for _, c := range s.States {
		lines = append(lines, fmt.Sprintf("status %s: %d", c.Name, c.N))
	}
	for _, c := range s.Categories {
		lines = append(lines, fmt.Sprintf("%s: %d", c.Name, c.N))
	}
	return n.plain(ctx, lines)
}

// Backlog sends the one summary of the cases that waited while no notifier
// was sending: the counts by state and by rule category.
func (n *Notifier) Backlog(ctx context.Context, b wire.Backlog) error {
	if n.reg == nil {
		n.logf("backlog host=%s cases=%d (no bot token: not sent)", b.Host, b.Cases)
		return nil
	}
	lines := []string{"backlog: cases from before this notifier was sending", "host: " + b.Host, fmt.Sprintf("cases: %d", b.Cases)}
	for _, c := range b.States {
		lines = append(lines, fmt.Sprintf("status %s: %d", c.Name, c.N))
	}
	for _, c := range b.Categories {
		lines = append(lines, fmt.Sprintf("%s: %d", c.Name, c.N))
	}
	return n.plain(ctx, lines)
}

// deliver sends one message from the agent and returns once Telegram took
// it, or took the short notice that stands in for a message it refused for
// good (replace). A failure that may pass is tried again, with a growing
// wait; the only error is that ctx ended. id is the queue id to acknowledge.
func (n *Notifier) deliver(ctx context.Context, m any) (id uint64, err error) {
	var once func() error
	var what, host string
	switch m := m.(type) {
	case wire.Notice:
		host = m.Host
		id, what = m.ID, fmt.Sprintf("case %d", m.CaseID)
		text, made := "", false
		once = func() error {
			if n.reg == nil {
				return n.Notice(ctx, m)
			}
			if !made {
				text, made = n.Summarize(ctx, m), true
			}
			return n.notice(ctx, m, text, nil)
		}
	case wire.Fix:
		host = m.Host
		id, what = m.ID, fmt.Sprintf("case %d", m.CaseID)
		text, made := "", false
		once = func() error {
			if n.reg != nil && !made {
				text, made = n.Summarize(ctx, m.Notice), true
			}
			return n.Fix(ctx, m, text)
		}
	case wire.Digest:
		id, what, host = m.ID, "digest for "+m.Source, m.Host
		once = func() error { return n.Digest(ctx, m) }
	case wire.Backlog:
		id, what, host = m.ID, "backlog summary", m.Host
		once = func() error { return n.Backlog(ctx, m) }
	case wire.Summary:
		id, what, host = m.ID, "summary", m.Host
		once = func() error { return n.Summary(ctx, m) }
	default:
		return 0, nil
	}
	again := retryAfter
	for {
		err := once()
		if refused(err) || isUncomposable(err) {
			// A digest, a backlog summary or a part of a diff refused for
			// good, or a notice that cannot be composed: the short notice
			// stands in for it. A refused notice of a case is replaced
			// where it is sent.
			err = n.replace(ctx, what, host, err)
		}
		if err == nil {
			return id, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		n.logf("%s: not delivered yet, it stays queued and is sent again in %s: %v", what, again, err)
		if err := n.wait(ctx, again); err != nil {
			return 0, err
		}
		again = min(2*again, maxBackoff)
	}
}

func (n *Notifier) wasDelivered(line string) bool {
	for _, l := range n.delivered {
		if l == line {
			return true
		}
	}
	return false
}

type getUpdates struct {
	Offset         int64    `json:"offset"`
	Timeout        int      `json:"timeout"`
	AllowedUpdates []string `json:"allowed_updates"`
}

type answerCallback struct {
	CallbackQueryID string `json:"callback_query_id"`
	// Text is one of the fixed texts tapNotApplied and tapKept, or empty.
	Text      string `json:"text,omitempty"`
	ShowAlert bool   `json:"show_alert,omitempty"`
}

// answer ends the spinner of a tapped button, with a fixed text for the
// operator or with none. No decision depends on it.
func (n *Notifier) answer(ctx context.Context, callback, text string) {
	if callback != "" {
		n.call(ctx, "answerCallbackQuery", answerCallback{CallbackQueryID: callback, Text: text, ShowAlert: text != ""}, callTime)
	}
}

// attach makes write the connection taps are handed to, and sends the taps
// the agent has not confirmed again. It returns the number of the
// connection, for detach.
func (n *Notifier) attach(write func([]byte) error) uint64 {
	now := n.cfg.Now()
	n.linkMu.Lock()
	n.linkN++
	gen := n.linkN
	n.link = write
	kept := n.held[:0]
	for _, h := range n.held {
		if now.Sub(h.at) > tapKeep {
			n.logf("case %d: a tap the agent did not confirm within %s is given up; the case's reminder asks again", h.caseID, span(tapKeep))
			continue
		}
		kept = append(kept, h)
	}
	n.held = kept
	again := append([]*heldTap(nil), kept...)
	n.linkMu.Unlock()
	for _, h := range again {
		if write(h.line) != nil {
			break
		}
		n.logf("case %d: the tap the agent had not confirmed was sent again", h.caseID)
	}
	return gen
}

// detach ends the connection attach numbered gen.
func (n *Notifier) detach(gen uint64) {
	n.linkMu.Lock()
	if n.linkN == gen {
		n.link = nil
	}
	n.linkMu.Unlock()
}

// take hands one verified tap to the agent and returns its line, or nil when
// it was not handed over. The tap is kept until the agent confirms it, and
// the case keeps waiting until then. With no agent connected the tap is not
// applied: the button id is put back, so the same button can be tapped
// again, and the operator is told with a fixed text.
func (n *Notifier) take(ctx context.Context, o telegram.Outcome) []byte {
	d := o.Decision
	n.waitMu.Lock()
	wait := n.waits[waitKey(d.Host, d.CaseID)]
	n.waitMu.Unlock()
	n.linkMu.Lock()
	write, gen := n.link, n.linkN
	if write == nil || len(n.held) >= maxHeld {
		why := "while the agent is not connected"
		if write != nil {
			why = fmt.Sprintf("while %d taps wait for the agent's confirmation", len(n.held))
		}
		n.linkMu.Unlock()
		n.reg.Restore(o.Button, d.Pending)
		n.logf("case %d: a tap arrived %s; it is not applied and the operator is asked to tap again", d.CaseID, why)
		n.answer(ctx, o.CallbackID, tapNotApplied)
		return nil
	}
	n.tapSeq++
	line, err := wire.EncodeTapID(n.tapSeq, d.CaseID, string(d.Kind))
	if err != nil {
		n.linkMu.Unlock()
		return nil
	}
	n.held = append(n.held, &heldTap{id: n.tapSeq, host: d.Host, caseID: d.CaseID, line: line, at: n.cfg.Now(), wait: wait})
	n.linkMu.Unlock()
	if err := write(line); err != nil {
		// The connection ended under the tap. It is kept and sent again
		// on the next connection.
		n.detach(gen)
		n.logf("case %d: the tap could not be written to the agent; it is kept and sent again when the agent is back", d.CaseID)
		n.answer(ctx, o.CallbackID, tapKept)
		return nil
	}
	n.answer(ctx, o.CallbackID, "")
	return line
}

// confirmed takes the agent's word that the tap with that id reached it:
// the tap is no longer kept, and the case no longer waits for a reminder.
func (n *Notifier) confirmed(id uint64) {
	n.linkMu.Lock()
	var tap *heldTap
	for i, h := range n.held {
		if h.id == id {
			tap = h
			n.held = append(n.held[:i], n.held[i+1:]...)
			break
		}
	}
	n.linkMu.Unlock()
	if tap != nil {
		n.tapped(tap.host, tap.caseID, tap.wait)
	}
}

// Poll makes one getUpdates call, hands the taps to the agent and returns
// the lines it handed over. A tap counts only when internal/telegram accepts
// it: a callback whose data is a button id this notifier issued and has not
// spent, from a user on the allowlist, in the configured chat. A typed
// message is not a tap, whatever it says.
func (n *Notifier) Poll(ctx context.Context) ([][]byte, error) {
	if n.reg == nil {
		return nil, nil
	}
	n.pollMu.Lock()
	defer n.pollMu.Unlock()
	reply, err := n.call(ctx, "getUpdates", getUpdates{Offset: n.reg.Offset(n.cfg.Now()), Timeout: pollSeconds, AllowedUpdates: []string{"callback_query"}}, pollTime)
	if err == nil || errors.Is(err, errPollConflict) {
		n.polled(ctx, err)
	}
	if err != nil {
		return nil, err
	}
	outcomes, err := n.reg.HandleAll(reply, n.cfg.Now())
	if err != nil {
		return nil, err
	}
	var taps [][]byte
	for _, o := range outcomes {
		if o.Decision == nil {
			continue
		}
		if line := n.take(ctx, o); line != nil {
			taps = append(taps, line)
		}
	}
	return taps, nil
}

// pollLoop polls until ctx ends. A failure is waited out and tried again.
func (n *Notifier) pollLoop(ctx context.Context) {
	for ctx.Err() == nil {
		_, err := n.Poll(ctx)
		if err == nil || ctx.Err() != nil {
			continue
		}
		pause := retryAfter
		var limit *rateLimited
		switch {
		case errors.Is(err, errPollConflict):
			// A 409 was logged once, as the notice it raised.
		case tokenRejected(err):
			// Logged once, when the state changed.
			pause = tokenRetry
		case errors.As(err, &limit):
			n.logf("%v", err)
			pause = limit.after
		default:
			n.logf("%v", err)
		}
		n.wait(ctx, pause)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// Run serves one connection to the agent until it closes or ctx ends. It
// says hello first: whether it has a bot token, and then sends again the
// taps the agent did not confirm on the connection before. Messages come in
// one at a time; each is acknowledged by its queue id once Telegram took it,
// and verified taps go out. With no token nothing is acknowledged, so the
// agent keeps its notices for a notifier that sends.
func (n *Notifier) Run(ctx context.Context, conn io.ReadWriter) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var write sync.Mutex
	writeLine := func(line []byte) error {
		write.Lock()
		defer write.Unlock()
		_, err := conn.Write(line)
		return err
	}
	hello, err := wire.EncodeHello(n.reg != nil)
	if err != nil {
		return err
	}
	if err := writeLine(hello); err != nil {
		return err
	}
	if n.reg != nil {
		// A line that cannot be written ends this connection; the tap it
		// carried is kept for the next one.
		gen := n.attach(func(line []byte) error {
			err := writeLine(line)
			if err != nil {
				cancel()
			}
			return err
		})
		defer n.detach(gen)
		n.linkMu.Lock()
		serving := n.serving
		n.linkMu.Unlock()
		if !serving {
			go n.pollLoop(ctx)
		}
	}
	// Lines are read apart from the sending, so a heartbeat goes to the
	// watcher at once while a message waits for Telegram. The agent sends
	// only a few messages ahead of their acks, so the queue stays short.
	type queued struct {
		line string
		m    any
	}
	queue := make(chan queued, 16)
	readErr := make(chan error, 1)
	go func() {
		r := wire.NewBigReader(conn)
		for {
			line, err := r.Next()
			if err != nil {
				readErr <- err
				return
			}
			m, err := wire.DecodeFromAgent(line)
			if err != nil {
				n.logf("a line from the agent was dropped")
				continue
			}
			switch m := m.(type) {
			case wire.Heartbeat:
				// Status for the watcher. It is not acknowledged, not
				// sent to Telegram and not kept.
				n.sawHost(m.Host)
				n.noteWatchHeartbeat(&m)
				n.report(ctx, &m)
				continue
			case wire.Notice:
				n.sawHost(m.Host)
				// Reject/reject_auth/block_ip signals arrive directly via
				// Heartbeat.Sources (independent of notice-summary-minutes);
				// only forward host-containment notices that carry a source IP.
				switch cases.Action(m.Action) {
				case cases.Quarantine, cases.KillChild, cases.HoldService:
					n.noteWatchNotice(ctx, m)
				}
			case wire.Digest:
				n.sawHost(m.Host)
			case wire.Fix:
				n.sawHost(m.Host)
			case wire.Tapped:
				n.confirmed(m.ID)
				continue
			case wire.Open:
				// The agent's word on which cases are still open: the
				// reminders follow its book. Not acknowledged.
				n.sawHost(m.Host)
				n.reconcile(m)
				continue
			case wire.Draft:
				// The model call takes its time; it runs beside the
				// messages, one at a time, and answers the agent itself.
				go func() {
					n.draftMu.Lock()
					defer n.draftMu.Unlock()
					if ctx.Err() == nil {
						writeLine(n.drafted(ctx, m))
					}
				}()
				continue
			case wire.Probe:
				go func() {
					if line := n.probed(ctx, m); line != nil {
						writeLine(line)
					}
				}()
				continue
			case wire.Advise:
				// The downloads take their time; the answer goes to the
				// agent beside the messages, one question at a time.
				go func() {
					if line := n.advised(ctx, m); line != nil && ctx.Err() == nil {
						writeLine(line)
					}
				}()
				continue
			case wire.CVELookup:
				// As above: the calls are spaced out and take their time.
				go func() {
					if line := n.cveLooked(ctx, m); line != nil && ctx.Err() == nil {
						writeLine(line)
					}
				}()
				continue
			case wire.RulesGet:
				go func() {
					if line := n.rulesGot(ctx, m); line != nil && ctx.Err() == nil {
						writeLine(line)
					}
				}()
				continue
			case wire.Telemetry:
				// One post for one message, beside the messages; the
				// answer goes to the agent, which keeps its copy until
				// then.
				go func() {
					if line := n.telemetrySent(ctx, m); line != nil && ctx.Err() == nil {
						writeLine(line)
					}
				}()
				continue
			}
			select {
			case queue <- queued{deliveredKey(string(line)), m}:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		var q queued
		select {
		case q = <-queue:
		case err := <-readErr:
			// What was read before the connection ended is still sent.
			select {
			case q = <-queue:
				readErr <- err
			default:
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		m, key := q.m, q.line
		var id uint64
		var err error
		if n.reg != nil && n.wasDelivered(key) {
			// Telegram took it on an earlier connection and the ack was
			// lost: acknowledge it again, send nothing.
			switch m := m.(type) {
			case wire.Notice:
				id = m.ID
			case wire.Fix:
				id = m.ID
			case wire.Digest:
				id = m.ID
			case wire.Backlog:
				id = m.ID
			case wire.Summary:
				id = m.ID
			}
		} else if id, err = n.deliver(ctx, m); err != nil {
			return err
		}
		if n.reg == nil || id == 0 {
			continue
		}
		if !n.wasDelivered(key) {
			n.delivered = append(n.delivered, key)
			if len(n.delivered) > remembered {
				n.delivered = n.delivered[1:]
			}
		}
		ack, err := wire.EncodeAck(id)
		if err != nil {
			continue
		}
		if err := writeLine(ack); err != nil {
			return err
		}
	}
}

// Serve is "agent notify": it connects to the agent's socket, again after
// each loss, and runs until ctx ends.
func Serve(ctx context.Context, socket string, cfg Config) error {
	n, err := New(cfg)
	if err != nil {
		return err
	}
	if !n.Sending() {
		n.logf("%s is not set: notices are logged here and nothing is sent", EnvToken)
	}
	if n.Sending() {
		go n.remindLoop(ctx)
		// Polling does not wait for the agent: a tap that arrives while
		// the agent is away is answered, and a 409 or a 401 is noticed.
		n.linkMu.Lock()
		n.serving = true
		n.linkMu.Unlock()
		go n.pollLoop(ctx)
	}
	for ctx.Err() == nil {
		conn, err := dial(socket)
		if err != nil {
			n.logf("agent socket not reachable: %v", err)
			sleep(ctx, retryAfter)
			continue
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		err = n.Run(ctx, conn)
		stop()
		conn.Close()
		if ctx.Err() == nil {
			n.logf("connection to the agent ended: %v", err)
			sleep(ctx, retryAfter)
		}
	}
	return nil
}
