package telegram

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxText is the longest text Telegram takes in one message: 4,096 UTF-16
// code units. A longer sendMessage is refused whole with HTTP 400.
const MaxText = 4096

// cutMark ends a text that was cut to MaxText.
const cutMark = "\n[cut: the message was longer than Telegram takes]"

// Clip returns text as one message can carry it: unchanged when it fits,
// and otherwise its beginning, cut between characters, with a last line that
// says it was cut. The case id and the fields are at the beginning.
func Clip(text string) string {
	units := 0
	for _, c := range text {
		units += max(utf16.RuneLen(c), 1)
	}
	if units <= MaxText {
		return text
	}
	room, end := MaxText-len(cutMark), 0
	for end < len(text) {
		c, size := utf8.DecodeRuneInString(text[end:])
		if room -= max(utf16.RuneLen(c), 1); room < 0 {
			break
		}
		end += size
	}
	return text[:end] + cutMark
}

// ErrBadNotice means a case field is not plain single-line text.
var ErrBadNotice = errors.New("telegram: invalid notice field")

// Notice holds the fields section 13 allows in a message, and no others.
// Bodies, log lines, and passwords have no field here.
type Notice struct {
	Host   string
	Rule   string
	Unit   string
	Status string
	Action string
	// Version is the version an install button installs. It is shown with
	// the package the button names; it is not part of the pending action.
	Version string
}

// itemLabels names, for each kind whose button acts on one item, what the
// item is in the message: the operator compares it with what the host
// printed before tapping (deploy/README.md, S-40).
var itemLabels = []struct {
	kind  Kind
	label string
}{
	{AcceptSigningKey, "signing key"},
	{RetireSigningKey, "signing key"},
	{ApproveInstall, "package"},
	{RemovePersistence, "persistence item"},
}

// ItemLines returns the lines that name the item the offered buttons act on,
// each starting with a newline, or "" when no offered button names one. An
// install button also shows the version it installs.
func ItemLines(item, version string, offer ...Kind) string {
	if item == "" {
		return ""
	}
	var b strings.Builder
	shown := map[string]bool{}
	for _, il := range itemLabels {
		for _, k := range offer {
			if k != il.kind || shown[il.label] {
				continue
			}
			shown[il.label] = true
			b.WriteString("\n" + il.label + ": " + item)
			if k == ApproveInstall && version != "" {
				b.WriteString("\nversion: " + version)
			}
		}
	}
	return b.String()
}

// Button is one inline button. CallbackData is a one-time id from Issue.
type Button struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

// SendMessage is the body of a sendMessage call: plain text, no parse mode,
// link previews off.
type SendMessage struct {
	ChatID             int64        `json:"chat_id"`
	Text               string       `json:"text"`
	LinkPreviewOptions linkPreview  `json:"link_preview_options"`
	ReplyMarkup        *replyMarkup `json:"reply_markup,omitempty"`
}

type linkPreview struct {
	IsDisabled bool `json:"is_disabled"`
}

type replyMarkup struct {
	InlineKeyboard [][]Button `json:"inline_keyboard"`
}

// Buttons returns the message's buttons in order.
func (m SendMessage) Buttons() []Button {
	if m.ReplyMarkup == nil {
		return nil
	}
	var out []Button
	for _, row := range m.ReplyMarkup.InlineKeyboard {
		out = append(out, row...)
	}
	return out
}

// Compose builds the message for a case that changed state and issues one
// button per decision kind offered. The pending action behind each button is
// (host, caseID, kind, item); the label is fixed by the kind. The item a
// button acts on is named in the text below the fields (ItemLines). If any
// button cannot be issued, none stays issued.
func (r *Registry) Compose(chatID int64, n Notice, caseID uint64, item string, offer ...Kind) (SendMessage, error) {
	fields := []struct{ name, value string }{
		{"host", n.Host}, {"rule", n.Rule}, {"unit", n.Unit}, {"status", n.Status}, {"action", n.Action},
		{"version", n.Version},
	}
	var b strings.Builder
	fmt.Fprintf(&b, "case %d\n", caseID)
	for _, f := range fields {
		if !plain(f.value, MaxField) {
			return SendMessage{}, fmt.Errorf("%w: %s", ErrBadNotice, f.name)
		}
		if f.name != "version" {
			fmt.Fprintf(&b, "%s: %s\n", f.name, f.value)
		}
	}
	if !plain(item, MaxItemBytes) {
		return SendMessage{}, fmt.Errorf("%w: item", ErrBadNotice)
	}
	b.WriteString(strings.TrimPrefix(ItemLines(item, n.Version, offer...), "\n"))
	msg := SendMessage{ChatID: chatID, Text: strings.TrimSuffix(b.String(), "\n"), LinkPreviewOptions: linkPreview{IsDisabled: true}}
	var issued []string
	for _, k := range offer {
		p := Pending{Host: n.Host, CaseID: caseID, Kind: k}
		if kinds[k].needsItem {
			p.Item = item
		}
		id, err := r.Issue(p)
		if err != nil {
			r.mu.Lock()
			for _, old := range issued {
				delete(r.pending, old)
			}
			r.mu.Unlock()
			return SendMessage{}, err
		}
		issued = append(issued, id)
		if msg.ReplyMarkup == nil {
			msg.ReplyMarkup = &replyMarkup{}
		}
		msg.ReplyMarkup.InlineKeyboard = append(msg.ReplyMarkup.InlineKeyboard,
			[]Button{{Text: kinds[k].label, CallbackData: id}})
	}
	return msg, nil
}
