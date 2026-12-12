package telegram

import (
	"encoding/json"
	"errors"
	"fmt"
)

// MaxReplyBytes bounds a getUpdates reply. Telegram returns at most 100
// updates per call.
const (
	MaxReplyBytes = 4 << 20
	maxUpdates    = 100
)

var ErrBadReply = errors.New("telegram: not a getUpdates reply")

// Update is the part of a Telegram update this system reads. Unknown fields
// are skipped. Message text is deliberately not decoded: typed messages are
// ignored, so there is nothing to read in them.
type Update struct {
	UpdateID      int64          `json:"update_id"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

// CallbackQuery is one tap on an inline button.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    *User    `json:"from,omitempty"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data"`
}

// User is the Telegram account that tapped.
type User struct {
	ID int64 `json:"id"`
}

// Message is the message the button was attached to.
type Message struct {
	MessageID int64 `json:"message_id"`
	Chat      *Chat `json:"chat,omitempty"`
}

// Chat identifies where that message lives.
type Chat struct {
	ID int64 `json:"id"`
}

// ParseUpdates decodes the body of a getUpdates reply.
func ParseUpdates(reply []byte) ([]Update, error) {
	if len(reply) > MaxReplyBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrBadReply, len(reply))
	}
	var env struct {
		OK     *bool     `json:"ok"`
		Result *[]Update `json:"result"`
	}
	if err := json.Unmarshal(reply, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadReply, err)
	}
	if env.OK == nil || !*env.OK || env.Result == nil {
		return nil, fmt.Errorf("%w: ok is not true or result is missing", ErrBadReply)
	}
	if len(*env.Result) > maxUpdates {
		return nil, fmt.Errorf("%w: %d updates", ErrBadReply, len(*env.Result))
	}
	return *env.Result, nil
}
