package wire

// The open list keeps the notifier's reminders true to the agent's case
// book. The notifier remembers, in its own state directory, the cases whose
// last notice asked for an operator, and reminds of them until a tap. The
// book can change under that memory: a reset or a restore of the agent's
// directory, a host renamed, a case closed by a notice the notifier never
// saw (folded into a backlog summary). The agent therefore sends, when a
// notifier says hello and with every heartbeat, the ids of the cases that
// may still wait for an operator; the notifier stops reminding of any other
// case. It is not queued and not acknowledged.
const (
	TypeOpen = "open"

	// MaxOpen bounds the ids of one open list. With more cases than that
	// the agent sends no list and the notifier keeps what it has.
	MaxOpen = 16384
)

// Open is the list of the cases of host that are not resolved or still
// offer a button.
type Open struct {
	Type  string   `json:"type"`
	V     int      `json:"v"`
	Host  string   `json:"host"`
	Cases []uint64 `json:"cases"`
}

func (o Open) check() error {
	if o.Type != TypeOpen || o.V != Version {
		return drop("not a version %d open list", Version)
	}
	if o.Host == "" || !plain(o.Host, maxField) {
		return drop("open list without a host")
	}
	if o.Cases == nil || len(o.Cases) > MaxOpen {
		return drop("open list without cases or with too many")
	}
	for _, id := range o.Cases {
		if id == 0 {
			return drop("open list with case id 0")
		}
	}
	return nil
}

// EncodeOpen returns the line for an open list.
func EncodeOpen(o Open) ([]byte, error) {
	o.Type, o.V = TypeOpen, Version
	if o.Cases == nil {
		o.Cases = []uint64{}
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	return encodeMax(o, MaxBig)
}
