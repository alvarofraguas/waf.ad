package pack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
)

// maxPending bounds the new keys kept waiting for an operator. The center is
// not trusted, and it could otherwise present new keys without end.
const maxPending = 8

// MaxRuleThreshold is the largest number of rule signatures a keyring can
// require. A pack carries the signing key and up to MaxRuleThreshold-1
// co-signatures, each over both of its parts.
const MaxRuleThreshold = 4

var (
	ErrNoSuchKey    = errors.New("pack: no such key")
	ErrBadKey       = errors.New("pack: not an ed25519 public key")
	ErrBadThreshold = errors.New("pack: rule threshold cannot be set")
)

// KeyID is the hex SHA-256 of a public key. It is what an operator sees on
// the accept and retire buttons.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

type keyStatus int

const (
	keyUnknown keyStatus = iota
	keyAccepted
	keyRetired
)

// Keyring holds public keys only: the keys an operator accepted, the ids of
// keys an operator retired, and new keys waiting for an operator. It also
// holds the rule threshold: how many different accepted keys must have signed
// both parts of a pack. The threshold is 1 unless an operator raised it.
type Keyring struct {
	mu        sync.Mutex
	accepted  map[string]ed25519.PublicKey
	retired   map[string]bool
	pending   map[string]ed25519.PublicKey
	threshold int
}

// NewKeyring returns a keyring that accepts the installer's public keys.
func NewKeyring(installer ...ed25519.PublicKey) (*Keyring, error) {
	k := &Keyring{
		accepted: map[string]ed25519.PublicKey{},
		retired:  map[string]bool{},
		pending:  map[string]ed25519.PublicKey{},

		threshold: 1,
	}
	for _, pub := range installer {
		if len(pub) != ed25519.PublicKeySize {
			return nil, ErrBadKey
		}
		k.accepted[KeyID(pub)] = append(ed25519.PublicKey(nil), pub...)
	}
	return k, nil
}

func (k *Keyring) status(pub ed25519.PublicKey) keyStatus {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := KeyID(pub)
	if k.retired[id] {
		return keyRetired
	}
	if _, ok := k.accepted[id]; ok {
		return keyAccepted
	}
	return keyUnknown
}

// RuleThreshold returns how many different accepted keys must have signed a
// pack's two parts.
func (k *Keyring) RuleThreshold() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.threshold
}

// SetRuleThreshold sets how many different accepted keys must sign a rule
// part. It refuses a number above the count of accepted keys, because no pack
// could then take force. Retiring a key is never refused for that reason: a
// key that must go, goes, and the pack in force keeps enforcing until enough
// keys are accepted again.
func (k *Keyring) SetRuleThreshold(n int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if n < 1 || n > MaxRuleThreshold {
		return fmt.Errorf("%w: %d is outside 1..%d", ErrBadThreshold, n, MaxRuleThreshold)
	}
	if n > len(k.accepted) {
		return fmt.Errorf("%w: %d signatures required but only %d key(s) accepted", ErrBadThreshold, n, len(k.accepted))
	}
	k.threshold = n
	return nil
}

// requireSignatures sets the threshold to the number a host's own
// configuration names. Unlike SetRuleThreshold it takes a number above the
// count of accepted keys: the host then refuses every new pack until enough
// keys are accepted, and the pack in force keeps enforcing. It reports how
// many keys are accepted.
func (k *Keyring) requireSignatures(n int) (accepted int, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if n < 1 || n > MaxRuleThreshold {
		return len(k.accepted), fmt.Errorf("%w: %d is outside 1..%d", ErrBadThreshold, n, MaxRuleThreshold)
	}
	k.threshold = n
	return len(k.accepted), nil
}

// notePending records a new key that produced a valid signature. It reports
// whether the key is now waiting for an operator.
func (k *Keyring) notePending(pub ed25519.PublicKey) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := KeyID(pub)
	if _, ok := k.pending[id]; ok {
		return true
	}
	if len(k.pending) >= maxPending {
		return false
	}
	k.pending[id] = append(ed25519.PublicKey(nil), pub...)
	return true
}

// Accept moves a waiting key to the accepted set. It is called only for an
// authenticated operator button.
func (k *Keyring) Accept(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	pub, ok := k.pending[id]
	if !ok {
		return fmt.Errorf("%w: %s is not waiting", ErrNoSuchKey, id)
	}
	delete(k.pending, id)
	k.accepted[id] = pub
	return nil
}

// Retire stops a key from verifying new packs, for good. It is called only
// for an authenticated operator button. A waiting key can be retired too.
func (k *Keyring) Retire(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, accepted := k.accepted[id]
	_, pending := k.pending[id]
	if !accepted && !pending {
		return fmt.Errorf("%w: %s", ErrNoSuchKey, id)
	}
	delete(k.accepted, id)
	delete(k.pending, id)
	k.retired[id] = true
	return nil
}

func sortedIDs[V any](m map[string]V) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Accepted returns the ids of the accepted keys.
func (k *Keyring) Accepted() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return sortedIDs(k.accepted)
}

// Pending returns the ids of the keys waiting for an operator.
func (k *Keyring) Pending() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return sortedIDs(k.pending)
}

// Retired returns the ids of the retired keys.
func (k *Keyring) Retired() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return sortedIDs(k.retired)
}

// keyState is the keyring as saved in the agent's state file.
type keyState struct {
	Accepted [][]byte `json:"accepted"`
	Pending  [][]byte `json:"pending"`
	Retired  []string `json:"retired"`
	// RuleThreshold is absent for the default of 1, so a state file that
	// never used two signatures reads back in an older agent.
	RuleThreshold int `json:"rule_threshold,omitempty"`
}

func (k *Keyring) save() keyState {
	k.mu.Lock()
	defer k.mu.Unlock()
	var s keyState
	for _, id := range sortedIDs(k.accepted) {
		s.Accepted = append(s.Accepted, k.accepted[id])
	}
	for _, id := range sortedIDs(k.pending) {
		s.Pending = append(s.Pending, k.pending[id])
	}
	s.Retired = sortedIDs(k.retired)
	if k.threshold > 1 {
		s.RuleThreshold = k.threshold
	}
	return s
}

func loadKeyring(s keyState) (*Keyring, error) {
	k, _ := NewKeyring()
	// The saved threshold is not compared with the accepted keys here: a
	// retirement may have left fewer, and that state must load.
	if s.RuleThreshold < 0 || s.RuleThreshold > MaxRuleThreshold {
		return nil, fmt.Errorf("%w: saved value %d", ErrBadThreshold, s.RuleThreshold)
	}
	if s.RuleThreshold > 1 {
		k.threshold = s.RuleThreshold
	}
	for _, id := range s.Retired {
		if !hashRE.MatchString(id) {
			return nil, ErrBadKey
		}
		k.retired[id] = true
	}
	for _, set := range []struct {
		in  [][]byte
		out map[string]ed25519.PublicKey
	}{{s.Accepted, k.accepted}, {s.Pending, k.pending}} {
		for _, pub := range set.in {
			if len(pub) != ed25519.PublicKeySize {
				return nil, ErrBadKey
			}
			if id := KeyID(pub); !k.retired[id] {
				set.out[id] = ed25519.PublicKey(pub)
			}
		}
	}
	return k, nil
}

const (
	ReleaseFormat = "wea-release/1"
	KindBinary    = "binary"
	KindManifest  = "manifest"
)

var ErrNoAcceptedKey = errors.New("pack: no accepted key verified the signature")

func ReleaseMessage(hash, version, arch string) []byte {
	body, _ := json.Marshal(struct {
		SHA256  string `json:"sha256"`
		Version string `json:"version"`
		Arch    string `json:"arch"`
	}{hash, version, arch})
	m := make([]byte, 0, len(ReleaseFormat)+len(KindBinary)+2+len(body))
	m = append(m, ReleaseFormat...)
	m = append(m, ' ')
	m = append(m, KindBinary...)
	m = append(m, '\n')
	return append(m, body...)
}

func (k *Keyring) VerifyReleaseSig(hash, version, arch string, sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("pack: release signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	msg := ReleaseMessage(hash, version, arch)
	k.mu.Lock()
	defer k.mu.Unlock()
	for id, pub := range k.accepted {
		if ed25519.Verify(pub, msg, sig) {
			return id, nil
		}
	}
	return "", ErrNoAcceptedKey
}

func ManifestMessage(manifest []byte) []byte {
	m := make([]byte, 0, len(ReleaseFormat)+len(KindManifest)+2+len(manifest))
	m = append(m, ReleaseFormat...)
	m = append(m, ' ')
	m = append(m, KindManifest...)
	m = append(m, '\n')
	return append(m, manifest...)
}

func (k *Keyring) VerifyManifestSig(manifest, sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("pack: manifest signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	msg := ManifestMessage(manifest)
	k.mu.Lock()
	defer k.mu.Unlock()
	for id, pub := range k.accepted {
		if ed25519.Verify(pub, msg, sig) {
			return id, nil
		}
	}
	return "", ErrNoAcceptedKey
}

func LoadKeyringFromState(path string) (*Keyring, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st struct {
		Keys keyState `json:"keys"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("pack: state file %s: %v", path, err)
	}
	return loadKeyring(st.Keys)
}
