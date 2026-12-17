package seal

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

// KeyFileName is the name of the file that holds the public key messages
// are sealed to. It comes with the release and the installer puts it in the
// agent's directory, as it does rules.pub. A host without it sends nothing.
const KeyFileName = "telemetry.pub"

// keyFileWord is the first word of a key file. It names the format, so a
// file of another kind, or of a later format, is not read as this one.
const keyFileWord = "waf.ad-telemetry-key-v1"

// maxKeyFile is more than any key file is; a larger file is not read.
const maxKeyFile = 4096

// Key is a public key and its number. The number goes in each envelope so
// that the reader knows which private key opens it; a new key has a new
// number.
type Key struct {
	Number uint16
	Public hpke.PublicKey
}

// FormatKeyFile returns the bytes of a key file. The file is one line of
// text, three words with one space between them and a line feed at the end:
//
//	waf.ad-telemetry-key-v1 NUMBER KEY
//
// NUMBER is the key number in decimal, 0 to 65535, with no sign and no zero
// in front. KEY is the 1216 bytes of the public key (the ML-KEM-768
// encapsulation key, then the X25519 public key) in standard base64 with
// padding. The file holds nothing secret.
func FormatKeyFile(k Key) ([]byte, error) {
	if k.Public == nil || k.Public.KEM().ID() != KEM().ID() {
		return nil, errors.New("telemetry seal: the key is not an ML-KEM-768 with X25519 key")
	}
	raw := k.Public.Bytes()
	if len(raw) != PublicKeySize {
		return nil, fmt.Errorf("telemetry seal: a public key of %d bytes", len(raw))
	}
	return []byte(keyFileWord + " " + strconv.Itoa(int(k.Number)) + " " + base64.StdEncoding.EncodeToString(raw) + "\n"), nil
}

// ParseKeyFile reads the bytes of a key file (see FormatKeyFile). It takes
// the line with or without its line feed, and a carriage return before the
// line feed, and nothing else: any other byte before, between or after the
// three words is an error.
func ParseKeyFile(data []byte) (Key, error) {
	bad := func(what string) (Key, error) {
		return Key{}, errors.New("telemetry seal: key file: " + what)
	}
	if len(data) > maxKeyFile {
		return bad("too large")
	}
	data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	words := bytes.Split(data, []byte(" "))
	if len(words) != 3 || string(words[0]) != keyFileWord {
		return bad("not a telemetry key file of this format")
	}
	num := string(words[1])
	if num == "" || len(num) > 5 || len(num) > 1 && num[0] == '0' {
		return bad("the key number is not 0 to 65535")
	}
	for _, c := range []byte(num) {
		if c < '0' || c > '9' {
			return bad("the key number is not 0 to 65535")
		}
	}
	n, err := strconv.ParseUint(num, 10, 16)
	if err != nil {
		return bad("the key number is not 0 to 65535")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(words[2]))
	if err != nil || len(raw) != PublicKeySize {
		return bad("the key is not 1216 bytes in base64")
	}
	pub, err := KEM().NewPublicKey(raw)
	if err != nil {
		return bad("the key is not a public key")
	}
	return Key{Number: uint16(n), Public: pub}, nil
}

// ReadKeyFile reads the key file at path. A file that is not there gives an
// error that errors.Is reports as os.ErrNotExist: the caller then sends
// nothing.
func ReadKeyFile(path string) (Key, error) {
	f, err := os.Open(path)
	if err != nil {
		return Key{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return Key{}, err
	}
	return ParseKeyFile(data)
}

// WriteKeyFile writes the key file at path, readable by every account: it
// holds nothing secret.
func WriteKeyFile(path string, k Key) error {
	data, err := FormatKeyFile(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
