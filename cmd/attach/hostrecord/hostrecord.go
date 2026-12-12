// Package hostrecord reads what "attach" recorded and what the host has
// now, for the two callers that must read them the same way: the attach
// command itself and the agent's scheduled drift check (SPEC.md sections 6.2
// to 6.4 and 12).
//
// Linux: the record is the text of the agent's nftables table as the host
// printed it right after "attach attach -record FILE" loaded it. The check
// asks the host for the same listing again, so the two texts come from the
// same nft and differ only when the table changed.
//
// Windows: the record is the JSON file of "attach record", and the move
// file beside it says which loopback port each public port moved to while
// the host is attached.
//
// Everything here only reads. Programs are named with separate arguments.
package hostrecord

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"web-edge-agent/internal/attach"
)

// maxRecord bounds a record file.
const maxRecord = 1 << 20

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecord {
		return nil, errors.New(path + " is too large to be a record")
	}
	return data, nil
}

// RuleCommand prints the agent's table. It changes nothing.
func RuleCommand() []string {
	return []string{"nft", "list", "table", "inet", attach.Table}
}

// TablesCommand prints the names of the tables on the host.
func TablesCommand() []string { return []string{"nft", "list", "tables"} }

// TableListed reports whether the output of TablesCommand names the agent's
// table.
func TableListed(tables string) bool {
	for _, line := range strings.Split(tables, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "table" && f[1] == "inet" && f[2] == attach.Table {
			return true
		}
	}
	return false
}

// LoadRule reads the rule text "attach attach -record FILE" wrote on Linux.
// The error is fs.ErrNotExist when the host was not attached with a record.
func LoadRule(path string) (string, error) {
	data, err := readBounded(path)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(data)) == "" {
		return "", errors.New(path + " is empty; it is not a recorded rule")
	}
	return string(data), nil
}

// WriteRule replaces the rule record: the text is written beside the file,
// synced, and renamed over it. Mode 0600.
func WriteRule(path, text string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rule*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(text); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o600)
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Expected is the configuration a Windows host should have now: the moved
// one while the move file exists (the host is attached), the recorded one
// otherwise.
func Expected(recordPath string) (attach.WindowsRecord, error) {
	rec, err := Load(recordPath)
	if err != nil {
		return rec, err
	}
	ports, err := LoadMove(recordPath)
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return attach.WindowsRecord{}, err
	}
	return attach.WindowsMove{Record: rec, Ports: ports}.Moved()
}
