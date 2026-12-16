package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"web-edge-agent/internal/pack"
)

// BackupFiles lists every file in the agent directory that backup copies.
// The order is stable and matches what restore expects.
var BackupFiles = []string{
	FilePublicKey, // signing.pub
	FilePackState, // pack.state (keyring + pack in force)
	FilePack,      // host.pack
	FileCases,     // cases.json
	FileHost,      // host.json
	FileBaseline,  // baseline.json
	FileIntegrity, // integrity.json
	FileOutbox,    // outbox.json
	FileSettings,  // settings.json (host settings)
}

// Backup copies the agent's state files from dir to dst. Files that do not
// exist in dir are skipped — a fresh install may not have all of them. The
// directory dst is created if it does not exist. Each file is written to a
// temporary name and renamed, so an interrupted backup leaves at most one
// file missing rather than a truncated one.
func Backup(dir, dst string, now time.Time, w io.Writer) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer unlock()

	copied := 0
	for _, name := range BackupFiles {
		src := filepath.Join(dir, name)
		data, err := os.ReadFile(src)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		tmp := filepath.Join(dst, name+".tmp")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
		if err := os.Rename(tmp, filepath.Join(dst, name)); err != nil {
			return err
		}
		copied++
	}
	if copied == 0 {
		return errors.New("no state files found in " + dir)
	}
	fmt.Fprintf(w, "backed up %d files from %s to %s\n", copied, dir, dst)
	return nil
}

// Restore copies state files from src back into the agent directory dir.
// dir must already exist (it is the installed agent's directory). Every file
// present in src and listed in BackupFiles is copied; others are skipped.
// The agent must not be running during a restore.
//
// The pack state is not copied over the one dir holds: the two are merged
// (pack.MergeState), so a restore never brings back a signing key the
// operator retired since the backup, never puts an older pack in force than
// the one in force, and never lowers the number of signatures a new pack
// needs. When the host's own pack stays in force, its host.pack stays too.
func Restore(src, dir string, w io.Writer) error {
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("agent directory %s: %w", dir, err)
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer unlock()

	merged, keepPack, err := mergePackState(src, dir, w)
	if err != nil {
		return err
	}
	restored := 0
	for _, name := range BackupFiles {
		path := filepath.Join(src, name)
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading backup %s: %w", name, err)
		}
		switch {
		case name == FilePackState && merged != nil:
			data = merged
		case name == FilePack && keepPack:
			continue
		}
		tmp := filepath.Join(dir, name+".tmp")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return err
		}
		restored++
	}
	if restored == 0 {
		return errors.New("no backup files found in " + src)
	}
	fmt.Fprintf(w, "restored %d files from %s to %s\n", restored, src, dir)
	return nil
}

// mergePackState merges the backup's pack state into the one dir holds. It
// returns nil when there is nothing to merge: the backup holds no pack state,
// or dir holds none and the backup's is taken as it is. keepPack is true
// when the pack in force in dir stays in force.
func mergePackState(src, dir string, w io.Writer) (merged []byte, keepPack bool, err error) {
	backup, err := os.ReadFile(filepath.Join(src, FilePackState))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading backup %s: %w", FilePackState, err)
	}
	current, err := os.ReadFile(filepath.Join(dir, FilePackState))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	host := ""
	for _, d := range []string{dir, src} {
		var rec HostRecord
		if _, err := readJSON(filepath.Join(d, FileHost), &rec); err == nil && rec.Host != "" {
			host = rec.Host
			break
		}
	}
	if host == "" {
		return nil, false, fmt.Errorf("neither %s nor the backup names the host in %s; the pack states cannot be merged", dir, FileHost)
	}
	merged, keepPack, seq, err := pack.MergeState(current, backup, host)
	if err != nil {
		return nil, false, fmt.Errorf("%w. The pack state in %s was not replaced; to restore the backup's as it is, move %s aside first", err, dir, FilePackState)
	}
	if keepPack {
		fmt.Fprintf(w, "pack %d in force in %s stays in force; retired keys stay retired\n", seq, dir)
	} else if seq > 0 {
		fmt.Fprintf(w, "pack %d from the backup is in force; retired keys stay retired\n", seq)
	}
	return merged, keepPack, nil
}
