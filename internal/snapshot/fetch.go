package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

// Default feed addresses. They are public advisory feeds; nothing here
// contacts a defended site.
const (
	KEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DebianURL = "https://security-tracker.debian.org/tracker/data/json"
	USNURL    = "https://usn.ubuntu.com/usn-db/database.json"
)

// MaxFeedBytes bounds one downloaded feed.
const MaxFeedBytes = 512 << 20

// Fetch downloads one feed over HTTPS and saves it at dest, replacing an
// earlier copy only after the whole body arrived.
func Fetch(ctx context.Context, client *http.Client, rawURL, dest string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("feed address %q is not an https URL", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "packsnap")
	// Every feed is JSON; the MSRC address answers XML unless asked.
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %s", rawURL, resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".packsnap-feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, MaxFeedBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %v", rawURL, err)
	}
	if n == 0 || n > MaxFeedBytes {
		return errors.New(rawURL + ": the feed is empty or larger than the limit")
	}
	return os.Rename(tmp.Name(), dest)
}
