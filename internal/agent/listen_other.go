//go:build !unix && !windows

package agent

import "errors"

func listenNotifier(dir string, cfg *Config) (notifierListener, error) {
	return nil, errors.New("the notifier socket needs Linux or Windows")
}
