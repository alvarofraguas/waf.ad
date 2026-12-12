//go:build !unix && !windows

package main

import "errors"

func listenOperator(string) (operatorListener, error) {
	return nil, errors.New("the operator entry needs Linux or Windows")
}
