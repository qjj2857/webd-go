//go:build !windows

package main

import "errors"

type serviceCommand struct{ action, config string }

func parseServiceArgs(args []string) (serviceCommand, bool, error) {
	return serviceCommand{}, false, nil
}
func runServiceCommand(serviceCommand) error {
	return errors.New("Windows services are available only on Windows")
}
func runServiceEntrypoint([]string) error {
	return errors.New("Windows services are available only on Windows")
}
