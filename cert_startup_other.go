//go:build !windows

package main

func startupTLSFlow(cfg *Config, srv *Server, initialErr error, needIssue bool, reload func() error, prepare func() (bool, error), issue func() error) error {
	if initialErr != nil {
		return initialErr
	}
	if needIssue {
		return issue()
	}
	return nil
}
