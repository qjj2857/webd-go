//go:build !windows

package main

import "errors"

// startDirWatcher is only implemented for Windows (ReadDirectoryChangesW).
// Other platforms fall back to periodic directory-mtime validation inside the
// search index loop.
func startDirWatcher(root string, onPaths func([]string), onOverflow func()) (func(), <-chan struct{}, error) {
	return nil, nil, errors.New("filesystem watcher not supported on this platform")
}
