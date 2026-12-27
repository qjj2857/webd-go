//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"sync"
	"syscall"
	u16 "unicode/utf16"
	"unsafe"
)

var (
	watchKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procCreateEventW    = watchKernel32.NewProc("CreateEventW")
	procOverlappedRes   = watchKernel32.NewProc("GetOverlappedResult")
	errWatchCreateEvent = errors.New("watcher: CreateEventW failed")
)

const (
	notifyMask = 0x00000001 | // FILE_NOTIFY_CHANGE_FILE_NAME
		0x00000002 | // FILE_NOTIFY_CHANGE_DIR_NAME
		0x00000004 | // FILE_NOTIFY_CHANGE_ATTRIBUTES
		0x00000008 | // FILE_NOTIFY_CHANGE_SIZE
		0x00000010 | // FILE_NOTIFY_CHANGE_LAST_WRITE
		0x00000040 // FILE_NOTIFY_CHANGE_CREATION

	errorNotifyEnumDir = syscall.Errno(1022)
	statusPending      = 0x103 // NTSTATUS STATUS_PENDING, seen in Overlapped.Internal
)

// startDirWatcher watches root recursively with ReadDirectoryChangesW. Paths
// are reported relative to root with forward slashes. onOverflow is invoked if
// the notification buffer overflowed or the watcher stopped unexpectedly, so
// the caller can fall back to a full directory-mtime validation.
func startDirWatcher(root string, onPaths func([]string), onOverflow func()) (func(), <-chan struct{}, error) {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return nil, nil, err
	}
	h, err := syscall.CreateFile(p,
		syscall.FILE_LIST_DIRECTORY,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return nil, nil, err
	}
	evRaw, _, evErr := procCreateEventW.Call(0, 0, 0, 0)
	if evRaw == 0 {
		syscall.CloseHandle(h)
		if evErr == nil || evErr == syscall.Errno(0) {
			evErr = errWatchCreateEvent
		}
		return nil, nil, evErr
	}
	ev := syscall.Handle(evRaw)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	deadCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopCh)
		})
		<-doneCh
	}
	go func() {
		defer close(deadCh)
		defer close(doneCh)
		defer syscall.CloseHandle(ev)
		defer syscall.CloseHandle(h)
		buf := make([]byte, 64*1024)
		ov := new(syscall.Overlapped)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			*ov = syscall.Overlapped{HEvent: ev}
			var retLen uint32
			err := syscall.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), true, notifyMask, &retLen, ov, 0)
			// On Windows ReadDirectoryChangesW may report success while the
			// overlapped operation is still pending (ov.Internal == STATUS_PENDING).
			pending := errors.Is(err, syscall.ERROR_IO_PENDING) || (err == nil && ov.Internal == statusPending)
			if err != nil && !pending {
				if !errors.Is(err, errorNotifyEnumDir) {
					dlog("search watcher: ReadDirectoryChangesW: %v", err)
				}
				select {
				case <-stopCh:
				default:
					onOverflow()
				}
				return
			}
			if pending {
				// Wait for completion, checking for shutdown regularly so a
				// pending read cannot block exit.
				for {
					e, werr := syscall.WaitForSingleObject(ev, 100)
					if werr != nil {
						select {
						case <-stopCh:
						default:
							dlog("search watcher: wait: %v", werr)
							onOverflow()
						}
						return
					}
					if e == syscall.WAIT_TIMEOUT {
						select {
						case <-stopCh:
							_ = syscall.CancelIoEx(h, ov)
							_, _ = syscall.WaitForSingleObject(ev, 1000)
							return
						default:
							continue
						}
					}
					if e != syscall.WAIT_OBJECT_0 {
						select {
						case <-stopCh:
						default:
							onOverflow()
						}
						return
					}
					break
				}
			}
			var n uint32
			if pending {
				r, _, gerr := procOverlappedRes.Call(
					uintptr(h), uintptr(unsafe.Pointer(ov)),
					uintptr(unsafe.Pointer(&n)), 1)
				if r == 0 {
					select {
					case <-stopCh:
						return
					default:
					}
					if errors.Is(gerr, errorNotifyEnumDir) {
						// Buffer overflowed: ask for a full validation and keep watching.
						onOverflow()
						continue
					}
					if !errors.Is(gerr, syscall.Errno(0)) {
						dlog("search watcher: GetOverlappedResult: %v", gerr)
					}
					onOverflow()
					return
				}
			} else {
				n = retLen
				// An auto-reset event may have been signaled by the synchronous
				// completion; consume it so the next wait cannot see a stale signal.
				_, _ = syscall.WaitForSingleObject(ev, 0)
			}
			runtime.KeepAlive(ov)
			if n == 0 {
				// The notification buffer overflowed.
				onOverflow()
				continue
			}
			paths := parseNotifyBuffer(buf[:n])
			if len(paths) > 0 {
				onPaths(paths)
			}
		}
	}()
	return stop, deadCh, nil
}

// parseNotifyBuffer decodes FILE_NOTIFY_INFORMATION records into slash-
// separated relative paths.
func parseNotifyBuffer(buf []byte) []string {
	var out []string
	off := 0
	for off+12 <= len(buf) {
		next := int(binary.LittleEndian.Uint32(buf[off:]))
		nameLen := int(binary.LittleEndian.Uint32(buf[off+8:]))
		start := off + 12
		if nameLen < 0 || nameLen%2 != 0 || start+nameLen > len(buf) {
			break
		}
		u := make([]uint16, nameLen/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(buf[start+i*2:])
		}
		name := strings.ReplaceAll(string(u16.Decode(u)), "\\", "/")
		if name != "" {
			out = append(out, name)
		}
		if next == 0 {
			break
		}
		nextOff := off + next
		if nextOff <= off || nextOff > len(buf) {
			break
		}
		off = nextOff
	}
	return out
}
