package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The search index keeps the filename tree in memory and persists a snapshot
// to the user cache directory. On startup a snapshot is loaded and only
// directories whose mtime changed are scanned again. While running, changes
// are applied from the platform watcher (ReadDirectoryChangesW on Windows) or
// by periodic directory-mtime validation. Search itself only matches file
// names (case-insensitive, space-separated terms are ANDed).
const (
	searchSnapshotVersion = 1
	searchDefaultLimit    = 50
	searchMaxLimit        = 200
	searchMaxOffset       = 100000
	searchMaxQueryLen     = 512
	searchPollInterval    = 2 * time.Minute
	searchSafetyInterval  = 10 * time.Minute
	searchSaveInterval    = 15 * time.Second
	searchEventBuffer     = 8192
	searchCompactMinDead  = 20000
)

const (
	nodeDir uint8 = 1 << iota
	nodeDead
)

type idxNode struct {
	name        string
	lname       string // lowercase name for case-insensitive matching
	parent      int32
	firstChild  int32 // -1 when none
	nextSibling int32 // -1 when none
	size        int64
	mtime       int64
	flags       uint8
}

func (n *idxNode) isDir() bool  { return n.flags&nodeDir != 0 }
func (n *idxNode) isDead() bool { return n.flags&nodeDead != 0 }

type searchStatus struct {
	Indexing bool   `json:"indexing"`
	Ready    bool   `json:"ready"`
	Phase    string `json:"phase"` // off | scanning | validating | ready
	Indexed  int    `json:"indexed"`
	Updated  int64  `json:"updated"`
	Source   string `json:"source,omitempty"` // scan | snapshot
}

type searchResult struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Dir      bool   `json:"dir"`
	Size     int64  `json:"size"`
	MTime    int64  `json:"mtime"`
	Editable bool   `json:"editable"`
}

type searchQuery struct {
	terms    []string
	scopeRel string
	sortKey  string
	desc     bool
	offset   int
	limit    int
}

// searchScope describes one physical directory tree that a search request may
// see. In shared mode shareID/shareRoot map physical index nodes back to their
// virtual /shareID/... paths and perms carries the permissions for that share.
type searchScope struct {
	rel       string
	shareID   string
	shareRoot string
	perms     Perm
}

type scanJob struct {
	rel string
	id  int32
}

type diskEntry struct {
	name  string
	lname string
	dir   bool
	size  int64
	mtime int64
}

type searchIndex struct {
	srv       *Server
	root      string
	cacheFile string

	writeMu   sync.Mutex // serializes filesystem scans / mutations
	mu        sync.RWMutex
	nodes     []idxNode
	dirs      map[string]int32 // directory rel path -> node id (lowercased on Windows)
	dirMtimes map[string]int64
	count     int
	dead      int

	indexing bool
	ready    bool
	phase    string
	updated  int64
	source   string

	dirty bool
	gen   uint64

	started   atomic.Bool
	stopped   atomic.Bool
	overflow  atomic.Bool
	startOnce sync.Once
	stopOnce  sync.Once
	events    chan string
	resyncCh  chan struct{}
	stopCh    chan struct{}
	doneCh    chan struct{}

	// testOnScanDir, when set before start, is called after each directory of
	// the initial full scan is applied. Tests use it to pause the scan and
	// observe the partial "scanning" state.
	testOnScanDir func(rel string)
}

func newSearchIndex(s *Server) *searchIndex {
	root := filepath.Clean(s.root)
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	idx := &searchIndex{
		srv:       s,
		root:      root,
		cacheFile: searchCacheFileFor(root),
		nodes: []idxNode{{
			name: "", lname: "", parent: -1, firstChild: -1, nextSibling: -1, flags: nodeDir,
		}},
		dirs:      map[string]int32{"": 0},
		dirMtimes: map[string]int64{},
		phase:     "off",
		events:    make(chan string, searchEventBuffer),
		resyncCh:  make(chan struct{}, 1),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	return idx
}

func defaultSearchCacheDir() string {
	if d := strings.TrimSpace(os.Getenv("WEBD_SEARCH_CACHE")); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "webd-go")
	}
	return filepath.Join(os.TempDir(), "webd-go")
}

func searchCacheFileFor(root string) string {
	key := root
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(defaultSearchCacheDir(), "search-"+hex.EncodeToString(sum[:8])+".gob")
}

func (idx *searchIndex) start() {
	idx.startOnce.Do(func() {
		if idx.stopped.Load() {
			return
		}
		idx.started.Store(true)
		go idx.run()
	})
}

func (idx *searchIndex) stop() {
	idx.stopOnce.Do(func() {
		idx.stopped.Store(true)
		close(idx.stopCh)
		if idx.started.Load() {
			<-idx.doneCh
		}
	})
}

func (idx *searchIndex) notifyChanged(rel string) {
	if idx == nil || !idx.started.Load() || idx.stopped.Load() {
		return
	}
	idx.enqueue(rel)
}

func (idx *searchIndex) enqueue(rel string) {
	select {
	case idx.events <- rel:
	default:
		idx.overflow.Store(true)
		select {
		case idx.resyncCh <- struct{}{}:
		default:
		}
	}
}

func (idx *searchIndex) onWatchPaths(paths []string) {
	for _, p := range paths {
		idx.enqueue(p)
	}
}

func (idx *searchIndex) onWatchOverflow() {
	idx.overflow.Store(true)
	select {
	case idx.resyncCh <- struct{}{}:
	default:
	}
}

func (idx *searchIndex) run() {
	defer close(idx.doneCh)
	stopWatch, watcherDead, werr := startDirWatcher(idx.root, idx.onWatchPaths, idx.onWatchOverflow)
	watcherActive := false
	if werr != nil {
		dlog("search: directory watcher unavailable for %s: %v (using periodic validation)", idx.root, werr)
	} else {
		watcherActive = true
		defer stopWatch()
		dlog("search: watching %s", idx.root)
	}

	idx.initialLoad()

	pollIv := searchPollInterval
	if watcherActive {
		pollIv = searchSafetyInterval
	}
	poll := time.NewTicker(pollIv)
	defer poll.Stop()
	save := time.NewTicker(searchSaveInterval)
	defer save.Stop()

	for {
		select {
		case <-idx.stopCh:
			idx.saveIfDirty()
			return
		case rel := <-idx.events:
			paths := []string{rel}
			for len(paths) < 4096 {
				select {
				case p := <-idx.events:
					paths = append(paths, p)
				default:
					goto drained
				}
			}
		drained:
			idx.applyPaths(paths)
		case <-idx.resyncCh:
			idx.overflow.Store(false)
			idx.validate(true)
		case <-watcherDead:
			// The watcher exited unexpectedly (handle error, volume removed,
			// ...): fall back to faster periodic directory validation.
			watcherActive = false
			watcherDead = nil // keep this case disabled
			poll.Reset(searchPollInterval)
			dlog("search: directory watcher stopped; switching to periodic validation")
			idx.validate(true)
		case <-poll.C:
			idx.validate(false)
		case <-save.C:
			idx.saveIfDirty()
		}
	}
}

func (idx *searchIndex) fullFromRel(rel string) string {
	if rel == "" {
		return idx.root
	}
	return filepath.Join(idx.root, filepath.FromSlash(rel))
}

// dirKey normalizes directory paths used as map keys. Windows paths are
// case-insensitive, so the map key is lowercased there; node names keep the
// on-disk casing for display.
func (idx *searchIndex) dirKey(rel string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(rel)
	}
	return rel
}

func (idx *searchIndex) childKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

func lowerName(name string) string {
	ln := strings.ToLower(name)
	if ln == name {
		return name // share the original string when already lowercase
	}
	return ln
}

func joinRel(parentRel, name string) string {
	if parentRel == "" {
		return name
	}
	return parentRel + "/" + name
}

func cleanRel(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ""
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return ""
	}
	return c
}

func (idx *searchIndex) setStatusLocked(indexing, ready bool, phase string) {
	idx.indexing = indexing
	idx.ready = ready
	idx.phase = phase
}

func (idx *searchIndex) statusLocked() searchStatus {
	return searchStatus{
		Indexing: idx.indexing,
		Ready:    idx.ready,
		Phase:    idx.phase,
		Indexed:  idx.count,
		Updated:  idx.updated,
		Source:   idx.source,
	}
}

func (idx *searchIndex) markDirtyLocked() {
	idx.dirty = true
	idx.gen++
	idx.updated = time.Now().Unix()
}

func (idx *searchIndex) relOfNodeLocked(id int32) string {
	var parts []string
	for n := id; n > 0; n = idx.nodes[n].parent {
		if int(n) >= len(idx.nodes) || n < 0 {
			break
		}
		parts = append(parts, idx.nodes[n].name)
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}

func (idx *searchIndex) addNodeLocked(parentID int32, parentRel string, de diskEntry) int32 {
	id := int32(len(idx.nodes))
	parentChild := idx.nodes[parentID].firstChild
	flags := uint8(0)
	size := de.size
	if de.dir {
		flags |= nodeDir
		size = 0
	}
	idx.nodes = append(idx.nodes, idxNode{
		name:        de.name,
		lname:       de.lname,
		parent:      parentID,
		firstChild:  -1,
		nextSibling: parentChild,
		size:        size,
		mtime:       de.mtime,
		flags:       flags,
	})
	idx.nodes[parentID].firstChild = id
	idx.count++
	if de.dir {
		key := idx.dirKey(joinRel(parentRel, de.name))
		idx.dirs[key] = id
		idx.dirMtimes[key] = 0
	}
	return id
}

func (idx *searchIndex) killNodeLocked(id int32, rel string) {
	if id <= 0 || int(id) >= len(idx.nodes) {
		return
	}
	if idx.nodes[id].isDead() {
		return
	}
	idx.nodes[id].flags |= nodeDead
	idx.count--
	idx.dead++
	if idx.nodes[id].isDir() {
		key := idx.dirKey(rel)
		delete(idx.dirs, key)
		delete(idx.dirMtimes, key)
	}
	for c := idx.nodes[id].firstChild; c >= 0; c = idx.nodes[c].nextSibling {
		if c < 0 || int(c) >= len(idx.nodes) || idx.nodes[c].isDead() {
			continue
		}
		idx.killNodeLocked(c, joinRel(rel, idx.nodes[c].name))
	}
}

func (idx *searchIndex) removeSubtreeLocked(id int32) {
	if id <= 0 || int(id) >= len(idx.nodes) {
		return
	}
	if idx.nodes[id].isDead() {
		return
	}
	idx.killNodeLocked(id, idx.relOfNodeLocked(id))
}

// maybeCompactLocked rebuilds the node slice once tombstones dominate.
// The caller must hold writeMu (so ids stored in a scan worklist are not
// invalidated while a scan is in progress).
func (idx *searchIndex) maybeCompactLocked() {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.dead < searchCompactMinDead || idx.dead*4 <= len(idx.nodes) {
		return
	}
	idx.compactLocked()
}

func (idx *searchIndex) compactLocked() {
	nodes := make([]idxNode, 1, len(idx.nodes)-idx.dead)
	root := idx.nodes[0]
	root.parent = -1
	root.firstChild = -1
	root.nextSibling = -1
	root.flags = nodeDir
	nodes[0] = root
	remap := make([]int32, len(idx.nodes))
	for i := range remap {
		remap[i] = -1
	}
	remap[0] = 0
	for old := 1; old < len(idx.nodes); old++ {
		n := idx.nodes[old]
		if n.isDead() {
			continue
		}
		p := remap[n.parent]
		if p < 0 {
			continue
		}
		nid := int32(len(nodes))
		n.parent = p
		n.firstChild = -1
		n.nextSibling = nodes[p].firstChild
		nodes[p].firstChild = nid
		nodes = append(nodes, n)
		remap[old] = nid
	}
	dirs := make(map[string]int32)
	dirMtimes := make(map[string]int64)
	dirs[""] = 0
	if m, ok := idx.dirMtimes[""]; ok {
		dirMtimes[""] = m
	}
	rels := make([]string, len(nodes))
	for i := 1; i < len(nodes); i++ {
		n := &nodes[i]
		rels[i] = joinRel(rels[n.parent], n.name)
		if n.isDir() {
			key := idx.dirKey(rels[i])
			dirs[key] = int32(i)
			dirMtimes[key] = idx.dirMtimes[key]
		}
	}
	idx.nodes = nodes
	idx.dirs = dirs
	idx.dirMtimes = dirMtimes
	idx.dead = 0
	idx.count = len(nodes) - 1
}

func (idx *searchIndex) applyContentsLocked(parentRel string, parentID int32, entries []diskEntry) []scanJob {
	existing := make(map[string]int32)
	for c := idx.nodes[parentID].firstChild; c >= 0; c = idx.nodes[c].nextSibling {
		if idx.nodes[c].isDead() {
			continue
		}
		k := idx.childKey(idx.nodes[c].name)
		if _, dup := existing[k]; !dup {
			existing[k] = c
		}
	}
	seen := make(map[string]bool, len(entries))
	var newJobs []scanJob
	for _, de := range entries {
		k := idx.childKey(de.name)
		if seen[k] {
			continue
		}
		seen[k] = true
		if id, ok := existing[k]; ok {
			curDir := idx.nodes[id].isDir()
			if curDir == de.dir {
				idx.nodes[id].name = de.name
				idx.nodes[id].lname = de.lname
				if de.dir {
					idx.nodes[id].size = 0
				} else {
					idx.nodes[id].size = de.size
				}
				idx.nodes[id].mtime = de.mtime
				if de.dir {
					childRel := joinRel(parentRel, de.name)
					key := idx.dirKey(childRel)
					if _, ok := idx.dirs[key]; !ok {
						idx.dirs[key] = id
						idx.dirMtimes[key] = 0
					}
				}
			} else {
				idx.removeSubtreeLocked(id)
				nid := idx.addNodeLocked(parentID, parentRel, de)
				if de.dir {
					newJobs = append(newJobs, scanJob{rel: joinRel(parentRel, de.name), id: nid})
				}
			}
		} else {
			nid := idx.addNodeLocked(parentID, parentRel, de)
			if de.dir {
				newJobs = append(newJobs, scanJob{rel: joinRel(parentRel, de.name), id: nid})
			}
		}
	}
	for k, id := range existing {
		if !seen[k] {
			idx.removeSubtreeLocked(id)
		}
	}
	return newJobs
}

// indexDirs scans the given directories (and any newly discovered
// subdirectories) and updates the tree. The caller must hold writeMu.
func (idx *searchIndex) indexDirs(jobs []scanJob, initial bool) {
	for len(jobs) > 0 {
		if idx.stopped.Load() {
			return
		}
		job := jobs[len(jobs)-1]
		jobs = jobs[:len(jobs)-1]
		full := idx.fullFromRel(job.rel)
		st, err := os.Lstat(full)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		mtime := st.ModTime().UnixNano()
		des, rerr := os.ReadDir(full)
		if rerr != nil {
			dlog("search: read dir %s: %v", job.rel, rerr)
		}
		entries := make([]diskEntry, 0, len(des))
		for _, de := range des {
			name := de.Name()
			if job.rel == "" && internalStore(name) {
				continue
			}
			if strings.HasPrefix(name, ".webd-upload-") {
				continue
			}
			typ := de.Type()
			if !typ.IsDir() && !typ.IsRegular() {
				continue // skip symlinks, junctions and irregular entries
			}
			info, ierr := de.Info()
			if ierr != nil {
				continue
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			e := diskEntry{name: name, lname: lowerName(name), dir: info.IsDir(), size: info.Size(), mtime: info.ModTime().Unix()}
			if e.dir {
				e.size = 0
			}
			entries = append(entries, e)
		}

		idx.mu.Lock()
		id := job.id
		if int(id) >= len(idx.nodes) || idx.nodes[id].isDead() || !idx.nodes[id].isDir() {
			idx.mu.Unlock()
			continue
		}
		key := idx.dirKey(job.rel)
		if cur, ok := idx.dirs[key]; ok && cur != id {
			idx.mu.Unlock()
			continue
		}
		if rerr == nil {
			idx.dirMtimes[key] = mtime
		}
		newJobs := idx.applyContentsLocked(job.rel, id, entries)
		idx.mu.Unlock()
		jobs = append(jobs, newJobs...)
		if initial && idx.testOnScanDir != nil {
			idx.testOnScanDir(job.rel)
		}
	}
}

// refreshPathLocked applies one filesystem path change. The caller must hold
// writeMu.
func (idx *searchIndex) refreshPathLocked(rawRel string) {
	rel := cleanRel(rawRel)
	if rel == "" {
		return
	}
	if internalStore(rel) {
		return
	}
	base := path.Base(rel)
	if strings.HasPrefix(base, ".webd-upload-") {
		return
	}
	parentRel := path.Dir(rel)
	if parentRel == "." {
		parentRel = ""
	}

	idx.mu.RLock()
	_, parentOK := idx.dirs[idx.dirKey(parentRel)]
	idx.mu.RUnlock()
	if !parentOK {
		// The parent directory is not indexed yet (e.g. a new directory whose
		// creation event has not been processed). Rescan the nearest indexed
		// ancestor; this adds the new directory and scans it recursively.
		anc := parentRel
		var aid int32
		for {
			idx.mu.RLock()
			id, ok := idx.dirs[idx.dirKey(anc)]
			idx.mu.RUnlock()
			if ok {
				aid = id
				break
			}
			if anc == "" {
				idx.mu.RLock()
				aid = idx.dirs[""]
				idx.mu.RUnlock()
				break
			}
			anc = path.Dir(anc)
			if anc == "." {
				anc = ""
			}
		}
		idx.indexDirs([]scanJob{{rel: anc, id: aid}}, false)
		return
	}

	full := idx.fullFromRel(rel)
	st, err := os.Lstat(full)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || (!st.IsDir() && !st.Mode().IsRegular()) {
		if idx.removePathEntryLocked(parentRel, base) {
			idx.refreshParentMtimeLocked(parentRel)
		}
		return
	}
	if st.IsDir() {
		idx.mu.RLock()
		pid, ok := idx.dirs[idx.dirKey(parentRel)]
		idx.mu.RUnlock()
		if !ok {
			return
		}
		// Re-reading the parent directory handles creation, deletion, rename
		// and file<->directory replacement uniformly; new subdirectories are
		// then scanned recursively by indexDirs.
		idx.indexDirs([]scanJob{{rel: parentRel, id: pid}}, false)
		return
	}
	idx.upsertFileLocked(parentRel, base, st.Size(), st.ModTime().Unix())
	idx.refreshParentMtimeLocked(parentRel)
}

func (idx *searchIndex) upsertFileLocked(parentRel, name string, size, mtime int64) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	pid, ok := idx.dirs[idx.dirKey(parentRel)]
	if !ok || int(pid) >= len(idx.nodes) || idx.nodes[pid].isDead() {
		return
	}
	k := idx.childKey(name)
	var found int32 = -1
	for c := idx.nodes[pid].firstChild; c >= 0; c = idx.nodes[c].nextSibling {
		if c < 0 || int(c) >= len(idx.nodes) || idx.nodes[c].isDead() {
			continue
		}
		if idx.childKey(idx.nodes[c].name) == k {
			found = c
			break
		}
	}
	de := diskEntry{name: name, lname: lowerName(name), size: size, mtime: mtime}
	if found < 0 {
		idx.addNodeLocked(pid, parentRel, de)
		return
	}
	if idx.nodes[found].isDir() {
		idx.removeSubtreeLocked(found)
		idx.addNodeLocked(pid, parentRel, de)
		return
	}
	idx.nodes[found].name = name
	idx.nodes[found].lname = de.lname
	idx.nodes[found].size = size
	idx.nodes[found].mtime = mtime
}

func (idx *searchIndex) removePathEntryLocked(parentRel, name string) bool {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	pid, ok := idx.dirs[idx.dirKey(parentRel)]
	if !ok || int(pid) >= len(idx.nodes) || idx.nodes[pid].isDead() {
		return false
	}
	k := idx.childKey(name)
	for c := idx.nodes[pid].firstChild; c >= 0; c = idx.nodes[c].nextSibling {
		if c < 0 || int(c) >= len(idx.nodes) || idx.nodes[c].isDead() {
			continue
		}
		if idx.childKey(idx.nodes[c].name) == k {
			idx.removeSubtreeLocked(c)
			return true
		}
	}
	return false
}

func (idx *searchIndex) refreshParentMtimeLocked(parentRel string) {
	full := idx.fullFromRel(parentRel)
	st, err := os.Lstat(full)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return
	}
	idx.mu.Lock()
	key := idx.dirKey(parentRel)
	if _, ok := idx.dirs[key]; ok {
		idx.dirMtimes[key] = st.ModTime().UnixNano()
	}
	idx.mu.Unlock()
}

func (idx *searchIndex) applyPaths(paths []string) {
	if len(paths) == 0 {
		return
	}
	idx.writeMu.Lock()
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		if idx.stopped.Load() {
			break
		}
		rel := cleanRel(p)
		if rel == "" {
			continue
		}
		if _, dup := seen[rel]; dup {
			continue
		}
		seen[rel] = struct{}{}
		idx.refreshPathLocked(rel)
	}
	idx.maybeCompactLocked()
	idx.writeMu.Unlock()
	idx.mu.Lock()
	idx.markDirtyLocked()
	idx.mu.Unlock()
}

func (idx *searchIndex) initialLoad() {
	if idx.loadSnapshot() {
		idx.mu.Lock()
		idx.ready = true
		idx.source = "snapshot"
		idx.indexing = true
		idx.phase = "validating"
		idx.mu.Unlock()
		dlog("search: loaded snapshot for %s", idx.root)
		idx.validate(true)
		return
	}
	idx.mu.Lock()
	idx.setStatusLocked(true, false, "scanning")
	idx.source = "scan"
	idx.mu.Unlock()
	idx.writeMu.Lock()
	idx.indexDirs([]scanJob{{rel: "", id: 0}}, true)
	idx.maybeCompactLocked()
	idx.writeMu.Unlock()
	if idx.stopped.Load() {
		return
	}
	idx.mu.Lock()
	idx.ready = true
	idx.setStatusLocked(false, true, "ready")
	idx.markDirtyLocked()
	n := idx.count
	idx.mu.Unlock()
	dlog("search: initial scan complete: %d entries", n)
}

// validate checks every indexed directory's mtime and rescans missing/changed
// directories. busy marks the index as "validating" for startup/resync work.
func (idx *searchIndex) validate(busy bool) {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
	if idx.stopped.Load() {
		return
	}
	type dirState struct {
		key   string
		mtime int64
		depth int
	}
	idx.mu.RLock()
	list := make([]dirState, 0, len(idx.dirs))
	for key := range idx.dirs {
		list = append(list, dirState{key: key, mtime: idx.dirMtimes[key], depth: strings.Count(key, "/")})
	}
	idx.mu.RUnlock()
	if len(list) == 0 {
		return
	}
	var missing, stale []dirState
	for _, d := range list {
		if idx.stopped.Load() {
			return
		}
		full := idx.fullFromRel(d.key)
		st, err := os.Lstat(full)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			missing = append(missing, d)
			continue
		}
		if st.ModTime().UnixNano() != d.mtime {
			stale = append(stale, d)
		}
	}
	if len(missing) == 0 && len(stale) == 0 {
		if busy {
			idx.mu.Lock()
			idx.ready = true
			idx.setStatusLocked(false, true, "ready")
			idx.updated = time.Now().Unix()
			idx.mu.Unlock()
		}
		return
	}

	idx.mu.Lock()
	idx.indexing = true
	if idx.phase != "scanning" {
		idx.phase = "validating"
	}
	idx.mu.Unlock()
	defer func() {
		idx.mu.Lock()
		idx.ready = true
		idx.setStatusLocked(false, true, "ready")
		idx.markDirtyLocked()
		idx.mu.Unlock()
	}()

	sort.Slice(missing, func(i, j int) bool {
		if missing[i].depth != missing[j].depth {
			return missing[i].depth < missing[j].depth
		}
		return missing[i].key < missing[j].key
	})
	for _, d := range missing {
		if idx.stopped.Load() {
			return
		}
		if d.key == "" {
			continue // root missing: leave the index as-is until it returns
		}
		idx.mu.Lock()
		if id, ok := idx.dirs[d.key]; ok {
			idx.removeSubtreeLocked(id)
		}
		idx.mu.Unlock()
	}

	sort.Slice(stale, func(i, j int) bool {
		if stale[i].depth != stale[j].depth {
			return stale[i].depth < stale[j].depth
		}
		return stale[i].key < stale[j].key
	})
	var jobs []scanJob
	for _, d := range stale {
		if idx.stopped.Load() {
			return
		}
		idx.mu.RLock()
		id, ok := idx.dirs[d.key]
		alive := ok && id >= 0 && int(id) < len(idx.nodes) && idx.nodes[id].isDir() && !idx.nodes[id].isDead()
		idx.mu.RUnlock()
		if alive {
			jobs = append(jobs, scanJob{rel: d.key, id: id})
		}
	}
	idx.indexDirs(jobs, false)
	if !idx.stopped.Load() {
		idx.maybeCompactLocked()
	}
}

func sameSearchRel(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func shareVirtualPath(shareID, shareRoot, nodeRel string) string {
	rest := nodeRel
	if shareRoot != "" {
		if nodeRel == shareRoot {
			rest = ""
		} else if strings.HasPrefix(nodeRel, shareRoot+"/") {
			rest = nodeRel[len(shareRoot)+1:]
		} else {
			return ""
		}
	}
	if rest == "" {
		return "/" + shareID
	}
	return "/" + shareID + "/" + rest
}

func (idx *searchIndex) query(q searchQuery, perm Perm) (results []searchResult, total int, hasMore bool, status searchStatus) {
	return idx.queryScopes(q, []searchScope{{rel: q.scopeRel, perms: perm}}, "", perm)
}

func (idx *searchIndex) queryScopes(q searchQuery, scopes []searchScope, user string, base Perm) (results []searchResult, total int, hasMore bool, status searchStatus) {
	results = make([]searchResult, 0)
	idx.mu.RLock()
	status = idx.statusLocked()
	type activeScope struct {
		searchScope
		id int32
	}
	var shareFolders map[string]string
	if idx.srv != nil {
		shareFolders = idx.srv.shareFolders(user)
	}
	active := make([]activeScope, 0, len(scopes))
	for _, sc := range scopes {
		id, ok := idx.dirs[idx.dirKey(sc.rel)]
		if !ok {
			continue
		}
		active = append(active, activeScope{searchScope: sc, id: id})
	}
	if len(active) == 0 {
		idx.mu.RUnlock()
		return results, 0, false, status
	}
	nodes := idx.nodes
	lessID := func(a, b int32) bool {
		na, nb := &nodes[a], &nodes[b]
		if na.lname != nb.lname {
			return na.lname < nb.lname
		}
		if na.name != nb.name {
			return na.name < nb.name
		}
		return a < b
	}
	cmp := func(a, b int32) int {
		na, nb := &nodes[a], &nodes[b]
		switch q.sortKey {
		case "size":
			if na.size != nb.size {
				if na.size < nb.size {
					return -1
				}
				return 1
			}
		case "mtime":
			if na.mtime != nb.mtime {
				if na.mtime < nb.mtime {
					return -1
				}
				return 1
			}
		default: // name
			if lessID(a, b) {
				return -1
			}
			if lessID(b, a) {
				return 1
			}
			return 0
		}
		if lessID(a, b) {
			return -1
		}
		if lessID(b, a) {
			return 1
		}
		return 0
	}

	type searchHit struct {
		id    int32
		scope int
		lkey  string // lowercase virtual path, only for sort=path
	}
	byPath := q.sortKey == "path"
	better := func(a, b searchHit) bool {
		if byPath {
			if a.lkey != b.lkey {
				if q.desc {
					return a.lkey > b.lkey
				}
				return a.lkey < b.lkey
			}
			if a.id != b.id {
				if q.desc {
					return a.id > b.id
				}
				return a.id < b.id
			}
			if q.desc {
				return a.scope > b.scope
			}
			return a.scope < b.scope
		}
		c := cmp(a.id, b.id)
		if c == 0 {
			if a.scope != b.scope {
				if q.desc {
					return a.scope > b.scope
				}
				return a.scope < b.scope
			}
			return a.id < b.id
		}
		if q.desc {
			return c > 0
		}
		return c < 0
	}

	// Keep only the best offset+limit matches in a heap instead of sorting
	// every match under the read lock. The heap root is the worst kept hit.
	k := q.offset + q.limit
	capHint := k
	if capHint > 64 {
		capHint = 64
	}
	if capHint < 0 {
		capHint = 0
	}
	hits := make([]searchHit, 0, capHint)
	worse := func(a, b searchHit) bool { return better(b, a) }
	siftUp := func(i int) {
		for i > 0 {
			p := (i - 1) / 2
			if !worse(hits[i], hits[p]) {
				break
			}
			hits[i], hits[p] = hits[p], hits[i]
			i = p
		}
	}
	siftDown := func(i int) {
		for {
			l := 2*i + 1
			if l >= len(hits) {
				return
			}
			m := l
			if r := l + 1; r < len(hits) && worse(hits[r], hits[l]) {
				m = r
			}
			if !worse(hits[m], hits[i]) {
				return
			}
			hits[i], hits[m] = hits[m], hits[i]
			i = m
		}
	}
	addHit := func(h searchHit) {
		if len(hits) < k {
			hits = append(hits, h)
			siftUp(len(hits) - 1)
			return
		}
		if k > 0 && better(h, hits[0]) {
			hits[0] = h
			siftDown(0)
		}
	}

	for si, sc := range active {
		scopeID := sc.id
		allowHidden := sc.perms.Has(PermS)
		for id := int32(1); id < int32(len(nodes)); id++ {
			n := &nodes[id]
			if n.isDead() {
				continue
			}
			if scopeID != 0 {
				desc := false
				for p := n.parent; p >= 0; p = nodes[p].parent {
					if p == scopeID {
						desc = true
						break
					}
				}
				if !desc {
					continue
				}
			}
			if !allowHidden {
				hidden := false
				for p := n.parent; p > 0; p = nodes[p].parent {
					if strings.HasPrefix(nodes[p].name, ".") {
						hidden = true
						break
					}
				}
				if hidden || strings.HasPrefix(n.name, ".") {
					continue
				}
			}
			if !idx.nodeNameMatches(n.lname, q.terms) {
				continue
			}
			h := searchHit{id: id, scope: si}
			if byPath {
				nodeRel := idx.relOfNodeLocked(id)
				vpath := "/" + nodeRel
				if sc.shareID != "" {
					folder := shareFolders[sc.shareID]
					if folder == "" {
						folder = sc.shareID
					}
					vpath = shareVirtualPath(folder, sc.shareRoot, nodeRel)
					if vpath == "" {
						continue
					}
				}
				h.lkey = strings.ToLower(vpath)
			}
			total++
			addHit(h)
		}
	}

	// Sort the small kept set best-first for stable pagination.
	sort.Slice(hits, func(i, j int) bool { return better(hits[i], hits[j]) })

	hasMore = q.offset+q.limit < total
	start, end := q.offset, q.offset+q.limit
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	if start < len(hits) && end > len(hits) {
		end = len(hits)
	}
	type rawResult struct {
		r       searchResult
		physRel string
	}
	var raw []rawResult
	if end > start {
		raw = make([]rawResult, 0, end-start)
		for _, h := range hits[start:end] {
			n := &nodes[h.id]
			nodeRel := idx.relOfNodeLocked(h.id)
			sc := active[h.scope]
			vpath := "/" + nodeRel
			if sc.shareID != "" {
				folder := shareFolders[sc.shareID]
				if folder == "" {
					folder = sc.shareID
				}
				vpath = shareVirtualPath(folder, sc.shareRoot, nodeRel)
				if vpath == "" {
					continue
				}
			}
			raw = append(raw, rawResult{
				r: searchResult{
					Name:     n.name,
					Path:     vpath,
					Dir:      n.isDir(),
					Size:     n.size,
					MTime:    n.mtime,
					Editable: !n.isDir() && isTextExt(n.name) && n.size <= maxEditSize,
				},
				physRel: nodeRel,
			})
		}
	}
	idx.mu.RUnlock()
	for _, item := range raw {
		r := item.r
		// Defense in depth: re-validate path access and refresh the displayed
		// metadata. Stale entries that vanished are skipped.
		if idx.srv != nil {
			up, code := idx.srv.resolveUserPathInfo(user, r.Path, base)
			if code != 0 || !sameSearchRel(up.rel, item.physRel) {
				continue
			}
			st, err := os.Stat(up.full)
			if err != nil {
				continue
			}
			if st.IsDir() != r.Dir {
				continue
			}
			if st.IsDir() {
				r.Size = 0
			} else {
				r.Size = st.Size()
			}
			r.MTime = st.ModTime().Unix()
			r.Editable = !r.Dir && isTextExt(r.Name) && r.Size <= maxEditSize
			results = append(results, r)
			continue
		}
		st, err := os.Stat(idx.fullFromRel(item.physRel))
		if err != nil {
			continue
		}
		if st.IsDir() != r.Dir {
			continue
		}
		if st.IsDir() {
			r.Size = 0
		} else {
			r.Size = st.Size()
		}
		r.MTime = st.ModTime().Unix()
		r.Editable = !r.Dir && isTextExt(r.Name) && r.Size <= maxEditSize
		results = append(results, r)
	}
	return results, total, hasMore, status
}

func (idx *searchIndex) nodeNameMatches(lname string, terms []string) bool {
	if len(terms) == 0 {
		return false
	}
	for _, t := range terms {
		if !strings.Contains(lname, t) {
			return false
		}
	}
	return true
}

func (idx *searchIndex) statusSnapshot() searchStatus {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.statusLocked()
}

// ---- snapshot ----

type searchSnapNode struct {
	Name   string
	Parent int32
	Size   int64
	MTime  int64
	IsDir  bool
}

type searchSnapDir struct {
	Path  string
	Mtime int64
}

type searchSnapshot struct {
	Version   int
	Root      string
	SavedAt   int64
	Nodes     []searchSnapNode
	DirMtimes []searchSnapDir
}

// validSnapshotName rejects obviously malformed node names from a snapshot
// file (the cache is user-writable, so treat it as untrusted input).
func validSnapshotName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\x00") {
		return false
	}
	if runtime.GOOS == "windows" && (strings.ContainsRune(name, '\\') || !validWinName(name)) {
		return false
	}
	return true
}

func sameSnapshotRoot(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (idx *searchIndex) loadSnapshot() bool {
	if idx.cacheFile == "" {
		return false
	}
	f, err := os.Open(idx.cacheFile)
	if err != nil {
		return false
	}
	defer f.Close()
	var snap searchSnapshot
	dec := gob.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	if err := dec.Decode(&snap); err != nil {
		dlog("search: ignore unreadable snapshot %s: %v", idx.cacheFile, err)
		return false
	}
	if snap.Version != searchSnapshotVersion || !sameSnapshotRoot(snap.Root, idx.root) {
		dlog("search: ignore incompatible snapshot %s", idx.cacheFile)
		return false
	}
	if len(snap.Nodes) == 0 || snap.Nodes[0].Parent != -1 || snap.Nodes[0].IsDir == false {
		dlog("search: ignore malformed snapshot %s", idx.cacheFile)
		return false
	}
	nodes := make([]idxNode, 0, len(snap.Nodes))
	root := idxNode{name: "", lname: "", parent: -1, firstChild: -1, nextSibling: -1, flags: nodeDir}
	nodes = append(nodes, root)
	for i := 1; i < len(snap.Nodes); i++ {
		sn := snap.Nodes[i]
		if sn.Parent < 0 || int(sn.Parent) >= i || !validSnapshotName(sn.Name) {
			dlog("search: ignore malformed snapshot %s (node %d)", idx.cacheFile, i)
			return false
		}
		if !nodes[sn.Parent].isDir() {
			dlog("search: ignore malformed snapshot %s (parent not a dir)", idx.cacheFile)
			return false
		}
		flags := uint8(0)
		if sn.IsDir {
			flags |= nodeDir
		}
		n := idxNode{
			name: sn.Name, lname: lowerName(sn.Name), parent: sn.Parent,
			firstChild: -1, nextSibling: nodes[sn.Parent].firstChild,
			size: sn.Size, mtime: sn.MTime, flags: flags,
		}
		nid := int32(len(nodes))
		nodes = append(nodes, n)
		nodes[sn.Parent].firstChild = nid
	}
	dirs := make(map[string]int32)
	dirMtimes := make(map[string]int64)
	dirs[""] = 0
	rels := make([]string, len(nodes))
	rels[0] = ""
	for i := 1; i < len(nodes); i++ {
		n := &nodes[i]
		rels[i] = joinRel(rels[n.parent], n.name)
		if n.isDir() {
			key := idx.dirKey(rels[i])
			dirs[key] = int32(i)
		}
	}
	for _, dm := range snap.DirMtimes {
		dirMtimes[idx.dirKey(dm.Path)] = dm.Mtime
	}
	if _, ok := dirMtimes[""]; !ok {
		dirMtimes[""] = 0
	}
	idx.writeMu.Lock()
	idx.mu.Lock()
	idx.nodes = nodes
	idx.dirs = dirs
	idx.dirMtimes = dirMtimes
	idx.count = len(nodes) - 1
	idx.dead = 0
	idx.mu.Unlock()
	idx.writeMu.Unlock()
	return true
}

func (idx *searchIndex) saveIfDirty() {
	idx.mu.RLock()
	if !idx.dirty || !idx.ready {
		idx.mu.RUnlock()
		return
	}
	gen := idx.gen
	idx.mu.RUnlock()
	idx.saveSnapshot()
	idx.mu.Lock()
	if idx.gen == gen {
		idx.dirty = false
	}
	idx.mu.Unlock()
}

func (idx *searchIndex) saveSnapshot() {
	if idx.cacheFile == "" {
		return
	}
	idx.mu.RLock()
	if !idx.ready {
		idx.mu.RUnlock()
		return
	}
	nodes := make([]searchSnapNode, 0, len(idx.nodes)-idx.dead)
	nodes = append(nodes, searchSnapNode{Name: "", Parent: -1, IsDir: true})
	remap := make([]int32, len(idx.nodes))
	for i := range remap {
		remap[i] = -1
	}
	remap[0] = 0
	for old := 1; old < len(idx.nodes); old++ {
		n := idx.nodes[old]
		if n.isDead() {
			continue
		}
		p := remap[n.parent]
		if p < 0 {
			continue
		}
		remap[old] = int32(len(nodes))
		nodes = append(nodes, searchSnapNode{Name: n.name, Parent: p, Size: n.size, MTime: n.mtime, IsDir: n.isDir()})
	}
	keys := make([]string, 0, len(idx.dirs))
	for k := range idx.dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	dirMtimes := make([]searchSnapDir, 0, len(keys))
	for _, k := range keys {
		dirMtimes = append(dirMtimes, searchSnapDir{Path: k, Mtime: idx.dirMtimes[k]})
	}
	root := idx.root
	idx.mu.RUnlock()

	snap := searchSnapshot{
		Version:   searchSnapshotVersion,
		Root:      root,
		SavedAt:   time.Now().Unix(),
		Nodes:     nodes,
		DirMtimes: dirMtimes,
	}
	dir := filepath.Dir(idx.cacheFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		dlog("search: create cache dir %s: %v", dir, err)
		return
	}
	tmp, err := os.CreateTemp(dir, "search-*.tmp")
	if err != nil {
		dlog("search: create snapshot temp: %v", err)
		return
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	if err := gob.NewEncoder(bw).Encode(&snap); err != nil {
		tmp.Close()
		dlog("search: encode snapshot: %v", err)
		return
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		dlog("search: flush snapshot: %v", err)
		return
	}
	if err := tmp.Close(); err != nil {
		dlog("search: close snapshot: %v", err)
		return
	}
	if err := os.Rename(tmpName, idx.cacheFile); err != nil {
		dlog("search: replace snapshot: %v", err)
		return
	}
	ok = true
	dlog("search: snapshot saved (%d entries) -> %s", len(nodes)-1, idx.cacheFile)
}

// ---- HTTP API ----

func (s *Server) searchChanged(rels ...string) {
	if s == nil || s.search == nil {
		return
	}
	for _, rel := range rels {
		s.search.notifyChanged(rel)
	}
}

func searchUnavailable(s *Server) bool {
	return s.search == nil || !s.search.started.Load()
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, logged, _ := s.auth(r)
	if !perm.Has(PermL) {
		writeJSON(w, 403, map[string]any{"error": "no list permission", "perms": perm.String(), "user": user, "logged": logged})
		return
	}
	if searchUnavailable(s) {
		httpErr(w, 503, "search unavailable")
		return
	}
	qp := r.URL.Query()
	q := strings.TrimSpace(qp.Get("q"))
	if q == "" {
		httpErr(w, 400, "missing query")
		return
	}
	if len(q) > searchMaxQueryLen {
		httpErr(w, 400, "query too long")
		return
	}
	rawPath := qp.Get("path")
	if rawPath == "" {
		rawPath = "/"
	}
	live := s.liveCfg()
	shared := live != nil && len(live.shares) > 0
	var scopes []searchScope
	respPerm := perm
	if shared {
		clean, valid := normalizeVirtualPath(rawPath)
		if !valid {
			httpErr(w, 400, "bad path")
			return
		}
		if clean == "" {
			ids := make([]string, 0, len(live.shares))
			for id := range live.shares {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				p, ok := s.sharePermission(user, id)
				if !ok || !p.Has(PermL) || !perm.Has(PermL) {
					continue
				}
				info, code := s.resolveUserPathInfo(user, "/"+id, perm)
				if code != 0 || !info.perms.Has(PermL) {
					continue
				}
				st, err := os.Stat(info.full)
				if err != nil || !st.IsDir() {
					continue
				}
				scopes = append(scopes, searchScope{
					rel: info.rel, shareID: id, shareRoot: info.shareRoot, perms: info.perms,
				})
			}
			respPerm = s.effectivePerm(user, perm)
		} else {
			info, code := s.resolveUserPathInfo(user, rawPath, perm)
			if code != 0 {
				httpPathErr(w, code)
				return
			}
			if !info.perms.Has(PermL) {
				writeJSON(w, 403, map[string]any{"error": "no list permission", "perms": info.perms.String(), "user": user, "logged": logged})
				return
			}
			st, err := os.Stat(info.full)
			if err != nil || !st.IsDir() {
				httpErr(w, 404, "directory not found")
				return
			}
			scopes = append(scopes, searchScope{
				rel: info.rel, shareID: info.shareID, shareRoot: info.shareRoot, perms: info.perms,
			})
			respPerm = info.perms
		}
	} else {
		rel, full, code := s.resolve(rawPath, perm)
		if code != 0 {
			httpPathErr(w, code)
			return
		}
		st, err := os.Stat(full)
		if err != nil || !st.IsDir() {
			httpErr(w, 404, "directory not found")
			return
		}
		scopes = append(scopes, searchScope{rel: rel, perms: perm})
	}
	sortKey := strings.ToLower(strings.TrimSpace(qp.Get("sort")))
	if sortKey == "" {
		sortKey = "name"
	}
	switch sortKey {
	case "name", "path", "size", "mtime":
	default:
		httpErr(w, 400, "bad sort")
		return
	}
	order := strings.ToLower(strings.TrimSpace(qp.Get("order")))
	if order != "" && order != "asc" && order != "desc" {
		httpErr(w, 400, "bad order")
		return
	}
	desc := order == "desc"
	offset := 0
	if v := qp.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > searchMaxOffset {
			httpErr(w, 400, "bad offset")
			return
		}
		offset = n
	}
	limit := searchDefaultLimit
	if v := qp.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			httpErr(w, 400, "bad limit")
			return
		}
		limit = n
	}
	if limit > searchMaxLimit {
		limit = searchMaxLimit
	}
	terms := strings.Fields(strings.ToLower(q))
	if len(terms) == 0 {
		httpErr(w, 400, "missing query")
		return
	}
	results, total, hasMore, stt := s.search.queryScopes(searchQuery{
		terms: terms, sortKey: sortKey, desc: desc, offset: offset, limit: limit,
	}, scopes, user, perm)
	outRel := ""
	if shared {
		outRel, _ = normalizeVirtualPath(rawPath)
	} else if len(scopes) > 0 {
		outRel = scopes[0].rel
	}
	outPath := "/" + outRel
	if outRel == "" {
		outPath = "/"
	} else {
		outPath += "/"
	}
	writeJSON(w, 200, map[string]any{
		"query":    q,
		"path":     outPath,
		"sort":     sortKey,
		"order":    map[bool]string{true: "desc", false: "asc"}[desc],
		"offset":   offset,
		"limit":    limit,
		"total":    total,
		"hasMore":  hasMore,
		"results":  results,
		"indexing": stt.Indexing,
		"ready":    stt.Ready,
		"phase":    stt.Phase,
		"indexed":  stt.Indexed,
		"updated":  stt.Updated,
		"source":   stt.Source,
		"perms":    respPerm.String(),
		"user":     user,
		"logged":   logged,
		"is_admin": s.liveCfg().isAdmin(user),
	})
}

func (s *Server) handleSearchStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, logged, _ := s.auth(r)
	if !perm.Has(PermL) {
		writeJSON(w, 403, map[string]any{"error": "no list permission", "perms": perm.String(), "user": user, "logged": logged})
		return
	}
	if searchUnavailable(s) {
		httpErr(w, 503, "search unavailable")
		return
	}
	stt := s.search.statusSnapshot()
	writeJSON(w, 200, map[string]any{
		"indexing": stt.Indexing,
		"ready":    stt.Ready,
		"phase":    stt.Phase,
		"indexed":  stt.Indexed,
		"updated":  stt.Updated,
		"source":   stt.Source,
		"perms":    perm.String(),
		"user":     user,
		"logged":   logged,
		"is_admin": s.liveCfg().isAdmin(user),
	})
}
