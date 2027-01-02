package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type Perm uint8

const (
	PermR Perm = 1 << iota
	PermL
	PermU
	PermM
	PermS
	PermD
)

func (p Perm) Has(x Perm) bool { return p&x != 0 }

func (p Perm) String() string {
	var b strings.Builder
	if p.Has(PermR) {
		b.WriteByte('r')
	}
	if p.Has(PermL) {
		b.WriteByte('l')
	}
	if p.Has(PermU) {
		b.WriteByte('u')
	}
	if p.Has(PermM) {
		b.WriteByte('m')
	}
	if p.Has(PermS) {
		b.WriteByte('S')
	}
	if p.Has(PermD) {
		b.WriteByte('D')
	}
	return b.String()
}

func parsePerm(s string) Perm {
	var p Perm
	for _, c := range s {
		switch c {
		case 'r':
			p |= PermR
		case 'l':
			p |= PermL
		case 'u':
			p |= PermU
		case 'm':
			p |= PermM
		case 'S':
			p |= PermS
		case 'D':
			p |= PermD
		case '0':
			return 0
		}
	}
	return p
}

type User struct {
	Name   string
	Pass   string
	Perms  Perm
	Groups []string
}

type Share struct {
	Name string
	Root string
}

type Grant struct {
	Share   string
	Subject string
	Perms   Perm
}
type PrivateGrant struct {
	Owner   string `json:"owner"`
	Subject string `json:"subject"`
	Path    string `json:"path"`
	Perms   Perm   `json:"perms"`
}

type Config struct {
	Root          string
	Path          string
	configAbsPath string
	Listen        []string
	WebDAV        bool
	WebDAVListen  []string
	Protocol      string
	WebDAVHosts   []string

	WebDAVTLSCert string
	WebDAVTLSKey  string
	Users         []User
	Groups        map[string][]string
	Shares        map[string]Share
	Grants        []Grant
	Admins        []string
	VersionDays   map[string]int
	TrashDays     int
	BrowserTitle  string
	BrandText     string
	Private       bool
	PrivateQuotas map[string]int64
	PrivateGrants []PrivateGrant
	ACMEEmail     string
	ACMEDomains   []string
	ACMEStaging   bool
	ACMEAgree     bool
	ACMEExportPEM bool
	Guest         Perm // unauthenticated permissions, used as-is even when Users exist
	Hide          bool
	Debug         bool
	Browser       string
	MaxSpeed      int64
	MaxConnSpeed  int64
	Bans          map[string]int64
	// AllowRootUpload permits uploading files directly into the share root.
	// It is false by default (root uploads are refused), which guards against
	// accidentally pasting a hash-route browser URL such as
	// http://host:9212/#/dir/ into curl, silently uploading to / instead of
	// /dir/. Online text editor saves (PUT ?enc=) are not affected. Set it to
	// true only when root uploads are really needed.
	AllowRootUpload bool
	// Hosts lists extra hostnames (e.g. a DDNS domain or a reverse-proxy public
	// name) on which browser write requests are accepted, in addition to IP
	// literals, localhost and this machine's hostname.
	Hosts []string
	// cli records command-line overrides so a live config reload keeps the
	// values given on the command line (e.g. -u / -g / -l) instead of silently
	// dropping them when re-reading the config file.
	cli cliOverrides
}

// cliOverrides holds only the command-line flags that were actually provided.
type cliOverrides struct {
	rootSet, listenSet, hide, debug bool
	root                            string
	configPath                      string
	listens                         []string
	browserSet                      bool
	browser                         string
	guestSet                        bool
	guest                           Perm
	allowRootSet                    bool
	allowRootUpload                 bool
	users                           []User
	hosts                           []string
}

// parseSize parses sizes like "2M", "200KB", "1.5G"; an optional trailing B is accepted.
func parseSize(s string) int64 {
	s = strings.TrimSuffix(strings.TrimSpace(strings.ToUpper(s)), "B")
	if s == "" || s == "0" {
		return 0
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult, s = 1<<10, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, strings.TrimSuffix(s, "G")
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n > 0 {
		return int64(n * float64(mult))
	}
	return 0
}

// splitLine splits a config line into fields, honoring double quotes.
func splitLine(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, has := false, false
	for _, c := range line {
		switch {
		case c == '"':
			quoted = !quoted
			has = true
		case (c == ' ' || c == '\t' || c == '\r') && !quoted:
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		case c == '#' && !quoted && cur.Len() == 0 && !has:
			return out
		default:
			cur.WriteRune(c)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func loadConfigFile(cfg *Config, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return loadConfigReader(cfg, f)
}

func loadConfigReader(cfg *Config, rd io.Reader) error {
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		toks := splitLine(line)
		if len(toks) == 0 {
			continue
		}
		key := strings.ToLower(toks[0])
		switch key {
		case "webd.root":
			if len(toks) > 1 {
				cfg.Root = toks[1]
			}
		case "webd.listen":
			if len(toks) > 1 {
				cfg.Listen = append(cfg.Listen, toks[1])
			}
		case "webd.webdav":
			cfg.WebDAV = len(toks) == 1 || parseBool(toks[1])
		case "webd.webdav.listen":
			if len(toks) > 1 {
				cfg.WebDAVListen = append(cfg.WebDAVListen, toks[1])
			}
		case "webd.protocol":
			if len(toks) > 1 {
				cfg.Protocol = strings.ToLower(toks[1])
			}
		case "webd.webdav.host":
			if len(toks) > 1 {
				cfg.WebDAVHosts = append(cfg.WebDAVHosts, toks[1:]...)
			}

		case "webd.acme.domains":
			if len(toks) < 2 {
				return fmt.Errorf("Webd.ACME.Domains requires domain names")
			}
			cfg.ACMEDomains = append(cfg.ACMEDomains, toks[1:]...)
		case "webd.acme.email":
			if len(toks) > 1 {
				cfg.ACMEEmail = toks[1]
			}
		case "webd.acme.staging":
			cfg.ACMEStaging = len(toks) > 1 && parseBool(toks[1])
		case "webd.acme.agreetos":
			cfg.ACMEAgree = len(toks) > 1 && parseBool(toks[1])
		case "webd.acme.exportpem":
			cfg.ACMEExportPEM = len(toks) == 1 || parseBool(toks[1])
		case "webd.webdav.tlscert":
			if len(toks) > 1 {
				cfg.WebDAVTLSCert = toks[1]
			}
		case "webd.webdav.tlskey":
			if len(toks) > 1 {
				cfg.WebDAVTLSKey = toks[1]
			}
		case "webd.user":
			if len(toks) >= 4 {
				cfg.Users = append(cfg.Users, User{Name: toks[2], Pass: toks[3], Perms: parsePerm(toks[1])})
			}
		case "webd.group":
			if len(toks) >= 3 {
				if cfg.Groups == nil {
					cfg.Groups = map[string][]string{}
				}
				cfg.Groups[toks[1]] = append(cfg.Groups[toks[1]], toks[2:]...)
			}
		case "webd.share":
			if len(toks) >= 4 {
				if cfg.Shares == nil {
					cfg.Shares = map[string]Share{}
				}
				cfg.Shares[toks[1]] = Share{Name: toks[2], Root: toks[3]}
			}
		case "webd.grant":
			if len(toks) >= 4 {
				cfg.Grants = append(cfg.Grants, Grant{Share: toks[1], Subject: toks[2], Perms: parsePerm(toks[3])})
			}
		case "webd.admin":
			cfg.Admins = append(cfg.Admins, toks[1:]...)
		case "webd.privategrant":
			if len(toks) != 5 {
				return fmt.Errorf("Webd.PrivateGrant requires owner, subject, path and permissions")
			}
			if toks[1] == "" || toks[2] == "" || toks[3] == "" {
				return fmt.Errorf("invalid Webd.PrivateGrant")
			}
			cfg.PrivateGrants = append(cfg.PrivateGrants, PrivateGrant{Owner: toks[1], Subject: toks[2], Path: strings.Trim(strings.ReplaceAll(toks[3], "\\", "/"), "/"), Perms: parsePerm(toks[4])})
		case "webd.privatequota":
			if len(toks) != 3 {
				return fmt.Errorf("Webd.PrivateQuota requires username and bytes")
			}
			size, err := strconv.ParseInt(toks[2], 10, 64)
			if err != nil || size < 0 {
				return fmt.Errorf("invalid Webd.PrivateQuota value")
			}
			if cfg.PrivateQuotas == nil {
				cfg.PrivateQuotas = map[string]int64{}
			}
			cfg.PrivateQuotas[toks[1]] = size
		case "webd.trashdays":
			if len(toks) != 2 {
				return fmt.Errorf("Webd.TrashDays requires days")
			}
			days, err := strconv.Atoi(toks[1])
			if err != nil || days < 0 || days > 3650 {
				return fmt.Errorf("invalid Webd.TrashDays value")
			}
			cfg.TrashDays = days
		case "webd.browsertitle":
			if len(toks) > 1 {
				cfg.BrowserTitle = toks[1]
			}
		case "webd.brandtext":
			if len(toks) > 1 {
				cfg.BrandText = toks[1]
			}
		case "webd.private":
			cfg.Private = len(toks) > 1 && parseBool(toks[1])
		case "webd.versiondays":
			if len(toks) != 3 {
				return fmt.Errorf("Webd.VersionDays requires share ID and retention days")
			}
			days, err := strconv.Atoi(toks[2])
			if err != nil || days < 0 || days > 3650 {
				return fmt.Errorf("invalid Webd.VersionDays value")
			}
			if cfg.VersionDays == nil {
				cfg.VersionDays = map[string]int{}
			}
			cfg.VersionDays[toks[1]] = days
		case "webd.guest":
			if len(toks) > 1 {
				cfg.Guest = parsePerm(toks[1])
			}
		case "webd.hide":
			cfg.Hide = true
		case "webd.debug":
			cfg.Debug = len(toks) == 1 || parseBool(toks[1])
		case "webd.browser":
			if len(toks) > 1 {
				cfg.Browser = toks[1]
			}
		case "webd.maxspeed":
			if len(toks) > 1 {
				cfg.MaxSpeed = parseSize(toks[1])
			}
		case "webd.maxconnspeed":
			if len(toks) > 1 {
				cfg.MaxConnSpeed = parseSize(toks[1])
			}
		case "webd.ban":
			if len(toks) > 2 {
				if ts, err := strconv.ParseInt(toks[2], 10, 64); err == nil {
					cfg.Bans[toks[1]] = ts
				}
			}
		case "webd.host":
			for _, tok := range toks[1:] {
				for _, h := range strings.Split(tok, ",") {
					if h = strings.TrimSpace(h); h != "" {
						cfg.Hosts = append(cfg.Hosts, h)
					}
				}
			}
		case "webd.allowrootupload":
			cfg.AllowRootUpload = len(toks) == 1 || parseBool(toks[1])
		case "webd.norootupload":
			// Deprecated alias: root uploads are blocked by default now, so the
			// old switch only matters when it explicitly says false.
			cfg.AllowRootUpload = !(len(toks) == 1 || parseBool(toks[1]))
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return validateLoadedConfigNames(cfg)
}

func validateLoadedConfigNames(cfg *Config) error {
	seen := map[string]bool{}
	for _, u := range cfg.Users {
		if strings.HasPrefix(u.Name, "@") {
			return fmt.Errorf("invalid user name: %s", u.Name)
		}
		key := strings.ToLower(u.Name)
		if seen[key] {
			return fmt.Errorf("duplicate user in config (case-insensitive): %s", u.Name)
		}
		seen[key] = true
	}
	for group := range cfg.Groups {
		if strings.HasPrefix(group, "@") {
			return fmt.Errorf("invalid group name: %s", group)
		}
	}
	for id := range cfg.Shares {
		if strings.HasPrefix(id, "@") {
			return fmt.Errorf("invalid share id: %s", id)
		}
	}
	return nil
}

func findDefaultConfig(dir string) (string, bool) {
	for _, name := range []string{"web-go.conf", "webd.conf"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	return "", false
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

var errHelp = errors.New("help requested")

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func loadConfig() (*Config, error) { return loadConfigPath("") }
func loadConfigPath(explicit string) (*Config, error) {
	cfg := &Config{
		Guest:           PermR | PermL,
		AllowRootUpload: true,
		Bans:            map[string]int64{},
		Groups:          map[string][]string{},
		Shares:          map[string]Share{},
	}
	fs := flag.NewFlagSet("webd-go", flag.ContinueOnError)
	var confPath, root, guest, browser string
	var hide, debug, showHelp, allowRootUpload, noRootUpload bool
	var listens, users, hosts multiFlag
	fs.StringVar(&confPath, "c", "", "config file path")
	fs.StringVar(&root, "w", "", "web root directory")
	fs.StringVar(&guest, "g", "", "guest permissions, 0 to disable")
	fs.StringVar(&browser, "B", "", "browser path")
	fs.BoolVar(&hide, "h", false, "hide window and tray icon (kept for webd compatibility)")
	fs.BoolVar(&debug, "debug", false, "enable debug logging")
	fs.BoolVar(&showHelp, "help", false, "show this help and exit")
	fs.BoolVar(&allowRootUpload, "allowrootupload", false, "allow uploading files directly into the share root (enabled by default)")
	fs.BoolVar(&noRootUpload, "norootupload", false, "deprecated: retained for compatibility")
	fs.Var(&listens, "l", "listen address, repeatable")
	fs.Var(&users, "u", "perms:user:pass, repeatable")
	fs.Var(&hosts, "host", "extra trusted hostname for browser writes, repeatable")
	args := os.Args[1:]
	if explicit != "" {
		args = []string{"-c", explicit}
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if showHelp {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return nil, errHelp
	}

	// Configuration file: explicit -c, otherwise ./web-go.conf (legacy
	// ./webd.conf fallback), then the executable's directory, then
	// /etc/web-go.conf on Unix. The executable-directory lookup keeps
	// scheduled tasks working even when their working directory is
	// C:\Windows\System32.
	if confPath != "" {
		cfg.Path = confPath
		if err := loadConfigFile(cfg, confPath); err != nil {
			return nil, fmt.Errorf("load config: %w", err)
		}
	} else {
		if p, ok := findDefaultConfig("."); ok {
			cfg.Path = p
		} else if exe, err := os.Executable(); err == nil {
			if p, ok := findDefaultConfig(filepath.Dir(exe)); ok {
				cfg.Path = p
			}
		}
		if cfg.Path != "" {
			if err := loadConfigFile(cfg, cfg.Path); err != nil {
				return nil, err
			}
		} else if runtime.GOOS != "windows" {
			if _, err := os.Stat("/etc/web-go.conf"); err == nil {
				cfg.Path = "/etc/web-go.conf"
				_ = loadConfigFile(cfg, "/etc/web-go.conf")
			} else if _, err := os.Stat("/etc/webd.conf"); err == nil {
				cfg.Path = "/etc/webd.conf"
				_ = loadConfigFile(cfg, "/etc/webd.conf")
			}
		}
	}
	var ov cliOverrides
	if len(cfg.Listen) == 0 {
		cfg.Listen = []string{"9212"}
	}
	if len(listens) > 0 {
		cfg.Listen = append([]string(nil), listens...)
		ov.listenSet = true
		ov.listens = append([]string(nil), listens...)
	}
	rootSpecified := cfg.Root != ""
	if !rootSpecified {
		cfg.Root = "web"
	}
	if cfg.WebDAV && cfg.Protocol == "" && len(cfg.WebDAVListen) == 0 {
		cfg.WebDAVListen = []string{"9213"}
	}
	if root != "" {
		cfg.Root = root
		rootSpecified = false
		ov.rootSet = true
		ov.root = root
	}
	if guest != "" {
		cfg.Guest = parsePerm(guest)
		ov.guestSet = true
		ov.guest = cfg.Guest
	}
	if hide {
		cfg.Hide = true
		ov.hide = true
	}
	if debug {
		cfg.Debug = true
		ov.debug = true
	}
	if allowRootUpload {
		cfg.AllowRootUpload = true
		ov.allowRootSet = true
		ov.allowRootUpload = true
	}
	if noRootUpload {
		cfg.AllowRootUpload = false
		ov.allowRootSet = true
		ov.allowRootUpload = false
	}
	if browser != "" {
		cfg.Browser = browser
		ov.browserSet = true
		ov.browser = browser
	}
	for _, u := range users {
		parts := strings.SplitN(u, ":", 3)
		if len(parts) == 3 {
			u := User{Name: parts[1], Pass: parts[2], Perms: parsePerm(parts[0])}
			cfg.Users = append(cfg.Users, u)
			ov.users = append(ov.users, u)
		}
	}
	for _, h := range hosts {
		for _, name := range strings.Split(h, ",") {
			if name = strings.TrimSpace(name); name != "" {
				cfg.Hosts = append(cfg.Hosts, name)
				ov.hosts = append(ov.hosts, name)
			}
		}
	}
	if cfg.Path == "" {
		cfg.Path = "web-go.conf"
	}

	configPath := cfg.Path
	if !filepath.IsAbs(configPath) {
		if absolute, err := filepath.Abs(configPath); err == nil {
			configPath = absolute
		}
	}
	if err := validateLoadedConfigNames(cfg); err != nil {
		return nil, err
	}
	cfg.configAbsPath = configPath
	ov.configPath = configPath
	cfg.cli = ov
	if rootSpecified && !filepath.IsAbs(cfg.Root) {
		cfg.Root = filepath.Join(filepath.Dir(configPath), cfg.Root)
	} else if !rootSpecified && !filepath.IsAbs(cfg.Root) {
		absRoot, absErr := filepath.Abs(cfg.Root)
		if absErr != nil {
			return nil, absErr
		}
		cfg.Root = absRoot
		if err := os.MkdirAll(cfg.Root, 0755); err != nil {
			return nil, fmt.Errorf("create default root: %w", err)
		}
	}
	abs, err := filepath.Abs(cfg.Root)
	if err != nil {
		return nil, err
	}
	cfg.Root = abs
	if st, err := os.Stat(cfg.Root); err != nil || !st.IsDir() {
		return nil, errors.New("root directory does not exist: " + cfg.Root)
	}
	return cfg, nil
}

// loadConfigForReload re-reads the config file for a live reload. It applies
// the startup defaults and command-line overrides exactly like loadConfig, but
// does not create directories or require the root directory to exist because
// restart-only settings are ignored by the reload anyway.
func loadConfigForReload(data []byte, ov cliOverrides) (*Config, error) {
	cfg := &Config{
		Guest:           PermR | PermL,
		AllowRootUpload: true,
		Bans:            map[string]int64{},
		Groups:          map[string][]string{},
		Shares:          map[string]Share{},
	}
	if err := loadConfigReader(cfg, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	rootSpecified := cfg.Root != ""
	if len(cfg.Listen) == 0 {
		cfg.Listen = []string{"9212"}
	}
	if cfg.Root == "" {
		cfg.Root = "web"
	}
	cfg.configAbsPath = ov.configPath
	if cfg.WebDAV && cfg.Protocol == "" && len(cfg.WebDAVListen) == 0 {
		cfg.WebDAVListen = []string{"9213"}
	}
	if ov.listenSet {
		cfg.Listen = append([]string(nil), ov.listens...)
	}
	if ov.rootSet {
		cfg.Root = ov.root
	}
	if !filepath.IsAbs(cfg.Root) && !ov.rootSet {
		if rootSpecified && cfg.configAbsPath != "" {
			cfg.Root = filepath.Join(filepath.Dir(cfg.configAbsPath), cfg.Root)
		} else {
			cfg.Root, _ = filepath.Abs(cfg.Root)
		}
	}
	if ov.guestSet {
		cfg.Guest = ov.guest
	}
	if ov.hide {
		cfg.Hide = true
	}
	if ov.debug {
		cfg.Debug = true
	}
	if ov.allowRootSet {
		cfg.AllowRootUpload = ov.allowRootUpload
	}
	if ov.browserSet {
		cfg.Browser = ov.browser
	}
	cfg.Users = append(cfg.Users, ov.users...)
	cfg.Hosts = append(cfg.Hosts, ov.hosts...)
	if err := validateLoadedConfigNames(cfg); err != nil {
		return nil, err
	}
	if abs, err := filepath.Abs(cfg.Root); err == nil {
		cfg.Root = abs
	}
	return cfg, nil
}

// normalizeListen turns "9212" into ":9212" and strips the ",Dual" suffix.
func normalizeListen(spec string) string {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexByte(spec, ','); i >= 0 {
		spec = spec[:i]
	}
	if _, err := strconv.Atoi(spec); err == nil {
		return ":" + spec
	}
	return spec
}

// listenPort returns the port from the first listen spec, for display/QR use.
func (c *Config) listenPort() string {
	if len(c.Listen) == 0 {
		return "9212"
	}
	s := normalizeListen(c.Listen[0])
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		return s[i+1:]
	}
	return s
}
