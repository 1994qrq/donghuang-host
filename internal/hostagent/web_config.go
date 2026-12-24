package hostagent

import (
	"context"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Reading a web server's configuration the way the server does: starting from
// its main file, following every include where it stands, with a relative name
// taken from the server's own directory. An include inside a site belongs to
// that site; it is not a missing site, and an empty file is not an unreadable
// one. A panel writes several such empty files for every site it creates.

// siteReader hands out configuration text within one budget and keeps what it
// could not read.
type siteReader struct {
	ctx     context.Context
	root    string
	base    string            // what a relative name is relative to
	vars    map[string]string // ${NAME} in Apache files
	files   int
	bytes   int64
	spent   int64 // work done on includes, however often a file is named
	cache   map[string]*string
	gaps    []string
	limited bool
}

func newSiteReader(ctx context.Context, root string) *siteReader {
	return &siteReader{ctx: ctx, root: root, bytes: webSurfaceMaxBytes, vars: map[string]string{}, cache: map[string]*string{}}
}

func (r *siteReader) gap(text string) {
	if len(r.gaps) >= webSurfaceMaxListed {
		r.limited = true
		return
	}
	r.gaps = appendString(r.gaps, text)
}

func (r *siteReader) text(name string) (string, bool) {
	if body, ok := r.cache[name]; ok {
		if body == nil {
			return "", false
		}
		return *body, true
	}
	if r.ctx.Err() != nil || r.files >= webSurfaceMaxFiles || r.bytes <= 0 {
		r.limited = true
		return "", false
	}
	r.files++
	r.cache[name] = nil
	data, err := r.file(name, min(r.bytes, webSurfaceMaxFile))
	if err != nil {
		return "", false
	}
	r.bytes -= int64(len(data))
	body := string(data)
	r.cache[name] = &body
	return body, true
}

// plain is text without the difference between empty and unreadable.
func (r *siteReader) plain(name string) string {
	body, _ := r.text(name)
	return body
}

// file follows a link only while it stays among the server's own files, as
// sites-enabled and mods-enabled do. A link that leads elsewhere on the host is
// left unread and reported.
func (r *siteReader) file(name string, limit int64) ([]byte, error) {
	fs, err := os.OpenRoot(r.root)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	target := resolveHost(fs, name, true)
	if target == name {
		return sensorRead(r.root, name, limit)
	}
	for _, dir := range []string{r.base, path.Dir(name), "/usr/share/nginx/modules-available"} {
		if dir != "" && strings.HasPrefix(target, strings.TrimSuffix(dir, "/")+"/") {
			return sensorRead(r.root, target, limit)
		}
	}
	return nil, os.ErrPermission
}

// included lists the files an include names.
func (r *siteReader) included(from, target string) []string {
	if target == "" || strings.Contains(target, "$") || !path.IsAbs(target) && r.base == "" {
		r.gap("站点配置引用路径无法确认：" + from)
		return nil
	}
	if !path.IsAbs(target) {
		target = path.Join(r.base, target)
	}
	complete := true
	names := sensorGlobLimited(r.root, target, webSurfaceMaxFiles, &complete)
	if !complete {
		r.gap("站点配置目录无法完整列举：" + path.Dir(target))
	}
	return names
}

// charge counts work rather than files: a few small files that include each
// other in turn are read once each and expanded thousands of times.
func (r *siteReader) charge(work int) bool {
	if r.spent += int64(work); r.ctx.Err() != nil || r.spent > webSurfaceMaxWork {
		r.limited = true
	}
	return !r.limited
}

// each runs over the text of every file an include names.
func (r *siteReader) each(from, target string, open map[string]bool, run func(name, body string)) {
	if !r.charge(2 << 10) {
		return
	}
	for _, name := range r.included(from, target) {
		if open[name] || len(open) > 8 {
			continue
		}
		body, ok := r.text(name)
		if !ok {
			if r.limited {
				return
			}
			r.gap("站点引用配置无法读取：" + name)
			continue
		}
		if !r.charge(len(body)) {
			return
		}
		open[name] = true
		run(name, body)
		delete(open, name)
	}
}

// logFile is where a configured log really lies. /etc/httpd/logs is a link, and
// the log reader knows the file by the place the link leads to.
func (r *siteReader) logFile(raw, prefix string) string {
	if raw = strings.Trim(raw, `"'`); raw != "" && !path.IsAbs(raw) && prefix != "" && !strings.ContainsAny(raw, "|:$") {
		raw = path.Join(prefix, raw)
	}
	p := cleanRoot(raw)
	if p == "" {
		return ""
	}
	fs, err := os.OpenRoot(r.root)
	if err != nil {
		return p
	}
	defer fs.Close()
	return resolveHost(fs, p, true)
}

// webLocationLog is a part of a site whose requests are logged somewhere other
// than in the site's own log. An empty Log means nowhere.
type webLocationLog struct {
	Location string `json:"location"`
	Log      string `json:"log,omitempty"`
}

// foundSite is a site while its file is still being read. Whether it logs is
// known only at the end: a site without a log of its own uses the server's.
type foundSite struct {
	webSurface
	logs   [][]string
	within string // the first directory that only a location names
	// passes are the locations that hand requests to a program, quiet those for
	// pictures and styles that write no log.
	passes, quiet []string
	// allowed are the addresses let in before the site turns away all others.
	allowed []string
	denies  bool
	opened  bool // a part of the site has access rules of its own
}

// A site that only sends visitors elsewhere, or turns them away, has nothing
// in it to attack.
func (f *foundSite) empty() bool {
	return len(f.Names) == 0 && f.Root == "" && !f.Files && len(f.Backends) == 0
}

func (f *foundSite) part(where, log string) {
	for _, have := range f.LocationLogs {
		if have.Location == where {
			return
		}
	}
	if len(f.LocationLogs) < 16 {
		f.LocationLogs = append(f.LocationLogs, webLocationLog{Location: clipRunes(where, 80), Log: log})
	}
}

// settle turns the log directives that apply to the site into its log files.
func (f *foundSite) settle(r *siteReader, inherited [][]string, prefix string) webSurface {
	logs := f.logs
	if len(logs) == 0 {
		logs = inherited
	}
	if f.Root == "" {
		f.Root = f.within
	}
	// A picture by name only: /login.php/a.css is answered by the program.
	for _, where := range f.quiet {
		if stringIn(f.passes, where) {
			f.part(where, "")
		}
	}
	off := false
	for _, log := range logs {
		if log[0] == "off" || log[0] == "/dev/null" {
			off = true
			continue
		}
		if p := r.logFile(log[0], prefix); p != "" {
			f.AccessLogs = appendString(f.AccessLogs, p)
		}
		for _, option := range log[1:] {
			if strings.HasPrefix(option, "if=") || strings.HasPrefix(option, "env=") || strings.HasPrefix(option, "expr=") {
				f.part(option, "")
			}
		}
	}
	if off && len(f.AccessLogs) == 0 {
		f.LogState = "disabled"
	}
	kept := f.LocationLogs[:0]
	for _, part := range f.LocationLogs {
		if part.Log != "" {
			part.Log = r.logFile(part.Log, prefix)
		}
		if part.Log == "" || !stringIn(f.AccessLogs, part.Log) {
			kept = append(kept, part)
		}
	}
	if f.LocationLogs = kept; len(kept) == 0 {
		f.LocationLogs = nil
	}
	return f.webSurface
}

func readSites(kind, file, text string, r *siteReader) []webSurface {
	switch kind {
	case "nginx":
		r.base = path.Dir(file)
		s := &nginxScan{r: r, file: file, open: map[string]bool{file: true}, answers: map[uint16]*foundSite{}}
		if path.Base(r.base) == "conf" {
			s.prefix = path.Dir(r.base) // PREFIX/conf/nginx.conf
		}
		s.run(text)
		return s.result()
	case "apache":
		r.base = strings.TrimSuffix(path.Dir(file), "/conf")
		s := &apacheScan{r: r, file: file, open: map[string]bool{file: true}}
		s.variables()
		s.run(text)
		return s.result()
	}
	return nil
}

// nginxScan keeps the blocks it is in, so that a server under stream is not a
// site and a location's directives are not the site's.
type nginxScan struct {
	r     *siteReader
	file  string
	open  map[string]bool
	stack []string
	site  *foundSite
	depth int // len(stack) directly inside site
	// prefix is the directory a name in the configuration is relative to.
	prefix string
	sites  []*foundSite
	logs   [][]string // what a site without its own access_log uses
	// answers is the site that takes a port's requests for unknown names.
	answers map[uint16]*foundSite
}

func (s *nginxScan) result() []webSurface {
	out := []webSurface{}
	for _, site := range s.sites {
		if len(site.ListenPorts) == 0 && len(site.ListenEndpoints) == 0 {
			site.ListenPorts = []uint16{80}
		}
		for _, port := range site.ListenPorts {
			if s.answers[port] == nil {
				s.answers[port] = site
			}
		}
	}
	for _, site := range s.sites {
		site.LocalOnly = s.localOnly(site)
		out = append(out, site.settle(s.r, s.logs, s.prefix))
	}
	return out
}

// localOnly is decided by who can reach the site, not by its name: whoever asks
// for "localhost" by name gets the site of that name from anywhere.
func (s *nginxScan) localOnly(site *foundSite) bool {
	named := slices.ContainsFunc(site.Names, func(name string) bool { return name != "_" })
	foreign := slices.ContainsFunc(site.Names, func(name string) bool { return name != "_" && !loopbackName(name) })
	if len(site.ListenEndpoints) > 0 && !foreign && !slices.ContainsFunc(site.ListenEndpoints, func(address string) bool { return !loopbackName(address) }) {
		return true // a tunnel may lead to a site with a name of its own
	}
	if site.denies && !site.opened && !slices.ContainsFunc(site.allowed, func(address string) bool { return !loopbackName(address) }) {
		return true
	}
	// A panel asks for the state of its services under a name of this machine
	// and leaves the door open. There is nothing else behind it.
	return named && !foreign && !site.Files &&
		!slices.ContainsFunc(site.passes, func(where string) bool { return !statusPage.MatchString(where) }) &&
		!slices.ContainsFunc(site.ListenPorts, func(port uint16) bool { return s.answers[port] == site })
}

var statusPage = regexp.MustCompile(`(?i)[/|(](?:\w+_)?(?:status|ping|healthz?)\)?\$?$`)

func loopbackName(name string) bool {
	return name == "localhost" || name == "::1" || strings.HasPrefix(name, "127.") || strings.HasPrefix(name, "[::1]") || strings.HasPrefix(name, "localhost:")
}

func (s *nginxScan) run(text string) {
	nginxTokens(text, func(mark byte, value string) {
		switch mark {
		case '{':
			parent := ""
			if len(s.stack) > 0 {
				parent = s.stack[len(s.stack)-1]
			}
			s.stack = append(s.stack, value)
			if s.site == nil && value == "server" && (parent == "" || parent == "http") {
				s.site, s.depth = &foundSite{webSurface: webSurface{Server: "nginx", Config: s.file}}, len(s.stack)
			}
		case '}':
			if len(s.stack) == 0 {
				return
			}
			if s.site != nil && len(s.stack) == s.depth {
				if !s.site.empty() {
					s.sites = append(s.sites, s.site)
				}
				s.site = nil
			}
			s.stack = s.stack[:len(s.stack)-1]
		default:
			if fields := strings.Fields(value); len(fields) > 1 {
				s.directive(fields[0], fields[1:])
			}
		}
	})
}

func (s *nginxScan) directive(name string, args []string) {
	for i := range args {
		args[i] = strings.Trim(args[i], `"'`)
	}
	if name == "include" {
		if len(s.stack) > 0 && s.site == nil && s.stack[0] != "http" {
			return // stream, events: nothing there is a website
		}
		s.r.each(s.file, args[0], s.open, func(name, body string) {
			// A broken file must not leave the reader inside its blocks.
			from, blocks, site := s.file, len(s.stack), s.site
			if site == nil {
				s.file = name
			}
			s.run(body)
			s.file, s.site = from, site
			s.stack = s.stack[:min(len(s.stack), blocks)]
		})
		return
	}
	if s.site == nil {
		if name == "access_log" && (len(s.stack) == 0 || len(s.stack) == 1 && s.stack[0] == "http") {
			s.logs = append(s.logs, args)
		}
		return
	}
	if len(s.stack) > s.depth {
		s.inLocation(name, args)
		return
	}
	switch name {
	case "access_log":
		s.site.logs = append(s.site.logs, args)
	case "server_name":
		s.site.Names = appendNames(s.site.Names, strings.Join(args, " "))
	case "root":
		s.site.Files = true
		if s.site.Root == "" {
			s.site.Root = s.directory(args[0])
		}
	case "listen":
		s.listen(args[0], args[1:])
	case "allow":
		if !s.site.denies {
			s.site.allowed = append(s.site.allowed, args[0])
		}
	case "deny":
		s.site.denies = s.site.denies || args[0] == "all"
	case "satisfy":
		s.site.opened = s.site.opened || args[0] == "any"
	}
}

// inLocation takes from a part of a site what says something about the whole:
// that there are files or a program behind it, and what is not logged.
func (s *nginxScan) inLocation(name string, args []string) {
	where := s.location()
	switch name {
	case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass":
		s.site.Backends = appendNames(s.site.Backends, args[0])
		s.site.passes = appendString(s.site.passes, where)
	case "access_log":
		off := args[0] == "off" || args[0] == "/dev/null"
		switch {
		case staticFilesOnly(where):
			if off {
				s.site.quiet = appendString(s.site.quiet, where)
			}
		case off:
			s.site.part(where, "")
		default:
			s.site.part(where, args[0])
		}
	case "root", "alias":
		if strings.HasPrefix(where, "=") {
			return // one file, such as an error page
		}
		s.site.Files = true
		if s.site.within == "" {
			s.site.within = s.directory(args[0])
		}
	case "allow", "deny", "satisfy":
		s.site.opened = s.site.opened || name != "deny" || args[0] != "all"
	}
}

func (s *nginxScan) location() string {
	for i := len(s.stack) - 1; i >= s.depth; i-- {
		if rest, ok := strings.CutPrefix(s.stack[i], "location"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return s.stack[len(s.stack)-1]
}

// directory is where a site's files are. A relative name is known only when the
// configuration lies inside the server's own directory.
func (s *nginxScan) directory(raw string) string {
	if !path.IsAbs(raw) && s.prefix != "" && !strings.Contains(raw, "$") {
		raw = path.Join(s.prefix, raw)
	}
	return cleanRoot(raw)
}

func (s *nginxScan) listen(address string, options []string) {
	if strings.ContainsAny(address, "$/") || strings.HasPrefix(address, "unix:") || len(address) > 128 || len(s.site.ListenEndpoints) >= 16 {
		return
	}
	s.site.ListenEndpoints = appendString(s.site.ListenEndpoints, address)
	port, err := strconv.ParseUint(address[strings.LastIndexByte(address, ':')+1:], 10, 16)
	if err != nil {
		port = 80 // an address without a port
	}
	if port > 0 && !containsPort(s.site.ListenPorts, uint16(port)) {
		s.site.ListenPorts = append(s.site.ListenPorts, uint16(port))
	}
	if stringIn(options, "default_server") || stringIn(options, "default") {
		s.answers[uint16(port)] = s.site
	}
}

var (
	staticFile   = regexp.MustCompile(`(?i)\.(?:avif|bmp|css|eot|gif|ico|jpe?g|js|map|mjs|otf|png|svg|swf|ttf|txt|webp|woff2?)$`)
	staticProbes = []string{"/a.js", "/a.css", "/a.png", "/a.jpg", "/a.gif", "/a.ico", "/a.svg", "/a.woff", "/a.woff2", "/a.ttf", "/a.txt", "/a.swf"}
	livingProbes = []string{"/", "/a", "/a/", "/index.php", "/a.php", "/wp-login.php", "/admin/login", "/api/v1/a", "/a.jsp", "/a.asp", "/a.aspx", "/a.cgi", "/a.do", "/a.action", "/a.html", "/a.json", "/a.zip", "/a.sql", "/.env", "/.git/config"}
)

// staticFilesOnly tells whether a location takes nothing but pictures, styles
// and the like. Leaving those out of the log hides no attack, and a panel does
// it for every site. The pattern is tried on sample paths instead of being
// taken apart.
func staticFilesOnly(location string) bool {
	how, what, found := strings.Cut(location, " ")
	if !found {
		return false
	}
	what = strings.Trim(strings.TrimSpace(what), `"'`)
	switch how {
	case "=":
		return staticFile.MatchString(what)
	case "~", "~*":
		if how == "~*" {
			what = "(?i)" + what
		}
		re, err := regexp.Compile(what)
		if err != nil {
			return false
		}
		for _, p := range livingProbes {
			if re.MatchString(p) {
				return false
			}
		}
		for _, p := range staticProbes {
			if re.MatchString(p) {
				return true
			}
		}
	}
	return false
}

// nginxTokens splits a configuration into block openings, directives and block
// ends, on one line each however they were written. It is deliberately literal:
// it counts braces and skips comments and quoted strings, which is enough to
// keep two neighbouring sites apart without pretending to be a full parser.
func nginxTokens(text string, emit func(mark byte, value string)) {
	var directive strings.Builder
	flush := func(mark byte) {
		value := strings.TrimSpace(directive.String())
		directive.Reset()
		emit(mark, value)
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			directive.WriteByte(' ')
		case '"', '\'':
			quote := text[i]
			directive.WriteByte(quote)
			for i++; i < len(text) && text[i] != quote; i++ {
				if text[i] == '\\' {
					directive.WriteByte('\\')
					i++
					if i == len(text) {
						return
					}
				}
				if text[i] == '\n' || text[i] == '\r' || text[i] == ';' {
					directive.WriteByte(' ')
				} else {
					directive.WriteByte(text[i])
				}
			}
			directive.WriteByte(quote)
		case '\\':
			directive.WriteByte('\\')
			i++
			if i < len(text) && text[i] != '\n' && text[i] != '\r' {
				directive.WriteByte(text[i])
			}
		case ';', '}':
			flush(text[i])
		case '{':
			if i > 0 && text[i-1] == '$' {
				end := strings.IndexByte(text[i:], '}')
				if end < 0 {
					return
				}
				directive.WriteString(text[i : i+end+1])
				i += end
				continue
			}
			flush('{')
		case '\r', '\n':
			directive.WriteByte(' ')
		default:
			directive.WriteByte(text[i])
		}
	}
}

// apacheScan reads line by line. Directives outside every VirtualHost make up
// the main server, which is a site only when there is no VirtualHost at all.
type apacheScan struct {
	r      *siteReader
	file   string
	open   map[string]bool
	main   foundSite
	site   *foundSite
	sites  []*foundSite
	listen []string
}

var (
	apacheExport   = regexp.MustCompile(`(?m)^\s*export\s+([A-Z_]+)=([^\s#]+)`)
	apacheVariable = regexp.MustCompile(`\$\{[^}]*\}`)
)

const (
	apacheMaxValue = 1 << 10
	apacheMaxLine  = 64 << 10
)

// Debian keeps the log directory in a shell file that the start script reads.
func (s *apacheScan) variables() {
	if s.r.base != "/etc/apache2" {
		return
	}
	for _, m := range apacheExport.FindAllStringSubmatch(s.r.plain("/etc/apache2/envvars"), 32) {
		s.r.vars[m[1]] = strings.Trim(strings.ReplaceAll(m[2], "$SUFFIX", ""), `"'`)
	}
}

func (s *apacheScan) run(text string) {
	text = strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(text)
	for _, line := range strings.Split(text, "\n") {
		if args := s.fields(line); len(args) > 0 {
			s.directive(strings.ToLower(args[0]), args[1:])
		}
	}
}

func (s *apacheScan) fields(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return nil
	}
	if strings.Contains(line, "${") {
		grown := len(line)
		line = apacheVariable.ReplaceAllStringFunc(line, func(use string) string {
			value, known := s.r.vars[use[2:len(use)-1]]
			if !known {
				return use
			}
			if grown += len(value); grown > apacheMaxLine {
				return ""
			}
			return value
		})
		if grown > apacheMaxLine {
			s.r.gap("站点引用配置无法读取：" + s.file)
			return nil
		}
	}
	out, quote, field := []string{}, byte(0), strings.Builder{}
	end := func() {
		if field.Len() > 0 {
			out = append(out, field.String())
			field.Reset()
		}
	}
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			field.WriteByte(c)
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t':
			end()
		default:
			field.WriteByte(c)
		}
	}
	end()
	return out
}

func (s *apacheScan) directive(name string, args []string) {
	site := s.site
	if site == nil {
		site = &s.main
	}
	switch name {
	case "<virtualhost":
		s.site = &foundSite{webSurface: webSurface{Server: "apache", Config: s.file}}
		for _, address := range args {
			s.address(s.site, strings.TrimSuffix(address, ">"))
		}
		return
	case "</virtualhost>":
		if s.site != nil && !s.site.empty() {
			s.sites = append(s.sites, s.site)
		}
		s.site = nil
		return
	}
	if len(args) == 0 {
		return
	}
	switch name {
	case "serverroot":
		if path.IsAbs(args[0]) {
			s.r.base = path.Clean(args[0])
		}
	case "define":
		// An over-long value stays unknown; a path that uses it is a gap.
		if delete(s.r.vars, args[0]); len(args) > 1 && len(args[1]) <= apacheMaxValue {
			s.r.vars[args[0]] = args[1]
		}
	case "include", "includeoptional":
		s.r.each(s.file, args[0], s.open, func(name, body string) {
			from, at := s.file, s.site
			s.file = name
			s.run(body)
			s.file, s.site = from, at
		})
	case "listen":
		s.listen = appendString(s.listen, args[0])
	case "servername", "serveralias":
		site.Names = appendNames(site.Names, strings.Join(args, " "))
	case "documentroot":
		if site.Files = true; !path.IsAbs(args[0]) {
			args[0] = path.Join(s.r.base, args[0])
		}
		site.Root = cleanRoot(args[0])
		if s.site == nil {
			site.Config = s.file
		}
	case "customlog", "transferlog":
		site.logs = append(site.logs, args)
	case "proxypass", "proxypassmatch":
		for _, arg := range args {
			if strings.Contains(arg, "://") {
				site.Backends = appendNames(site.Backends, arg)
			}
		}
	}
}

func (s *apacheScan) address(site *foundSite, address string) {
	if address == "" || len(address) > 128 || len(site.ListenEndpoints) >= 16 {
		return
	}
	site.ListenEndpoints = appendString(site.ListenEndpoints, address)
	port, err := strconv.ParseUint(address[strings.LastIndexByte(address, ':')+1:], 10, 16)
	if err == nil && port > 0 && !containsPort(site.ListenPorts, uint16(port)) {
		site.ListenPorts = append(site.ListenPorts, uint16(port))
	}
}

func (s *apacheScan) result() []webSurface {
	sites := s.sites
	if len(sites) == 0 && s.main.Root != "" {
		s.main.Server = "apache"
		sites = []*foundSite{&s.main}
	}
	out := []webSurface{}
	for _, site := range sites {
		if len(site.ListenPorts) == 0 {
			for _, address := range s.listen {
				s.address(site, address)
			}
		}
		inherited := s.main.logs
		if site == &s.main {
			inherited = nil
		}
		out = append(out, site.settle(s.r, inherited, s.r.base))
	}
	return out
}
