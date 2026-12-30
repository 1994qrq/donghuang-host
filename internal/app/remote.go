package app

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Not every owner can open an SSH tunnel, so the console may also be reached
// from a browser at the server's address. One port serves both. Connections
// from this machine, which includes an SSH tunnel, stay as they were. Anything
// else must speak TLS and come in through the entrance, a path only the owner
// knows; without it every request gets the same bare 404. The management token
// is still required after that.
//
// The owner's choice lives in console.json next to the host configuration. It
// is written by root (deploy/linux/console-admin.py) and only read here. No
// file, or one that cannot be read safely, means this machine only.

type remoteAccess struct {
	Remote   bool   `json:"remote"`
	Entrance string `json:"entrance"`
}

const (
	remoteConnections = 64              // open at once from outside
	remotePerSource   = 16              // of which one address may hold this many
	remoteFirstByte   = 5 * time.Second // to say anything at all
	remoteCertLife    = 800 * 24 * time.Hour
	remoteCertRenew   = 60 * 24 * time.Hour
	remoteMisses      = 20 // wrong paths per address and minute
	remoteMissSources = 1024
	entranceCookie    = "dh_entrance"
)

var entranceShape = regexp.MustCompile(`^[A-Za-z0-9_-]{6,32}$`)

func loadRemote(path string) (remoteAccess, error) {
	var v remoteAccess
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return v, errors.New("console.json 不是普通文件或过大")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	if err = json.Unmarshal(b, &v); err != nil {
		return remoteAccess{}, err
	}
	if v.Remote && !entranceShape.MatchString(v.Entrance) {
		return remoteAccess{}, errors.New("安全入口格式无效")
	}
	return v, nil
}

// openConsole listens for the console. Whatever goes wrong with the outside
// half, the console on this machine must still come up.
func openConsole(listen, settings, data string) (net.Listener, remoteAccess, error) {
	remote, err := loadRemote(settings)
	if err != nil {
		log.Printf("公网访问设置无法读取，控制台只在本机打开: %v", err)
	}
	if remote.Remote {
		certs := &consoleCerts{dir: data}
		_, port, _ := net.SplitHostPort(listen)
		if _, err = certs.current(time.Now()); err == nil {
			// IPv4 only: the local tools prove who answers them through
			// /proc/net/tcp, where a dual-stack socket does not appear.
			var l net.Listener
			if l, err = net.Listen("tcp4", net.JoinHostPort("0.0.0.0", port)); err == nil {
				return newRemoteListener(l, certs), remote, nil
			}
		}
		log.Printf("公网访问没有打开，控制台只在本机打开: %v", err)
	}
	l, err := net.Listen("tcp", listen)
	return l, remoteAccess{}, err
}

func fromThisMachine(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// remoteListener hands local connections over untouched and outside ones only
// once they have started a TLS handshake.
type remoteListener struct {
	net.Listener
	tls   *tls.Config
	ready chan net.Conn
	done  chan struct{}
	once  sync.Once
	slots *slotCounter
	mu    sync.Mutex
	err   error
}

func newRemoteListener(l net.Listener, certs *consoleCerts) *remoteListener {
	r := &remoteListener{Listener: l, ready: make(chan net.Conn), done: make(chan struct{}), slots: &slotCounter{held: map[string]int{}}}
	r.tls = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return certs.current(time.Now())
	}}
	go r.run()
	return r
}

func (r *remoteListener) run() {
	for {
		c, err := r.Listener.Accept()
		if err != nil {
			var temporary interface{ Temporary() bool }
			if errors.As(err, &temporary) && temporary.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			r.mu.Lock()
			r.err = err
			r.mu.Unlock()
			r.Close()
			return
		}
		if fromThisMachine(c.RemoteAddr().String()) {
			r.hand(c)
			continue
		}
		source, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if !r.slots.take(source) {
			c.Close()
			continue
		}
		go r.admit(&slotConn{Conn: c, slots: r.slots, source: source})
	}
}

func (r *remoteListener) hand(c net.Conn) {
	select {
	case r.ready <- c:
	case <-r.done:
		c.Close()
	}
}

func (r *remoteListener) admit(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(remoteFirstByte))
	b := bufio.NewReaderSize(c, 4096)
	first, err := b.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if first[0] != 0x16 {
		redirectToTLS(c, b)
		return
	}
	_ = c.SetDeadline(time.Time{})
	r.hand(tls.Server(&readConn{Conn: c, r: b}, r.tls))
}

// redirectToTLS answers somebody who typed http://. The browser is sent to the
// same address over TLS and nothing else is said.
func redirectToTLS(c net.Conn, b *bufio.Reader) {
	defer c.Close()
	q, err := http.ReadRequest(bufio.NewReader(io.LimitReader(b, 8192)))
	if err != nil || (q.Method != http.MethodGet && q.Method != http.MethodHead) || !plainHost(q.Host) || !strings.HasPrefix(q.URL.Path, "/") {
		return
	}
	fmt.Fprintf(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", q.Host, q.URL.EscapedPath())
}

func plainHost(host string) bool {
	name, port, err := net.SplitHostPort(host)
	if err != nil || port == "" {
		return false
	}
	if _, err = netip.ParseAddr(name); err == nil {
		return true
	}
	return regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`).MatchString(name)
}

func (r *remoteListener) Accept() (net.Conn, error) {
	select {
	case c := <-r.ready:
		return c, nil
	case <-r.done:
		r.mu.Lock()
		err := r.err
		r.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (r *remoteListener) Close() error {
	err := net.ErrClosed
	r.once.Do(func() { close(r.done); err = r.Listener.Close() })
	return err
}

type slotCounter struct {
	mu    sync.Mutex
	total int
	held  map[string]int
}

func (s *slotCounter) take(source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= remoteConnections || s.held[source] >= remotePerSource {
		return false
	}
	s.total++
	s.held[source]++
	return true
}

func (s *slotCounter) release(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.held[source]--; s.held[source] <= 0 {
		delete(s.held, source)
	}
}

type slotConn struct {
	net.Conn
	slots  *slotCounter
	source string
	once   sync.Once
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.slots.release(c.source) })
	return err
}

type readConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *readConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// consoleCerts keeps a certificate made on this server. Nobody vouches for it,
// so a browser warns once; it still keeps the token off the wire in the clear.
type consoleCerts struct {
	dir  string
	mu   sync.Mutex
	cert *tls.Certificate
	ends time.Time
}

func (k *consoleCerts) current(now time.Time) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cert != nil && now.Add(remoteCertRenew).Before(k.ends) {
		return k.cert, nil
	}
	path := filepath.Join(k.dir, "console-tls.pem")
	if k.cert == nil {
		if b, err := os.ReadFile(path); err == nil && k.use(b) == nil && now.Add(remoteCertRenew).Before(k.ends) {
			return k.cert, nil
		}
	}
	b, err := newConsoleCert(now)
	if err == nil {
		tmp := path + ".new"
		_ = os.Remove(tmp)
		if err = os.WriteFile(tmp, b, 0600); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	if err == nil {
		err = k.use(b)
	}
	if err != nil && k.cert != nil && now.Before(k.ends) {
		return k.cert, nil
	}
	if err != nil {
		return nil, err
	}
	return k.cert, nil
}

func (k *consoleCerts) use(b []byte) error {
	pair, err := tls.X509KeyPair(b, b)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	k.cert, k.ends = &pair, leaf.NotAfter
	return nil
}

func newConsoleCert(now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	// The name says nothing about what runs here.
	t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(remoteCertLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...), nil
}

// remoteGate stands in front of the console for everybody who is not on this
// machine. local is the Host the console expects from a local connection.
func remoteGate(remote remoteAccess, token, local string, console http.Handler) http.Handler {
	if !remote.Remote {
		return console
	}
	// Tied to the token and the entrance: changing either ends every visit.
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("console-entrance:" + remote.Entrance))
	pass := hex.EncodeToString(mac.Sum(nil))
	misses := &missCounter{seen: map[string]int{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && fromThisMachine(r.RemoteAddr) {
			console.ServeHTTP(w, r)
			return
		}
		source, _, _ := net.SplitHostPort(r.RemoteAddr)
		if r.TLS == nil {
			closedDoor(w)
			return
		}
		if c, err := r.Cookie(entranceCookie); err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(pass)) == 1 {
			// A browser on a slow line needs longer than a local one.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute))
			inside := r.Clone(r.Context())
			inside.Host = local
			console.ServeHTTP(w, inside)
			return
		}
		knocked := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if misses.allowed(source, time.Now()) && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			subtle.ConstantTimeCompare([]byte(knocked), []byte(remote.Entrance)) == 1 {
			http.SetCookie(w, &http.Cookie{Name: entranceCookie, Value: pass, Path: "/", MaxAge: 30 * 24 * 3600, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		misses.add(source, time.Now())
		closedDoor(w)
	})
}

func closedDoor(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	http.Error(w, "404 page not found", http.StatusNotFound)
}

// missCounter slows down somebody trying paths. The entrance itself is what
// keeps them out, so a full table simply starts over.
type missCounter struct {
	mu    sync.Mutex
	since time.Time
	seen  map[string]int
}

func (m *missCounter) fresh(now time.Time) {
	if now.Sub(m.since) >= time.Minute || len(m.seen) >= remoteMissSources {
		m.since, m.seen = now, map[string]int{}
	}
}

func (m *missCounter) allowed(source string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fresh(now)
	return m.seen[source] < remoteMisses
}

func (m *missCounter) add(source string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fresh(now)
	m.seen[source]++
}
