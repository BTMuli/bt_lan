// Package fileshare implements the application pairing and file transport.
package fileshare

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/schollz/pake/v3"
)

const DefaultPort = 45840

type Config struct {
	Directory, DeviceID, ShareID string
	Writable                     bool
}
type handshake struct {
	pake    *pake.Pake
	expires time.Time
	ip      string
}
type attempts struct {
	count   int
	expires time.Time
}
type Server struct {
	root        *os.Root
	config      Config
	Certificate tls.Certificate
	Fingerprint string
	Code        string
	codeExpires time.Time
	mu          sync.Mutex
	pending     map[string]handshake
	tokens      map[string]struct{}
	attempts    map[string]attempts
}
type pairStart struct {
	ClientID string `json:"clientId"`
	Data     []byte `json:"data"`
}
type pairReply struct {
	Session string `json:"session"`
	Data    []byte `json:"data"`
}
type pairConfirm struct {
	Session string `json:"session"`
	Proof   []byte `json:"proof"`
}
type pairSuccess struct {
	Proof []byte `json:"proof"`
	Token string `json:"token"`
}
type Entry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size"`
}

func randomID() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func proof(key []byte, role, session string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("bt-lan-files-v1/" + role + "/" + session))
	return m.Sum(nil)
}
func identity(device, share, fingerprint string) []byte {
	return []byte("bt-lan-files-v1/" + device + "/" + share + "/" + fingerprint)
}

func New(config Config) (*Server, error) {
	root, err := os.OpenRoot(config.Directory)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Server, error) { root.Close(); return nil, err }
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fail(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "bt_lan"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fail(err)
	}
	code, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return fail(err)
	}
	fingerprint := sha256.Sum256(der)
	return &Server{root: root, config: config, Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, Fingerprint: hex.EncodeToString(fingerprint[:]), Code: fmt.Sprintf("%06d", code), codeExpires: time.Now().Add(10 * time.Minute), pending: make(map[string]handshake), tokens: make(map[string]struct{}), attempts: make(map[string]attempts)}, nil
}

func (s *Server) Close() error { return s.root.Close() }
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	server := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.Certificate}}}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err := server.Serve(tls.NewListener(listener, server.TLSConfig))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func jsonReply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func decode(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		http.Error(w, "无效请求", http.StatusBadRequest)
		return false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		http.Error(w, "无效请求", http.StatusBadRequest)
		return false
	}
	return true
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/pair/start" && r.Method == http.MethodPost {
		s.start(w, r)
		return
	}
	if r.URL.Path == "/pair/confirm" && r.Method == http.MethodPost {
		s.confirm(w, r)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		http.Error(w, "请先配对", http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	_, allowed := s.tokens[token]
	s.mu.Unlock()
	if !allowed {
		http.Error(w, "请先配对", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/session" && r.Method == http.MethodDelete {
		s.mu.Lock()
		delete(s.tokens, token)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	relative := r.URL.Query().Get("path")
	if relative == "" {
		relative = "."
	}
	if !fs.ValidPath(relative) || strings.ContainsAny(relative, "\\:\x00") {
		http.Error(w, "路径超出共享范围", http.StatusBadRequest)
		return
	}
	switch {
	case r.URL.Path == "/files" && r.Method == http.MethodGet:
		s.list(w, r, relative)
	case r.URL.Path == "/file" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		file, err := s.root.Open(relative)
		if err != nil {
			http.Error(w, "文件不可用", http.StatusNotFound)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.Error(w, "不是可读取的文件", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": info.Name()}))
		http.ServeContent(w, r, info.Name(), info.ModTime(), file)
	case r.URL.Path == "/file" && r.Method == http.MethodPut:
		if !s.config.Writable {
			http.Error(w, "共享为只读", http.StatusForbidden)
			return
		}
		// 只创建新文件，避免隐式覆盖发送端已有内容。
		file, err := s.root.OpenFile(relative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			http.Error(w, "文件已存在或目录不可写", http.StatusConflict)
			return
		}
		_, copyErr := io.Copy(file, http.MaxBytesReader(w, r.Body, 1<<40))
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			_ = s.root.Remove(relative)
			http.Error(w, "写入失败", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	default:
		http.Error(w, "不支持的操作", http.StatusMethodNotAllowed)
	}
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	var request pairStart
	if !decode(w, r, &request) {
		return
	}
	if len(request.ClientID) != 32 {
		http.Error(w, "无效设备标识", 400)
		return
	}
	if _, err := hex.DecodeString(request.ClientID); err != nil {
		http.Error(w, "无效设备标识", 400)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.After(s.codeExpires) {
		http.Error(w, "配对码已过期，请发送端停止后重新发布", http.StatusGone)
		return
	}
	for id, h := range s.pending {
		if now.After(h.expires) {
			delete(s.pending, id)
		}
	}
	for addr, a := range s.attempts {
		if now.After(a.expires) {
			delete(s.attempts, addr)
		}
	}
	a := s.attempts[ip]
	if a.expires.IsZero() {
		a.expires = now.Add(time.Minute)
	}
	if a.count >= 5 || len(s.pending) >= 32 || len(s.tokens) >= 64 || len(s.attempts) >= 128 {
		http.Error(w, "配对尝试过多，请稍后重试", http.StatusTooManyRequests)
		return
	}
	a.count++
	s.attempts[ip] = a
	p, err := pake.InitCurveWithIdentities([]byte(s.Code), 1, "p256", []byte(request.ClientID), identity(s.config.DeviceID, s.config.ShareID, s.Fingerprint))
	if err == nil {
		err = p.Update(request.Data)
	}
	if err != nil {
		http.Error(w, "配对失败", http.StatusForbidden)
		return
	}
	session := randomID()
	s.pending[session] = handshake{pake: p, expires: now.Add(30 * time.Second), ip: ip}
	jsonReply(w, pairReply{Session: session, Data: p.Bytes()})
}
func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	var request pairConfirm
	if !decode(w, r, &request) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.pending[request.Session]
	delete(s.pending, request.Session)
	if !ok || h.ip != ip || time.Now().After(h.expires) {
		http.Error(w, "配对请求已失效", http.StatusForbidden)
		return
	}
	key, err := h.pake.SessionKey()
	if err != nil || !hmac.Equal(request.Proof, proof(key, "client", request.Session)) {
		http.Error(w, "配对码不正确", http.StatusForbidden)
		return
	}
	if len(s.tokens) >= 64 {
		http.Error(w, "连接数已达上限", http.StatusTooManyRequests)
		return
	}
	token := randomID()
	s.tokens[token] = struct{}{}
	jsonReply(w, pairSuccess{Proof: proof(key, "server", request.Session), Token: token})
}
func (s *Server) list(w http.ResponseWriter, r *http.Request, relative string) {
	file, err := s.root.Open(relative)
	if err != nil {
		http.Error(w, "目录不可用", 404)
		return
	}
	defer file.Close()
	entries, err := file.ReadDir(2001)
	if err != nil && err != io.EOF {
		http.Error(w, "无法读取目录", 400)
		return
	}
	if len(entries) > 2000 {
		http.Error(w, "目录条目超过 2000 项，请使用更小的共享目录", http.StatusRequestEntityTooLarge)
		return
	}
	result := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		result = append(result, Entry{Name: entry.Name(), Path: path.Join(relative, entry.Name()), Directory: entry.IsDir(), Size: info.Size()})
	}
	jsonReply(w, result)
}
