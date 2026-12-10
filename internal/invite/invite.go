// Package invite exchanges SMB credentials once over pinned TLS. It never
// receives file requests and is not involved in subsequent SMB traffic.
package invite

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
)

const (
	Port     = 45840
	lifetime = 5 * time.Minute
	prefix   = "BTLAN1-"
)

type Credential struct {
	User     string `json:"user"`
	Password string `json:"password"`
}
type Invitation struct {
	Host   string `json:"host"`
	Share  string `json:"share"`
	Secret []byte `json:"secret"`
	Pin    []byte `json:"pin"`
}

// Serve releases one credential to the bearer of the invitation within five
// minutes. The separate confirm function runs only on the sender.
func Serve(ctx context.Context, listener net.Listener, share string, announce func(Invitation) error, confirm func(context.Context) (Credential, error)) error {
	defer listener.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter:    now.Add(lifetime + time.Minute),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(der)
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	expires := now.Add(lifetime)
	redeemed := make(chan struct{}, 1)
	var mu sync.Mutex
	used := false
	server := &http.Server{
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 3 * time.Minute, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 4096,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, err := netip.ParseAddrPort(r.RemoteAddr)
			if err != nil || !discovery.IsLAN(ip.Addr()) ||
				r.Method != http.MethodPost || r.URL.Path != "/redeem" || r.ContentLength != 0 {
				http.NotFound(w, r)
				return
			}
			want := "Bearer " + base64.RawURLEncoding.EncodeToString(secret)
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
				http.Error(w, "invalid invitation", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			if used || !time.Now().Before(expires) {
				mu.Unlock()
				http.Error(w, "expired or used invitation", http.StatusGone)
				return
			}
			// Reserve before provisioning, so concurrent requests cannot create
			// two local accounts. Each approval can be consumed at most once.
			used = true
			mu.Unlock()
			credential, err := confirm(ctx)
			if err != nil {
				http.Error(w, "sender did not approve the SMB account", http.StatusForbidden)
			} else {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_ = json.NewEncoder(w).Encode(credential)
			}
			redeemed <- struct{}{}
		}),
	}
	defer server.Close()
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err := announce(Invitation{Share: share, Secret: secret, Pin: digest[:]}); err != nil {
		return err
	}
	result := make(chan error, 1)
	go func() { result <- server.Serve(tlsListener) }()
	timeout := time.NewTimer(time.Until(expires))
	defer timeout.Stop()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timeout.C:
		return errors.New("授权码已过期")
	case <-redeemed:
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return server.Shutdown(stop)
	}
}

// Code binds the invitation to a LAN address and to this ephemeral TLS key.
func (i Invitation) Code() string {
	data, _ := json.Marshal(i)
	return prefix + base64.RawURLEncoding.EncodeToString(data)
}

func Redeem(ctx context.Context, code, port, expectedHost, expectedShare string) (Invitation, Credential, error) {
	var i Invitation
	var credential Credential
	if len(code) > 1024 || !strings.HasPrefix(code, prefix) {
		return i, credential, errors.New("无效的 SMB 授权码")
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, prefix))
	if err != nil || json.Unmarshal(data, &i) != nil ||
		len(i.Pin) != sha256.Size || len(i.Secret) != 24 || !discovery.ValidShareName(i.Share) {
		return i, credential, errors.New("无效的 SMB 授权码")
	}
	if i.Host != expectedHost || i.Share != expectedShare {
		return i, credential, errors.New("授权码与所选 SMB 共享不匹配")
	}
	address, err := netip.ParseAddr(i.Host)
	if err != nil || !discovery.IsLAN(address) {
		return i, credential, errors.New("不是本地网络地址")
	}
	transport := &http.Transport{}
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The user-supplied invite carries a SHA-256 certificate pin. Reject
		// any other certificate before transmitting the bearer secret.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 {
				return errors.New("invalid sender certificate")
			}
			cert := state.PeerCertificates[0]
			digest := sha256.Sum256(cert.Raw)
			now := time.Now()
			if subtle.ConstantTimeCompare(digest[:], i.Pin) != 1 || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("sender certificate does not match invitation")
			}
			return nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(i.Host, port)+"/redeem", nil)
	if err != nil {
		return i, credential, err
	}
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(i.Secret))
	response, err := client.Do(request)
	if err != nil {
		return i, credential, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return i, credential, errors.New("授权码不可用，或发送端未批准")
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 2048)).Decode(&credential); err != nil {
		return i, Credential{}, errors.New("无效的 SMB 授权响应")
	}
	if credential.User == "" || credential.Password == "" || len(credential.User) > 128 || len(credential.Password) > 128 ||
		strings.ContainsRune(credential.User, 0) || strings.ContainsRune(credential.Password, 0) {
		return i, Credential{}, errors.New("无效的 SMB 授权响应")
	}
	return i, credential, nil
}
