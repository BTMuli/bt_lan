package fileshare

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/schollz/pake/v3"
)

type ConnectConfig struct {
	Host, Fingerprint, DeviceID, ShareID, ClientID, Code string
	Port                                                 int
}
type Client struct {
	http     *http.Client
	endpoint string
	token    string
}

func Connect(ctx context.Context, config ConnectConfig) (*Client, error) {
	// The ephemeral certificate is pinned here, then authenticated by the
	// certificate-bound PAKE exchange and mutual key confirmation below.
	transport := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("缺少设备证书")
		}
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != config.Fingerprint {
			return errors.New("设备证书已变化，请重新查找并配对")
		}
		return nil
	}}}
	client := &Client{http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, endpoint: "https://" + net.JoinHostPort(config.Host, fmt.Sprint(config.Port))}
	success := false
	defer func() {
		if !success {
			transport.CloseIdleConnections()
		}
	}()
	p, err := pake.InitCurveWithIdentities([]byte(config.Code), 0, "p256", []byte(config.ClientID), identity(config.DeviceID, config.ShareID, config.Fingerprint))
	if err != nil {
		return nil, err
	}
	var reply pairReply
	if err := client.post(ctx, "/pair/start", pairStart{ClientID: config.ClientID, Data: p.Bytes()}, &reply); err != nil {
		return nil, err
	}
	if err := p.Update(reply.Data); err != nil {
		return nil, errors.New("配对码不正确或设备身份不匹配")
	}
	key, err := p.SessionKey()
	if err != nil {
		return nil, err
	}
	var paired pairSuccess
	if err := client.post(ctx, "/pair/confirm", pairConfirm{Session: reply.Session, Proof: proof(key, "client", reply.Session)}, &paired); err != nil {
		return nil, err
	}
	if !hmac.Equal(paired.Proof, proof(key, "server", reply.Session)) || len(paired.Token) != 64 {
		return nil, errors.New("设备身份确认失败")
	}
	client.token = paired.Token
	success = true
	return client, nil
}
func (c *Client) post(ctx context.Context, endpoint string, value, reply any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("配对失败：%s", strings.TrimSpace(string(message)))
	}
	return json.NewDecoder(io.LimitReader(response.Body, 32<<10)).Decode(reply)
}
func (c *Client) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodDelete, c.endpoint+"/session", nil)
	request.Header.Set("Authorization", "Bearer "+c.token)
	if response, err := c.http.Do(request); err == nil {
		response.Body.Close()
	}
	c.http.CloseIdleConnections()
}

// Gateway keeps remote session credentials inside bt_lan and exposes a random,
// loopback-only URL for the application's browser/download/player clients.
func (c *Client) Gateway(ctx context.Context, ready func(string)) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	prefix := "/" + randomID()
	remote, _ := url.Parse(c.endpoint)
	proxy := httputil.NewSingleHostReverseProxy(remote)
	proxy.Transport = c.http.Transport
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
		r.URL.RawPath = ""
		director(r)
		r.Host = remote.Host
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "连接已中断，请重新配对", http.StatusBadGateway)
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != listener.Addr().String() || r.Header.Get("Origin") != "" || !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		endpoint := strings.TrimPrefix(r.URL.Path, prefix)
		if endpoint != "/files" && endpoint != "/file" {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	ready("http://" + listener.Addr().String() + prefix)
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
