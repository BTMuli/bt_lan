package fileshare

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, writable bool) (*Server, *httptest.Server, ConnectConfig) {
	t.Helper()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "episode.mkv"), []byte("abcdefgh"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Directory: directory, DeviceID: strings.Repeat("a", 32), ShareID: strings.Repeat("b", 32), Writable: writable})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	server := httptest.NewUnstartedServer(s)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{s.Certificate}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	address, _ := url.Parse(server.URL)
	host, port, _ := net.SplitHostPort(address.Host)
	number, _ := strconv.Atoi(port)
	return s, server, ConnectConfig{Host: host, Port: number, Fingerprint: s.Fingerprint, DeviceID: s.config.DeviceID, ShareID: s.config.ShareID, ClientID: strings.Repeat("c", 32), Code: s.Code}
}

func request(t *testing.T, c *Client, method, relative, body string) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, c.endpoint+relative, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.http.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestPairingFilesRangesAndReadOnly(t *testing.T) {
	_, server, config := fixture(t, false)
	server.Client().Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	unauthenticated, err := server.Client().Get(server.URL + "/files")
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated.Body.Close()
	if unauthenticated.StatusCode != 401 {
		t.Fatal("unauthenticated file access")
	}
	c, err := Connect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	response := request(t, c, "GET", "/files", "")
	var files []Entry
	err = json.NewDecoder(response.Body).Decode(&files)
	response.Body.Close()
	if err != nil || len(files) != 1 || files[0].Name != "episode.mkv" {
		t.Fatalf("bad file listing: %v %+v", err, files)
	}
	r, _ := http.NewRequest("GET", c.endpoint+"/file?path=episode.mkv", nil)
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Range", "bytes=2-5")
	response, err = c.http.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 206 || string(data) != "cdef" {
		t.Fatalf("range unsupported: %d %s", response.StatusCode, data)
	}
	response = request(t, c, "PUT", "/file?path=new.mkv", "file")
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("readonly share allowed upload")
	}
}

func TestWrongCodeCertificateAndExpiredCode(t *testing.T) {
	s, _, config := fixture(t, true)
	wrong := config
	wrong.Code = "wrong"
	if c, err := Connect(context.Background(), wrong); err == nil {
		c.Close()
		t.Fatal("wrong pairing code accepted")
	}
	wrong = config
	wrong.Fingerprint = strings.Repeat("0", 64)
	if c, err := Connect(context.Background(), wrong); err == nil {
		c.Close()
		t.Fatal("wrong certificate accepted")
	}
	s.mu.Lock()
	s.codeExpires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if c, err := Connect(context.Background(), config); err == nil {
		c.Close()
		t.Fatal("expired code accepted")
	}
}

func TestWritableFilesStayConfinedAndNeverOverwrite(t *testing.T) {
	s, _, config := fixture(t, true)
	c, err := Connect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	response := request(t, c, "PUT", "/file?path=new.txt", "new file")
	response.Body.Close()
	if response.StatusCode != 201 {
		t.Fatalf("upload failed: %d", response.StatusCode)
	}
	response = request(t, c, "PUT", "/file?path=new.txt", "replacement")
	response.Body.Close()
	if response.StatusCode != 409 {
		t.Fatal("existing file was overwritten")
	}
	for _, value := range []string{"../outside", "/absolute", "C:/Windows/file", "folder\\outside"} {
		response = request(t, c, "GET", "/file?path="+url.QueryEscape(value), "")
		response.Body.Close()
		if response.StatusCode != 400 {
			t.Fatalf("accepted traversal %q: %d", value, response.StatusCode)
		}
	}
	outside := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(outside, []byte("secret"), 0600)
	if err := os.Symlink(outside, filepath.Join(s.config.Directory, "escape")); err == nil {
		response = request(t, c, "GET", "/file?path=escape", "")
		response.Body.Close()
		if response.StatusCode == 200 {
			t.Fatal("symlink escaped root")
		}
	}
	token := c.token
	c.Close()
	c.token = token
	response = request(t, c, "GET", "/files", "")
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal("disconnected session still authorized")
	}
}

func TestPairingIdentityAndGateway(t *testing.T) {
	_, _, config := fixture(t, false)
	wrong := config
	wrong.ShareID = strings.Repeat("d", 32)
	if c, err := Connect(context.Background(), wrong); err == nil {
		c.Close()
		t.Fatal("share identity mismatch accepted")
	}
	c, err := Connect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- c.Gateway(ctx, func(base string) { ready <- base }) }()
	base := <-ready
	response, err := http.Get(base + "/files")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("gateway inaccessible")
	}
	r, _ := http.NewRequest("GET", base+"/files", nil)
	r.Host = "attacker.invalid"
	response, err = http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 404 {
		t.Fatal("gateway accepts a forged Host")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPairingAttemptsAreRateLimited(t *testing.T) {
	_, server, _ := fixture(t, false)
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	for attempt := 0; attempt < 6; attempt++ {
		response, err := client.Post(server.URL+"/pair/start", "application/json", strings.NewReader(`{"clientId":"cccccccccccccccccccccccccccccccc","data":""}`))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if attempt < 5 && response.StatusCode != 403 {
			t.Fatalf("unexpected pairing rejection: %d", response.StatusCode)
		}
		if attempt == 5 && response.StatusCode != 429 {
			t.Fatalf("pairing attempts were not limited: %d", response.StatusCode)
		}
	}
}
