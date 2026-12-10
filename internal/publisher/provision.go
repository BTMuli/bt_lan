package publisher

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BTMuli/bt_lan/internal/invite"
)

//go:embed windows_invite.ps1
var windowsInviteScript string

// Provision creates a dedicated network account after native local elevation.
// The caller never supplies a personal system password.
func Provision(ctx context.Context, cfg Config) (invite.Credential, error) {
	var credential invite.Credential
	if runtime.GOOS != "windows" {
		return credential, errors.New("系统账号自动配置目前只支持 Windows 发送端")
	}
	if err := validate(cfg); err != nil {
		return credential, err
	}
	id := make([]byte, 7)
	if _, err := rand.Read(id); err != nil {
		return credential, err
	}
	name := "BTLan-" + hex.EncodeToString(id)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return credential, err
	}
	dir, err := os.MkdirTemp("", "bt-lan-invite-")
	if err != nil {
		return credential, err
	}
	defer os.RemoveAll(dir)
	report := filepath.Join(dir, "result.json")
	cfg.ParentPID = os.Getpid()
	cfg.Directory, err = filepath.EvalSymlinks(cfg.Directory)
	if err != nil {
		return credential, err
	}
	data, err := json.Marshal(struct {
		Config
		User    string `json:"user"`
		Modulus []byte `json:"modulus"`
		Report  string `json:"report"`
	}{cfg, name, key.N.Bytes(), report})
	if err != nil {
		return credential, err
	}
	executable, err := os.Executable()
	if err != nil {
		return credential, err
	}
	packed := base64.RawURLEncoding.EncodeToString(data)
	// Elevate the same bundled executable, not a writable temporary script.
	launcher := fmt.Sprintf(`$p=Start-Process -FilePath '%s' -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('provision-local','%s'); exit $p.ExitCode`, strings.ReplaceAll(executable, "'", "''"), packed)
	if _, err := runCommand(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", launcher); err != nil {
		return credential, errors.New("发送端未批准，或目录与现有 SMB 权限不允许创建专用账号")
	}
	raw, err := os.ReadFile(report)
	if err != nil || len(raw) > 4096 {
		return credential, errors.New("未收到系统账号配置结果")
	}
	var reply struct {
		User   string `json:"user"`
		Cipher []byte `json:"encryptedPassword"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || !strings.HasSuffix(reply.User, "\\"+name) {
		return credential, errors.New("无效的系统账号配置结果")
	}
	// Windows PowerShell's RSACryptoServiceProvider uses OAEP with SHA-1.
	password, err := rsa.DecryptOAEP(sha1.New(), nil, key, reply.Cipher, nil)
	if err != nil || len(password) == 0 {
		return credential, errors.New("无法读取系统账号凭据")
	}
	defer clear(password)
	return invite.Credential{User: reply.User, Password: string(password)}, nil
}

// ProvisionLocal is the elevated half of Provision. It executes the embedded
// script only; the launcher supplies public setup parameters, never passwords.
func ProvisionLocal(ctx context.Context, encoded string) error {
	if runtime.GOOS != "windows" || len(encoded) > 8192 {
		return errors.New("invalid local provisioning request")
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	var payload struct {
		Config
		User    string `json:"user"`
		Modulus []byte `json:"modulus"`
		Report  string `json:"report"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}
	if err := validate(payload.Config); err != nil {
		return err
	}
	suffix, err := hex.DecodeString(strings.TrimPrefix(payload.User, "BTLan-"))
	if err != nil || len(suffix) != 7 || !strings.HasPrefix(payload.User, "BTLan-") || len(payload.Modulus) != 256 ||
		!filepath.IsAbs(payload.Report) || len(filepath.VolumeName(payload.Report)) != 2 || filepath.Base(payload.Report) != "result.json" || !strings.HasPrefix(filepath.Base(filepath.Dir(payload.Report)), "bt-lan-invite-") ||
		payload.ParentPID < 1 {
		return errors.New("invalid local provisioning parameters")
	}
	script := "$request = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(data) + "')) | ConvertFrom-Json\n" + windowsInviteScript
	m := manager{run: runCommand}
	_, err = m.ps(ctx, script)
	return err
}
