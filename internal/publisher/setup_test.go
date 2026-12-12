package publisher

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func decodeCommand(t *testing.T, arguments []string) string {
	t.Helper()
	if arguments[len(arguments)-2] == "-Command" {
		return arguments[len(arguments)-1]
	}
	data, err := base64.StdEncoding.DecodeString(arguments[len(arguments)-1])
	if err != nil {
		t.Fatal(err)
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[i*2:])
	}
	return string(utf16.Decode(units))
}

func testConfig() Config {
	return Config{Directory: `C:\番剧 ' $(throw 1)`, ShareName: `番剧 ' $(throw 1)`, Mode: "rw", Port: 45839, Executable: `C:\Program Files\Bangumi\bt_lan.exe`}
}

func TestWindowsReadyNeedsNoElevation(t *testing.T) {
	calls, probes := 0, 0
	m := manager{platform: "windows", probe: func(context.Context) error { probes++; return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		calls++
		script := decodeCommand(t, args)
		if strings.Contains(script, "Start-Process") {
			t.Fatal("ready share triggered UAC")
		}
		return []byte(`{"ready":true,"account":"HOST\\user"}`), nil
	}}
	if err := m.ensure(context.Background(), testConfig(), true, nil); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || probes != 1 {
		t.Fatalf("missing verification: calls=%d probes=%d", calls, probes)
	}
}

func TestWindowsCancellationNeverProbesOrSucceeds(t *testing.T) {
	calls := 0
	m := manager{platform: "windows", probe: func(context.Context) error { t.Fatal("cancelled setup probed SMB"); return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte(`{"ready":false,"account":"HOST\\user"}`), nil
		}
		if !strings.Contains(decodeCommand(t, args), "-Verb RunAs") {
			t.Fatal("missing administrator prompt")
		}
		return nil, errors.New("cancelled")
	}}
	if err := m.ensure(context.Background(), testConfig(), true, nil); err == nil || !strings.Contains(err.Error(), "授权") {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("continued after cancelled elevation")
	}
}

func TestWindowsMustVerifyAfterElevation(t *testing.T) {
	calls := 0
	m := manager{platform: "windows", probe: func(context.Context) error { t.Fatal("unverified setup probed SMB"); return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		calls++
		if calls == 2 {
			return nil, nil
		}
		return []byte(`{"ready":false,"account":"HOST\\user"}`), nil
	}}
	if err := m.ensure(context.Background(), testConfig(), true, nil); err == nil || calls != 3 {
		t.Fatalf("setup accepted without verification: %v %d", err, calls)
	}
}

func TestWindowsSetupSucceedsOnlyAfterRecheckAndListening(t *testing.T) {
	calls, probes := 0, 0
	var stages []string
	m := manager{platform: "windows", probe: func(context.Context) error { probes++; return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		calls++
		switch calls {
		case 1:
			return []byte(`{"ready":false,"account":"HOST\\user"}`), nil
		case 2:
			if !strings.Contains(decodeCommand(t, args), "-Verb RunAs") {
				t.Fatal("missing UAC")
			}
			return nil, nil
		default:
			return []byte(`{"ready":true,"account":"HOST\\user"}`), nil
		}
	}}
	if err := m.ensure(context.Background(), testConfig(), true, func(stage string) { stages = append(stages, stage) }); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || probes != 1 || strings.Join(stages, ",") != "checking,authorizing,verifying" {
		t.Fatalf("incorrect setup sequence: calls=%d probes=%d stages=%v", calls, probes, stages)
	}
	m.probe = func(context.Context) error { return errors.New("not listening") }
	if err := m.ensure(context.Background(), testConfig(), false, nil); err == nil {
		t.Fatal("accepted non-listening SMB server")
	}
}

func TestMacReadyNoAuthorizationAndMissingAccountNeverSucceeds(t *testing.T) {
	accountReady := true
	cfg := Config{Account: "anime_share", Directory: "/Users/me/Anime", ShareName: "Anime", Mode: "ro", Executable: "/Applications/Bangumi Today/bt_lan"}
	m := manager{platform: "darwin", probe: func(context.Context) error { return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		switch file {
		case "/usr/sbin/sharing":
			return []byte(`{"record":{"path":"/Users/me/Anime","smb_name":"Anime","smb_shared":1,"smb_read_only":1,"smb_guest_access":0}}`), nil
		case macFirewall:
			return []byte("Firewall is disabled. (State = 0)"), nil
		case "/usr/bin/dscl":
			if len(args) != 4 || args[2] != "/Users/anime_share" {
				t.Fatalf("checked wrong SMB account: %v", args)
			}
			if accountReady {
				return []byte("AuthenticationAuthority: ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SMB-NT>"), nil
			}
			return []byte("AuthenticationAuthority: ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"), nil
		case "/usr/bin/open":
			return nil, nil
		default:
			t.Fatalf("ready share requested authorization: %s %v", file, args)
			return nil, nil
		}
	}}
	if err := m.ensure(context.Background(), cfg, true, nil); err != nil {
		t.Fatal(err)
	}
	invalid := cfg
	invalid.Account = "../other"
	if err := m.ensure(context.Background(), invalid, true, nil); err == nil {
		t.Fatal("invalid account short name was accepted")
	}
	accountReady = false
	if err := m.ensure(context.Background(), cfg, true, nil); err == nil || !strings.Contains(err.Error(), "账户") {
		t.Fatalf("missing SMB account accepted: %v", err)
	}
}

func TestMacCancelledSetupCannotPublish(t *testing.T) {
	m := manager{platform: "darwin", probe: func(context.Context) error { t.Fatal("cancelled setup probed SMB"); return nil }, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		switch file {
		case "/usr/sbin/sharing":
			return []byte(`{}`), nil
		case macFirewall:
			return []byte("Firewall is disabled. (State = 0)"), nil
		case "/usr/bin/osascript":
			return nil, errors.New("User canceled. (-128)")
		default:
			t.Fatalf("unexpected call: %s", file)
			return nil, nil
		}
	}}
	if err := m.ensure(context.Background(), Config{Directory: "/Users/me/Anime", ShareName: "Anime", Mode: "ro"}, true, nil); err == nil || !strings.Contains(err.Error(), "授权") {
		t.Fatal(err)
	}
}

func TestMacFirewallAndGuestAccess(t *testing.T) {
	cfg := Config{Directory: "/Users/me/Anime", ShareName: "Anime", Mode: "ro", Executable: "/Applications/Bangumi Today/bt_lan"}
	m := manager{run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
		if file == "/usr/sbin/sharing" {
			return []byte(`{"record":{"path":"/Users/me/Anime","smb_name":"Anime","smb_shared":1,"smb_read_only":1,"smb_guest_access":1}}`), nil
		}
		switch args[0] {
		case "--getglobalstate":
			return []byte("Firewall is enabled. (State = 1)"), nil
		case "--getblockall":
			return []byte("Block all DISABLED!"), nil
		case "--getappblocked":
			return []byte("Application is blocked"), nil
		}
		t.Fatal("unexpected command")
		return nil, nil
	}}
	state, err := m.inspectMac(context.Background(), cfg)
	if err != nil || state.shareReady || state.firewallReady {
		t.Fatalf("insecure/unreachable settings accepted: %+v %v", state, err)
	}
	script := macConfigureScript(cfg, state)
	if !strings.Contains(script, "-e 'record'") || !strings.Contains(script, "-g 000 -R 1") {
		t.Fatal("existing record was not repaired")
	}
}

func TestWindowsConfigurationIsDataNotCode(t *testing.T) {
	cfg := testConfig()
	script := windowsPayload(cfg, "configure", `C:\temp\result.json`)
	if strings.Contains(script, cfg.Directory) || strings.Contains(script, cfg.ShareName) {
		t.Fatal("unescaped user input in PowerShell source")
	}
	first := strings.SplitN(script, "\n", 2)[0]
	encoded := strings.Split(first, "'")[1]
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(data, &decoded); err != nil || decoded != cfg {
		t.Fatalf("configuration damaged: %v %+v", err, decoded)
	}
}

func TestWindowsReadOnlyInspection(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows system query")
	}
	m := manager{run: runCommand}
	state, err := m.inspectWindows(context.Background(), Config{Directory: t.TempDir(), ShareName: "BangumiToday-Unconfigured-Regression-Check", Mode: "ro", Port: 45839, Executable: `C:\Bangumi\bt_lan.exe`})
	if err != nil {
		t.Fatal(err)
	}
	if state.Ready || state.Account == "" {
		t.Fatalf("unconfigured directory was accepted: %+v", state)
	}
	shared, err := SystemShare(context.Background(), t.TempDir(), "BangumiToday-Unconfigured-Regression-Check", false)
	if err != nil || shared {
		t.Fatalf("unexpected share status: %v %v", shared, err)
	}
}

func TestCloseShareRejectsUnknownOrConflictingTarget(t *testing.T) {
	for _, tc := range []struct{ platform, result string }{
		{"windows", `{"error":"The share name belongs to another directory."}`},
		{"windows", `{}`},
		{"darwin", `{"record":{"path":"/Other","smb_name":"Anime","smb_shared":1}}`},
		{"darwin", `null`},
	} {
		calls := 0
		m := manager{platform: tc.platform, run: func(context.Context, string, ...string) ([]byte, error) {
			calls++
			return []byte(tc.result), nil
		}}
		cfg := Config{Directory: "/Users/me/Anime", ShareName: "Anime"}
		if _, err := m.systemShare(context.Background(), cfg, true); err == nil || calls != 1 {
			t.Fatalf("expected refusal before elevation: %s calls=%d err=%v", tc.result, calls, err)
		}
	}
}

func TestCloseSystemShare(t *testing.T) {
	for _, platform := range []string{"windows", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			cfg := Config{Directory: "/Users/me/Anime", ShareName: "Anime"}
			shared, refuse := true, true
			changes := 0
			m := manager{platform: platform, run: func(ctx context.Context, file string, args ...string) ([]byte, error) {
				switch {
				case file == "/usr/sbin/sharing":
					if shared {
						return []byte(`{"media record":{"path":"/Users/me/Anime","smb_name":"Anime","smb_shared":1,"smb_guest_access":1,"smb_read_only":0}}`), nil
					}
					return []byte(`{"media record":{"path":"/Users/me/Anime","smb_name":"Anime","smb_shared":0}}`), nil
				case file == "/usr/bin/osascript":
					if !strings.Contains(args[1], "sharing -e 'media record' -s 000") {
						t.Fatalf("wrong record: %v", args)
					}
				case args[len(args)-2] == "-EncodedCommand":
					return json.Marshal(map[string]bool{"shared": shared})
				case !strings.Contains(decodeCommand(t, args), "-Verb RunAs"):
					t.Fatal("missing elevation")
				}
				changes++
				shared = refuse
				return nil, nil
			}}
			ctx := context.Background()
			if on, err := m.systemShare(ctx, cfg, false); !on || err != nil || changes != 0 {
				t.Fatalf("read-only status: %v %v", on, err)
			}
			if _, err := m.systemShare(ctx, cfg, true); err == nil {
				t.Fatal("reported success despite export remaining open")
			}
			refuse = false
			for i := 0; i < 2; i++ {
				if on, err := m.systemShare(ctx, cfg, true); on || err != nil || changes != 2 {
					t.Fatalf("close should be idempotent: %v %v changes=%d", on, err, changes)
				}
			}
		})
	}
}

func TestMacShareRecordAliasAndAccess(t *testing.T) {
	cfg := Config{Directory: "/Users/me/Anime", ShareName: "番剧", Mode: "ro"}
	fixture := []byte(`{"original record":{"path":"/Users/me/Anime","smb_name":"番剧","smb_shared":1,"smb_read_only":1,"smb_guest_access":0}}`)
	state, err := selectMacShare(fixture, cfg)
	if err != nil || !state.shareReady || state.record != "original record" {
		t.Fatalf("bad alias mapping: %+v %v", state, err)
	}
	cfg.Directory = "/Users/me/Other"
	if _, err := selectMacShare(fixture, cfg); err == nil {
		t.Fatal("accepted conflicting share")
	}
	cfg.Directory = "/Users/me/Anime"
	cfg.Mode = "rw"
	state, err = selectMacShare(fixture, cfg)
	if err != nil || state.shareReady {
		t.Fatal("accepted readonly share for writes")
	}
}

func TestMacScriptPreservesSpecialCharacters(t *testing.T) {
	// shell command substitution and quoting must remain literal arguments.
	value := "番剧 ' $(touch /tmp/should-not-exist) \" \\"
	command := exec.Command("bash", "-c", "printf '%s' "+shellQuote(value))
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	data, err := command.Output()
	if err != nil || string(data) != value {
		t.Fatalf("shell escaping lost argument: %q %v", data, err)
	}
	script := macConfigureScript(Config{Directory: value, ShareName: value, Mode: "ro", Executable: "/Applications/Bangumi Today/bt_lan"}, macState{})
	if !strings.Contains(script, "-g 000 -R 1") || !strings.Contains(script, "--unblockapp") {
		t.Fatal("missing readonly/guest/firewall settings")
	}
}

func TestWindowsPowerShellSyntax(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell unavailable")
	}
	cfg := testConfig()
	script := windowsPayload(cfg, "configure", filepath.Join(t.TempDir(), "result.json"))
	// Parse, never execute, the elevated setup script.
	quoted := strings.ReplaceAll(script, "'", "''")
	parse := "$tokens=$null; $errors=$null; $null=[Management.Automation.Language.Parser]::ParseInput('" + quoted + "',[ref]$tokens,[ref]$errors); if($errors.Count){$errors | Out-String | Write-Error; exit 1}"
	if data, err := exec.Command(powershellPath(), "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(parse)).CombinedOutput(); err != nil {
		t.Fatalf("PowerShell parse failed: %s %v", data, err)
	}
}

func TestWindowsInviteScriptSyntax(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell unavailable")
	}
	// Parse the privileged script; never execute account or ACL operations.
	quoted := strings.ReplaceAll(windowsInviteScript, "'", "''")
	parse := "$tokens=$null; $errors=$null; $null=[Management.Automation.Language.Parser]::ParseInput('" + quoted + "',[ref]$tokens,[ref]$errors); if($errors.Count){$errors | Out-String | Write-Error; exit 1}"
	if data, err := exec.Command(powershellPath(), "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(parse)).CombinedOutput(); err != nil {
		t.Fatalf("PowerShell parse failed: %s %v", data, err)
	}
}

func TestWindowsInviteEmbeddedRightsHelperCompiles(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell unavailable")
	}
	begin := strings.Index(windowsInviteScript, "using System;")
	end := strings.Index(windowsInviteScript, "\n\"@")
	if begin < 0 || end < begin {
		t.Fatal("missing embedded local rights helper")
	}
	source := strings.ReplaceAll(windowsInviteScript[begin:end], "'", "''")
	command := "Add-Type -ErrorAction Stop -TypeDefinition '" + source + "'"
	if out, err := exec.Command(powershellPath(), "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(command)).CombinedOutput(); err != nil {
		t.Fatalf("rights helper did not compile: %s %v", out, err)
	}
}
