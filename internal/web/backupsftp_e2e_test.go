package web_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An SFTP copy of the console backup is only allowed with a passphrase:
// the backup holds the secret key and the agents' TLS key.
func TestBackupSFTPNeedsPassphrase(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	sftpOn := func() bool {
		t.Helper()
		var b struct {
			SFTP struct {
				Enabled bool `json:"enabled"`
			} `json:"sftp"`
		}
		var raw json.RawMessage
		if err := e.st.GetSetting(ctx, "backup", &raw); err != nil {
			t.Fatal(err)
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &b)
		}
		return b.SFTP.Enabled
	}
	form := []string{"enabled", "1", "hour", "2", "keep", "7", "sftp_enabled", "1", "sftp_host", "backup.example", "sftp_user", "rmm", "sftp_password", "secret password"}
	admin.post("/settings/backup", form...)
	if sftpOn() {
		t.Fatal("SFTP copy saved without a passphrase")
	}
	// The passphrase and the SFTP target need the password (X-1).
	admin.post("/settings/backup", append(form, "passphrase", "a long passphrase 1", "passphrase2", "a long passphrase 1")...)
	if sftpOn() {
		t.Fatal("SFTP copy saved without the password")
	}
	admin.post("/settings/backup", append(form, "passphrase", "a long passphrase 1", "passphrase2", "a long passphrase 1", "confirm", "admin password 123")...)
	if !sftpOn() {
		t.Fatal("SFTP copy with a passphrase refused")
	}
}

// An SFTP copy switched on before the passphrase was required (before
// 0.20) is not sent unencrypted: the local backup is written, the copy is
// refused with a clear reason, and the page says so.
func TestBackupSFTPLegacyWithoutPassphrase(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	legacy := map[string]any{"enabled": false, "hour": 2, "keep": 3,
		"sftp": map[string]any{"enabled": true, "host": "127.0.0.1", "port": 1, "user": "rmm",
			"password": e.st.SealSecret("settings.backup.sftp.password", "secret password"), "dir": "backups"}}
	if err := e.st.SetSetting(ctx, "backup", legacy); err != nil {
		t.Fatal(err)
	}
	if b := admin.get("/settings/backup").body; !strings.Contains(b, "No SFTP copies are sent: set a passphrase above.") {
		t.Fatal("the page does not warn about the missing passphrase")
	}
	admin.post("/settings/backup/run")
	var got struct {
		LastOK   bool   `json:"last_ok"`
		LastFile string `json:"last_file"`
		LastCopy string `json:"last_copy"`
	}
	waitFor(t, "the backup", func() bool {
		_ = e.st.GetSetting(ctx, "backup", &got)
		return got.LastCopy != ""
	})
	if got.LastOK || got.LastFile == "" || !strings.Contains(got.LastCopy, "needs a backup passphrase") {
		t.Fatalf("result %+v", got)
	}
	if _, err := os.Stat(filepath.Join(e.srv.DataDir, "backups", got.LastFile)); err != nil {
		t.Fatal("the local backup was not written:", err)
	}
	if b := admin.get("/settings/backup").body; !strings.Contains(b, "needs a backup passphrase") {
		t.Fatal("the page does not show why the copy failed")
	}
}
