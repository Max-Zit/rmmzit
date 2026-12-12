package web_test

import (
	"encoding/json"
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
