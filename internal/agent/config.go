// Package agent is the RMMZit agent: it enrolls with a server, keeps
// an outbound channel open and reports status and inventory.
package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Version is set at build time.
var Version = "dev"

// Config is the agent's state on disk (agent.json).
type Config struct {
	// ServerURL is the agent endpoint, e.g. https://rmm.example.com:8444.
	ServerURL string `json:"server_url"`
	// Fingerprint is the pinned SHA-256 of the server's agent certificate.
	Fingerprint string    `json:"fingerprint"`
	AgentID     string    `json:"agent_id"`
	DeviceID    int64     `json:"device_id"`
	Customer    string    `json:"customer"`
	Site        string    `json:"site"`
	EnrolledAt  time.Time `json:"enrolled_at"`
	// CommandKey is the server's ed25519 key; only commands signed with it run.
	CommandKey []byte `json:"command_key,omitempty"`
}

// Files in the data directory.
const (
	configFile = "agent.json"
	keyFile    = "agent.key"
	LogFile    = "agent.log"
)

// DefaultDir is the agent's data directory.
func DefaultDir() string {
	return currentDir(newDir(), legacyDir())
}

func newDir() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "RMMZit Agent")
		}
		return `C:\ProgramData\RMMZit Agent`
	}
	return "/var/lib/rmmzit-agent"
}

// EnsureDir creates the data directory, readable only by SYSTEM and
// administrators (root on other systems): it holds the agent's private key.
//
// A folder created beforehand by another user (or a junction in its place)
// is moved aside first and never read: it could hold a planted
// configuration that points the agent at another server.
func EnsureDir(dir string) error {
	if err := TrustDir(dir); err != nil {
		return err
	}
	if err := makeDataDir(dir); err != nil {
		return err
	}
	return ProtectDir(dir)
}

// DirNotes returns and forgets what EnsureDir found in the folder.
func DirNotes() []string { return takeDirNotes() }

// ProtectDir restricts the data directory; tests replace it, because the
// test user would lock itself out.
var ProtectDir = protectDir

// TrustDir moves an untrusted existing data directory aside (tests may
// replace it).
var TrustDir = trustDataDir

// LoadConfig reads agent.json; ErrNotEnrolled when it does not exist.
func LoadConfig(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, configFile)) // #nosec G304 -- fixed name in the data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", configFile, err)
	}
	if c.ServerURL == "" || c.Fingerprint == "" || c.AgentID == "" {
		return nil, fmt.Errorf("%s is incomplete; enroll the agent again", configFile)
	}
	return c, nil
}

// ErrNotEnrolled means the agent has no configuration yet.
var ErrNotEnrolled = errors.New("the agent is not enrolled yet")

// Save writes agent.json atomically.
func (c *Config) Save(dir string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeSynced(dir, configFile, b)
}

// writeSynced replaces a file in the data directory. It is on the disk
// before the rename: a power cut leaves the old file or the new one, never
// an empty one.
func writeSynced(dir, name string, b []byte) error {
	tmp := filepath.Join(dir, name+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed names in the data directory
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// serverHostRE is a DNS name or a bracketed IPv6 address, with an optional port.
var serverHostRE = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$`)

// CheckServerURL validates the agent endpoint address.
func CheckServerURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(s), "/"))
	// The host is a plain DNS name or IP address (IPv6 in brackets) with an
	// optional port: no escapes or other characters, which url.Parse would
	// decode into an address that reads differently the next time (found by
	// FuzzParseEnrollCode). Internationalized names go in their xn-- form.
	if err != nil || u.Scheme != "https" || !serverHostRE.MatchString(u.Host) || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the server address must look like https://rmm.example.com:8444")
	}
	return "https://" + u.Host, nil
}

// CheckFingerprint validates a SHA-256 fingerprint (64 hex digits).
func CheckFingerprint(s string) (string, error) {
	f := proto.NormalizeFingerprint(s)
	if len(f) != 64 || strings.Trim(f, "0123456789abcdef") != "" {
		return "", errors.New("the server fingerprint must be 64 hexadecimal digits (SHA-256)")
	}
	return f, nil
}

// LoadOrCreateKey returns the agent's ed25519 key, creating it once.
func LoadOrCreateKey(dir string) (ed25519.PrivateKey, error) {
	p := filepath.Join(dir, keyFile)
	b, err := os.ReadFile(p) // #nosec G304 -- fixed name in the data directory
	if err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s is damaged", p)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		ek, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s is not an ed25519 key", p)
		}
		return ek, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := writeSynced(dir, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, err
	}
	return priv, nil
}

// clientCert is a self-signed certificate for the agent key; only the
// key matters to the server.
func clientCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rmmzit-agent"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}
