package web_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// softKey is a security key in software: it answers like a browser with a
// key (ES256) does.
type softKey struct {
	priv  *ecdsa.PrivateKey
	id    []byte
	count uint32
}

var b64u = base64.RawURLEncoding

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &softKey{priv: p, id: make([]byte, 16)}
	_, _ = rand.Read(k.id)
	return k
}

func cborBytes(b []byte) []byte {
	return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
}

func cborText(s string) []byte { return append([]byte{0x60 | byte(len(s))}, s...) }

func (k *softKey) authData(rp string, attested bool) []byte {
	h := sha256.Sum256([]byte(rp))
	flags := byte(0x05)
	if attested {
		flags |= 0x40
	}
	b := append(h[:], flags)
	b = binary.BigEndian.AppendUint32(b, k.count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(k.id))), k.id...)
		raw, _ := k.priv.PublicKey.Bytes()
		b = append(b, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21)
		b = append(append(b, cborBytes(raw[1:33])...), 0x22)
		b = append(b, cborBytes(raw[33:])...)
	}
	return b
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// register answers navigator.credentials.create.
func (k *softKey) register(rp, origin, challenge string) string {
	ao := append([]byte{0xa3}, cborText("fmt")...)
	ao = append(append(ao, cborText("none")...), cborText("attStmt")...)
	ao = append(append(ao, 0xa0), cborText("authData")...)
	ao = append(ao, cborBytes(k.authData(rp, true))...)
	b, _ := json.Marshal(map[string]string{"id": b64u.EncodeToString(k.id),
		"client_data": b64u.EncodeToString(clientData("webauthn.create", challenge, origin)), "attestation": b64u.EncodeToString(ao)})
	return string(b)
}

// sign answers navigator.credentials.get.
func (k *softKey) sign(rp, origin, challenge string) string {
	k.count++
	ad, cd := k.authData(rp, false), clientData("webauthn.get", challenge, origin)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	b, _ := json.Marshal(map[string]string{"id": b64u.EncodeToString(k.id), "client_data": b64u.EncodeToString(cd),
		"authenticator_data": b64u.EncodeToString(ad), "signature": b64u.EncodeToString(sig)})
	return string(b)
}
