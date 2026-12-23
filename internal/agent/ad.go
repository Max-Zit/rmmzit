package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Active Directory accounts, on a domain controller only. The agent runs as
// LocalSystem there, which has full rights over the domain; so it refuses by
// itself, whoever asks: administrative accounts (also through nested
// groups), service accounts, built-in accounts and administrative groups.

var errNotDC = errors.New("this computer is not a domain controller")

func init() {
	register(proto.KindAD, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var q proto.ADRequest
		if err := json.Unmarshal(raw, &q); err != nil {
			return nil, err
		}
		if err := q.Valid(); err != nil {
			return nil, err
		}
		if dc := domainController(); dc == nil || !*dc {
			return nil, errNotDC
		}
		return adRun(ctx, q)
	})
}

// adFilter is the LDAP filter of a search.
func adFilter(q proto.ADRequest) string {
	v := ldapEscape(q.Query)
	m := "(|(mail=" + v + ")(userPrincipalName=" + v + ")(sAMAccountName=" + v + "))"
	if !q.Exact {
		m = "(|(mail=" + v + "*)(userPrincipalName=" + v + "*)(sAMAccountName=" + v + "*)(displayName=*" + v + "*))"
	}
	return "(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368)" + m + ")"
}

// ldapEscape makes a value harmless in a filter (RFC 4515).
func ldapEscape(s string) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '*' || c == '(' || c == ')' || c == '\\' || c == 0 {
			b.WriteByte('\\')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// adPassword makes a random first password: 20 characters without the ones
// that look alike, with all four classes.
func adPassword() (string, error) {
	sets := []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!#%+-=?@"}
	pick := func(set string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[n.Int64()], nil
	}
	all := strings.Join(sets, "")
	for {
		p := make([]byte, 20)
		for i := range p {
			c, err := pick(all)
			if err != nil {
				return "", err
			}
			p[i] = c
		}
		ok := true
		for _, set := range sets {
			ok = ok && strings.ContainsAny(string(p), set)
		}
		if ok {
			return string(p), nil
		}
	}
}

// adErrors turns the codes of the script into texts.
var adErrors = map[string]string{
	"notfound":   "the account was not found",
	"privileged": "this is an administrative, built-in or service account; RMMZit changes nothing on it",
	"exists":     "an account with this user name or user principal name exists already",
	"samename":   "the organizational unit has an account with this name already",
	"nogroup":    "a group was not found",
	"admingroup": "an administrative group cannot be given to a new user",
	"ou":         "the organizational unit was not found or cannot be used",
}
