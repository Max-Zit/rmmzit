package proto

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Permissions and owner of files on Linux and macOS agents, checked by
// the server and again by the agent.

// ParseFSMode checks a mode such as "0644": 3 or 4 octal digits with
// only the permission bits; setuid, setgid and sticky are refused.
func ParseFSMode(s string) (uint32, error) {
	if len(s) < 3 || len(s) > 4 || strings.Trim(s, "01234567") != "" {
		return 0, errors.New("permissions must be 3 or 4 octal digits, such as 0644")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, errors.New("permissions must be 3 or 4 octal digits, such as 0644")
	}
	if v&^0o777 != 0 {
		return 0, errors.New("setuid, setgid and sticky bits cannot be set from the console")
	}
	return uint32(v), nil
}

// ownerRE is a user or group name, or a number.
var ownerRE = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_.@-]{0,63}\$?|[0-9]{1,10})$`)

var errOwner = errors.New("not a valid owner; use user:group, user or :group")

// SplitFSOwner checks an owner "user:group", "user" or ":group" and
// returns its parts (empty: not changed).
func SplitFSOwner(s string) (user, group string, err error) {
	user, group, colon := strings.Cut(s, ":")
	if user == "" && group == "" || colon && group == "" {
		return "", "", errOwner
	}
	for _, x := range []string{user, group} {
		if x == "" {
			continue
		}
		if !ownerRE.MatchString(x) {
			return "", "", errOwner
		}
		if x[0] >= '0' && x[0] <= '9' {
			if _, err := strconv.ParseUint(x, 10, 31); err != nil { // the agent takes ids up to 2^31-1
				return "", "", errOwner
			}
		}
	}
	return user, group, nil
}
