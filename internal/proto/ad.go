package proto

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// KindAD works on the accounts of Active Directory on a domain controller.
const KindAD = "ad.run"

// ADVersion is the first agent with KindAD.
const ADVersion = "0.28.0"

// ADCheckVersion is the first agent with ADCheck and more than
// MaxADGroupsOld groups of a new user.
const ADCheckVersion = "0.32.0"

// The actions of an ADRequest.
const (
	ADFind         = "find"
	ADGet          = "get"
	ADOUs          = "ous"
	ADCreate       = "create"
	ADDisable      = "disable"
	ADEnable       = "enable"
	ADUnlock       = "unlock"
	ADReset        = "reset_password"
	ADRemoveGroups = "remove_groups"
	ADMove         = "move_ou"
	// ADCheck looks whether ADCreate would work and changes nothing. GUID may
	// name an account whose groups the new one gets too.
	ADCheck = "check_create"
)

// Limits of what the agent answers.
const (
	MaxADUsers     = 50
	MaxADOUs       = 1000
	MaxADGroups    = 50 // of a new user
	MaxADGroupsOld = 10 // agents before ADCheckVersion
)

// ADRequest is one action on Active Directory. Accounts are addressed by
// their object GUID only.
type ADRequest struct {
	Action string `json:"action"`
	Query  string `json:"query,omitempty"` // find: an email address, UPN or SAM name
	Exact  bool   `json:"exact,omitempty"` // find: the whole value (else also the start of it, and names)
	GUID   string `json:"guid,omitempty"`

	SAM       string   `json:"sam,omitempty"` // create
	UPN       string   `json:"upn,omitempty"`
	GivenName string   `json:"given_name,omitempty"`
	Surname   string   `json:"surname,omitempty"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups,omitempty"` // SAM names
	OU        string   `json:"ou,omitempty"`     // create, move_ou: distinguished name
}

// ADUser is an account as the agent reads it.
type ADUser struct {
	GUID        string     `json:"guid"`
	SAM         string     `json:"sam_account_name"`
	UPN         string     `json:"upn"`
	DisplayName string     `json:"display_name"`
	Mail        string     `json:"mail"`
	Enabled     bool       `json:"enabled"`
	Locked      bool       `json:"locked"`
	LastLogon   *time.Time `json:"last_logon"`
	OU          string     `json:"ou"`
	Groups      []string   `json:"groups"`
	Privileged  bool       `json:"privileged"` // administrative or service account: the agent changes nothing on it
	Why         string     `json:"why,omitempty"`
}

// ADGroup is a group of the account ADCheck was asked about.
type ADGroup struct {
	Name string `json:"name"`          // SAM name
	Why  string `json:"why,omitempty"` // why a new user cannot get it
}

// ADOU is an organizational unit.
type ADOU struct {
	Name string `json:"name"`
	DN   string `json:"dn"`
}

// ADResult is the answer to an ADRequest.
type ADResult struct {
	Domain   string   `json:"domain,omitempty"`
	Users    []ADUser `json:"users,omitempty"`
	More     bool     `json:"more,omitempty"` // more than MaxADUsers match
	OUs      []ADOU   `json:"ous,omitempty"`
	User     *ADUser  `json:"user,omitempty"`    // the account after the change
	Already  bool     `json:"already,omitempty"` // nothing had to be changed
	Removed  []string `json:"removed,omitempty"` // remove_groups
	Failed   []string `json:"failed,omitempty"`  // groups that could not be removed or added
	Password string   `json:"password,omitempty"`
	// Groups are those of the account ADCheck was asked about.
	Groups []ADGroup `json:"groups,omitempty"`
}

var (
	upnRE = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$`)
	dnRE  = regexp.MustCompile(`^(?i:(OU|CN))=.+,(?i:DC)=.+$`)
)

// adText: valid UTF-8 without control and format characters, at most n
// characters.
func adText(s string, n int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > n || strings.TrimSpace(s) != s {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar
	}) < 0
}

// ValidSAM: a logon name of a user as Windows accepts it.
func ValidSAM(s string) bool {
	return s != "" && len(s) <= 20 && adText(s, 20) && !strings.ContainsAny(s, `"/\[]:;|=,+*?<>@ `) && !strings.HasSuffix(s, ".")
}

// ValidADGroup: a group name a request can carry.
func ValidADGroup(s string) bool { return s != "" && adText(s, 256) }

// Valid checks a request (server and agent).
func (q *ADRequest) Valid() error {
	switch q.Action {
	case ADFind:
		if q.Query == "" || !adText(q.Query, 256) || (!q.Exact && utf8.RuneCountInString(q.Query) < 2) {
			return errors.New("the search needs an email address, a UPN or a user name")
		}
		return nil
	case ADOUs:
		return nil
	case ADCreate, ADCheck:
		switch {
		case !ValidSAM(q.SAM):
			return errors.New("the user name has 1–20 characters, no spaces and none of \" / \\ [ ] : ; | = , + * ? < > @")
		case !upnRE.MatchString(q.UPN):
			return errors.New("the user principal name must look like name@example.com")
		case q.GivenName == "" && q.Surname == "":
			return errors.New("the user needs a first or last name")
		case !adText(q.GivenName, 64), !adText(q.Surname, 64), utf8.RuneCountInString(strings.TrimSpace(q.GivenName+" "+q.Surname)) > 64:
			return errors.New("a name has at most 64 characters")
		case q.Mail != "" && !upnRE.MatchString(q.Mail):
			return errors.New("the email address is not valid")
		case len(q.Groups) > MaxADGroups:
			return errors.New("at most 50 groups")
		}
		for _, g := range q.Groups {
			if !ValidADGroup(g) {
				return errors.New("a group name is not valid")
			}
		}
		if q.Action == ADCheck && q.GUID != "" && !ValidGUID(q.GUID) {
			break
		}
		return validOU(q.OU)
	case ADMove:
		if err := validOU(q.OU); err != nil {
			return err
		}
	case ADGet, ADDisable, ADEnable, ADUnlock, ADReset, ADRemoveGroups:
	default:
		return errors.New("unknown Active Directory action")
	}
	if !ValidGUID(q.GUID) {
		return errors.New("the account is given by its object GUID")
	}
	return nil
}

func validOU(dn string) error {
	if len(dn) > 1000 || !adText(dn, 1000) || !dnRE.MatchString(dn) {
		return errors.New("choose an organizational unit")
	}
	return nil
}
