package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	minSandboxUID = uint32(1000)
	maxSandboxUID = uint32(60000)
)

var (
	usernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	hostnameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	errInvalidArg = errors.New("invalid strata-init argument")
)

var reservedUsernames = map[string]struct{}{
	"root":     {},
	"daemon":   {},
	"bin":      {},
	"sys":      {},
	"sync":     {},
	"games":    {},
	"man":      {},
	"lp":       {},
	"mail":     {},
	"news":     {},
	"uucp":     {},
	"proxy":    {},
	"www-data": {},
	"backup":   {},
	"list":     {},
	"irc":      {},
	"gnats":    {},
	"nobody":   {},
	"_apt":     {},
	"sshd":     {},
	"ubuntu":   {},
	"strata":   {},
}

func validateUsername(username string) error {
	if !usernameRegex.MatchString(username) {
		return fmt.Errorf("%w: username %q must match ^[a-z_][a-z0-9_-]{0,31}$", errInvalidArg, username)
	}
	if _, reserved := reservedUsernames[username]; reserved {
		return fmt.Errorf("%w: username %q is reserved", errInvalidArg, username)
	}
	if strings.HasPrefix(username, "systemd-") || strings.HasPrefix(username, "strata") {
		return fmt.Errorf("%w: username %q uses reserved prefix", errInvalidArg, username)
	}
	return nil
}

func validateUID(uid uint32) error {
	if uid < minSandboxUID || uid > maxSandboxUID {
		return fmt.Errorf("%w: uid %d must be between %d and %d", errInvalidArg, uid, minSandboxUID, maxSandboxUID)
	}
	return nil
}

func validateHostname(hostname string) error {
	if hostname == "" {
		return nil
	}
	if !hostnameRegex.MatchString(hostname) {
		return fmt.Errorf("%w: hostname %q must match ^[a-z0-9][a-z0-9-]{0,62}$", errInvalidArg, hostname)
	}
	return nil
}
