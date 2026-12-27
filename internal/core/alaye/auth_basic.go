package alaye

import (
	"strings"

	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

type BasicAuth struct {
	Enabled expect.Toggle `hcl:"enabled,attr" json:"enabled"`
	Users   []string      `hcl:"users,attr" json:"users"`
	Realm   string        `hcl:"realm,attr" json:"realm"`
}

func (b BasicAuth) IsZero() bool {
	return b.Enabled.IsZero() && len(b.Users) == 0 && b.Realm == ""
}

// Validate checks that users are present and formatted as username:password pairs.
// Each entry is trimmed of whitespace and normalised in place.
func (b *BasicAuth) Validate() error {
	if b.Enabled.NotActive() {
		return nil
	}

	if len(b.Users) == 0 {
		return def.ErrEmptyUsers
	}
	for i, user := range b.Users {
		user = strings.TrimSpace(user)
		if user == "" {
			return errors.Newf("users[%d]: %w", i, def.ErrCannotBeEmpty)
		}
		if !strings.Contains(user, ":") {
			return errors.Newf("%w: users[%d]: %q must be in format 'username:password'", def.ErrInvaliFormat, i, user)
		}
		b.Users[i] = user
	}

	return nil
}
