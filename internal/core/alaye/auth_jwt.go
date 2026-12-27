package alaye

import (
	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

type JWTAuth struct {
	Enabled  expect.Toggle     `hcl:"enabled,attr" json:"enabled"`
	Secret   expect.Value      `hcl:"secret,attr" json:"secret"`
	ClaimMap map[string]string `hcl:"claims_to_headers,attr" json:"claim_map"`
	Issuer   string            `hcl:"issuer,attr" json:"issuer"`
	Audience string            `hcl:"audience,attr" json:"audience"`
}

func (j JWTAuth) IsZero() bool {
	return j.Enabled.IsZero() &&
		j.Secret == "" &&
		len(j.ClaimMap) == 0 &&
		j.Issuer == "" &&
		j.Audience == ""
}

// Validate checks that a secret is present when JWT auth is enabled.
func (j *JWTAuth) Validate() error {
	if j.Enabled.NotActive() {
		return nil
	}

	if j.Secret == "" {
		return errors.Newf("jwt_auth: %w", def.ErrSecretRequired)
	}
	return nil
}
