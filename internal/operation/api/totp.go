package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/middleware/auth"
	"github.com/agberohq/agbero/internal/pkg/security"
	"github.com/agberohq/agbero/internal/pkg/ui"
	"github.com/agberohq/agbero/internal/setup"
)

const (
	totpFailureWindow   = 10 * time.Minute
	totpMaxFailures     = 5
	totpPendingLifetime = 10 * time.Minute
)

// pendingSecret is a generated secret that no code has confirmed yet.
type pendingSecret struct {
	secret  string
	expires time.Time
}

type codeFailures struct {
	count int
	until time.Time
}

// TOTP handles TOTP secret generation, QR provisioning, and code verification.
type TOTP struct {
	shared *Shared
	logger *ll.Logger

	mu       sync.Mutex // guards the maps, both keyed by user
	pending  map[string]pendingSecret
	failures map[string]codeFailures
}

func NewTOTP(cfg *Shared) *TOTP {
	return &TOTP{
		shared:   cfg,
		logger:   cfg.Logger.Namespace("api/totp"),
		pending:  make(map[string]pendingSecret),
		failures: make(map[string]codeFailures),
	}
}

// VerifyCode checks a TOTP code for a user against the current admin config.
//
// Secret resolution order (all handled transparently by expect.Value.ResolveErr):
// Plain base32 literal in HCL:   secret = "JBSWY3DPEHPK3PXP"
// Keeper reference in HCL:       secret = "vault://admin/totp/alice"
// Environment variable in HCL:   secret = "env.ALICE_TOTP_SECRET"
//
// Returns false when TOTP is disabled, the user is not found, or the code is wrong.
func (t *TOTP) VerifyCode(username, code string) bool {
	cfg := t.shared.State().Global.Admin.TOTP
	if !cfg.Enabled.Active() {
		return false
	}
	var ok bool
	var secret string
	if t.shared.Keeper != nil {
		secretBytes, err := t.shared.Keeper.Get(expect.Vault().AdminTOTP(username))
		if err == nil && len(secretBytes) > 0 {
			secret = string(secretBytes)
			ok = true
		}
	}
	if !ok || secret == "" {
		return false
	}
	return t.generatorFrom(cfg).VerifyCode(secret, code)
}

func (t *TOTP) buildQR(w http.ResponseWriter, r *http.Request) (*ui.QRResult, bool) {
	v := expect.NewRaw(chi.URLParam(r, "user"))
	user, err := v.Username()
	if err != nil {
		http.Error(w, "invalid user path parameter", http.StatusBadRequest)
		return nil, false
	}

	cfg := t.shared.State().Global.Admin.TOTP
	var ok bool
	var secret string

	if t.shared.Keeper != nil {
		secretBytes, err := t.shared.Keeper.Get(expect.Vault().AdminTOTP(user))
		if err == nil && len(secretBytes) > 0 {
			secret = string(secretBytes)
			ok = true
		}
	}

	if !ok || secret == "" {
		http.Error(w, "TOTP not configured for "+user, http.StatusNotFound)
		return nil, false
	}

	gen := t.generatorFrom(cfg)
	uri := gen.GetProvisioningURI(secret, user)

	qr, err := setup.TOTPProvisioningQR(uri)
	if err != nil {
		http.Error(w, "QR generation failed: "+err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return qr, true
}

// checkCode runs verify and writes the error if the code is wrong. Six digits are
// guessable, so a user gets only a few wrong codes per window. The status is 422:
// the console ends the session on 401.
func (t *TOTP) checkCode(w http.ResponseWriter, user string, verify func() bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	f := t.failures[user]
	if now.After(f.until) {
		f = codeFailures{until: now.Add(totpFailureWindow)}
	}
	if f.count >= totpMaxFailures {
		http.Error(w, "Too many wrong codes, try again later", http.StatusTooManyRequests)
		return false
	}
	if verify() {
		delete(t.failures, user)
		return true
	}
	f.count++
	t.failures[user] = f
	http.Error(w, "That code is not valid", http.StatusUnprocessableEntity)
	return false
}

// confirm handles POST /totp/confirm: it stores the secret from setup once the
// user proves that their app produces valid codes for it.
func (t *TOTP) confirm(w http.ResponseWriter, r *http.Request) {
	user, ok := claimsUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		http.Error(w, "Code required", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	p, waiting := t.pending[user]
	if waiting && time.Now().After(p.expires) {
		delete(t.pending, user)
		waiting = false
	}
	t.mu.Unlock()
	if !waiting {
		http.Error(w, "No setup in progress; start again", http.StatusConflict)
		return
	}
	cfg := t.shared.State().Global.Admin.TOTP
	if !t.checkCode(w, user, func() bool { return t.generatorFrom(cfg).VerifyCode(p.secret, req.Code) }) {
		return
	}

	key := expect.Vault().AdminTOTP(user)
	err := t.shared.Keeper.EnsureBucket(key)
	if err == nil {
		err = t.shared.Keeper.Set(key, []byte(p.secret))
	}
	if err != nil {
		t.logger.Fields("user", user, "err", err).Error("failed to store TOTP secret")
		http.Error(w, "Failed to store the secret", http.StatusInternalServerError)
		return
	}
	t.mu.Lock()
	delete(t.pending, user)
	t.mu.Unlock()
	t.logger.Fields("user", user).Info("TOTP secret stored in keeper")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"}) //nolint:errcheck
}

func (t *TOTP) generateSecret(totpCfg alaye.TOTP, username string) (secret, uri string, err error) {
	gen := t.generatorFrom(totpCfg)
	secret, err = gen.GenerateSecret()
	if err != nil {
		return "", "", err
	}
	uri = gen.GetProvisioningURI(secret, username)
	return secret, uri, nil
}

func (t *TOTP) generatorFrom(cfg alaye.TOTP) *security.TOTPGenerator {
	// Config defaults are only applied once TOTP is on; setup can come before.
	d := security.DefaultTOTPConfig()
	cfg.Digits = cmp.Or(cfg.Digits, d.Digits)
	cfg.Period = cmp.Or(cfg.Period, d.Period)
	cfg.Algorithm = cmp.Or(cfg.Algorithm, d.Algorithm)
	cfg.Issuer = cmp.Or(cfg.Issuer, strings.ToUpper(def.Name))
	return security.NewTOTPGenerator(&security.TOTPConfig{
		Digits:    cfg.Digits,
		Period:    cfg.Period,
		Algorithm: cfg.Algorithm,
		Window:    cfg.WindowSize,
		Issuer:    cfg.Issuer,
	})
}

func (t *TOTP) qrPNG(w http.ResponseWriter, r *http.Request) {
	qr, ok := t.buildQR(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", `attachment; filename="totp-qr.png"`)
	w.WriteHeader(http.StatusOK)
	w.Write(qr.PNG) //nolint:errcheck
}

func (t *TOTP) qrSVG(w http.ResponseWriter, r *http.Request) {
	qr, ok := t.buildQR(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(qr.SVG)) //nolint:errcheck
}

// setup handles POST /totp/setup.
//
// It returns a new secret for the signed-in user but does not store it: a user
// whose app did not take the secret would be locked out at the next login. The
// secret takes effect once POST /totp/confirm proves that the app has it.
// Replacing a secret needs a current code from the old one, so a stolen session
// cannot take over the second factor. Setup works while TOTP is switched off in
// the config, because switching it on first would lock out everyone without one.
func (t *TOTP) setup(w http.ResponseWriter, r *http.Request) {
	user, ok := claimsUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if t.shared.Keeper == nil {
		http.Error(w, "Secret store not available", http.StatusServiceUnavailable)
		return
	}

	cfg := t.shared.State().Global.Admin.TOTP
	if current, exists := t.storedSecret(user); exists {
		if req.Code == "" {
			http.Error(w, "TOTP already configured for this user; a current code is required to replace it", http.StatusConflict)
			return
		}
		if !t.checkCode(w, user, func() bool { return t.generatorFrom(cfg).VerifyCode(current, req.Code) }) {
			return
		}
	}

	secret, uri, err := t.generateSecret(cfg, user)
	if err != nil {
		t.logger.Fields("user", user, "err", err).Error("failed to generate TOTP secret")
		http.Error(w, "Failed to generate secret", http.StatusInternalServerError)
		return
	}
	t.mu.Lock()
	t.pending[user] = pendingSecret{secret: secret, expires: time.Now().Add(totpPendingLifetime)}
	t.mu.Unlock()

	resp := map[string]string{
		"secret":    secret,
		"uri":       uri,
		"store_key": expect.Vault().AdminTOTP(user),
		"message":   "Confirm with a code from your authenticator app to finish",
	}
	if qr, err := setup.TOTPProvisioningQR(uri); err == nil {
		resp["qr_svg"] = qr.SVG
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp) //nolint:errcheck
}

// status handles GET /totp/status: whether login asks for a code at all, and
// whether the signed-in user has an authenticator set up.
func (t *TOTP) status(w http.ResponseWriter, r *http.Request) {
	user, ok := claimsUser(w, r)
	if !ok {
		return
	}
	_, configured := t.storedSecret(user)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{ //nolint:errcheck
		"enabled":    t.shared.State().Global.Admin.TOTP.Enabled.Active(),
		"configured": configured,
	})
}

func (t *TOTP) storedSecret(user string) (string, bool) {
	if t.shared.Keeper == nil {
		return "", false
	}
	b, err := t.shared.Keeper.Get(expect.Vault().AdminTOTP(user))
	return string(b), err == nil && len(b) > 0
}

// verify handles POST /totp/{user}/verify.
func (t *TOTP) verify(w http.ResponseWriter, r *http.Request) {
	user := chi.URLParam(r, "user")
	if user == "" {
		http.Error(w, "User required", http.StatusBadRequest)
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if req.Code == "" {
		http.Error(w, "Code required", http.StatusBadRequest)
		return
	}

	if t.VerifyCode(user, req.Code) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
			"valid": true,
			"user":  user,
		})
	} else {
		http.Error(w, "Invalid TOTP code", http.StatusUnauthorized)
	}
}

// TOTPHandler registers all TOTP API endpoints under /totp.
func TOTPHandler(s *Shared, r chi.Router) {
	t := NewTOTP(s)

	r.Route("/totp", func(r chi.Router) {
		r.Get("/status", t.status)
		r.Post("/setup", t.setup)
		r.Post("/confirm", t.confirm)
		r.Get("/{user}/qr.svg", t.qrSVG)
		r.Get("/{user}/qr.png", t.qrPNG)
		r.Post("/{user}/verify", t.verify)
	})
}

// claimsUser returns the signed-in user, or writes a 401.
func claimsUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	if claims, ok := auth.GetClaims(r); ok {
		if user, ok := claims["user"].(string); ok && user != "" {
			return user, true
		}
	}
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return "", false
}
