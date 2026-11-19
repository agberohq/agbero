package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// Relay client configuration (agent and expose blocks), edited in place.
//
// Like route auth, these edits go through hclwrite so comments and hand-made
// formatting in the host file survive; the full host is then parsed and
// validated (agent fields, expose ids, expose → agent references) before it is
// written. Secrets are write-only: an empty enroll/token leaves the stored
// value untouched, and nothing here ever returns one.

type relayAgentBody struct {
	Name          string  `json:"name"`
	Rename        *string `json:"rename,omitempty"`
	Relay         *string `json:"relay,omitempty"`
	Enroll        *string `json:"enroll,omitempty"`
	Token         *string `json:"token,omitempty"`
	Local         *string `json:"local,omitempty"`
	LocalSNI      *string `json:"local_sni,omitempty"`
	LocalInsecure *bool   `json:"local_insecure,omitempty"`
	Insecure      *bool   `json:"insecure,omitempty"`
	Delete        bool    `json:"delete,omitempty"`
}

type relayExposeBody struct {
	Route     string  `json:"route"`
	ID        string  `json:"id"`
	Rename    *string `json:"rename,omitempty"`
	Via       *string `json:"via,omitempty"`
	Path      *bool   `json:"path,omitempty"`
	Subdomain *bool   `json:"subdomain,omitempty"`
	LocalHost *string `json:"local_host,omitempty"`
	LocalPath *string `json:"local_path,omitempty"`
	Delete    bool    `json:"delete,omitempty"`
}

func (a *Auth) relayAgent(w http.ResponseWriter, r *http.Request) {
	domain, _, ok := a.lookupHost(w, r)
	if !ok {
		return
	}
	var body relayAgentBody
	if !decodeAuthJSON(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		a.errorResponse(w, http.StatusBadRequest, "agent name is required")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _, raw, err := a.mutationContext(domain)
	if err != nil {
		a.writeMutationError(w, err)
		return
	}
	mutated, err := mutateRelayAgent(raw, body)
	if err != nil {
		a.errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := a.applyHCL(domain, mutated); err != nil {
		a.writeMutationError(w, err)
		return
	}
	a.jsonResponse(w, http.StatusOK, map[string]any{"status": "ok", "host": domain, "agent": body.Name})
}

func (a *Auth) relayExpose(w http.ResponseWriter, r *http.Request) {
	domain, _, ok := a.lookupHost(w, r)
	if !ok {
		return
	}
	var body relayExposeBody
	if !decodeAuthJSON(w, r, &body) {
		return
	}
	routePath, err := authRoutePath(body.Route)
	if err != nil {
		a.errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Route = routePath
	body.ID = strings.TrimSpace(body.ID)
	if body.ID == "" {
		a.errorResponse(w, http.StatusBadRequest, "expose id is required")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _, raw, err := a.mutationContext(domain)
	if err != nil {
		a.writeMutationError(w, err)
		return
	}
	mutated, err := mutateRelayExpose(raw, body)
	if err != nil {
		a.errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := a.applyHCL(domain, mutated); err != nil {
		a.writeMutationError(w, err)
		return
	}
	a.jsonResponse(w, http.StatusOK, map[string]any{"status": "ok", "host": domain, "route": routePath, "expose": body.ID})
}

func mutateRelayAgent(src []byte, b relayAgentBody) ([]byte, error) {
	file, diags := hclwrite.ParseConfig(src, "host.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse HCL: %s", diags.Error())
	}
	root := file.Body()
	block := findLabeledBlock(root, "agent", b.Name)
	if b.Delete {
		if block == nil {
			return nil, fmt.Errorf("agent %q not found", b.Name)
		}
		root.RemoveBlock(block)
		return file.Bytes(), nil
	}
	if block == nil {
		root.AppendNewline()
		block = root.AppendNewBlock("agent", []string{b.Name})
	}
	if b.Rename != nil {
		if n := strings.TrimSpace(*b.Rename); n != "" && n != b.Name {
			if findLabeledBlock(root, "agent", n) != nil {
				return nil, fmt.Errorf("agent %q already exists", n)
			}
			block.SetLabels([]string{n})
		}
	}
	body := block.Body()
	setOptionalString(body, "relay", b.Relay)
	setSecretString(body, "enroll", b.Enroll)
	setSecretString(body, "token", b.Token)
	setOptionalString(body, "local", b.Local)
	setOptionalString(body, "local_sni", b.LocalSNI)
	setOptionalBool(body, "local_insecure", b.LocalInsecure)
	setOptionalBool(body, "insecure", b.Insecure)
	return file.Bytes(), nil
}

func mutateRelayExpose(src []byte, b relayExposeBody) ([]byte, error) {
	file, diags := hclwrite.ParseConfig(src, "host.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse HCL: %s", diags.Error())
	}
	route := findRouteBlock(file.Body(), b.Route)
	if route == nil {
		return nil, fmt.Errorf("route %q not found", b.Route)
	}
	rb := route.Body()
	block := findLabeledBlock(rb, "expose", b.ID)
	if b.Delete {
		if block == nil {
			return nil, fmt.Errorf("expose %q not found", b.ID)
		}
		rb.RemoveBlock(block)
		return file.Bytes(), nil
	}
	if block == nil {
		rb.AppendNewline()
		block = rb.AppendNewBlock("expose", []string{b.ID})
	}
	if b.Rename != nil {
		if n := strings.TrimSpace(*b.Rename); n != "" && n != b.ID {
			if findLabeledBlock(rb, "expose", n) != nil {
				return nil, fmt.Errorf("expose %q already exists on this route", n)
			}
			block.SetLabels([]string{n})
		}
	}
	body := block.Body()
	setOptionalString(body, "via", b.Via)
	setOptionalBool(body, "path", b.Path)
	setOptionalBool(body, "subdomain", b.Subdomain)
	setOptionalString(body, "local_host", b.LocalHost)
	setOptionalString(body, "local_path", b.LocalPath)
	return file.Bytes(), nil
}

func findLabeledBlock(body *hclwrite.Body, blockType, label string) *hclwrite.Block {
	for _, block := range body.Blocks() {
		if block.Type() != blockType {
			continue
		}
		if l := block.Labels(); len(l) == 1 && l[0] == label {
			return block
		}
	}
	return nil
}

func setOptionalBool(body *hclwrite.Body, name string, value *bool) {
	if value == nil {
		return
	}
	body.SetAttributeValue(name, cty.BoolVal(*value))
}

// setSecretString writes a secret only when one is supplied. Empty means
// "keep what is stored", never "clear it": the admin UI cannot see the
// current value, so it must not be able to erase it by accident.
func setSecretString(body *hclwrite.Body, name string, value *string) {
	if value == nil || strings.TrimSpace(*value) == "" {
		return
	}
	body.SetAttributeValue(name, cty.StringVal(strings.TrimSpace(*value)))
}
