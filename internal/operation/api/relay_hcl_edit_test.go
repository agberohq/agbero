package api

import (
	"regexp"
	"strings"
	"testing"
)

const relayHostHCL = `domains = ["show.localhost"]

# the agent that publishes the docs
agent "alice" {
  relay  = "https://relay.example.com:8443"
  enroll = "ss://tunnel/relay"
}

route "/" {
  web {
    root = "/srv/docs" # keep me
  }

  expose "show" {
    via  = "alice"
    path = true
  }
}
`

func TestMutateRelayAgentKeepsCommentsAndSecret(t *testing.T) {
	relay := "https://relay2.example.com:8443"
	empty := ""
	insecure := true
	out, err := mutateRelayAgent([]byte(relayHostHCL), relayAgentBody{Name: "alice", Relay: &relay, Enroll: &empty, LocalInsecure: &insecure})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# the agent that publishes the docs", "# keep me", `relay2.example.com`, "local_insecure = true"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	// hclwrite aligns attributes, so assert the key and value, not spacing.
	if !regexp.MustCompile(`enroll\s*=\s*"ss://tunnel/relay"`).MatchString(s) {
		t.Fatalf("enroll secret was not preserved in:\n%s", s)
	}
}

func TestMutateRelayAgentCreateRenameDelete(t *testing.T) {
	relay := "https://r.example.com"
	out, err := mutateRelayAgent([]byte(relayHostHCL), relayAgentBody{Name: "bob", Relay: &relay})
	if err != nil || !strings.Contains(string(out), `agent "bob"`) {
		t.Fatalf("create: %v\n%s", err, out)
	}
	carol := "carol"
	out, err = mutateRelayAgent(out, relayAgentBody{Name: "bob", Rename: &carol})
	if err != nil || !strings.Contains(string(out), `agent "carol"`) || strings.Contains(string(out), `agent "bob"`) {
		t.Fatalf("rename: %v\n%s", err, out)
	}
	alice := "alice"
	if _, err := mutateRelayAgent(out, relayAgentBody{Name: "carol", Rename: &alice}); err == nil {
		t.Fatal("rename onto an existing agent must fail")
	}
	out, err = mutateRelayAgent(out, relayAgentBody{Name: "carol", Delete: true})
	if err != nil || strings.Contains(string(out), `agent "carol"`) {
		t.Fatalf("delete: %v\n%s", err, out)
	}
}

func TestMutateRelayExpose(t *testing.T) {
	sub := true
	out, err := mutateRelayExpose([]byte(relayHostHCL), relayExposeBody{Route: "/", ID: "show", Subdomain: &sub})
	if err != nil || !strings.Contains(string(out), "subdomain = true") {
		t.Fatalf("update: %v\n%s", err, out)
	}
	via := "alice"
	out, err = mutateRelayExpose(out, relayExposeBody{Route: "/", ID: "docs", Via: &via})
	if err != nil || !strings.Contains(string(out), `expose "docs"`) {
		t.Fatalf("create: %v\n%s", err, out)
	}
	out, err = mutateRelayExpose(out, relayExposeBody{Route: "/", ID: "docs", Delete: true})
	if err != nil || strings.Contains(string(out), `expose "docs"`) {
		t.Fatalf("delete: %v\n%s", err, out)
	}
	if _, err := mutateRelayExpose(out, relayExposeBody{Route: "/missing", ID: "x"}); err == nil {
		t.Fatal("unknown route must fail")
	}
	if !strings.Contains(string(out), "# keep me") {
		t.Fatal("comments lost")
	}
}
