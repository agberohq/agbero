package relay

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/def"
)

func TestAgentStoreReleaseAllowsRename(t *testing.T) {
	s := newAgentStore(nil)
	if !s.claim("alice", []string{"path:/dev"}) {
		t.Fatal("first claim failed")
	}
	if s.claim("alice-mac", []string{"path:/dev"}) {
		t.Fatal("conflicting claim should fail while alice owns it")
	}
	s.release("alice", []string{"path:/dev"})
	if !s.claim("alice-mac", []string{"path:/dev"}) {
		t.Fatal("claim should succeed after the old owner releases")
	}
}

func TestAgentStoreSetExposuresReleasesDroppedClaims(t *testing.T) {
	s := newAgentStore(nil)
	s.put(&agentRecord{
		ID:     "alice",
		Status: def.AgentStatusActive,
		Exposures: []registeredExpose{
			{ID: "dev", Path: true},
			{ID: "backend", Path: true},
		},
	})
	if !s.claim("alice", []string{"path:/dev", "path:/backend"}) {
		t.Fatal("claim failed")
	}
	s.setExposures("alice", []registeredExpose{{ID: "dev", Path: true}})
	if !s.claim("other", []string{"path:/backend"}) {
		t.Fatal("exposure removed from the agent is still claimed")
	}
}
