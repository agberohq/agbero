package cluster

import (
	"bytes"
	"maps"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/pkg/security"
)

type secretNode struct {
	*delegate
	keeper map[string]string
}

func (n secretNode) write(t *testing.T, key, value string) {
	t.Helper()
	encrypted, err := n.cipher.Encrypt([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	n.apply(Envelope{Op: OpSecret, Key: key, Value: encrypted, Timestamp: time.Now().UnixNano()}, true)
}

// exchange is what memberlist does between two nodes: each merges the other's state.
func exchange(a, b secretNode, join bool) {
	stateA, stateB := a.LocalState(join), b.LocalState(join)
	a.MergeRemoteState(stateB, join)
	b.MergeRemoteState(stateA, join)
}

func newSecretNode(t *testing.T, keeper map[string]string) secretNode {
	t.Helper()
	cipher, err := security.NewCipher("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	n := secretNode{keeper: maps.Clone(keeper)}
	n.delegate = newDelegate(Config{
		KeeperSnapshot: func() map[string][]byte {
			out := make(map[string][]byte)
			for k, v := range n.keeper {
				out[k] = []byte(v)
			}
			return out
		},
		KeeperWrite: func(key string, value []byte) {
			if value == nil {
				delete(n.keeper, key)
				return
			}
			n.keeper[key] = string(bytes.Clone(value))
		},
	}, NewMockHandler(), testLoogerCluster, nil, cipher, nil)
	return n
}

// On a join both sides sent all secrets as if just written, so the nodes swapped
// their versions, and a returning node brought its outdated one back.
func TestSecrets_JoinKeepsTheNewerVersion(t *testing.T) {
	up := newSecretNode(t, map[string]string{"app/key": "old", "app/gone": "x"})
	up.write(t, "app/key", "new")
	up.apply(Envelope{Op: OpSecret, Key: "app/gone", Timestamp: time.Now().UnixNano()}, true)
	back := newSecretNode(t, map[string]string{"app/key": "old", "app/gone": "x", "app/only-here": "y"})

	exchange(up, back, true)

	want := map[string]string{"app/key": "new", "app/only-here": "y"}
	for name, n := range map[string]secretNode{"running": up, "returning": back} {
		if !maps.Equal(n.keeper, want) {
			t.Errorf("%s node has %v, want %v", name, n.keeper, want)
		}
	}
}

// The record of a written secret was exchanged without its value, which the peer
// took for a deletion of the secret.
func TestSecrets_PeriodicExchangeDeletesNothing(t *testing.T) {
	a := newSecretNode(t, map[string]string{"app/key": "old"})
	b := newSecretNode(t, map[string]string{"app/key": "old"})
	a.write(t, "app/key", "new") // the broadcast does not reach b

	exchange(a, b, false)

	if a.keeper["app/key"] != "new" || b.keeper["app/key"] != "old" {
		t.Errorf("a has %q, b has %q; want new and old", a.keeper["app/key"], b.keeper["app/key"])
	}
}
