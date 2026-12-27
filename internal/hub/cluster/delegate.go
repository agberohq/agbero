package cluster

import (
	"encoding/json"
	"maps"
	"sync"
	"time"

	"github.com/hashicorp/memberlist"
	"github.com/olekukonko/ll"
	"github.com/olekukonko/zero"

	"github.com/agberohq/agbero/internal/pkg/security"
)

const (
	challengeTTL = 15 * time.Minute
	lockTTL      = 60 * time.Second
	// maxGossipMessage is the largest message that surely fits into one gossip
	// packet (1400 bytes, less encryption and framing). memberlist never sends a
	// queued message that is larger, so those go to each peer over TCP.
	maxGossipMessage = 1024

	tombstoneTTL = 24 * time.Hour
)

type delegate struct {
	mu             sync.RWMutex
	store          map[string]Envelope
	queue          *memberlist.TransmitLimitedQueue
	handler        UpdateHandler
	logger         *ll.Logger
	metrics        Metrics
	cipher         *security.Cipher
	configMgr      *Distributor
	keeperSnapshot func() map[string][]byte
	keeperWrite    func(key string, value []byte)

	// secretTimes holds when each secret was last written, as far as this node
	// knows. Without it, two nodes that join would each take the other's value.
	secretTimes map[string]int64
}

// GetBroadcasts pulls pending updates for gossip dissemination.
// memberlist calls this during background gossip rounds.
func (d *delegate) GetBroadcasts(overhead, limit int) [][]byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.queue == nil {
		return nil
	}
	return d.queue.GetBroadcasts(overhead, limit)
}

// LocalState generates a complete snapshot of local state.
// Triggered when a new node attempts a full sync during join.
func (d *delegate) LocalState(join bool) []byte {

	d.mu.RLock()
	storeCopy := make(map[string]Envelope, len(d.store))
	for k, v := range d.store {
		// The record of a written secret has no value, which a peer would take for
		// a deletion.
		if _, written := d.secretTimes[k]; v.Op == OpSecret && written {
			continue
		}
		storeCopy[k] = v
	}
	secretTimes := maps.Clone(d.secretTimes)
	d.mu.RUnlock()

	type stateDoc struct {
		Store   map[string]Envelope `json:"store"`
		Secrets []Envelope          `json:"secrets,omitempty"`
	}

	doc := stateDoc{Store: storeCopy}

	if join && d.keeperSnapshot != nil && d.cipher != nil {
		snapshot := d.keeperSnapshot()
		for key, plaintext := range snapshot {
			encrypted, err := d.cipher.Encrypt(plaintext)
			zero.Bytes(plaintext)
			if err != nil {
				d.logger.Error("cluster: failed to encrypt secret for join sync", "key", key, "err", err)
				continue
			}
			doc.Secrets = append(doc.Secrets, Envelope{
				Op:        OpSecret,
				Key:       key,
				Value:     encrypted,
				Timestamp: secretTimes[key], // 0: written before this node started
			})
		}
		if len(doc.Secrets) > 0 {
			d.logger.Info("cluster: including keeper secrets in join state", "count", len(doc.Secrets))
		}
	}

	b, err := json.Marshal(doc)
	if err != nil {
		d.logger.Error("cluster: failed to marshal local state", "err", err)
		return []byte("{}")
	}
	return b
}

// MergeRemoteState reconciles incoming state snapshots with local data.
// Safely integrates historical updates observed from peers.
func (d *delegate) MergeRemoteState(buf []byte, join bool) {
	if len(buf) == 0 {
		return
	}

	type stateDoc struct {
		Store   map[string]Envelope `json:"store"`
		Secrets []Envelope          `json:"secrets,omitempty"`
	}

	var doc stateDoc
	if err := json.Unmarshal(buf, &doc); err != nil {
		d.logger.Error("cluster: failed to unmarshal remote state", "err", err)
		return
	}

	if doc.Store == nil && len(doc.Secrets) == 0 {
		var legacy map[string]Envelope
		if err := json.Unmarshal(buf, &legacy); err == nil && len(legacy) > 0 {
			for _, env := range legacy {
				d.apply(env, false)
			}
			return
		}
	}

	for _, env := range doc.Store {
		d.apply(env, false)
	}

	// Apply encrypted keeper secrets — only present on join from a new-format node.
	if len(doc.Secrets) > 0 {
		if d.cipher == nil {
			d.logger.Warn("cluster: received keeper secrets but no cipher available — secrets dropped; ensure secret_key is configured")
		} else if d.keeperWrite == nil {
			d.logger.Warn("cluster: received keeper secrets but no keeper write handler — secrets dropped")
		} else {
			applied := 0
			for _, env := range d.newerSecrets(doc.Secrets) {
				plaintext, err := d.cipher.Decrypt(env.Value)
				if err != nil {
					d.logger.Error("cluster: failed to decrypt secret", "key", env.Key, "err", err)
					continue
				}
				d.keeperWrite(env.Key, plaintext)
				zero.Bytes(plaintext)
				applied++
			}
			d.logger.Info("cluster: applied keeper secrets from join sync", "count", applied)
		}
	}
}

// NodeMeta is required by memberlist to share node metadata.
// Currently returns an empty JSON object.
func (d *delegate) NodeMeta(limit int) []byte {
	return []byte("{}")
}

// NotifyMsg triggers when a cluster message is received.
// Unmarshals the envelope and routes it to the application logic.
func (d *delegate) NotifyMsg(b []byte) {
	if len(b) == 0 {
		return
	}
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		d.logger.Error("cluster: failed to unmarshal msg", "err", err)
		return
	}
	d.apply(env, false)
}

func (d *delegate) apply(env Envelope, local bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.metrics.IncUpdatesReceived()

	age := time.Duration(time.Now().UnixNano() - env.Timestamp)
	if age > tombstoneTTL {
		d.logger.Debug("cluster: discarding stale envelope", "key", env.Key, "age", age)
		d.metrics.IncUpdatesIgnored()
		return
	}

	if env.Op == OpRoute && routeExpired(env.Value) {
		d.metrics.IncUpdatesIgnored()
		return
	}

	existing, exists := d.store[env.Key]
	shouldApply := false
	if env.Op == OpLock {
		if exists {
			if time.Since(time.Unix(0, existing.Timestamp)) > lockTTL {
				shouldApply = true
			} else if env.Timestamp < existing.Timestamp {
				shouldApply = true
			}
		} else {
			shouldApply = true
		}
	} else {
		if !exists || env.Timestamp > existing.Timestamp {
			shouldApply = true
		}
	}
	if !shouldApply {
		d.metrics.IncUpdatesIgnored()
		return
	}
	if env.Op == OpDel {
		env.Value = nil
		d.metrics.IncDeletes()
	}
	// Broadcast must happen before any early returns so that every op —
	// including OpSecret — is disseminated to peers when it originates locally.
	if local && d.queue != nil {
		update := &peerUpdate{env: env}
		if env.Op != OpConfig && env.Op != OpCert && len(update.Message()) <= maxGossipMessage {
			d.queue.QueueBroadcast(update)
		}
	}

	// OpSecret carries sensitive key material. We must not persist the
	// encrypted value in the gossip state map (d.store) because it would be
	// re-broadcast via LocalState to every future joining node indefinitely.
	// However, we MUST record a value-stripped tombstone so that the Lamport
	// timestamp check at the top of apply() can reject replayed or out-of-order
	// OpSecret packets — without it, `exists` would always be false and every
	// replayed secret packet would be accepted unconditionally.
	if env.Op == OpSecret {
		d.handleSecretUpdate(env)
		if len(env.Value) == 0 {
			delete(d.secretTimes, env.Key)
		} else {
			d.secretTimes[env.Key] = env.Timestamp
		}
		// Store a tombstone that carries the timestamp but no key material so
		// that future envelopes for the same key are correctly ordered.
		tombstone := env
		tombstone.Value = nil
		d.store[env.Key] = tombstone
		return
	}

	d.store[env.Key] = env
	if d.handler != nil {
		switch env.Op {
		case OpCert:
			d.handleCertUpdate(env)
		case OpChallenge:
			token := env.Key[5:]
			keyAuth := string(env.Value)
			d.handler.OnClusterChallenge(token, keyAuth, env.Op == OpDel)
		case OpRoute, OpSet, OpDel:
			d.handler.OnClusterChange(env.Key, env.Value, env.Op == OpDel)
		case OpStatus:
			d.logger.Fields("node", env.Owner, "status", string(env.Value)).Debug("cluster node status change")
		case OpConfig:
			d.handleConfigUpdate(env)
		}
	}
}

func (d *delegate) get(key string) ([]byte, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	env, ok := d.store[key]
	if !ok || env.Op == OpDel {
		return nil, false
	}
	if env.Op == OpLock && time.Since(time.Unix(0, env.Timestamp)) > lockTTL {
		return nil, false
	}
	if env.Op == OpChallenge && time.Since(time.Unix(0, env.Timestamp)) > challengeTTL {
		return nil, false
	}
	return env.Value, true
}

// getEnvelope extracts the full data wrapper for inspection.
// Used for internal lock validation and timestamp checks.
func (d *delegate) getEnvelope(key string) (Envelope, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	env, ok := d.store[key]
	return env, ok
}

// handleCertUpdate processes a certificate payload.
// Decrypts the private key and delegates the certificate installation.
func (d *delegate) handleCertUpdate(env Envelope) {
	var payload CertPayload
	if err := json.Unmarshal(env.Value, &payload); err != nil {
		d.logger.Error("cluster: failed to unmarshal cert payload", "err", err)
		return
	}
	if d.cipher == nil {
		d.logger.Warn("cluster: received cert but no cipher available to decrypt")
		return
	}
	decryptedKey, err := d.cipher.Decrypt(payload.KeyPEM)
	if err != nil {
		d.logger.Error("cluster: failed to decrypt private key", "err", err)
		return
	}
	if err := d.handler.OnClusterCert(payload.Domain, payload.CertPEM, decryptedKey); err != nil {
		d.logger.Error("cluster: failed to apply cert", "err", err)
	} else {
		d.logger.Info("cluster: synced certificate", "domain", payload.Domain)
	}
}

// handleConfigUpdate processes configuration file syncs.
// Defers to the dedicated config manager for disk operations and validation.
func (d *delegate) handleConfigUpdate(env Envelope) {
	if d.configMgr != nil {
		var payload ConfigPayload
		if err := json.Unmarshal(env.Value, &payload); err != nil {
			d.logger.Fields("err", err, "sender", env.Owner).Error("cluster: failed to unmarshal config payload")
			return
		}
		d.configMgr.Apply(payload)
		return
	}
	if d.handler == nil {
		return
	}
	type configHandler interface {
		OnClusterConfigChange(domain string, rawHCL []byte, deleted bool)
	}
	if ch, ok := d.handler.(configHandler); ok {
		var payload ConfigPayload
		if err := json.Unmarshal(env.Value, &payload); err != nil {
			d.logger.Fields("err", err, "sender", env.Owner).Error("cluster: failed to unmarshal config payload")
			return
		}
		ch.OnClusterConfigChange(payload.Domain, payload.RawHCL, payload.Deleted)
	}
}

// pruneTombstones clears expired state records from memory.
// Prevents indefinitely growing state trees from removed or temporary data.
func (d *delegate) handleSecretUpdate(env Envelope) {
	if d.keeperWrite == nil {
		d.logger.Warn("cluster: received OpSecret but no keeper write handler wired")
		return
	}
	if len(env.Value) == 0 {
		// nil/empty value = deletion signal from BroadcastSecret(key, nil)
		d.keeperWrite(env.Key, nil)
		d.logger.Fields("key", env.Key).Debug("cluster: keeper secret deleted from peer broadcast")
		return
	}
	if d.cipher == nil {
		d.logger.Warn("cluster: received OpSecret but no cipher available — secret dropped")
		return
	}
	plaintext, err := d.cipher.Decrypt(env.Value)
	if err != nil {
		d.logger.Fields("key", env.Key, "err", err).Error("cluster: failed to decrypt peer secret")
		return
	}
	d.keeperWrite(env.Key, plaintext)
	zero.Bytes(plaintext)
	d.logger.Fields("key", env.Key).Debug("cluster: keeper secret synced from peer broadcast")
}

// newerSecrets picks the secrets of a peer that this node lacks or has in an older
// version. When nobody knows which of two versions is newer, each node keeps its own.
func (d *delegate) newerSecrets(received []Envelope) []Envelope {
	var own map[string][]byte
	if d.keeperSnapshot != nil {
		own = d.keeperSnapshot()
		defer func() {
			for _, plaintext := range own {
				zero.Bytes(plaintext)
			}
		}()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var newer []Envelope
	for _, env := range received {
		if env.Op != OpSecret || len(env.Value) == 0 {
			continue
		}
		known := max(d.secretTimes[env.Key], d.store[env.Key].Timestamp)
		_, have := own[env.Key]
		if env.Timestamp < known || (env.Timestamp == known && (have || known > 0)) {
			continue
		}
		if env.Timestamp > 0 {
			d.secretTimes[env.Key] = env.Timestamp
		}
		newer = append(newer, env)
	}
	return newer
}

func (d *delegate) pruneTombstones() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().UnixNano()
	for k, env := range d.store {
		age := time.Duration(now - env.Timestamp)
		switch env.Op {
		case OpDel:
			// Keep OpDel tombstones for tombstoneTTL so late-arriving OpRoute/OpSet
			// messages from partitioned nodes are correctly rejected rather than
			// resurrecting a deleted entry. After the TTL the tombstone is safe to
			// drop because any lagging peer will have been caught up by then.
			if age > tombstoneTTL {
				delete(d.store, k)
			}
		case OpLock:
			if age > lockTTL {
				delete(d.store, k)
			}
		case OpChallenge:
			if age > challengeTTL {
				delete(d.store, k)
			}
		case OpRoute:
			// Every node expires a route by its own clock; nothing is broadcast.
			if routeExpired(env.Value) {
				delete(d.store, k)
			}
		}
	}
}

// newDelegate initializes the state manager for gossip events.
// It handles conflict resolution, payload decryption, and local application.
func newDelegate(cfg Config, handler UpdateHandler, logger *ll.Logger, metrics Metrics, cipher *security.Cipher, configMgr *Distributor) *delegate {
	if metrics == nil {
		metrics = &RealMetrics{}
	}
	return &delegate{
		store:          make(map[string]Envelope),
		handler:        handler,
		logger:         logger,
		metrics:        metrics,
		cipher:         cipher,
		configMgr:      configMgr,
		keeperSnapshot: cfg.KeeperSnapshot,
		keeperWrite:    cfg.KeeperWrite,
		secretTimes:    make(map[string]int64),
	}
}

// routeExpired reports whether a route registered with a TTL has run out.
func routeExpired(value []byte) bool {
	var route struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(value, &route); err != nil {
		return false
	}
	return !route.ExpiresAt.IsZero() && time.Now().After(route.ExpiresAt)
}
