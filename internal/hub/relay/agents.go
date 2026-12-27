package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/agberohq/oshodi"

	"github.com/agberohq/agbero/internal/core/def"
)

const (
	agentsBucket = def.RelayAgentsBucket
	claimsBucket = def.RelayClaimsBucket
)

var (
	errAuth      = errors.New(def.ErrRelayAuth)
	errMaxAgents = errors.New("max agents reached")
	errRevoked   = errors.New("agent revoked")
)

type agentRecord struct {
	ID             string             `json:"id"`
	CredentialHash string             `json:"credential_hash"`
	Status         string             `json:"status"`
	CreatedAt      time.Time          `json:"created_at"`
	LastSeen       time.Time          `json:"last_seen"`
	Exposures      []registeredExpose `json:"exposures"`
}

type agentStore struct {
	mu      sync.Mutex
	db      *oshodi.DB
	agents  *oshodi.Bucket
	claims  *oshodi.Bucket
	records map[string]*agentRecord
	owners  map[string]string
}

func (s *agentStore) claim(owner string, keys []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		if current, exists := s.owners[key]; exists && current != owner {
			return false
		}
	}
	for _, key := range keys {
		if _, exists := s.owners[key]; exists {
			continue
		}
		s.owners[key] = owner
		if s.claims != nil {
			_ = s.claims.Set([]byte(key), []byte(owner))
		}
	}
	return true
}

func (s *agentStore) enroll(id, enrollToken, expectedToken string, maxAgents int) (string, error) {
	if subtle.ConstantTimeCompare([]byte(enrollToken), []byte(expectedToken)) != 1 {
		return "", errAuth
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.records[id]
	if rec != nil && rec.Status == def.AgentStatusRevoked {
		return "", errRevoked
	}
	if rec == nil {
		active := 0
		for _, r := range s.records {
			if r.Status == def.AgentStatusActive {
				active++
			}
		}
		if maxAgents > 0 && active >= maxAgents {
			return "", errMaxAgents
		}
		rec = &agentRecord{ID: id, Status: def.AgentStatusActive, CreatedAt: time.Now().UTC()}
		s.records[id] = rec
	}
	credential, err := newCredential()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(credential))
	rec.CredentialHash = hex.EncodeToString(sum[:])
	rec.Status = def.AgentStatusActive
	rec.LastSeen = time.Now().UTC()
	if s.agents != nil {
		if data, err := json.Marshal(rec); err == nil {
			_ = s.agents.Set([]byte(id), data)
		}
	}
	return credential, nil
}

func (s *agentStore) get(id string) (*agentRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (s *agentStore) put(rec *agentRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.ID] = rec
	if s.agents != nil {
		if data, err := json.Marshal(rec); err == nil {
			_ = s.agents.Set([]byte(rec.ID), data)
		}
	}
}

// release drops the keys still owned by owner, when its session closes or a
// re-registration removes an exposure.
func (s *agentStore) release(owner string, keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		if current, exists := s.owners[key]; exists && current == owner {
			delete(s.owners, key)
			if s.claims != nil {
				_ = s.claims.Delete([]byte(key))
			}
		}
	}
}

func (s *agentStore) setExposures(id string, exposures []registeredExpose) {
	rec, ok := s.get(id)
	if !ok {
		return
	}
	keep := make(map[string]bool)
	for _, ex := range exposures {
		for _, key := range registeredExposeKeys(ex) {
			keep[key] = true
		}
	}
	var dropped []string
	for _, ex := range rec.Exposures {
		for _, key := range registeredExposeKeys(ex) {
			if !keep[key] {
				dropped = append(dropped, key)
			}
		}
	}
	s.release(id, dropped)
	rec.Exposures = exposures
	rec.LastSeen = time.Now().UTC()
	s.put(rec)
}

func (s *agentStore) verifyCredential(id, credential string) bool {
	rec, ok := s.get(id)
	if !ok || rec.Status != def.AgentStatusActive || credential == "" {
		return false
	}
	sum := sha256.Sum256([]byte(credential))
	got := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(rec.CredentialHash)) == 1
}

func newAgentStore(db *oshodi.DB) *agentStore {
	s := &agentStore{
		db:      db,
		records: make(map[string]*agentRecord),
		owners:  make(map[string]string),
	}
	if db == nil {
		return s
	}
	if agents, err := db.Bucket(agentsBucket); err == nil {
		s.agents = agents
	}
	if claims, err := db.Bucket(claimsBucket); err == nil {
		s.claims = claims
	}
	if s.agents != nil {
		_ = s.agents.Scan(func(k, v []byte) bool {
			var rec agentRecord
			if json.Unmarshal(v, &rec) == nil && rec.ID != "" {
				s.records[rec.ID] = &rec
			}
			return true
		})
	}
	// Claims are runtime ownership, not durable state. Loading them after a
	// restart would let a stale agent name block exposures forever.
	return s
}

func newCredential() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// registeredExposeKeys mirrors the relay's claim key format.
func registeredExposeKeys(ex registeredExpose) []string {
	keys := make([]string, 0, 4)
	if ex.Path {
		keys = append(keys, "path:/"+ex.ID)
	}
	if ex.Subdomain {
		keys = append(keys, "sub:"+ex.ID)
	}
	if ex.TCPPort > 0 {
		keys = append(keys, "tcp:"+strconv.Itoa(ex.TCPPort))
	}
	if ex.UDPPort > 0 {
		keys = append(keys, "udp:"+strconv.Itoa(ex.UDPPort))
	}
	return keys
}
