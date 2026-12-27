package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olekukonko/ll"
	"github.com/olekukonko/mappo"
	"github.com/yl2chen/cidranger"
	"go.etcd.io/bbolt"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

const (
	opAdd opType = iota
	opRemove
	opSync
)

const (
	BlockTypeCIDR   BlockType = 1
	BlockTypeSingle BlockType = 0
)

var (
	bucketName     = []byte("firewall_rules")
	errBanNotFound = errors.New("not found")
)

type RuleIterator func(Rule) bool

type opType int

type BlockType uint8

type operation struct {
	Type opType
	Key  string
	Rule Rule
	Done chan struct{}
}

type Store struct {
	db     *bbolt.DB
	logger *ll.Logger
	wg     sync.WaitGroup
	once   sync.Once

	cache *mappo.Sharded[string, Rule]

	// networks indexes the CIDR keys of cache, which an exact lookup by client
	// IP can never hit. networkCount lets GetBan skip the lock when there are none.
	networksMu   sync.RWMutex
	networks     cidranger.Ranger
	networkCount atomic.Int64

	writeCh chan operation
	quit    chan struct{}

	// refs counts the engines sharing this store. A config reload hands the open
	// store to the replacement engine (bbolt holds an exclusive file lock, so the
	// file cannot simply be reopened) and the store must stay alive until the
	// draining engine has finished serving. NewStore starts at 1; each adopting
	// engine adds one; Close releases one and the last release closes the DB.
	refs atomic.Int32
}

func NewStore(dataDir expect.Folder, logger *ll.Logger) (*Store, error) {
	if !dataDir.IsSet() {
		return nil, def.ErrDataDirNotSet
	}
	if err := dataDir.Ensure("", true); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir.Path(), def.DefaultFirewallDBName)
	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open firewall db: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucketName)
		return err
	})
	if err != nil {
		db.Close()
		return nil, err
	}

	s := &Store{
		db:       db,
		logger:   logger,
		cache:    mappo.NewSharded[string, Rule](),
		networks: cidranger.NewPCTrieRanger(),
		writeCh:  make(chan operation, 1000),
		quit:     make(chan struct{}),
	}
	s.refs.Store(1)

	if err := s.loadToMemory(); err != nil {
		db.Close()
		return nil, err
	}
	s.reindexNetworks()

	s.wg.Add(1)
	go s.persistLoop()

	return s, nil
}

func (s *Store) Add(r Rule) error {
	s.cache.Set(r.IP, r)
	s.indexNetwork(r.IP)
	select {
	case s.writeCh <- operation{Type: opAdd, Key: r.IP, Rule: r}:
	default:
		s.logger.Warn("firewall write buffer full, persistence dropped to preserve throughput")
	}
	return nil
}

func (s *Store) Clear() error {
	s.cache.Clear()
	s.reindexNetworks()
	return s.db.Update(func(tx *bbolt.Tx) error {
		if err := tx.DeleteBucket(bucketName); err != nil {
			if err == bbolt.ErrBucketNotFound {
				return nil
			}
			return err
		}
		_, err := tx.CreateBucket(bucketName)
		return err
	})
}

// Close releases one reference to the store. The persist loop is stopped and the
// bolt database is closed only when the last reference is released, so a
// config-reload handover can keep the same open file alive for both the draining
// and the replacement engine.
// Safe to call multiple times per reference holder (idempotent per call) — but
// each call releases one reference, so callers must pair it with NewStore/Retain.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if s.refs.Add(-1) > 0 {
		return nil
	}
	s.once.Do(func() { close(s.quit) })
	s.wg.Wait()
	return s.db.Close()
}

func (s *Store) GetBan(ip string) (*Rule, error) {
	if r, ok := s.cache.Get(ip); ok && !r.IsExpired() {
		return &r, nil
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, errBanNotFound
	}
	// Forwarded addresses arrive as the client's proxy spelled them; bans are
	// stored in canonical form.
	if canonical := parsed.String(); canonical != ip {
		if r, ok := s.cache.Get(canonical); ok && !r.IsExpired() {
			return &r, nil
		}
	}
	if s.networkCount.Load() == 0 {
		return nil, errBanNotFound
	}

	s.networksMu.RLock()
	entries, err := s.networks.ContainingNetworks(parsed)
	s.networksMu.RUnlock()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		network := e.Network()
		if r, ok := s.cache.Get(network.String()); ok && !r.IsExpired() {
			return &r, nil
		}
	}
	return nil, errBanNotFound
}

func (s *Store) IterateActive(iter RuleIterator) error {
	s.cache.Range(func(k string, r Rule) bool {
		if r.IsExpired() {
			return true
		}
		return iter(r)
	})
	return nil
}

func (s *Store) LoadAll() ([]Rule, error) {
	var active []Rule
	s.IterateActive(func(r Rule) bool {
		active = append(active, r)
		return true
	})
	return active, nil
}

func (s *Store) PruneExpired() (int, error) {
	removed := s.cache.ClearIf(func(key string, r Rule) bool {
		return r.IsExpired()
	})
	s.reindexNetworks()

	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketName)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r Rule
			if err := json.Unmarshal(v, &r); err != nil {
				continue
			}
			if r.IsExpired() {
				_ = b.Delete(k)
			}
		}
		return nil
	})

	return removed, err
}

func (s *Store) Remove(ip string) error {
	s.cache.Delete(ip)
	s.dropNetwork(ip)
	select {
	case s.writeCh <- operation{Type: opRemove, Key: ip}:
	default:
		s.logger.Warn("firewall write buffer full, persistence dropped to preserve throughput")
	}
	return nil
}

// Retain adds a reference for an additional engine that will share this store
// (see Store.refs). Every Retain must be balanced by a Close.
func (s *Store) Retain() {
	if s == nil {
		return
	}
	s.refs.Add(1)
}

// Sync blocks until all pending write operations are persisted to disk.
func (s *Store) Sync() error {
	done := make(chan struct{})
	select {
	case s.writeCh <- operation{Type: opSync, Done: done}:
	case <-s.quit:
		return fmt.Errorf("store closed")
	}
	<-done
	return nil
}

func (s *Store) dropNetwork(key string) {
	_, network, err := net.ParseCIDR(key)
	if err != nil {
		return
	}
	s.networksMu.Lock()
	defer s.networksMu.Unlock()
	_, _ = s.networks.Remove(*network)
	s.networkCount.Store(int64(s.networks.Len()))
}

func (s *Store) indexNetwork(key string) {
	_, network, err := net.ParseCIDR(key)
	if err != nil {
		return
	}
	s.networksMu.Lock()
	defer s.networksMu.Unlock()
	if err := s.networks.Insert(cidranger.NewBasicRangerEntry(*network)); err != nil {
		s.logger.Fields("cidr", key, "err", err).Error("failed to index firewall range")
		return
	}
	s.networkCount.Store(int64(s.networks.Len()))
}

func (s *Store) loadToMemory() error {
	return s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketName)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r Rule
			if err := json.Unmarshal(v, &r); err != nil {
				continue
			}
			if !r.IsExpired() {
				s.cache.Set(string(k), r)
			}
		}
		return nil
	})
}

func (s *Store) persistLoop() {
	defer s.wg.Done()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	var ops []operation

	flush := func() {
		if len(ops) == 0 {
			return
		}

		var syncOps []operation

		// Always close sync operation channels regardless of transaction success/failure
		defer func() {
			for _, op := range syncOps {
				close(op.Done)
			}
		}()

		err := s.db.Update(func(tx *bbolt.Tx) error {
			b := tx.Bucket(bucketName)
			for _, op := range ops {
				switch op.Type {
				case opAdd:
					val, _ := json.Marshal(op.Rule)
					if err := b.Put([]byte(op.Key), val); err != nil {
						return err
					}
				case opRemove:
					if err := b.Delete([]byte(op.Key)); err != nil {
						return err
					}
				case opSync:
					syncOps = append(syncOps, op)
				}
			}
			return nil
		})

		if err != nil {
			s.logger.Fields("err", err).Error("failed to flush firewall rules to db")
		}

		ops = ops[:0]
	}

	for {
		select {
		case op := <-s.writeCh:
			ops = append(ops, op)
			if op.Type == opSync || len(ops) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.quit:
			flush()
			return
		}
	}
}

// reindexNetworks rebuilds the range index from the cache.
func (s *Store) reindexNetworks() {
	s.networksMu.Lock()
	defer s.networksMu.Unlock()
	s.networks = cidranger.NewPCTrieRanger()
	s.cache.Range(func(key string, _ Rule) bool {
		if _, network, err := net.ParseCIDR(key); err == nil {
			_ = s.networks.Insert(cidranger.NewBasicRangerEntry(*network))
		}
		return true
	})
	s.networkCount.Store(int64(s.networks.Len()))
}

type Rule struct {
	IP        string    `json:"ip"`
	Type      BlockType `json:"type"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IsExpired reports whether the ban rule has passed its expiry time.
// Rules with a zero ExpiresAt never expire.
func (r *Rule) IsExpired() bool {
	if r.ExpiresAt.IsZero() {
		return false
	}
	return time.Now().After(r.ExpiresAt)
}

// normalizeTarget returns the canonical key and type for an IP or CIDR, so that
// a ban, its lookup and its removal always agree on the spelling.
func normalizeTarget(target string) (string, BlockType) {
	target = strings.TrimSpace(target)
	if _, network, err := net.ParseCIDR(target); err == nil {
		return network.String(), BlockTypeCIDR
	}
	if ip := net.ParseIP(target); ip != nil {
		return ip.String(), BlockTypeSingle
	}
	return target, BlockTypeSingle
}
