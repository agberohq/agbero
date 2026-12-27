package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/agberohq/keeper"
	"github.com/go-chi/chi/v5"
	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/cluster"
	"github.com/agberohq/agbero/internal/hub/discovery"
)

// routePayload defines the expected JSON body for route registration requests.
// It includes host, route definition, and optional TTL for automatic expiration.
type routePayload struct {
	Host       string      `json:"host"`
	Route      alaye.Route `json:"route"`
	TTLSeconds int         `json:"ttl_seconds"`
}

// Validate checks the payload and normalises its host and path in place.
func (r *routePayload) Validate() error {
	h := expect.NewRaw(r.Host)
	host, err := h.Domain()
	if err != nil {
		return fmt.Errorf("invalid host: %w", err)
	}
	r.Host = host

	if r.Route.Path == "" {
		r.Route.Path = "/"
	}

	p := expect.NewRaw(r.Route.Path)
	path, err := p.Path()
	if err != nil {
		return fmt.Errorf("invalid path: %w", err)
	}
	r.Route.Path = path

	if err := r.Route.CheckSecrets(); err != nil {
		return fmt.Errorf("invalid route: %w", err)
	}

	if r.TTLSeconds < 0 {
		return fmt.Errorf("TTL cannot be negative")
	}
	if r.TTLSeconds > 31536000 {
		return fmt.Errorf("TTL cannot exceed 31536000 seconds (1 year)")
	}

	// Backend address SSRF protection is enforced at the transport layer via
	// safedial (internal/pkg/safedial), not here. Auto-registered routes
	// always carry EnforceBackendSSRF, which blocks loopback, link-local and
	// metadata addresses at dial time regardless of what passes validation.
	//
	// We deliberately do NOT reject RFC-1918 addresses (10.x, 172.16.x,
	// 192.168.x) or "localhost" here: those are normal, legitimate backend
	// targets for services running on private networks, and blocking them
	// at validation time would reject real registrations, not just attacks.

	return nil
}

// Route provides HTTP handlers for dynamic route registration and expiration management.
// It interacts with the cluster store to persist route metadata with optional TTL.
type Route struct {
	cluster *cluster.Manager
	store   *keeper.Keeper
	logger  *ll.Logger
}

// NewRoute initializes a Route instance with shared application dependencies.
// It configures the logger namespace for consistent API-level logging.
func NewRoute(cfg *Shared) *Route {
	return &Route{
		cluster: cfg.Cluster,
		store:   cfg.Keeper,
		logger:  cfg.Logger.Namespace("api"),
	}
}

// addRoute handles POST requests to register a new route with optional expiration TTL.
// It validates payload, wraps route with metadata, and stores it in the cluster KV.
func (rt *Route) addRoute(w http.ResponseWriter, r *http.Request) {
	if rt.cluster == nil {
		rt.errorResponse(w, http.StatusServiceUnavailable, "clustering is not enabled")
		return
	}
	var payload routePayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		rt.errorResponse(w, http.StatusBadRequest, "invalid json body")
		return
	}

	err := payload.Validate()
	if err != nil {
		rt.errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	val, err := discovery.EncodeClusterRoute(payload.Route, time.Duration(payload.TTLSeconds)*time.Second)
	if err != nil {
		rt.errorResponse(w, http.StatusInternalServerError, "failed to serialize route")
		return
	}

	key := fmt.Sprintf("%s%s|%s", discovery.ClusterRoutePrefix, payload.Host, payload.Route.Path)
	rt.cluster.BroadcastRoute(key, val)

	rt.jsonResponse(w, http.StatusOK, map[string]string{
		"status": "ok",
		"key":    key,
	})
}

// deleteRoute handles DELETE requests to remove a registered route from the cluster store.
// It constructs the storage key from query params and emits a delete operation.
func (rt *Route) deleteRoute(w http.ResponseWriter, r *http.Request) {
	if rt.cluster == nil {
		rt.errorResponse(w, http.StatusServiceUnavailable, "clustering is not enabled")
		return
	}
	h := expect.NewRaw(r.URL.Query().Get("host"))
	p := expect.NewRaw(r.URL.Query().Get("path"))

	host, err := h.Domain()
	if err != nil {
		rt.errorResponse(w, http.StatusBadRequest, "host parameter is required")
		return
	}

	path, err := p.Path()
	if path == "" {
		path = "/"
	}

	key := fmt.Sprintf("%s%s|%s", discovery.ClusterRoutePrefix, host, path)
	rt.cluster.Delete(key)

	rt.jsonResponse(w, http.StatusOK, map[string]string{
		"status": "deleted",
		"key":    key,
	})
}

// errorResponse sends a standardized JSON error response with HTTP status and message.
// It ensures consistent error formatting across all route API endpoints.
func (rt *Route) errorResponse(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// jsonResponse encodes and sends a JSON response with the provided status code and data.
// It logs encoding errors internally without exposing them to the client.
func (rt *Route) jsonResponse(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if data != nil {
		if err := json.NewEncoder(w).Encode(data); err != nil {
			rt.logger.Error("failed to encode response", "err", err)
		}
	}
}

// RouterHandler registers all route management API endpoints directly on the provided chi.Router.
// It wires POST and DELETE methods to dedicated handlers on the Route instance.
func RouterHandler(s *Shared, r chi.Router) {
	rt := NewRoute(s)

	r.Group(func(r chi.Router) {
		r.Post("/route", rt.addRoute)
		r.Delete("/route", rt.deleteRoute)
	})
}
