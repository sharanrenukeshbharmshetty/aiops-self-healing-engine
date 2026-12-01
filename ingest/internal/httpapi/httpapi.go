package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sharan/aiops-engine/ingest/internal/auth"
	"github.com/sharan/aiops-engine/ingest/internal/natsbus"
	"github.com/sharan/aiops-engine/ingest/internal/store"
)

const (
	maxWebhookBodyBytes = 1 << 20 // 1 MiB
	allowedCORSOrigin   = "http://localhost:5173"
)

// Server exposes the ingest HTTP API backed by PostgreSQL and NATS JetStream.
type Server struct {
	store       *store.Store
	bus         *natsbus.Bus
	bearerToken string
}

// NewServer constructs an HTTP API server with its required dependencies.
func NewServer(st *store.Store, bus *natsbus.Bus, bearerToken string) *Server {
	return &Server{
		store:       st,
		bus:         bus,
		bearerToken: bearerToken,
	}
}

type alertmanagerPayload struct {
	Status string      `json:"status"`
	Alerts []alertItem `json:"alerts"`
}

type alertItem struct {
	Status   string            `json:"status"`
	Labels   map[string]string `json:"labels"`
	StartsAt time.Time         `json:"startsAt"`
}

type alertsResponse struct {
	DeliveryID  string   `json:"delivery_id"`
	IncidentIDs []string `json:"incident_ids"`
}

// NewRouter registers liveness, readiness, and telemetry/incident routes wrapped with local CORS.
func (s *Server) NewRouter() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /api/v1/incidents", s.handleListIncidents)

	protectedAlerts := auth.BearerMiddleware(s.bearerToken)(http.HandlerFunc(s.handleAlerts))
	mux.Handle("POST /api/v1/telemetry/alerts", protectedAlerts)
	return corsMiddleware(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || s.bus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "error": "dependencies not configured"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "error": "postgres unreachable"})
		return
	}
	if err := s.bus.Ping(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "error": "nats unreachable"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || s.bus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service dependencies not initialized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}

	var payload alertmanagerPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid alertmanager json payload"})
		return
	}
	if len(payload.Alerts) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "alerts array must not be empty"})
		return
	}

	inputs := make([]store.IncidentInput, 0, len(payload.Alerts))
	for i, alert := range payload.Alerts {
		in, err := toIncidentInput(alert)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("alert[%d]: %v", i, err)})
			return
		}
		inputs = append(inputs, in)
	}

	ack, err := s.bus.PublishAlert(r.Context(), rawBody)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "failed to publish alert to event bus"})
		return
	}

	incidentIDs := make([]string, 0, len(inputs))
	for _, in := range inputs {
		id, _, err := s.store.CreateOrUpdateIncident(r.Context(), in)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist incident"})
			return
		}
		incidentIDs = append(incidentIDs, id)
	}

	deliveryID := fmt.Sprintf("%s:%d", ack.Stream, ack.Sequence)
	writeJSON(w, http.StatusAccepted, alertsResponse{
		DeliveryID:  deliveryID,
		IncidentIDs: incidentIDs,
	})
}

func toIncidentInput(alert alertItem) (store.IncidentInput, error) {
	alertName := strings.TrimSpace(alert.Labels["alertname"])
	cluster := strings.TrimSpace(alert.Labels["cluster"])
	if cluster == "" {
		cluster = "default"
	}
	namespace := strings.TrimSpace(alert.Labels["namespace"])
	if namespace == "" {
		namespace = "production"
	}
	serviceName := strings.TrimSpace(alert.Labels["service"])
	if serviceName == "" {
		serviceName = strings.TrimSpace(alert.Labels["service_name"])
	}

	if alertName == "" || serviceName == "" {
		return store.IncidentInput{}, errors.New("labels.alertname and labels.service are required")
	}

	severity := strings.TrimSpace(alert.Labels["severity"])
	if severity == "" {
		severity = "WARNING"
	}

	return store.IncidentInput{
		Fingerprint: computeFingerprint(alertName, cluster, namespace, serviceName),
		AlertName:   alertName,
		Cluster:     cluster,
		Namespace:   namespace,
		ServiceName: serviceName,
		Severity:    severity,
		DetectedAt:  alert.StartsAt,
	}, nil
}

func computeFingerprint(alertName, cluster, namespace, serviceName string) string {
	raw := fmt.Sprintf("%s|%s|%s|%s", alertName, cluster, namespace, serviceName)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database store not initialized"})
		return
	}

	limit := 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive integer"})
			return
		}
		limit = parsed
	}

	incidents, err := s.store.ListIncidents(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list incidents"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"incidents": incidents})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", allowedCORSOrigin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Vary", "Origin")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

