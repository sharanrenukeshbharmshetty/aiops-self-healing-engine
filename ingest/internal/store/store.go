package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Store wraps a PostgreSQL connection pool for incident and telemetry persistence.
type Store struct {
	pool *pgxpool.Pool
}

// IncidentInput holds the normalized fields needed to open or update an incident.
type IncidentInput struct {
	Fingerprint string
	AlertName   string
	Cluster     string
	Namespace   string
	ServiceName string
	Severity    string
	DetectedAt  time.Time
}

// Incident represents a stored incident row returned by read endpoints.
type Incident struct {
	ID            string    `json:"id"`
	Fingerprint   string    `json:"fingerprint"`
	AlertName     string    `json:"alert_name"`
	Cluster       string    `json:"cluster"`
	Namespace     string    `json:"namespace"`
	ServiceName   string    `json:"service_name"`
	Severity      string    `json:"severity"`
	Status        string    `json:"status"`
	AutonomyLevel int16     `json:"autonomy_level"`
	DetectedAt    time.Time `json:"detected_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// Connect opens a pgx connection pool and verifies database reachability with Ping.
func Connect(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	return &Store{pool: pool}, nil
}

// Ping verifies that the database pool can still reach PostgreSQL (for /readyz).
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errors.New("database store is not initialized")
	}
	return s.pool.Ping(ctx)
}

// Close releases all connections held by the pool.
func (s *Store) Close() {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.Close()
}

// CreateOrUpdateIncident inserts a new open incident or updates the existing open
// incident matching the partial unique index (uq_open_incident), returning its UUID
// and whether a new row was created.
func (s *Store) CreateOrUpdateIncident(ctx context.Context, input IncidentInput) (string, bool, error) {
	if s == nil || s.pool == nil {
		return "", false, errors.New("database store is not initialized")
	}
	if err := validateIncidentInput(&input); err != nil {
		return "", false, err
	}

	const query = `
		INSERT INTO incidents (
			fingerprint, alert_name, cluster, namespace, service_name, severity, detected_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (fingerprint) WHERE status NOT IN ('RESOLVED', 'ESCALATED')
		DO UPDATE SET
			severity = CASE
				WHEN incidents.severity = 'CRITICAL' OR EXCLUDED.severity = 'CRITICAL' THEN 'CRITICAL'
				WHEN incidents.severity = 'WARNING'  OR EXCLUDED.severity = 'WARNING'  THEN 'WARNING'
				ELSE 'INFO'
			END
		RETURNING id::text, (xmax = 0) AS created;
	`

	var id string
	var created bool
	err := s.pool.QueryRow(
		ctx,
		query,
		input.Fingerprint,
		input.AlertName,
		input.Cluster,
		input.Namespace,
		input.ServiceName,
		input.Severity,
		input.DetectedAt,
	).Scan(&id, &created)
	if err != nil {
		return "", false, fmt.Errorf("upsert incident: %w", err)
	}

	return id, created, nil
}

// ListIncidents returns the newest incidents ordered by created_at DESC (default limit 50).
func (s *Store) ListIncidents(ctx context.Context, limit int) ([]Incident, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("database store is not initialized")
	}
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}

	const query = `
		SELECT id::text, fingerprint, alert_name, cluster, namespace, service_name,
		       severity, status, autonomy_level, detected_at, created_at
		FROM incidents
		ORDER BY created_at DESC
		LIMIT $1;
	`

	rows, err := s.pool.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	defer rows.Close()

	incidents := make([]Incident, 0)
	for rows.Next() {
		var inc Incident
		if err := rows.Scan(
			&inc.ID,
			&inc.Fingerprint,
			&inc.AlertName,
			&inc.Cluster,
			&inc.Namespace,
			&inc.ServiceName,
			&inc.Severity,
			&inc.Status,
			&inc.AutonomyLevel,
			&inc.DetectedAt,
			&inc.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan incident: %w", err)
		}
		incidents = append(incidents, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate incidents: %w", err)
	}

	return incidents, nil
}

func validateIncidentInput(in *IncidentInput) error {
	in.Fingerprint = strings.TrimSpace(in.Fingerprint)
	in.AlertName = strings.TrimSpace(in.AlertName)
	in.Cluster = strings.TrimSpace(in.Cluster)
	in.Namespace = strings.TrimSpace(in.Namespace)
	in.ServiceName = strings.TrimSpace(in.ServiceName)
	in.Severity = strings.ToUpper(strings.TrimSpace(in.Severity))

	if in.Fingerprint == "" || in.AlertName == "" || in.Namespace == "" || in.ServiceName == "" {
		return errors.New("fingerprint, alert_name, namespace, and service_name are required")
	}
	if in.Cluster == "" {
		in.Cluster = "default"
	}
	if in.Severity == "" {
		in.Severity = "WARNING"
	}
	if in.DetectedAt.IsZero() {
		in.DetectedAt = time.Now().UTC()
	}
	return nil
}

