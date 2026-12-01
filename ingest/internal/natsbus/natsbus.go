package natsbus

import (
	"context"
	"errors"
	"fmt"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	StreamName     = "AIOPS_EVENTS"
	SubjectAlerts  = "telemetry.alerts"
	SubjectChanges = "telemetry.changes"
)

// Bus wraps a NATS connection and JetStream context for durable telemetry events.
type Bus struct {
	conn *nats.Conn
	js   jetstream.JetStream
}

// Connect establishes a NATS connection, initializes JetStream, and ensures the
// AIOPS_EVENTS stream exists with subjects for alerts and changes.
func Connect(ctx context.Context, natsURL string) (*Bus, error) {
	conn, err := nats.Connect(natsURL)
	if err != nil {
		return nil, fmt.Errorf("connect nats: %w", err)
	}

	js, err := jetstream.New(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("init jetstream: %w", err)
	}

	_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:      StreamName,
		Subjects:  []string{SubjectAlerts, SubjectChanges},
		Storage:   jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy,
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ensure stream %s: %w", StreamName, err)
	}

	return &Bus{conn: conn, js: js}, nil
}

// PublishAlert durably publishes a raw alert payload to telemetry.alerts and waits for JetStream ack.
func (b *Bus) PublishAlert(ctx context.Context, payload []byte) (*jetstream.PubAck, error) {
	if b == nil || b.js == nil {
		return nil, errors.New("natsbus is not initialized")
	}
	ack, err := b.js.Publish(ctx, SubjectAlerts, payload)
	if err != nil {
		return nil, fmt.Errorf("publish alert to %s: %w", SubjectAlerts, err)
	}
	return ack, nil
}

// Ping verifies the underlying NATS connection is active (for /readyz health checks).
func (b *Bus) Ping() error {
	if b == nil || b.conn == nil || !b.conn.IsConnected() {
		return errors.New("nats connection is not ready")
	}
	return nil
}

// Close drains buffered messages and closes the NATS connection cleanly.
func (b *Bus) Close() {
	if b == nil || b.conn == nil {
		return
	}
	if err := b.conn.Drain(); err != nil {
		b.conn.Close()
	}
}

