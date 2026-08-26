package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	StreamScanJobs = "SHIPGUARD_SCAN_JOBS"
	SubjectScanJob = "scan.job.created"
	SubjectScanDLQ = "scan.job.dlq"
	ConsumerName   = "scan-processor-worker"
)

type ScanJobMessage struct {
	JobID          uuid.UUID `json:"jobId"`
	ScanID         uuid.UUID `json:"scanId"`
	RepositoryID   uuid.UUID `json:"repositoryId"`
	OrganizationID uuid.UUID `json:"organizationId"`
	RepoFullName   string    `json:"repoFullName"`
	CommitSHA      string    `json:"commitSha"`
	Branch         string    `json:"branch"`
	CloneURL       string    `json:"cloneUrl"`
	AttemptCount   int       `json:"attemptCount"`
	MaxRetries     int       `json:"maxRetries"`
	LastError      string    `json:"lastError,omitempty"`
	QueuedAt       time.Time `json:"queuedAt"`
}

type Queue interface {
	PublishScanJob(ctx context.Context, job *ScanJobMessage) error
	PublishDLQ(ctx context.Context, job *ScanJobMessage, reason string) error
	SubscribeScanJobs(ctx context.Context, handler func(ctx context.Context, job *ScanJobMessage) error) error
	Close() error
}

type NatsQueue struct {
	nc *nats.Conn
	js jetstream.JetStream
}

func NewNatsQueue(natsURL string) (*NatsQueue, error) {
	nc, err := nats.Connect(natsURL,
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(10),
		nats.ReconnectWait(2*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to NATS: %w", err)
	}

	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("failed to initialize JetStream: %w", err)
	}

	// Create or update stream
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:      StreamScanJobs,
		Subjects:  []string{"scan.job.*"},
		Retention: jetstream.WorkQueuePolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    24 * time.Hour,
	})
	if err != nil {
		slog.Warn("Failed to configure stream, JetStream might already be configured", "error", err)
	}

	return &NatsQueue{nc: nc, js: js}, nil
}

func (q *NatsQueue) PublishScanJob(ctx context.Context, job *ScanJobMessage) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}

	_, err = q.js.Publish(ctx, SubjectScanJob, data)
	if err != nil {
		return fmt.Errorf("failed to publish scan job: %w", err)
	}

	slog.InfoContext(ctx, "Scan job published to NATS JetStream",
		"job_id", job.JobID,
		"scan_id", job.ScanID,
		"repo", job.RepoFullName,
	)
	return nil
}

func (q *NatsQueue) PublishDLQ(ctx context.Context, job *ScanJobMessage, reason string) error {
	job.LastError = reason
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}

	_, err = q.js.Publish(ctx, SubjectScanDLQ, data)
	if err != nil {
		return fmt.Errorf("failed to publish DLQ message: %w", err)
	}

	slog.ErrorContext(ctx, "Scan job dead-lettered to DLQ",
		"job_id", job.JobID,
		"scan_id", job.ScanID,
		"attempts", job.AttemptCount,
		"reason", reason,
	)
	return nil
}

func (q *NatsQueue) SubscribeScanJobs(ctx context.Context, handler func(ctx context.Context, job *ScanJobMessage) error) error {
	cons, err := q.js.CreateOrUpdateConsumer(ctx, StreamScanJobs, jetstream.ConsumerConfig{
		Durable:   ConsumerName,
		AckPolicy: jetstream.AckExplicitPolicy,
		FilterSubject: SubjectScanJob,
		MaxDeliver: 3,
		AckWait:   120 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("failed to create JetStream consumer: %w", err)
	}

	iter, err := cons.Messages()
	if err != nil {
		return fmt.Errorf("failed to start message iterator: %w", err)
	}

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				msg, err := iter.Next()
				if err != nil {
					time.Sleep(100 * time.Millisecond)
					continue
				}

				var job ScanJobMessage
				if err := json.Unmarshal(msg.Data(), &job); err != nil {
					_ = msg.Term() // Poison message
					continue
				}

				job.AttemptCount++
				err = handler(ctx, &job)
				if err != nil {
					if job.AttemptCount >= job.MaxRetries {
						_ = q.PublishDLQ(ctx, &job, err.Error())
						_ = msg.Term()
					} else {
						// Exponential backoff nak
						_ = msg.NakWithDelay(time.Duration(job.AttemptCount*5) * time.Second)
					}
				} else {
					_ = msg.Ack()
				}
			}
		}
	}()

	return nil
}

func (q *NatsQueue) Close() error {
	q.nc.Close()
	return nil
}

// In-Memory Queue for standalone execution, tests, and demo mode
type MemoryQueue struct {
	mu      sync.Mutex
	jobs    chan *ScanJobMessage
	dlq     []*ScanJobMessage
	handler func(ctx context.Context, job *ScanJobMessage) error
	closed  bool
}

func NewMemoryQueue(bufferSize int) *MemoryQueue {
	return &MemoryQueue{
		jobs: make(chan *ScanJobMessage, bufferSize),
		dlq:  make([]*ScanJobMessage, 0),
	}
}

func (m *MemoryQueue) PublishScanJob(ctx context.Context, job *ScanJobMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("queue is closed")
	}

	select {
	case m.jobs <- job:
		slog.InfoContext(ctx, "Scan job published to in-memory queue", "job_id", job.JobID, "scan_id", job.ScanID)
		return nil
	default:
		return fmt.Errorf("in-memory queue is full")
	}
}

func (m *MemoryQueue) PublishDLQ(ctx context.Context, job *ScanJobMessage, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	job.LastError = reason
	m.dlq = append(m.dlq, job)
	slog.ErrorContext(ctx, "Scan job sent to Memory DLQ", "job_id", job.JobID, "reason", reason)
	return nil
}

func (m *MemoryQueue) SubscribeScanJobs(ctx context.Context, handler func(ctx context.Context, job *ScanJobMessage) error) error {
	m.handler = handler

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case job, ok := <-m.jobs:
				if !ok {
					return
				}
				job.AttemptCount++
				if err := handler(ctx, job); err != nil {
					if job.AttemptCount >= job.MaxRetries {
						_ = m.PublishDLQ(ctx, job, err.Error())
					} else {
						// Retry with delay
						go func(j *ScanJobMessage) {
							time.Sleep(time.Duration(j.AttemptCount) * time.Second)
							_ = m.PublishScanJob(context.Background(), j)
						}(job)
					}
				}
			}
		}
	}()

	return nil
}

func (m *MemoryQueue) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.jobs)
	}
	return nil
}
