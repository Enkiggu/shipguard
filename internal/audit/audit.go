package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type AuditRepository interface {
	InsertAuditLog(ctx context.Context, log *models.AuditLog) error
}

type Service struct {
	repo AuditRepository
}

func NewService(repo AuditRepository) *Service {
	return &Service{repo: repo}
}

func (s *Service) Log(ctx context.Context, orgID uuid.UUID, actor, action, resourceType, resourceID string, metadata map[string]interface{}, ip string) {
	logEntry := &models.AuditLog{
		ID:             uuid.New(),
		OrganizationID: orgID,
		Actor:          actor,
		Action:         action,
		ResourceType:   resourceType,
		ResourceID:     resourceID,
		Metadata:       metadata,
		IPAddress:      ip,
		CreatedAt:      time.Now().UTC(),
	}

	if s.repo != nil {
		if err := s.repo.InsertAuditLog(ctx, logEntry); err != nil {
			slog.ErrorContext(ctx, "failed to persist audit log",
				"error", err,
				"action", action,
				"resource_id", resourceID,
				"org_id", orgID,
			)
		}
	}

	slog.InfoContext(ctx, "AUDIT_EVENT",
		"audit_id", logEntry.ID,
		"org_id", orgID,
		"actor", actor,
		"action", action,
		"resource_type", resourceType,
		"resource_id", resourceID,
		"ip", ip,
	)
}
