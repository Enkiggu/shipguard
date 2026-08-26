package database_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/database"
	"github.com/shipguard/shipguard/pkg/models"
)

func TestTenantIsolation_NoCrossTenantAccess(t *testing.T) {
	ctx := context.Background()
	store := database.NewMemoryStore()

	// Org A
	orgA := &models.Organization{
		ID:        uuid.New(),
		Name:      "Org A",
		Slug:      "org-a",
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	_ = store.CreateOrganization(ctx, orgA)

	repoA := &models.Repository{
		ID:             uuid.New(),
		OrganizationID: orgA.ID,
		Name:           "secret-payments-repo",
		FullName:       "org-a/secret-payments-repo",
		DefaultBranch:  "main",
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	_ = store.CreateRepository(ctx, repoA)

	// Org B
	orgB := &models.Organization{
		ID:        uuid.New(),
		Name:      "Org B",
		Slug:      "org-b",
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	_ = store.CreateOrganization(ctx, orgB)

	// Invariant 1: Org B attempting to fetch Org A's repository must return nil/not found
	retrievedByB, err := store.GetRepositoryByID(ctx, orgB.ID, repoA.ID)
	if err != nil {
		t.Fatalf("unexpected database query error: %v", err)
	}
	if retrievedByB != nil {
		t.Fatalf("CRITICAL SECURITY VIOLATION: Org B was able to access Org A repository: %+v", retrievedByB)
	}

	// Org A accessing its own repository must succeed
	retrievedByA, err := store.GetRepositoryByID(ctx, orgA.ID, repoA.ID)
	if err != nil || retrievedByA == nil {
		t.Fatalf("Org A failed to access its own repository: %v", err)
	}
}
