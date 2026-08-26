package auth_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/auth"
	"github.com/shipguard/shipguard/pkg/models"
)

func TestAuthService_JWT(t *testing.T) {
	secret := "test-super-secret-key-32-characters-long"
	authSvc := auth.NewAuthService(secret)

	user := &models.User{
		ID:    uuid.New(),
		Email: "engineer@company.com",
		Name:  "Security Engineer",
	}
	orgID := uuid.New()

	token, err := authSvc.GenerateToken(user, orgID, models.RoleSecurityEngineer, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	tc, err := authSvc.ValidateToken(token)
	if err != nil {
		t.Fatalf("failed to validate token: %v", err)
	}

	if tc.UserID != user.ID {
		t.Errorf("expected user ID %s, got %s", user.ID, tc.UserID)
	}
	if tc.OrganizationID != orgID {
		t.Errorf("expected org ID %s, got %s", orgID, tc.OrganizationID)
	}
	if tc.Role != models.RoleSecurityEngineer {
		t.Errorf("expected role SECURITY_ENGINEER, got %s", tc.Role)
	}
}

func TestAuthService_PasswordHashing(t *testing.T) {
	authSvc := auth.NewAuthService("test-secret")
	password := "CorrectHorseBatteryStaple123!"

	hash, err := authSvc.HashPassword(password)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	if !authSvc.CheckPasswordHash(password, hash) {
		t.Errorf("expected password to match hash")
	}

	if authSvc.CheckPasswordHash("WrongPassword", hash) {
		t.Errorf("expected wrong password to fail check")
	}
}
