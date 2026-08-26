package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidToken   = errors.New("invalid or expired authentication token")
	ErrUnauthorized   = errors.New("unauthorized access")
	ErrForbidden      = errors.New("insufficient permissions for this action")
	ErrTenantMismatch = errors.New("cross-tenant access prohibited")
)

type contextKey string

const (
	tenantContextKey contextKey = "tenant_context"
)

type TenantContext struct {
	UserID         uuid.UUID
	OrganizationID uuid.UUID
	Role           models.Role
	Email          string
}

type Claims struct {
	UserID         string      `json:"uid"`
	OrganizationID string      `json:"oid"`
	Role           models.Role `json:"role"`
	Email          string      `json:"email"`
	jwt.RegisteredClaims
}

type AuthService struct {
	jwtSecret []byte
}

func NewAuthService(secret string) *AuthService {
	return &AuthService{
		jwtSecret: []byte(secret),
	}
}

func (s *AuthService) HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

func (s *AuthService) CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

func (s *AuthService) GenerateToken(user *models.User, orgID uuid.UUID, role models.Role, duration time.Duration) (string, error) {
	claims := Claims{
		UserID:         user.ID.String(),
		OrganizationID: orgID.String(),
		Role:           role,
		Email:          user.Email,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "shipguard-auth",
			Subject:   user.ID.String(),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.jwtSecret)
}

func (s *AuthService) ValidateToken(tokenString string) (*TenantContext, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.jwtSecret, nil
	})

	if err != nil || !token.Valid {
		return nil, ErrInvalidToken
	}

	claims, ok := token.Claims.(*Claims)
	if !ok {
		return nil, ErrInvalidToken
	}

	uid, err := uuid.Parse(claims.UserID)
	if err != nil {
		return nil, ErrInvalidToken
	}

	oid, err := uuid.Parse(claims.OrganizationID)
	if err != nil {
		return nil, ErrInvalidToken
	}

	return &TenantContext{
		UserID:         uid,
		OrganizationID: oid,
		Role:           claims.Role,
		Email:          claims.Email,
	}, nil
}

func WithTenantContext(ctx context.Context, tc *TenantContext) context.Context {
	return context.WithValue(ctx, tenantContextKey, tc)
}

func GetTenantContext(ctx context.Context) (*TenantContext, bool) {
	tc, ok := ctx.Value(tenantContextKey).(*TenantContext)
	return tc, ok
}

func GetOrgID(ctx context.Context) (uuid.UUID, error) {
	if tc, ok := GetTenantContext(ctx); ok && tc.OrganizationID != uuid.Nil {
		return tc.OrganizationID, nil
	}
	return uuid.Nil, ErrUnauthorized
}

func (s *AuthService) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, `{"code":"UNAUTHORIZED","message":"Missing Authorization header"}`, http.StatusUnauthorized)
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			http.Error(w, `{"code":"UNAUTHORIZED","message":"Invalid token format, expected Bearer <token>"}`, http.StatusUnauthorized)
			return
		}

		tc, err := s.ValidateToken(parts[1])
		if err != nil {
			http.Error(w, `{"code":"UNAUTHORIZED","message":"Invalid or expired session"}`, http.StatusUnauthorized)
			return
		}

		ctx := WithTenantContext(r.Context(), tc)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireRole(allowedRoles ...models.Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tc, ok := GetTenantContext(r.Context())
			if !ok {
				http.Error(w, `{"code":"UNAUTHORIZED","message":"Authentication required"}`, http.StatusUnauthorized)
				return
			}

			allowed := false
			for _, role := range allowedRoles {
				if tc.Role == role || tc.Role == models.RoleOwner { // Owner has superadmin within org
					allowed = true
					break
				}
			}

			if !allowed {
				http.Error(w, `{"code":"FORBIDDEN","message":"You do not have permission to perform this action"}`, http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
