package authz

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
)

type ctxKey struct{}

// UserID returns the authenticated user ID placed in the context by Authenticate.
func UserID(ctx context.Context) string {
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// Authenticate is a stand-in for your real authentication (JWT/OIDC/session).
// For the POC it trusts the X-User-ID header. In production, verify a token
// here and put the token's subject ("sub") into the context instead.
func Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		uid := r.Header.Get("X-User-ID")
		if uid == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing X-User-ID header"})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, uid)))
	})
}

// Require wraps a handler so it only runs when the current user has
// `permission` on the entity whose ID is read from the path wildcard `pathParam`.
//
//	mux.Handle("PUT /projects/{id}", az.Require("project", "id", "edit", updateHandler))
func (c *Client) Require(entityType, pathParam, permission string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue(pathParam)
		user := UserID(r.Context())

		ok, err := c.Check(r.Context(), Ref(entityType, id), permission, user)
		if err != nil {
			// Fail closed: if Permify is unreachable, deny.
			slog.Error("permission check failed", "err", err)
			WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authorization service unavailable"})
			return
		}
		if !ok {
			slog.Info("access denied", "user", user, "entity", entityType+":"+id, "permission", permission)
			WriteJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		next(w, r)
	}
}

// WriteJSON writes v as a JSON response.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
