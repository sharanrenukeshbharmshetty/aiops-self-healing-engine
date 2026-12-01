package auth

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// BearerMiddleware rejects requests missing a valid Authorization: Bearer <token> header
// using constant-time comparison to guard against timing side-channel attacks.
func BearerMiddleware(expectedToken string) func(http.Handler) http.Handler {
	expected := []byte(expectedToken)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(expected) == 0 {
				writeUnauthorized(w)
				return
			}

			header := r.Header.Get("Authorization")
			token, ok := strings.CutPrefix(header, "Bearer ")
			if !ok || token == "" {
				writeUnauthorized(w)
				return
			}

			if subtle.ConstantTimeCompare([]byte(token), expected) != 1 {
				writeUnauthorized(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error": "unauthorized"}` + "\n"))
}

