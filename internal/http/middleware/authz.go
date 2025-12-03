package middleware

import (
	"net/http"
)

func AuthZRoles(allowed ...string) func(http.Handler) http.Handler {
	set := map[string]struct{}{}
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			val := r.Context().Value("claims")
			if val == nil {
				writeError(w, r, http.StatusForbidden, "forbidden", "No claims found in context")
				return
			}
			
			claims, ok := val.(map[string]interface{})
			if !ok {
				writeError(w, r, http.StatusForbidden, "forbidden", "Invalid claims format")
				return
			}
			
			role, _ := claims["role"].(string)
			
			if _, ok := set[role]; !ok {
				writeError(w, r, http.StatusForbidden, "forbidden", 
					map[string]interface{}{"required_roles": allowed, "user_role": role})
				return
			}
			
			next.ServeHTTP(w, r)
		})
	}
}
