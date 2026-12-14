package goauth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/labstack/echo/v4"
)

const (
	sessionKeyUserID         = "goauth_user_id"
	sessionKeySessionVersion = "goauth_session_version"

	echoCtxUserKey = "goauth_user"

	// PasswordChangeRequiredCode identifies a session that cannot access protected routes yet.
	PasswordChangeRequiredCode = "PASSWORD_CHANGE_REQUIRED"
)

type contextKey string

const userContextKey contextKey = "goauth_user"

func sameSiteLax() http.SameSite { return http.SameSiteLaxMode }

// SessionMiddleware loads/saves the SCS session for every request and
// enforces an Origin-header CSRF check on unsafe methods. Apply it once,
// globally, before any goauth routes or guarded routes.
func (a *Auth) SessionMiddleware() echo.MiddlewareFunc {
	loadAndSave := echo.WrapMiddleware(a.sessions.LoadAndSave)
	originCheck := a.originCheckMiddleware()
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return originCheck(loadAndSave(next))
	}
}

// originCheckMiddleware rejects unsafe requests from untrusted origins. When
// Origin is absent, it checks Fetch Metadata or Referer when available.
func (a *Auth) originCheckMiddleware() echo.MiddlewareFunc {
	allowed := map[string]struct{}{}
	for _, o := range a.cfg.Origins {
		allowed[o] = struct{}{}
		if normalized, ok := originOf(o); ok {
			allowed[normalized] = struct{}{}
		}
	}
	if a.cfg.PublicBaseURL != "" {
		allowed[a.cfg.PublicBaseURL] = struct{}{}
		if normalized, ok := originOf(a.cfg.PublicBaseURL); ok {
			allowed[normalized] = struct{}{}
		}
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			switch c.Request().Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				return next(c)
			}
			origin := c.Request().Header.Get("Origin")
			if origin == "null" {
				return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
			}
			if origin != "" {
				if _, ok := allowed[origin]; ok {
					return next(c)
				}
				if normalized, ok := originOf(origin); ok {
					if _, allowed := allowed[normalized]; allowed {
						return next(c)
					}
				}
				return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
			}

			fetchSite, hasFetchSite := c.Request().Header[http.CanonicalHeaderKey("Sec-Fetch-Site")]
			if hasFetchSite {
				if len(fetchSite) == 1 && (fetchSite[0] == "same-origin" || fetchSite[0] == "none") {
					return next(c)
				}
				return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
			}

			referer, hasReferer := c.Request().Header[http.CanonicalHeaderKey("Referer")]
			if hasReferer {
				if len(referer) != 1 {
					return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
				}
				normalized, ok := originOf(referer[0])
				if !ok {
					return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
				}
				if _, ok := allowed[normalized]; !ok {
					return echo.NewHTTPError(http.StatusForbidden, "origin not allowed")
				}
				return next(c)
			}

			return next(c)
		}
	}
}

func originOf(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

// createSession renews the session token (fixation protection) and binds it
// to the user.
func (a *Auth) createSession(c echo.Context, user *User) error {
	ctx := c.Request().Context()
	if err := a.sessions.RenewToken(ctx); err != nil {
		return err
	}
	a.sessions.Put(ctx, sessionKeyUserID, int(user.ID))
	a.sessions.Put(ctx, sessionKeySessionVersion, user.SessionVersion)
	return nil
}

// destroySession removes the current session entirely.
func (a *Auth) destroySession(c echo.Context) error {
	return a.sessions.Destroy(c.Request().Context())
}

// sessionUserID returns the logged-in user ID recorded in the session.
func (a *Auth) sessionUserID(c echo.Context) (uint, bool) {
	id := a.sessions.GetInt(c.Request().Context(), sessionKeyUserID)
	if id <= 0 {
		return 0, false
	}
	return uint(id), true
}

// loadSessionUser resolves the session to an active user, or nil when the
// request is unauthenticated. The user is cached on the Echo context.
func (a *Auth) loadSessionUser(c echo.Context) (*User, error) {
	if u, ok := c.Get(echoCtxUserKey).(*User); ok {
		return u, nil
	}
	id, ok := a.sessionUserID(c)
	if !ok {
		return nil, nil
	}
	user, err := a.FindUserByID(id)
	if err != nil {
		if err == ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	if user.Disabled {
		return nil, nil
	}
	if a.sessions.GetInt(c.Request().Context(), sessionKeySessionVersion) != user.SessionVersion {
		return nil, nil
	}
	a.attachUser(c, user)
	return user, nil
}

// attachUser caches the user on the Echo context and the request context (so
// GraphQL resolvers and other context consumers can reach it).
func (a *Auth) attachUser(c echo.Context, user *User) {
	c.Set(echoCtxUserKey, user)
	req := c.Request()
	c.SetRequest(req.WithContext(context.WithValue(req.Context(), userContextKey, user)))
}

// RequireAuthenticated rejects requests without a valid session (401) and
// attaches the user to the request contexts.
func (a *Auth) RequireAuthenticated() echo.MiddlewareFunc {
	return a.requireSession(false)
}

func (a *Auth) requireSession(allowPendingPasswordChange bool) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			user, err := a.loadSessionUser(c)
			if err != nil {
				return err
			}
			if user == nil {
				return echo.NewHTTPError(http.StatusUnauthorized, "authentication required")
			}
			if !allowPendingPasswordChange && user.MustChangePassword {
				return echo.NewHTTPError(http.StatusForbidden, echo.Map{
					"code":    PasswordChangeRequiredCode,
					"message": "change your password to continue",
				})
			}
			return next(c)
		}
	}
}

// RequireRole rejects requests whose session user does not hold the role
// (403), or is unauthenticated (401). Admins pass every role check.
func (a *Auth) RequireRole(role Role) echo.MiddlewareFunc {
	requireAuth := a.RequireAuthenticated()
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return requireAuth(func(c echo.Context) error {
			user := CurrentUser(c)
			if user.Role != role && user.Role != RoleAdmin {
				return echo.NewHTTPError(http.StatusForbidden, "insufficient role")
			}
			return next(c)
		})
	}
}

// CurrentUser returns the authenticated user attached by RequireAuthenticated
// (or RequireRole), or nil.
func CurrentUser(c echo.Context) *User {
	if u, ok := c.Get(echoCtxUserKey).(*User); ok {
		return u
	}
	return nil
}

// UserFromContext returns the authenticated user from a request context (for
// GraphQL resolvers and services), or nil.
func UserFromContext(ctx context.Context) *User {
	if u, ok := ctx.Value(userContextKey).(*User); ok {
		return u
	}
	return nil
}

// ContextWithUser returns a child context that carries user for UserFromContext.
// Useful in GraphQL/service unit tests that do not go through Echo middleware.
func ContextWithUser(ctx context.Context, user *User) context.Context {
	return context.WithValue(ctx, userContextKey, user)
}
