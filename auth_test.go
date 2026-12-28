package goauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitAdminBootstrap(t *testing.T) {
	env := newTestEnvWithInitAdmin(t, nil, true)

	admin, err := env.auth.FindUserByUsername("admin")
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, admin.Role)
	assert.True(t, admin.HasPassword())
	assert.True(t, admin.MustChangePassword)

	// Re-running New against the same DB must not create a second admin.
	cfg := env.auth.cfg
	cfg.InitAdminUsername = "other-admin"
	cfg.InitAdminPassword = "other-password-1"
	_, err = New(cfg)
	require.NoError(t, err)
	_, err = env.auth.FindUserByUsername("other-admin")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestFirstLoginPasswordChange(t *testing.T) {
	env := newTestEnvWithInitAdmin(t, nil, true)
	client := env.client()
	assert.True(t, env.login(client, "admin", "admin-password-1").MustChangePassword)

	var me UserDTO
	resp := env.doJSON(client, http.MethodGet, "/auth/me", nil, &me)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, me.MustChangePassword)
	for _, path := range []string{"/protected", "/admin-only", "/auth/admin/users"} {
		var body struct{ Code string }
		resp := env.doJSON(client, http.MethodGet, path, nil, &body)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, path)
		assert.Equal(t, "PASSWORD_CHANGE_REQUIRED", body.Code, path)
	}

	resp = env.doJSON(client, http.MethodPost, "/auth/logout", nil, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	assert.True(t, env.login(client, "admin", "admin-password-1").MustChangePassword)
	resp = env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{
		CurrentPassword: "admin-password-1", NewPassword: "admin-password-1",
	}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp = env.doJSON(client, http.MethodGet, "/admin-only", nil, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	resp = env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{
		CurrentPassword: "admin-password-1", NewPassword: "admin-password-2",
	}, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, &me)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.False(t, me.MustChangePassword)
	resp = env.doJSON(client, http.MethodGet, "/admin-only", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.False(t, env.login(env.client(), "admin", "admin-password-2").MustChangePassword)
}

func TestAdminCreatedUserRequiresPasswordChangeOnlyWithLocalPassword(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()

	var created UserDTO
	resp := env.doJSON(admin, http.MethodPost, "/auth/admin/users", adminCreateUserRequest{
		Username: "new-user", Password: "initial-password",
	}, &created)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.True(t, created.MustChangePassword)
	assert.True(t, env.login(env.client(), "new-user", "initial-password").MustChangePassword)

	resp = env.doJSON(admin, http.MethodPost, "/auth/admin/users", adminCreateUserRequest{
		Username: "passwordless",
	}, &created)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.False(t, created.HasPassword)
	assert.False(t, created.MustChangePassword)
}

func TestPasswordLoginLogoutMe(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	// Unauthenticated /me and guarded route.
	resp := env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp = env.doJSON(client, http.MethodGet, "/protected", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Wrong password.
	resp = env.doJSON(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong-password"}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Correct login.
	user := env.login(client, "admin", "admin-password-1")
	assert.Equal(t, "admin", user.Username)
	assert.Equal(t, RoleAdmin, user.Role)

	// Session works for /me and guarded routes.
	var me UserDTO
	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, &me)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "admin", me.Username)

	req, _ := http.NewRequest(http.MethodGet, env.url("/protected"), nil)
	res, err := client.Do(req)
	require.NoError(t, err)
	body := make([]byte, 64)
	n, _ := res.Body.Read(body)
	res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "hello admin", string(body[:n]))

	// Logout kills the session.
	resp = env.doJSON(client, http.MethodPost, "/auth/logout", nil, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestLoginUsernameCaseInsensitive(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()
	user := env.login(client, "ADMIN", "admin-password-1")
	assert.Equal(t, "admin", user.Username)
}

func TestDisabledUserCannotLoginOrKeepSession(t *testing.T) {
	env := newTestEnv(t, nil)
	_, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)

	client := env.client()
	env.login(client, "bob", "bob-password-1")

	// Disable bob mid-session.
	bob, err := env.auth.FindUserByUsername("bob")
	require.NoError(t, err)
	disabled := true
	_, err = env.auth.UpdateUser(bob.ID, UserPatch{Disabled: &disabled})
	require.NoError(t, err)

	// Existing session no longer resolves.
	resp := env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Fresh login rejected.
	resp = env.doJSON(env.client(), http.MethodPost, "/auth/login", loginRequest{Username: "bob", Password: "bob-password-1"}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestRequireRole(t *testing.T) {
	env := newTestEnv(t, nil)
	_, err := env.auth.CreateUser("carol", "carol-password-1", "", RoleUser)
	require.NoError(t, err)

	userClient := env.client()
	env.login(userClient, "carol", "carol-password-1")
	resp := env.doJSON(userClient, http.MethodGet, "/admin-only", nil, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp = env.doJSON(userClient, http.MethodGet, "/auth/admin/users", nil, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	adminClient := env.adminClient()
	resp = env.doJSON(adminClient, http.MethodGet, "/admin-only", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestChangePassword(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.adminClient()

	// Wrong current password.
	resp := env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{CurrentPassword: "nope", NewPassword: "new-password-12"}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Too-short new password.
	resp = env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{CurrentPassword: "admin-password-1", NewPassword: "short"}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Successful change; old password stops working.
	resp = env.doJSON(client, http.MethodPost, "/auth/password", changePasswordRequest{CurrentPassword: "admin-password-1", NewPassword: "new-password-12"}, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	fresh := env.client()
	resp = env.doJSON(fresh, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	env.login(fresh, "admin", "new-password-12")
}

func TestSetPasswordIncrementsSessionVersion(t *testing.T) {
	env := newTestEnv(t, nil)
	user, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	before, err := env.auth.FindUserByID(user.ID)
	require.NoError(t, err)

	require.NoError(t, env.auth.SetPassword(user.ID, "bob-password-2"))
	after, err := env.auth.FindUserByID(user.ID)
	require.NoError(t, err)
	assert.Equal(t, before.SessionVersion+1, after.SessionVersion)
}

func TestChangePasswordRejectsStaleSessionVersion(t *testing.T) {
	env := newTestEnv(t, nil)
	bob, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	stale, err := env.auth.FindUserByID(bob.ID)
	require.NoError(t, err)

	require.NoError(t, env.auth.SetPassword(bob.ID, "bob-password-2"))
	err = env.auth.changePassword(stale, "bob-password-1", "bob-password-3")
	assert.ErrorIs(t, err, ErrConcurrentUpdate)

	_, err = env.auth.Authenticate("bob", "bob-password-2")
	require.NoError(t, err)
	_, err = env.auth.Authenticate("bob", "bob-password-3")
	assert.ErrorIs(t, err, ErrInvalidCredentials)

	updated, err := env.auth.FindUserByID(bob.ID)
	require.NoError(t, err)
	assert.Equal(t, stale.SessionVersion+1, updated.SessionVersion)
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	env := newTestEnv(t, nil)
	_, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	clientA, clientB := env.client(), env.client()
	env.login(clientA, "bob", "bob-password-1")
	env.login(clientB, "bob", "bob-password-1")
	serverURL, err := url.Parse(env.server.URL)
	require.NoError(t, err)

	var oldCookie string
	for _, cookie := range clientA.Jar.Cookies(serverURL) {
		if cookie.Name == env.auth.cfg.CookieName {
			oldCookie = cookie.Value
			break
		}
	}
	require.NotEmpty(t, oldCookie)

	resp := env.doJSON(clientA, http.MethodPost, "/auth/password", changePasswordRequest{
		CurrentPassword: "bob-password-1",
		NewPassword:     "bob-password-2",
	}, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(clientA, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(clientB, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp = env.doJSON(clientB, http.MethodGet, "/protected", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	var newCookie string
	for _, cookie := range clientA.Jar.Cookies(serverURL) {
		if cookie.Name == env.auth.cfg.CookieName {
			newCookie = cookie.Value
			break
		}
	}
	require.NotEmpty(t, newCookie)
	assert.NotEqual(t, oldCookie, newCookie)
}

func TestLoginThrottle(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	for i := 0; i < throttleMaxAttempts; i++ {
		resp := env.doJSON(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong"}, nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
	// Attempt N+1 is throttled even with the right password.
	resp := env.doJSON(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

func TestLoginThrottleIgnoresForwardedFor(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	for i := 0; i < throttleMaxAttempts; i++ {
		headers := map[string]string{
			"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+1),
			"X-Real-IP":       fmt.Sprintf("203.0.113.%d", i+1),
		}
		resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong"}, nil, headers)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}

	resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil, map[string]string{
		"X-Forwarded-For": "198.51.100.11",
		"X-Real-IP":       "203.0.113.11",
	})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

func TestLoginThrottlePerAccount(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Test-IP") }
	})
	client := env.client()

	for i := 0; i < throttleAccountMaxAttempts; i++ {
		resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong"}, nil, map[string]string{
			"X-Test-IP": fmt.Sprintf("192.0.2.%d", i+1),
		})
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}

	resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil, map[string]string{
		"X-Test-IP": "192.0.2.31",
	})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
}

func TestLoginThrottleAccountAliases(t *testing.T) {
	t.Run("per-account limit", func(t *testing.T) {
		env := newTestEnv(t, func(cfg *Config) {
			cfg.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Test-IP") }
		})
		admin, err := env.auth.FindUserByUsername("admin")
		require.NoError(t, err)
		email := "admin@example.com"
		_, err = env.auth.UpdateProfile(admin.ID, ProfilePatch{Email: &email})
		require.NoError(t, err)

		client := env.client()
		for i := 0; i < throttleAccountMaxAttempts; i++ {
			identifier := "admin"
			if i%2 != 0 {
				identifier = email
			}
			resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{
				Identifier: identifier,
				Password:   "wrong",
			}, nil, map[string]string{"X-Test-IP": fmt.Sprintf("192.0.2.%d", i+1)})
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		}

		resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{
			Identifier: email,
			Password:   "admin-password-1",
		}, nil, map[string]string{"X-Test-IP": "192.0.2.31"})
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	})

	t.Run("per-account-IP limit", func(t *testing.T) {
		env := newTestEnv(t, func(cfg *Config) {
			cfg.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Test-IP") }
		})
		admin, err := env.auth.FindUserByUsername("admin")
		require.NoError(t, err)
		email := "admin@example.com"
		_, err = env.auth.UpdateProfile(admin.ID, ProfilePatch{Email: &email})
		require.NoError(t, err)

		client := env.client()
		for i := 0; i < throttleMaxAttempts; i++ {
			identifier := "admin"
			if i%2 != 0 {
				identifier = email
			}
			resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{
				Identifier: identifier,
				Password:   "wrong",
			}, nil, map[string]string{"X-Test-IP": "192.0.2.100"})
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		}

		resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{
			Identifier: email,
			Password:   "admin-password-1",
		}, nil, map[string]string{"X-Test-IP": "192.0.2.100"})
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	})
}

func TestLoginThrottlePerIP(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Test-IP") }
	})
	client := env.client()
	const ip = "192.0.2.100"

	for i := 0; i < throttleIPMaxAttempts; i++ {
		resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{
			Username: fmt.Sprintf("nobody-%d", i),
			Password: "wrong",
		}, nil, map[string]string{"X-Test-IP": ip})
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}

	resp := env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil, map[string]string{
		"X-Test-IP": ip,
	})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)

	ipCount, err := env.auth.redis.Get(context.Background(), throttlePrefix+loginIPThrottleKey(ip)).Int64()
	require.NoError(t, err)
	assert.Equal(t, int64(throttleIPMaxAttempts+1), ipCount)

	resp = env.doJSONWithHeaders(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil, map[string]string{
		"X-Test-IP": "192.0.2.101",
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	sqlDB, err := env.auth.DB().DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	resp = env.doJSONWithHeaders(env.client(), http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil, map[string]string{
		"X-Test-IP": ip,
	})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	ipCount, err = env.auth.redis.Get(context.Background(), throttlePrefix+loginIPThrottleKey(ip)).Int64()
	require.NoError(t, err)
	assert.Equal(t, int64(throttleIPMaxAttempts+2), ipCount)
}

func TestLoginThrottleResetOnSuccess(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	for i := 0; i < throttleMaxAttempts-1; i++ {
		resp := env.doJSON(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong"}, nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}

	resp := env.doJSON(client, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	newClient := env.client()
	for i := 0; i < throttleMaxAttempts; i++ {
		resp := env.doJSON(newClient, http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "wrong"}, nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
}

func TestOriginCheckCSRF(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	req, err := http.NewRequest(http.MethodPost, env.url("/auth/login"), strings.NewReader(`{"username":"admin","password":"admin-password-1"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := client.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Allowed origin passes.
	req, err = http.NewRequest(http.MethodPost, env.url("/auth/login"), strings.NewReader(`{"username":"admin","password":"admin-password-1"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", env.server.URL)
	resp, err = client.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestOriginCheckCSRFWithMissingOrigin(t *testing.T) {
	env := newTestEnv(t, nil)
	tests := []struct {
		name          string
		headers       map[string]string
		wantForbidden bool
	}{
		{name: "null origin", headers: map[string]string{"Origin": "null"}, wantForbidden: true},
		{name: "cross-site fetch metadata", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantForbidden: true},
		{name: "same-site fetch metadata", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, wantForbidden: true},
		{name: "untrusted referer", headers: map[string]string{"Referer": "https://evil.example.com/page"}, wantForbidden: true},
		{name: "invalid referer", headers: map[string]string{"Referer": "::bad"}, wantForbidden: true},
		{name: "same-origin fetch metadata", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{name: "none fetch metadata", headers: map[string]string{"Sec-Fetch-Site": "none"}},
		{name: "trusted referer", headers: map[string]string{"Referer": env.server.URL + "/login"}},
		{name: "no origin metadata"},
		{name: "trusted origin", headers: map[string]string{"Origin": env.server.URL}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, env.url("/auth/login"), strings.NewReader(`{"username":"admin","password":"admin-password-1"}`))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			for name, value := range tt.headers {
				req.Header.Set(name, value)
			}

			resp, err := env.client().Do(req)
			require.NoError(t, err)
			resp.Body.Close()
			if tt.wantForbidden {
				assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			} else {
				assert.NotEqual(t, http.StatusForbidden, resp.StatusCode)
			}
		})
	}
}

func TestRequestBodyLimit(t *testing.T) {
	env := newTestEnv(t, nil)
	for _, path := range []string{"/auth/login", "/auth/passkey/login/finish"} {
		oversized := loginRequest{Username: "admin", Password: strings.Repeat("x", 64<<10)}
		resp := env.doJSON(env.client(), http.MethodPost, path, oversized, nil)
		assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, path)
	}

	// Without a declared length, reading stops at the limit.
	body := strings.NewReader(`{"password":"` + strings.Repeat("x", 1<<20) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/auth/login", io.NopCloser(body))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	env.echo.ServeHTTP(recorder, req)
	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Greater(t, body.Len(), 1<<19, "the rest of the body stays unread")

	env.login(env.client(), "admin", "admin-password-1")
}

func TestLoginRequiresJSONContentType(t *testing.T) {
	env := newTestEnv(t, nil)

	formReq, err := http.NewRequest(http.MethodPost, env.url("/auth/login"), strings.NewReader("username=admin&password=admin-password-1"))
	require.NoError(t, err)
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.Header.Set("Origin", env.server.URL)
	formResp, err := env.client().Do(formReq)
	require.NoError(t, err)
	formResp.Body.Close()
	assert.Equal(t, http.StatusUnsupportedMediaType, formResp.StatusCode)

	jsonReq, err := http.NewRequest(http.MethodPost, env.url("/auth/login"), strings.NewReader(`{"username":"admin","password":"admin-password-1"}`))
	require.NoError(t, err)
	jsonReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	jsonReq.Header.Set("Origin", env.server.URL)
	jsonResp, err := env.client().Do(jsonReq)
	require.NoError(t, err)
	jsonResp.Body.Close()
	assert.Equal(t, http.StatusOK, jsonResp.StatusCode)
}

func TestDevAutoLogin(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) { cfg.DevAutoLogin = true })
	client := env.client()

	var cfg authConfigDTO
	resp := env.doJSON(client, http.MethodGet, "/auth/config", nil, &cfg)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, cfg.DevAutoLogin)

	var user UserDTO
	resp = env.doJSON(client, http.MethodPost, "/auth/dev/login", nil, &user)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "admin", user.Username)
	assert.Equal(t, RoleAdmin, user.Role)

	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestDevAutoLoginWithBootstrappedAdmin(t *testing.T) {
	env := newTestEnvWithInitAdmin(t, func(cfg *Config) { cfg.DevAutoLogin = true }, true)
	client := env.client()

	var user UserDTO
	resp := env.doJSON(client, http.MethodPost, "/auth/dev/login", nil, &user)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "admin", user.Username)
	assert.False(t, user.MustChangePassword)

	resp = env.doJSON(client, http.MethodGet, "/auth/admin/users", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestDevLoginRouteAbsentByDefault(t *testing.T) {
	env := newTestEnv(t, nil)
	client := env.client()

	var cfg authConfigDTO
	env.doJSON(client, http.MethodGet, "/auth/config", nil, &cfg)
	assert.False(t, cfg.DevAutoLogin)

	// The route is not registered; Echo answers 404 (or 401 via the group
	// catch-all). Either way no session may be created.
	resp := env.doJSON(client, http.MethodPost, "/auth/dev/login", nil, nil)
	assert.Contains(t, []int{http.StatusNotFound, http.StatusUnauthorized}, resp.StatusCode)
	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
