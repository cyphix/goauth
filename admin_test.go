package goauth

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminUserCRUD(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()

	// Create.
	var created UserDTO
	resp := env.doJSON(admin, http.MethodPost, "/auth/admin/users", adminCreateUserRequest{Username: "Dave", Password: "dave-password-1", Role: RoleUser}, &created)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "dave", created.Username)
	assert.Equal(t, RoleUser, created.Role)
	assert.True(t, created.HasPassword)

	// Duplicate username rejected.
	resp = env.doJSON(admin, http.MethodPost, "/auth/admin/users", adminCreateUserRequest{Username: "dave", Password: "dave-password-1"}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// List includes both users.
	var users adminUserPage
	resp = env.doJSON(admin, http.MethodGet, "/auth/admin/users", nil, &users)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Len(t, users.Nodes, 2)
	assert.EqualValues(t, 2, users.Total)

	// Promote + password reset.
	role := RoleAdmin
	newPass := "dave-password-2"
	var updated UserDTO
	resp = env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", created.ID), adminUpdateUserRequest{Role: &role, Password: &newPass}, &updated)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, RoleAdmin, updated.Role)
	env.login(env.client(), "dave", "dave-password-2")

	// Delete.
	resp = env.doJSON(admin, http.MethodDelete, fmt.Sprintf("/auth/admin/users/%d", created.ID), nil, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(env.client(), http.MethodPost, "/auth/login", loginRequest{Username: "dave", Password: "dave-password-2"}, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAdminUsersPage(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()
	for _, name := range []string{"zoe", "bob"} {
		_, err := env.auth.CreateUser(name, "", "", RoleUser)
		require.NoError(t, err)
	}

	for _, tc := range []struct {
		page int
		want []string
	}{{1, []string{"admin", "bob"}}, {2, []string{"zoe"}}, {3, []string{}}} {
		var result adminUserPage
		resp := env.doJSON(admin, http.MethodGet, fmt.Sprintf("/auth/admin/users?page=%d&pageSize=2", tc.page), nil, &result)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.EqualValues(t, 3, result.Total)
		require.NotNil(t, result.Nodes)
		names := make([]string, 0, len(result.Nodes))
		for _, row := range result.Nodes {
			names = append(names, row.Username)
		}
		assert.Equal(t, tc.want, names)
	}
	for _, query := range []string{"page=0", "page=", "page=x", "pageSize=0", "pageSize=101"} {
		resp := env.doJSON(admin, http.MethodGet, "/auth/admin/users?"+query, nil, nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	}
}

func TestAdminPasswordResetRevokesSessions(t *testing.T) {
	env := newTestEnv(t, nil)
	bob, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	client := env.client()
	env.login(client, "bob", "bob-password-1")
	admin := env.adminClient()

	newPassword := "bob-password-2"
	var updated UserDTO
	resp := env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", bob.ID), adminUpdateUserRequest{
		Password: &newPassword,
	}, &updated)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, updated.MustChangePassword)
	resp = env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	fresh := env.client()
	assert.True(t, env.login(fresh, "bob", newPassword).MustChangePassword)
	var me UserDTO
	resp = env.doJSON(fresh, http.MethodGet, "/auth/me", nil, &me)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, me.MustChangePassword)
	var forbidden struct{ Code string }
	resp = env.doJSON(fresh, http.MethodGet, "/protected", nil, &forbidden)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, PasswordChangeRequiredCode, forbidden.Code)

	resp = env.doJSON(fresh, http.MethodPost, "/auth/password", changePasswordRequest{
		CurrentPassword: newPassword, NewPassword: "bob-password-3",
	}, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = env.doJSON(fresh, http.MethodGet, "/auth/me", nil, &me)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.False(t, me.MustChangePassword)
	resp = env.doJSON(fresh, http.MethodGet, "/protected", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAdminSettingFirstPasswordRequiresPasswordChange(t *testing.T) {
	env := newTestEnv(t, nil)
	user, err := env.auth.CreateUser("passwordless", "", "", RoleUser)
	require.NoError(t, err)
	assert.False(t, user.HasPassword())
	assert.False(t, user.MustChangePassword)

	password := "initial-password"
	user, err = env.auth.UpdateUser(user.ID, UserPatch{Password: &password})
	require.NoError(t, err)
	assert.True(t, user.HasPassword())
	assert.True(t, user.MustChangePassword)
	assert.True(t, env.login(env.client(), "passwordless", password).MustChangePassword)
}

func TestRoleChangeRevokesSessions(t *testing.T) {
	env := newTestEnv(t, nil)
	bob, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	carol, err := env.auth.CreateUser("carol", "carol-password-1", "", RoleUser)
	require.NoError(t, err)
	bobClient, carolClient := env.client(), env.client()
	env.login(bobClient, "bob", "bob-password-1")
	env.login(carolClient, "carol", "carol-password-1")
	admin := env.adminClient()

	adminRole := RoleAdmin
	resp := env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", bob.ID), adminUpdateUserRequest{
		Role: &adminRole,
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(bobClient, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	userRole := RoleUser
	resp = env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", carol.ID), adminUpdateUserRequest{
		Role: &userRole,
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(carolClient, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestDisableReenableDoesNotReviveSession(t *testing.T) {
	env := newTestEnv(t, nil)
	bob, err := env.auth.CreateUser("bob", "bob-password-1", "", RoleUser)
	require.NoError(t, err)
	client := env.client()
	env.login(client, "bob", "bob-password-1")

	disabled := true
	_, err = env.auth.UpdateUser(bob.ID, UserPatch{Disabled: &disabled})
	require.NoError(t, err)
	disabled = false
	_, err = env.auth.UpdateUser(bob.ID, UserPatch{Disabled: &disabled})
	require.NoError(t, err)
	resp := env.doJSON(client, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	fresh := env.client()
	env.login(fresh, "bob", "bob-password-1")
	resp = env.doJSON(fresh, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAdminSelfPasswordResetKeepsCurrentSession(t *testing.T) {
	env := newTestEnv(t, nil)
	clientX, clientY := env.adminClient(), env.adminClient()
	admin, err := env.auth.FindUserByUsername("admin")
	require.NoError(t, err)

	newPassword := "admin-password-2"
	resp := env.doJSON(clientX, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", admin.ID), adminUpdateUserRequest{
		Password: &newPassword,
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(clientX, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(clientX, http.MethodGet, "/admin-only", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp = env.doJSON(clientY, http.MethodGet, "/auth/me", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestLastAdminProtections(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()

	adminUser, err := env.auth.FindUserByUsername("admin")
	require.NoError(t, err)

	// Cannot demote, disable or delete the last admin.
	role := RoleUser
	resp := env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", adminUser.ID), adminUpdateUserRequest{Role: &role}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	disabled := true
	resp = env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", adminUser.ID), adminUpdateUserRequest{Disabled: &disabled}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Deleting self is blocked outright.
	resp = env.doJSON(admin, http.MethodDelete, fmt.Sprintf("/auth/admin/users/%d", adminUser.ID), nil, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// With a second admin, demotion works.
	_, err = env.auth.CreateUser("admin2", "admin2-password-1", "", RoleAdmin)
	require.NoError(t, err)
	resp = env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/users/%d", adminUser.ID), adminUpdateUserRequest{Role: &role}, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestOIDCProviderCRUDAndSettings(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()

	// Mode cannot leave disabled without an enabled provider.
	resp := env.doJSON(admin, http.MethodPut, "/auth/admin/settings", settingsDTO{OIDCMode: OIDCModeOptional}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Create a provider.
	name, issuer, clientID, secret := "Authentik", "https://auth.example.com/application/o/app/", "client-id", "client-secret"
	var provider oidcProviderAdminDTO
	resp = env.doJSON(admin, http.MethodPost, "/auth/admin/oidc", adminOIDCProviderRequest{
		Name: &name, IssuerURL: &issuer, ClientID: &clientID, ClientSecret: &secret,
	}, &provider)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.True(t, provider.HasClientSecret)
	assert.True(t, provider.Enabled)
	assert.True(t, provider.AutoProvision)

	// Now optional mode works, and /auth/config lists the provider.
	resp = env.doJSON(admin, http.MethodPut, "/auth/admin/settings", settingsDTO{OIDCMode: OIDCModeOptional}, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var cfg authConfigDTO
	env.doJSON(env.client(), http.MethodGet, "/auth/config", nil, &cfg)
	assert.Equal(t, OIDCModeOptional, cfg.OIDCMode)
	assert.True(t, cfg.PasswordLogin)
	require.Len(t, cfg.OIDCProviders, 1)
	assert.Equal(t, "Authentik", cfg.OIDCProviders[0].Name)

	// Cannot disable or delete the last enabled provider while mode active.
	enabled := false
	resp = env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/oidc/%d", provider.ID), adminOIDCProviderRequest{Enabled: &enabled}, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp = env.doJSON(admin, http.MethodDelete, fmt.Sprintf("/auth/admin/oidc/%d", provider.ID), nil, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Required mode hides local login from /auth/config and blocks POST /auth/login.
	resp = env.doJSON(admin, http.MethodPut, "/auth/admin/settings", settingsDTO{OIDCMode: OIDCModeRequired}, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	env.doJSON(env.client(), http.MethodGet, "/auth/config", nil, &cfg)
	assert.False(t, cfg.PasswordLogin)
	assert.False(t, cfg.Passkeys)
	resp = env.doJSON(env.client(), http.MethodPost, "/auth/login", loginRequest{Username: "admin", Password: "admin-password-1"}, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp = env.doJSON(env.client(), http.MethodPost, "/auth/passkey/login/begin", nil, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Back to disabled: provider hidden from /auth/config, local login restored.
	resp = env.doJSON(admin, http.MethodPut, "/auth/admin/settings", settingsDTO{OIDCMode: OIDCModeDisabled}, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	env.doJSON(env.client(), http.MethodGet, "/auth/config", nil, &cfg)
	assert.True(t, cfg.PasswordLogin)
	assert.Empty(t, cfg.OIDCProviders)

	// Deleting the provider is allowed now.
	resp = env.doJSON(admin, http.MethodDelete, fmt.Sprintf("/auth/admin/oidc/%d", provider.ID), nil, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestSecretNeverEchoed(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.adminClient()

	name, issuer, clientID, secret := "P", "https://issuer.example", "cid", "super-secret"
	var provider oidcProviderAdminDTO
	env.doJSON(admin, http.MethodPost, "/auth/admin/oidc", adminOIDCProviderRequest{
		Name: &name, IssuerURL: &issuer, ClientID: &clientID, ClientSecret: &secret,
	}, &provider)

	var listed []map[string]any
	env.doJSON(admin, http.MethodGet, "/auth/admin/oidc", nil, &listed)
	require.Len(t, listed, 1)
	_, hasSecretField := listed[0]["clientSecret"]
	assert.False(t, hasSecretField)
	assert.Equal(t, true, listed[0]["hasClientSecret"])

	// Patching without a secret keeps the old one.
	newName := "P2"
	var updated oidcProviderAdminDTO
	env.doJSON(admin, http.MethodPatch, fmt.Sprintf("/auth/admin/oidc/%d", provider.ID), adminOIDCProviderRequest{Name: &newName}, &updated)
	assert.True(t, updated.HasClientSecret)

	row, err := env.auth.findOIDCProvider(provider.ID)
	require.NoError(t, err)
	assert.Equal(t, "super-secret", row.ClientSecret)
}
