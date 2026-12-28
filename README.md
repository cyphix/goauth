# goauth

Reusable authentication backend for Echo applications, independent of the
frontend framework:

- **Username + password** login (argon2id) with Redis-backed throttling
- **Passkeys** (WebAuthn, discoverable credentials)
- **OIDC** (e.g. Authentik) — runtime-configurable from the admin API, either as
  an extra button on the login page (`optional`) or as the required, exclusive
  method that bypasses local login entirely (`required`)
- **Server-side sessions** via SCS + Redis (cookie, `SameSite=Lax`, Origin CSRF check)
- **Admin API** for user management, OIDC providers and mode switching
- **Init admin bootstrap** — first admin created from config when the users table is empty
- **Dev auto-login** — opt-in, dev-only endpoint for frictionless manual testing

Frontends talk to it over the JSON endpoints below. React apps can install the
client, TanStack hooks, route guards and auth UI from the
[cyphix/react-components registry](https://github.com/cyphix/react-components)
(see its `AUTH-COMPONENTS.md`).

## Dependencies

Besides Echo, GORM and go-redis, the module uses SCS's official
`github.com/alexedwards/scs/goredisstore` session store and one sibling module:

- **[`github.com/cyphix/gologg`](https://github.com/cyphix/gologg)** —
  zerolog-based structured logging. goauth obtains its logger via
  `logg.Ctx("goauth", "core")`, so log output automatically matches any host
  application that also logs through gologg (level, format and writer are
  configured once by the host).

Session keys use the `goauth:session:` prefix via
`goredisstore.NewWithPrefix`. Hosts provide raw `*gorm.DB` and `*redis.Client`
handles; goauth does not open their connections.

> **Note:** `go.mod` resolves gologg through `replace` to a sibling checkout
> (`../gologg`). To use goauth standalone, check out these two repositories
> side by side, or remove that replacement and use the required tagged version.

## Backend integration (Echo)

goauth is handed ready-made database handles — it never opens connections
itself. Everything below assumes an existing Echo app.

**1. Provide the handles.** A `*gorm.DB` (Postgres, SQLite, … — auth tables
are AutoMigrated with an `auth_` prefix on `New`) and a `*redis.Client`
(sessions + login throttling).

**2. Assemble the module.**

```go
import "github.com/cyphix/goauth"

a, err := goauth.New(goauth.Config{
    DB:                gormDB,        // *gorm.DB — tables are AutoMigrated with an auth_ prefix
    Redis:             redisClient,   // *redis.Client — sessions + throttling
    RPDisplayName:     "My App",
    RPID:              "localhost",   // WebAuthn relying-party ID (domain); empty disables passkeys
    Origins:           []string{"http://localhost:5173"},  // browser origins: WebAuthn + Origin CSRF check
    PublicBaseURL:     "http://localhost:5173", // used for the OIDC redirect URL
    CookieSecure:      false,         // true behind HTTPS
    ClientIP:          nil,           // defaults to TCP peer; configure trusted proxy extraction if needed
    InitAdminUsername: os.Getenv("AUTH_INIT_ADMIN_USERNAME"),
    InitAdminPassword: os.Getenv("AUTH_INIT_ADMIN_PASSWD"),
    DevAutoLogin:      isDev, // NEVER outside development
})
if err != nil {
    log.Fatal(err)
}
```

Login throttling defaults to the TCP peer address, ignoring forwarded headers. If
the app runs behind a reverse proxy, configure a trusted extractor such as
`echo.ExtractIPFromXFFHeader(echo.TrustIPRange(...))`; otherwise all clients share
the proxy's per-IP bucket and can lock each other out. The limits are 10 attempts
per account and client IP, 30 per account across all IPs, and 100 per client IP
across all accounts, each within five minutes.

**3. Mount it on Echo.** The session middleware must be global (it also
performs the Origin CSRF check); routes mount under a group of your choice
(`/auth` is the default base path of the react-components `auth-client`):

```go
e := echo.New()

e.Use(a.SessionMiddleware())          // global: session load/save + Origin CSRF check
a.RegisterRoutes(e.Group("/auth"))    // all auth endpoints

// Protect your own routes with the provided guards:
api := e.Group("/api", a.RequireAuthenticated())
admin := e.Group("/admin", a.RequireRole(goauth.RoleAdmin))
```

**4. Read the current user** where you need it:

```go
user := goauth.CurrentUser(c)         // in Echo handlers
user := goauth.UserFromContext(ctx)   // in services / GraphQL resolvers
```

The init admin is created on startup when the users table is empty. On the
frontend, call the endpoints below directly, or in React install the
`auth-client`, `auth-hooks` and `auth-guards` items and the auth UI
(`auth-login-form`, `auth-profile-card`, `auth-passkeys-card`, `auth-users-card`)
from the [cyphix/react-components registry](https://github.com/cyphix/react-components).

Passkey endpoints come in `begin`/`finish` pairs: `begin` returns
`{ "publicKey": ... }` (WebAuthn options as JSON); the browser decodes them,
runs `navigator.credentials.get()` / `.create()` and POSTs the credential JSON to
`finish` (`register/finish?name=` labels the new passkey). The browser's
`PublicKeyCredential.parse*OptionsFromJSON` / `toJSON()` or
[`@simplewebauthn/browser`](https://simplewebauthn.dev/docs/packages/browser)
handle that encoding.

## Avatars

Avatar routes are opt-in and independent of `RegisterRoutes`. Choose your app's
paths and apply session/authentication and admin-role middleware on the groups:

```go
me := e.Group("/api/me/avatar", a.SessionMiddleware(), a.RequireAuthenticated())
admin := e.Group("/api/admin", a.SessionMiddleware(), a.RequireRole(goauth.RoleAdmin))
a.RegisterAvatarRoutes(me, admin)
```

This mounts PUT/GET/DELETE `/api/me/avatar` and GET
`/api/admin/users/:id/avatar`. For example, Worldbuilder can use `/admin` as the
admin prefix instead. For custom routing, mount `a.UploadAvatar`, `a.Avatar`,
`a.DeleteAvatar` and `a.UserAvatar` individually with the same middleware.

PUT accepts multipart field `file`. `Config.MaxAvatarBytes` limits the entire
request (including multipart overhead), defaulting to 8 MiB. Nonempty uploads
must sniff as `image/*`; bytes are stored as-is, without decoding or resizing.
Upload replaces any existing avatar. Upload/delete return 204 and bump the
user's `updated_at` for frontend cache busting. GET returns the stored content
type and `Cache-Control: private, max-age=0, must-revalidate`, or 204 when absent.

`UserAvatar` stores bytes in `auth_user_avatars`, keyed by `user_id` with a foreign
key to `auth_users(id)` and `ON DELETE CASCADE` (physical user deletion).
Applications managing their own migrations **must keep those migrations
identical to goauth's models**, including `auth_user_avatars`; goauth also adds
the table through AutoMigrate. SQLite connections must enable foreign-key
enforcement for cascading deletes (for example, `_foreign_keys=on`).

## Endpoints (mounted at `/auth` by default)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/config` | — | Login methods, OIDC mode/providers, dev auto-login flag |
| POST | `/login` | — | Username + password |
| POST | `/logout` | session | Destroy session |
| GET | `/me` | session | Current user |
| POST | `/password` | session | Change own password |
| POST | `/passkey/login/begin,finish` | — | Discoverable passkey login |
| POST | `/passkey/register/begin,finish` | session | Register a passkey |
| GET/DELETE | `/passkeys`, `/passkeys/:id` | session | Manage own passkeys |
| GET | `/oidc/:id/start` | — | Begin OIDC code flow (PKCE) |
| GET | `/oidc/callback` | — | OIDC redirect URI |
| GET/POST/PATCH/DELETE | `/admin/users…` | admin | User CRUD, role, disable, password reset |
| GET/POST/PATCH/DELETE | `/admin/oidc…` | admin | OIDC provider CRUD |
| GET/PUT | `/admin/settings` | admin | OIDC mode (`disabled` / `optional` / `required`) |
| POST | `/dev/login` | — | Dev-only session as the init admin (flag-gated) |

Request bodies on these routes are limited to 64 KB. Avatar routes have their own
limit (`Config.MaxAvatarBytes`).

A failed OIDC login redirects to `/login?error=<code>`. `not_provisioned` means the
account may not sign in. `server_error` means the lookup failed, so the user can try again.

## Required password change

Users must replace a local password assigned by an administrator before accessing
routes protected by `RequireAuthenticated` or `RequireRole`. This applies when
an administrator creates a user or sets or resets another user's password. The
Go `UpdateUser` admin API also requires replacement when setting a password.
The init admin bootstrapped from configuration must also replace
its password unless the host enabled `DevAutoLogin` at bootstrap. Clients
can read `mustChangePassword` from the login response or `GET /auth/me`. Protected
routes return HTTP 403 with code `PASSWORD_CHANGE_REQUIRED` while it is true.

The session can still read `/me`, log out, or submit the current and replacement
passwords to `POST /auth/password`. A successful change clears the requirement
and renews the current session. Passwordless accounts are unaffected unless an
administrator assigns a password. The Go `CreateUser` and `EnsureUser` methods
do not set this requirement. When the host owns the auth schema via migrations, add
`auth_users.must_change_password BOOLEAN NOT NULL DEFAULT FALSE`.

## OIDC modes

- `disabled` — local login only.
- `optional` — local login stays fully usable; enabled providers are listed as
  buttons below the passkey button on the login page.
- `required` — visiting the app unauthenticated goes straight to the provider;
  password/passkey endpoints are rejected. Switch back by an admin session
  (`PUT /auth/admin/settings`) or by clearing the `auth_settings` row.

Provider changes apply at runtime — discovery documents are cached per row
revision and invalidated on admin edits.

## Tests

```bash
go test ./...
```

The suite uses in-memory SQLite + miniredis, a mock OIDC provider and a
software WebAuthn authenticator — no external services required.

## Secret scanning

BetterLeaks gates pushes and PRs (`.github/workflows/betterleaks.yml`); the
repo config lives in [`.betterleaks.toml`](.betterleaks.toml). Enable the local
pre-push scan once per clone:

```bash
./scripts/install-git-hooks.sh   # sets core.hooksPath; requires Docker or the betterleaks CLI
scripts/betterleaks-scan.sh      # manual scan of unpushed commits
```
