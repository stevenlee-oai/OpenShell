# Discover repositories for one GitHub App installation

**Proposal for [#6188](https://github.com/ai-openshell/openshell/issues/6188).**
The gateway does not implement this RPC or setting.

An operator wants to give an agent write access to `acme/site`. The controller
needs the repository ID and the installation's current permissions. OpenShell
can return the installation details and one token with only `metadata: read`.
The controller lists repositories at GitHub, then revokes the token.

## Who authorizes each request?

[GitHub cannot narrow enterprise-account tokens](https://docs.github.com/en/enterprise-cloud@latest/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).
OpenShell must verify the installation before asking GitHub to mint. For
installation `123`, require both approvals before contacting `https://api.github.com`.

| Request | Required approval |
| --- | --- |
| `GET /app/installations/123` | The operator invokes the discovery RPC for this Secret and installation, authorizing this exact lookup once. |
| `POST /app/installations/123/access_tokens` | The live Workspace Secret's `refresh_use.allowed_endpoints` includes this exact normalized URL. |

I propose a gateway switch, off by default. Enable it only if you trust **all
direct mTLS operators across workspaces** to authorize that GET and receive
discovery results. The mint URL alone grants no lookup. Keep the GET out of
the general refresh allowlist.

```toml
[openshell.gateway]
enable_workspace_secrets = true  # create the Secret and bind it to Provider refresh
enable_github_repository_discovery = true  # proposed
enable_secret_reveal = false

[openshell.gateway.mtls_auth]
operator_enabled = true
```

Approving the mint URL at Secret creation works today. If operators can later
edit the list, removing that URL blocks subsequent discovery calls.

## Proposed API

Add this method to the [OpenShell service](openshell.proto).

```protobuf
// Authorize one GitHub App installation lookup and, if verified, one mint.
rpc IssueGitHubDiscoveryToken(IssueGitHubDiscoveryTokenRequest)
    returns (IssueGitHubDiscoveryTokenResponse) {
  option (openshell.options.v1.authorization) = { auth_mode: "operator" audit: "other" };
}
```

```protobuf
message IssueGitHubDiscoveryTokenRequest {
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 1;  // One named workspace.
  string name = 2;  // Workspace Secret holding the App key.
  int64 installation_id = 3;  // Positive GitHub.com installation ID.
  int64 app_id = 4;  // Positive numeric GitHub App ID.
}

message IssueGitHubDiscoveryTokenResponse {
  // From the POST. The token has only metadata read permission.
  string token = 1 [(openshell.options.v1.secret) = true];
  google.protobuf.Timestamp expiration_time = 2;

  // From the GET. These describe the installation at lookup time.
  int64 installation_id = 3;
  int64 account_id = 4;
  string account_type = 5;
  string account_login = 6;
  map<string, string> installation_permissions = 7;
}
```

The controller supplies the App and installation on each call.

```json
{
  "workspaceScope": {"workspace": "team"},
  "name": "app-key",
  "installationId": "123",
  "appId": "456"
}
```

## Verify before minting

1. Require the switch, direct operator mTLS and the [named workspace checks](../crates/openshell-server/src/grpc/secret.rs).
   Require positive IDs. Build both URLs from `installation_id`. Refuse redirects and supplied URLs.
   Check the mint approval before resolving the key from that Secret record.
2. Pass the decimal App ID (`"456"`) to the [existing signer](../crates/openshell-credential-issuer/src/refresh/github_app.rs)
   as the JWT issuer (`iss`). OpenShell fixes all other claims, keeps the key
   and sends the JWT only on the two requests above.
3. [Get the installation for the authenticated App](https://docs.github.com/en/rest/apps/apps#get-an-installation-for-the-authenticated-app).
   GitHub [verifies the signature for the issuer](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app#about-json-web-tokens-jwts).
   Require the response `app_id` to match the requested App ID and `id` to
   match the installation ID. Ignore the separate OAuth `client_id`.
4. Require HTTP 200, `suspended_at: null`, `target_type` of
   `User` or `Organization`, and the installation's `permissions`. Require a
   non-null account with a login, ID and type. Its ID and type must match
   `target_id` and `target_type`. Stop before POST if any check fails.
5. Recheck the same live Secret, key and mint approval. POST exactly
   `{"permissions":{"metadata":"read"}}`. Omitting repository filters covers
   the installation's repositories. Omitting permissions would
   [request the full grant](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app).
6. Require HTTP 201, a usable token, its actual future expiry within an hour
   and returned `permissions` equal to `{"metadata":"read"}`. Reject missing,
   ambiguous or extra grants. On failure, try to revoke any usable token
   and return an error. Never retry with broader permissions. Only on success
   return the token and expiry alongside the installation details from the GET.

Audit caller, workspace, Secret, App, installation and outcome. Keep credentials
and raw responses out of logs, errors and interceptors. Never persist or refresh
the discovery token, attach it to a Provider or send it to a sandbox.

## What the controller authorizes

Check the expected installation and account IDs. Page
[`GET /installation/repositories`](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation)
using same-origin next links. Keep repository IDs and names. Call
[`DELETE /installation/token`](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)
with the token even if verification or paging fails.

At grant time, check repository membership, current installation permissions
and the caller's authority. For example, `contents: read` rules out writing
files. With `contents: write`, the controller must still authorize writes to
`acme/site`. Give the [ordinary Provider](../providers/github-app.yaml) only
the approved IDs and permissions. It still requires 1–500 distinct positive
IDs and explicit permissions.

The token works until revocation or expiry. [Metadata read](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-metadata)
also exposes collaborators. If that is too broad, OpenShell could page and
revoke internally and return only the selected metadata.

A fresh lookup finds new repositories in a known installation. Finding **new
installations** after handing over the key would require separate approval for
[`GET /app/installations`](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app).
This RPC cannot list them.

## Checks for an implementation

- Verify no outbound call with discovery off, an ordinary admin, a reveal-only
  Secret or the wrong mint URL. Check same-named Secrets across workspaces.
- Verify `iss` is `"456"`. Accept matching IDs whether GitHub omits `client_id`
  or returns a different OAuth identifier. Reject a missing or mismatched `app_id`.
  Verify no POST on lookup failure, suspension, enterprise or unknown target,
  identity mismatch, redirect, key replacement or approval withdrawal.
  Reject missing or extra token permissions. Check redaction and failed revocation.
- With reveal off and a write-capable installation, verify the returned account
  and write permission. Page two private repositories with `per_page=1`. Prove
  the token cannot read a private source file and fails after revocation.
  Add a repository and repeat. The sandbox grant must stay unchanged and
  ordinary Provider refresh must still reject empty IDs.
