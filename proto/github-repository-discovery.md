# Discover repositories for one GitHub App installation

**For discussion in [#6188](https://github.com/ai-openshell/openshell/issues/6188).**
The RPC and gateway setting below are proposals. Neither is implemented here.

An operator wants to select `acme/site` by name. The GitHub App Provider needs
its numeric ID. Let the operator's controller obtain one installation token,
list repositories at GitHub, then revoke the token. The App key stays in
OpenShell. Only GitHub receives the App JWT.

## Approve an installation

[GitHub cannot narrow enterprise-account tokens](https://docs.github.com/en/enterprise-cloud@latest/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).
The token URL alone cannot tell OpenShell which account owns an installation.
Checking the response would catch an excessive grant only after GitHub issued it.

I propose an empty-by-default table on the gateway. The operator verifies a
GitHub.com user or organization installation at setup, for example from a
verified installation webhook, then records its ID and App client ID.

```toml
[openshell.gateway.github_discovery_installations]
"123" = "Iv1.example"
```

This costs one configuration entry per installation. It lets OpenShell reject
unknown targets before signing without sending the JWT to another endpoint.
The Workspace Secret must still allow the exact token URL. An entry approved
when the Secret was created is sufficient.

## Request one token

Add this method to the [OpenShell service](openshell.proto).

```protobuf
rpc IssueGitHubDiscoveryToken(IssueGitHubDiscoveryTokenRequest)
    returns (IssueGitHubDiscoveryTokenResponse) {
  option (openshell.options.v1.authorization) = { auth_mode: "operator" audit: "other" };
}
```

```protobuf
message IssueGitHubDiscoveryTokenRequest {
  // Require one named workspace.
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 1;
  string name = 2;  // Workspace Secret holding the App key.
  int64 installation_id = 3;  // Positive GitHub.com installation ID.
}

message IssueGitHubDiscoveryTokenResponse {
  string token = 1 [(openshell.options.v1.secret) = true];
  google.protobuf.Timestamp expiration_time = 2;
}
```

For example, the controller sends this request with `enable_secret_reveal` off.

```json
{"workspaceScope":{"workspace":"team"},"name":"app-key","installationId":"123"}
```

1. The gateway requires direct operator mTLS and checks the named workspace as
   in the [Secret handler](../crates/openshell-server/src/grpc/secret.rs).
   Workspace admin or Provider write access alone is insufficient.
2. Look up installation `123` in the table. On every call, require the live
   Secret's `refresh_use.allowed_endpoints` to include
   `https://api.github.com/app/installations/123/access_tokens`. Match the
   normalized URL exactly. Reject missing approvals before reading the key.
3. Resolve the key using the ID and handle from that same Secret record.
   The [issuer's GitHub App signer](../crates/openshell-credential-issuer/src/refresh/github_app.rs)
   sets `iss` to the configured client ID and fixes the remaining claims.
   POST only to that URL, without redirects.
   Send exactly `{"permissions":{"metadata":"read"}}`. Omitting both repository
   filters covers the installation's repositories. Omitting permissions would
   [request the full grant](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app).
4. The existing Provider parser ignores returned permissions. For discovery,
   require HTTP 201, a usable token, its actual future expiry within an hour,
   and a `permissions` object equal to `{"metadata":"read"}`. Reject missing,
   ambiguous or extra grants, including unknown keys. Never broaden the request.
   On failure, return an error. If a usable token arrived, first try to revoke
   it at GitHub using only that token, without redirects.

Audit caller, workspace, Secret, installation and outcome. Exclude credentials
and raw GitHub bodies from logs, errors and interceptors. Never persist or
refresh the discovery token, create a Provider for it or send it to a sandbox.

## Select repositories

The controller pages [`GET /installation/repositories`](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation)
on `https://api.github.com`, following same-origin next links. It keeps `id` and
`full_name` and calls [`DELETE /installation/token`](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)
with the token even if paging fails.

After authorizing the selection, the controller passes only the ID of
`acme/site` to the [ordinary Provider](../providers/github-app.yaml). Its
refresh still requires 1–500 distinct positive IDs and explicit permissions.

The bearer works until revocation or expiry. [Metadata read](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-metadata)
also exposes information such as collaborators. If that is too broad, OpenShell
could page and revoke internally and return only IDs and names.

The operator must know the installation ID. Finding installations after
handing over the key would require separate approval for the App-authenticated
`GET /app/installations`. This RPC cannot do that.

## Checks for an implementation

- Deny nonoperators, unknown installations and reveal-only Secrets before
  contacting GitHub. Give two workspaces an `app-key`. Only the one that
  allows the exact installation URL should reach GitHub.
- Capture the exact POST at a test server. Reject redirects, invalid expiry,
  missing permissions and extra grants. Check redaction and failed revocation.
- With reveal off and an App that can read private contents, use `per_page=1`.
  Verify two pages, denial on an ordinary private source file and rejection
  after revocation. Add a repository and repeat. Verify the new ID appears,
  the sandbox retains only its original grant and Provider refresh rejects empty IDs.
