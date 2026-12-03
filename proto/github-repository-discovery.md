# Issue a GitHub App JWT to a trusted operator

**Proposal for [#6188](https://github.com/ai-openshell/openshell/issues/6188).**
The API changes below are for discussion and are not implemented.

**This is an optional follow-up for our controller's Credential Design 1.0.**
We can proceed with the existing `RevealSecret` RPC if the operator accepts
that the App's private key enters controller memory. Enabling `enable_secret_reveal`
lets direct mTLS operators read Workspace Secret values. Our controller can
then retrieve the key and sign a [short-lived App JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app).

The proposed `IssueGitHubAppJwt` would keep the key in OpenShell during
discovery and let reveal stay disabled. In both flows, the controller handles
GitHub discovery and has authority to act as the App.

## What the key owner grants

**Only opt in if you trust every gateway mTLS operator to act as the App.**
GitHub cannot restrict an App JWT to discovery. A holder can request tokens
across the App's installations, including those whose mint URLs the Secret
does not allow. The holder can even [suspend an installation](https://docs.github.com/en/rest/apps/apps#suspend-an-app-installation).
Operators can request another JWT while approval remains active.

I propose an optional numeric `github_app_jwt_issuer` on the
[Workspace Secret](openshell.proto), independent of `refresh_use`.
Existing Secrets start with signing disabled. Use a key dedicated to this App.

| Operation | Proposed behavior |
| --- | --- |
| Create or replace a value | The authorized writer supplying the key can set the positive App ID. Save both together. Omission disables signing for the new value. |
| Edit metadata | Preserve approval. To enable signing or change the issuer, the owner must supply the key again or rotate it. |
| Withdraw approval | Send an explicit zero on update. OpenShell clears the issuer and stops issuing JWTs for this Secret without replacing the key. |

A holder can still mint installation tokens at GitHub until an issued JWT
expires. Those installation tokens can outlive the JWT.

Enable Workspace Secrets for provisioning and operator mTLS for issuance.
`enable_secret_reveal` can stay off. Audit approval changes. Require all serving
gateways to support the field before activation so none silently ignore withdrawal.

## Proposed API

Add `optional int64 github_app_jwt_issuer` to `CreateSecretRequest` and
`UpdateSecretRequest` (field 8 in each), `Secret` (field 5) and
[`StoredWorkspaceSecret`](../crates/openshell-server/proto/workspace_secret.proto)
(field 9). Add this method to the OpenShell service.

```protobuf
rpc IssueGitHubAppJwt(IssueGitHubAppJwtRequest)
    returns (IssueGitHubAppJwtResponse) {
  option (openshell.options.v1.authorization) = { auth_mode: "operator" audit: "other" };
}
```

```protobuf
message IssueGitHubAppJwtRequest {
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 1;
  string name = 2;
  int64 app_id = 3;
}

message IssueGitHubAppJwtResponse {
  string jwt = 1 [(openshell.options.v1.secret) = true];
  google.protobuf.Timestamp expiration_time = 2;
}
```

For example, the owner supplies the key with `githubAppJwtIssuer` set to
`"456"`. The controller sends this request over direct operator mTLS.

```json
{"workspaceScope":{"workspace":"team"},"name":"app-key","appId":"456"}
```

1. Apply the [operator and named workspace checks](../crates/openshell-server/src/grpc/secret.rs).
   Require a live Secret whose approved issuer matches the positive App ID.
   Resolve the key from that same record. Workspace admin, Secret write or
   Provider write access alone cannot mint.
2. Reuse the [GitHub App signer](../crates/openshell-credential-issuer/src/refresh/github_app.rs).
   Sign with RS256. Set `iss` to the decimal App ID (`"456"`), `iat` to now
   minus 60 seconds and `exp` to now plus 540 seconds. Return the JWT and that expiry.
   The caller supplies no payload, other claims, lifetime, installation or URL.
3. Audit the operator, workspace, Secret identity, App ID and outcome on each
   attempt. Exclude credentials from logs, errors, interceptors and replay storage.

## How a controller can use it

1. Use the JWT to [list installations](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app)
   and [inspect the selected installation](https://docs.github.com/en/rest/apps/apps#get-an-installation-for-the-authenticated-app).
   Check GitHub's App, installation and account IDs, active status and granted
   permissions. Enforce local rules for administrator and namespace access.
2. For an approved user or organization installation,
   [request a temporary token](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app)
   with exactly `{"permissions":{"metadata":"read"}}` and no repository
   filter. Reject unverifiable targets and [enterprise installations](https://docs.github.com/en/enterprise-cloud@latest/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app),
   whose tokens GitHub cannot narrow. Require the exact returned permissions
   before listing repositories.
3. [Page repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation).
   [Revoke the temporary token](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)
   even if validation or paging fails. Keep both tokens in controller memory.
   Never send them to agents or the UI, log them or persist them.

The controller must authorize each repository and operation and keep using
its existing system to issue, deliver, renew and withdraw agent credentials.
OpenShell cannot enforce that choice once it returns the JWT.

[GitHub App Providers](../providers/github-app.yaml) still require explicit
permissions, 1–500 repository IDs and exact approval of the mint URL when
using a Workspace Secret. [#6141](https://github.com/ai-openshell/openshell/issues/6141)
proposes editing those URLs in place. Removing one cannot constrain an App JWT.

## Checks for an implementation

- With reveal disabled and no endpoints, verify the signature, fixed claims
  and expiry. Check audit and redaction on success and denial.
- Deny nonoperators, unapproved keys and wrong App IDs. Check same-named
  Secrets in two workspaces. Reject metadata-only opt-in. Verify withdrawal
  stops issuance and replacement keys need fresh approval.
- With a test App, discover a new installation, page repositories and verify
  revocation. Check that the agent's scoped Provider still rejects an unapproved
  URL and that neither discovery credential reaches the sandbox.
