# Edit the token URLs allowed for a workspace secret

**Proposal for [#6141](https://github.com/ai-openshell/openshell/issues/6141), in triage.** The gateway does not implement this RPC or setting.

Let a trusted operator [replace a secret's allowed token URLs in place](README.md#open-questions). For example, an operator could approve a second GitHub App installation without reading the signing key, uploading it again, or changing the first installation's provider.

## Who can approve a destination?

An operator could approve a server they control and send the client secret there through OAuth refresh. Treat permission to edit destinations as permission to disclose the value.

The proposed setting defaults to **off**, even when reveal is on. Enable it only if you trust **every mTLS operator** to edit destinations across workspaces, including for reveal-only secrets. Each secret keeps its list until an operator explicitly changes it.

For a gateway that creates and binds secrets, this configuration would allow edits with reveal disabled.

```toml
[openshell.gateway]
enable_workspace_secrets = true
enable_secret_endpoint_updates = true  # proposed
enable_secret_reveal = false

[openshell.gateway.mtls_auth]
operator_enabled = true
```

Require the same direct, verified `OU=operator` certificate and named workspace checks as [`RevealSecret`](../../crates/openshell-server/src/grpc/secret.rs). Workspace admin, `provider:write`, `secret:write`, and `openshell:all` cannot substitute for the certificate. Audit caller, target, and outcome on each attempt. Never log the value.

## Proposed API

Add a method to [OpenShell](../../proto/openshell.proto). This preserves `UpdateSecret` permissions and lets older gateways reject the unknown method.

```protobuf
service OpenShell {
  // Existing methods omitted.
  rpc SetSecretRefreshUse(SetSecretRefreshUseRequest) returns (SecretResponse) {
    option (openshell.options.v1.authorization) = { auth_mode: "operator" audit: "update" };
  }
}

message SetSecretRefreshUseRequest {
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 1;
  string name = 2;
  string expected_id = 3;
  uint64 expected_resource_version = 4;
  SecretRefreshUse refresh_use = 5;
}
```

Read `secret.metadata` with `GetSecret`. To keep installation 123 and add 456, send both exact URLs with the returned ID and resource version.

```json
{
  "workspaceScope": { "workspace": "default" },
  "name": "app-signing-key",
  "expectedId": "29d89322-f9da-4004-a9a2-105ea5ae3875",
  "expectedResourceVersion": "7",
  "refreshUse": {
    "allowedEndpoints": [
      "https://api.github.com/app/installations/123/access_tokens",
      "https://api.github.com/app/installations/456/access_tokens"
    ]
  }
}
```

Only this method accepts an empty `SecretRefreshUse`. Creation and ordinary updates keep their current behavior.

| Request | Gateway action |
| --- | --- |
| Omit `refreshUse` | Reject the request. |
| Send `"refreshUse": {}` or `"refreshUse": {"allowedEndpoints": []}` | Clear the stored field. No destination is allowed. |
| Send one or more URLs | Replace the whole list. Reuse creation validation, normalization, deduplication, and the 16-entry input limit. Match exact URLs only, without wildcards. |

Under the workspace lock used for binding and inlining, find the live secret by workspace and name. Write only if its ID and version still match. The version prevents lost edits. The ID prevents approving a replacement secret that happens to have the same name and version. On conflict, read again and review the full list.

Change only `refresh_use`, advance the resource version, and return public metadata. Leave the value handle and `value_update_time` untouched. Skip all credential store access. Rotating the value through `UpdateSecret` still preserves the list.

## How providers use the list

Check the effective URL [when binding a secret](../../crates/openshell-server/src/grpc/provider.rs) and [on every mint](../../crates/openshell-credential-issuer/src/refresh/engine.rs). Every bound secret's current list must allow that URL before the issuer contacts it. Keep refusing redirects.

- **GitHub App.** Submit only the URL for 456 to retire 123. New bindings and subsequent mints using this secret fail for 123. The provider for 456 can still mint. The gateway signs the App assertion locally. Approval grants no sandbox access and leaves repository and permission checks intact.
- **OAuth.** Store the client secret with no destinations. As accounts connect, the controller verifies their token URLs and the operator approves A, then A and B. Each provider keeps its URL and refresh token. A controller that needs plaintext for code exchange still needs separate reveal authorization.

Removal applies to mints that read the secret after the edit commits. A mint that already read the old list can finish. Issued tokens can work until expiry or revocation. Providers detached by `InlineProviderRefreshSecrets` keep their own copy and endpoint restrictions.

## Checks for an implementation

- Deny ordinary writers even with editing enabled. Deny operators when it is off. With editing on and reveal off, verify that an operator can edit without reading the value, reveal still fails, and the audit records both outcomes.
- Reject a missing `refresh_use`, invalid URLs, 17 entries, stale versions, and a recreated secret with the same name and version. Check that failed edits leave the secret unchanged.
- Extend the [refresh tests](../../crates/openshell-server/src/grpc/secret_refresh_tests.rs) with two endpoints that record requests. Start with neither approved, allow both, bind both providers, and rotate once. Verify both use the new value.
- Remove A. Reject a new binding to A and verify a fresh mint through the existing provider sends no request to A. B must still succeed. Clear the list and verify B also stops. Repeat the removal check with two installation paths on one host.
