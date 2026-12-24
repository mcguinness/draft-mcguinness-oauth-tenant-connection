# Interoperability cases

Use this revision of the [draft](../draft-mcguinness-oauth-tenant-connection.md)
with the [examples](../examples/README.md). Record the revision, providers,
roles and supported options. Run independent clients and servers with
fresh credentials and consent in a test environment. Record each party's
local state as well as the HTTP outcome. Report unsupported options
separately. Reset records between scenarios unless a case says otherwise.

## Baseline

1. Connect A17 and P42 for OIDC with the minimal issuer. Verify both
   providers have independent ownership evidence and approve this pair.
   Check the publisher commits on redemption and Payroll only at
   installation. Sign in and check both tenant claims.
2. In a fresh deployment run the SAML appendix with the XML examples.
   Verify the metadata, the ACS subset and confirmation before installation.
3. Leave SAML installed and add SCIM. Reverse the OAuth roles. Test
   fresh approval, an initial sync and a second sync after token expiry.
   Verify that stopping provisioning leaves sign-in working.
4. Independently register B9 for P42. Test a grant with both signed
   tenants against local authorization policy. Repeat with the same
   workload tenant and a different application tenant.

## Registration, discovery and evidence

| Vary one condition | Expected result |
| --- | --- |
| Missing PAR, unsupported type, or absent or off-origin configuration endpoint | Stop before PAR. |
| Publisher omits `jwt-pop` or `jkt` support | SCIM stops before PAR. Ordinary SSO and workload setup can proceed without connection assertions. |
| Issuer has a tenant path | Independently verify operator and assignment before discovery. The hostname alone is insufficient. |
| OpenID Provider returns 404 at the OAuth metadata URL | Try OpenID discovery. A different issuer or missing capabilities in a successful response aborts setup. |
| Unknown client | PAR returns `invalid_client`. |
| Authenticated client may represent P42 only and requests P99 | PAR returns `invalid_authorization_details`. |
| Client lacks authority to designate an application server | Require a trusted mapping or independent confirmation even at the same origin. Verify each per-tenant issuer assignment separately. |
| Named publisher tenant differs from the selected tenant | Deny authorization. |
| Administrator manages unrelated customers at both providers | Stop if the tenants belong to different customers. |
| Both pairs belong to Acme but the approval covers production only | Do not substitute the development tenant. |
| New customer with valid independent contacts | First contact can establish SSO or SCIM. Workload registration requires ownership evidence. |
| A previous contact now requests, approves or confirms setup | Obtain another independent check or other valid evidence. |
| Reuse the SAML contact check for SCIM | Require a new check. Independently verified ownership may cover both services. |
| Application still lacks evidence | Stop before PAR. |
| Publisher still lacks evidence | Deny with `access_denied` unless verification is pending and the requested deferral is used. Never ask for approval before verification succeeds. |

## Approval, exchange and recovery

| Scenario | Expected result |
| --- | --- |
| Requester may request but cannot approve | A different authorized administrator can approve. If nobody can approve at the publisher, deny. |
| Approval before setup, any service | Check authorized users, exact terms, validity and authority. Later confirmation still applies. |
| Publisher starts setup | Use the registered initiation URI. Authenticate the requester afresh and verify all hints. The application still creates PAR. |
| Empty or multi-object array, unknown member or invalid tenant value | PAR returns `invalid_authorization_details`. |
| Setup PAR contains `scope` or `resource` | Return `invalid_request`. |
| Browser overrides pushed values | Reject at authorization. |
| Callback has unexpected `iss` or `state` | Do not redeem the code. Keep setup and sign-in callbacks distinct in transaction state. |
| DPoP nonce challenge during redemption | Use the same key, a new proof and fresh client assertion. Code remains usable. |
| Publisher recheck fails after consuming the code | Return `invalid_grant`. No new commitment. |
| Deferral requested at PAR but omitted at redemption | Return `invalid_request`. |
| Pending poll, approval, successful poll | Commit only on the successful poll. Repeat with denial and with an abandoned request. Neither commits. |
| Publisher temporarily unavailable on a poll | A server failure at recheck or commit returns 5xx. Deferral code remains usable until expiry. |
| Final token response lost, including a poll | Start a fresh authorization even when an older record remains active. Never finish with an assertion. |
| Only the GET response is lost | Retry with a new proof while the token is valid. |
| Original token expires after success | Renew with an assertion if supported, confirm and reread after confirmation as required. Otherwise restart authorization. |
| GET returns changed type or tenant identities | Install nothing. |
| Configuration GET uses Bearer | Return 401 with a DPoP challenge without an error code. |

## Sign-in and accounts

| Scenario | Expected result |
| --- | --- |
| Existing manual, disabled or different SSO configuration for the pair | Block setup. Remove the conflict first. |
| Publisher committed but application never installed | Fresh authorization with identical terms reuses the active record. A new method or changed ACS requires removal first. |
| Competing setup with unknown outcome | Keep the conflicting setup pending through the applicable deadline unless cancellation ends the wait. |
| SAML metadata lists multiple tenants' ACS locations | Register only independently attributed locations. If none qualify, deny. |
| Changed ACS behind unchanged URL or unregistered default ACS | No silent update. Send assertions only to approved locations. |
| Two SSO configurations could accept the same assertion | Reject the configuration, including when one is disabled. |
| Key rotation alone | Preserve approved identifiers, ACS locations and account bindings. |
| Queued OIDC installation at 299 and 300 seconds with a 300-second token | With valid approval and checks, confirmation may be omitted at 299. At expiry use recovery. |
| Token response deferred but installation within original lifetime | Apply the same OIDC rule. Reauthenticate for any required confirmation after token deferral. |
| Missing or mismatched OIDC tenant claims, unregistered redirect or wrong sign-in tenant | Refuse sign-in. |
| Two tenants share a client registration or metadata | Apply each configuration's attribute permissions to assertions, ID Tokens and UserInfo. Metadata edits do not broaden them. |
| Required attribute is unavailable | Check the administrator experience separately from protocol success. Do not release unapproved data. |
| Same email or subject through a different configuration | Require independent linking. Removal at the application requires fresh linking. |
| Disable SAML, remove it and request OIDC | Require a separate decision to lift the prohibition. Ordinary approval is insufficient. |

## Access, provisioning and workloads

| Scenario | Expected result |
| --- | --- |
| Publisher reads the installed configuration | Requires an approved application server, assertion support and an advertised endpoint. A failed read cannot establish absence. |
| Caller reverses the nested details or repeats an accepted assertion | Return `invalid_grant`. |
| Missing or repeated `resource` parameter | Return `invalid_request`. A valid assertion with a mismatched resource yields `invalid_target`. |
| Valid assertion after recipient disables locally | Reject it and invalidate previously issued connection tokens. Other services continue. |
| SCIM endpoint uses another origin | Verify the operator independently before installation. |
| Use configuration token at SCIM or SCIM token for configuration | Reject in both directions. |
| Provision a privileged user or change a pre-existing account | Require explicit permission. Apply the same checks within bulk operations and to privileged group membership. |
| Change a bound account's `externalId` | Preserve the existing binding. Ambiguous values cannot establish a new one. |
| Disable provisioning | Stop local requests or reject them locally. Keep existing users, groups, sessions and SSO. |
| Workload issuer differs from setup issuer | Verify common operator before retrieval and use only the registered workload key source. |
| Workload confirmation succeeds but the second GET differs | Do not install. |
| Missing `tenant` or `aud_tenant`, even on a dedicated issuer or recipient | Reject the grant. Test each claim independently. |
| B9 has registrations for P42 and P99 | A P42 grant cannot select P99. Reject ambiguous matches. |
| Replace a disabled workload registration | Require new approval and explicit lifting of the prohibition. Changed terms require removal first. |
