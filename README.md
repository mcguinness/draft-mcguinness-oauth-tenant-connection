<!-- regenerate: off (set to off if you edit this file) -->

# OAuth 2.0 Tenant Pairing

Acme wants employees from tenant `A17` at its identity provider to
sign in to Payroll tenant `P42`. Both providers check that the tenants
belong to Acme. Each approves one service. A sign-in approval gives
Acme's build platform no access to Payroll.

These experimental drafts have not been submitted. Read the
[editor's copies](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/)
or start with the [example](#example).

| Draft | What to implement |
| --- | --- |
| [Tenant Pairing](draft-mcguinness-tenant-pairing.md) | The OAuth exchange and [initial sign-in](draft-mcguinness-tenant-pairing.md#initial-sign-in-signin) using SAML 2.0 or OpenID Connect (OIDC) |
| [Workload Issuer Trust](draft-mcguinness-tenant-pairing-workload.md) | Register a workload issuer and check the source and recipient tenants on each grant |

## How setup works

1. Verify the tenants and obtain local approval. Send a pushed
   authorization request (PAR) with one `authorization_details` object
   in an array.
2. Redirect the administrator to the publisher for approval. Redeem
   the authorization code for an access token. The publisher commits
   its configuration at this step.
3. Send an authenticated GET for the configuration. Check `application`,
   `aud_tenant`, `issuer`, and `tenant` against the request and the
   verified providers. Validate any service-specific fields before
   installing.

| Service | Proposed `type` | When the application installs |
| --- | --- | --- |
| SAML sign-in | `urn:ietf:params:oauth:tenant-pairing:saml` | After confirmation and a second GET |
| OIDC sign-in | `urn:ietf:params:oauth:tenant-pairing:oidc` | During the first GET response or after confirmation and a second GET |
| Workload trust | `urn:ietf:params:oauth:tenant-pairing:workload` | After confirmation and a second GET |

The proposed URNs await registration in the
[OAuth URI registry](https://www.iana.org/assignments/oauth-parameters/oauth-parameters.xhtml#uri)
under [RFC 6755](https://www.rfc-editor.org/rfc/rfc6755.html#section-2).

**OIDC advance approval.** Before PAR, Payroll's administrator approves
the issuer, client ID, `sign_in_redirect_uri`, and both tenants. The
publisher checks the sign-in redirect URI against the registration.
If Payroll approves in advance, the identity provider's administrator
can sign in at Payroll and complete setup without permission to
configure Payroll. In that case, Payroll installs while handling the
first GET response or installs nothing.

**Evidence reuse.** Each provider can combine independent records
within their verified scope. First contact covers only the same
tenants, service, and purpose. Workload trust excludes first contact
and requires authority for the specific tenant pair. Local policy
can also require evidence of the assignment. Separate onboarding
takes place outside this protocol.

## Why sign-in is in the core and workload is separate

[FastFed Core §7.2](https://openid.net/specs/fastfed-core-1_0.html#section-7.2)
provides a design precedent. The [OpenID Foundation closed the FastFed working group in 2025](https://openid.net/wg/fastfed/).
The core includes initial sign-in because the same two providers can
verify tenant correspondence and configure a route in one exchange.
Each sign-in method is optional and has its own advertised type.
Migration and account continuity remain out of scope.

The [WIMSE shared-issuer question](https://mailarchive.ietf.org/arch/msg/wimse/BZOqvedlzsc1tWx9kGMT3_TM4nc/)
motivates a separate workload profile. Registering build tenant `B9` for `P42`
cannot authorize the same workload grant for Payroll tenant `P99`.
The workload profile requires a signed `aud_tenant` in every grant,
a stricter rule than [WAG §6.3](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02#section-6.3).

## Example

[The protocol overview](draft-mcguinness-tenant-pairing.md#protocol-overview-overview)
shows the SAML sign-in request and configuration.
[Appendix A](draft-mcguinness-tenant-pairing.md#example-of-saml-sign-in-setup-example)
shows the HTTP requests and responses, including a client permission error.
The following metadata and registration supply the endpoints and
client permissions for that exchange.

### Authorization server metadata

~~~ json
{
  "issuer": "https://login.example",
  "authorization_endpoint": "https://login.example/authorize",
  "pushed_authorization_request_endpoint": "https://login.example/par",
  "token_endpoint": "https://login.example/token",
  "jwks_uri": "https://login.example/jwks",
  "response_types_supported": ["code"],
  "token_endpoint_auth_methods_supported": ["private_key_jwt"],
  "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
  "code_challenge_methods_supported": ["S256"],
  "dpop_signing_alg_values_supported": ["ES256"],
  "authorization_response_iss_parameter_supported": true,
  "authorization_details_types_supported": [
    "urn:ietf:params:oauth:tenant-pairing:saml",
    "urn:ietf:params:oauth:tenant-pairing:oidc"
  ],
  "tenant_configuration_endpoint": "https://login.example/tenant-configuration"
}
~~~

### Client registration

The server advertises support in `authorization_details_types_supported`.
The client registration uses a different field, `authorization_details_types`
([RFC 9396 §10](https://www.rfc-editor.org/rfc/rfc9396.html#section-10)).
Here the publisher has registered the following client metadata and
verified the client's signing key separately.

~~~ json
{
  "client_id": "https://payroll.example/clients/P42",
  "redirect_uris": [
    "https://payroll.example/pairing/callback",
    "https://payroll.example/signin/callback"
  ],
  "token_endpoint_auth_method": "private_key_jwt",
  "token_endpoint_auth_signing_alg": "ES256",
  "authorization_details_types": [
    "urn:ietf:params:oauth:tenant-pairing:saml",
    "urn:ietf:params:oauth:tenant-pairing:oidc"
  ]
}
~~~

The identity provider has independently verified that the client
may represent tenant `P42`. Both providers have verified that `P42`
and `A17` belong to Acme.

This client identifier and the service provider values are specific
to `P42`. A client shared by all of Payroll's tenants needs the
publisher to record each permitted tenant, or a designation by
Payroll's operator obtained independently of the client, such as
through partner onboarding.

## Evidence reuse and service isolation tests

1. Configure SAML for P42 and A17 through first contact. After a lost
   token response, repeat the same setup with fresh approval. Reuse
   the confirmation only while valid for that service and purpose.
   Verify that the publisher keeps one route.
2. With the same two providers and tenants, request workload trust.
   A sign-in approval, even with a valid first-contact confirmation,
   cannot establish workload trust. Test missing authority at each
   provider separately.
3. Combine two independent records that tie P42 and A17 to Acme.
   Verify that common ownership alone does not authorize workload
   trust. Repeat with administrators authorized for this pair, and
   with local policy that requires evidence of the assignment.
   Require approval for workload trust even if the sign-in administrator
   has already approved SAML. Try substituting P99 at either provider.
4. Disable one service while its setup is pending. Reject stale work
   for that service and verify that the other service remains usable.
   There is no remote disable message or implicit credential revocation.
5. Register build tenant B9 for P42. Reject a grant without a signed
   target even while the AS serves only P42. With P42 and P99 sharing
   an AS issuer, reject conflicting or mismatched signed targets even
   if the same source serves both tenants.

## Checks

Run `python3 -m unittest discover -s tests -p 'check_*.py' -v` with
Python 3.9 or newer. The offline tests check examples and model the
authorization decisions. They use no live credentials or network calls.
Independent implementations still need to exercise the wire flows.

## Interoperability cases

Run these cases with fresh credentials. Report unsupported deployments separately.

### Provider and client prerequisites

| Scenario | Expected result |
| --- | --- |
| Publisher offers only SAML metadata or workload keys | Stop before PAR. Record which OAuth capabilities are unavailable. |
| Publisher supports the type but the registered client lacks permission | Expect `invalid_authorization_details` at PAR even when the tenants correspond. |
| Unknown client, or a client not permitted for `aud_tenant` | Reject failed client authentication with `invalid_client`. Reject an authenticated client not permitted for `aud_tenant` with `invalid_authorization_details` at PAR. |
| Payroll client registered for `P42` only, with no operator-wide designation, requests setup for `P43` | Expect `invalid_authorization_details` at PAR. |
| An administrator suggests a per-tenant issuer | Verify the operator and the exact issuer assigned to the requested tenant independently of the browser before discovery. Reject another tenant path even when the host and returned metadata match the suggestion. |
| Discover an OpenID Provider with an issuer path | Try OIDC Discovery only after a 404. Stop on an issuer mismatch or missing capabilities. |

### Tenant verification and approval

| Scenario | Expected result |
| --- | --- |
| Application administrator lacks publisher approval rights | Expect `access_denied` at authorization. No code or configuration. Do not forward the browser transaction to another administrator. |
| New customer without a prior tenant mapping | Verify the tenants through independent contacts or directories. Test SAML and OIDC separately. For each, authenticate afresh at both providers, approve one route and check all four identity values before installation. Do not link accounts automatically. |
| New customer; Payroll's contact has not confirmed `A17` | Payroll stops before PAR. The identity provider receives no request. |
| New customer; the identity provider's contact has not confirmed `P42` | Expect `access_denied` at authorization. No code and nothing committed. |
| Onboarding record at one party, first contact at the other (test both ways) | Both parties authenticate the administrator afresh. Setup completes once the party using first contact has its confirmation. |
| `P42` has a route with `A17` and requests sign-in with `A66` | Verify the new correspondence independently. Refuse if evidence assigns `A66` to another customer. |
| `P42` already has a SAML connection with `A17`, configured manually; Payroll requests `oidc` or `saml` for that pair | Payroll stops before PAR. If it cannot tell the connection's peer tenant, it asks the administrator and stops unless they confirm it belongs to another tenant. The identity provider denies at approval with `access_denied` if its records tie the connection to `P42`, or if it cannot tell and its administrator does not confirm otherwise. A request with identical terms does not adopt the manual connection. Moving the connection and keeping accounts are out of scope. |
| `P42` has a sign-in route with `A66` only; Payroll requests `saml` with `A17` | Proceed. A route to another tenant does not block. |

### OAuth requests, errors, and recovery

| Scenario | Expected result |
| --- | --- |
| Empty array, multiple objects or the former standalone pairing type | Expect `invalid_authorization_details` at PAR. |
| The GET response changes any of the four identity values | Reject the result and install nothing. |
| Withdraw authority before code redemption | Return `invalid_grant` and invalidate the code. A server outage during the check or commit returns 5xx. Restart either way. |
| Change a pushed parameter in the browser or swap callback issuers | Reject without sending a code to the wrong endpoint. |
| Deny approval or cancel at Payroll | No local installation at Payroll. Review any configuration already committed at the publisher. |
| Lose the token response | Restart with fresh state and PKCE. After fresh approval the publisher returns the committed configuration. No code replay or duplicate configuration. |
| Lose the configuration response | Repeat GET during the token lifetime. Reject expired or withdrawn grants. |
| DPoP nonce challenge at PAR or the token endpoint | Retry with a new proof for the same key carrying the nonce and a fresh client assertion. The code stays usable. A reused client assertion is rejected as a replay. |
| Present the setup token with the Bearer scheme | 401 with a DPoP challenge and no error code. |

### SAML metadata and route selection

| Scenario | Expected result |
| --- | --- |
| Shared service provider metadata lists ACS locations for several tenants, and no tenant-specific metadata or operator information attributes one to `P42` | Expect `access_denied` at authorization. Register no location. |
| A SAML assertion matches more than one tenant on issuer, audience and receiving location | Refuse sign-in. |
| `A66` shares `A17`'s SAML issuer and signing key, and its administrator manually configures an application with the audience and ACS location of `A17`'s route to `P42` | The identity provider rejects the configuration or never issues those assertions. |
| Lose the token response after the publisher committed a `saml` route | Retry with identical terms. The publisher reuses the route it committed. |
| After that loss, Payroll changes the ACS locations behind the same metadata URL and retries | Not an identical retry, although the request is unchanged. The existing route blocks it. A verified key rotation alone keeps the retry identical. |
| Payroll rejects the `saml` result after the publisher commits | Payroll installs nothing. The publisher keeps its route, which blocks a corrected request until removed. |

### OpenID Connect callbacks and advance approval

| Scenario | Expected result |
| --- | --- |
| An OpenID Connect ID Token omits `tenant` or names another tenant at the same issuer | Refuse sign-in. |
| OIDC approval omits the sign-in redirect URI or names only the setup callback | Stop before PAR. Obtain approval for the complete sign-in route. |
| OIDC `sign_in_redirect_uri` is unregistered or equals the setup callback | Expect `invalid_authorization_details` at PAR. |
| Sign in through an approved OIDC route using another route's callback or the setup callback | The publisher issues no code. |
| Use the sign-in callback of one setup as the setup callback of another | The client never uses one callback in both roles. |
| Retry OIDC setup with only `sign_in_redirect_uri` changed | Not an identical retry. The existing route blocks it. |
| Install the approved OIDC route while handling the GET response | One verified GET suffices. Recheck local authority, evidence and conflicts at commit. |
| A Payroll administrator approves an OIDC route in advance and the identity provider's administrator completes it | The completing administrator authenticates afresh at Payroll without authority to configure it. Payroll installs while handling the GET response or installs nothing. |
| An advance approval has expired or been revoked, an approved value changed, or its approver lost authority | Stop before PAR or before redeeming the code. If this is found at installation, install nothing. |
| Advance approval for SAML or workload setup | Not permitted. One administrator authorized at both providers completes setup. |
| Under approval in advance, the completing administrator tries to lift a sign-in prohibition or to confirm that an existing route belongs to another tenant | Refuse. Only a Payroll administrator authorized to make that decision can, for example the approver when approving. |

### Sign-in and account linking

| Scenario | Expected result |
| --- | --- |
| Sign-in that Payroll started for `P42` returns through `A66`'s valid route to `P99`, over SAML or OIDC | Refuse sign-in. |
| A new sign-in relationship asserts an email that matches an existing Payroll account | Link nothing. The user proves ownership of the account, or an administrator authorized to manage its identity bindings assigns it. |
| Unknown user signs in over a new relationship | Create an account only if application policy separately allows it. Assign no privileges from the relationship alone. |
| `A17` and `A66` have approved routes to `P42` and assert the same NameID | A binding verified through `A17`'s route does not apply to `A66`'s. Link through `A66`'s route only by proof of ownership or an authorized administrator. |
| The identity provider rotates a verified signing key | The route is unchanged and its account bindings remain valid. |
| A route is removed and set up again between the same tenants | The new route inherits no account bindings. |

### Installation and changes to sign-in

| Scenario | Expected result |
| --- | --- |
| A profile returns only the four identity values without permitting immediate installation | Obtain confirmation and repeat the GET. |
| Queue OIDC installation even briefly after the first GET | Obtain confirmation and repeat the GET with a new proof before installation. Under approval given in advance, install nothing. |
| SAML or workload setup returns new values | Obtain confirmation and repeat the GET. Reject a changed result. |
| Confirmation outlasts the token | The re-read fails. Obtain fresh approval. The publisher returns the committed configuration. |
| Publisher withdraws the configuration while confirmation is pending | The re-read before installing fails. Install nothing. |
| Rotate a key or change a redirect URI | Accept verified rotation. A changed endpoint needs removal and a new setup. |
| Disable SAML, remove its route and request OIDC for the same tenants | Require an explicit decision to lift the sign-in prohibition. The administrator can make that decision during setup. Ordinary approval alone fails. |

### Workload registration and grant validation

| Scenario | Expected result |
| --- | --- |
| Add the build platform with no workforce connection | Only the provider for B9 can confirm the selector. Reject a P42 grant presented for P99. |
| Workload request by an administrator not authorized for this pair of tenants | Payroll stops before PAR. If only the publisher's check fails, expect `access_denied` at authorization. |
| Publisher policy requires assignment evidence that it lacks | Expect `access_denied` at authorization. |
| Payroll and another application share a receiving AS, and both have a tenant `P42` | Give each application tenant its own `aud_tenant` value at that AS. Never reassign a value to another application tenant, even after removal. |
| Test a dedicated workload issuer | Require `issuer_tenancy=dedicated` with no selector. Reject unknown values and shared issuers without a selector. An issuer that has signed for another tenant is shared. The provider never reuses a dedicated issuer for another tenant, even after removal. |
| Replace a suspended workload registration | Require fresh approval, explicit permission and unchanged terms. Check that a failed replacement leaves the old registration suspended. |
| Remove workload trust locally | Reject subsequent grants under that registration. Keep sign-in active. |

## Contributing

See the [contribution guidelines](CONTRIBUTING.md).

## Command Line Usage

Follow the [build instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md),
then run `make` to generate the text and HTML drafts.
