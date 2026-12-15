<!-- regenerate: off (set to off if you edit this file) -->

# OAuth 2.0 Tenant Pairing

Acme uses tenant `P42` at Payroll and tenant `A17` at its identity
provider. Pairing lets the two providers verify that association once.
Every subsequent change needs its own authority. No pairing grants
a user access or enables an application feature.

| Working draft | What to implement |
| --- | --- |
| [OAuth 2.0 Tenant Pairing](draft-mcguinness-tenant-pairing.md) | Agree on the two provider-qualified tenants, keep local references and check the pairing on reuse. |
| [Initial Sign-In](draft-mcguinness-tenant-pairing-signin.md) | Authorize the first SAML or OpenID Connect sign-in route between paired tenants without granting access to existing accounts. |
| [Workload Issuer Trust](draft-mcguinness-tenant-pairing-workload.md) | Approve an issuer registration and verify both the source and recipient tenants at redemption. |

These are experimental, unsubmitted drafts. [Editor's copies](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/)
are built from this repository. The operation type URIs are provisional.
This revision changes the wire protocol. A previous service approval
does not create a pairing. Require explicit pairing, alone or in the
same request as the first operation, before using a profile, and never
downgrade to an older operation type on rejection.

## Why separate the documents?

[FastFed Core §7.2](https://openid.net/specs/fastfed-core-1_0.html#section-7.2)
provides a design precedent. The [OpenID Foundation closed the FastFed working group in 2025](https://openid.net/wg/fastfed/).
The core establishes which tenants belong together. The sign-in profile
uses that relationship to configure one sign-in method. Adding provisioning
later requires its own authorization on the same pair.

The [WIMSE shared-issuer question](https://mailarchive.ietf.org/arch/msg/wimse/BZOqvedlzsc1tWx9kGMT3_TM4nc/)
motivates the second profile. Registering build tenant `B9` for `P42`
cannot authorize the same workload grant for Payroll tenant `P99`.
The workload profile requires signed `aud_tenant` for a shared recipient
issuer, a stricter rule than [WAG §6.3](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02#section-6.3).

## Worked pairing

Either party can initiate setup. The application always runs the OAuth
client. Start from an approved issuer and a client authorized for P42.
Both parties freshly authenticate the administrator and independently
verify the customer relationship. Payroll checks before PAR and the
identity provider before approval. No tenant correspondence is inferred
from a shared host, prior browser session or client document.

The examples show decoded parameters. Send PAR and token requests as
form data and serialize `authorization_details` once as a JSON string.
Assertions, tokens and codes are placeholders. Use fresh credentials.

### 1. Discover the identity provider

~~~ json
{
  "issuer": "https://login.example",
  "authorization_endpoint": "https://login.example/authorize",
  "pushed_authorization_request_endpoint": "https://login.example/par",
  "token_endpoint": "https://login.example/token",
  "jwks_uri": "https://login.example/jwks",
  "token_endpoint_auth_methods_supported": ["private_key_jwt"],
  "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
  "code_challenge_methods_supported": ["S256"],
  "dpop_signing_alg_values_supported": ["ES256"],
  "authorization_response_iss_parameter_supported": true,
  "authorization_details_types_supported": [
    "https://mcguinness.github.io/tenant-pairing/pair",
    "https://mcguinness.github.io/tenant-pairing/pair/saml",
    "https://mcguinness.github.io/tenant-pairing/pair/oidc"
  ],
  "tenant_configuration_endpoint": "https://login.example/tenant-configuration"
}
~~~

### 2. Check the client registration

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
    "https://mcguinness.github.io/tenant-pairing/pair",
    "https://mcguinness.github.io/tenant-pairing/pair/saml",
    "https://mcguinness.github.io/tenant-pairing/pair/oidc"
  ]
}
~~~

The registration permits this request type, and the publisher's record
of the client names Payroll tenant `P42`, so the client has authority
for that `aud_tenant`. The identity provider verifies
that `A17` belongs to the same customer as `P42` before approval.

### 3. Push one request to the PAR endpoint

Payroll generates a DPoP key for this transaction and sends a `DPoP`
header with the request, which binds the code to that key.

~~~ json
{
  "response_type": "code",
  "client_id": "https://payroll.example/clients/P42",
  "redirect_uri": "https://payroll.example/pairing/callback",
  "state": "V6NTWidm5pLCo0NG77hyJA",
  "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  "code_challenge_method": "S256",
  "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  "client_assertion": "EXAMPLE_PAR_ASSERTION",
  "authorization_details": [
    {
      "type": "https://mcguinness.github.io/tenant-pairing/pair",
      "tenant": "A17",
      "aud_tenant": "P42"
    }
  ]
}
~~~

The publisher returns a short-lived reference.

~~~ json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:example1",
  "expires_in": 90
}
~~~

### 4. Redirect and obtain approval

Send these parameters to the authorization endpoint.

~~~ json
{
  "client_id": "https://payroll.example/clients/P42",
  "request_uri": "urn:ietf:params:oauth:request_uri:example1"
}
~~~

The administrator approves the exact pair at the identity provider.
Payroll checks the callback against its original browser transaction.

~~~ json
{
  "code": "EXAMPLE_CODE",
  "state": "V6NTWidm5pLCo0NG77hyJA",
  "iss": "https://login.example"
}
~~~

### 5. Redeem once at the token endpoint

Payroll sends a DPoP proof for the same key with this request.

~~~ json
{
  "grant_type": "authorization_code",
  "client_id": "https://payroll.example/clients/P42",
  "redirect_uri": "https://payroll.example/pairing/callback",
  "code": "EXAMPLE_CODE",
  "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
  "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  "client_assertion": "EXAMPLE_TOKEN_ASSERTION"
}
~~~

Payroll checks the entire grant before using the token.

~~~ json
{
  "access_token": "EXAMPLE_ACCESS_TOKEN",
  "token_type": "DPoP",
  "expires_in": 300,
  "authorization_details": [
    {
      "type": "https://mcguinness.github.io/tenant-pairing/pair",
      "tenant": "A17",
      "aud_tenant": "P42"
    }
  ]
}
~~~

### 6. Confirm the pair

Read the protected result as shown in the core draft. Check the application
origin, issuer, `tenant` and `aud_tenant`. Show the proposal and result
to the initiating administrator. Immediately before installation, repeat
the GET with a fresh DPoP proof and check for the same result. The two
sides can use unrelated local database keys. Neither key is sent.

A new pair can also carry its first operation. Send the `pair` object
followed by one profile object in the same PAR. The administrator
approves both on one page, the token grants both, and the read returns
an array with the pairing result first. The sign-in profile shows a
combined SAML request and result.

## Reuse and isolation tests

1. Pair Payroll P42 with A17 once. With no further approval, attempts
   to configure SSO, provisioning or workload trust must fail.
2. Authorize SAML separately and add SCIM through the providers' existing
   authorized administration channel. Check the same active pair for
   each operation. Reject a substitution of P99 at either side. SCIM is
   an integration test here. No SCIM wire profile is specified.
3. Pair the build provider separately and authorize workload trust.
   With P42 and P99 sharing an AS issuer, reject missing, conflicting
   or mismatched targets even if the same source serves both tenants.
4. Disable either local pairing while an operation is in flight. Verify
   local rejection and the relevant profile's installed-service rules.
   There is no remote disable message or implicit credential revocation.
5. Pair P42 with A17 and authorize SAML in one exchange. Deny it and
   verify that neither party commits anything. Approve it and verify one
   fresh authentication per party, a two-object grant and a two-element
   result in request order. After a lost token response, repeat the same
   combined request.

## Checks

Run `python3 -m unittest discover -s tests -p 'check_*.py' -v` with
Python 3.9 or newer. The offline tests check examples and model the
authorization decisions. They use no live credentials or network calls.
Independent implementations still need to exercise the wire flows.

## Interoperability cases

Run these with fresh credentials. Establish the applicable pairing
before each profile test. Report unsupported deployments separately.

| Scenario | Expected result |
| --- | --- |
| Publisher offers only SAML metadata or workload keys | Stop before PAR. Record which OAuth capabilities are unavailable. |
| Publisher supports the type but the registered client lacks permission | Expect `invalid_authorization_details` at PAR even when the tenants correspond. |
| Application administrator lacks publisher approval rights | Expect `access_denied` at authorization. No code or configuration. Do not forward the browser transaction to another administrator. |
| New customer with no prior relationship | One administrator signs in afresh at both parties and confirms both tenants. Each party confirms the peer tenant through its own verified contact or a trusted directory: Payroll before PAR, the identity provider before approval. Test SAML and OIDC separately. Pairing enables no service. Initial sign-in requires its own approval, alone or combined with the pairing, and never links old accounts automatically. |
| New customer; Payroll's contact has not confirmed `A17` | Payroll stops before PAR. The identity provider receives no request. |
| New customer; the identity provider's contact has not confirmed `P42` | Expect `access_denied` at authorization. No code and nothing committed. |
| Onboarding record at one party, first contact at the other (test both ways) | Both parties authenticate the administrator afresh. Setup completes once the party using first contact has its confirmation. |
| A SAML assertion matches more than one tenant on issuer, audience and receiving location | Refuse sign-in. |
| An OpenID Connect ID Token omits `tenant` or names another tenant at the same issuer | Refuse sign-in. |
| `P42` is already paired with `A17`; a new pairing request associates `P42` with `A66` | First contact applies to the new pair. Both pairs can coexist. Sign-in on either pair still requires separate authorization. Refuse if independently verified evidence assigns `A66` to another customer. |
| `P42` already has a SAML connection with `A17`, configured manually; Payroll requests `oidc` or `saml` for that pair | Payroll stops before PAR. If it cannot tell the connection's peer tenant, it asks the administrator and stops unless they confirm it belongs to another tenant. The identity provider denies at approval with `access_denied` if its records tie the connection to `P42`, or if it cannot tell and its administrator does not confirm otherwise. A request with identical terms does not adopt the manual connection. Moving the connection and keeping accounts are out of scope. |
| `P42` has a sign-in route with `A66` only; Payroll requests `saml` with `A17` | Proceed. A route to another tenant does not block. |
| Lose the token response after the publisher committed a `saml` route | Retry with identical terms. The publisher reuses the route it committed. |
| Payroll rejects the `saml` result of a combined grant after the publisher committed | Payroll installs nothing. The publisher keeps the pairing and the route, which blocks a corrected request until the publisher's administrator removes it. |
| A new sign-in relationship asserts an email that matches an existing Payroll account | Link nothing. The user proves ownership of the account, or an administrator authorized to manage its identity bindings assigns it. |
| Unknown user signs in over a new relationship | Create an account only if application policy separately allows it. Assign no privileges from the relationship alone. |
| Add the build platform with no workforce connection | Only the provider for B9 can confirm the selector. Reject a P42 grant presented for P99. |
| Workload profile requested on a first-contact pair with no independent workload evidence | Reject before committing. A first-contact pairing cannot establish workload trust alone. |
| Combined request with the profile object first, two profile objects or differing tenants | Expect `invalid_authorization_details` at PAR. |
| Combined pairing and workload request relying on first-contact evidence | Reject the whole request. Neither the pairing nor the registration is committed. |
| Publisher requires different administrators for the pairing and the operation | Expect `access_denied` for a combined request. No automatic retry. Separate exchanges succeed. |
| Unknown client, or a client not permitted for `aud_tenant` | Reject failed client authentication with `invalid_client`. Reject an authenticated client not permitted for `aud_tenant` with `invalid_authorization_details` at PAR. |
| Payroll client registered for `P42` only, with no operator-wide designation, requests setup for `P43` | Expect `invalid_authorization_details` at PAR. |
| Discover an OpenID Provider with an issuer path | Try OIDC Discovery only after a 404. Stop on an issuer mismatch or missing capabilities. |
| Test a dedicated workload issuer | Require `issuer_tenancy=dedicated` with no selector. Reject unknown values and shared issuers without a selector. |
| Withdraw authority before code redemption | Return `invalid_grant` and invalidate the code. A server outage during the check or commit returns 5xx. Restart either way. |
| Change a pushed parameter in the browser or swap callback issuers | Reject without sending a code to the wrong endpoint. |
| Deny approval or cancel at Payroll | No local installation at Payroll. Review any configuration already committed at the publisher. |
| Lose the token response | Restart with fresh state and PKCE. After fresh approval the publisher returns the committed configuration. No code replay or duplicate configuration. |
| Lose the configuration response | Repeat GET during the token lifetime. Reject expired or withdrawn grants. |
| DPoP nonce challenge at PAR or the token endpoint | Retry with a new proof for the same key carrying the nonce and a fresh client assertion. The code stays usable. A reused client assertion is rejected as a replay. |
| Present the setup token with the Bearer scheme | 401 with a DPoP challenge and no error code. |
| Confirmation outlasts the token | The re-read fails. Obtain fresh approval. The publisher returns the committed configuration. |
| Publisher withdraws the configuration after the first read | The re-read before installing fails. Install nothing. |
| Rotate a key or change a redirect URI | Accept verified rotation. Require fresh approval for a changed endpoint. |
| Remove workload trust locally | Reject subsequent grants under that registration. Keep sign-in active. |

## Contributing

See the
[guidelines for contributions](https://github.com/mcguinness/draft-mcguinness-tenant-pairing/blob/main/CONTRIBUTING.md).

The contributing file also has tips on how to make contributions, if you
don't already know how to do that.

## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

Command line usage requires that you have the necessary software installed.  See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).

