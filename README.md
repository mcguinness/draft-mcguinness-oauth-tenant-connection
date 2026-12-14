<!-- regenerate: off (set to off if you edit this file) -->

# OAuth 2.0 for Tenant Trust Configuration

This is the working area for the individual Internet-Draft, "OAuth 2.0 for Tenant Trust Configuration". It keeps the name draft-mcguinness-tenant-pairing.

The draft is unsubmitted. Its intended working group and status are provisional.

* [Editor's Copy](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-mcguinness-tenant-pairing)
* [Compare Editor's Copy to Individual Draft](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.diff)

## What the draft does

Payroll needs to know which customer a new trust relationship belongs
to and who can approve it. This experimental
[OAuth profile](draft-mcguinness-tenant-pairing.md) uses one
authorization code flow for three common changes.

| Change | Publisher | Decision |
| --- | --- | --- |
| Set up sign-in | Identity provider | Enable SAML or OpenID Connect for these two tenants |
| Upgrade SAML to OpenID Connect | Existing identity provider | Link this client to the original SAML connection |
| Add a workload issuer | Workload provider | Confirm the issuer and its tenant selector for Payroll's AS |

The application requests one service using pushed authorization
requests (PAR) and rich authorization requests (RAR). After approval
it redeems a code with PKCE. The access token lets it read one approved
configuration. The administrator confirms installation locally.

This revision replaces the two-link exchange. Both sides need OAuth
infrastructure, including for initial SAML setup. The publisher must
operate an authorization server and a protected resource. For OIDC and
workload trust, its setup issuer must be the service issuer. A client
can register beforehand or use a Client ID Metadata Document where
supported. Either way, a first setup for a new customer needs the
publisher to have authorized the client beforehand, for that application
tenant or for all of the operator's tenants. The application verifies
tenant correspondence before redeeming the authorization code,
completing first-contact verification before PAR. The publisher verifies
correspondence before approving the request. For sign-in one
administrator signs in afresh at both parties, and each side still needs
its own evidence that the other tenant belongs to the same customer.

A catalog can link to setup or use third-party initiated login with an
existing OIDC provider. The draft assumes one administrator can complete
both approvals. Manual link handoff, ID-JAG setup, issuer introductions
and remote removal are outside this version.

## Worked flow for workload trust

Acme's administrator confirms Payroll account `P42`. The build
platform's record for `B9` already links Payroll's client, `P42` and
the receiving AS `https://as.payroll.example`. Payroll verifies the
platform's issuer and Acme's build account `B9` independently.

These JSON examples show selected metadata and decoded parameter
values. Send PAR and token requests as form data and serialize
`authorization_details` once as a JSON string in the PAR form.
The assertions, tokens and codes are placeholders. Generate fresh
values in a real deployment.

### 1. Discover the build platform

~~~ json
{
  "issuer": "https://build.example",
  "authorization_endpoint": "https://build.example/authorize",
  "pushed_authorization_request_endpoint": "https://build.example/par",
  "token_endpoint": "https://build.example/token",
  "jwks_uri": "https://build.example/jwks",
  "token_endpoint_auth_methods_supported": ["private_key_jwt"],
  "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
  "code_challenge_methods_supported": ["S256"],
  "dpop_signing_alg_values_supported": ["ES256"],
  "authorization_response_iss_parameter_supported": true,
  "authorization_details_types_supported": ["https://mcguinness.github.io/tenant-pairing/workload"],
  "tenant_configuration_endpoint": "https://build.example/tenant-configuration"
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
  "redirect_uris": ["https://payroll.example/pairing/callback"],
  "token_endpoint_auth_method": "private_key_jwt",
  "token_endpoint_auth_signing_alg": "ES256",
  "authorization_details_types": ["https://mcguinness.github.io/tenant-pairing/workload"]
}
~~~

The registration permits this request type, and the publisher's record
of the client names Payroll tenant `P42`, so the client has authority
for that `aud_tenant`. The build platform checks its record for B9
against `P42` when its administrator approves.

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
      "type": "https://mcguinness.github.io/tenant-pairing/workload",
      "tenant": "B9",
      "aud_tenant": "P42",
      "authorization_server": "https://as.payroll.example"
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

The administrator approves the exact assignment at the build platform.
Payroll checks the callback against its original browser transaction.

~~~ json
{
  "code": "EXAMPLE_CODE",
  "state": "V6NTWidm5pLCo0NG77hyJA",
  "iss": "https://build.example"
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
      "type": "https://mcguinness.github.io/tenant-pairing/workload",
      "tenant": "B9",
      "aud_tenant": "P42",
      "authorization_server": "https://as.payroll.example"
    }
  ]
}
~~~

### 6. Retrieve the approved configuration

Send the token to `https://build.example/tenant-configuration`. Section
5.5 of the draft shows the HTTP request and result. The build platform
reports a shared issuer and derives `org_id=84729361` from its own
records. Payroll verifies the result and asks for confirmation before
installing the registration at `https://as.payroll.example`. Payroll
never forwards the setup token to that AS. Permissions remain a separate
policy decision.

### 7. Re-read and install

After the administrator confirms, Payroll repeats the GET with a new
DPoP proof and requires the same result. If the token has expired, it
obtains fresh approval. It then installs the registration.

## Checking the examples

Run `python3 tests/check_examples.py -v` with Python 3.9 or newer.
The offline checks compare this example with the draft, recompute the
PKCE challenge and check the service examples. They do not implement
an OAuth server or verify live credentials.

## Interoperability cases

Use independent implementations and fresh credentials. Start with
the WAG example, then reuse the flow for the two sign-in cases.
For each, record whether the publisher can serve the profile at the
required issuer, which client permissions were needed and whether
one administrator can complete both approvals under existing policy.
Report unsupported deployments separately from failed exchanges.

| Scenario | Expected result |
| --- | --- |
| Publisher offers only SAML metadata or workload keys | Stop before PAR. Record which OAuth capabilities are unavailable. |
| Publisher supports the type but the registered client lacks permission | Expect `invalid_authorization_details` at PAR even when the tenants correspond. |
| Application administrator lacks publisher approval rights | Expect `access_denied` at authorization. No code or configuration. Do not forward the browser transaction to another administrator. |
| New customer with no prior relationship | One administrator signs in afresh at both parties and confirms both tenants. Each party confirms the peer tenant through its own verified contact or a trusted directory: Payroll before PAR, the identity provider before approval. Test SAML and OIDC separately. Neither links old accounts. |
| New customer; Payroll's contact has not confirmed `A17` | Payroll stops before PAR. The identity provider receives no request. |
| New customer; the identity provider's contact has not confirmed `P42` | Expect `access_denied` at authorization. No code and nothing committed. |
| Onboarding record at one party, first contact at the other (test both ways) | Both parties authenticate the administrator afresh. Setup completes once the party using first contact has its confirmation. |
| Migrating the SAML example | Resolve the existing connection on both sides. Bind the issuer through the identity provider's trusted or signed SAML metadata. Request `sub_id` and test account resolution before enabling sign-in. |
| Supply only the new issuer's metadata, unsigned metadata from a new URL or a changed saved metadata URL | Refuse migration. The old route keeps working. |
| Several tenants at one party hold the same entity IDs and ACS URL | That party refuses unless other evidence ties the tenants. |
| Only the identity provider records `P42`; its entity ID is shared and the ACS URL is specific to `P42` | Proceed only if no other identity provider tenant holds those identifiers. |
| Only Payroll records `A17`; its entity ID and ACS URL are shared | Proceed only if no other Payroll tenant holds those identifiers. |
| `P42` is already paired with `A17`; a new OIDC sign-in request pairs `P42` with `A66` | First contact applies to the new pair. Both connections can coexist, even under one issuer, because each ID Token's `tenant` claim matches only one. Refuse if independently verified evidence assigns `A66` to another customer. |
| Each side records a different peer tenant | Refuse migration. |
| Connection uses transient NameIDs or resolves accounts by an attribute | Refuse migration. |
| `sub_id.sp_name_qualifier` differs from `sp_entity_id` | Refuse the sign-in. Link nothing. |
| `name_qualifier` differs where the connection resolves by it | No account matches. Apply the policy for unknown users. |
| NameID already linked to a different OpenID Connect subject | Refuse the sign-in and link nothing. |
| Remove SAML after accounts are linked | Accounts keep resolving by `iss` and `sub`. |
| Expired signed metadata, metadata signed by an unrelated key, or a signature over another element | Refuse migration. |
| Signed metadata expires between PAR and installation | Do not install. Start again. |
| A new sign-in relationship asserts an email that matches an existing Payroll account | Link nothing. The user proves ownership of the account, or an administrator authorized to manage its identity bindings assigns it. |
| Unknown user signs in over a new relationship | Create an account only if application policy separately allows it. Assign no privileges from the relationship alone. |
| Two first sign-ins race for one unlinked account | At most one subject is linked. The other sign-in is refused. |
| Remove SAML before every account is linked | The provider keeps returning `sub_id` from a configured mapping. Remaining accounts still link. |
| Requested `sub_id` is missing | Refuse the sign-in. Create no account. |
| Add the build platform with no workforce connection | Only the provider for B9 can confirm the selector. Reject a conflicting P99 assignment. |
| Workload request with no federation or onboarding record for B9 and P42 | PAR succeeds. Expect `access_denied` at authorization. First contact does not apply to workload trust. |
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

