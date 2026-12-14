---
title: "OAuth 2.0 for Tenant Trust Configuration"
abbrev: "Tenant Trust Configuration"
category: info
docname: draft-mcguinness-tenant-pairing-latest
submissiontype: independent
number:
date:
v: 3
workgroup: "TBD Working Group"
keyword:
 - federation
 - SAML
 - OpenID Connect
 - bootstrap
 - OAuth

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC3986:
  RFC6749:
  RFC7523:
  RFC7636:
  RFC8259:
  RFC8414:
  RFC9110:
  RFC9126:
  RFC9207:
  RFC9396:
  RFC9449:
  RFC9493:
  RFC9700:
  RFC10070:
  I-D.carleton-workload-authz-grant:
  I-D.ietf-oauth-identity-assertion-authz-grant:
  I-D.ietf-oauth-client-id-metadata-document:
  OIDC-ENTERPRISE:
    title: "OpenID Connect Enterprise Extensions 1.0 - draft 01"
    target: "https://openid.net/specs/openid-connect-enterprise-extensions-1_0.html"
    author:
      - ins: D. Hardt
      - ins: K. McGuinness
    date: false
  OIDC-CORE:
    title: "OpenID Connect Core 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-core-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: B. de Medeiros
      - ins: C. Mortimore
    date: false
  OIDC-DISCOVERY:
    title: "OpenID Connect Discovery 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-discovery-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: E. Jay
    date: false
  SAML2-CORE:
    title: "Assertions and Protocols for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-METADATA:
    title: "Metadata for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML-MIGRATION:
    title: "SAML Connection Migration to OpenID Connect"
    target: "https://drafts.aaronpk.com/draft-openid-ipsie-saml-connection-migration/draft-openid-ipsie-saml-connection-migration.html"
    author:
      - ins: A. Parecki
    date: 2026-12-11

informative:
  RFC6750:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
        org: Amazon
    date: 2020-10-07
  SAML-SP-MIGRATION:
    title: "OpenID Connect Migration Profile for SAML 2.0 Service Providers"
    target: "https://mcguinness.github.io/connect-saml-profiles/draft-connect-saml-migration-profile.html"
    author:
      - ins: K. McGuinness
    date: false

--- abstract

An application can use OAuth to set up sign-in for a new customer,
upgrade an existing SAML connection to OpenID Connect, or register a
workload issuer. An administrator approves one service for two named
tenants. The application receives a short-lived access token to read
the approved configuration. Each party decides what to enable locally.

--- middle

# Introduction

Acme buys Payroll, configures SAML sign-in and later moves to OpenID
Connect. Acme also wants workloads from its build platform to access
Payroll's API. Each change needs a decision about who can supply
configuration for a particular Payroll tenant.

| Task | Who approves at the provider | What Payroll verifies |
| --- | --- | --- |
| First sign-in | Acme's identity administrator | The provider and customer tenant |
| Upgrade sign-in | Administrator of the existing SAML connection | Continuity of the operators and user accounts |
| Add a workload issuer | Acme's build platform administrator | The issuer and its assignment of workloads to Acme |

Three decisions stay separate:

| Decision | Made by |
| --- | --- |
| Can Payroll's client represent the Payroll tenant? | The provider ({{client}}) |
| Do the two tenants belong to one customer? | Both parties, during setup ({{customer}}) |
| What access does the configured trust confer? | Payroll's local policy ({{services}}) |

The OAuth authorization code grant lets the application retrieve
the approved configuration for one service. The token response
identifies what was approved. A protected GET returns the resulting
configuration and can be retried while the token is valid.
The token conveys no permission to sign in, run a workload, access
Payroll's API or manage the relationship.

## Applicability

The publisher operates an OAuth authorization server and a protected
resource, even for SAML setup. For OpenID Connect and workload trust
this profile requires the setup issuer to be the service issuer. That is
a restriction of this profile, not of the architecture: separating the
two would need a delegation mechanism this document does not define. A
SAML-only provider or a workload issuer that only publishes keys cannot
use this profile.

One administrator needs authority at both parties and completes
the flow in one browser. Each party checks its own account and
permissions independently. The account identifiers can differ.
Separate administrator handoff, remote removal and configuring
ID-JAG issuance are outside this profile. Migration uses the SAML
NameID format defined by ID-JAG.

A first setup for a new customer assumes that the publisher has already
authorized the application's client, either for that application tenant
or, by the application operator's designation, for every tenant the
operator assigns ({{client}}). A publisher can then admit an application
once and serve many of its customers without configuring each tenant
pair in advance.

# Roles and Conventions

{::boilerplate bcp14-tagged}

The **application** (Payroll) is a confidential OAuth web client.
The **publisher** operates the authorization server (AS) and the
protected configuration resource. For sign-in it is the identity
provider. For workload trust it is the workload provider. The
application's own AS that accepts workload grants has a separate
role. It never receives the setup token.

Each party assigns its own stable tenant identifiers. In the examples,
Payroll calls Acme `P42`, its identity provider calls it `A17` and the
build platform calls it `B9`. An identifier has meaning only within its
assigning authority. In authorization details, `tenant` names the
publisher's tenant and `aud_tenant` the application's, following the
claims of the same names in Section 3.1 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}. Both describe the
service being configured. The audience of the setup access token is
always the configuration resource. The relationship this exchange
configures between two tenants is a tenant pairing.

# Before Authorization {#before}

## Identify the Customer {#customer}

Each party MUST independently verify the peer operator, its exact
HTTPS origin and its authority for the requested service. The
application takes the publisher's exact AS issuer from its own policy,
never from a browser parameter alone. The publisher verifies the client
and the application tenants it may represent ({{client}}).

Tenant correspondence, that `tenant` and `aud_tenant` belong to one
customer, is established or verified by the publisher when approving
({{approve}}) and by the application before redeeming the code
({{redeem}}). Of this evidence, PAR validates only migration evidence
({{anchor}}). Section 2.1 of {{RFC9126}} lets a server perform at the
authorization endpoint checks it cannot perform on the pushed request,
as for a first contact. Each party MUST rely on one of the following
kinds of evidence that the table below accepts for the requested
service:

Federation:
: An existing verified federation relationship between the two
  tenants, within its original scope.

Onboarding record:
: A customer onboarding record, or confirmation from a known
  administrator reached through previously verified contact details,
  obtained independently of any setup attempt for this pair.

First contact:
: A new relationship, where the party holds neither of the above for
  these two tenants. The party verifies, outside this exchange, that the
  peer's tenant belongs to the customer: through a contact for its own
  tenant whose details it verified before this request, who is shown the
  peer operator and tenant identifier and checks them with that operator
  without using the initiating browser, or through an enterprise
  directory, other than the peer, that it trusts to identify the peer's
  tenant. The application completes its check before PAR, earlier than
  {{redeem}} otherwise requires, and the publisher before approval.
  Identifiers supplied by the client or the browser never suffice. A
  party can rely on an earlier confirmation in a later transaction only
  for the same two operators, publisher issuer, tenant identifiers and
  service, and only while local policy still accepts it. Such a
  confirmation remains first-contact evidence and never becomes an
  onboarding record.

| Service | Accepted evidence |
| --- | --- |
| SAML or OpenID Connect sign-in | Federation, onboarding record or first contact |
| OpenID Connect continuity of a SAML connection | The existing SAML connection, with {{anchor}} |
| Workload issuer trust | Federation or onboarding record |

First contact concerns the requested pair of tenants. A relationship
that either tenant already has with a third tenant does not preclude
another, since one customer can hold several tenants at a party, for
subsidiaries or regions, for example. A party MUST stop the setup if
evidence it verified independently contradicts the correspondence, such
as a record that assigns the peer's tenant to another customer: the
application sends no PAR, redeems no code and installs nothing, and the
publisher rejects the request ({{errors}}). A configuration that would
overlap another is refused under {{lifecycle}}.

For SAML and OpenID Connect sign-in, the services that accept first
contact (the `saml` type, and the `oidc` type without `connection`),
each party MUST authenticate the administrator afresh whatever evidence
it relies on, so neither needs to know which evidence the other used.
Afresh means after the party's part of this setup began, when the
administrator chose the service at the application or when the publisher
accepted the pushed request, and not from an earlier session. Single
sign-on counts only if the identity provider serving that login
reauthenticates the administrator after that point and the party
verifies it, for example with `max_age` and the returned `auth_time`
(Section 3.1.2.1 of {{OIDC-CORE}}). First-contact evidence is gathered
during setup, which is why migration and workload trust, which attach
existing accounts or workloads, do not accept it.

FastFed {{FASTFED}} likewise has each provider authenticate the
administrator, verify their authority and obtain explicit confirmation
before federating (Sections 7.2.1.1, 7.2.1.5, 7.2.2.1 and 7.2.2.5).

An operator can attest to a tenant's identifiers and endpoints on
its own origin only when it controls their assignment. A shared host,
tenant-editable metadata or a supplied public key is insufficient.
Independently verify off-origin assignments, including other
subdomains. An OAuth login or an administrator's consent alone never
establishes which two customers correspond.

### First Contact Example {#first-contact}

Acme has used Payroll as `P42` with password sign-in and now deploys an
identity provider that knows it as `A17`. Neither party holds a
federation relationship or record for the other's tenant.

1. Acme's administrator, at Payroll, chooses OpenID Connect sign-in with
   `https://login.example` for tenant `P42` and enters `A17`. Payroll
   then authenticates the administrator afresh as an administrator of
   `P42`, who confirms both tenants.
2. Payroll asks the security contact it verified for `P42` when Acme
   subscribed whether `A17` at `https://login.example` is Acme's. The
   contact looks up Acme's tenant with the identity provider, not
   through the setup browser, and confirms. Payroll sends PAR.
3. The identity provider authenticates Payroll's client. The identity
   provider's client policy records that Payroll designated the client
   for every Payroll tenant, so it accepts the request for `P42`. It
   authenticates the administrator afresh as an administrator of `A17`
   and asks the contact it verified for `A17` to confirm Payroll tenant
   `P42`, which the contact checks with Payroll, again not through the
   setup browser. The administrator, shown the signed-in account, both
   tenants and the service, then approves. Had the confirmation not
   arrived in time, the identity provider would deny with
   `access_denied`; a fresh transaction for the same issuer, tenants and
   service could rely on a confirmation the contact gives later.
4. Payroll validates the callback and redeems the code. The identity
   provider commits the OpenID Connect client for `P42` and issues the
   token.
5. Payroll reads `{"issuer": "https://login.example"}`. The
   administrator confirms installation, and Payroll repeats the read
   and installs the connection.
6. Existing Payroll accounts are not linked automatically. Each user
   proves ownership of their account, or an administrator authorized to
   manage its identity bindings assigns it ({{services}}).

## Discover the Publisher {#discovery}

Retrieve AS metadata for the verified issuer using the well-known
suffix `oauth-authorization-server` (Section 3 of {{RFC8414}}).
For an OpenID Provider, if and only if that request returns HTTP
404, try the same issuer's `openid-configuration` document under
Section 4 of {{OIDC-DISCOVERY}}. Never combine documents or fall
back after a validation failure. For example, the paths for
`https://login.example/acme`, in order, are:

~~~
/.well-known/oauth-authorization-server/acme
/acme/.well-known/openid-configuration
~~~

In either document require an exact `issuer` match, the authorization,
token and pushed authorization request endpoints and these values:

* `authorization_details_types_supported` includes the type of the
  requested service ({{services}}).
* `authorization_response_iss_parameter_supported` is true.
* `code_challenge_methods_supported` includes `S256`.
* `dpop_signing_alg_values_supported` includes an algorithm the client
  supports (Section 5.1 of {{RFC9449}}).
* `token_endpoint_auth_methods_supported` includes `private_key_jwt`,
  and `token_endpoint_auth_signing_alg_values_supported` includes an
  algorithm the client supports.
* `tenant_configuration_endpoint` is the absolute HTTPS URL of the
  protected resource in {{read}}, on the issuer's origin, without
  userinfo, query or fragment.

Use only endpoints from this verified metadata. Pin them for the
exchange. The path `/tenant-configuration` below is illustrative. If the
profile is unavailable, stop. A generic OAuth grant cannot substitute
for a pairing approval.

## Identify the Application {#client}

Use a client registered with the publisher or an HTTPS Client ID
Metadata Document ({{I-D.ietf-oauth-client-id-metadata-document}}) when
supported. A document lets the publisher obtain client metadata before
the first service exists. The publisher still establishes tenant
correspondence under {{customer}}.

For a document, the publisher MUST verify the client origin before
retrieval, require the exact URL as `client_id`, and require the
redirect URIs and `jwks_uri` on that origin. For a registered client
obtain the application origin from its trusted registration. Scope local
client identifiers to the issuing AS. In both cases verify the exact
redirect URI and key source against the operator's assignments.

A client has authority for an `aud_tenant` value only if the publisher's
record of the client names that tenant or records that the application
operator designated the client for every tenant the operator assigns.
That record is the client's registration or, for a document, the
publisher's client policy. Neither the document nor verification as one
of the operator's clients confers such authority by itself. The
publisher obtains a designation from the application operator through a
channel it authenticates independently of the client, such as partner
onboarding. Reject a client that can act for more than one application
operator.

Where client registration uses `authorization_details_types` (Section 10
of {{RFC9396}}), include each type the client requests in that array.
The server's advertised support alone does not grant client access.
Check the publisher's policy for the authenticated client separately
from tenant correspondence ({{customer}}).

Authenticate the client at the pushed request and token endpoints using
`private_key_jwt` ({{RFC7523}}, {{OIDC-CORE}}). At both endpoints the
assertion's audience is the publisher's issuer identifier as its sole
value (Sections 4 and 5 of {{RFC10070}}). Use a fresh short-lived
assertion with a unique `jti` for each request. Reject replays. Only
keys trusted for this client may verify the assertion. Never fall back
to unauthenticated access.

# Requesting One Service {#details}

Use `authorization_details` from {{RFC9396}}. The array MUST contain
one object. This lets the parties approve and remove each
service independently. The following members are required:

| Member | Value |
| --- | --- |
| `type` | The type of one service from {{services}} |
| `tenant` | Expected tenant at the publisher |
| `aud_tenant` | Application tenant |

Each service defines its additional members. All identifiers and
URLs are nonempty strings compared exactly (Section 6.2.1 of
{{RFC3986}}). In the details and configuration, reject duplicate
names, missing or unknown members, incorrect types and unsupported
combinations. Object member order is immaterial. OAuth envelopes
and referenced metadata follow their own extension rules.

For example, Payroll wants to accept grants from Acme's build
platform. This is the decoded authorization detail it pushes
({{flow}}).

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/workload",
    "tenant": "B9",
    "aud_tenant": "P42",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

# Authorization Code Flow {#flow}

Apply {{RFC6749}} and {{RFC9700}} with the following restrictions.
The browser carries the authorization request reference and code.
The servers exchange the configuration directly.

~~~
Payroll                 Administrator                 Publisher
   |<-- Confirm account and tenant --|                    |
   |--- PAR with authorization_details ------------------>|
   |<------------------------------------- request_uri --|
   |--- Redirect ------------------>|--- Authorize ------>|
   |                                |  Review both tenants|
   |<-- Callback -------------------|<-- code, state, iss |
   |--- Redeem code with PKCE verifier ------------------>|
   |<---------------- access_token, authorization_details |
   |--- GET configuration with access token ------------->|
   |<----------------------------- approved configuration |
   |<-- Confirm installation -------|                     |
   |--- GET configuration again ------------------------->|
   |<--------------------------------- same configuration |
   |    Install locally             |                     |
~~~

## Start in the Application

An administrator can open Payroll directly or follow a catalog
link to its local setup page. Where Payroll already uses the
initiating issuer for administrator login, a catalog can use
third-party initiated login (Section 4 of {{OIDC-CORE}}). Require
a known login issuer and an exact preconfigured local
`target_link_uri`. Otherwise use ordinary application login, such
as the existing SAML connection. A launch MUST NOT silently replace
a session or supply the trust decision.

The application MUST authenticate the administrator, afresh where
{{customer}} requires it, and obtain their positive confirmation of the
signed-in account, both tenants and the service. A candidate tenant used
to route login requires the same confirmation. Check local authority to
configure that service. Take the publisher from the application's own
policy ({{customer}}). The publisher tenant can come from a record or
from the administrator; the publisher verifies it at approval.

## Push and Redirect

Send a pushed authorization request (PAR, {{RFC9126}}) with
`response_type=code`, `client_id`, the registered `redirect_uri`, fresh
unpredictable `state`, a fresh PKCE challenge with
`code_challenge_method=S256` ({{RFC7636}}), client authentication, a
`DPoP` header for a key generated for this transaction (Section 10.1 of
{{RFC9449}}) and the JSON array from {{details}} encoded as one form
parameter. Do not request additional permissions, scopes or resources.

Bind the transaction to the initiating browser, administrator,
tenant, issuer, client, redirect URI, verifier and exact requested
terms. Protect local actions against cross-site request forgery.

The publisher MUST authenticate the client and, before accepting PAR,
check under {{client}} the client's permission for the type and its
authority for `aud_tenant`. If either check fails, reject the request
before approval without disclosing other tenants' data. Validate service
terms and any migration evidence. Pin the verified metadata and recheck
it before committing. Stop if terms change. Reject invalid details with
`invalid_authorization_details` ({{RFC9396}}). The publisher MUST reject
authorization requests for these types outside PAR and any attempt to
override pushed terms. Require an S256 code challenge.

Redirect to the verified authorization endpoint with only
`client_id` and the returned `request_uri`, once and before expiry.

## Approve and Return {#approve}

The publisher authenticates the administrator in its own console, afresh
where {{customer}} requires it. It MUST match the selected tenant to
`tenant`, verify authority for the service and any named connection, and
establish or verify tenant correspondence under {{customer}}. The
administrator approves the whole request or denies it, having been shown
the signed-in account, the verified application, both tenants, the
service, the relevant endpoints and any existing connection. Do not
substitute another tenant. Use OAuth errors, including `access_denied`
for refusal, and never redirect to an invalid URI.

Bind the code to that decision and the approved configuration. Commit
nothing before the code is redeemed. On success or error the application
MUST verify the transaction, `state` and exact expected `iss`
({{RFC9207}}) before acting on the response. Never select a token
endpoint from the callback. Require the same authenticated administrator
and tenant. If the transaction binding is lost, start again.

## Redeem the Code {#redeem}

Before redeeming the code, the application MUST have established tenant
correspondence ({{customer}}). It knows both tenants and normally does
so before PAR. Send `grant_type=authorization_code`, the code, original
redirect URI, client authentication, PKCE verifier and a DPoP proof for
the same key (Section 5 of {{RFC9449}}) to the token endpoint. Redeem
the code once. The publisher MUST check the DPoP proof, including any
nonce, before the code, so that a `use_dpop_nonce` error (Section 8 of
{{RFC9449}}) leaves the code unused for the retry in {{errors}}. Do not
resubmit or change the authorization details. The publisher MUST reject
`authorization_details` in the token request. Before issuing a token the
publisher MUST recheck authority, dependencies and conflicts and commit
its approved local setup, if any. A failed local commit MUST NOT leave a
partially enabled service.

Issue only a DPoP-bound access token with `token_type` `DPoP` (Section 5
of {{RFC9449}}), restricted to the configuration endpoint and that one
approved configuration. The client MUST reject any other `token_type`,
compared case-insensitively (Section 5.1 of {{RFC6749}}). Require
integer `expires_in` from 1 to 300 seconds. Do not issue a refresh token
or grant other access. The token response MUST include the complete
granted `authorization_details` (Section 7 of {{RFC9396}}). The client
MUST reject a missing or changed grant before using the token. Require
the same one-element array by JSON value, including every member. The
publisher MUST return service result fields only at the protected
resource. These types permit no omission or enrichment (Section 7.1 of
{{RFC9396}}). The publisher MUST bind the token to the approved terms,
client and result. The resource can obtain them from a local grant
record.

## Retrieve and Confirm {#read}

Use HTTPS GET ({{RFC9110}}) and send the token only to the pinned
configuration endpoint, with the `DPoP` authentication scheme and a
DPoP proof that includes `ath` (Section 7 of {{RFC9449}}).
For the example in {{details}}:

~~~
GET /tenant-configuration HTTP/1.1
Host: build.example
Authorization: DPoP EXAMPLE_ACCESS_TOKEN
DPoP: EXAMPLE_DPOP_PROOF
Accept: application/json
~~~

The resource MUST validate the token, its audience, expiry, grant and
DPoP proof (Section 7 of {{RFC9449}}). It supports only the DPoP scheme
and MUST reject the token when presented with the Bearer scheme,
answering as to a request without authentication: a `DPoP` challenge
with no error code (Section 3.1 of {{RFC6750}}, Section 7.1 of
{{RFC9449}}). Select the approved configuration from the grant alone.
Reject caller-supplied selectors. Invalid, expired or withdrawn tokens,
proofs whose key differs from the token's binding and otherwise invalid
proofs get 401 with a `DPoP` challenge carrying the error in {{errors}}.

~~~
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
~~~

~~~ json
{
  "issuer": "https://build.example",
  "issuer_tenancy": "shared",
  "selector": {"claim": "org_id", "value": "84729361"}
}
~~~

Return a UTF-8 JSON object ({{RFC8259}}) holding only the result members
of the granted service ({{services}}). The granted authorization details
in the token response already state the approved request. Require 200,
media type `application/json` with any parameters ignored, and
`Cache-Control: no-store`. The application MUST validate the result
under its service section and present it with the granted request to the
same administrator. Install only after local confirmation and a final
authority and conflict check. Immediately before installing, repeat the
GET with a new DPoP proof (Section 4 of {{RFC9449}}) and require the
same result. If the token has expired, obtain fresh approval; the
publisher then returns the configuration it committed ({{lifecycle}}). A
GET has no activation effect.

## Errors {#errors}

Use these errors. A code that reaches the final recheck is consumed even
if the grant has become invalid or the publisher cannot commit. Issue no
token on failure. Except after `use_dpop_nonce`, the client MUST start a
fresh transaction to try again ({{lifecycle}}). After `use_dpop_nonce`
at PAR or the token endpoint, retry the same request with a new DPoP
proof for the same key carrying the supplied nonce and a fresh client
assertion; the publisher rejects a reused assertion as a replay.

| Step | Condition | Error |
| --- | --- | --- |
| PAR or token | Client authentication fails | `invalid_client` |
| PAR or token | Invalid DPoP proof | `invalid_dpop_proof` |
| PAR or token | DPoP nonce required or stale; retry | `use_dpop_nonce` |
| PAR | Client cannot request this type or represent `aud_tenant`, or invalid terms or evidence | `invalid_authorization_details` |
| PAR | Missing S256 challenge, or any scope or resource | `invalid_request` |
| Authorization | Request without a pushed `request_uri` | `invalid_request` |
| Authorization | Denial, tenant mismatch, missing authority, no accepted evidence of correspondence or contradicting evidence | `access_denied` |
| Token | Invalid code, mismatched redirect URI or verifier, or a recheck invalidates the grant | `invalid_grant` |
| Token | Server failure prevents rechecking or committing the approved setup | HTTP 5xx ({{RFC9110}}) |
| Token | `authorization_details` present | `invalid_request` |
| Resource | Invalid, expired or withdrawn token, or proof key differing from the token's binding | 401 `invalid_token` |
| Resource | Bearer presentation | 401 `DPoP` challenge without an error code |
| Resource | Invalid DPoP proof | 401 `invalid_dpop_proof` |
| Resource | DPoP nonce required or stale; retry | 401 `use_dpop_nonce` |
| Resource | Caller-supplied selector | 400 `invalid_request` |

# Services {#services}

Each service has its own authorization details type, formed by
appending its name below to `https://mcguinness.github.io/tenant-pairing/`. That prefix is a
placeholder until this document has a permanent home.

| Name | Additional request members | Additional result members |
| --- | --- | --- |
| `saml` | `sp_entity_id`, `sp_metadata_uri` | `idp_entity_id`, `idp_metadata_uri` |
| `oidc` | Optional `connection` for migration | `issuer` |
| `workload` | `authorization_server` | `issuer`, `issuer_tenancy`, conditional `selector` |

A new sign-in relationship MUST NOT by itself authorize linking an
identity to an account that already exists at the application. Link such
an account only on independently verified account ownership, an
explicit assignment by an application administrator authorized to
manage identity bindings for that account, an existing trusted
identity mapping or {{anchor}}. Section 5.7 of {{OIDC-CORE}} forbids
using claims such as
`email` as unique identifiers, since they carry no guarantee of
stability or uniqueness. Treat email addresses in SAML assertions the
same way.

Establishing a sign-in relationship does not by itself authorize
creating application accounts or assigning application privileges.
Both require independent application policy, as workload permissions
do ({{wag}}).

## First Sign-In with SAML {#saml}

These examples show decoded authorization details followed by the
corresponding resource response. The setup client is distinct
from the SAML service provider entity.

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

~~~ json
{
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17"
}
~~~

Each party MUST validate the peer's HTTPS metadata, select exactly
the named entity and role ({{SAML2-METADATA}}) and verify its keys,
identifiers and endpoints for that operator and tenant ({{customer}}).
Require an independently trusted federation record or verified
mapping for off-origin or non-HTTPS entity identifiers. The origin is
the verified setup AS issuer's for the identity provider and the
client's for the service provider. Copying another entity's
certificate cannot establish this binding.

The publisher registers the exact HTTPS assertion consumer service
locations for the service provider. Payroll records the identity
provider and its signing keys. Both save the verified operators,
tenants, AS issuer and client binding for future use. At sign-in
validate assertions under {{SAML2-CORE}}. Require a unique tenant
match on issuer, service provider audience and actual receiving
location matching the validated recipient.

## OpenID Connect Sign-In {#oidc}

For first-time setup omit `connection`. For migration include this
object naming the existing SAML connection. All members are
required strings.

| Member | Value |
| --- | --- |
| `type` | `saml2` |
| `sp_entity_id` | Service provider entity ID |
| `idp_entity_id` | Identity provider entity ID |
| `acs_url` | Registered assertion consumer service URL |

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/oidc",
    "tenant": "A17",
    "aud_tenant": "P42",
    "connection": {
      "type": "saml2",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "idp_entity_id": "https://login.example/saml/A17",
      "acs_url": "https://payroll.example/acs/P42"
    }
  }
]
~~~

~~~ json
{
  "issuer": "https://login.example"
}
~~~

The publisher enables sign-in for the authenticated client and approved
tenant. The client MUST have distinct registered callbacks for setup and
sign-in. Use the authorization code flow with PKCE and client
authentication for sign-in. The returned `issuer` MUST equal the
verified setup AS issuer. Validate discovery and ID Tokens under
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. Every sign-in ID Token MUST
contain the stable `tenant` claim of Section 2.2 of {{OIDC-ENTERPRISE}}
equal to the `tenant` member. Reject missing, generic or mismatched
values. Issuer, client ID and tenant MUST identify one connection.

### Continuity of a SAML Connection {#anchor}

This section moves trust in an existing SAML connection, and the
accounts linked through it, to the OpenID Connect client. Migration
profiles such as {{SAML-SP-MIGRATION}} bind a client to a service
provider entity and an issuer to an identity provider entity, but
assume the administrative authorization for both. The approved
request supplies it. The new connection is no stronger than the
SAML connection at the moment of migration. Neither party changes
the SAML connection in this exchange. Cutover and rollback are local
decisions.

Each party MUST resolve its own tenant, both entity IDs and the
registered assertion consumer service URL to one active SAML record, and
match the peer tenant where that record holds one. Each party MUST also
confirm that no other tenant of its own holds an active record with the
same entity IDs and `acs_url`, whatever its own record holds. A peer
tenant recorded in a SAML record does not lift this check; only evidence
outside the SAML records, such as a customer onboarding record under
{{customer}}, can stand in for it. Verify that the original operators
still control the application and publisher. Migration requires a
connection whose accounts resolve by a stable NameID; moving trust
without account continuity is out of scope. Each party MUST refuse a
connection that, on its side, uses transient NameIDs or resolves
accounts by an attribute, which the SAML NameID format does not carry
(Section 3.2.2 of {{I-D.ietf-oauth-identity-assertion-authz-grant}}).
The publisher MUST require the application origin, all client redirect
URIs and any client key URL to share the origin of `acs_url`. On
approval it binds the client to both entity IDs, as `saml_sp_entity_id`
and `saml_idp_entity_id` do in {{SAML-SP-MIGRATION}}.

The application MUST bind the setup AS issuer to `idp_entity_id` before
PAR. Accept the exact AS issuer, and use the tenant, recorded for that
connection at establishment ({{saml}}). Otherwise require the entity's
SAML metadata to carry one `mig:OpenIDProvider` element (Section 3.2 of
{{SAML-MIGRATION}}) whose `issuer` is exactly the setup AS issuer. That
document treats the element as a hint; here it binds only in metadata
admitted as follows. Use that metadata only if it came from the exact
HTTPS URL trusted at establishment, or is signed by a metadata or
federation key trusted for that entity at establishment, or is signed
with an identity provider signing certificate stored in that SAML
record. The last option requires the identity provider to sign its
metadata with that key. Signed metadata can come from any location, such
as `saml_metadata_uri` in {{SAML-SP-MIGRATION}}. Apply the original
signature policy and reject metadata whose `validUntil` has passed. A
signature that admits the metadata MUST cover the `md:EntityDescriptor`
that carries the element, and such metadata MUST carry a `validUntil`,
which the application checks again before installing. Select exactly the
named entity and identity provider role. For example:

~~~ xml
<md:EntityDescriptor
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    entityID="https://login.example/saml/A17">
  <md:Extensions>
    <mig:OpenIDProvider
        xmlns:mig="urn:ietf:params:xml:ns:saml-connection-migration"
        issuer="https://login.example"/>
  </md:Extensions>
  <!-- md:IDPSSODescriptor with keys and endpoints -->
</md:EntityDescriptor>
~~~

These checks are what let the SAML connection establish which customers
correspond: each party's records hold the connection in exactly one
tenant, and each party relies on the other's check through the request
and the approval. A shared entity ID or endpoint passes only where the
remaining identifiers keep the record unique. The connection then
supplies the bindings that {{customer}} requires. At the publisher, that
is the named connection in `tenant`, whose `acs_url` shares
the client's origin, together with the authenticated application's
statement that the connection belongs to `aud_tenant`. At the application,
it is the connection together with the issuer binding above. Where its
record holds no publisher tenant, the application can take
`tenant` from the administrator; the publisher's resolution of
the named connection in that tenant confirms it.

Reject conflicting records and later administrative substitutions.
The new issuer's own metadata or a catalog hint cannot supply the
binding. On failure stop. Never fall back to linking accounts
through a new sign-in registration.

The approval authorizes the provider to release to this client, as
`sub_id` (Section 4.1 of {{RFC9493}}), the NameID it would assert for
the user over that connection, in the SAML NameID format (Section 3.2.1
of {{I-D.ietf-oauth-identity-assertion-authz-grant}}). Derive its
members as Section 3.2.2 of that document requires, with the named
service provider as the target. While it still has accounts to link, the
application requests `sub_id` in the ID Token with the `claims`
parameter (Section 5.5 of {{OIDC-CORE}}), for example
`{"id_token":{"sub_id":{"essential":true}}}`. The provider MUST support
that parameter and include `sub_id` when so requested, for as long as
the client stays bound to the connection's entity IDs. Once the SAML
connection is gone, derive it from a configured mapping (Section 3.2.2
of {{I-D.ietf-oauth-identity-assertion-authz-grant}}). The application
resolves each sign-in in this order:

1. The account in this tenant already linked to the ID Token's
   `iss` and `sub`.
2. Otherwise, if `sub_id.format` is `saml-nameid`, `sub_id.issuer`
   equals `idp_entity_id` and any `sub_id.sp_name_qualifier` equals
   `sp_entity_id`, the account on this connection that the
   connection's own subject-resolution rules select for that NameID,
   comparing every member those rules use (Section 3.2.2 of
   {{I-D.ietf-oauth-identity-assertion-authz-grant}}).
   Record `iss` and `sub` on that account.
3. Otherwise its policy for unknown users.

If a requested `sub_id` is absent or fails the format, issuer or
`sp_name_qualifier` test of step 2, refuse the sign-in rather than apply
step 3, so that an existing user never gets a second account. A `sub_id`
that passes those tests but selects no account goes to step 3. If step 2
selects more than one account, or an account already linked to another
subject from this issuer, refuse the sign-in and link nothing; such a
conflict requires account recovery. Check and link atomically, so that
concurrent sign-ins never link one account to two subjects from this
issuer. Never match by `sub` alone or by a `sub_id` with another issuer.
Use step 2 only on a connection installed under this section. A link
inherits the properties of the NameID, such as reassignment of an email
address. Removing the SAML connection leaves recorded links in place.
Test resolution before enabling sign-in.

## Workload Issuer Trust {#wag}

In {{details}}, `authorization_server` is Payroll's exact HTTPS
AS issuer for workload grants. It is distinct from the publisher's
setup token audience. The publisher MUST verify that server for
the application and tenant. For a different origin, require an
existing trusted mapping or independent confirmation of the three
values with a known customer contact.

Only the workload provider can approve this service. Its returned
`issuer` MUST equal the verified setup AS issuer. The publisher derives
the workload assignment from its own authenticated record for `tenant`.
Set `issuer_tenancy` to `dedicated` when the issuer signs only for that
tenant's workloads and to `shared` otherwise. For `shared` include
`selector` with `claim` naming a top-level claim and `value` its exact
string value. Use a claim whose values the provider assigns and never
reassigns, such as an immutable organization identifier. A mutable
organization name is unsuitable unless the provider guarantees it is
never reassigned. Section 6.3 of {{I-D.carleton-workload-authz-grant}}
recommends a dedicated issuer and, where one is not possible, the
`tenant` claim (Section 3.1 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}). For `dedicated`,
omit `selector`. The application MUST reject missing or unknown
`issuer_tenancy`
values, a `shared` result without `selector` or a `dedicated` result
with one. A provider MUST NOT start signing for a second tenant under an
issuer still trusted as `dedicated`. Use a distinct issuer unless every
relying AS has confirmed removal of the dedicated registration. A
provider MUST NOT assign a selector value it has confirmed for one
tenant to another tenant under the same issuer and claim.

For example, in {{read}} the build platform confirms that its workloads
with `org_id` equal to `84729361` belong to Payroll tenant `P42`. A
directory suggestion cannot reserve this mapping. The workload
provider's tenant identifier and selector value need not coincide. The
build platform already holds a trusted mapping of Payroll's AS
`https://as.payroll.example`.

Payroll's AS records the issuer, verified `jwks_uri` from its AS
metadata, and any selector for this tenant. Apply Section 6 of
{{I-D.carleton-workload-authz-grant}}. Verify grants with that issuer's
keys and require exactly one matching registration. If present, the
grant's `aud_tenant` claim MUST equal the application tenant. Separate
local policy grants permissions. Registering the issuer creates no
workload client or credential.

# Failure and Local Lifecycle {#lifecycle}

| Event | Action |
| --- | --- |
| Lost PAR response or expired request URI | Start a fresh transaction |
| Denial or callback mismatch | Stop without installing at the application |
| Token endpoint 5xx or lost token response | Start again. Never redeem a code twice. If setup committed, reuse it after fresh approval of identical terms |
| Interrupted configuration GET | Retry the same GET with the same valid token and a fresh DPoP proof |
| Token expired before installation, or abandoned transaction | Obtain fresh approval. The publisher returns the committed configuration |
| Local suspension or removal | Stop using the affected service locally |

A live grant returns the same approved configuration on every read.
The publisher MUST invalidate outstanding reads on withdrawal or
a change to approved terms. Expiry limits retrieval. It never
withdraws installed trust. A publisher can commit even if the
application never receives the token. Each party MUST expose its
configuration for local review and removal. Coordinate withdrawal
independently. There is no synchronized activation or remote delete.

Make local installation atomic with conflict checks and cancellation.
Recheck authorizations and anchors at commit. A repeated setup for the
same active service, parties, tenants, client and terms reuses one local
record. The repeat still needs evidence under {{customer}}, which need
not be the evidence of the first approval. The publisher MUST NOT refuse
it as an overlap and, after fresh approval, returns that record's
configuration. Never adopt manual configuration or revive a disabled
service. Never create a configuration that overlaps another, including a
suspended one: two configurations overlap if one incoming sign-in
assertion, ID Token or workload grant could match both. Check uniqueness
again at use.

Refresh only keys under the same authority and pinned metadata and
key URLs. Reject changes to identifiers, endpoints, redirect URIs,
tenant assignments or selectors without new approval. Distinguishable
services can coexist during cutover. Conflicting terms require
withdrawal first and can entail downtime.

# Security Considerations

A shared client may represent many customers. Verify the client's
authority for `aud_tenant` ({{client}}) on every request. Never let a
browser parameter, a self-asserted tenant or an OAuth issuer alone
choose a local account. Confusing the workload recipient with the
configuration resource can disclose the setup token to another operator.

Because the publisher settles tenant correspondence at authorization,
any client it permits can bring an administrator to an approval page.
The publisher's client policy ({{client}}) is that gate; trust lists of
applications are one approach (Section 8.3 of {{FASTFED}}). The
application binds the transaction to the initiating browser and
administrator, and the publisher commits only when the client redeems
the code. An approval given in another browser returns a code the
application rejects there, so nothing is committed unless the approver
passes that response back to the initiator; the correspondence check has
to stop that case. That binding does not show that the two tenants
belong to one customer. A publisher session already signed in to another
customer's tenant, together with a candidate tenant from a crafted link,
would pair unrelated tenants if the publisher relied on that session.
Sign-in therefore requires fresh authentication ({{customer}}): the
administrator signs in to a tenant they administer, so a leftover
session no longer passes the tenant match at approval. At the
application it likewise keeps a leftover session in another customer's
tenant from starting setup. An administrator of several tenants, such
as a managed service provider, still passes the match for a wrong
`tenant`, whether from a crafted link or a mistake at the application.
Federation and onboarding evidence name the peer's tenant apart from
any setup; first-contact evidence does not. Hence the independent check
in {{customer}}, the
exclusion of first contact from migration and workload trust, which
attach existing accounts or workloads, and the rule in {{services}} that
a new sign-in relationship links no existing account by itself. A
first-contact check that reaches the same person who confirmed in the
browser adds a channel, which defeats a hijacked or pre-signed-in
session only if the check avoids the initiating browser, but not
knowledge: it helps only if that person checks the peer's tenant with
its operator. Where application policy allows new accounts
({{services}}), a wrongly paired identity provider's users can still
sign in as new users; only the correspondence check prevents that.

Use HTTPS with certificate and host verification throughout. Before
server requests, verify the destination and actual connection
address against local policy, including after DNS changes. Exclude
private, loopback, link-local, special-use and infrastructure
destinations unless independently provisioned. Never follow
redirects on back-channel requests. Send no ambient credentials.
Bound response sizes, time, decompression and parsing work. Disable
XML external entities and references. Apply these checks on refresh.

Keep client credentials, codes, verifiers, state and setup tokens
out of logs and third-party content. Prevent framing and referrer
leakage on approval and callback pages. Reject stale or replayed
transactions. A setup token MUST NOT be accepted at a sign-in,
workload or management endpoint. Never use a SAML certificate to
verify an OAuth token on the strength of this exchange. When an
identity provider signing certificate verifies metadata under
{{anchor}}, require the signature to cover the root
`md:EntityDescriptor` and reject any other signed element, so that a
signed assertion or a wrapped fragment cannot pass as metadata.

Signed metadata is weaker evidence than a statement signed for one
migration. It binds the identity provider entity to the issuer but
names no service provider, client or approval, and anyone holding it
can replay it until it expires. {{anchor}} takes those properties
from elsewhere: the client binding from client authentication and the
`acs_url` origin rule, tenant correspondence from the SAML records,
and authorization from the publisher's approval. Each of those checks
is therefore required. An issuer that the identity provider later
abandons stays bound until the metadata expires, so keep the validity
period of metadata carrying the element short.

The setup token is sender-constrained with DPoP ({{RFC9449}}), as
Section 2.2.1 of {{RFC9700}} recommends. It lasts at most 300 seconds,
travels only over a back channel to one pinned resource and grants no
other access. Attaching the transaction's DPoP key to PAR also binds
the code to that key (Section 10.1 of {{RFC9449}}).

# Privacy Considerations

PAR keeps tenant identifiers and service terms out of authorization
URLs. Use opaque tenant identifiers. Limit records to approved
terms, evidence and the authorizing accounts needed for audit.
Discard transaction secrets and tokens when no longer needed.
Do not include user or workload lists in configuration.

# IANA Considerations

This document requests one entry in the OAuth Authorization
Server Metadata registry ({{RFC8414}}).

* Metadata Name: `tenant_configuration_endpoint`
* Metadata Description: URL of the protected tenant configuration resource
* Change Controller: Karl McGuinness
* Specification Document: {{discovery}} and {{read}}

--- back

# Open Questions {#open-questions}

* Choose a permanent collision-resistant prefix for the three types
  (Section 2.1 of {{RFC9396}}).
* Which deployments require a separate setup issuer or different
  administrators? Collect implementation experience before defining
  extensions for these cases.
* Agree with the authors of {{SAML-MIGRATION}} that
  `mig:OpenIDProvider` in authenticated metadata is binding evidence.
  {{SAML-SP-MIGRATION}} points `AdditionalMetadataLocation` at JSON
  OAuth metadata, which Section 2.3.2.3 of {{SAML2-METADATA}}
  defines for XML-based metadata; align it with this element.
* How does an application find signed metadata before PAR for an
  identity provider that uses a different entity ID for each service
  provider?
* Review the dependency on the workload grant draft before
  publication.

# Acknowledgments
{:numbered="false"}

This document builds on Aaron Parecki's work on SAML connection
migration and the OpenID Foundation's FastFed work.
