---
title: "OAuth 2.0 Tenant Pairing"
abbrev: "Tenant Pairing"
category: std
docname: draft-mcguinness-tenant-pairing-latest
submissiontype: IETF
number:
date:
v: 3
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
  RFC6750:
  RFC7523:
  RFC7636:
  RFC8259:
  RFC8414:
  RFC9110:
  RFC9126:
  RFC9207:
  RFC9396:
  RFC9449:
  RFC9700:
  RFC10070:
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

informative:
  RFC6755:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
        org: Amazon
    date: 2020-10-07

--- abstract

This document defines OAuth 2.0 authorization details types for
pairing two tenants and configuring initial sign-in using SAML 2.0
or OpenID Connect. A pairing records that both tenants belong to the
same customer. A client can request pairing alone or combine it with
one operation. Subsequent operations require separate authorization.

--- middle

# Introduction

A payroll application and an identity provider can each serve many
customers. Registering the application as an OAuth client identifies
the application to the identity provider. It does not identify which
customer of the application corresponds to a given customer of the
identity provider.

This specification uses Rich Authorization Requests ({{RFC9396}}) to
establish that correspondence. Each provider records the pairing
locally. An operation that uses a pairing requires authorization for
that operation, even when the same administrator approved the pairing.

For example, a customer can establish a pairing and enable sign-in in
one transaction. The customer can later authorize provisioning on the
same pairing. If different administrators manage pairing and sign-in,
they can use separate transactions.

The federation handshake in Section 7.2 of {{FASTFED}} combines
relationship establishment and service configuration. In this
document, a pairing can exist without any service. A client can
request it alone or with one operation ({{details}}). Profiles can
define additional operations ({{profiles}}).

## Applicability

Support for initial sign-in is optional ({{signin}}). Pairing alone
enables no sign-in method. Migration and account continuity are
outside the scope of this document.

Each party starts from trusted operator information and the exact
authorization server issuer ({{discovery}}). This protocol does not
discover a peer from an email address or domain.

A first setup for a new customer assumes that the publisher has
already authorized the application's client, either for the
customer's application tenant or, by the application operator's
designation, for every tenant the operator assigns ({{client}}). A
publisher can then admit an application once and serve many of its
customers without configuring each tenant pair in advance.

## Conventions and Terminology

{::boilerplate bcp14-tagged}

This document uses the terms defined in {{RFC6749}} and {{RFC9396}}.

Application
: The provider operating the confidential OAuth client.

Publisher
: The provider operating the authorization server and the protected
  resource that returns the approved configuration.

Tenant
: A customer's administrative domain at one provider.

Pairing
: An association between an application tenant and a publisher tenant.
  The application identifies its tenant by its HTTPS origin and a
  tenant identifier. The publisher uses its authorization server
  issuer identifier and a tenant identifier.

# Protocol Overview {#overview}

Acme uses tenant `P42` at `https://payroll.example` and tenant `A17`
at `https://login.example`. Acme wants to enable SAML sign-in. Payroll
requests both permissions in the `authorization_details` parameter.
Its decoded value is shown below.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-pairing",
    "tenant": "A17",
    "aud_tenant": "P42"
  },
  {
    "type": "urn:ietf:params:oauth:tenant-pairing:saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

The first object requests the pairing. The second requests SAML
sign-in as defined in {{saml}}. Payroll authenticates Acme's
administrator and pushes the request to the authorization server. The
authorization server authenticates the administrator, obtains approval
for both objects and returns an authorization code.

Payroll exchanges the code for an access token and uses it to read the
following configuration.

~~~ json
[
  {
    "application": "https://payroll.example",
    "aud_tenant": "P42",
    "issuer": "https://login.example",
    "tenant": "A17"
  },
  {
    "idp_entity_id": "https://login.example/saml/A17",
    "idp_metadata_uri": "https://login.example/md/A17"
  }
]
~~~

Payroll verifies both results before installing either. If Acme
already had an active pairing, Payroll would send only the second
object in the request array and receive only the second result object.
{{example}} shows the HTTP messages.

# Authorization Details {#details}

The following members are REQUIRED in each authorization detail
object. Each value is a nonempty JSON string.

`type`
: The value `urn:ietf:params:oauth:tenant-pairing`
  requests a pairing. Each operation has a distinct value. Clients
  and authorization servers MUST compare the entire string.
  Prefix matching is not permitted.

`tenant`
: The publisher's identifier for its tenant.

`aud_tenant`
: The application's identifier for its tenant.

The pairing object contains only these members. An operation object
also contains any members defined for that operation. {{signin}}
defines the sign-in operations, and a profile defines any other
operation ({{profiles}}). The client MUST use one of the following
forms for `authorization_details`.

| Array contents, in order | Effect of approval |
| --- | --- |
| Pairing | Establish the pairing |
| Pairing, operation | Establish the pairing and authorize the first operation |
| Operation | Authorize the operation on an active pairing |

The client MAY combine a new pairing with one operation. The two
objects MUST contain identical `tenant` and `aud_tenant` values. The
authorization server MUST NOT reject a pushed authorization request
only because it combines a new pairing with an operation it supports.
The other checks and the approval policy still apply ({{par}},
{{approval}}). It MUST reject all other combinations.

Clients and servers MUST reject duplicate member names, unknown
members, missing required members and invalid values in these objects
and their results. Compare strings exactly, including URIs (Section
6.2.1 of {{RFC3986}}). Compare arrays in order and JSON objects
without regard to member order ({{RFC8259}}).

## Initial Sign-In {#signin}

Support for initial sign-in is OPTIONAL. A provider can support SAML
2.0, OpenID Connect, both, or neither. Each method has its own
authorization details type.

The publisher acts as the identity provider. The application requests
either SAML 2.0 or OpenID Connect sign-in on an existing pairing or
as part of a combined request ({{details}}).

The service provider entity identifier, metadata and assertion
consumer service locations, and the OAuth client identifier
({{client}}) MAY each be shared by several application tenants. Each
validated assertion or ID Token still selects exactly one sign-in
route ({{accounts}}). {{saml}} and {{oidc}} define the values that
select a route at sign-in and the effect of sharing them.

For either method, both providers MUST authenticate the administrator
afresh and verify authority to configure sign-in ({{approval}}).
See {{accounts}} for account linking and {{signin-lifecycle}} for
the effect of disabling a pairing.

A sign-in route is a SAML or OpenID Connect configuration for the two
tenants, including manual configurations and routes temporarily
disabled for use. A password login is not a sign-in route.

Each provider MUST reject setup if a route already connects the
tenants. The sole exception is an identical retry ({{lifecycle}}) of
a route committed under this section. Each provider uses its recorded
tenant and entity identifiers to identify the peer. If they are
inconclusive, the route counts as a match unless the local
administrator confirms that it belongs to another tenant. A route
between either tenant and a third tenant does not by itself block
setup.

The application checks before pushing the request. The publisher
checks at authorization (`access_denied`). The publisher checks
again at code redemption and returns `invalid_grant` if it finds a
blocking route. The application checks again before installation.
The identical-retry exception applies at each of these checks. A route
committed only at the publisher still blocks a request with different
terms.

### SAML 2.0 Sign-In {#saml}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:saml` requires two
additional strings, `sp_entity_id` and `sp_metadata_uri`. They
identify the SAML service provider and its HTTPS metadata document.
The configuration endpoint returns `idp_entity_id` and
`idp_metadata_uri` for the identity provider. Both are REQUIRED.

The following example shows the decoded request parameter and the
result for an existing pairing.

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-pairing:saml",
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

Each provider MUST verify the peer's metadata, select exactly the
named entity and role ({{SAML2-METADATA}}) and verify the keys,
identifiers and endpoints for the operator and tenant
({{tenant-substitution}}). The publisher verifies the service
provider metadata as evidence for the operation ({{evidence}}). The
application verifies the identity provider metadata when it validates
the result ({{read}}). An off-origin or non-HTTPS entity
identifier requires an independently trusted federation record or
verified mapping. The reference origins are the application origin
for the service provider and the authorization server issuer's origin
for the identity provider.

The identity provider registers only the exact HTTPS assertion
consumer service locations verified for the requested application
tenant. Shared metadata can list locations for several tenants
(Section 2.4.4 of {{SAML2-METADATA}}). If no location is verified for
that tenant, the evidence is insufficient ({{evidence}}). The
application records the identity provider and signing keys. Both
retain the approved tenants and operators. The
application MUST validate assertions under {{SAML2-CORE}} and identify
exactly one tenant by issuer, service provider audience and receiving
location matching the validated recipient.

The metadata document URL is not among these values. Sharing is
possible only while these values together still select one route. For
example, a publisher tenant with its own issuer that signs in to more
than one application tenant needs a service provider audience or
receiving location specific to each.

### OpenID Connect Sign-In {#oidc}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:oidc` has no
additional members. It enables sign-in for the authenticated client.
The result contains one REQUIRED string, `issuer`.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-pairing:oidc",
    "tenant": "A17",
    "aud_tenant": "P42"
  }
]
~~~

~~~ json
{
  "issuer": "https://login.example"
}
~~~

The client MUST have distinct registered callbacks for setup and
sign-in. Use the authorization code flow with PKCE and client
authentication for sign-in. The returned `issuer` MUST equal the
verified issuer used for setup. Validate discovery and ID Tokens under
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. Every sign-in ID Token MUST
contain the stable `tenant` claim of Section 2.2 of
{{OIDC-ENTERPRISE}} equal to the `tenant` member. Reject missing,
generic or mismatched values. Issuer, client ID and tenant MUST
identify one sign-in route. A distinct redirect URI does not separate
routes, so a publisher tenant that signs in to more than one
application tenant needs a different client ID for each.

For example, the following routes share one issuer and are set up in
the order shown.

| Publisher tenant | Application tenant | Client | Allowed |
| --- | --- | --- | --- |
| A17 | P42 | `payroll` | Yes |
| A66 | P99 | `payroll` | Yes |
| A17 | P99 | `payroll` | No, same issuer, client ID and tenant as row 1 |
| A17 | P99 | `payroll-P99` | Yes |

# Client Registration and Server Metadata

## Client Identification {#client}

The authorization server MUST associate each client identifier with
one verified application origin and one application operator, and
MUST reject a client that can act for more than one operator. It
MUST NOT associate one origin with more than one application
operator. The origin consists of the HTTPS scheme, lowercase host and
non-default port, if any, without a trailing slash. The issuer
identifier includes any path. Both providers MUST control their
tenant identifiers and MUST NOT reassign them.

The authorization server obtains the origin, redirect URIs and keys
from a trusted registration. If it supports Client ID Metadata
Documents ({{I-D.ietf-oauth-client-id-metadata-document}}), it MUST
verify the origin before retrieval and require the exact document URL
as `client_id` and same-origin redirect URIs and `jwks_uri`.

A client identifier can be specific to one application tenant or
shared by several tenants at its origin. For example, an application
can publish a Client ID Metadata Document for each tenant or one for
all of them. The permission rules below apply to each client
identifier, so each tenant-specific client needs its own permission.
A tenant identifier within a client identifier does not by itself
grant permission for that tenant.

The authorization server MUST independently verify which tenants the
application operator permits the client to represent. A client has
that permission for a tenant only if its registration or the
authorization server's client policy names that tenant or records the
operator's designation of the client for every tenant the operator
assigns. The authorization server obtains a designation through a
channel it authenticates independently of the client, such as partner
onboarding. A client document alone cannot establish this permission.
Client registration can restrict the permitted types using
`authorization_details_types` (Section 10 of {{RFC9396}}).

## Authorization Server Metadata {#discovery}

The client MUST select a trusted issuer independently of the browser
and obtain its metadata using {{RFC8414}}. If the issuer is an OpenID
Provider and the request returns HTTP 404, the client MUST try Section
4 of {{OIDC-DISCOVERY}} for the same issuer. No other failure permits
fallback. The client MUST verify the exact issuer and use one metadata
document for the transaction.

This specification defines one authorization server metadata
parameter.

`tenant_configuration_endpoint`
: REQUIRED. The absolute HTTPS URL of the protected resource in
  {{read}}. The URL MUST have the issuer's origin and MUST NOT
  contain user information, a query or a fragment.

The client MUST verify that the metadata includes the authorization,
token and pushed authorization request endpoints and check the
following values.

| Parameter | Required value |
| --- | --- |
| `authorization_details_types_supported` | All requested types |
| `authorization_response_iss_parameter_supported` | `true` |
| `code_challenge_methods_supported` | Includes `S256` |
| `token_endpoint_auth_methods_supported` | Includes `private_key_jwt` |
| `token_endpoint_auth_signing_alg_values_supported` | A supported algorithm |
| `dpop_signing_alg_values_supported` | A supported algorithm |

The client MUST abort if a check fails. It MUST use only endpoints
from this verified metadata for the transaction.

# Authorization Request {#authorization}

The client uses the authorization code grant (Section 4.1 of
{{RFC6749}}) with the security requirements of {{RFC9700}}. Either
party can initiate setup. The publisher initiates by inviting the
administrator to open the application's known setup page. The
application always builds the request and acts as the client. An
invitation carries no authority. One administrator authorized at both
providers completes the transaction in one browser. The two accounts
can differ.

## Tenant Verification {#evidence}

Each provider MUST independently verify that both tenants belong to
the same customer. The application checks before pushing the request.
The publisher checks before approval. Each provider MUST stop if
evidence it verified independently contradicts the association, such
as a record that assigns the peer's tenant to another customer. The
application then sends no request, and the publisher denies it with
`access_denied`. The applicable checks depend on the request.

* For a pairing, each provider MUST verify the association using
  an existing verified federation between the two tenants within its
  original scope, an independent onboarding record or the
  first-contact procedure below.
* For an operation alone, each provider MUST find exactly one active
  pairing for the application origin, `aud_tenant`, issuer and
  `tenant`. The application checks before sending the request.
  The publisher checks at the pushed authorization request endpoint.
  The client binding in {{lifecycle}} applies.
* For any operation, including one requested with a pairing, each
  provider MUST also verify the evidence the operation requires.

At first contact, a provider with no existing record MUST verify the
peer's tenant through a directory, other than the peer, that it trusts
to identify the peer's tenant, or through a previously verified
contact for its own tenant. The contact checks the operator and tenant
directly with the peer outside the initiating browser. A confirmation
is reusable only for the same pair and purpose while local policy
accepts it. It remains first-contact evidence. Neither consent nor
identifiers supplied by the client or the browser suffice.

First contact concerns the requested pair of tenants. A relationship
that either tenant already has with a third tenant does not preclude a
new pairing, since one customer can hold several tenants at a
provider.

## Administrator Authorization {#approval}

Each provider MUST authenticate the administrator, verify authority
for every requested action and obtain approval of the entire request.
A provider that requires separate approvals MUST deny a combined
request: the application does not send it, and the publisher denies
it at authorization with `access_denied`. The approval identifies the
signed-in account, both providers and tenants, each operation and the
endpoints and connections affected. If the administrator lacks
authority for either object, neither object can be approved.

Each provider MUST authenticate the administrator afresh when the
request includes a pairing or a requested operation requires it. One
such authentication covers both objects in a combined request. The
application authenticates after setup starts and the publisher after
accepting the pushed request. An existing session alone is
insufficient. A provider that authenticates the administrator through
single sign-on MUST verify that the identity provider reauthenticated
the administrator after the point given above for that provider, for
example with `max_age` and the returned `auth_time` (Section 3.1.2.1
of {{OIDC-CORE}}).

## Pushed Authorization Request {#par}

After local approval the client MUST send a pushed authorization
request (PAR, {{RFC9126}}) with `response_type=code`, `client_id`, the
registered `redirect_uri`, an unpredictable `state`, a fresh `S256`
Proof Key for Code Exchange (PKCE) challenge ({{RFC7636}}) and
`authorization_details` encoded as one form parameter. The client MUST
NOT request additional scopes or resources.

At both the pushed authorization request and token endpoints, the
client MUST authenticate using `private_key_jwt` ({{RFC7523}},
{{OIDC-CORE}}, {{RFC10070}}). Each request requires a fresh,
short-lived assertion with a unique `jti` and the issuer identifier as
its sole audience. The authorization server MUST reject replays.

The client MUST send a Demonstrating Proof of Possession (DPoP) proof
in the `DPoP` header using a key generated for this transaction. This
binds the code to the key (Section 10.1 of {{RFC9449}}). Before
accepting the request the authorization server MUST authenticate the
client, validate the proof and details, and verify permission for
`aud_tenant` and each type. It MUST check any prerequisites that the
definition of a requested operation sets for this endpoint.

## Authorization Endpoint

The client uses the returned `request_uri` once, before expiry. It
redirects the browser with only `client_id` and `request_uri`. The
authorization server MUST reject requests for these types outside PAR
and attempts to override pushed values. It MUST verify that the
administrator selected the requested `tenant` and complete
{{approval}} before issuing a code. It MUST bind the code to the
approved request and defer all configuration changes until redemption.

The client MUST verify `state` and `iss` ({{RFC9207}}) on success and
error against the initiating transaction. It MUST reject a change of
browser, administrator, tenant or issuer and MUST NOT select the token
endpoint from the response.

# Token Request and Response {#token}

Before redeeming the code the client MUST recheck local authority,
tenant verification and operation requirements. It sends the code,
original redirect URI and PKCE verifier with client authentication and
a DPoP proof for the key used at PAR. The authorization server MUST
reject `authorization_details` in the token request.

The authorization server MUST validate the proof and any nonce before
consuming the code. After validating the grant it MUST recheck the
client, administrator, evidence, metadata and configuration conflicts.
The authorization server MUST commit all approved changes atomically.
If any check or change fails, it MUST issue no token and leave the
configuration unchanged. A code reaching this last check is consumed
even on failure.

The token response follows Section 5.1 of {{RFC6749}} and Section 7 of
{{RFC9396}} with the following requirements.

`access_token`
: REQUIRED. A DPoP-bound token valid only at the configuration
  endpoint for the authenticated client, pairing and approved result.

`token_type`
: REQUIRED. The value is `DPoP`.

`expires_in`
: REQUIRED. An integer from 1 to 300 seconds.

`authorization_details`
: REQUIRED. The complete requested array, unchanged. The authorization
  server MUST NOT omit, reorder or enrich the objects.

The authorization server MUST NOT issue a refresh token. The client
MUST compare `token_type` case-insensitively and reject an incomplete
or inconsistent response before using the access token. The
configuration is returned only by {{read}}.

# Tenant Configuration Endpoint {#read}

The client sends an HTTPS GET request ({{RFC9110}}) to
`tenant_configuration_endpoint` using the DPoP authentication scheme
and a fresh proof containing `ath` (Section 7 of {{RFC9449}}). The
resource server MUST validate the token, audience, expiry, grant and
proof. It MUST select the result solely from the grant and reject
caller-supplied selectors.

A successful response has status 200, media type `application/json`
and `Cache-Control: no-store`. The body is UTF-8 JSON. A single
authorization detail yields one object. Two details yield an array of
two objects in request order ({{overview}}).

The pairing result contains exactly four REQUIRED strings.

`application`
: The application origin established under {{client}}.

`aud_tenant`
: The approved application tenant identifier.

`issuer`
: The authorization server issuer identifier.

`tenant`
: The approved publisher tenant identifier.

For a pairing, the client MUST match all four values to the original
transaction. For an operation, the client MUST validate the result as
specified for that operation. It MUST present the request and verified
result to the initiating administrator. After confirmation,
immediately before installation, the client MUST repeat the GET with a
new proof and verify that the result is unchanged. A failed check
prevents installation.

The application MUST discard canceled transactions. Otherwise it MUST
recheck authority, evidence and conflicts and commit all changes
atomically. A GET has no effect on the publisher's configuration.

# Error Responses {#errors}

The error responses defined in {{RFC6749}}, {{RFC9126}}, {{RFC9396}}
and {{RFC9449}} apply. The following table specifies errors for this
specification.

| Endpoint | Condition | Error |
| --- | --- | --- |
| PAR or token | Invalid client authentication | `invalid_client` |
| PAR or token | Invalid DPoP proof | `invalid_dpop_proof` |
| PAR | Invalid details, combination, pairing, evidence or client permission | `invalid_authorization_details` |
| PAR | S256 absent or scope or resource present | `invalid_request` |
| Authorization | Missing request URI or overridden parameters | `invalid_request` |
| Authorization | Denial, tenant mismatch, insufficient or contradicting evidence, missing authority or a blocking sign-in route | `access_denied` |
| Token | Authorization details supplied | `invalid_request` |
| Token | Failed grant recheck | `invalid_grant` |
| Token | Server failure during recheck or commit | HTTP 5xx |
| Configuration | Caller supplied a selector | HTTP 400 `invalid_request` |
| Configuration | Invalid, expired or withdrawn token or wrong proof key | HTTP 401 `invalid_token` |
| Configuration | Invalid proof | HTTP 401 `invalid_dpop_proof` |

The resource server MUST include a `WWW-Authenticate: DPoP` challenge
in a 401 response. A request presenting the token with the Bearer
scheme lacks supported authentication, so the response MUST omit the
error code (Section 3.1 of {{RFC6750}}). A `use_dpop_nonce` response
permits retry with the supplied nonce, a new proof for the same key
and, where applicable, a fresh client assertion. A nonce challenge
leaves the code usable. At the configuration endpoint it results in
HTTP 401.

# Pairing Management {#lifecycle}

The four values in {{read}} identify a pairing. Each party MUST
maintain at most one active pairing for those values. Each party MUST
bind the pairing to the OAuth client authenticated in the transaction
that established it. The client identifier is scoped to the
authorization server issuer. Subsequent requests under this
specification that use the pairing MUST authenticate as that client. A
request from a different client MUST NOT replace the binding or create
a parallel pairing. Key rotation preserves the binding. Changing the
client identifier requires disabling the old pairing and establishing
a new one. Local record identifiers are never exchanged. Neither a
local reference nor knowledge of the four values authenticates a
caller.

Each party MUST allow local review and removal of its configuration.
Either party MAY disable a pairing locally. It MUST then reject new
and pending operations on that pairing, invalidate local grants and
prevent stale responses from completing work, including pending
pairing attempts. Re-establishment requires explicit local permission
and a new authorization. It never resumes canceled work. Both
providers MUST recheck the local pairing or proposed pairing at
commit, including its client binding.

The publisher commits at code redemption and the application commits
after confirmation. If the token response is lost, the client starts a
new authorization with the same details. It MUST NOT replay the code.
An interrupted GET can be retried with a fresh proof until token
expiry. After expiry the client needs fresh authorization. A denial
MUST NOT trigger an automatic retry. Except for a nonce challenge, a
failed authorization or token request requires a new transaction.

After renewed approval, a party MUST reuse an identical active record.
The terms of a record are the members of the authorization detail
object under which it was committed. A record is identical when it was
committed under this specification or one of its profiles for the same
client and pair, with terms equal to the corresponding object in the
new request under the comparison rules in {{details}}. A party
MUST NOT adopt unrelated configuration or revive a disabled pairing.
The publisher MUST invalidate outstanding reads on withdrawal or a
change to approved terms. Otherwise the result remains stable for the
life of the grant.

## Effect on Sign-In Routes {#signin-lifecycle}

Disabling the pairing blocks further setup locally. Discard pending
changes. Installed sign-in routes, sessions and credentials remain
subject to their own lifecycle. Removing a sign-in route leaves the
pairing in place.

## Defining Additional Operations {#profiles}

A profile for an additional operation defines its type, members, result,
required evidence, administrator permissions and the effect of local
disablement on installed services, sessions and credentials. A pairing
alone grants no service access. Accepting an issuer, key or
configuration for one operation never authorizes another. An
independently authenticated management API can reuse a pairing if it
verifies both providers, both tenants and the caller's authority for
the specific operation.

# Security Considerations

## Tenant Substitution {#tenant-substitution}

A managed service administrator might have privileges for unrelated
customers at both providers. Even a valid login at each provider can
therefore associate the wrong tenants. A client authorized for one
tenant might also request another tenant's data. The client permission
check in {{par}} and the independent evidence in {{evidence}} address
different risks.

A shared hostname or a key in tenant-editable metadata cannot prove
control of an identifier or endpoint. Each provider MUST verify
operator assignments, including independent verification of off-origin
values. A metadata refresh MAY rotate verified keys. It MUST NOT
change identifiers, endpoints, redirect URIs, tenant assignments or
selectors without new authorization.

## Browser and Token Security

An unsolicited launch can exploit an existing session to select
another customer. An invitation MUST NOT select the tenant or redirect
URI or silently replace a session. Where the application already uses
the publisher for administrator login, an invitation can use
third-party initiated login (Section 4 of {{OIDC-CORE}}). It requires
a known login issuer and an exact preconfigured local
`target_link_uri`.

The client MUST bind the browser session, administrator, tenants,
issuer, client, redirect URI, PKCE verifier and approved terms to the
transaction. Both parties MUST protect local actions against request
forgery, framing and replay. Keep secrets and authorization responses
out of logs, referrers and third-party content. A setup access token
MUST NOT be accepted by a service endpoint.

## Server Requests

Both parties MUST use HTTPS with certificate and host verification.
For each back-channel request, including refreshes, verify the actual
destination address after DNS resolution. Exclude private, loopback,
link-local, special-use and infrastructure addresses unless separately
provisioned. Do not follow redirects or send ambient credentials.
Limit time, size, decompression and parsing work. Disable external XML
entities and references.

## Local Disablement

This protocol sends no remote notification. A publisher can retain a
configuration the application never installed. Disabling a pairing at
one provider cannot guarantee revocation at the other. Operators
should coordinate removal directly when this matters.

## Sign-In Routes and Existing Accounts {#accounts}

Key rotation MUST NOT change approved entity identifiers, assertion
consumer service locations or redirect URIs. A SAML certificate
MUST NOT be used to verify OAuth tokens.

The application MUST reject configurations for which one assertion or
ID Token could select multiple routes. Include temporarily disabled
routes in this check.

A new route MUST NOT by itself authorize linking an existing account.
An attacker could otherwise claim an account by asserting the same
email address (Section 5.7 of {{OIDC-CORE}}). Linking requires proof
of ownership, an assignment by an application administrator
authorized to manage that account's identity bindings, or a previously
verified binding of this provider's subject to that account in the
tenant. Account creation and privileges require independent policy.
Setting up a route never changes how an existing account is
identified. Only linking under the rules above adds a binding.

# Privacy Considerations

PAR keeps tenant identifiers out of the authorization request URL.
Providers SHOULD use opaque tenant identifiers, limit retained records
to the approved terms and evidence needed for audit, and discard
transaction secrets after use. Configuration responses do not require
user or workload lists. Sign-in setup requires no user identifiers.
Limit disclosure of tenant identifiers and sign-in endpoints to the
parties administering the connection.

# IANA Considerations

## OAuth URI Registrations

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers them, the
values are provisional.

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-pairing`
* Common Name: OAuth 2.0 Tenant Pairing
* Change Controller: IETF
* Specification Document: {{details}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-pairing:saml`
* Common Name: Tenant Pairing for SAML Sign-In
* Change Controller: IETF
* Specification Document: {{saml}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-pairing:oidc`
* Common Name: Tenant Pairing for OpenID Connect Sign-In
* Change Controller: IETF
* Specification Document: {{oidc}} of this document

## OAuth Authorization Server Metadata Registration

IANA is requested to register the following parameter in the "OAuth
Authorization Server Metadata" registry established by {{RFC8414}}.
Until IANA registers it, the parameter name is provisional.

{: spacing="compact"}
* Metadata Name: `tenant_configuration_endpoint`
* Metadata Description: URL of the tenant configuration endpoint
* Change Controller: IESG
* Specification Document: {{discovery}} and {{read}} of this document

--- back

# Example of Pairing and SAML Sign-In {#example}

This non-normative example shows the exchange in {{overview}}.
The client is registered for Payroll tenant `P42`. The example uses
a client identifier and service provider values specific to `P42`.
Shared values are also allowed, subject to {{client}} and {{signin}}.
Each provider has verified Acme's tenant at the other provider
through its customer onboarding records. Neither has an existing
sign-in route for this pair.

Line breaks and indentation in form bodies, request targets and
the Location header are for display only. Assertions, proofs,
codes and access tokens are abbreviated. Content lengths count
the displayed form values without the added whitespace.

## Pushed Authorization Request

Payroll authenticates Acme's administrator and obtains approval
to pair the tenants and enable SAML. It sends the two objects in
{{overview}} as a single form parameter.

~~~
POST /par HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_PAR_PROOF
Content-Length: 815

response_type=code
  &client_id=https%3A%2F%2Fpayroll.example%2Fclients%2FP42
  &redirect_uri=https%3A%2F%2Fpayroll.example%2Fpairing%2Fcallback
  &state=V6NTWidm5pLCo0NG77hyJA
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_PAR_ASSERTION
  &authorization_details=%5B%7B%22type%22%3A%22urn%3Aietf%3Aparams
  %3Aoauth%3Atenant-pairing%22%2C%22tenant%22%3A%22A17%22%2C%22
  aud_tenant%22%3A%22P42%22%7D%2C%7B%22type%22%3A%22urn%3Aietf%3A
  params%3Aoauth%3Atenant-pairing%3Asaml%22%2C%22tenant%22%3A%22A17
  %22%2C%22aud_tenant%22%3A%22P42%22%2C%22sp_entity_id%22%3A%22https
  %3A%2F%2Fpayroll.example%2Fsp%2FP42%22%2C%22sp_metadata_uri%22%3A
  %22https%3A%2F%2Fpayroll.example%2Fmd%2FP42%22%7D%5D
~~~

The authorization server returns a reference to the request.

~~~
HTTP/1.1 201 Created
Content-Type: application/json
Cache-Control: no-store

{
  "request_uri": "urn:ietf:params:oauth:request_uri:example1",
  "expires_in": 90
}
~~~

## Authorization Request and Response

Payroll redirects the browser to the authorization endpoint.

~~~
GET /authorize
  ?client_id=https%3A%2F%2Fpayroll.example%2Fclients%2FP42
  &request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri
  %3Aexample1 HTTP/1.1
Host: login.example
~~~

The authorization server authenticates the administrator of `A17`.
The administrator approves both actions for Payroll tenant `P42`.

~~~
HTTP/1.1 302 Found
Location: https://payroll.example/pairing/callback
  ?code=EXAMPLE_CODE
  &state=V6NTWidm5pLCo0NG77hyJA
  &iss=https%3A%2F%2Flogin.example
~~~

## Token Request and Response

Payroll verifies the state and issuer and redeems the code with
a new proof for the same DPoP key.

~~~
POST /token HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_TOKEN_PROOF
Content-Length: 353

grant_type=authorization_code
  &client_id=https%3A%2F%2Fpayroll.example%2Fclients%2FP42
  &redirect_uri=https%3A%2F%2Fpayroll.example%2Fpairing%2Fcallback
  &code=EXAMPLE_CODE
  &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_TOKEN_ASSERTION
~~~

The authorization server commits both changes and returns the grant.

~~~
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
Pragma: no-cache

{
  "access_token": "EXAMPLE_ACCESS_TOKEN",
  "token_type": "DPoP",
  "expires_in": 300,
  "authorization_details": [
    {
      "type": "urn:ietf:params:oauth:tenant-pairing",
      "tenant": "A17",
      "aud_tenant": "P42"
    },
    {
      "type": "urn:ietf:params:oauth:tenant-pairing:saml",
      "tenant": "A17",
      "aud_tenant": "P42",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "sp_metadata_uri": "https://payroll.example/md/P42"
    }
  ]
}
~~~

## Configuration Request and Response

Payroll checks both granted objects against its request. It then
retrieves the configuration with a proof covering the access token.

~~~
GET /tenant-configuration HTTP/1.1
Host: login.example
Authorization: DPoP EXAMPLE_ACCESS_TOKEN
DPoP: EXAMPLE_DPOP_PROOF
Accept: application/json
~~~

The resource server returns the pairing, the identity provider's
entity identifier and its metadata URL.

~~~
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

[
  {
    "application": "https://payroll.example",
    "aud_tenant": "P42",
    "issuer": "https://login.example",
    "tenant": "A17"
  },
  {
    "idp_entity_id": "https://login.example/saml/A17",
    "idp_metadata_uri": "https://login.example/md/A17"
  }
]
~~~

Payroll checks the pairing, verifies the identity provider's SAML
metadata and obtains local confirmation. Payroll repeats the GET
with a fresh proof and installs both results if they still match.

## Error Response

If the second object instead sets `aud_tenant` to `P99`, the authorization server
rejects the pushed request before redirecting the administrator.

~~~
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{
  "error": "invalid_authorization_details"
}
~~~

## First Contact

Suppose instead that neither provider holds a record for the other's
tenant.

1. Payroll authenticates the administrator afresh and obtains
   approval. Before pushing the request, it asks the contact it
   verified for `P42` when Acme subscribed whether `A17` at
   `https://login.example` belongs to Acme. The contact checks with
   the identity provider outside the initiating browser and confirms.
2. Payroll pushes the request shown above.
3. The identity provider authenticates the administrator afresh and,
   before approval, confirms through the contact it verified for
   `A17` that Payroll tenant `P42` belongs to Acme.
4. The administrator approves the pairing and SAML sign-in at the
   identity provider.

If Payroll's check fails, it sends no request. If the identity
provider's check fails, it denies the request with `access_denied`
and commits nothing.
