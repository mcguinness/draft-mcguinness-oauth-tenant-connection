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

Registering an application as an OAuth 2.0 client does not establish
which tenants at two providers belong to the same customer or who may
authorize a service between them.

This document defines an OAuth 2.0 protocol for establishing
service-specific trust relationships between tenants. Each provider
independently verifies tenant correspondence and authorizes the
requested service. The protocol uses Rich Authorization Requests and a
protected configuration resource.

This document defines authorization details types for initial sign-in
using SAML 2.0 and OpenID Connect. Additional specifications can
define other services.

--- middle

# Introduction

A payroll application and an identity provider can each serve many
customers. Registering the application as an OAuth client identifies
the application to the identity provider. It does not identify which
customer of the application corresponds to a given customer of the
identity provider.

Tenant pairing establishes a service-specific trust relationship
between two tenants. Each service has its own authorization and
lifecycle. For example, to enable SAML sign-in, each provider verifies
the tenant correspondence and obtains approval for the sign-in route
({{signin}}).

This document assumes providers that already know each other's
operators, such as an identity provider and an application in its
catalog ({{applicability}}). It does not establish trust between
providers that have no prior relationship.

The federation handshake in Section 7.2 of {{FASTFED}} combines
relationship establishment and service configuration. This document
uses Rich Authorization Requests ({{RFC9396}}) to authorize one
service at a time. A provider can reuse independent evidence of tenant
correspondence within its original scope ({{evidence}}).

## Applicability {#applicability}

This document defines two optional sign-in methods ({{signin}}).
Profiles can define additional services ({{profiles}}). Migration and
account continuity are outside the scope of this document.

Setup starts with trusted operator information ({{discovery}}).
This protocol does not discover a peer from an email address or
domain.

A first setup for a new customer assumes that the publisher has
already granted the application's client permission, either for the
customer's application tenant or, by the application operator's
designation, for every tenant the operator assigns ({{client}}). A
publisher can then admit an application once and serve many of its
customers without configuring each tenant pair in advance.

The publisher needs an authorization server that publishes metadata
({{discovery}}) and supports pushed authorization requests, Rich
Authorization Requests, PKCE, `private_key_jwt` client authentication
and DPoP ({{authorization}}, {{token}}). It also needs the protected
resource in {{read}}. The application acts as an OAuth client. This
document defines no other endpoint at the application.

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

Tenant correspondence
: The fact that the application tenant and the publisher tenant
  belong to the same customer. The application identifies its tenant
  by its HTTPS origin and a tenant identifier. The publisher uses its
  authorization server issuer identifier and a tenant identifier.

# Protocol Overview {#overview}

Acme uses tenant `P42` at `https://payroll.example` and tenant `A17`
at `https://login.example`. Payroll verifies the correspondence using
Acme's onboarding record and obtains approval for SAML sign-in.
Payroll pushes an authorization request with the following decoded
`authorization_details` parameter.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-pairing:saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

The authorization server verifies the correspondence using its own
records, obtains approval from Acme's administrator and returns an
authorization code. Payroll exchanges the code for an access token
and uses it to read the following configuration.

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17",
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17"
}
~~~

Payroll checks the two tenant identities and the identity provider's
metadata. After local confirmation, Payroll reads the configuration
again and installs the route if the checks still pass. {{example}}
shows the HTTP messages and a first-contact example.

# Authorization Details {#details}

The `authorization_details` parameter MUST be a JSON array containing
exactly one object. The object identifies the requested service and
both tenants. The following members are REQUIRED nonempty strings.

`type`
: The authorization details type for the service ({{signin}},
  {{profiles}}). Clients and authorization servers MUST compare the
  entire string. Prefix matching is not permitted.

`tenant`
: The publisher's identifier for its tenant.

`aud_tenant`
: The application's identifier for its tenant.

The service definition specifies any additional members.

Clients and servers MUST reject duplicate member names, unknown
members, missing required members and invalid values in the request
object and its result. Compare strings exactly, including URIs (Section
6.2.1 of {{RFC3986}}). Compare arrays in order and JSON objects
without regard to member order ({{RFC8259}}).

## Initial Sign-In {#signin}

A sign-in route is a SAML or OpenID Connect configuration between two
tenants, including manual configurations and disabled routes
({{lifecycle}}). A password login is not a sign-in route. Initial
sign-in setup establishes a route between two tenants when no other
route connects them.

Support for initial sign-in is OPTIONAL. A provider can support SAML
2.0, OpenID Connect, both, or neither. Each method has its own
authorization details type.

The publisher acts as the identity provider. The application requests
one sign-in method for the two tenants.

The service provider entity identifier, metadata and assertion
consumer service locations, and the OAuth client identifier
({{client}}) MAY each be shared by several application tenants. Each
validated assertion or ID Token still selects exactly one sign-in
route ({{accounts}}). {{saml}} and {{oidc}} define the values that
select a route at sign-in and the effect of sharing them.

When the application initiates sign-in for a specific application
tenant, it MUST reject an assertion or ID Token that selects a route
for a different application tenant.

See {{accounts}} for account linking and {{signin-lifecycle}} for
the effect of disabling a route.

For either initial sign-in type in this section, each provider MUST
reject setup if a route already connects the tenants. The sole
exception is an identical retry ({{lifecycle}}) of an active route
set up under this section. Other profiles that install sign-in routes
are subject to {{signin-lifecycle}} and {{profiles}}.

Each provider uses its recorded tenant and entity identifiers to
identify the peer. If they are inconclusive, the route counts as
a match unless the local administrator confirms that it belongs to
another tenant. A route between either tenant and a third tenant
does not by itself block setup.

The application checks before pushing the request. The publisher
checks at authorization (`access_denied`). The publisher checks
again at code redemption and returns `invalid_grant` if it finds a
blocking route. The application checks again before installation.
The identical-retry exception applies at each of these checks. A route
committed only at the publisher still blocks any request that is not
an identical retry.

### SAML 2.0 Sign-In {#saml}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:saml` requires two
additional strings, `sp_entity_id` and `sp_metadata_uri`. They
identify the SAML service provider and its HTTPS metadata document.
In addition to the members in {{read}}, the result contains two
REQUIRED strings, `idp_entity_id` and `idp_metadata_uri`, identifying
the identity provider and its HTTPS metadata document. {{overview}}
shows an example.

Each provider MUST verify the peer's metadata, select exactly the
named entity and role ({{SAML2-METADATA}}) and verify the keys,
identifiers and endpoints for the operator and tenant
({{tenant-substitution}}). The publisher verifies the service
provider metadata for the requested service ({{evidence}}). The
application verifies the identity provider metadata when it validates
the result ({{read}}). An off-origin or non-HTTPS entity
identifier requires an independently trusted federation record or
verified mapping. The reference origins are the application origin
for the service provider and the authorization server issuer's origin
for the identity provider.

The identity provider registers only the exact HTTPS assertion
consumer service locations verified for the requested application
tenant. It MUST attribute each location to that tenant using metadata
specific to the tenant or trusted operator information. Shared
metadata can list locations for several tenants (Section 2.4.4 of
{{SAML2-METADATA}}), but a listing alone attributes no location to a
tenant. If no location can be attributed to that tenant, the evidence
is insufficient and setup fails ({{evidence}}). The application
records the identity provider and signing keys. Both
retain the approved tenants and operators. The
application MUST validate assertions under {{SAML2-CORE}} and identify
exactly one tenant by issuer, service provider audience and receiving
location matching the validated recipient.

The metadata document URL does not select a route. Sharing is
possible only while the issuer, service provider audience and
receiving location together still select one route. For
example, a publisher tenant with its own issuer that signs in to more
than one application tenant needs a service provider audience or
receiving location specific to each.

The identity provider MUST ensure that only the publisher tenant
authorized for a sign-in route can cause it to issue assertions that
the application would accept for that route. This requirement applies
across all configurations, including those established outside this
protocol. An identity provider that cannot enforce this for tenants
sharing an issuer and signing key needs a distinct issuer, signing key
or other independently verified routing value for each publisher
tenant.

### OpenID Connect Sign-In {#oidc}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:oidc` requires one additional
string, `sign_in_redirect_uri`, the redirect URI the client uses for
sign-in through this route. The authorization server MUST verify that
`sign_in_redirect_uri` exactly matches a redirect URI in the client's
trusted registration ({{client}}) and differs from the pushed
request's `redirect_uri`.
The type enables sign-in for the authenticated client. Before issuing
an authorization code for sign-in, the publisher MUST verify that the
Authentication Request's `redirect_uri` exactly matches the
`sign_in_redirect_uri` approved for the selected route. Otherwise it
MUST NOT issue a code.
The result contains only the four members defined in {{read}}.

Before pushing the request, the application MUST obtain the
administrator's explicit approval ({{approval}}) of the exact issuer,
client identifier, sign-in redirect URI and both tenants. The
application MUST install only the approved configuration. This method
permits immediate installation under {{read}}.

An application administrator MAY give this approval in advance for
another administrator to complete the transaction. The application
MUST bind the approval to the requested type and every value above,
limit its lifetime and allow its revocation until installation. A
change to any approved value invalidates it. When resuming the
pending setup, the completing administrator authenticates afresh at
the application ({{approval}}). Local policy decides who can reach
the pending setup. That administrator needs no authority to configure
the application tenant. Approval in advance authorizes only completion
of the approved setup. A decision that an existing route belongs to
another tenant ({{signin}}) or that lifts a prohibition on setup
({{lifecycle}}) MUST be made by an application administrator
authorized to make that decision. The application pushes the request
only when the completing administrator is ready, and the same
administrator and browser complete the whole transaction
({{authorization}}). The application MUST confirm that the approval
is still valid and its approver still has authority before pushing
the request, before redeeming the code and before installing. It MUST
install while processing the GET response ({{read}}). Otherwise it
installs nothing, and a later identical retry ({{lifecycle}})
converges with the route the publisher committed. Other types,
including SAML, require one administrator authorized at both
providers.

The following shows a decoded `authorization_details` parameter and
the resulting configuration.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-pairing:oidc",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sign_in_redirect_uri": "https://payroll.example/signin/callback"
  }
]
~~~

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17"
}
~~~

The pushed request's `redirect_uri` is the setup callback and
`sign_in_redirect_uri` is the sign-in callback. The client MUST NOT
use one registered callback in both roles, even across transactions.
Use the authorization code flow with PKCE and client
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

An administrator can suggest an issuer. Before fetching metadata,
the client MUST verify the exact issuer, including any path, against
trusted operator information independent of the browser. For a
per-tenant issuer, the client MUST also verify that the operator
assigned that exact issuer to the requested `tenant`. For example,
the client can use a trusted mapping from the operator. Browser
input, a hostname match and the candidate's own metadata cannot
establish either binding, alone or in combination.

The client MUST obtain metadata using {{RFC8414}}. For an OpenID
Provider, only HTTP 404 permits fallback. In that case the client
MUST try Section 4 of {{OIDC-DISCOVERY}} for the same issuer. The
client MUST verify the exact issuer and use one metadata document
for the transaction.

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
| `authorization_details_types_supported` | Includes the requested type |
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
invitation carries no authority. One administrator completes the
transaction in one browser. That administrator is authorized at both
providers. At the application, an approval given in advance under
{{oidc}} can supply that authority. The administrator's accounts at
the two providers can differ.

## Tenant Verification {#evidence}

Each provider MUST independently establish that the two tenants
belong to the same customer. It MUST verify the exact application
origin, `aud_tenant`, issuer and `tenant` using one or more of the
following sources. Each provider MUST respect the scope and validity
of each source.

| Source | What it establishes | Limits on reuse |
| --- | --- | --- |
| Independent onboarding records | Customer ownership of the named tenants | Only the facts and uses verified |
| Independent checks during federation setup | Tenant correspondence verified at setup | Only the tenants and uses originally verified |
| First contact, where permitted | Confirmation of the peer tenant | Same tenants, service and purpose |

Both initial sign-in methods permit first contact. For example,
the publisher can use it when it knows Acme owns `A17` but has
no record for `P42` at Payroll.

At first contact, a provider MUST verify the peer tenant through a
trusted directory independent of the peer or a previously verified
contact for its own tenant. The contact checks the operator and
tenant directly with the peer outside the initiating browser. A
directory or contact check qualifies only as first contact and only
under this procedure, even if recorded during onboarding or federation.

A provider MAY reuse a first-contact confirmation only for the same
four identity values, service type and purpose while local policy
accepts it. The purpose is the use for which the check was made,
such as initial sign-in.

Each provider MUST NOT use client permission ({{client}}), consent,
client or browser input, an earlier approval, its result or a service
record ({{lifecycle}}) as a substitute for independent verification.
Common ownership alone grants no service authority. Each provider
MUST separately verify any evidence the service requires.

Insufficient evidence or a contradiction from an independently
verified source fails verification. A relationship with a third
tenant alone is no contradiction. On failure, the application MUST
stop before pushing the request. The publisher checks before approval
and MUST deny authorization with `access_denied` on failure. Both
providers MUST recheck at commit.

## Administrator Authorization {#approval}

Each provider MUST authenticate the administrator afresh, verify
authority to configure the requested service and obtain approval
for that service. The approval identifies the signed-in account,
both providers and tenants, the service and the endpoints and
connections affected. Reusing evidence never dispenses with approval.
At the application, an approval given in advance under {{oidc}}
satisfies the authority and approval requirements for the completing
administrator.

The application authenticates after setup starts and the publisher after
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
`aud_tenant` and the requested type. Tenant correspondence is checked
at authorization ({{evidence}}).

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
tenant verification and service requirements. It sends the code,
original redirect URI and PKCE verifier with client authentication and
a DPoP proof for the key used at PAR. The authorization server MUST
reject `authorization_details` in the token request.

The authorization server MUST validate the proof and any nonce before
consuming the code. After validating the grant it MUST recheck the
client, administrator, evidence, metadata and configuration conflicts.
The authorization server MUST commit all approved changes atomically.
If any check or change fails, it MUST issue no token and leave the
configuration unchanged. A code that passes grant validation is
consumed before the recheck, so a failed recheck or commit still
consumes it.

The token response follows Section 5.1 of {{RFC6749}} and Section 7 of
{{RFC9396}} with the following requirements.

`access_token`
: REQUIRED. A DPoP-bound token valid only at the configuration
  endpoint for the authenticated client and approved service result.

`token_type`
: REQUIRED. The value is `DPoP`.

`expires_in`
: REQUIRED. An integer from 1 to 300 seconds.

`authorization_details`
: REQUIRED. The complete requested array, unchanged. The authorization
  server MUST NOT omit or modify the requested object.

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
and `Cache-Control: no-store`. The body is one UTF-8 JSON object
containing the following four REQUIRED strings and any additional
members defined for the service.

`application`
: The application origin established under {{client}}.

`aud_tenant`
: The approved application tenant identifier.

`issuer`
: The authorization server issuer identifier.

`tenant`
: The approved publisher tenant identifier.

The client MUST match all four values to the original transaction
and validate the complete result under the service definition.

If the service definition permits immediate installation
({{profiles}}), the application MAY install the verified configuration
without further confirmation while processing the GET response.
Installation is deferred if the application does not complete it
during that processing, including when it queues the work.

In all other cases, including deferred installation, the application
MUST obtain the administrator's confirmation ({{authorization}}) of
the request and verified result. Immediately before installation it
MUST repeat the GET with a fresh proof and verify that the result is
unchanged. Approval given in advance under {{oidc}} permits no
deferred installation.

Immediate installation relies on approval given before the pushed
request. If authorization takes a long time, for example during
first contact, the application can still require confirmation and
repeat the GET, unless the approval was given in advance under
{{oidc}}.

In both cases, the application MUST discard canceled transactions.
Before installation it MUST recheck authority, evidence and conflicts
and commit atomically. A failed check prevents installation. A GET
has no effect on the publisher's configuration.

# Error Responses {#errors}

The error responses defined in {{RFC6749}}, {{RFC9126}}, {{RFC9396}}
and {{RFC9449}} apply. The following table specifies errors for this
specification.

| Endpoint | Condition | Error |
| --- | --- | --- |
| PAR or token | Invalid client authentication | `invalid_client` |
| PAR or token | Invalid DPoP proof | `invalid_dpop_proof` |
| PAR | Invalid details, unsupported type or missing client permission | `invalid_authorization_details` |
| PAR | S256 absent or scope or resource present | `invalid_request` |
| Authorization | Missing request URI or overridden parameters | `invalid_request` |
| Authorization | Denial, tenant mismatch, insufficient or contradicting evidence, missing authority, local prohibition or configuration conflict | `access_denied` |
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

# Service Configuration Management {#lifecycle}

Each provider MUST maintain at most one active service record for
each combination of `type` and the four identity values in {{read}}.
Each provider MUST bind the record to the OAuth client authenticated
during setup. The client identifier is scoped to the authorization
server issuer. Each provider MUST reject attempts by a different
client to replace that binding or create a parallel record. Key
rotation preserves the binding. Changing clients requires removal
and fresh authorization. Local record identifiers are never exchanged.
Neither they nor knowledge of the four values authenticates a caller.

The publisher commits at code redemption ({{token}}) and the
application at installation ({{read}}). Each MUST recheck local
status, client binding and conflicts atomically with the change.

After a lost token response, the client starts a new authorization
with the same details. The client MUST NOT replay a code or
automatically retry a denial. Except for a nonce challenge, a failed
authorization or token request requires a new transaction. The client
can retry an interrupted GET with a fresh proof until token expiry.
After expiry the client needs fresh authorization.

A retry is identical only if the provider established the record
under this protocol for the same four identity values and the same
client, the authorization details object matches the original under
{{details}}, and the identifiers and endpoints the provider verifies
for the retry, including those from referenced metadata, match its
record. Verified key rotation ({{tenant-substitution}}) does not
prevent a match. If the identifiers or endpoints differ, the retry is
a configuration conflict even though its authorization details object
is unchanged. After renewed approval of an identical retry, each
provider MUST reuse its active record if present. The publisher
returns the committed configuration even if the application never
installed it. A provider MUST NOT adopt unrelated configuration or
automatically revive a disabled record.

Each provider MUST allow local review, disablement and removal. When
it disables or removes a service, it MUST cancel pending setup,
invalidate local setup grants and prevent stale responses from
completing work for that service and those tenants. Unrelated services
retain their records and grants. The publisher MUST invalidate
outstanding reads on disablement, removal or a change to approved
terms. Otherwise the result remains stable for the life of the grant.

Disablement prohibits new setup locally. Removal preserves any
prohibition. While a prohibition applies, the provider MUST reject
setup unless a local administrator authorized to configure that
service explicitly lifts the prohibition. A provider MAY obtain this
decision during administrator authorization ({{approval}}). It takes
effect at local commit. The provider MUST NOT treat approval alone as
lifting the prohibition.

Restoration requires fresh setup and never resumes canceled work.
Unless the service requires prior removal, the provider MUST replace
the disabled record atomically at commit. Failure leaves it disabled.

## Sign-In Routes {#signin-lifecycle}

Disabling or removing a sign-in route stops new sign-ins through
that route locally. For the same two tenants, each provider MUST
apply cancellation of pending setup and any prohibition on new
sign-in setup across all methods, including routes installed by
other profiles. Removing a disabled SAML route leaves the prohibition
in effect for OpenID Connect until explicitly lifted.

A disabled route blocks both initial sign-in methods until a local
administrator removes it ({{signin}}). Removal alone does not lift
the prohibition. Existing sessions and credentials retain their own
revocation rules.

## Defining Additional Services {#profiles}

A profile defines a distinct type, request and result members,
required evidence, administrator permissions, and the effects of
disablement on the service, sessions and credentials. It specifies
any restrictions on restoration and whether first contact is
permitted. Authors of profiles that install sign-in routes MUST
specify how those profiles handle existing routes and apply the
prohibitions in {{signin-lifecycle}}.

Profile authors MAY permit immediate installation ({{read}}) only
if the result adds no members to the four identity values. Without
explicit permission, the application follows the confirmation
procedure in {{read}}.

A profile MAY require an existing service. It then specifies how to
identify that record, when to check it and what happens if it is
disabled, removed or replaced. Neither a dependency nor control of
a record establishes tenant correspondence ({{evidence}}). Accepting
an issuer, key or configuration for one service never authorizes
another.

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
another customer. The application MUST NOT allow an invitation to
select the authorization server issuer, tenant or redirect URI or
silently replace a session. Where the application already uses the
publisher for administrator login, an invitation can use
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
configuration the application never installed. Disabling a service at
one provider cannot guarantee revocation at the other. Operators
should coordinate removal directly when this matters.

## Sign-In Routes and Existing Accounts {#accounts}

Key rotation MUST NOT change approved entity identifiers, assertion
consumer service locations or redirect URIs. A SAML certificate
MUST NOT be used to verify OAuth tokens.

The application MUST reject configurations for which one assertion or
ID Token could select multiple routes. Include disabled routes in this
check.

A new route MUST NOT by itself authorize linking an existing account.
An attacker could otherwise claim an account by asserting the same
email address (Section 5.7 of {{OIDC-CORE}}). Linking requires proof
of ownership, an assignment by an application administrator
authorized to manage that account's identity bindings, or a binding
of the asserted subject to that account previously verified for this
route. An account binding established through one sign-in route MUST
NOT authorize sign-in through another route unless the application
independently establishes the binding for that route. An identical
retry ({{lifecycle}}) or verified key rotation ({{tenant-substitution}})
keeps the same route. A route set up after the removal of another,
even between the same tenants, is a different route. Account creation
and privileges require independent policy.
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

# Example of SAML Sign-In Setup {#example}

This non-normative example shows the exchange in {{overview}}.
The client is registered for Payroll tenant `P42`. The example uses
a client identifier and service provider values specific to `P42`.
Shared values are also allowed, subject to {{client}} and {{signin}}.
Each provider combines its own customer record with independent
onboarding evidence for the other tenant ({{evidence}}). For example,
the publisher's records assign `A17` to Acme and verify that Acme
owns `P42` at `https://payroll.example`. Neither provider has an
existing sign-in route for these tenants.

Line breaks and indentation in form bodies, request targets and
the Location header are for display only. Assertions, proofs,
codes and access tokens are abbreviated. Content lengths count
the displayed form values without the added whitespace.

## Pushed Authorization Request

Payroll authenticates Acme's administrator and obtains approval
to enable SAML sign-in. It sends the array in {{overview}} as a
single form parameter.

~~~
POST /par HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_PAR_PROOF
Content-Length: 685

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
  %3Aoauth%3Atenant-pairing%3Asaml%22%2C%22tenant%22%3A%22A17%22%2C
  %22aud_tenant%22%3A%22P42%22%2C%22sp_entity_id%22%3A%22https%3A%2F
  %2Fpayroll.example%2Fsp%2FP42%22%2C%22sp_metadata_uri%22%3A%22
  https%3A%2F%2Fpayroll.example%2Fmd%2FP42%22%7D%5D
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
The administrator approves SAML sign-in for Payroll tenant `P42`.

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

The authorization server commits the route and returns the grant.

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

Payroll checks the granted details against its request. It then
retrieves the configuration with a proof covering the access token.

~~~
GET /tenant-configuration HTTP/1.1
Host: login.example
Authorization: DPoP EXAMPLE_ACCESS_TOKEN
DPoP: EXAMPLE_DPOP_PROOF
Accept: application/json
~~~

The resource server returns the approved configuration.

~~~
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17",
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17"
}
~~~

Payroll checks the tenant identities, verifies the identity provider's
SAML metadata and obtains local confirmation. Payroll repeats the GET
with a fresh proof and installs the route if the result is unchanged.

## Error Response

If the client instead requests `aud_tenant` equal to `P99`, the
authorization server rejects the pushed request. This client has
permission to represent only `P42`.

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
4. The administrator approves SAML sign-in at the identity provider.

If Payroll's check fails, it sends no request. If the identity
provider's check fails, it denies the request with `access_denied`
and commits nothing.
