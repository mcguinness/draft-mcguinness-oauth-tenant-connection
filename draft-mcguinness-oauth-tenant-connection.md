---
title: "Tenant Connection Authorization Using OAuth 2.0"
abbrev: "Tenant Connection Authorization"
category: std
docname: draft-mcguinness-oauth-tenant-connection-latest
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
  RFC7519:
  RFC7523:
  RFC7636:
  RFC8259:
  RFC8414:
  RFC8707:
  RFC8725:
  RFC9110:
  RFC9126:
  RFC9207:
  RFC9396:
  RFC9449:
  RFC9700:
  RFC10070:
  I-D.ietf-oauth-client-id-metadata-document:
  I-D.mcguinness-oauth-jwt-grant-pop:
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
  RFC6838:
  I-D.ietf-oauth-identity-assertion-authz-grant:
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

This document defines a protocol, using OAuth 2.0, for establishing
service-specific trust relationships between tenants. Each provider
independently verifies tenant correspondence and authorizes the
requested service. The protocol uses Rich Authorization Requests and a
protected configuration resource. After setup, either provider can use
a JWT authorization grant to obtain access tokens for the connection.

This document defines authorization details types for initial sign-in
using SAML 2.0 and OpenID Connect. Additional specifications can
define other services.

--- middle

# Introduction

Acme wants employees from tenant `A17` at its identity provider to
sign in to tenant `P42` at Payroll. Both providers serve many
customers. An administrator with access to both systems can still
select the wrong customer's tenant.

Payroll (the application) operates the OAuth client. The identity
provider (the publisher) operates the authorization server and
publishes the configuration. Setup requires three checks.

1. May Payroll's client represent `P42` ({{client}})?
2. Do `P42` at Payroll and `A17` at the identity provider both
   belong to Acme ({{evidence}})?
3. Who can approve sign-in between these tenants ({{approval}})?

The FastFed handshake (Section 7.2 of {{FASTFED}}) combines
relationship establishment and service configuration. This document
uses Rich Authorization Requests ({{RFC9396}}) to authorize each
service separately. Providers can reuse evidence of tenant
correspondence within its original scope.

Once a connection is approved, neither provider keeps a long-lived
credential for the other. When either one needs access to the other's
configuration for that connection, it signs a short-lived JSON Web
Token (JWT) {{RFC7519}} for its tenant and exchanges it for an access
token ({{access}}).

## Applicability {#applicability}

The application and publisher already know each other's operators,
for example through an application catalog. Setup starts with trusted
operator information ({{discovery}}). This protocol provides no peer
discovery by email address or domain.

This protocol does not establish trust between operators or determine
which customer owns a tenant. Each provider needs its own ownership
evidence or, where the service permits, a way to confirm the peer tenant
during setup ({{evidence}}).

Before setup, the publisher grants the client permission for a
specific application tenant or, at the application operator's
direction, all tenants that operator assigns ({{client}}). A publisher
can thus admit an application once without preconfiguring tenant pairs.

The publisher supports Pushed Authorization Requests (PAR)
{{RFC9126}}, Rich Authorization Requests, Proof Key for Code Exchange
(PKCE) {{RFC7636}}, `private_key_jwt` client authentication,
Demonstrating Proof of Possession (DPoP) {{RFC9449}}, and connection
assertions from the application ({{access}}). It publishes
authorization server metadata ({{discovery}}) and exposes the tenant
configuration endpoint ({{read}}). The application needs an
authorization server only if it accepts connection assertions from the
publisher.

This document covers initial SAML 2.0 and OpenID Connect sign-in.
Profiles can define other services ({{profiles}}). Migration and
account continuity are out of scope.

## Conventions and Terminology

{::boilerplate bcp14-tagged}

This document uses the terms "access token", "authorization code",
"authorization endpoint", "authorization server", "client", "client
identifier", "refresh token", "resource server", and "token endpoint"
defined in {{RFC6749}} and "authorization details type" defined in
{{Section 2 of RFC9396}}.

Application
: The provider operating the confidential OAuth client.

Publisher
: The provider operating the authorization server and the resource
  server that returns the approved configuration.

Tenant
: A customer's administrative domain at one provider.

Connection
: The active service record that each provider keeps for one approved
  service between two tenants ({{lifecycle}}). Two tenants can have
  several connections.

Tenant correspondence
: The fact that two tenants belong to the same customer.

Identity values
: The four values that identify the two tenants: the application
  origin ({{client}}) and the application's tenant identifier
  (`aud_tenant`), and the publisher's authorization server issuer
  identifier and tenant identifier (`tenant`).

# Protocol Overview {#overview}

After verifying tenant correspondence ({{evidence}}) and obtaining
the administrator's approval ({{approval}}), the application requests
one service using the OAuth authorization code grant ({{fig-flow}}).

~~~ ascii-art
+-------------+                                    +-------------+
|             |                                    |             |
|             |--(A)- Pushed authorization ------->|             |
|             |       request                      |             |
|             |<----- request_uri -----------------|             |
|             |                                    |             |
|             |--(B)- Authorization request ------>|             |
|             |       (through browser)            |             |
| Application |<-(C)- Authorization code ----------|  Publisher  |
|  (client)   |       (through browser)            |             |
|             |                                    |             |
|             |--(D)- Token request -------------->|             |
|             |<----- Access token ----------------|             |
|             |                                    |             |
|             |--(E)- Configuration request ------>|             |
|             |<----- Configuration ---------------|             |
|             |                                    |             |
+-------------+                                    +-------------+
~~~
{: #fig-flow title="Tenant Connection Authorization Flow"}

{: type="(%C)"}
1. The client sends a pushed authorization request ({{par}}) and
   receives a `request_uri`.
2. The client redirects the administrator's browser to the
   authorization endpoint. The publisher verifies tenant
   correspondence and obtains the administrator's approval.
3. The publisher returns an authorization code through the browser.
4. The client redeems the code ({{token}}). The publisher commits the
   configuration and issues a DPoP-bound access token.
5. The client uses the access token to retrieve the configuration
   from the tenant configuration endpoint ({{read}}) and verifies it.
   When confirmation is required, the administrator confirms the
   result before installation. The application commits by installing the verified configuration ({{lifecycle}}).

In the Acme example, Payroll uses its onboarding records to verify
that `P42` and `A17` belong to Acme. For SAML sign-in, the decoded
`authorization_details` parameter in step (A) is as follows.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

The publisher verifies the tenants using its own records. In step
(E), Payroll receives the following configuration.

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17",
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17",
  "acs_locations": ["https://payroll.example/acs/P42"]
}
~~~

Payroll verifies both tenant identities, the ACS location, and the
identity provider's metadata. After the administrator confirms the
result, Payroll installs the route if the local checks still pass.
{{example}} shows the HTTP exchange.

# Authorization Details {#details}

The `authorization_details` parameter ({{RFC9396}}) MUST be a JSON
array containing exactly one object. The object identifies the
service and both tenants. It contains the following nonempty string
members, plus any members defined for the service.

`type`
: REQUIRED. The authorization details type for the service
  ({{signin}}, {{profiles}}). Clients and authorization servers MUST
  compare the entire string. Prefix matching is prohibited.

`tenant`
: REQUIRED. The publisher's identifier for its tenant, e.g., `A17`.

`aud_tenant`
: REQUIRED. The application's identifier for its tenant, e.g., `P42`.

`authorization_server`
: OPTIONAL unless the service requires it. The exact HTTPS issuer
  identifier ({{RFC8414}}) of the authorization server that accepts
  grants for the application tenant ({{app-as}}). Without this member,
  the publisher cannot use connection assertions.

Both providers MUST control their tenant identifiers and MUST NOT
reassign them.

Connection assertions carry both tenant identifiers, the client
identifier, and the issuer as JWT claims ({{assertion}}). Each value
MUST therefore be a StringOrURI ({{Section 2 of RFC7519}}). `aud_tenant`
MUST differ from the client identifier, and `tenant` MUST differ from
the publisher's issuer. The client checks these rules before pushing the
request, and the authorization server rejects a request that violates
them.

Clients and servers MUST reject duplicate member names, unknown members,
missing required members, and invalid values in both the authorization
details object and the configuration response. Compare strings exactly,
including URIs ({{Section 6.2.1 of RFC3986}}). Compare arrays in order
and JSON objects without regard to member order ({{RFC8259}}).

## Initial Sign-In {#signin}

A sign-in route is a SAML 2.0 or OpenID Connect configuration
between two tenants, including manual configurations and disabled
routes ({{lifecycle}}). A password login is not a sign-in route. The
publisher acts as the identity provider. Support for each method is
OPTIONAL.

For either method, each provider MUST reject setup if a sign-in
route already connects the two tenants. The sole exception is an
identical retry ({{lifecycle}}) of an active route established under
this section. The exception applies at every check, even if only
the publisher has committed the route.

* The application checks before sending the pushed authorization
  request and again before installation.
* The publisher checks at authorization and again at code redemption.
  If a route blocks setup, it returns `access_denied` at authorization
  or `invalid_grant` at the token endpoint.

Each provider identifies an existing route's peer tenant by the
route's recorded tenant and entity identifiers. If those are
inconclusive, treat the route as a match unless the local
administrator confirms it belongs to another tenant. A route to a
third tenant does not by itself block setup.

Application tenants MAY share a SAML service provider entity
identifier, metadata, assertion consumer service (ACS) locations, or
an OAuth client identifier ({{client}}). Each validated assertion or
ID Token still selects exactly one route ({{saml}}, {{oidc}}).
When the application initiates sign-in for a specific application
tenant, it MUST reject an assertion or ID Token that selects a route
for another application tenant.

See {{accounts}} for account linking and {{signin-lifecycle}} for
disablement. Other profiles that install sign-in routes are subject
to {{signin-lifecycle}} and {{profiles}}.

### SAML 2.0 Sign-In {#saml}

The application acts as the SAML service provider. For `type`
`urn:ietf:params:oauth:tenant-connection:saml`, the authorization
details object contains two additional string members.

`sp_entity_id`
: REQUIRED. The service provider's entity identifier.

`sp_metadata_uri`
: REQUIRED. The HTTPS URL of the service provider's metadata document.

The configuration response ({{read}}) adds three members.

`idp_entity_id`
: REQUIRED. String. The identity provider's entity identifier.

`idp_metadata_uri`
: REQUIRED. String. The HTTPS URL of the identity provider's metadata
  document.

`acs_locations`
: REQUIRED. A nonempty array of distinct strings. Each is the exact
  HTTPS URL of an ACS location. The array MUST contain every location
  that the identity provider registered for this route and no others.
  The order MUST be the same in every response.

The publisher checks the service provider's metadata when verifying
the request ({{evidence}}). The application checks the identity
provider's metadata when validating the response ({{read}}).

Each provider MUST verify the peer's metadata, select exactly the
named entity and role ({{SAML2-METADATA}}), and verify the keys,
identifiers, and endpoints for the operator and tenant
({{tenant-substitution}}). An entity identifier that is not an HTTPS
URL at the peer's origin requires an independently trusted federation
record or verified mapping. The service provider's origin is the
application origin, and the identity provider's origin is that of the
authorization server issuer.

The identity provider registers only exact HTTPS ACS locations
verified for the requested application tenant. It MUST attribute
each location to that tenant using tenant-specific metadata or
trusted operator information. Service provider metadata can list
several ACS locations (Section 2.4.4 of {{SAML2-METADATA}}). When
shared metadata lists locations for several tenants, the listing
alone cannot establish this association. If no location qualifies,
setup fails for insufficient evidence ({{evidence}}).

The registered locations can be a subset of those in the metadata. The
application MUST verify that its metadata lists each location in
`acs_locations` and that the location serves the requested application
tenant. Otherwise it MUST reject the response. The application MUST
request and accept assertions for this route only at the returned
locations.

The identity provider MUST send assertions for this route only to a
registered location. This applies whether the location comes from a URL
or index in the request or from the default in the metadata
(Section 3.4.1 of {{SAML2-CORE}}). For example, if a request names no
location and the default in shared metadata serves another application
tenant, the identity provider sends no assertion.

Both providers retain the approved tenants and operators. The
application also records the identity provider and its signing keys.

At sign-in, the application MUST validate the assertion under
{{SAML2-CORE}} and identify exactly one tenant using the issuer,
service provider audience, and receiving location matching the
validated recipient. The metadata URL does not select a route.
Sharing is possible only while the issuer, service provider audience,
and receiving location together still select one route. An issuer
that serves two application tenants needs a distinct audience or
receiving location for each.

The identity provider MUST ensure that only the publisher tenant
authorized for a sign-in route can cause it to issue assertions that
the application would accept for that route. This applies even to
configurations established outside this protocol. If tenants sharing
an issuer and signing key cannot be isolated this way, each needs a
distinct issuer, signing key, or other independently verified routing
value.

### OpenID Connect Sign-In {#oidc}

The authenticated client acts as the OpenID Connect Relying Party.
For `type` `urn:ietf:params:oauth:tenant-connection:oidc`, the
authorization details object contains one additional string member.

`sign_in_redirect_uri`
: REQUIRED. The redirect URI for sign-in through this route. The
  authorization server MUST verify that it exactly matches a redirect
  URI in the trusted client registration ({{client}}) and differs from
  the `redirect_uri` in the pushed authorization request.

The client MUST NOT use the same redirect URI for setup and sign-in,
even across transactions.

The following example shows the decoded `authorization_details`
parameter.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:oidc",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sign_in_redirect_uri": "https://payroll.example/signin/callback"
  }
]
~~~

The configuration response contains only the four members defined
in {{read}}.

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17"
}
~~~

**Approval.** Before pushing the request, the application MUST obtain
explicit administrator approval for the exact issuer, client
identifier, sign-in redirect URI, both tenants, and
`authorization_server` if present ({{approval}}).
The application MUST install only the approved configuration. This
method permits immediate installation ({{read}}).

**Advance approval.** An application administrator MAY approve the
request in advance for another administrator to complete setup.
Only initial OpenID Connect sign-in supports this option.

1. The application MUST bind the approval to the requested type and
   all the values above, limit its lifetime, and allow revocation
   until installation. Changing any approved value invalidates it.
2. Local policy determines who can complete setup. The completing
   administrator authenticates afresh at the application ({{approval}})
   and needs no authority to configure the application tenant. The
   application waits until that administrator is ready before pushing
   the request.
3. The application MUST verify that the approval remains valid and
   the approver still has authority before pushing the request,
   before redeeming the code, and before installation.
4. The application MUST install while processing the GET response.
   Otherwise it installs nothing. An identical retry can recover a
   route the publisher committed ({{lifecycle}}).

Advance approval authorizes only completion of the approved setup.
An application administrator with the necessary authority MUST make
any decision to attribute an existing route to another tenant
({{signin}}) or lift a prohibition on setup ({{lifecycle}}).

**Sign-in.** Each sign-in uses the authorization code flow with PKCE
and client authentication. Before issuing a sign-in code, the
publisher MUST verify that the `redirect_uri` in the Authentication
Request exactly matches the approved `sign_in_redirect_uri` for the
selected route. Otherwise it MUST NOT issue a code.

The client MUST use the issuer verified during setup as the Issuer
Identifier for the OpenID Provider on this route. The client validates
discovery and ID Tokens under {{OIDC-DISCOVERY}} and {{OIDC-CORE}}.
Each sign-in ID Token MUST contain a stable `tenant` claim (Section
2.2 of {{OIDC-ENTERPRISE}}) equal to the approved `tenant`. The client
rejects missing, generic, or mismatched values.

Issuer, client identifier, and publisher tenant MUST identify one
route. A publisher tenant needs a different client identifier for
each application tenant. Changing the redirect URI alone does not
suffice. Consider these requests in order at one issuer.

| Publisher tenant | Application tenant | Client | Allowed |
| --- | --- | --- | --- |
| A17 | P42 | `payroll` | Yes |
| A66 | P99 | `payroll` | Yes |
| A17 | P99 | `payroll` | No, same issuer, client, and publisher tenant as row 1 |
| A17 | P99 | `payroll-P99` | Yes |

# Client Registration and Server Metadata

## Client Identification {#client}

The authorization server MUST associate each client identifier with
one verified application origin and one application operator. It MUST
reject a client that can act for multiple operators and MUST NOT
associate one origin with multiple operators.

The origin consists of the HTTPS scheme, lowercase host, and
non-default port, if any, with no trailing slash.

The authorization server obtains the origin, redirect URIs, and keys
from a trusted registration. If it supports Client ID Metadata
Documents ({{I-D.ietf-oauth-client-id-metadata-document}}), it MUST
verify the origin before retrieval, require the exact document URL as
`client_id`, and require same-origin redirect URIs and `jwks_uri`.

A client identifier can serve one or more tenants at the same
application origin. The authorization server MUST independently
verify which tenants the operator permits each client to represent.
Permission requires that the registration or server policy name the
tenant or record the operator's designation of the client for every
tenant the operator assigns.

The authorization server authenticates the channel for this
designation independently of the client, for example during partner
onboarding. Neither a tenant identifier in `client_id` nor a client
document alone grants permission. Registration can restrict the
client to specific types using `authorization_details_types`
({{Section 10 of RFC9396}}).

## Authorization Server Metadata {#discovery}

An administrator can suggest an issuer. Before fetching metadata,
the client MUST verify the exact issuer, including any path, against
trusted operator information independent of the browser. For a
per-tenant issuer, the client MUST also verify that the operator
assigned that exact issuer to the requested `tenant`. Browser input, a
matching hostname, and the candidate's own metadata cannot establish
either binding, even in combination.

The client MUST obtain metadata using {{RFC8414}}. If an OpenID
Provider returns HTTP 404, the client MUST try Section 4 of
{{OIDC-DISCOVERY}} for the same issuer. No other response permits
fallback. The client MUST verify an exact issuer match and use one
metadata document for the transaction.

This document defines the following authorization server metadata
parameter.

`tenant_configuration_endpoint`
: REQUIRED. The absolute HTTPS URL of the protected resource in
  {{read}}. The URL MUST have the issuer's origin and MUST NOT
  contain user information, a query, or a fragment.

The client MUST verify the following metadata values.

| Parameter | Required value |
| --- | --- |
| `authorization_endpoint` | Present |
| `token_endpoint` | Present |
| `pushed_authorization_request_endpoint` | Present |
| `authorization_details_types_supported` | Includes the requested type |
| `authorization_response_iss_parameter_supported` | `true` |
| `code_challenge_methods_supported` | Includes `S256` |
| `token_endpoint_auth_methods_supported` | Includes `private_key_jwt` |
| `token_endpoint_auth_signing_alg_values_supported` | A supported algorithm |
| `dpop_signing_alg_values_supported` | A supported algorithm |
| `grant_types_supported` | Includes `jwt-pop` ({{access}}) |
| `jwt_grant_cnf_methods_supported` | Includes `jkt` |

If the request will contain `authorization_server`, `jwks_uri` MUST also
be present. The client MUST abort if any check fails. It MUST use only
endpoints from the verified document for this transaction.

# Authorization Request {#authorization}

The client uses the authorization code grant
({{Section 4.1 of RFC6749}}) with the security requirements of
{{RFC9700}}. Either provider can initiate setup. The publisher does so
by inviting the administrator to open the application's known setup
page. The invitation carries no authority ({{browser}}). The application
always constructs the authorization request.

## Tenant Verification {#evidence}

Each provider MUST independently establish that the two tenants
belong to the same customer. It MUST verify the exact application
origin, `aud_tenant`, issuer, and `tenant` using one or both kinds of
evidence in the following table. Each provider MUST respect the scope
and validity of each source.

| Evidence | What it establishes | Permitted reuse |
| --- | --- | --- |
| Ownership evidence | Which customer owns a tenant, verified independently of any particular setup | The services and purposes covered by the verification, while it remains valid |
| Setup check | That the two tenants correspond, checked for a particular setup | The same four identity values, service type, and purpose, while local policy accepts it |

**Ownership evidence.** Sources include independent onboarding records,
ownership verified independently when a federation was established, and
a trusted directory that is independent of the peer and authoritative
for tenant ownership. A provider can combine sources, for example its
own customer record with directory evidence for the peer tenant.
Consulting ownership evidence during setup does not change its kind.

**Setup check.** A provider MAY reuse a setup check while local policy
accepts it. It MUST NOT reuse the check for a different identity value,
service type, or purpose. The purpose is the use for which the check was
made, such as initial sign-in. The limit applies even if the result is
later recorded in a directory, an onboarding record, or a federation. A
check with a contact, or with a directory that is not authoritative for
ownership, is always a setup check.

**First contact.** A provider without ownership evidence for the peer
tenant can rely on a setup check where the service permits first
contact. Both initial sign-in methods permit it. For example, the
publisher knows Acme owns `A17` but may have no record of `P42` at
Payroll ({{first-contact}}).

At first contact, a provider MUST verify the peer tenant through a
trusted directory independent of the peer or a previously verified
contact for its own tenant. The contact checks the operator and
tenant directly with the peer outside the initiating browser.

**Independent verification.** Each provider MUST NOT substitute
client permission ({{client}}), consent, client or browser input, an
earlier approval, its result, or a service record ({{lifecycle}}) for
independent verification. Common ownership alone grants no service
authority. Each provider MUST separately verify any evidence the
service requires.

**Failure.** Verification fails if evidence is insufficient or an
independently verified source contradicts it. A relationship with a
third tenant alone is no contradiction. On failure, the application
MUST stop before pushing the request. The publisher checks before
approval and MUST deny authorization with `access_denied` on failure.
Both providers MUST recheck at commit.

## Administrator Authorization {#approval}

The same administrator uses one browser throughout the transaction
and can use different accounts at the two providers.

Each provider MUST authenticate the administrator afresh, verify
authority to configure the service, and obtain approval for it.
Approval identifies the signed-in account, both providers and
tenants, the service, and the affected endpoints and connections.
Reusing evidence never dispenses with approval. Each provider MUST
tell the administrator which of its resources the peer can access for
this service without further approval ({{access}}).

**Changes after approval.** Approval, and any later confirmation, covers
the identifiers, endpoints, and tenant assignments verified for it,
including those in referenced metadata. If a later check in the same transaction finds that one of
them has changed, the provider MUST stop the transaction, even if the
metadata URL is unchanged. Verified key rotation alone does not require
new approval.

**Authentication.** The application authenticates the administrator
after setup starts.
The publisher does so after accepting the pushed request. An existing
session alone is insufficient. A provider using single sign-on MUST
verify that the identity provider reauthenticated the administrator
after the applicable event, for example using `max_age` and
`auth_time` (Section 3.1.2.1 of {{OIDC-CORE}}).

Only initial OpenID Connect sign-in permits advance approval
({{oidc}}). It satisfies the application's authority and approval
requirements. The completing administrator still authenticates at
both providers and needs authority at the publisher.

## Pushed Authorization Request {#par}

After local approval, the client MUST send a pushed authorization
request ({{RFC9126}}) with the following parameters.

* `response_type` set to `code`
* `client_id` and the registered `redirect_uri` for setup
* An unpredictable `state`
* A fresh PKCE `code_challenge` with `code_challenge_method` set to
  `S256` ({{RFC7636}})
* `authorization_details` ({{details}}) as one form parameter

The client MUST NOT include the `scope` or `resource` parameters.

At both the PAR and token endpoints, the client MUST authenticate
using `private_key_jwt` ({{RFC7523}}, {{OIDC-CORE}}, {{RFC10070}}).
Each request uses a fresh, short-lived assertion with a unique `jti`
and the authorization server's issuer identifier as its sole
audience. The authorization server MUST reject replays.

The client MUST send a DPoP proof in the `DPoP` header using a key
generated for this transaction. This binds the authorization code to
that key ({{Section 10.1 of RFC9449}}).

Before accepting the pushed request, the authorization server MUST
authenticate the client, validate the proof and authorization
details, and verify the client's permission for `aud_tenant` and the
requested type. The publisher checks tenant correspondence at
authorization ({{evidence}}).

## Authorization Endpoint

The client redirects the browser to the authorization endpoint with
only `client_id` and the `request_uri` returned by the PAR endpoint.
The client uses the `request_uri` once, before it expires.

The authorization server MUST require PAR for authorization requests
containing an authorization details type defined by this specification
or its profiles. For these requests, it MUST reject any attempt to
override pushed values. Before issuing a code, it MUST verify that the
administrator selected the requested `tenant` and complete the checks
in {{approval}}. It MUST bind the code to the approved request and
defer all configuration changes until code redemption.

On both success and error, the client MUST verify `state` and `iss`
({{RFC9207}}) against the initiating transaction. It MUST reject a
change of browser, administrator, tenant, or issuer and MUST NOT
select the token endpoint from the response.

# Token Request and Response {#token}

Before redeeming the code, the client MUST recheck local authority,
tenant verification, and service requirements. Its token request
({{Section 4.1.3 of RFC6749}}) contains `code`, the original
`redirect_uri`, the PKCE `code_verifier`, and `grant_type` set to
`authorization_code`. The client authenticates as in {{par}} and sends
a DPoP proof using the same key as at the PAR endpoint. The
authorization server MUST reject `authorization_details` in the token
request.

The authorization server processes the request in this order.

1. It MUST validate the DPoP proof and any nonce before consuming the
   code. A nonce challenge leaves the code usable ({{errors}}).
2. Once the grant passes validation, the authorization server
   consumes the code. It MUST then recheck the client, the
   administrator's authority, evidence, metadata, and configuration
   conflicts.
3. It MUST commit all approved changes atomically.

If any check or change fails, the authorization server MUST issue no
token and leave the configuration unchanged. A failed recheck or
commit does not restore the code.

The token response follows {{Section 5.1 of RFC6749}} and
{{Section 7 of RFC9396}} with the following requirements.

`access_token`
: REQUIRED. A DPoP-bound access token valid only at the tenant
  configuration endpoint for the authenticated client and the
  approved service configuration.

`token_type`
: REQUIRED. The value is `DPoP`.

`expires_in`
: REQUIRED. The lifetime of the access token in seconds, expressed
  as an integer from 1 to 300.

`authorization_details`
: REQUIRED. The complete array from the authorization request.
  The authorization server MUST NOT omit or modify the object.

The authorization server MUST NOT issue a refresh token. Before
using the access token, the client MUST compare `token_type`
case-insensitively and reject an incomplete or inconsistent response.
Only the tenant configuration endpoint returns the configuration.

# Tenant Configuration Endpoint {#read}

The client sends an HTTPS GET request ({{RFC9110}}) to
`tenant_configuration_endpoint` using the DPoP authentication scheme
and a fresh proof containing `ath` ({{Section 7 of RFC9449}}). The
response reports the configuration the publisher committed, including
the application origin it established. Every service uses this step, even
if the response contains only the four values defined in this section.

The resource server MUST validate the access token, audience,
expiration, grant, and proof. It MUST select the configuration
solely from the grant and reject caller-supplied selectors. A GET
does not change the publisher's configuration.

A successful response has HTTP status 200, media type
`application/json`, and `Cache-Control: no-store`. The body is one
UTF-8 JSON object with the following string members and any
additional members defined for the service.

`application`
: REQUIRED. The application origin established under {{client}}.

`aud_tenant`
: REQUIRED. The approved application tenant identifier.

`issuer`
: REQUIRED. The publisher's authorization server issuer identifier.

`tenant`
: REQUIRED. The approved publisher tenant identifier.

The client MUST match all four values to the original transaction
and validate the complete response under the service definition.

**Immediate installation.** If the service permits it ({{profiles}}),
the application MAY install the verified configuration while
processing the GET response, relying on approval given before PAR.
With advance approval ({{oidc}}), install immediately or stop.

**Confirmation.** In all other cases, the application MUST obtain the
administrator's confirmation of the request and verified result before
installation. After confirmation, the application MUST repeat the GET
and verify that the result is unchanged if the service requires it or
the access token has expired. If the token has expired, the application
first obtains another ({{access}}).

Deferring installation, even by queuing it, requires confirmation.
The application can also choose confirmation after a lengthy
authorization. Advance approval permits no deferral.

**Local commit.** Whether the application installs immediately or
after confirmation, it MUST discard canceled transactions. Before
installation, it MUST recheck authority, evidence, metadata, and
conflicts and commit atomically. The metadata check covers every
approved or confirmed identifier, endpoint, and tenant assignment
({{approval}}). It does not by itself require another GET. A failed
check prevents installation.

# Connection Assertions {#access}

Once a connection is active, either provider can obtain an access
token for it without an administrator. The provider signs a JWT for its
own tenant, the connection assertion, and redeems it at the other
provider's authorization server using the `jwt-pop` grant type
({{Section 3 of I-D.mcguinness-oauth-jwt-grant-pop}}).

In this section, the caller is the provider that signs the assertion.
The recipient is the other provider. The connection determines how the
recipient identifies the caller.

| Caller | Issuer and verification keys | Recipient's authorization server |
| --- | --- | --- |
| Application | The client identifier bound to the connection, with the keys from its registration ({{client}}) | The publisher's `issuer` |
| Publisher | The publisher's `issuer`, with the keys from the `jwks_uri` in its metadata ({{discovery}}) | The approved `authorization_server` ({{app-as}}) |

An assertion identifies the caller and its tenant. It carries no
administrator authority and is not evidence of tenant correspondence
({{evidence}}). A recipient MUST NOT use an assertion, or a token
obtained with one, to establish, change, or restore a connection or to
lift a prohibition on setup ({{lifecycle}}).

The recipient checks an assertion against the connection that is active
when the assertion is redeemed. If a connection is removed and set up
again with the same details, the recipient can accept an unexpired
assertion signed before the removal. A service that ties access to one
particular authorization needs an additional binding defined by its
profile.

The type of the connection determines the resources each provider can
access ({{profiles}}). Unless the service definition states otherwise,
each provider can only read the other's tenant configuration endpoint
({{access-read}}).

## Application Authorization Server {#app-as}

If the authorization details contain `authorization_server`, the
publisher MUST verify that the application designated that
authorization server for `aud_tenant`. For an authorization server
outside the application origin, the publisher uses a trusted mapping or
independently confirms the application, tenant, and authorization server
with a previously verified customer contact. This confirms only the
designation. Tenant correspondence still requires independent
verification ({{evidence}}).

The application MUST ensure that each `aud_tenant` value identifies
exactly one application tenant under that issuer identifier across all
application origins.

The publisher obtains the authorization server's metadata using
{{RFC8414}} and MUST verify an exact issuer match. The publisher MUST
NOT send an assertion unless `grant_types_supported` includes the
`jwt-pop` grant type and `jwt_grant_cnf_methods_supported` includes
`jkt`.

## Assertion Format {#assertion}

The assertion is a signed JWT. Its protected header MUST contain `typ`
set to `oauth-tenant-connection+jwt` and an asymmetric `alg`. The
following claims are REQUIRED.

`iss`
: The caller's identifier for this connection.

`sub`
: The caller's own tenant identifier.

`tenant`
: The same value as `sub`.

`aud`
: The issuer identifier of the recipient's authorization server, as a
  single string.

`aud_tenant`
: The recipient's tenant identifier.

`authorization_details`
: The complete array approved for the connection, unchanged
  ({{RFC9396}}). It limits the assertion to one connection.

`iat` and `exp`
: The issuance and expiration times. The assertion MUST expire within
  300 seconds of issuance.

`jti`
: A unique identifier for the assertion.

`cnf`
: The confirmation claim, containing only `jkt`, the thumbprint of the
  caller's DPoP key
  ({{Section 2.1 of I-D.mcguinness-oauth-jwt-grant-pop}}).

As in {{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}},
`tenant` names the issuing side's tenant and `aud_tenant` the receiving
side's. In the authorization details object, `tenant` always names the
publisher's tenant ({{details}}). When the application is the caller,
the two values are therefore exchanged.

After setup in the Acme example, Payroll signs the following claims to
call the identity provider.

~~~ json
{
  "iss": "https://payroll.example/clients/P42",
  "sub": "P42",
  "tenant": "P42",
  "aud": "https://login.example",
  "aud_tenant": "A17",
  "authorization_details": [
    {
      "type": "urn:ietf:params:oauth:tenant-connection:saml",
      "tenant": "A17",
      "aud_tenant": "P42",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "sp_metadata_uri": "https://payroll.example/md/P42"
    }
  ],
  "iat": 1798000000,
  "exp": 1798000300,
  "jti": "b7c1f0a2e95d4c38",
  "cnf": {
    "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
  }
}
~~~

## Token Request {#assertion-request}

The caller sends a token request with a DPoP proof for the key in `cnf`
and the following parameters.

`grant_type`
: REQUIRED. The value is
  `urn:ietf:params:oauth:grant-type:jwt-pop`.

`assertion`
: REQUIRED. The connection assertion.

`resource`
: REQUIRED. The URL of one protected resource at the recipient
  ({{RFC8707}}).

The caller MUST NOT send `authorization_details`, `scope`, `client_id`,
or separate client authentication. A DPoP proof does not cover these
parameters ({{Section 11.7 of RFC9449}}). The assertion's signature
authenticates the caller. The connection authorizes the caller to use
this grant type, so no client registration of the grant type is needed.

## Token Issuance {#assertion-processing}

The recipient's authorization server MUST perform the checks in
{{Section 3.2 of I-D.mcguinness-oauth-jwt-grant-pop}}. It MUST also
complete the following checks before issuing a token.

1. **Connection.** Verify the `typ` value. Select the one active
   connection that matches `iss`, `tenant`, `aud_tenant`, and the entire
   `authorization_details` claim. Until the signature is verified, these
   values serve only to select the connection.
2. **Signature.** Verify the signature using only the key source
   recorded for that connection.
3. **Claims.** Verify that `sub` equals `tenant` and differs from `iss`,
   `aud` is the authorization server's own issuer identifier, and `cnf`
   contains only `jkt`. Allowing for clock skew, verify that `iat` is
   not in the future and `exp` has not passed. Verify that `exp` is
   later than `iat` by at most 300 seconds, regardless of clock skew.
4. **Authority.** When the application is the caller, verify that the
   client still has permission for its tenant and the service type
   ({{client}}). Verify that the service definition lets the caller
   access the requested `resource`.
5. **Replay.** Atomically reject any `jti` already accepted from this
   `iss`. A failed request, including a nonce challenge, does not use up
   the `jti`. Retain each accepted `jti` until the assertion expires,
   allowing for clock skew.

The token response has the members and restrictions defined in
{{token}}, with one difference. The access token is valid only at the
requested `resource`, for this caller and connection. The authorization
server MUST bind it to the DPoP key in `cnf`.

## Reading a Connection's Configuration {#access-read}

The application can read the publisher's tenant configuration endpoint
at any time while the connection is active. The publisher can do the
same at the application if the metadata of the application's
authorization server contains `tenant_configuration_endpoint`.

The caller sends the request defined in {{read}} to the recipient's
endpoint, and the recipient validates it as defined there. The members
of the response keep their meanings in both directions. In particular,
`issuer` and `tenant` always identify the publisher and its tenant. The
caller MUST match the four identity values to the connection. The
installation and confirmation rules do not apply when the publisher is
the caller.

The publisher returns the configuration it committed. The application
returns exactly the members and values of the configuration it
installed. A successful response from the application therefore tells the
publisher that the service is installed. A rejected assertion does not
tell the caller why access failed ({{errors}}).

The caller can compare the returned values with its own record. A match
covers only those values. It does not show that both providers hold
equivalent configurations.

The application can use the response to finish an approved installation
({{lifecycle}}). Otherwise, the caller MUST NOT change its own
configuration based on the response. A difference requires new
authorization.

# Error Responses {#errors}

The error responses in {{RFC6749}}, {{RFC9126}}, {{RFC9396}},
{{RFC9449}}, and {{I-D.mcguinness-oauth-jwt-grant-pop}} apply.

The authorization server returns the following errors.

| Endpoint | Condition | Error |
| --- | --- | --- |
| PAR, Token | Invalid client authentication | `invalid_client` |
| PAR, Token | Invalid DPoP proof | `invalid_dpop_proof` |
| PAR | Invalid details, unsupported type, or missing client permission | `invalid_authorization_details` |
| PAR | Missing `S256`, or `scope` or `resource` present | `invalid_request` |
| Authorization | Missing `request_uri` or overridden parameters | `invalid_request` |
| Authorization | Approval denied, tenant mismatch, tenant verification failed ({{evidence}}), missing authority, local prohibition, or configuration conflict | `access_denied` |
| Token | `authorization_details` parameter present | `invalid_request` |
| Token (code) | Grant recheck failed | `invalid_grant` |
| Token (assertion) | Missing parameter, or `scope`, `client_id`, or client authentication present | `invalid_request` |
| Token (assertion) | Invalid or reused assertion, no matching active connection, or missing client permission | `invalid_grant` |
| Token (assertion) | Valid assertion, but the service does not permit the `resource` | `invalid_target` |
| Token | Server failure during recheck or commit | HTTP 5xx |

For `invalid_grant`, the authorization server MUST NOT reveal which
check failed or whether a connection exists.

The tenant configuration endpoint returns the following errors.

| Response | Condition |
| --- | --- |
| HTTP 400 `invalid_request` | Caller supplied a selector |
| HTTP 401 `invalid_token` | Invalid, expired, or withdrawn token, or wrong proof key |
| HTTP 401 `invalid_dpop_proof` | Invalid DPoP proof |

The resource server MUST include a `WWW-Authenticate: DPoP` challenge
in a 401 response. If the client used the Bearer scheme, the response
MUST omit the error code because the client supplied no supported
authentication ({{Section 3.1 of RFC6750}}).

On `use_dpop_nonce`, the client can retry with the supplied nonce, a
new proof for the same key, and a fresh client assertion if applicable.
The configuration endpoint sends this challenge with HTTP status 401.

# Service Configuration Management {#lifecycle}

**Service records.** Each provider MUST maintain at most one active
service record per combination of `type` and the four identity values
in {{read}}. Each provider MUST bind the record to the OAuth client
authenticated during setup. Client identifiers are local to the
authorization server issuer. The record also identifies the peer's
verification key source and any approved `authorization_server`
({{access}}).

Each provider MUST reject attempts by a different client to replace
the binding or create a parallel record. Key rotation preserves the
binding. Changing clients requires removal and fresh authorization.
Local record identifiers are never exchanged. Neither a record
identifier nor knowledge of the four values authenticates a caller.

The publisher commits at code redemption ({{token}}) and the
application at installation ({{read}}). A commit by one provider does
not show that the other has committed. Each provider MUST recheck
local status, client binding, and conflicts atomically with its change.

**Recovery.** The client MUST NOT replay a code or automatically
retry a denial. A failed authorization or token request requires a
new transaction, except for a nonce challenge ({{errors}}).

* If a GET is interrupted, the client can retry with a fresh proof
  until token expiration.
* If the token response is lost, the client starts a new authorization
  with the same details. It MUST NOT use a connection assertion to
  complete the transaction. The publisher might have rejected the code
  while an earlier connection remained active.
* If the client received a successful token response and the token
  expires before installation, it can obtain another token with a
  connection assertion ({{access}}). Installation is then deferred and
  requires confirmation ({{read}}). If the assertion is rejected or
  deferral is not permitted, the client starts a new authorization with
  the same details.

**Identical retries.** A provider treats a retry as identical only
if all of the following hold.

* It established the record under this protocol for the same four
  identity values and the same client.
* The authorization details object matches the original ({{details}}).
* The verified identifiers and endpoints, including those from
  referenced metadata, match the record.

Verified key rotation ({{tenant-substitution}}) preserves the match.
A changed identifier or endpoint is a configuration conflict even
when the authorization details object is unchanged.

After renewed approval of an identical retry, each provider MUST
reuse its active record if present. The publisher returns its
committed configuration even if the application never installed it.
A provider MUST NOT adopt unrelated configuration or automatically
revive a disabled record.

**Disablement and removal.** Each provider MUST allow local review,
disablement, and removal. When it disables or removes a service, it
MUST cancel pending setup, invalidate local setup grants, reject
connection assertions, and prevent stale responses from completing work
for that service and those tenants. Unrelated services retain their
records and grants.

Each provider MUST invalidate the access tokens it issued for a
connection on disablement, removal, or a change to approved terms.
Otherwise the configuration
remains stable for the life of the grant.

**Restoration.** Disablement prohibits new setup locally. Removal
preserves any prohibition. The provider MUST reject setup while a
prohibition applies unless a local administrator authorized to
configure the service explicitly lifts it. The provider MAY obtain
this decision during administrator authorization ({{approval}}).
The decision takes effect at local commit. The provider MUST NOT
treat approval alone as lifting the prohibition.

Restoration requires fresh setup and never resumes canceled work.
Unless the service requires prior removal, the provider MUST replace
the disabled record atomically at commit. Failure leaves it disabled.

## Sign-In Routes {#signin-lifecycle}

Disabling or removing a route stops new sign-ins through that route
locally. Each provider MUST cancel pending sign-in setup and apply
any prohibition on new setup across all sign-in methods for the same
two tenants, including routes installed by other profiles. Existing
sessions and credentials retain their own revocation rules.

A disabled route is still a sign-in route ({{signin}}), so it blocks
both initial sign-in methods until a local administrator removes it.
Removal does not lift the prohibition created by disablement. For
example, after a disabled SAML route is removed, setting up OpenID
Connect sign-in still requires an administrator to explicitly lift
the prohibition.

## Defining Additional Services {#profiles}

A service profile specifies the following information.

* A distinct authorization details type and the request and
  configuration response members.
* Any resources and operations, beyond reading the tenant configuration
  endpoint, that each provider can access with a connection assertion
  ({{access}}).
* Required evidence, administrator permissions, and whether the
  service permits first contact.
* The effects of disablement on the service, sessions, and
  credentials, and any restrictions on restoration.

Authors of profiles that install sign-in routes MUST specify how to
handle existing routes and apply the prohibitions in
{{signin-lifecycle}}.

Profile authors MAY permit immediate installation only for responses
containing just the four identity values. Without explicit permission,
the application follows the confirmation procedure in {{read}}. A
profile can require another GET after confirmation.

A profile MAY require an existing service. It then specifies how to
identify the service record, when to check it, and what happens on
disablement, removal, or replacement. Neither a dependency nor
control of a record establishes tenant correspondence ({{evidence}}).
Accepting an issuer, key, or configuration for one service never
authorizes another.

# Security Considerations

## Tenant Substitution {#tenant-substitution}

A managed service administrator can have valid credentials for
unrelated customers at both providers. Independent verification
({{evidence}}) helps detect a request that connects those customers.
The permission check at the PAR endpoint ({{par}}) prevents the
client from acting for an unauthorized tenant.

A shared hostname or a key in tenant-editable metadata cannot prove
control of an identifier or endpoint. Each provider MUST verify
operator assignments, including independent verification of off-origin
values. A metadata refresh MAY rotate verified keys. It MUST NOT
change identifiers, endpoints, redirect URIs, tenant assignments, or
selectors without new authorization.

## Browser and Token Security {#browser}

An unsolicited invitation can exploit an existing session to select
another customer. The application MUST NOT allow an invitation to
select the issuer, tenant, or redirect URI, or silently replace a
session. If the application already uses the publisher for
administrator login, the invitation can initiate login as described
in Section 4 of {{OIDC-CORE}}. This requires a known login issuer and
an exact, preconfigured local `target_link_uri`.

The client MUST bind the browser session, administrator, tenants,
issuer, client identifier, redirect URI, PKCE verifier, and approved
terms to the transaction. Both providers MUST protect local actions
against request forgery, framing, and replay. Keep secrets and
authorization responses out of logs, referrers, and third-party
content. A service endpoint MUST NOT accept a setup access token.

## Connection Assertion Misuse {#assertion-security}

The keys that sign connection assertions can also sign client
assertions, ID Tokens, or other grants. An authorization server MUST
apply mutually exclusive validation rules to each kind of JWT it
accepts ({{Section 3.12 of RFC8725}}). It MUST NOT accept a connection
assertion for client authentication or as a user or workload grant, and
MUST NOT accept any other JWT as a connection assertion. A client
assertion carries the client identifier in `sub`. A connection assertion
carries a tenant identifier.

One key can sign for many tenants. The signature then proves which
provider acted, and that provider alone determines the tenant. Each
provider MUST sign an assertion only when acting for the tenant named in
it and MUST prevent one tenant from causing it to sign for another.

An attacker who obtains a signing key can use every connection that
relies on the key until the peer stops trusting it. The attacker cannot
create or change a connection ({{access}}).

## Server Requests

Both providers MUST use HTTPS and verify the certificate and host.
For each back-channel request, including refreshes, check the actual
destination address after DNS resolution. Exclude private, loopback,
link-local, special-use, and infrastructure addresses unless separately
provisioned. Do not follow redirects or send ambient credentials.
Limit time, size, decompression, and parsing work.
Disable external XML entities and references.

## Local Disablement

A publisher can retain a configuration the application never installed.
If the application accepts connection assertions, a successful read
shows that it installed the configuration ({{access-read}}). A rejected
assertion does not show that installation is missing. This protocol
sends no remote notification. A peer can learn that a connection is
unavailable only when an assertion fails. Disabling a service locally
cannot guarantee revocation at the peer. Operators should coordinate
removal directly when this matters.

## Sign-In Routes and Existing Accounts {#accounts}

Key rotation MUST NOT change approved entity identifiers, ACS
locations, or redirect URIs. A SAML certificate MUST NOT be used to
verify OAuth tokens.

The application MUST reject configurations in which one assertion
or ID Token could select multiple routes. Include disabled routes
in this check.

A new route MUST NOT by itself authorize linking an existing account.
For example, an attacker could assert the account holder's email
address (Section 5.7 of {{OIDC-CORE}}). Linking requires proof of
account ownership or an assignment by an application administrator
authorized to manage that account's identity bindings.

An account binding established through one route MUST NOT authorize
sign-in through another unless the application independently
establishes the binding for that route. An identical retry
({{lifecycle}}) or verified key rotation ({{tenant-substitution}})
preserves the route. A route set up after removal is a new route,
even between the same tenants.

Setup never changes how an existing account is identified. Only
linking adds a binding. Account creation and privileges require
independent policy.

# Privacy Considerations

PAR keeps tenant identifiers out of the authorization request URL.
Sign-in setup requires no user identifiers. Configuration responses
require no user or workload lists.

Providers SHOULD use opaque tenant identifiers, retain only the
approved terms and evidence needed for audit, and discard transaction
secrets after use. Limit disclosure of tenant identifiers and sign-in
endpoints to the parties administering the connection.

# IANA Considerations

## OAuth URI Registrations

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers them, the
values are provisional.

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:saml`
* Common Name: Tenant Connection Authorization for SAML Sign-In
* Change Controller: IETF
* Specification Document: {{saml}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:oidc`
* Common Name: Tenant Connection Authorization for OpenID Connect Sign-In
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

## Media Type Registration

IANA is requested to register the following media type in the "Media
Types" registry ({{RFC6838}}). It is the `typ` value of a connection
assertion without the `application/` prefix.

{: spacing="compact"}
* Type name: application
* Subtype name: oauth-tenant-connection+jwt
* Required parameters: N/A
* Optional parameters: N/A
* Encoding considerations: Binary. A connection assertion is a JWT, a
  series of base64url-encoded values separated by periods.
* Security considerations: {{assertion-security}} of this document
* Interoperability considerations: N/A
* Published specification: {{assertion}} of this document
* Applications that use this media type: Authorization servers and
  providers that use connection assertions
* Fragment identifier considerations: N/A
* Additional information: N/A
* Person & email address to contact for further information: Karl
  McGuinness, public@karlmcguinness.com
* Intended usage: COMMON
* Restrictions on usage: None
* Author: Karl McGuinness, public@karlmcguinness.com
* Change controller: IETF

--- back

# Example of SAML Sign-In Setup {#example}

This non-normative example expands the exchange in {{overview}}.
Payroll uses a client registered for `P42` and SAML service provider
values specific to `P42`. See {{client}} and {{signin}} for the rules
on sharing these values.

Neither provider has a sign-in route for this pair. Each combines its
own customer record with independent onboarding evidence for the peer
tenant ({{evidence}}). For example, the publisher's records establish
that Acme owns both `A17` at the publisher and `P42` at
`https://payroll.example`.

Line breaks and indentation in form bodies, request targets, and the
`Location` header are for display only. Assertions, proofs, codes,
and access tokens are abbreviated. Content lengths exclude the added
whitespace.

## Pushed Authorization Request

Payroll authenticates Acme's administrator and obtains approval for
SAML sign-in. It sends the array in {{overview}} as a single form
parameter.

~~~
POST /par HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_PAR_PROOF
Content-Length: 691

response_type=code
  &client_id=https%3A%2F%2Fpayroll.example%2Fclients%2FP42
  &redirect_uri=https%3A%2F%2Fpayroll.example%2Fconnection%2Fcallback
  &state=V6NTWidm5pLCo0NG77hyJA
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_PAR_ASSERTION
  &authorization_details=%5B%7B%22type%22%3A%22urn%3Aietf%3Aparams
  %3Aoauth%3Atenant-connection%3Asaml%22%2C%22tenant%22%3A%22A17%22
  %2C%22aud_tenant%22%3A%22P42%22%2C%22sp_entity_id%22%3A%22https%3A
  %2F%2Fpayroll.example%2Fsp%2FP42%22%2C%22sp_metadata_uri%22%3A%22
  https%3A%2F%2Fpayroll.example%2Fmd%2FP42%22%7D%5D
~~~

The authorization server returns a reference to the pushed request.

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
Location: https://payroll.example/connection/callback
  ?code=EXAMPLE_CODE
  &state=V6NTWidm5pLCo0NG77hyJA
  &iss=https%3A%2F%2Flogin.example
~~~

## Token Request and Response

Payroll checks `state` and `iss` and redeems the code with a fresh
proof for the same DPoP key.

~~~
POST /token HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_TOKEN_PROOF
Content-Length: 356

grant_type=authorization_code
  &client_id=https%3A%2F%2Fpayroll.example%2Fclients%2FP42
  &redirect_uri=https%3A%2F%2Fpayroll.example%2Fconnection%2Fcallback
  &code=EXAMPLE_CODE
  &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_TOKEN_ASSERTION
~~~

The authorization server commits the route and issues an access
token.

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
      "type": "urn:ietf:params:oauth:tenant-connection:saml",
      "tenant": "A17",
      "aud_tenant": "P42",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "sp_metadata_uri": "https://payroll.example/md/P42"
    }
  ]
}
~~~

## Configuration Request and Response

Payroll compares the granted authorization details with its request.
It retrieves the configuration with a proof covering the access token.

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
  "idp_metadata_uri": "https://login.example/md/A17",
  "acs_locations": ["https://payroll.example/acs/P42"]
}
~~~

Payroll checks both tenant identities and the ACS location, verifies
the identity provider's SAML metadata, and obtains local confirmation.
The access token has not expired, so Payroll installs the route without
another GET if the local checks still pass.

## Later Access

A month later, Payroll checks its connection. It signs the claims shown
in {{assertion}} and redeems the assertion with a proof for a new DPoP
key. No administrator or browser is involved.

~~~
POST /token HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ASSERTION_PROOF
Content-Length: 160

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-pop
  &assertion=EXAMPLE_CONNECTION_ASSERTION
  &resource=https%3A%2F%2Flogin.example%2Ftenant-configuration
~~~

The authorization server finds the active connection, verifies the
signature with the client's registered keys, and issues a token as
before. Payroll reads the configuration endpoint and compares the result
with its route. If an administrator at the identity provider had
disabled the connection, the server would return `invalid_grant`.

## Error Response

Suppose Payroll requests `P99` as `aud_tenant`. The authorization
server rejects the pushed request because this client has permission
to represent only `P42`.

~~~
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{
  "error": "invalid_authorization_details"
}
~~~

## First Contact {#first-contact}

Suppose neither provider has a record for the peer tenant.

1. Payroll authenticates the administrator afresh and obtains
   approval. It asks the contact it verified for `P42` when Acme
   subscribed whether `A17` at `https://login.example` belongs to
   Acme. The contact checks directly with the identity provider
   outside the initiating browser.
2. If the check succeeds, Payroll pushes the request shown above.
   Otherwise it sends no request.
3. The identity provider authenticates the administrator afresh.
   Before approval, it confirms through its verified contact for
   `A17` that `P42` at Payroll belongs to Acme. On failure, it
   returns `access_denied` and commits nothing.
4. The administrator approves SAML sign-in at the identity provider.
