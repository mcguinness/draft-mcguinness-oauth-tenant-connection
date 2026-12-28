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
 - SCIM
 - workload identity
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
  RFC7519:
  RFC7523:
  RFC7636:
  RFC7643:
  RFC7644:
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
  I-D.carleton-workload-authz-grant:
  I-D.ietf-oauth-deferred-token-response:
  OIDC-ENTERPRISE:
    title: "OpenID Connect Enterprise Extensions 1.0 - draft 01"
    target: "https://openid.net/specs/openid-connect-enterprise-extensions-1_0.html"
    author:
      - ins: D. Hardt
      - ins: K. McGuinness
    date: 2025-09-25
  OIDC-CORE:
    title: "OpenID Connect Core 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-core-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: B. de Medeiros
      - ins: C. Mortimore
    date: 2023-12-15
  OIDC-DISCOVERY:
    title: "OpenID Connect Discovery 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-discovery-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: E. Jay
    date: 2023-12-15
  SAML2-CORE:
    title: "Assertions and Protocols for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-BINDINGS:
    title: "Bindings for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-METADATA:
    title: "Metadata for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-PROFILES:
    title: "Profiles for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-ERRATA:
    title: "SAML Version 2.0 Errata 05"
    target: "https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.pdf"
    author:
      - org: OASIS
    date: 2012-05-01

informative:
  RFC6750:
  RFC6755:
  RFC6838:
  RFC7591:
  I-D.ietf-oauth-identity-assertion-authz-grant:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
        org: Amazon
    date: 2020-10-07
  OIDC-FEDERATION:
    title: "OpenID Federation 1.0"
    target: "https://openid.net/specs/openid-federation-1_0-final.html"
    author:
      - ins: R. Hedberg
        role: editor
      - ins: M.B. Jones
      - ins: A.Å. Solberg
      - ins: J. Bradley
      - ins: G. De Marco
      - ins: V. Dzhuvinov
    date: 2026-02-17

--- abstract

Registering an application as an OAuth 2.0 client does not establish
which tenants at two providers belong to the same customer or who may
authorize a service between them.

This document defines a protocol, using OAuth 2.0, for establishing
service-specific trust relationships between tenants. Each provider
independently verifies tenant correspondence and authorizes the
requested service. The protocol uses Rich Authorization Requests and a
protected configuration resource. After setup, the application can use a
JWT authorization grant to obtain access tokens for the connection, if
the publisher supports it.

This document defines authorization details types for single sign-on
using SAML 2.0 and OpenID Connect, for provisioning users with the
System for Cross-domain Identity Management (SCIM), and for registering
workload identity providers. Additional specifications can define other
services.

--- middle

# Introduction

Organizations often need to connect tenants at different providers to
enable services such as single sign-on (SSO) and user provisioning.
Administrators typically configure these services by exchanging
identifiers, metadata, and keys manually or through product-specific
integrations.

Both providers need to verify that the tenants belong to the same
customer and that the customer has authorized the service between them.
Registering an application as an OAuth 2.0 client establishes neither
fact. Even an administrator with valid credentials at both providers can
select the wrong tenant.

This document defines a protocol for authorizing one service between two
tenants. One provider, the application, requests that service using the
OAuth 2.0 authorization code grant. It retrieves the approved
configuration from the other provider, the publisher. Each provider
independently verifies the tenants, obtains approval, and records its
side of the connection.

This document also defines services for SSO ({{sso}}), user provisioning
({{scim}}), and registration of workload identity providers
({{workload}}). Each service requires its own approval, and a provider
implements only the services and roles that it needs.
{{fastfed-comparison}} compares this approach with FastFed.

The following are outside the scope of this document:

* Discovery of a peer provider from an email address or domain.
* Establishment of trust between the operators of the two providers, for
  example through a bilateral agreement, an application catalog, or
  OpenID Federation {{OIDC-FEDERATION}}. Such trust does not establish
  tenant correspondence.
* Services between tenants that belong to different customers.
* Migration of existing SSO configurations, and account continuity.

## Requirements Notation and Conventions

{::boilerplate bcp14-tagged}

## Terminology {#terminology}

This document uses the terms "access token", "authorization code",
"authorization endpoint", "authorization server", "client", "client
identifier", "refresh token", "resource server", and "token endpoint"
defined in {{RFC6749}} and "authorization details type" defined in
{{Section 2 of RFC9396}}.

This document defines the following terms:

Application
: The provider operating the confidential OAuth client.

Publisher
: The provider operating the authorization server and the resource
  server that returns the approved configuration.

Tenant
: A customer's administrative domain at one provider.

Tenant correspondence
: The fact that two tenants belong to the same customer.

Qualified tenant identifier
: A pair consisting of a provider identifier and a tenant identifier
  that the provider assigned. Different providers can assign the same
  tenant identifier.

  * For the application's tenant, the application origin ({{client}})
    and `aud_tenant`.
  * For the publisher's tenant, the issuer identifier of the publisher's
    authorization server and `tenant`.

Per-tenant issuer
: An issuer identifier that its operator assigned to one tenant. An
  issuer is treated as a per-tenant issuer unless trusted operator
  information shows that it serves several tenants.

Requester
: The person who carries out setup in the browser. The requester can
  also be an administrator who approves the service ({{approval}}).

Connection
: A trust relationship for one approved service between two tenants. Two
  tenants can have several connections.

Setup establishes a connection. Either provider can start setup. The
roles depend on who requests the configuration, even when the other
provider starts the process.

To **verify** is to check facts such as tenant ownership. Administrators
**approve** a service for the selected pair and, where required,
**confirm** the returned configuration. Each provider **commits** when
it makes its own configuration effective.

# Protocol Overview {#overview}

The application uses a confidential OAuth client to request one service
for a pair of tenants. The publisher operates the authorization server
and returns the approved configuration through a protected resource. The
service determines which provider has which role.

A requester starts setup in a browser at the application or, if
supported, at the publisher ({{initiation}}). Setup consists of the
following:

* Verification: Each provider independently establishes that both
  tenants belong to the same customer ({{evidence}}).
* Approval: An administrator authorizes the service at each provider
  ({{approval}}).
* Configuration: The publisher commits the approved configuration. The
  application retrieves it, verifies it, and installs it ({{install}}).

The result is a connection. Each provider keeps its own record of the
connection and can disable it locally ({{lifecycle}}). The connected
service then runs using its own protocol. Two tenants can have several
independent connections. For example, disabling user provisioning does
not disable SSO.

## Setup Flow

Before step (A), the application verifies tenant correspondence and
obtains local approval. The figure shows the ordinary flow with an
immediate token response.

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
1. The client sends a pushed authorization request (PAR) with Rich
   Authorization Requests (RAR) details for the service and both
   tenants. It receives a `request_uri`.
2. The browser takes this reference to the publisher, which verifies
   the tenants and obtains approval.
3. The publisher returns a code through the browser.
4. The client redeems the code. The publisher commits and issues an
   access token bound to a key using Demonstrating Proof of Possession
   (DPoP) {{RFC9449}}.
5. The client reads and verifies the configuration. After any required
   confirmation, the application commits by installing it.

The two commits are independent. If the response in step (D) is lost,
only the publisher knows whether it committed ({{recovery}}).

## Connecting Acme to Payroll {#overview-example}

Acme wants its employees to sign in to Payroll, an online payroll
service, with their accounts at Acme's identity provider. Acme has
tenant `P42` at Payroll and tenant `A17` at the identity provider.
Payroll is the application, and the identity provider is the publisher.

Acme's administrator approves SSO between the two tenants at Payroll.
Payroll verifies from its own records that both tenants belong to Acme,
and requests the service. The identity provider independently does the
same check and obtains approval. Payroll then retrieves and verifies the
approved configuration, and installs it after any required confirmation.

If the identity provider later provisions Acme's users at Payroll, it
sets up a separate connection. The roles are then reversed: the identity
provider is the application, and Payroll is the publisher.

# Requirements Before Setup {#prerequisites}

## Client Registration {#client}

The authorization server obtains the application origin, redirect URIs,
and keys from a trusted registration. The application origin consists of
the `https` scheme, the host in lowercase, and the port if it is not the
default port, with no trailing slash.

The authorization server MUST associate each client identifier with one
verified application origin and one application operator. It MUST reject
a client that can act for multiple operators and MUST NOT associate one
origin with multiple operators.

An authorization server that supports Client ID Metadata Documents
({{I-D.ietf-oauth-client-id-metadata-document}}) MUST do the following:

* Verify the origin before retrieving a document.
* Require the exact document URL as the `client_id` value.
* Require that the redirect URIs and `jwks_uri` have the same origin.

A client identifier can serve one or more tenants at the same
application origin. The authorization server MUST independently verify
which tenants the operator permits each client to represent. A client
has permission for a tenant only if the registration or the policy of
the authorization server does one of the following:

* It names that tenant.
* It records that the operator has designated the client for every
  tenant that the operator assigns.

The authorization server obtains the operator's designation through a
channel that it authenticates independently of the client, for example
during partner onboarding. Neither a tenant identifier in the
`client_id` value nor a client metadata document alone grants
permission. A registration can restrict the client to specific services
using the `authorization_details_types` client metadata parameter
({{Section 10 of RFC9396}}).

## Authorization Server Metadata {#discovery}

The client starts setup with trusted information about the operator of
the publisher, for example from an application catalog. After
authenticating at the application, the requester can suggest an issuer
identifier and enter the publisher's identifier for the tenant. Both
values are untrusted input. The client verifies them as described in
this section and in {{evidence}}.

Before retrieving metadata, the client MUST verify the following:

* The exact issuer identifier, including any path, matches trusted
  operator information that is independent of the browser.
* For a per-tenant issuer, the operator assigned that exact issuer
  identifier to the requested `tenant`. If the service permits first
  contact, a check described in {{contact}} can establish this
  assignment if it covers both the exact issuer identifier and the
  tenant.

Browser input, a matching hostname, and metadata retrieved from the
suggested issuer cannot establish either fact, even in combination.

The client MUST obtain authorization server metadata as defined in
{{RFC8414}}. If an OpenID Provider responds with HTTP status code 404,
the client MUST try the procedure in Section 4 of {{OIDC-DISCOVERY}} for
the same issuer identifier. No other response permits this fallback. The
client MUST verify that the `issuer` value exactly matches the issuer
identifier. It MUST use one metadata document, and only the endpoints in
that document, for the entire transaction.

This document defines the following authorization server metadata
parameter:

`tenant_configuration_endpoint`
: REQUIRED for the publisher's authorization server. The absolute
  HTTPS URL of the tenant configuration endpoint ({{read}}). The URL
  MUST have the same origin as the issuer identifier and MUST NOT
  contain user information, a query component, or a fragment component.

The client MUST verify that the metadata contains the following values
and MUST abort setup if any of these checks fails:

| Parameter | Required value |
| --- | --- |
| `authorization_endpoint` | Present |
| `token_endpoint` | Present |
| `pushed_authorization_request_endpoint` | Present |
| `tenant_configuration_endpoint` | Present, and meets the requirements in this section |
| `authorization_details_types_supported` | Includes the requested type |
| `authorization_response_iss_parameter_supported` | `true` |
| `code_challenge_methods_supported` | Includes `S256` |
| `token_endpoint_auth_methods_supported` | Includes `private_key_jwt` |
| `token_endpoint_auth_signing_alg_values_supported` | A supported algorithm |
| `dpop_signing_alg_values_supported` | A supported algorithm |

Setup does not require the publisher to accept connection assertions
({{access}}), unless the service requires this, as in {{scim-access}}.
The client MUST NOT send a connection assertion unless
`grant_types_supported` includes the `jwt-pop` grant type and
`jwt_grant_cnf_methods_supported` includes `jkt`.

## Tenant Verification {#evidence}

Each provider MUST independently verify the exact value of both
qualified tenant identifiers and establish common ownership. It MUST use
one or both kinds of evidence below and respect each source's scope and
validity. The protocol does not supply that evidence.

| Evidence | What it establishes | Permitted reuse |
| --- | --- | --- |
| Ownership evidence | Which customer owns a tenant, verified independently of any particular setup | The services and purposes covered by the verification, while it remains valid |
| Setup check | That the two tenants correspond, checked for a particular setup | The same qualified tenant identifiers, service type, and purpose, while local policy accepts it |

Client permission, consent, browser or client input, earlier approvals
or their results, and service records MUST NOT substitute for
independent verification. Each provider MUST check any additional
evidence required by the service.

Common ownership grants no authority. Acme might own both development
and production tenants. Administrators approve one specific pairing.

Verification fails if the evidence is insufficient or if an
independently verified source contradicts it. A relationship with a
third tenant is not by itself a contradiction.

If verification fails at the application, the application MUST stop
before sending the pushed authorization request. The publisher MUST
verify tenant correspondence before it asks for approval, even if it
defers the token response ({{deferral}}). If this verification fails, it
MUST deny the request with the `access_denied` error code.

Both providers MUST recheck the evidence when they commit. The recheck
confirms that the evidence is still valid, that it covers the same
qualified tenant identifiers, and that no independently verified source
contradicts it. It does not require another check with a customer
contact.

### Ownership Evidence

Sources include independent onboarding records, ownership verified when
establishing a federation, and an authoritative directory independent
of the peer. Evidence must identify the customer that owns a tenant.
Identifying the operator alone is insufficient.

A provider can combine sources or consult them during setup. Other
specifications can define additional sources under the same rules.
{{ownership-example}} illustrates reuse.

### Setup Checks {#setup-checks}

A check with a customer contact, or with a directory that is not
authoritative for tenant ownership, is always a setup check.

A provider MAY reuse a setup check while local policy accepts it. The
provider MUST NOT reuse the check for a different qualified tenant
identifier, service type, or purpose. The purpose is the use for which
the check was made, such as establishing SSO. This restriction applies
even if the result is later recorded in a directory, an onboarding
record, or a federation.

### First Contact {#contact}

First contact is reliance on a setup check in the absence of ownership
evidence for the peer tenant. Only services that permit first contact
can use it ({{first-contact}}).

At first contact, a provider MUST verify the peer tenant through one of
the following:

* A trusted directory that is independent of the peer.
* A previously verified customer contact for its own tenant. The
  customer contact checks the operator and the tenant directly with the
  peer, outside the initiating browser.

Each time it relies on a check, including reuse and rechecks at commit,
the provider MUST NOT use a contact it identifies as the requester or
as an administrator approving or confirming this setup, even under
another account. It MUST retain enough information to identify the
contact for as long as it relies on the check.

If the publisher needs more time, it can defer the token response
when requested ({{deferral}}). Otherwise it denies the request with
`access_denied`. It can complete the check later and reuse the result
subject to {{setup-checks}}.

## Administrator Authorization {#approval}

An administrator authorizes the service at each provider. The requester
can be that administrator at one provider, at both, or at neither. The
requester uses one browser throughout the transaction, and can use
different accounts at the two providers.

Each provider MUST actively authenticate the requester during setup. The
application does so after setup starts, and the publisher does so after
accepting the pushed authorization request. An existing session alone is
insufficient. A provider that uses SSO MUST verify that the identity
provider reauthenticated the requester after that event, for example
using the `max_age` parameter and the `auth_time` claim
(Section 3.1.2.1 of {{OIDC-CORE}}). Each provider MUST also verify that
the requester is permitted to request the service for its tenant.

Even when reusing evidence, each provider MUST verify the
administrator's authority to configure the service and obtain approval.
It MUST show that administrator the signed-in account, both providers
and tenants, the service, affected endpoints and connections, and
resources the peer can access without further approval. The approver can
differ from the requester ({{separate-approval}}).

The provider MUST bind approval to one setup, the service type, both
qualified tenant identifiers, the client identifier and all other
approved terms. Approval and confirmation cover the verified
identifiers, endpoints and tenant assignments, including those in
referenced metadata. If a covered value changes during setup, even
behind the same URL, the provider MUST stop. Verified key rotation alone
does not invalidate approval.

Each provider MUST limit the approval's lifetime and allow revocation
until it commits. It MUST recheck both approval validity and the
administrator's authority at the following points:

| Provider | When to recheck |
| --- | --- |
| Application | Before PAR, code redemption, each poll, and installation |
| Publisher | Before committing at redemption or on a poll |

Attributing an existing SSO configuration to a different tenant
({{sso-configurations}}) or lifting a prohibition ({{restoration}})
requires a separate explicit decision by an authorized administrator.

# Establishing a Connection {#authorization}

The client uses the authorization code grant
({{Section 4.1 of RFC6749}}) with the security requirements of
{{RFC9700}}.

Either provider can initiate setup, but the application always
constructs the authorization request.

## Authorization Details {#details}

The client identifies the requested service and both tenants in the
`authorization_details` parameter ({{Section 2 of RFC9396}}). The
parameter value MUST be a JSON array containing exactly one object. The
object contains the following members, whose values are nonempty
strings, and any members defined for the service:

`type`
: REQUIRED. The authorization details type that identifies the service.
  Clients and authorization servers MUST compare the entire string.

`tenant`
: REQUIRED. The publisher's identifier for its tenant.

`aud_tenant`
: REQUIRED. The application's identifier for its tenant.

Both providers MUST control their tenant identifiers and MUST NOT
reassign them. A tenant identifier is an opaque string to the peer. The
`tenant` and `aud_tenant` members can have the same value.

The client identifier and `aud_tenant` are the `iss` and `sub` claims of
connection assertions ({{assertion}}). Both MUST be StringOrURI values
({{Section 2 of RFC7519}}), and they MUST differ from each other
({{assertion-security}}).

The client verifies these conditions before sending the pushed
authorization request, and the authorization server rejects a request
that does not satisfy them.

Clients and servers MUST reject duplicate member names, unknown members,
missing required members, and invalid values in both the authorization
details object and the configuration response ({{config-response}}).
Values are compared as follows:

* Strings, including URIs, are compared exactly
  ({{Section 6.2.1 of RFC3986}}).
* Arrays are compared in order.
* JSON objects ({{RFC8259}}) are compared without regard to the order of
  their members.

## Pushed Authorization Request {#par}

After local approval the client MUST send a pushed authorization
request ({{RFC9126}}). The following parameters are REQUIRED:

| Parameter | Value |
| --- | --- |
| `response_type` | `code` |
| `client_id` | Client identifier |
| `redirect_uri` | Registered redirect URI |
| `state` | Unpredictable value |
| `code_challenge` | Proof Key for Code Exchange (PKCE) challenge generated for this transaction ({{RFC7636}}) |
| `code_challenge_method` | `S256` |
| `authorization_details` | One form parameter as in {{details}} |

`completion_mode` is OPTIONAL. Use `deferred` to accept a deferred
token response ({{deferral}}).

The client MUST NOT include the `scope` or `resource` parameter. A setup
request is therefore not an OpenID Connect Authentication Request, even
if it establishes SSO using OpenID Connect.

At both the PAR endpoint and the token endpoint, the client MUST
authenticate using `private_key_jwt` ({{RFC7523}}, {{OIDC-CORE}},
{{RFC10070}}). Each request uses a new, short-lived client assertion
that has a unique `jti` value and the authorization server's issuer
identifier as its sole audience. The authorization server MUST reject a
replayed client assertion.

Applications and publishers MUST support the `RS256` algorithm for
client assertions and any connection assertions ({{Section 5 of
RFC7523}}), and the `ES256` algorithm for DPoP proofs. They MAY agree to
use other asymmetric algorithms and are not required to enable these two
in a deployment.

The client MUST include a DPoP proof in the DPoP HTTP header field,
using a key generated for this transaction. The proof binds the
authorization code to that key ({{Section 10.1 of RFC9449}}).

Before accepting, the server MUST authenticate the client, validate
the DPoP proof and authorization details, and verify client permission
for `aud_tenant` and the requested type ({{client}}). The publisher
checks tenant correspondence at the authorization endpoint.

## Pushed Authorization Error Response {#par-error}

If the request fails, the authorization server returns an error response
as defined in {{Section 2.3 of RFC9126}}. The following error codes
apply to the conditions defined in this document:

`invalid_client`
: Client authentication failed.

`invalid_dpop_proof`
: The DPoP proof is invalid.

`invalid_authorization_details`
: The authorization details are invalid, the type is not supported, or
  the client does not have permission for the tenant or type.

`invalid_request`
: The `S256` code challenge method is missing, or the `scope` or
  `resource` parameter is present.

If the authorization server returns the `use_dpop_nonce` error code
({{Section 8 of RFC9449}}), the client can retry the request with the
supplied nonce, a new DPoP proof for the same key, and a new client
assertion.

## Authorization Endpoint {#authorization-endpoint}

The client redirects the browser to the authorization endpoint with only
the `client_id` parameter and the `request_uri` returned by the PAR
endpoint. The client uses the `request_uri` once, before it expires.

The authorization server MUST require PAR for authorization requests
that contain an authorization details type defined by this document or
by a profile of it. For these requests, it MUST reject any attempt to
override the pushed values.

Before issuing an authorization code, the authorization server MUST do
the following:

* Authenticate the requester and verify that the requester is permitted
  to request the service ({{approval}}).
* Verify that the requester selected the requested `tenant`.
* Complete tenant verification ({{evidence}}) and obtain the
  administrator's approval, unless it defers the token response
  ({{deferral}}). In that case, only the approval and tenant
  verification, including any other confirmation that the service
  requires from a customer contact, can remain pending.

The authorization server MUST bind the authorization code to the request
and MUST NOT change any configuration before the code is redeemed.

If the request fails, the authorization server returns an error response
as defined in {{Section 4.1.2.1 of RFC6749}}. The following error codes
apply to the conditions defined in this document:

`invalid_request`
: The `request_uri` parameter is missing, or the request overrides a
  pushed parameter.

`access_denied`
: One of the following conditions applies:

  * Approval was denied, or no administrator with authority can approve
    the service.
  * The requester is not permitted to request the service.
  * The selected tenant does not match the request.
  * Tenant verification failed ({{evidence}}).
  * A local prohibition applies ({{restoration}}).
  * The request conflicts with existing configuration.

For both successful and error responses, the client MUST verify the
`state` and `iss` ({{RFC9207}}) parameters against the initiating
transaction. The client MUST reject a change of browser, requester,
tenant, or issuer, and MUST NOT select the token endpoint based on the
response.

## Token Request {#token-request}

Before redemption the client MUST recheck local administrator authority,
tenant correspondence and service requirements. Its token request
({{Section 4.1.3 of RFC6749}}) MUST include `grant_type` set to
`authorization_code`, the `code`, the original `redirect_uri` and the
PKCE `code_verifier`. If PAR included `completion_mode`, the client
MUST repeat that value.

The client authenticates as described in {{par}} and sends a DPoP proof
that uses the same key as the proof sent to the PAR endpoint. The
authorization server MUST reject a token request that contains the
`authorization_details` parameter.

The authorization server processes the request in the following order:

1. The authorization server MUST validate the DPoP proof and any nonce
   before consuming the authorization code. The code remains usable
   after a nonce challenge.
2. After validating the grant, the authorization server consumes the
   authorization code. It MUST then recheck the client, the
   administrator's authority, evidence, metadata, and configuration
   conflicts. If it defers the token response, it performs these
   rechecks and step 3 later, as described in {{deferral}}.
3. The authorization server MUST commit all approved changes atomically.

If any check or change fails, the authorization server MUST NOT issue a
token and MUST leave the configuration unchanged. A failed recheck or
commit does not make the authorization code usable again.

## Token Response {#token-response}

A successful token response is defined in {{Section 5.1 of RFC6749}} and
{{Section 7 of RFC9396}}. It contains the following parameters:

`access_token`
: REQUIRED. A DPoP-bound access token that is valid only at the tenant
  configuration endpoint, for the authenticated client and the approved
  service configuration.

`token_type`
: REQUIRED. The value is `DPoP`.

`expires_in`
: REQUIRED. The lifetime of the access token in seconds, as an integer
  from 1 to 300.

`authorization_details`
: REQUIRED. The complete array from the authorization request. The
  authorization server MUST NOT omit or modify the object.

The authorization server MUST NOT issue a refresh token. The
configuration is returned only by the tenant configuration endpoint.

Before using the access token, the client MUST compare the `token_type`
value case-insensitively and reject an incomplete or inconsistent
response.

## Token Error Response {#token-error}

If the request fails, the authorization server returns an error response
as defined in {{Section 5.2 of RFC6749}}. The following error codes
apply to the conditions defined in this document:

`invalid_client`
: Client authentication failed.

`invalid_dpop_proof`
: The DPoP proof is invalid.

`invalid_request`
: The `authorization_details` parameter is present, or the
  `completion_mode` parameter is missing although the pushed
  authorization request contained it.

`invalid_grant`
: The authorization code is invalid, or a check performed after its
  consumption failed. The authorization server MUST NOT reveal which
  check failed or whether a connection exists.

If the authorization server is unable to complete a recheck or the
commit because of a server failure, it responds with an HTTP 5xx status
code.

If the authorization server returns the `use_dpop_nonce` error code, the
client can retry the request as described in {{par-error}}.

## Tenant Configuration Endpoint {#read}

The tenant configuration endpoint is a protected resource that returns
the configuration that the publisher committed. All services use this
endpoint, even if the response contains only the members defined in
{{config-response}}.

### Configuration Request {#config-request}

The client sends an HTTP GET request ({{RFC9110}}) to the URL in the
`tenant_configuration_endpoint` metadata parameter. The request uses the
DPoP authentication scheme and contains a new DPoP proof with the `ath`
claim ({{Section 7 of RFC9449}}). The resource server MUST reject a
request that uses the Bearer authentication scheme.

The resource server MUST validate the access token, its audience and
expiration, the underlying grant, and the DPoP proof. It MUST select the
configuration solely from the grant and MUST reject a request whose
target URI contains a query component. A request does not change the
publisher's configuration.

### Configuration Response {#config-response}

A successful response has HTTP status code 200, the media type
`application/json`, and the `Cache-Control: no-store` header field. The
content is a JSON object encoded in UTF-8 that contains the following
string members and any additional members defined for the service:

`type`
: REQUIRED. The approved authorization details type.

`application`
: REQUIRED. The application origin established as described in
  {{client}}.

`aud_tenant`
: REQUIRED. The approved application tenant identifier.

`issuer`
: REQUIRED. The issuer identifier of the publisher's authorization
  server.

`tenant`
: REQUIRED. The approved publisher tenant identifier.

The client MUST verify that these five values match the original
transaction and MUST validate the complete response as required by the
specification that defines the service.

### Configuration Error Response {#config-error}

If the request fails, the resource server returns an error response as
defined in {{Section 7.1 of RFC9449}}. The following HTTP status codes
and error codes apply to the conditions defined in this document:

400 `invalid_request`
: The target URI of the request contains a query component.

401 `invalid_token`
: The access token is invalid, expired, or revoked, or is bound to a
  different key.

401 `invalid_dpop_proof`
: The DPoP proof is invalid.

401 `use_dpop_nonce`
: The resource server requires a nonce in the DPoP proof. The client can
  retry the request with the supplied nonce and a new DPoP proof for the
  same key ({{Section 9 of RFC9449}}).

A 401 response MUST contain a `WWW-Authenticate` header field with a
`DPoP` challenge. If the request used the Bearer authentication scheme,
the challenge MUST NOT contain an error code, because the request did
not contain supported authentication information
({{Section 3.1 of RFC6750}}).

## Installation {#install}

The application commits by installing the verified configuration.

If the service permits installation without confirmation ({{profiles}}),
the application MAY install the verified configuration without it until
the original setup access token expires according to its `expires_in`
value, if the approval obtained before PAR is still valid. Queuing local
work does not extend this time. The application still performs all the
checks below. The publisher can disable or remove the connection during
this time without the application's knowledge ({{state}}).

Otherwise, an administrator MUST confirm the request and the verified
result before installation. Confirmation cannot replace an expired or
revoked approval. The following rules apply:

* The administrator who confirms can differ from the one who approved
  the service, but MUST have the authority to configure it.
* The application MUST actively authenticate that administrator for the
  confirmation, unless the administrator is the requester and the token
  response was not deferred ({{deferral}}).
* The access token can expire during confirmation. The application
  repeats the configuration request only if the service requires this
  ({{workload-install}}).

Before installation, with or without confirmation, the application MUST
recheck the following:

* The authority under which the service was approved.
* Tenant correspondence.
* The referenced metadata, for every approved or confirmed identifier,
  endpoint, and tenant assignment ({{approval}}). This check does not by
  itself require another configuration request.
* Conflicts with existing configuration.

If a check fails, the application does not install the configuration.
The application MUST commit atomically and MUST discard a canceled
transaction.

# Connection Management {#lifecycle}

## Service Records {#records}

A service record is the local record in which a provider stores its side
of a connection. A service record is active or disabled, and a
connection is active at a provider while its service record is active.
The record also identifies the source of any keys that the provider uses
to verify the peer.

Each provider MUST maintain at most one active service record for each
combination of `type` and both qualified tenant identifiers. Each
provider MUST bind the record to the OAuth client that was authenticated
during setup and MUST reject an attempt by a different client to replace
the binding or to create a parallel record. A client identifier is local
to the issuer identifier of the authorization server. Key rotation
preserves the binding. A change of client requires removal of the
connection and a new authorization.

Providers do not exchange local record identifiers. Neither a record
identifier nor knowledge of the qualified tenant identifiers
authenticates a caller.

The publisher commits at successful redemption or on a successful poll.
The application commits at installation. Each provider MUST recheck
local status, client binding and conflicts atomically with its change.

## Recovery {#recovery}

The client MUST NOT replay an authorization code or automatically retry
a denied request. A failed authorization or token request requires a new
transaction, except after a nonce challenge or while a deferred token
response is pending ({{deferral}}).

Error responses do not always identify the check that failed. A provider
SHOULD show the reason for a failed setup to its own administrators who
are authorized to configure the service, but not to the peer.

| Event | What the application does |
| --- | --- |
| Nonce challenge | Retry with a fresh proof for the same key and, where required, a fresh client assertion. |
| Token response lost, including on a poll | When the earlier setup is no longer pending ({{competing}}), start a new authorization with the same details. |
| Configuration GET interrupted | Retry the GET with a new proof while the token is valid. |
| Token expired before a required configuration request succeeded | Obtain a new token using a connection assertion if possible. Otherwise restart authorization with the same details. |
| Confirmation refused or an approved value changed | Do not install. If the publisher has already committed, different terms require an update or removal there ({{update}}). |
| Identical retry approved | Reuse the matching active record ({{retry}}). |

After a lost token response the client MUST NOT use a connection
assertion to finish setup. A previously active connection could still
accept assertions after a rejected retry.

## Identical Retries {#retry}

A provider treats a retry as identical only if all of the following
conditions are met:

* The provider established the record using this protocol, for the same
  qualified tenant identifiers and the same client.
* The authorization details object matches the original ({{details}}).
* The verified identifiers and endpoints, including those from
  referenced metadata, match the record.

Verified key rotation and the other changes that a metadata refresh can
make ({{metadata-refresh}}) preserve the match, as does a change to the
registered redirect URIs. Any other changed identifier or endpoint
requires an update or removal ({{update}}), even when the authorization
details object is unchanged.

After an identical retry is approved, each provider MUST reuse its
active record if one is present. The publisher returns the configuration
that it committed, even if the application never installed it. A
provider MUST NOT adopt unrelated configuration or automatically
reactivate a disabled record.

## Updating a Connection {#update}

An active connection can be updated through a new setup with the same
`type`, qualified tenant identifiers, and client. Only the following
values can change. Any other change requires removal of the connection
first.

| Service | Values |
| --- | --- |
| SAML 2.0 | `sp_metadata_uri`, `idp_metadata_uri`, `acs_locations` |
| OpenID Connect | None |
| User provisioning | `scim_base_uri` |
| Workload | None |

The request does not indicate an update. The publisher determines its
values as for a new setup, for example from the current service provider
metadata. Each provider then compares the setup with its own service
record. If the setup is not an identical retry ({{retry}}), it is an
update.

A provider MUST update only an active record that it established using
this protocol. It MUST show the changed values to the administrator who
approves or confirms the update, and MUST change all values atomically,
including the recorded authorization details.

For every setup, a provider MUST reject the commit if its service record
was created or changed after the administrator's approval, even if the
earlier values were restored. This does not apply to permitted metadata
changes ({{metadata-refresh}}), or if the active record already has
exactly the approved values.

The publisher commits first, which can interrupt the service until the
application installs the update. For SAML, adding a new assertion
consumer service (ACS) location before removing the old one limits the
interruption. An application that
does not install the update keeps its earlier configuration and can
request the update again.

## Competing Setups {#competing}

The application runs competing setups, including updates, one at a time.
Two setups compete if they are for one of the following:

* The same service between the same two tenants.
* SSO between the same two tenants, with either SSO service.
* SSO for different application tenants, with the same issuer
  identifier, the same publisher tenant, and the same client identifier
  (OpenID Connect) or service provider entity identifier (SAML).

The application MUST NOT start a setup while a competing setup is
pending. It MUST check this and record the new setup as pending
atomically. A setup is pending until the application installs the
configuration, or until the application discards the setup and the
publisher can no longer commit it. The application MUST NOT install the
configuration of a discarded setup.

The publisher MUST NOT commit a setup more than 600 seconds after it
issues the authorization code or, if it defers the token response, after
the deferral code expires. While a token request or polling request is
outstanding or its outcome is unknown, a discarded setup remains pending
for the same time, measured from when the application received the
authorization code or deferral code. Canceling the deferral code ends
this wait.

## Disablement and Removal {#disable}

Each provider MUST allow a service record to be reviewed, disabled, and
removed locally. When a provider disables or removes a service record,
it MUST do the following:

* Cancel any pending setup of that service for those tenants, and
  prevent responses to canceled requests from completing the setup.
* At the publisher, invalidate the setup grants and access tokens that
  it issued for the connection, and reject connection assertions.
* At the application, stop using the connection to obtain access tokens
  or to access protected resources. This does not prevent a new setup
  ({{restoration}}).

These actions are local, and the peer is not notified ({{state}}). The
records and grants of unrelated services are not affected.

The publisher MUST also invalidate the access tokens that it issued for
a connection when the approved terms change. In all other cases, the
configuration returned for a grant does not change during the lifetime
of the grant.

## Restoration {#restoration}

Disablement creates a local prohibition on new setup, which remains in
effect after removal. Removal of an active service record does not
create a prohibition.

While a prohibition applies, the provider MUST reject setup unless a
local administrator authorized to configure the service explicitly
lifts it. The provider MAY obtain this separate decision at approval.
It takes effect only at commit. Approval alone MUST NOT lift the
prohibition.

Restoration does not resume canceled work. It requires a new setup,
unless the service permits a provider to re-enable a disabled record
({{sso-enable}}). Unless the service requires prior removal, the
provider MUST replace the disabled record atomically when it commits the
new setup. If the commit fails, the record remains disabled.

## Metadata Changes {#metadata-refresh}

After setup, a refresh MAY rotate verified keys. Authorization server
or OpenID Provider metadata MAY change `jwks_uri` and endpoints if
retrieved for the same issuer, with an exact `issuer` match and the
checks for the relevant role:

* Publisher ({{discovery}}).
* OpenID Provider ({{oidc-processing}}).
* Workload issuer (exact `issuer` match and `jwks_uri` only).
* Other roles as specified by their profiles.

A SAML identity provider MAY change its SSO service locations (Section
2.4.3 of {{SAML2-METADATA}}) through metadata retrieved from the
approved `idp_metadata_uri` and validated for the approved
`idp_entity_id` and tenant ({{saml-validation}}).

A changed value outside the peer's origin still requires independent
verification. For a workload identity provider, this is the origin of
the workload issuer.

Without a new authorization, a refresh MUST NOT change any other
endpoint, including ACS locations, or any identifier or tenant
assignment. It MUST NOT expand the approved resources or operations. The
client registration governs redirect URIs ({{client}}), and a change to
them requires no new authorization.

# Optional Setup Procedures

## Publisher-Initiated Setup {#initiation}

A publisher can offer a link to start setup at the application, for
example from an application catalog. Support is OPTIONAL.

An application supporting this procedure registers the following
client metadata:

`initiate_tenant_connection_uri`
: OPTIONAL. The absolute HTTPS URL for setup initiation requests. It
  MUST have the application origin and MUST NOT contain user
  information, a query, or a fragment. The publisher MUST obtain and
  verify this URL from the trusted registration before use.

A setup initiation request can be identical to a request that initiates
login (Section 4 of {{OIDC-CORE}}). If the application supports both,
the `initiate_tenant_connection_uri` and `initiate_login_uri` values
MUST be distinct URLs.

### Initiation Request {#initiation-request}

When the requester chooses to connect, the publisher redirects the
browser to the registered URL with an HTTP GET. It uses
`application/x-www-form-urlencoded` for these query parameters:

`iss`
: REQUIRED. The issuer identifier of the publisher's authorization
  server.

`tenant`
: OPTIONAL. The publisher's identifier for its tenant. The publisher
  MUST NOT send the identifier of a tenant other than the one in which
  the requester is signed in.

`type`
: OPTIONAL. The authorization details type of the requested service
  ({{details}}).

In the following example, the identity provider asks Payroll to connect
tenant `A17` for SSO using SAML. Line breaks are for display purposes
only:

~~~ http-message
GET /connection/start?iss=https%3A%2F%2Flogin.example
  &tenant=A17
  &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Asaml
  HTTP/1.1
Host: payroll.example
~~~

Anyone can create this request. It is therefore neither evidence of
tenant correspondence nor an approval by the publisher, and its values
are untrusted input. The application processes the request in the
following order:

1. The application validates the parameters:

   * It MUST treat a parameter without a value as omitted
     ({{Section 3.1 of RFC6749}}) and MUST ignore parameters that it
     does not recognize.
   * It MUST reject a request that omits the `iss` parameter or contains
     any parameter defined in this section more than once.

2. The application MUST actively authenticate the requester after it
   receives the request ({{approval}}). The request does not affect how
   the requester authenticates, which can be through an existing SSO
   configuration. The application MUST NOT use the `iss` value to
   retrieve metadata or redirect the browser before the verification in
   step 4 succeeds.

3. The requester selects the application tenant and provides the
   publisher tenant or the service if the request omits it. The
   application MUST NOT take the application tenant, client identifier,
   or redirect URI from the request. It MUST NOT select a different
   service in place of a `type` value that it does not support.

4. The application MUST verify the issuer identifier as described in
   {{discovery}} and tenant correspondence as described in {{evidence}}.

5. The application MUST NOT send a pushed authorization request until an
   administrator has approved the service ({{approval}}). The request
   cannot change the values that an existing approval covers
   ({{separate-approval}}).

Setup then continues as if the requester had started at the application.
The publisher authenticates the requester again after it accepts the
pushed authorization request ({{approval}}).

## Approval by Another Administrator {#separate-approval}

If the requester does not have the authority to approve the service at a
provider, another administrator can approve it there. Local policy can
also require this. The application obtains the approval before it sends
the pushed authorization request. The publisher obtains the approval
before it issues an authorization code or while the token response is
deferred ({{deferral}}).

A provider where another administrator approves the service MUST
actively authenticate the administrator for the approval and MUST
identify the requester to the administrator. If the administrator
approves the service before setup starts, the provider instead
identifies who can use the approval.

## Deferred Token Response {#deferral}

A publisher can need more time than the requester can wait, for example
to obtain approval from another administrator ({{separate-approval}}) or
to complete a check with a customer contact ({{contact}}). It can then
defer the token response as defined in
{{I-D.ietf-oauth-deferred-token-response}}. Support is OPTIONAL for both
parties. The authorization server indicates support with the
`deferred_token_response_supported` metadata parameter.

A client accepting deferral MUST include `completion_mode` set to
`deferred` at both PAR and redemption. If PAR requested deferral,
the server MAY issue a code while verification or approval is pending.
Otherwise it MUST complete both before issuing a code. It MUST NOT
issue a code if a check has failed.

The server validates and consumes the code at redemption
({{token-request}}). If either decision is still pending, it returns
a deferred response
({{Section 6.4 of I-D.ietf-oauth-deferred-token-response}}) and MUST
bind the deferral code to the client and transaction DPoP key. For
example:

~~~ http-message
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{
  "error": "authorization_pending",
  "deferral_code": "EXAMPLE_DEFERRAL_CODE",
  "expires_in": 259200,
  "interval": 300
}
~~~

The client polls the token endpoint as defined in
{{Section 6.5 of I-D.ietf-oauth-deferred-token-response}}. Each polling
request contains client authentication as described in {{par}} and a
DPoP proof for the same key.

The authorization server MUST NOT commit when the administrator approves
the service. It commits only while processing a polling request that it
receives after tenant verification and approval are complete. It MUST
then perform the rechecks and the atomic commit described in
{{token-request}} before it returns the token response
({{token-response}}). A request that the client abandons therefore
changes no configuration.

The error codes in
{{Section 6.6 of I-D.ietf-oauth-deferred-token-response}} apply to
polling requests. The following rules apply to the conditions defined in
this document:

* The authorization server returns the `access_denied` error code if
  approval is denied, or if tenant verification or a recheck fails. It
  MUST NOT reveal which check failed.
* If a server failure prevents a recheck or the commit, the
  authorization server responds with an HTTP 5xx status code, and the
  deferral code remains usable until it expires.

In this protocol, the resource owner is the customer that owns the
publisher's tenant, and the administrator acts for the customer. This
has the following consequences for
{{Section 11.7 of I-D.ietf-oauth-deferred-token-response}}:

* The administrator's approval is the consent that the authorization
  server re-evaluates.
* The customer has no session at the authorization server. The end of a
  session of the requester or the administrator does not end the pending
  request.

If the approval at the application is no longer valid, the client MUST
stop polling and SHOULD cancel the request as described in
{{Section 8 of I-D.ietf-oauth-deferred-token-response}}.

# Connection Assertions {#access}

While a connection is active at the publisher, the application can
obtain an access token for it without an administrator. The application
signs a JWT for its own tenant, called a connection assertion, and
presents it to the publisher's authorization server using the `jwt-pop`
grant type ({{Section 3 of I-D.mcguinness-oauth-jwt-grant-pop}}).
Support is OPTIONAL unless the service requires it.

The metadata described in {{discovery}} does not show that the publisher
accepts connection assertions, because the same values can apply to
other grant profiles.

A connection assertion identifies the application and its tenant. It
conveys no administrator authority and is not evidence of tenant
correspondence ({{evidence}}). The publisher MUST NOT use an assertion,
or an access token obtained with one, to establish, change, or restore a
connection or to lift a prohibition on setup ({{restoration}}).

Unless the service permits access to other resources ({{profiles}}), the
application can only read the publisher's tenant configuration
({{access-read}}).

The publisher evaluates an assertion against the connection that is
active in its own service records when the assertion is presented. An
application that received a successful token response can therefore use
an assertion to obtain another access token if the original one expires
before installation ({{recovery}}). If a connection is removed and set
up again with the same details, the publisher can also accept an
unexpired assertion that was signed before the removal. A service that
restricts access to one particular authorization needs an additional
binding.

## Assertion Format {#assertion}

A connection assertion is a signed JWT. The `typ` JOSE header parameter
MUST be set to `oauth-tenant-connection+jwt`, and the `alg` JOSE header
parameter MUST identify an asymmetric digital signature algorithm
({{par}}).

The JWT contains the following claims:

`iss`
: REQUIRED. The client identifier bound to the connection.

`sub`
: REQUIRED. The application's tenant identifier.

`tenant`
: REQUIRED. The same value as the `sub` claim.

`aud`
: REQUIRED. The issuer identifier of the publisher's authorization
  server, as a single string.

`aud_tenant`
: REQUIRED. The publisher's tenant identifier.

`resource`
: REQUIRED. The URL of the one protected resource at the publisher that
  the application will access ({{RFC8707}}), as a single string.

`authorization_details`
: REQUIRED. The complete `authorization_details` array approved for the
  connection ({{RFC9396}}), unchanged. This claim limits the assertion
  to one connection.

`iat`
: REQUIRED. The time at which the assertion was issued.

`exp`
: REQUIRED. The time at which the assertion expires. This time MUST be
  within 300 seconds of issuance.

`jti`
: REQUIRED. A unique identifier for the assertion.

`cnf`
: REQUIRED. The confirmation claim. It contains only the `jkt` member,
  whose value is the thumbprint of the application's DPoP key
  ({{Section 2.1 of I-D.mcguinness-oauth-jwt-grant-pop}}).

As in {{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}},
the top-level `tenant` and `aud_tenant` claims identify the sender's
tenant and the recipient's tenant. The nested authorization details keep
the approved roles, so the two values are exchanged there.

Payroll signs the following claims to call the identity provider:

~~~ json
{
  "iss": "https://payroll.example/clients/P42",
  "sub": "P42",
  "tenant": "P42",
  "aud": "https://login.example",
  "aud_tenant": "A17",
  "resource": "https://login.example/tenant-configuration",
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

The application sends a token request with a DPoP proof for the key
identified in the `cnf` claim and with the following parameters:

`grant_type`
: REQUIRED. The value is `urn:ietf:params:oauth:grant-type:jwt-pop`.

`assertion`
: REQUIRED. The connection assertion.

`resource`
: REQUIRED. The value of the `resource` claim in the assertion
  ({{RFC8707}}). The request MUST contain exactly one `resource`
  parameter, although {{RFC8707}} permits several.

The application MUST NOT include the `authorization_details`, `scope`,
or `client_id` parameter or separate client authentication. A DPoP proof
does not protect the integrity of the request parameters
({{Section 11.7 of RFC9449}}), so the assertion contains the requested
resource. The signature on the assertion authenticates the client. The
connection authorizes use of this grant type without separate
registration for the client.

## Assertion Processing {#assertion-processing}

The authorization server MUST perform the checks in
{{Section 3.2 of I-D.mcguinness-oauth-jwt-grant-pop}}. It MUST also
complete the following checks before issuing an access token:

1. The `typ` value is correct, and exactly one active connection matches
   the `iss`, `tenant`, and `aud_tenant` claims and the entire
   `authorization_details` claim. Until the signature is verified, these
   values serve only to select the connection.
2. The signature is valid under the keys from the registration of the
   client bound to that connection ({{client}}). No other key source is
   used.
3. The claims meet the following conditions:

   * The `sub` claim equals the `tenant` claim and differs from the
     `iss` claim.
   * The `aud` claim is the authorization server's own issuer
     identifier.
   * The `cnf` claim contains only the `jkt` member.
   * The `resource` claim is a single string.

4. The `iat` value is not in the future, and the `exp` value has not
   passed, allowing for clock skew. The `exp` value is later than the
   `iat` value by at most 300 seconds, regardless of clock skew.
5. The client still has permission for its tenant and the service type
   ({{client}}).
6. The `resource` parameter exactly matches the `resource` claim
   ({{Section 6.2.1 of RFC3986}}), and the specification that defines
   the service allows the application to access that resource.
7. The `jti` value has not already been accepted from this `iss`. The
   check and the recording of the value are atomic.

A failed request, including one that results in a nonce challenge, does
not consume the `jti` value. The authorization server retains each
accepted `jti` value until the assertion expires, allowing for clock
skew.

## Token Response {#assertion-response}

The token response has the parameters and restrictions defined in
{{token-response}}, except that the access token is valid only at the
requested `resource`, for this client and connection. The authorization
server MUST bind the access token to the DPoP key identified in the
`cnf` claim.

## Token Error Response {#assertion-error}

If the request fails, the authorization server returns an error response
as defined in {{Section 5.2 of RFC6749}} and
{{I-D.mcguinness-oauth-jwt-grant-pop}}. The following error codes apply
to the conditions defined in this document:

`invalid_request`
: A required parameter is missing, the request contains more than one
  `resource` parameter, even with identical values, or the request
  contains the `authorization_details`, `scope`, or `client_id`
  parameter or client authentication.

`invalid_dpop_proof`
: The DPoP proof is invalid.

`invalid_grant`
: The assertion is invalid or was already used, no active connection
  matches it, or the client no longer has permission. The restriction on
  the `invalid_grant` error code in {{token-error}} also applies here.

`invalid_target`
: The assertion is valid, but the `resource` parameter does not match
  the `resource` claim, or the service does not allow the application to
  access that resource.

If the authorization server is unable to complete a check because of a
server failure, it responds with an HTTP 5xx status code.

If the authorization server returns the `use_dpop_nonce` error code, the
application can retry the request with the supplied nonce and a new DPoP
proof for the same key. It can reuse the assertion if it has not
expired.

## Reading the Configuration of a Connection {#access-read}

If the publisher accepts connection assertions, the application can read
the configuration that the publisher committed while the connection is
active there. The `resource` value is the URL of the tenant
configuration endpoint. The request, response, and errors are as defined
in {{read}}.

The application MUST verify that the `type` value and both qualified
tenant identifiers match its service record or, when completing
installation, the approved setup transaction. A match applies only to
the returned values.

Except when completing installation as described in {{recovery}}, the
application MUST NOT change its configuration based on the response.
Resolving a difference requires a new authorization.

# Single Sign-On {#sso}

This section defines two services for single sign-on (SSO), one using
SAML 2.0 and one using OpenID Connect. Support for each service is
OPTIONAL. The publisher acts as the identity provider. Both services
permit first contact ({{contact}}).

## Existing SSO Configurations {#sso-configurations}

An SSO configuration is any configuration that enables single sign-on
between two tenants, with any sign-in protocol. It can be a connection
established as described in this section, or be created manually or by a
profile. A disabled configuration still counts, but password login does
not.

Each provider MUST reject setup if the tenants already have any SSO
configuration. The only exceptions are an identical retry ({{retry}})
and an update ({{update}}) of an active connection established under
this section, even if only the publisher has committed it. Otherwise,
the conflicting configuration has to be removed first, wherever it
exists ({{sso-disable}}).

The application checks before PAR, redemption, each poll and
installation. The publisher checks at authorization and at commit.
A conflict yields `access_denied` at authorization or polling and
`invalid_grant` at redemption.

Each provider identifies the peer tenant of an existing SSO
configuration by the tenant and entity identifiers recorded for it. If
these are inconclusive, the provider treats the configuration as a match
unless a local administrator confirms that it belongs to another tenant.
An SSO configuration with a third tenant does not by itself prevent
setup.

Application tenants MAY share a SAML service provider entity identifier,
metadata, ACS locations, or an OAuth client identifier ({{client}}).
Each validated assertion or ID Token still selects exactly one SSO
configuration:

* Each provider MUST reject a configuration that would let one assertion
  or ID Token select several SSO configurations, including disabled
  ones. Otherwise, disabling one of them at the publisher might not stop
  sign-in, because another would still match.
* When the application initiates sign-in for a specific application
  tenant, it MUST reject an assertion or ID Token that selects an SSO
  configuration of another application tenant.

## SAML 2.0 {#saml}

This service is identified by the type
`urn:ietf:params:oauth:tenant-connection:saml`. The application acts as
the SAML service provider, and the publisher acts as the SAML identity
provider.

### Example Flow {#saml-flow}

For the connection in {{overview-example}}, the flow in {{fig-flow}} is
as follows:

1. Payroll requests the service. The authorization details contain its
   SAML entity identifier and metadata URL.
2. The identity provider retrieves the metadata. Payroll's operator has
   confirmed that each metadata URL serves one tenant. The identity
   provider selects the ACS locations from the metadata, obtains
   approval, and commits when Payroll redeems the code.
3. Payroll retrieves the configuration. It contains the identity
   provider's entity identifier and metadata URL, and the selected ACS
   locations.
4. Payroll verifies the configuration and the identity provider's
   metadata. After an administrator confirms the result, Payroll
   installs it.

{{example}} shows the complete HTTP exchange.

### Authorization Details {#saml-details}

The authorization details object contains the following additional
string members:

`sp_entity_id`
: REQUIRED. The entity identifier of the service provider.

`sp_metadata_uri`
: REQUIRED. The HTTPS URL of the service provider's metadata document.

The following is an example of the decoded `authorization_details`
parameter:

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

### Configuration Response {#saml-response}

The configuration response ({{config-response}}) contains the following
additional members:

`idp_entity_id`
: REQUIRED. A string containing the entity identifier of the identity
  provider.

`idp_metadata_uri`
: REQUIRED. A string containing the HTTPS URL of the identity provider's
  metadata document.

`acs_locations`
: REQUIRED. A nonempty array of distinct strings, each of which is the
  exact HTTPS URL of an ACS location. The array MUST contain every
  location that the identity provider registered for this connection and
  no others. The order has no meaning, but it MUST be the same in every
  response, because arrays are compared in order ({{details}}).

The following is an example of the content of the response:

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:saml",
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17",
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17",
  "acs_locations": ["https://payroll.example/acs/P42"]
}
~~~

### Metadata Validation {#saml-validation}

The publisher validates the service provider's metadata when it verifies
tenant correspondence ({{evidence}}). The application validates the
identity provider's metadata when it validates the configuration
response.

Each provider MUST do the following:

* Verify the peer's metadata and select exactly the named entity and
  role ({{SAML2-METADATA}}).
* Verify the keys, identifiers, and endpoints for the operator and
  tenant ({{tenant-substitution}}).

The service provider's origin is the application origin, and the
identity provider's origin is the origin of the authorization server's
issuer identifier. An entity identifier that is not an HTTPS URL at the
peer's origin requires an independently trusted federation record or a
verified mapping.

A SAML certificate MUST NOT be used to verify OAuth tokens.

### Metadata Refresh and Key Rotation {#saml-refresh}

While a connection is active, the following requirements apply to a
provider that uses keys from the peer's metadata:

* It MUST attempt to retrieve the metadata again from the approved URL
  at least every 24 hours, or sooner if the metadata expires (Section
  4.3.1 of {{SAML2-METADATA}}). It validates the metadata as described
  in {{saml-validation}} and {{metadata-refresh}}. HTTPS authenticates
  the metadata, and an XML signature on it is OPTIONAL.
* It SHOULD also do so when it cannot verify a signature, and MUST limit
  how often this occurs.
* It MUST stop using keys that the new metadata no longer contains.
* If retrieval fails, it can verify signatures with the earlier metadata
  until that metadata expires. It MUST NOT encrypt with a key from
  metadata that it retrieved more than 48 hours earlier, and MUST NOT
  omit encryption for this reason.

A provider MUST publish a new signing key at least 48 hours before using
it, and MUST be able to decrypt with an encryption key for at least 72
hours after removing it from its metadata. Neither requirement applies
if the earlier key is compromised.

### Assertion Consumer Service Locations {#acs}

The identity provider registers only exact HTTPS ACS locations that it
has verified for the requested application tenant. It MUST attribute
each location to that tenant using tenant-specific metadata or trusted
operator information.

This service uses only the HTTP POST binding (Section 3.5 of
{{SAML2-BINDINGS}}) for assertions. The identity provider MUST register
only locations that the service provider's metadata lists with this
binding.

Metadata is tenant-specific if its URL serves only that application
tenant. The identity provider establishes this in one of the following
ways:

* From trusted operator information, such as documentation of a separate
  URL for each tenant.
* By including the URL in a setup check ({{setup-checks}}).

Neither the presence of the URL in the request nor a tenant identifier
within the URL is sufficient.

Service provider metadata can list several ACS locations
(Section 2.4.4 of {{SAML2-METADATA}}). If shared metadata lists
locations for several tenants, the listing alone does not establish
which tenant a location serves. If no location qualifies,
setup fails because of insufficient evidence ({{evidence}}).

The registered locations can be a subset of the locations in the
metadata. The application MUST verify that its metadata lists each
location in `acs_locations` with the HTTP POST binding and that the
location serves the requested application tenant. Otherwise, the
application MUST reject the response.

The following requirements apply to assertions for this connection:

* The application MUST request and accept assertions only at the
  returned locations and only with the HTTP POST binding. If an
  authentication request contains an index, the metadata entry with that
  index MUST have this binding.
* The identity provider MUST send assertions only to a registered
  location and only with the HTTP POST binding. This applies whether the
  location and binding are determined by the authentication request or
  by the default in the metadata (Section 3.4.1 of {{SAML2-CORE}}). If
  they select another location or binding, the identity provider does
  not send an assertion. For example, the default location in shared
  metadata can serve another application tenant.

### Assertion Processing {#saml-processing}

Sign-in uses the Web Browser SSO profile (Section 4.1 of
{{SAML2-PROFILES}}), including the correction to its signature rules in
E26 of {{SAML2-ERRATA}}. The application MUST validate the assertion as
defined in that profile and in {{SAML2-CORE}}, and identify exactly one
tenant using the following values:

* the issuer,
* the service provider audience, and
* the receiving location that matches the validated recipient.

The metadata URL does not select an SSO configuration. Values can be
shared only while these three together select one SSO configuration. An
issuer that serves two application tenants therefore needs a distinct
audience or receiving location for each.

The identity provider MUST ensure that only the publisher tenant
authorized for an SSO configuration can cause it to issue assertions
that the application would accept for that configuration. This
requirement applies even to configurations established outside this
protocol. If tenants that share an issuer and signing key cannot be
isolated in this way, each tenant needs a distinct issuer, signing key,
or other independently verified routing value.

The application can still have an SSO configuration that the identity
provider has removed ({{state}}). The identity provider therefore
MUST NOT use the issuer, the service provider entity identifier, and an
ACS location of a removed configuration together in a configuration for
a different publisher tenant or application tenant, unless it has
verified one of the following:

* The application would reject the assertions of the new configuration
  for the removed one, for example because they are signed with a key
  that is not in the metadata for the removed configuration. This MUST
  remain true when either configuration's keys are rotated.
* The application no longer has the removed configuration.

This rule also applies to an ACS location that an update removes.

To apply this rule, the identity provider only needs to retain the two
tenants, these three values, and any restriction on signing keys. It can
delete the rest of the removed configuration.

## OpenID Connect {#oidc}

This service is identified by the type
`urn:ietf:params:oauth:tenant-connection:oidc`. The authenticated client
acts as the OpenID Connect Relying Party, and the publisher acts as the
OpenID Provider.

### Example Flow {#oidc-flow}

If Payroll and the identity provider use OpenID Connect instead of SAML,
the flow in {{fig-flow}} is as follows:

1. Payroll obtains approval of the exact issuer identifier, client
   identifier, and tenants, and requests the service.
2. The identity provider obtains approval and commits when Payroll
   redeems the code.
3. Payroll retrieves the configuration. It contains only values that
   Payroll already knows and has approved.
4. Payroll installs the configuration. No confirmation is needed if the
   original access token has not expired and Payroll's approval is still
   valid.
5. When a user signs in, the ID Token identifies both tenants.

This is the simplest use of the protocol. If one administrator is
authorized at both providers, it needs no deferred token response,
publisher-initiated setup, or connection assertions.

### Authorization Details {#oidc-details}

The authorization details object contains only the members defined in
{{details}}. The redirect URIs for sign-in are those in the trusted
client registration ({{client}}). The following is an example of the
decoded `authorization_details` parameter:

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:oidc",
    "tenant": "A17",
    "aud_tenant": "P42"
  }
]
~~~

### Configuration Response {#oidc-response}

The configuration response contains only the five members defined in
{{config-response}}. The following is an example of the content of the
response:

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:oidc",
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17"
}
~~~

### Approval and Installation {#oidc-approval}

Before sending the pushed authorization request, the application MUST
obtain explicit administrator approval ({{approval}}) of the exact
issuer identifier, client identifier, and both tenants. The application
MUST install only the approved configuration. This service permits
installation without confirmation under the conditions in {{install}}.

### Authentication Request and ID Token Processing {#oidc-processing}

Each sign-in uses the authorization code flow with PKCE and client
authentication. Before issuing an authorization code for sign-in, the
publisher MUST verify the following:

* An active SSO configuration that uses OpenID Connect exists for its
  issuer identifier, the client identifier, and the user's tenant.
* The `redirect_uri` parameter of the Authentication Request exactly
  matches a redirect URI in the trusted client registration.

Otherwise, the publisher MUST NOT issue an authorization code.

The client MUST use the issuer identifier verified during setup as the
Issuer Identifier for the OpenID Provider for this connection. The
client validates discovery metadata and ID Tokens as defined in
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}.

Each ID Token issued for sign-in MUST contain the following claims:

`tenant`
: The approved `tenant` value, as a stable identifier of a specific
  tenant (Section 2.2 of {{OIDC-ENTERPRISE}}).

`aud_tenant`
: The approved `aud_tenant` value, as a string. It has the same meaning
  as in a connection assertion ({{assertion}}).

The client MUST reject an ID Token if either claim is missing or does
not match the SSO configuration that the ID Token selects. The
`aud_tenant` claim does not select the configuration. It reveals a
difference between the providers, for example if only the publisher
removed a configuration and then created one for another application
tenant with the same client identifier.

The issuer identifier, client identifier, and publisher tenant MUST
together identify one SSO configuration. A publisher tenant therefore
needs a different client identifier for each application tenant. A
different redirect URI alone is not sufficient. The following table
shows the result of several requests made in order at one issuer:

| Publisher tenant | Application tenant | Client | Allowed |
| --- | --- | --- | --- |
| A17 | P42 | `payroll` | Yes |
| A66 | P99 | `payroll` | Yes |
| A17 | P99 | `payroll` | No, same issuer, client, and publisher tenant as row 1 |
| A17 | P99 | `payroll-P99` | Yes |

## User Attributes {#sso-attributes}

An application usually needs attributes of the users who sign in, such
as an email address. The publisher can use the following information to
configure them during setup:

* For SAML, the service provider's metadata SHOULD list the attributes
  in `RequestedAttribute` elements and use `isRequired` to mark those
  that the application cannot work without (Section 2.4.4.2 of
  {{SAML2-METADATA}}). It SHOULD also list the supported name identifier
  formats in `NameIDFormat` elements (Section 2.4.2 of
  {{SAML2-METADATA}}). If there are several `AttributeConsumingService`
  elements, the publisher uses the one that `isDefault` marks or lets
  the administrator choose.
* For OpenID Connect, the `scope` client metadata parameter
  ({{Section 2 of RFC7591}}) indicates which claims the client might
  request (Section 5.4 of {{OIDC-CORE}}). It does not indicate which
  claims the application requires.

This information does not authorize the release of an attribute. The
publisher MUST NOT release an attribute of a user through an SSO
configuration unless an administrator of the publisher has permitted it
for that configuration, for example when approving the service. This
applies to SAML assertions, ID Tokens, and UserInfo responses, even if
several SSO configurations share metadata or a client registration. A
change to the metadata or registration MUST NOT add to the attributes
that are released.

Providers configure attribute names and mappings separately. If a
required attribute cannot be released, the publisher can flag it for
the administrator before approval. Successful setup alone does not
establish compatible mappings.

## Existing Accounts {#accounts}

Setup MUST NOT by itself link an existing account. Linking requires
proof of account ownership or assignment by an application administrator
authorized to manage those bindings. One assignment can cover multiple
accounts. A binding MUST NOT authorize sign-in under another SSO
configuration unless independently established there.

* Identical retries, updates, and permitted metadata changes preserve
  bindings. This includes a setup after publisher-only removal if the
  application still has its active connection. Key rotation MUST NOT
  change approved entity identifiers or ACS locations.
* If the application removes an SSO configuration, existing accounts
  have to be linked again before their users can sign in through a later
  one, even with identical terms.
* If the application disables an SSO configuration, its bindings do not
  authorize sign-in until it is re-enabled ({{sso-enable}}).

Account creation and privileges require independent policy.

## Disabling Single Sign-On {#sso-disable}

When a provider disables or removes an SSO configuration, new sign-ins
that use it stop locally. The provider MUST cancel pending setup of SSO
between the same two tenants and apply any prohibition on new setup to
all methods of SSO between them, including SSO configurations
established by profiles. Existing sessions and credentials remain
subject to their own revocation rules.

A disabled SSO configuration still exists ({{sso-configurations}}). It
therefore prevents setup of both services defined in this section until
a local administrator removes or re-enables it. Removal does not lift
the prohibition created by disablement, even for the other service.

### Re-enabling Single Sign-On {#sso-enable}

A provider MAY allow a local administrator to re-enable a disabled SSO
configuration that was established as described in this section. The
provider MUST first do the following:

* Actively authenticate the administrator, verify the administrator's
  authority to configure the service, and obtain an explicit decision to
  re-enable the configuration. The decision also lifts the prohibition
  created by disablement.
* Recheck tenant correspondence, including the restriction on customer
  contacts ({{contact}}), and conflicts with other SSO configurations.
* At the publisher, verify that the client still has permission
  ({{client}}).
* Verify that the recorded identifiers, endpoints, and tenant
  assignments are unchanged, except as a metadata refresh permits
  ({{metadata-refresh}}).

Re-enabling does not restore invalidated grants or access tokens, or
change the state at the other provider.

# User Provisioning {#scim}

This section defines a service that lets one provider create and manage
users and groups at another using SCIM ({{RFC7643}}, {{RFC7644}}).
Support for this service is OPTIONAL. It permits first contact
({{contact}}).

The application is the SCIM client, and the publisher is the SCIM
service provider. If an identity provider supplies the users, the roles
are the reverse of those for SSO between the same two tenants:

| Service | Application | Publisher |
| --- | --- | --- |
| SSO | Payroll (`P42`) | Identity provider (`A17`) |
| User provisioning | Identity provider (`A17`) | Payroll (`P42`) |

The two connections are independent. Neither one requires the other or
grants authority for it, and a setup check made for one is not evidence
for the other ({{evidence}}). {{linked-setup}} shows how an
administrator can set up both in one browser session.

## Example Flow {#scim-flow}

If Acme's identity provider provisions users at Payroll, the flow in
{{fig-flow}} is as follows:

1. The identity provider verifies that Payroll's metadata contains the
   grant type and confirmation method that connection assertions need.
   It obtains local approval and requests the service.
2. Payroll obtains approval from an administrator who can manage the
   users and groups of `P42`, and commits when the identity provider
   redeems the code.
3. The identity provider retrieves the configuration, which contains the
   SCIM base URI. It verifies who operates that URI and installs the
   configuration after an administrator confirms it.
4. The identity provider uses a connection assertion to obtain an access
   token for the SCIM base URI, and manages users and groups. It
   obtains further access tokens in the same way.

## Authorization Details {#scim-details}

This service is identified by the type
`urn:ietf:params:oauth:tenant-connection:scim`. The authorization
details object contains only the members defined in {{details}}. In the
following example of the decoded `authorization_details` parameter,
Acme's identity provider requests access to Payroll:

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:scim",
    "tenant": "P42",
    "aud_tenant": "A17"
  }
]
~~~

## Administrator Authority {#scim-approval}

In addition to the requirements in {{approval}}, each provider MUST
verify the following:

* At the publisher, the administrator has authority to manage the users
  and groups of `tenant`.
* At the application, the administrator has authority to disclose the
  users and groups of `aud_tenant` to the publisher.

## Configuration Response {#scim-response}

The configuration response ({{config-response}}) contains the following
additional member:

`scim_base_uri`
: REQUIRED. A string containing the base URI of the SCIM service
  provider for `tenant` ({{Section 1.3 of RFC7644}}). The value is an
  absolute HTTPS URL and MUST NOT contain user information, a query
  component, or a fragment component. It MUST differ from the
  `tenant_configuration_endpoint` value of the publisher
  ({{discovery}}).

The following is an example of the content of the response:

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:scim",
  "application": "https://login.example",
  "aud_tenant": "A17",
  "issuer": "https://as.payroll.example",
  "tenant": "P42",
  "scim_base_uri": "https://payroll.example/scim/v2/P42"
}
~~~

If the origin of the base URI differs from that of `issuer`, the
application MUST verify, using trusted operator information that is
independent of the response, that the publisher's operator operates the
base URI. Otherwise, the application MUST reject the response. A change
to the base URI requires an update ({{update}}), which MUST preserve the
`id` values of existing users and groups and their association with the
connection.

Installation requires confirmation ({{install}}).

## Access to the SCIM Service Provider {#scim-access}

The application obtains access tokens for SCIM requests using connection
assertions ({{access}}). The publisher MUST accept them. Before sending
the pushed authorization request, the application MUST verify that the
publisher's metadata contains the values that {{discovery}} requires for
connection assertions. Otherwise, it MUST abort setup.

The value of the `resource` claim in the assertion ({{assertion}}) is
the exact `scim_base_uri` value. The access token is valid for the SCIM
endpoints under that URI ({{Section 3.2 of RFC7644}}). The publisher
MUST NOT accept it at the tenant configuration endpoint, and MUST NOT
accept an access token for that endpoint in a SCIM request. The
application MUST NOT send a SCIM request before it has installed the
configuration.

An access token is valid for at most 300 seconds ({{token-response}}).
During a long synchronization, the application obtains further access
tokens, each with a new assertion. If the publisher rejects a SCIM
request because the access token has expired (HTTP status code 401,
{{Section 7.1 of RFC9449}}), the application can repeat that request
with a new one.

For each SCIM request, the publisher MUST do the following:

* Verify the access token and its DPoP proof ({{Section 7 of RFC9449}}).
  It MUST NOT accept the access token as a bearer token.
* Restrict the request to the `tenant` of the connection, whatever the
  request URI or content identifies. The base URI can serve several
  tenants ({{Section 6 of RFC7644}}).
* Permit only operations on users and groups ({{Section 4 of RFC7643}})
  and retrieval from the service provider configuration endpoints
  ({{Section 4 of RFC7644}}). Access to any other resource type requires
  a separately defined service.
* Reject the following changes, unless an administrator with authority
  over the affected accounts and groups has explicitly permitted them
  for this connection. Approval of the service alone does not permit
  them:

  * Creating, changing, or deleting an account or group that is
    privileged before the operation or would be privileged after it,
    including a change to the membership of a privileged group.
  * Changing or deleting an account or group that was not provisioned
    through this connection ({{scim-accounts}}).

In a bulk request ({{Section 3.7 of RFC7644}}), the publisher MUST apply
these requirements to each operation. The publisher determines which
accounts and groups are privileged. It MUST consider the effects of
changes to attributes, such as `roles` and `entitlements`, and to group
memberships, including nested and dynamically calculated ones
({{Section 4.1.2 of RFC7643}}). It can further restrict the operations
and attributes that it permits. The connection gives the publisher no
access to users or groups at the application.

If a change is not permitted for this connection, the publisher MUST
respond to that operation with HTTP status code 403 and a SCIM error
response ({{Section 3.12 of RFC7644}}). The application SHOULD report
this to its administrator and SHOULD NOT automatically repeat the
operation.

## Provisioned Accounts {#scim-accounts}

The publisher MUST record the connection through which each account and
group was provisioned. They stay with that connection while the
publisher's service record is active, even if the application removes
the connection and sets it up again.

After the publisher disables or removes its service record, it MUST NOT
treat the earlier accounts and groups as provisioned through a new
connection, unless both qualified tenant identifiers are the same and an
administrator with authority over them explicitly decides this. Approval
of the service alone is not such a decision. The restrictions on
privileged accounts and groups still apply ({{scim-access}}).

If a create request fails with HTTP status code 409 because a value is
already in use ({{Section 3.3 of RFC7644}}), the application MUST NOT
treat this alone as evidence that the existing resource represents the
intended user or group.

Creating or updating a user does not link the account to an identity
used for SSO. Linking requires the same proof or assignment as for any
other account ({{accounts}}). The administrator who makes an assignment
is the one at the provider that has the accounts. That provider is the
publisher in the provisioning connection, but the application in the SSO
connection.

An assignment can cover all accounts provisioned through a connection,
for example by specifying that their `externalId` attribute contains the
subject identifier used for SSO. The following requirements apply to an
assignment that uses a SCIM attribute:

* The assignment MUST identify both the provisioning connection and the
  SSO configuration to which it applies.
* The value MUST NOT be used to bind an account if several accounts
  provisioned through the connection have it. SCIM does not ensure that
  `externalId` values are unique ({{Section 3.1 of RFC7643}}).
* The assignment MUST NOT bind a subject that is already bound to
  another account through the same SSO configuration, however that
  binding was established. An exception requires a separate decision by
  the administrator.
* A later change to the attribute MUST NOT add, change, or move the
  binding of an account that is already bound. Such a change requires
  new proof or a new assignment.

## Disabling Provisioning {#scim-disable}

When a provider disables or removes the connection, the application
stops sending SCIM requests, or the publisher rejects them
({{disable}}). This does not delete, deactivate, or change users,
groups, or sessions, and does not affect SSO. A disabled connection
cannot be re-enabled. Restoration requires a new setup
({{restoration}}).

# Workload Identity Provider Registration {#workload}

The publisher operates a workload identity provider. This OPTIONAL
service supplies the registration left open by
{{Section 6 of I-D.carleton-workload-authz-grant}}. A registration binds
one workload tenant (`tenant`) to one application tenant at the
application's authorization server. It grants no permissions and creates
no workload client or credential.

The application verifies both signed tenants before evaluating
permissions. This profile applies only to grants for these
registrations.

## Example Flow {#workload-flow}

If workloads in Acme's tenant `B9` at a build platform need access to
tenant `P42` at Payroll, the flow in {{fig-flow}} is as follows:

1. Payroll requests the service. The authorization details identify the
   authorization server that will accept grants for `P42`.
2. The build platform verifies that Payroll's operator designated that
   server, obtains approval, and commits when Payroll redeems the code.
3. Payroll retrieves the configuration, which contains the workload
   issuer. It verifies who operates the issuer and retrieves the
   issuer's metadata.
4. After an administrator confirms the result, Payroll retrieves the
   configuration again and installs it if it is unchanged.
5. A workload presents a grant signed by the workload issuer. Payroll
   verifies both tenants and applies its own authorization policy.

## Authorization Details {#workload-details}

This service is identified by the type
`urn:ietf:params:oauth:tenant-connection:workload`. The authorization
details object contains the following additional string member:

`authorization_server`
: REQUIRED. The issuer identifier ({{RFC8414}}), an HTTPS URL, of the
  application's authorization server that accepts workload authorization
  grants for `aud_tenant`.

The following is an example of the decoded `authorization_details`
parameter. Acme's workloads run in tenant `B9` of the workload identity
provider and need access to tenant `P42` of Payroll:

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-connection:workload",
    "tenant": "B9",
    "aud_tenant": "P42",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

## Tenant Verification and Approval {#workload-verification}

First contact is prohibited ({{contact}}), so each provider needs
ownership evidence. Each provider MUST verify that its administrator is
authorized to establish workload trust between these two tenants. It MAY
require additional evidence of the assignment. An SSO configuration
establishes neither workload trust nor authority to approve it.

The publisher MUST verify that the application designated the
`authorization_server` value for `aud_tenant`:

* The authenticated pushed authorization request is sufficient if the
  issuer identifier has the application origin, and the client's
  registration or the publisher's policy records that the operator
  permits the client to designate authorization servers.
* Otherwise, the publisher uses a trusted mapping, or confirms the
  application, tenant, and server with a previously verified customer
  contact. The restrictions on contacts in {{contact}} apply.

For a per-tenant issuer, the publisher MUST also verify that the
operator assigned that exact issuer identifier to `aud_tenant`, using
trusted operator information or a customer contact. Neither the pushed
authorization request nor the origin establishes this assignment.

In the example, the publisher's trusted operator information for Payroll
maps `P42` to `https://as.payroll.example`, which is outside the
application origin.

The application completes its checks before PAR, and both providers
recheck before they commit. If a check by the publisher fails, it
returns `access_denied` at the authorization endpoint or in response to
a polling request, and `invalid_grant` at redemption.

## Configuration Response {#workload-response}

The configuration response ({{config-response}}) contains the following
additional member:

`workload_issuer`
: REQUIRED. A string containing the issuer identifier, an HTTPS URL, of
  the workload identity provider that signs grants for `tenant`. This
  is the workload issuer. It can be the same as `issuer`.

The following is an example of the content of the response:

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:workload",
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://build.example",
  "tenant": "B9",
  "workload_issuer": "https://workloads.build.example"
}
~~~

Each connection has one workload issuer. The publisher MUST return it
only if `tenant` identifies the same tenant there and at `issuer`.

If the issuers differ, the application MUST verify that the same
operator runs both before retrieving workload metadata. It MUST use
trusted information independent of the response and reject the response
if verification fails.

The application retrieves the metadata of the workload issuer using the
procedure in {{discovery}}, including the fallback to OpenID Connect
discovery. The metadata MUST contain an `issuer` exactly matching
`workload_issuer` and a `jwks_uri`. No other metadata checks from
{{discovery}} apply.

## Installation {#workload-install}

The application MUST verify the `type` value and both qualified tenant
identifiers and bind the configuration to the requested authorization
server. After confirmation ({{install}}) and immediately before
installation, the application MUST repeat the configuration request and
verify that the result is unchanged. Otherwise, the application could
install trust in an issuer that the publisher has just withdrawn. If the
access token has expired by then, the application needs a new setup
unless the publisher accepts connection assertions ({{recovery}}).

Each registration binds a source to a target:

* The source consists of the verified workload issuer, the `jwks_uri`
  value from its metadata, and the workload tenant.
* The target consists of the issuer identifier of the application's
  authorization server and the exact application tenant.

Only the `jwks_uri` value can change without a new authorization, as
described in {{metadata-refresh}}.

## Workload Authorization Grants {#workload-grants}

### Grant Contents

The workload identity provider MUST include the following signed
claims in every grant for the registration, even if the issuer or the
recipient serves only one tenant:

* `iss` identifies the workload issuer.
* `tenant` identifies the approved workload tenant
  (Section 2.2 of {{OIDC-ENTERPRISE}}).
* `aud_tenant` identifies the approved application tenant.

While a registration relies on an issuer, a `tenant` claim in any grant
that the issuer signs for that authorization server MUST identify the
tenant for which the grant is signed. The issuer MUST NOT let a workload
or tenant choose the value.

These requirements are stricter than
{{Section 6.3 of I-D.carleton-workload-authz-grant}}, which does not
require `aud_tenant` and needs no tenant claim from an issuer that
serves only one tenant. With both claims required, the application does
not have to establish how many tenants an issuer serves.

The following is an example of the claims that select the registration
in {{workload-response}}. The other claims of the grant are omitted:

~~~ json
{
  "iss": "https://workloads.build.example",
  "tenant": "B9",
  "aud": "https://as.payroll.example",
  "aud_tenant": "P42"
}
~~~

### Grant Validation {#workload-validation}

Before issuing an access token, the application's authorization server
applies all checks in {{Section 6 of I-D.carleton-workload-authz-grant}}
and the following rules. It does not treat routing hints supplied by the
caller as evidence of either tenant.

1. The authorization server verifies that it is the audience of the
   grant and verifies the signed issuer.
2. The authorization server MUST reject a grant if `tenant` is absent
   or does not exactly match the registered workload tenant.
3. The authorization server MUST reject a grant that does not contain
   the `aud_tenant` claim, even if only one registration matches the
   source. The signed `aud_tenant` value MUST match the tenant of the
   requested resource and any tenant that the authorization server
   selects independently.
4. The authorization server MUST find exactly one active registration
   for the source and target. If the match is missing, conflicting, or
   ambiguous, it returns the `invalid_grant` error code. It evaluates
   permissions only in that tenant and MUST NOT retry a failed grant
   against another tenant's registration.

For example, the authorization server rejects the grant shown above for
a resource in Payroll tenant `P99`, even if `B9` also has a registration
for `P99`.

### Application Tenant Identifiers

A grant identifies the recipient by its `aud` and `aud_tenant` claims
and does not contain the application origin. The application's
authorization server MUST ensure that each `aud_tenant` value identifies
exactly one application tenant under its issuer identifier, across all
application origins. It MUST NOT reassign that value to another tenant,
even after the removal of every registration that uses it. Applications
that share an authorization server can use distinct tenant identifiers
or separate issuer identifiers.

## Disabling and Replacing Registrations {#workload-disable}

Each provider can disable a registration locally ({{disable}}). The
publisher stops issuing grants for a registration that it disables. The
application's authorization server MUST check the status of the
registration for every grant and reject grants for registrations that
the application has disabled. Other registrations and SSO configurations
are unaffected.

Replacement of a disabled registration requires an explicit decision to
lift the local prohibition and a new setup ({{restoration}}).

An identical retry reuses the active registration ({{retry}}). An
active registration cannot otherwise be replaced.

To replace a disabled registration at commit, the client, authorization
details, issuer, workload issuer, and authorization server MUST all
remain unchanged.
Otherwise, the registration is removed first.

The application MUST reject a registration if a grant could also match
another active or disabled registration, other than the registration
being reused or replaced.

# Defining Additional Services {#profiles}

A service profile specifies:

* The roles, a distinct authorization details type, request members
  and configuration response members.
* The required evidence, permissions and first contact policy.
* Whether the publisher must accept connection assertions, and which
  resources and operations the application can access beyond
  configuration reads. Each resource MUST have its own identifier
  distinct from the configuration endpoint. A token for one MUST NOT be
  accepted at another.
* Which values an update can change, if any ({{update}}).
* Effects of disablement on the service, sessions and credentials, and
  conditions for re-enablement or restoration.

A profile that establishes SSO MUST specify how existing SSO
configurations are handled and MUST apply the prohibitions in
{{sso-disable}}.

A profile MAY permit installation without confirmation only if the
configuration response has no additional members ({{config-response}}).
Without explicit permission, the application obtains confirmation as
described in {{install}}. A profile can require another configuration
request after confirmation.

A profile MAY require an existing service. The profile then specifies
how to identify the service record, when to check it, and the effect of
its disablement, removal, or replacement. Neither such a dependency nor
control of a service record establishes tenant correspondence
({{evidence}}). Acceptance of an issuer, key, or configuration for one
service does not authorize another service.

# Security Considerations {#security}

The security considerations of {{RFC9700}}, {{RFC9126}}, {{RFC9396}},
{{RFC9449}}, and {{I-D.mcguinness-oauth-jwt-grant-pop}} apply. For
workload identity providers, the security considerations of
{{I-D.carleton-workload-authz-grant}} also apply. This
section describes additional considerations for tenant connections.

## Tenant Substitution {#tenant-substitution}

An administrator employed by a managed service provider can have valid
credentials for unrelated customers at both providers. The following
checks help prevent a connection between tenants of different customers:

* Independent verification ({{evidence}}) helps detect such a request. A
  check with a customer contact does not help if the contact is the same
  person. A provider rejects a contact whom it has identified as the
  requester or administrator ({{contact}}), but it cannot always detect
  that two accounts belong to one person.
* The permission check at the PAR endpoint ({{par}}) prevents a client
  from acting for a tenant that it is not authorized to represent.

A shared hostname, or a key in metadata that a tenant can edit, does not
prove control of an identifier or endpoint. Each provider MUST verify
operator assignments, including independent verification of values
outside the peer's origin. {{metadata-refresh}} limits the changes that
a later metadata refresh can make.

## Browser and Token Security {#browser}

An attacker can send a user of the application a setup initiation
request ({{initiation}}) that names a publisher tenant controlled by the
attacker. If setup succeeded, users of that tenant could sign in to the
user's application tenant. The independent verification of tenant
correspondence by the application prevents this. The application MUST
NOT let the request change an existing connection, a pending
transaction, or a session, other than by authenticating the requester.

The client MUST bind the browser session, requester, approval, tenants,
issuer, client identifier, redirect URI, PKCE code verifier, and
approved terms to the transaction.

The same client and redirect URI can serve both setup and sign-in, and
both return an authorization code. The client MUST therefore bind each
authorization response to the purpose of the transaction that it
initiated. It MUST NOT process a response to a setup request as a
sign-in response, or a sign-in response as a response to a setup
request.

Approval of SSO using OpenID Connect does not limit which registered
redirect URI the client uses. Every redirect URI in the client
registration is trusted for every tenant that the client represents,
including one that is registered after approval. A deployment that needs
to separate the redirect URIs of application tenants can use a different
client identifier for each tenant.

Both providers MUST protect local actions against request forgery,
framing, and replay. Providers keep secrets and authorization responses
out of logs, referrers, and third-party content. An endpoint other than
the tenant configuration endpoint MUST NOT accept an access token issued
for setup.

## Separate Approval {#separate-security}

A requester does not need the authority to configure the service. A
malicious user, or an attacker who controls a user's account, can
therefore request a service and rely on an administrator to approve it
without examining it. The administrator did not start setup and knows
only what the provider displays. The provider therefore verifies tenant
correspondence before it asks for approval ({{evidence}}) and shows the
administrator who made the request ({{separate-approval}}).

A provider can notify administrators about a pending request. Following
a link in a notification MUST NOT by itself approve the request.
Providers SHOULD limit the number of pending requests for each tenant
and requester.

A deferral code can remain valid for days. The client protects it, and
the DPoP key to which it is bound, as described in
{{Section 11 of I-D.ietf-oauth-deferred-token-response}}.

## Connection Assertion Misuse {#assertion-security}

The keys that sign connection assertions can also sign client
assertions or other grants. An authorization server MUST
apply mutually exclusive validation rules to each kind of JWT that it
accepts ({{Section 3.12 of RFC8725}}). It MUST NOT accept a connection
assertion for client authentication or as a user or workload grant, and
MUST NOT accept any other JWT as a connection assertion. The `sub` claim
also distinguishes the two uses of a client's key: a client assertion
contains the client identifier, and a connection assertion contains a
tenant identifier.

One key can sign for many tenants. The signature then proves which
application acted, and that application alone determines the tenant. It
MUST sign an assertion only when acting for the tenant named in it and
MUST prevent one tenant from causing it to sign for another.

The component that signs an assertion can differ from the one that
redeems it. The `resource` claim prevents the redeeming component from
using the assertion for a resource that the signer did not choose.

An attacker who obtains a signing key can use every connection that
relies on the key until the publisher stops trusting it. The attacker
cannot create or change a connection using the key ({{access}}).

## Server-Side Request Forgery {#ssrf}

Providers retrieve metadata and keys from URLs that the peer supplies.
Both providers MUST use HTTPS and verify the certificate and host. For
each back-channel request, including a refresh, the provider does the
following:

* It checks the actual destination address after DNS resolution and
  excludes private, loopback, link-local, special-use, and
  infrastructure addresses unless they are separately provisioned.
* It does not follow redirects or send ambient credentials.
* It limits the duration of the request, the size of the response, and
  the resources used for decompression and parsing.

XML parsers disable external entities and references.

## Independent Provider State {#state}

A publisher can retain a configuration that the application never
installed, and it cannot tell whether installation succeeded.

Neither provider is notified when its peer disables or removes a
connection. A successful setup therefore does not guarantee that the
connection remains active at the peer, and disabling a service locally
cannot guarantee revocation there. When this matters, operators are
advised to coordinate removal directly.

Except for workload registration, the application can also install a
configuration that the publisher withdrew while confirmation was pending
({{install}}).

## Account Linking {#linking}

An attacker who controls a tenant at an identity provider could assert
the email address of another person's account at the application
(Section 5.7 of {{OIDC-CORE}}). If a new SSO configuration caused
existing accounts to be linked automatically, the attacker could take
over that account. The requirements in {{accounts}} prevent this.

Re-enabling an SSO configuration makes its account bindings usable
again. After a suspected compromise, operators are advised to review the
bindings first, because an attacker might have added some.

## User Provisioning {#scim-security}

An application that provisions users can create accounts, change group
memberships, and replace attributes that are used for account recovery,
such as an email address. An attacker who obtains a key that signs its
connection assertions can do the same without an administrator, until
the publisher disables the connection or stops trusting the key. The
changes remain after the connection ends. The restrictions in
{{scim-access}} protect privileged accounts and accounts from other
sources. Publishers SHOULD also permit only the operations and
attributes that the service needs.

While provisioning is disabled, the publisher does not learn that a user
has left, and the user's account remains active. Operators are advised
to deactivate such accounts by other means.

## Workload Trust {#workload-security}

{{Section 10 of I-D.carleton-workload-authz-grant}} describes the risk
of a registration created by the wrong organization. Independent tenant
verification ({{workload-verification}}) addresses that risk.

Two tenants of one customer are not necessarily the intended pair
({{evidence}}). Workload trust lets the application's authorization
server accept grants from agents in the workload tenant without user
interaction, subject to its authorization policy. Connecting the wrong
pair can therefore expose resources without any user noticing. For this
reason, each provider can require evidence of the permitted assignment
in addition to approval.

The application can verify who operates the workload issuer, but relies
on the publisher to ensure that `tenant` identifies the same tenant
there ({{workload-response}}). If it does not, workloads of another
customer could obtain access.

The following rules keep workload trust separate from other uses:

* The application's authorization server verifies the grant signature
  using only keys obtained from the registered key source and validates
  the grant as described in {{workload-validation}}.
* The application never forwards the access token issued for setup to
  that server.
* A workload registration conveys no authority to issue user grants, and
  a connection assertion is not a workload grant
  ({{assertion-security}}).

After a registration is disabled, the peer can continue to accept
outstanding grants until they expire. Access tokens, sessions, and
credentials remain subject to their own expiration and revocation rules.
Operators are advised to coordinate emergency removal directly with the
peer ({{state}}).

# Privacy Considerations

The use of PAR keeps tenant identifiers out of the authorization request
URL. Setup requires no user identifiers, and configuration responses
contain no lists of users or workloads.

Tenant identifiers can nevertheless reveal which customers use a
provider and allow a customer to be correlated across providers.
Providers SHOULD use opaque tenant identifiers, retain only the approved
terms and the evidence needed for audit, and discard transaction secrets
after use. Tenant identifiers and sign-in endpoints are disclosed only
to the parties that administer the connection.

After setup, user provisioning ({{scim}}) transfers personal data. The
application SHOULD send only the users, groups, and attributes that the
publisher needs.

A setup initiation request ({{initiation}}) can disclose the publisher's
tenant to the application, in a URL, before setup begins. The `tenant`
parameter identifies the tenant directly, but the publisher can omit it.
The `iss` parameter also identifies the tenant if the issuer is a
per-tenant issuer. The following requirements limit this disclosure:

* The publisher MUST send this request only when the requester chooses
  to connect the application.
* The application SHOULD keep the parameters out of logs.
* The application SHOULD suppress the `Referer` header field, for
  example by including `Referrer-Policy: no-referrer` in its response
  ({{Section 4.2.4 of RFC9700}}).

# IANA Considerations

## OAuth URI Registration

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers them, the
values are provisional.

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:saml`
* Common Name: Tenant Connection Authorization for SAML Single Sign-On
* Change Controller: IETF
* Specification Document(s): {{saml}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:oidc`
* Common Name: Tenant Connection Authorization for OpenID Connect Single
  Sign-On
* Change Controller: IETF
* Specification Document(s): {{oidc}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:scim`
* Common Name: Tenant Connection Authorization for User Provisioning
* Change Controller: IETF
* Specification Document(s): {{scim}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:workload`
* Common Name: Tenant Connection Authorization for Workload Identity
  Provider Registration
* Change Controller: IETF
* Specification Document(s): {{workload}} of this document

## OAuth Authorization Server Metadata Registration

IANA is requested to register the following parameter in the "OAuth
Authorization Server Metadata" registry established by {{RFC8414}}.
Until IANA registers it, the parameter name is provisional.

{: spacing="compact"}
* Metadata Name: `tenant_configuration_endpoint`
* Metadata Description: URL of the tenant configuration endpoint
* Change Controller: IESG
* Specification Document(s): {{discovery}} and {{read}} of this document

## OAuth Dynamic Client Registration Metadata Registration

IANA is requested to register the following parameter in the "OAuth
Dynamic Client Registration Metadata" registry established by
{{RFC7591}}. Until IANA registers it, the parameter name is provisional.

{: spacing="compact"}
* Client Metadata Name: `initiate_tenant_connection_uri`
* Client Metadata Description: URL at which the client accepts requests
  to start the setup of a tenant connection
* Change Controller: IESG
* Specification Document(s): {{initiation}} of this document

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
  clients that use connection assertions
* Fragment identifier considerations: N/A
* Additional information: N/A
* Person & email address to contact for further information: Karl
  McGuinness, public@karlmcguinness.com
* Intended usage: COMMON
* Restrictions on usage: None
* Author: Karl McGuinness, public@karlmcguinness.com
* Change controller: IETF

--- back

# Example of Single Sign-On Setup Using SAML {#example}

This appendix is non-normative. It shows the complete exchange for the
example in {{saml-flow}}. Payroll uses a client registered for
`P42` and SAML service provider values specific to `P42`. {{client}} and
{{sso-configurations}} describe how these values can be shared.

Neither provider has an SSO configuration between these tenants. Each
provider combines its own customer record with independent onboarding
evidence for the peer tenant ({{evidence}}). For example, the
publisher's records establish that Acme owns both `A17` at the publisher
and `P42` at `https://payroll.example`. Payroll's application catalog
lists `https://login.example` as an issuer that serves several tenants.

Line breaks and indentation in form bodies, request targets, and the
`Location` header field are for display purposes only. Assertions,
proofs, codes, and access tokens are abbreviated. The `Content-Length`
values exclude the added whitespace.

## Pushed Authorization Request

Payroll authenticates Acme's administrator and obtains approval for SSO
using SAML. It sends the array in {{saml-details}} as a single form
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

The authorization server authenticates the requester, who is also the
administrator of `A17`. The administrator approves SSO using SAML for
Payroll tenant `P42`.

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

The authorization server commits the connection and issues an access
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
  "type": "urn:ietf:params:oauth:tenant-connection:saml",
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17",
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17",
  "acs_locations": ["https://payroll.example/acs/P42"]
}
~~~

Payroll checks both qualified tenant identifiers and the ACS location,
verifies the identity provider's SAML metadata, and obtains local
confirmation. It then repeats the local checks and installs the
configuration.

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
with its service record. If an administrator at the identity provider
had disabled the connection, the server would return `invalid_grant`.

## Error Response

If Payroll requests `P99` as the `aud_tenant` value, the authorization
server rejects the pushed authorization request, because this client has
permission to represent only `P42`:

~~~
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{
  "error": "invalid_authorization_details"
}
~~~

# Further Setup Examples

## Reusing Ownership Evidence {#ownership-example}

Acme subscribes to Payroll and an identity provider. Payroll verifies
ownership of `P42` during onboarding. The identity provider does the
same for `A17`. Each independently consults a directory authoritative
for both assignments. Each records the exact operator, tenant, customer,
source, validity and covered purposes. The directory also distinguishes
Payroll's application origin from its authorization server issuer.

The directory covers SSO and provisioning. When the roles reverse, each
provider rechecks the assignments for the new roles and identifiers,
including the issuer for provisioning. Each obtains fresh approval for
provisioning. If the directory covered only SSO, neither could reuse its
answer for provisioning.

## First Contact {#first-contact}

In this variation, neither provider has a record for the peer tenant.
The requester is also the administrator at both providers, which rely on
first contact ({{contact}}):

1. Payroll actively authenticates the administrator and obtains
   approval. It asks the customer contact it verified for `P42` when
   Acme subscribed, who is not the administrator, whether `A17` at
   `https://login.example` belongs to Acme. The customer contact checks
   directly with the identity provider outside the initiating browser.
2. If the check succeeds, Payroll pushes the request shown above.
   Otherwise it sends no request.
3. The identity provider actively authenticates the administrator.
   Before approval, it confirms through its verified customer contact
   for `A17`, who is also not the administrator, that `P42` at Payroll
   belongs to Acme. On failure, it returns the `access_denied` error
   code and does not commit any configuration.
4. The administrator approves SSO using SAML at the identity provider.

## SSO Followed by User Provisioning {#linked-setup}

In this example, one person is the requester and the administrator at
both providers, and sets up SSO and then user provisioning in one
browser session. Because the roles are reversed ({{scim}}), these are
two separate setups:

1. After Payroll installs the SSO configuration, it offers to receive
   users from the identity provider. The administrator accepts.
2. Payroll, which is the publisher for provisioning, redirects the
   browser to the `initiate_tenant_connection_uri` value registered for
   the identity provider's client ({{initiation}}):

   ~~~ http-message
   GET /connection/start?iss=https%3A%2F%2Fas.payroll.example
     &tenant=P42
     &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Ascim
     HTTP/1.1
   Host: login.example
   ~~~

3. The identity provider, which is now the application, actively
   authenticates the administrator, who selects `A17`. It verifies
   Payroll's issuer identifier and that the two tenants correspond.
   Ownership evidence can be the same as for SSO if it covers
   provisioning, but a setup check made for SSO cannot be reused
   ({{setup-checks}}). The administrator approves provisioning.
4. The identity provider pushes the request shown in {{scim-details}}
   to Payroll. Payroll actively authenticates the administrator, makes
   its own checks, and obtains approval.
5. The identity provider retrieves the configuration shown in
   {{scim-response}}. The administrator confirms it, and the identity
   provider installs it.

If the second setup fails or is abandoned, SSO is not affected.

# Relationship to FastFed {#fastfed-comparison}

FastFed {{FASTFED}} also automates the setup of SSO and user
provisioning, and requires the confirmation of an administrator at both
providers. It additionally defines provider discovery, the negotiation
of capabilities, and a common format for attribute requirements. This
protocol differs in the following ways:

* Each provider verifies that the two tenants belong to the same
  customer, and can reuse the evidence within its original scope.
* Each service has its own authorization and lifecycle. A FastFed
  handshake (Section 7.2 of {{FASTFED}}) can configure several services
  within one federation relationship.
* The protocol is not limited to SSO and user provisioning. For example,
  it can establish trust in a workload identity provider.
* The application can use connection assertions ({{access}}) for later
  access to specific resources. The publisher accepts them only while
  the connection is active, and limits access to what the service
  permits.
