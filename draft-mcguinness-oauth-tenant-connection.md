---
title: "Tenant Connection Authorization Using OAuth 2.0"
abbrev: "Tenant Connection Authorization"
category: std
docname: draft-mcguinness-oauth-tenant-connection-latest
submissiontype: IETF
number:
date:
v: 3
pi:
  tocdepth: 2
area: "Security"
workgroup: "Web Authorization Protocol"
keyword:
 - federation
 - SAML
 - OpenID Connect
 - SCIM
 - workload identity
 - bootstrap
 - OAuth
venue:
  group: "Web Authorization Protocol"
  type: "Working Group"
  mail: "oauth@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/oauth/"
  github: "mcguinness/draft-mcguinness-oauth-tenant-connection"
  latest: "https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html"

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
  RFC7591:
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
  I-D.carleton-workload-authz-grant:
  I-D.ietf-oauth-deferred-token-response:
  I-D.ietf-oauth-identity-assertion-authz-grant:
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
  RFC7521:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
        org: Amazon
    date: 2020-10-07

--- abstract

This document defines an OAuth 2.0 protocol for connecting two tenants
of the same customer. Each connection authorizes one service for one
pair of tenants. An administrator at each provider approves the service.
A provider can also require independent evidence of common ownership.

One provider requests the service using Rich Authorization Requests and
retrieves the approved configuration from the other. For services that
authorize access to protected resources after setup, the requesting
provider then obtains access tokens using the client credentials grant
or a signed JWT assertion. Each request names the connection.

This document defines services for single sign-on with OpenID Connect
or SAML 2.0, user provisioning with the System for Cross-domain Identity
Management (SCIM), API access without a user, and registration of a
workload identity provider.

--- middle

# Introduction

An organization can have a separate administrative domain, or tenant,
at each of several online services. To enable services such as single
sign-on (SSO) and user provisioning, the providers need to identify the
organization's tenants and agree on the configuration of each service.

Administrators typically configure each provider separately. Even with
federated credentials, they often copy issuer identifiers, endpoints,
and client identifiers between providers. An error at either provider
can give users of one tenant access to another customer's resources.

An application can serve many customers through a single OAuth 2.0
client. Registration of the client does not establish which tenants
are to be connected or which services the customer has authorized
between them.

This document defines a protocol for authorizing a connection between
two tenants of the same customer. One provider, the application, uses
the OAuth 2.0 authorization code grant {{RFC6749}} to request a service
from the other provider, the publisher. The application identifies the
service and both tenants using Rich Authorization Requests {{RFC9396}}.
It uses the resulting access token to retrieve the approved
configuration from the publisher. For user provisioning and API
access, it then obtains access tokens using the client credentials grant
or a signed assertion and names both tenants in each request
({{access}}).

A connection covers one service. An administrator at each provider
approves the service for the specified pair of tenants. SSO and user
provisioning require separate approvals even when the same person
configures both. Each provider can disable a connection independently
({{lifecycle}}).

Except for API access ({{api-access-permission}}), the protocol
assumes that the publisher already has permission from the application
operator for the client to represent the application tenant
({{client}}). The application must already know the publisher's
operator and be able to verify the publisher's issuer identifier
({{discovery}}).

Approval at both providers does not establish that the same customer
owns both tenants ({{tenant-substitution}}). Either provider can
require independent evidence of ownership. Registration of a workload
identity provider always requires it ({{ownership}}).

## Scope {#scope}

This document defines authorization details types for SSO using OpenID
Connect or SAML 2.0 ({{sso}}), user provisioning using the System for
Cross-domain Identity Management (SCIM) ({{scim}}), API access without a
user ({{api-access}}), and registration of workload identity providers
({{workload}}). Providers implement the roles and services they need.
{{profiles}} describes how to define additional services.

FastFed {{FASTFED}} also automates setup of SSO and user provisioning
and requires administrator confirmation at both providers. A single
FastFed handshake can configure several services within a federation
relationship. This protocol gives each service its own approval and
lifecycle. The same exchange also covers other services, such as
registration of a workload identity provider.

The following are outside the scope of this document.

* Discovering a peer provider from an email address or domain.
* Establishing trust between provider operators. Trust between operators
  does not establish who owns their tenants.
* Connecting tenants that belong to different customers.
* Migrating existing SSO configurations or preserving account continuity
  across independently established SSO configurations.

# Protocol Overview {#overview}

The requester carries out setup in a browser, starting at the
application or following a publisher's link ({{initiation}}).
At each provider, an administrator approves the service. This can be
the requester, if authorized, or another administrator
({{separate-approval}}).

## Connecting Acme to Payroll {#overview-example}

Acme wants employees to sign in to its production tenant at Payroll
using their accounts at Login, its identity provider (IdP). Login and
Payroll are separate companies. Acme is a customer of both.

* **Payroll is the application.** It uses a confidential OAuth client
  to request SSO for `AcmeProd` and retrieve the approved configuration.
* **Login is the publisher.** It operates the authorization server for
  `AcmeStaff` and the protected endpoint that returns the configuration.

The examples use descriptive tenant identifiers for readability.
Providers treat these identifiers as opaque strings ({{comparison}}).

## Setup Flow {#setup-flow}

{{fig-flow}} shows setup for OpenID Connect. Payroll sends a pushed
authorization request (PAR) to Login and directs the browser there
for approval. Each provider **commits** when it makes its own
configuration effective.

~~~ ascii-art
Payroll                                                  Login (IdP)
Application (AcmeProd)                         Publisher (AcmeStaff)
    |                                                      |
    | Verify publisher and obtain local approval           |
    |                                                      |
    |-- Push SSO request for AcmeStaff and AcmeProd ------>|
    |<---------------------------------------- request_uri |
    |                                                      |
    |-- Send browser with request_uri -------------------->|
    |                   Verify tenants and obtain approval |
    |<--------------- Authorization code (through browser) |
    |                                                      |
    |-- Redeem code -------------------------------------->|
    |                            Commit SSO for AcmeStaff  |
    |<--------------------------------------- Access token |
    |                                                      |
    |-- Retrieve configuration with access token --------->|
    |<-------------------------------------- Configuration |
    | Verify configuration and commit for AcmeProd         |
~~~
{: #fig-flow title="Setting Up Single Sign-On for Acme"}

The access token lets Payroll read the configuration. It gives no
access to employee accounts. In this example, Payroll can commit without
further confirmation ({{completion}}).

The providers commit independently. If Payroll loses the token
response, Login may already have committed. Payroll abandons setup
and may have to wait before starting a new authorization ({{recovery}},
{{commit-deadlines}}).

Basic SSO needs no setup link ({{initiation}}), deferred token response
({{deferral}}), or access tokens after setup ({{access}}).

## Using a Connection {#using}

For SSO, Payroll checks each sign-in against the approved configuration.
For provisioning, the roles reverse. Login requests a separate
connection to provision users at Payroll ({{linked-setup}}).

| Token | How Login obtains it | What Login can do |
| --- | --- | --- |
| Setup | Redeem an authorization code | Read the approved SCIM configuration |
| Resource | Use the client credentials grant or a signed assertion, naming both tenants | Access the approved SCIM service |
{: #scim-tokens title="Access Tokens for Provisioning"}

Both access tokens are sender-constrained using Demonstrating Proof
of Possession (DPoP) {{RFC9449}}.
Disabling provisioning leaves SSO in place.

## Services and Provider Roles {#service-comparison}

| Service | Application | Publisher |
| --- | --- | --- |
| OpenID Connect | Relying Party | OpenID Provider |
| SAML 2.0 | Service provider | Identity provider |
| User provisioning | SCIM client | SCIM service provider |
| API access | OAuth client | Operates the authorization server and the protected resources |
| Workload | Operates the authorization server that accepts workload grants | Operates the workload identity provider |
{: #roles title="Provider Roles by Service"}

Each service uses the same setup requirements ({{prerequisites}})
and exchange ({{authorization}}). Either provider
can require ownership evidence. **Confirmation** is the application
administrator's acceptance of the returned configuration ({{completion}}).

| Service | Ownership evidence | Confirmation |
| --- | --- | --- |
| OpenID Connect ({{oidc}}) | Optional | Conditional |
| SAML 2.0 ({{saml}}) | Optional | Required |
| User provisioning ({{scim}}) | Optional | Required |
| API access ({{api-access}}) | Optional | Conditional |
| Workload ({{workload}}) | Required | Required |
{: #service-rules title="Setup Requirements by Service"}

## Requirements Notation

{::boilerplate bcp14-tagged}

## Terminology {#terminology}

OAuth terms follow {{RFC6749}}. "Authorization details type" follows
{{Section 2 of RFC9396}}.

Provider
: An online service that hosts tenants. Its operator is the organization
  that runs the service.

Application
: The provider that requests and retrieves the approved configuration,
  using a confidential OAuth client.

Publisher
: The provider that authorizes the request and supplies the approved
  configuration. It operates the authorization server used for setup and
  the tenant configuration endpoint ({{read}}).

Tenant
: A customer's administrative domain at a provider.

Qualified tenant identifier
: A tenant identifier together with the provider identifier that gives
  it meaning. Different providers can assign the same tenant identifier.
  During setup, the application uses its origin ({{client}}) and
  `aud_tenant`. The publisher uses its authorization server's issuer
  identifier and `tenant`.

Connection
: A trust relationship for one approved service between two tenants.

Setup
: One attempt to establish a connection, also called a transaction.
  It ends when the application commits or abandons it.
  Another attempt is a new setup and needs its own approval.

Trusted operator information
: Information about an operator or its tenant assignments from an
  authenticated source. The source is independent of the browser and of
  the messages exchanged during setup. It can cover one tenant or all
  tenants. A provider can reuse it within its scope while it remains
  valid.

Per-tenant issuer
: An issuer identifier that its operator assigned to one tenant. An
  issuer is treated as a per-tenant issuer unless trusted operator
  information shows that it serves several tenants.

Ownership evidence
: Evidence of which customer owns a tenant, independent of any
  particular setup. Identifying the operator alone is insufficient.

# Setup Requirements {#prerequisites}

## Registering the Application {#client}

A trusted registration supplies the client's origin, redirect URIs
and keys. The application origin comprises `https`, the lowercase host
and any non-default port, without a trailing slash.

The authorization server MUST bind each client identifier to exactly
one verified application origin and each origin to one operator. It
MUST reject clients representing multiple operators.

The server MUST verify the client's permission to represent the
requested tenant. The operator can authorize individual tenants or
all tenants it assigns. Permission for all tenants is given once for a
client identifier and covers future customers. Registration can limit
services ({{Section 10 of RFC9396}}).

The server obtains permission independently of the client through an
authenticated channel such as partner onboarding. Neither a tenant name
in `client_id` nor a Client ID Metadata Document alone grants permission.
{{api-access-permission}} defines an exception for API access.

### Client ID Metadata Documents {#client-document}

The RECOMMENDED client identifier is the URL of a Client ID Metadata
Document ({{I-D.ietf-oauth-client-id-metadata-document}}). Authorization
servers SHOULD support these documents. A stable URL can serve multiple
publishers without separate registration and multiple tenants subject
to {{oidc-clients}}. A new client requires new setup
({{connection-state}}).
Clients can also register in advance with or without a document.

The following requirements apply whenever the authorization server uses
a Client ID Metadata Document, including for a client that it registered
in advance:

* The application origin is the origin of the client identifier. The
  authorization server MUST verify this origin and its operator before
  retrieving the document, except as described in
  {{api-access-permission}}.
* The authorization server MUST reject the document if the redirect URIs
  or `jwks_uri` have another origin.
* The document MUST list `private_key_jwt` in
  `token_endpoint_auth_methods_supported`. The authorization server MUST
  reject a document that does not meet this requirement.

If the client uses a service that gives access to protected resources
({{access}}), `grant_types` in its registration MUST include
`authorization_code` and at least one of the following.

* `client_credentials`, to use that grant.
* `urn:ietf:params:oauth:grant-type:jwt-bearer`, to use connection
  assertions. The registration MUST then also list the grant profile in
  {{assertion-support}}.

If `grant_types` is omitted, only `authorization_code` applies
({{Section 2 of RFC7591}}). The authorization server MUST reject a
pushed request for such a service if the registration omits
`authorization_code` or allows neither way of obtaining access that the
server supports ({{par-error}}).

A document that meets these requirements serves as the trusted
registration. For example, Payroll publishes this document at the URL in
`client_id` and uses it for every customer.

~~~ json
{
  "client_id": "https://payroll.example/oauth/client",
  "client_name": "Payroll",
  "redirect_uris": [
    "https://payroll.example/connection/callback",
    "https://payroll.example/signin/callback"
  ],
  "jwks_uri": "https://payroll.example/oauth/jwks",
  "grant_types": ["authorization_code", "client_credentials"],
  "token_endpoint_auth_methods_supported": ["private_key_jwt"],
  "initiate_tenant_connection_uri":
    "https://payroll.example/connection/start"
}
~~~

## Verifying the Publisher and Its Metadata {#discovery}

After authenticating at the application, the requester can suggest an
issuer identifier and enter the publisher's tenant identifier. The
client treats both values as untrusted input. Before retrieving
metadata, it MUST verify from trusted operator information, such as an
application catalog, that the exact issuer identifier, including any
path, belongs to a known operator. The information can list each issuer
identifier or describe the form of those that only the operator can
assign. A matching hostname alone or metadata retrieved from the
suggested issuer cannot establish this.

For a per-tenant issuer, the publisher verifies that it assigned the
issuer identifier to the requested tenant ({{authorization-endpoint}}).

### Retrieving Metadata {#metadata-retrieval}

The client MUST obtain and validate metadata as defined in {{RFC8414}}.
If and only if the server responds with HTTP status code 404, the client
MUST try the procedure in Section 4 of {{OIDC-DISCOVERY}} for the same
issuer identifier. This applies to every service.

Throughout the transaction, the client MUST use a single metadata
document and only the endpoints it lists. This document adds one
authorization server metadata parameter.

`tenant_configuration_endpoint`
: REQUIRED for the publisher's authorization server. The absolute
  HTTPS URL of the tenant configuration endpoint ({{read}}). The URL
  MUST have the same origin as the issuer identifier and MUST NOT
  contain user information, a query component, or a fragment component.

Other endpoints and the `jwks_uri` value can have a different origin.
The metadata of the verified issuer is sufficient evidence for them. The
issuer's operator MUST control the endpoints and key sources published
in its metadata.

### Required Endpoints and Capabilities {#capabilities}

The metadata MUST contain `authorization_endpoint`, `token_endpoint`,
`pushed_authorization_request_endpoint`, and a
`tenant_configuration_endpoint` that meets the requirements above.
It MUST also advertise all of the following capabilities.

* The requested authorization details type.
* The `iss` authorization response parameter ({{RFC9207}}).
* The `S256` code challenge method.
* `private_key_jwt` client authentication and DPoP, each with a
  signature algorithm that the client supports.

If any required endpoint or capability is missing or invalid, the client
MUST abort setup.

If the publisher has not registered the client in advance, the client
MUST NOT send a pushed authorization request unless the metadata also
contains `client_id_metadata_document_supported` with the value `true`
(Section 8 of {{I-D.ietf-oauth-client-id-metadata-document}}).

If the service gives access to protected resources ({{access}}),
`grant_types_supported` MUST also include `client_credentials`. The
client MUST check for this value before PAR and abort setup if it is
missing. Support for connection assertions is optional
({{assertion-support}}). A client that uses only connection assertions
MUST also abort setup if the metadata does not show support for them.

## Verifying the Tenant Pair {#evidence}

Each provider MUST obtain its own administrator's approval of the
service for the exact values of both qualified tenant identifiers
({{admin-approval}}). The same person can approve at both providers.

Each operator verifies its own administrator. The application verifies
the issuer ({{discovery}}). The publisher verifies the client's
authority for `aud_tenant` ({{client}}) and the requester's tenant
({{authorization-endpoint}}).

Even if ownership evidence ({{ownership}}) is not required, a provider
MUST stop setup if an independently verified source shows that different
customers own the two tenants. A relationship with a third tenant does
not by itself show this.

A provider can know a tenant by a different identifier when the
providers reverse roles ({{linked-setup}}). Before relying on
information that identifies a tenant differently, the provider MUST
verify from trusted operator information that both identifiers designate
the same tenant. A common operator or matching tenant identifier alone
is insufficient.

### Ownership Evidence {#ownership}

A provider MUST verify from ownership evidence that the same customer
owns both tenants if the service or the provider's own policy requires
it. Of the services in this document, only workload registration
requires it ({{workload-verification}}).

The provider MUST complete this verification before it asks an
administrator to approve the service, including in advance
({{separate-approval}}) or during deferral ({{deferral}}). If it cannot
obtain sufficient and valid evidence, setup fails. The provider MUST NOT
rely on the administrators' approvals instead.

Evidence can come from a verified onboarding or federation record,
or a directory independent of the peer and authoritative for tenant
ownership. Providers MUST respect each source's scope and validity,
including when reusing evidence ({{ownership-example}}).

Client permission, consent, browser or client input, approvals or their
results, existing connections, and a person's confirmation of a
particular tenant pair MUST NOT be used as ownership evidence.

The protocol does not report whether the peer verified ownership.

## Requester Authentication and Service Approval {#approval}

The requester uses one browser throughout setup and can use different
accounts at the two providers.

### Authenticating the Requester {#requester-auth}

Each provider MUST actively authenticate the requester and verify
permission to request the service for its tenant. The application does
so after setup starts. The publisher does so after accepting PAR.

An existing session alone is insufficient. With SSO, the provider MUST
verify that the IdP reauthenticated the requester after the applicable
event, for example via `auth_time` ({{OIDC-CORE}}).

### What the Administrator Approves {#admin-approval}

The publisher obtains approval before issuing the authorization code
or during deferral ({{deferral}}).

Each provider MUST verify the administrator's authority to configure
the service and obtain approval. It MUST show the administrator all
of the following.

* The signed-in account, both providers, and both qualified tenant
  identifiers. Any name that the provider shows for the peer tenant and
  has not verified MUST be marked as unverified.
* Whether the provider has verified that the same customer owns both
  tenants ({{ownership}}).
* The requested service and the known endpoints and connections it
  affects.
* The resources the peer can access without further approval.

Each approval MUST be revocable until commit, time limited, and bound
to one setup, the service type, both qualified tenant identifiers,
the client identifier and all approved terms ({{separate-approval}}).

* The application MUST obtain approval for known terms before PAR
  and confirm the returned configuration when required ({{completion}}).
* The publisher obtains approval for the full configuration it will
  commit.

Approval MUST cover verified identifiers, endpoints and tenant
assignments from referenced metadata. A provider MUST stop if approved
values change during setup, even at the same URL. Verified key
rotation alone does not invalidate approval.

## Separate and Advance Approval {#separate-approval}

Separate approval and advance approval are each OPTIONAL.

In both cases, the provider MUST actively authenticate the approving
administrator and verify the administrator's authority ({{admin-approval}}).

* **Separate approval.** An administrator other than the requester
  approves the service during setup. The provider MUST identify the
  requester to that administrator.
* **Advance approval.** An administrator approves the service before
  setup starts. The provider MUST tell the administrator who can use
  the approval.

At the approval step, the provider MUST bind an unused advance
approval to the setup if the requester is authorized to use it and
all approved terms match ({{admin-approval}}). A mismatch leaves the
approval available. Once bound, the approval MUST NOT be reused, even
if setup fails or is abandoned.

## Checks During Setup {#rechecks}

Approvals, evidence, and connections can change during setup. Each
provider MUST perform the checks at the times shown below, along with
any checks the service adds.

For the application, "before every step" means before sending the pushed
authorization request, redeeming the code, sending each polling request,
and committing the configuration.

| Check | Application | Publisher |
| --- | --- | --- |
| The approval is valid, and the administrator still has authority ({{admin-approval}}). | Before every step | At commit |
| Any required ownership evidence is valid, and no independently verified source shows that different customers own the tenants ({{evidence}}). | Before requesting approval and before every step | Before requesting approval and at commit |
| The client has permission for the tenant and service ({{client}}). | None | At PAR and at commit |
| Existing configuration, any existing connection and its client, and any local prohibition permit setup. | Before every step | At authorization and at commit |
| Every covered value in referenced metadata is unchanged ({{admin-approval}}). | At commit | At commit |
{: #check-schedule title="Checks at Each Provider"}

When rechecking ownership evidence, each provider verifies that it
remains valid for both qualified tenant identifiers. To detect
conflicts, the provider checks existing SSO configurations
({{sso-configurations}}, {{sso-selection}}), connections
and client bindings ({{connection-state}}, {{update}}), changes since
approval ({{changes-after-approval}}), and local prohibitions
({{restoration}}).

When a provider commits, every check required at commit MUST succeed.
This also applies when another setup commits or a connection changes at
the same time. The approved changes MUST take effect together. If a
check fails, the provider MUST stop setup. If a check or a change fails,
it MUST NOT apply any of the proposed changes. This does not prevent
disablement required by {{disable}}.

If a check fails after PAR, the publisher returns `access_denied` at
the authorization endpoint ({{authorization-errors}}) or on a poll
({{polling}}). At code redemption, it returns `invalid_grant`
({{token-error}}).

# Establishing a Connection {#authorization}

The application uses the authorization code grant ({{Section 4.1 of
RFC6749}}) with the security requirements of {{RFC9700}}. See
{{setup-errors}} for errors and recovery.

The examples follow Payroll as it sets up SSO using OpenID Connect
({{oidc}}). Assertions, proofs, and access tokens are abbreviated.
Line breaks and indentation in form bodies are for display only and do
not count toward `Content-Length`.

## Authorization Details {#details}

The client uses Rich Authorization Requests ({{Section 2 of RFC9396}})
to identify the service and both tenants. The `authorization_details`
value MUST be a JSON array containing exactly one object. Each of the
three common members is a nonempty string.

`type`
: REQUIRED. The authorization details type that identifies the service.
  Clients and authorization servers MUST compare the entire string.

`tenant`
: REQUIRED. The publisher's identifier for its tenant.

`aud_tenant`
: REQUIRED. The application's identifier for its tenant.

The two tenant names have the same meaning in every message that this
document defines, regardless of which provider sends it. The only
exception is a connection assertion, in which they are reversed
({{access-assertion}}).

Payroll's decoded `authorization_details` parameter identifies
`AcmeStaff` at Login and `AcmeProd` at Payroll.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:oidc",
    "tenant": "AcmeStaff",
    "aud_tenant": "AcmeProd"
  }
]
~~~

The configuration response repeats these values and identifies both
providers ({{config-response}}). Each service defines what else the
request and response contain.

| Service | Additional request members | Additional response members |
| --- | --- | --- |
| OpenID Connect | None | None |
| SAML 2.0 | `sp_entity_id`, `sp_metadata_uri` | `idp_entity_id`, `idp_metadata_uri`, `acs_location` |
| User provisioning | None | `scim_base_uri` |
| API access | `locations`, `scope` | None |
| Workload | `authorization_server` | `workload_issuer` |
{: #service-fields title="Service-Specific Request and Response Members"}

### Identifier and Comparison Rules {#comparison}

Both providers MUST control their tenant identifiers and MUST NOT
reassign them. A tenant identifier is an opaque string to the peer. The
`tenant` and `aud_tenant` members can have the same value.

Clients and servers MUST reject duplicate member names, unknown members,
missing required members, and invalid values in both the authorization
details object and the configuration response ({{config-response}}). A token
request under {{access}} contains only the three common members.
Both objects use the same comparison rules.

* Compare strings, including URIs, exactly ({{Section 6.2.1 of
  RFC3986}}), unless the service defines another rule for a member.
* Compare array elements in order.
* Ignore member order when comparing JSON objects ({{RFC8259}}).

## Pushing the Authorization Request {#par}

After local approval and the checks in {{rechecks}}, the client MUST
send a pushed authorization request ({{RFC9126}}). The parameters in
the table are REQUIRED. {{client-auth}} specifies client authentication
and proof of possession.

| Parameter | Value |
| --- | --- |
| `response_type` | `code` |
| `client_id` | Client identifier |
| `redirect_uri` | Registered redirect URI |
| `state` | Unpredictable value |
| `code_challenge` | Proof Key for Code Exchange (PKCE) challenge generated for this transaction ({{RFC7636}}) |
| `code_challenge_method` | `S256` |
| `authorization_details` | One form parameter as in {{details}} |
{: #par-parameters title="Required Parameters for PAR"}

`completion_mode` is OPTIONAL. Use `deferred` to accept a deferred
token response ({{deferral-request}}).

The client MUST NOT include the `scope` or `resource` parameter. A setup
request is therefore not an OpenID Connect Authentication Request, even
if it establishes SSO using OpenID Connect.

### Client Authentication and Proof of Possession {#client-auth}

During setup and when using the client credentials grant
({{access-request}}), the client MUST authenticate at the PAR and token
endpoints using `private_key_jwt` ({{RFC7523}}, {{OIDC-CORE}},
{{RFC10070}}). Each request uses a new, short-lived client assertion
with a unique `jti` value. Its sole audience is the authorization
server's issuer identifier. The authorization server MUST reject a
replayed client assertion.

Applications and publishers MUST support the `RS256` algorithm for
client assertions and any connection assertions ({{Section 5 of
RFC7523}}), and the `ES256` algorithm for DPoP proofs. They MAY agree to
use other asymmetric algorithms and are not required to enable these two
in a deployment.

The client MUST include a DPoP proof in the DPoP HTTP header field.
During setup, it uses a key generated for this transaction. The proof at
PAR binds the authorization code to that key ({{Section 10.1 of RFC9449}}).

Before accepting a pushed request, the authorization server MUST
authenticate the client, validate the DPoP proof and authorization details, and
verify the client's permission for `aud_tenant` and the requested type
({{client}}). The publisher performs the remaining checks as
described in {{authorization-endpoint}}.

### Pushed Request from Payroll {#par-example}

Payroll sends the array in {{details}} as a single form parameter.

~~~ http-message
POST /par HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_PAR_PROOF
Content-Length: 560

response_type=code
  &client_id=https%3A%2F%2Fpayroll.example%2Foauth%2Fclient
  &redirect_uri=https%3A%2F%2Fpayroll.example%2Fconnection%2Fcallback
  &state=V6NTWidm5pLCo0NG77hyJA
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_PAR_ASSERTION
  &authorization_details=%5B%7B%22type%22%3A%22urn%3Aietf%3Aparams
  %3Aoauth%3Atenant-connection%3Aoidc%22%2C%22tenant%22%3A
  %22AcmeStaff%22%2C%22aud_tenant%22%3A%22AcmeProd%22%7D%5D
~~~

## Obtaining an Authorization Code {#authorization-endpoint}

The client redirects the browser to the authorization endpoint with only
the `client_id` parameter and the `request_uri` returned by the PAR
endpoint. The client uses the `request_uri` once, before it expires.

The authorization server MUST require PAR for authorization requests
that contain an authorization details type defined by this document or
by a profile of it. For these requests, it MUST reject any attempt to
override the pushed values.

Before issuing a code, the authorization server MUST complete these
steps.

* Authenticate the requester and verify that the requester is permitted
  to request the service ({{requester-auth}}).
* Determine the publisher tenant from the requester's account or, if the
  account has access to several tenants, from the requester's selection.
  Verify that this tenant matches the requested `tenant` and, for a
  per-tenant issuer, that the issuer identifier is assigned to it.
* Complete tenant verification ({{evidence}}) and obtain administrator
  approval, unless the server defers the token response
  ({{deferral-request}}).

With deferral, only approval and the verification of required ownership
evidence ({{ownership}}) can remain pending.

The authorization server MUST bind the authorization code to the request
and MUST NOT apply the proposed changes before the code is redeemed.

### Checking the Authorization Response {#authorization-response}

For both successful and error responses, the client MUST verify `state`
and `iss` ({{RFC9207}}) against the initiating transaction. The client
MUST reject a change of browser, requester, tenant, or issuer and MUST
NOT select the token endpoint based on the response.

## Redeeming the Code {#token-request}

After the checks in {{rechecks}}, the client sends a token request
({{Section 4.1.3 of RFC6749}}). The request MUST include `grant_type`
set to `authorization_code`, the `code`, the original `redirect_uri`,
and the PKCE `code_verifier`. If PAR included `completion_mode`, the
client MUST repeat that value.

The client authenticates as in {{client-auth}} and sends a DPoP proof
for the same key it used at PAR. The authorization server MUST reject a
request that contains `authorization_details`.

### Publisher Commit {#code-consumption}

The authorization server MUST validate the DPoP proof, including its
key, and any nonce before it consumes the authorization code. The code
remains usable after a nonce challenge. If the grant is valid, the
server consumes the code.

After consuming the code and before issuing a token, it MUST perform
the checks that {{rechecks}} requires at commit and commit all approved
changes.

If the server defers the token response, it performs these checks and
commits only when it processes a qualifying poll ({{polling}}).

If any check or change fails, the server MUST NOT issue a token or apply
any of the proposed changes. Once consumed, the code remains unusable
even if a later check or the commit fails.

### Setup Access Token {#token-response}

A successful response ({{Section 5.1 of RFC6749}}, {{Section 7 of
RFC9396}}) includes four REQUIRED parameters.

| Parameter | Value |
| --- | --- |
| `access_token` | DPoP-bound token valid only at the configuration endpoint for this client and approved configuration |
| `token_type` | `DPoP` |
| `expires_in` | Integer lifetime in seconds from 1 to 300 |
| `authorization_details` | Entire original array, unchanged |
{: #setup-token-fields title="Setup Access Token Response"}

The server MUST NOT issue a refresh token or include the configuration.
Before using the token the client MUST reject incomplete or inconsistent
responses, comparing `token_type` case-insensitively.

Payroll receives a token valid for 300 seconds.

~~~ http-message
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
      "type": "urn:ietf:params:oauth:tenant-connection:oidc",
      "tenant": "AcmeStaff",
      "aud_tenant": "AcmeProd"
    }
  ]
}
~~~

## Reading the Configuration {#read}

For every service, the tenant configuration endpoint returns the
configuration the publisher committed. The client can retry the read
while the access token is valid ({{recovery}}).

### Configuration Request {#config-request}

The client sends an HTTP GET request ({{RFC9110}}) to the URL in the
`tenant_configuration_endpoint` metadata parameter. The request uses the
DPoP authentication scheme and contains a new DPoP proof with the `ath`
claim ({{Section 7 of RFC9449}}). The resource server MUST reject a
request that uses the Bearer authentication scheme.

~~~ http-message
GET /tenant-configuration HTTP/1.1
Host: login.example
Authorization: DPoP EXAMPLE_ACCESS_TOKEN
DPoP: EXAMPLE_DPOP_PROOF
Accept: application/json
~~~

The resource server MUST validate the access token, its audience and
expiration, the underlying grant, and the DPoP proof. It MUST select the
configuration solely from the grant and MUST reject a request whose
target URI contains a query component. A request does not change the
publisher's configuration.

### Configuration Response {#config-response}

The publisher returns HTTP 200 with `Content-Type: application/json`
and `Cache-Control: no-store`. The UTF-8 JSON object contains five
REQUIRED strings and any service-specific members ({{service-fields}}).

| Member | Expected value |
| --- | --- |
| `type` | Approved service type |
| `application` | Registered application origin ({{client}}) |
| `aud_tenant` | Application tenant identifier |
| `issuer` | Publisher authorization server issuer identifier |
| `tenant` | Publisher tenant identifier |
{: #config-fields title="Common Configuration Members"}

The client MUST match all five values to the original transaction
({{comparison}}) and validate the complete response for the service.
OpenID Connect and API access add no members.

~~~ http-message
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{
  "type": "urn:ietf:params:oauth:tenant-connection:oidc",
  "application": "https://payroll.example",
  "aud_tenant": "AcmeProd",
  "issuer": "https://login.example",
  "tenant": "AcmeStaff"
}
~~~

## Application Confirmation and Commit {#completion}

The application MAY commit without administrator confirmation only
when all three conditions hold at the time of the commit.

* The service permits it (here, only OpenID Connect, {{oidc-setup}}, and
  API access, {{api-access-details}}).
* The original approval is valid.
* The setup token has not expired according to `expires_in`.

Otherwise, an authorized administrator MUST confirm the request and
verified configuration. Confirmation cannot replace approval. The
application MUST actively authenticate the confirming administrator,
who may differ from the approver, unless that administrator is the
requester and the token response was immediate. Token expiration
during confirmation does not require another configuration request.

With or without confirmation, the application MUST perform the checks in
{{rechecks}} when it commits the configuration. It MUST NOT commit a
canceled setup. The publisher can disable or remove the
connection before the application commits, without the application's
knowledge ({{state}}).

# Optional Setup Procedures {#optional}

## Publisher-Initiated Setup {#initiation}

Publisher-initiated setup is OPTIONAL. To accept setup links from a
publisher's catalog, the application registers this client metadata.

`initiate_tenant_connection_uri`
: OPTIONAL. An absolute HTTPS URL at the application origin, without
  user information, query or fragment. The publisher MUST obtain and
  verify it from the trusted registration before use. The URL MUST
  differ from `initiate_login_uri` when the
  application supports login initiation (Section 4 of {{OIDC-CORE}}),
  because the requests can look identical.

### Initiation Request {#initiation-request}

When the requester chooses to connect, the publisher redirects the
browser to the registered URL with an HTTP GET. It encodes the query
parameters as `application/x-www-form-urlencoded`.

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

Login asks Payroll to connect `AcmeStaff` for SAML SSO.
Line breaks are for display only.

~~~ http-message
GET /connection/start?iss=https%3A%2F%2Flogin.example
  &tenant=AcmeStaff
  &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Asaml
  HTTP/1.1
Host: payroll.example
~~~

The parameters are untrusted and convey no approval.

1. **Validate.** The application MUST ignore unknown parameters, treat
   empty values as omitted ({{Section 3.1 of RFC6749}}), and reject
   missing `iss` or repeated parameters defined here.
2. **Authenticate.** After receiving the request, the application MUST
   authenticate the requester as in {{requester-auth}}, independently
   of the parameters. It MUST NOT use `iss` for retrieval or redirection
   before verifying the selection below.
3. **Select.** The requester selects the application tenant and any
   missing service type. The application MUST NOT accept the application
   tenant, client identifier or redirect URI from the request or
   substitute another service for an unsupported `type`.

   The requester MUST select the publisher and enter its tenant, or
   select a qualified tenant identifier that the application already
   associates with the application tenant. The application MUST NOT
   fill in or suggest these values from the request. It MUST stop if
   the `iss` or `tenant` value in the request differs from this
   selection.
4. **Verify.** The application MUST verify the issuer ({{discovery}})
   and tenant pair ({{evidence}}). Continue with normal setup, including
   approval before PAR and fresh authentication at the publisher.
   Initiation MUST NOT change an existing approval ({{separate-approval}}).

## Deferred Token Response {#deferral}

Both parties MAY support {{I-D.ietf-oauth-deferred-token-response}}.
The publisher advertises support using the
`deferred_token_response_supported` metadata parameter. Deferral
lets the requester leave while the publisher verifies ownership or
obtains approval.

### Requesting Deferral {#deferral-request}

A client accepting deferral MUST include `completion_mode` set to
`deferred` at both PAR and redemption. If PAR requested deferral,
the server MAY issue a code while approval or the verification of
required ownership evidence ({{ownership}}) is pending. Otherwise it
MUST complete both before issuing a code. It MUST NOT issue a code if a
check has failed.

The server MUST NOT reject a poll ({{polling}}) because the client
registration omits the grant type used for polling.

The server validates and consumes the code at redemption
({{token-request}}). If either decision is still pending, it returns a
deferred response ({{Section 6.4 of
I-D.ietf-oauth-deferred-token-response}}) and MUST bind the deferral
code to the client and transaction DPoP key.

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

### Polling and Commit {#polling}

The client polls the token endpoint as defined in {{Section 6.5 of
I-D.ietf-oauth-deferred-token-response}}, authenticating as in
{{client-auth}} with a DPoP proof for the same key. If a local check
fails ({{rechecks}}), the client MUST stop polling and SHOULD cancel
({{Section 8 of I-D.ietf-oauth-deferred-token-response}}). The
cancellation request requires the same client authentication as a poll
and a DPoP proof for the same key ({{Section 11.1 of
I-D.ietf-oauth-deferred-token-response}}).

Approval alone MUST NOT cause the publisher to commit. It commits
only while processing a polling request received after verification
and approval. It MUST then make the checks and commit as described in
{{token-request}} before it returns the token response
({{token-response}}). A poll that is already in progress can still
result in a commit after the client abandons the setup
({{commit-deadlines}}).

The authorization server applies
{{Section 6.6 of I-D.ietf-oauth-deferred-token-response}} and returns
the following errors.

* `invalid_dpop_proof` for missing, invalid or differently
  keyed proofs, and `use_dpop_nonce` for a nonce challenge
  ({{Section 8 of RFC9449}}).
* `access_denied` for denied approval or failed checks. The
  publisher MUST NOT disclose which check failed.
* HTTP 5xx if server failure prevents a check or commit.
  The deferral code remains usable until expiration.

### Approval and Session Lifetime {#approval-lifetime}

For {{Section 11.7 of I-D.ietf-oauth-deferred-token-response}}, the
customer is the resource owner and has no session at the publisher.
The publisher rechecks the administrator's approval. Ending a requester
or administrator session does not end the pending request.

# Setup Errors and Recovery {#setup-errors}

## When to Retry or Restart {#recovery}

The client MUST NOT replay an authorization code or automatically retry
a denial. Failed authorization or token requests require a new setup
except as shown in {{retry-actions}} or while polling ({{polling}}).
To **restart**, the client abandons setup, waits if required
({{commit-deadlines}}) and starts a new authorization with the same
details and fresh approval.

| Event | What the application does |
| --- | --- |
| Nonce challenge | Retry with a new proof for the same key and a fresh client assertion where required. |
| PAR response lost or HTTP 5xx | Repeat PAR in the same setup with a new DPoP proof for the same key and a new client assertion. |
| Code redemption response lost or HTTP 5xx | The publisher might have committed. Restart. |
| Poll response lost or HTTP 5xx | Poll again with the same deferral code. On `invalid_grant` the publisher might have committed. Restart in that case. |
| Configuration GET interrupted | Retry the GET with a new proof while the token is valid. |
| Token expired before the configuration request succeeded | Restart. |
| Confirmation refused or an approved value changed | Do not commit. Different terms require removal at each provider that still has the connection ({{update}}). |
| Identical retry approved | Preserve the active connection ({{update}}). |
{: #retry-actions title="Recovery During Setup"}

Error responses do not always identify the failed check. A provider
SHOULD explain a setup failure to its own administrators who have
authority to configure the service and withhold the reason from the
peer.

## PAR Endpoint Errors {#par-error}

The authorization server applies {{Section 2.3 of RFC9126}} with these
error codes.

`invalid_client`
: Client authentication failed or the Client ID Metadata Document is
  not acceptable. If retrieval of the document or keys fails temporarily
  and no usable copy remains ({{key-refresh}}), the authorization server
  responds with HTTP status code 503 instead (Section 6.1 of
  {{I-D.ietf-oauth-client-id-metadata-document}}).

`invalid_authorization_details`
: Invalid details, unsupported type, or no client permission for the
  tenant or type.

`unauthorized_client`
: The client's registration lacks a grant type that the service requires
  ({{client-document}}).

`invalid_request`
: Missing `S256` challenge method, forbidden `scope` or `resource`, or
  `dpop_jkt` inconsistent with the proof ({{Section 10.1 of RFC9449}}).

At the PAR and token endpoints, a missing or invalid proof results in
`invalid_dpop_proof`. An explicit `dpop_jkt` cannot replace the proof.
For `use_dpop_nonce`, the client retries with the supplied nonce, a new
proof for the same key and a new client assertion ({{Section 8 of RFC9449}}).

## Authorization Endpoint Errors {#authorization-errors}

The authorization server applies {{Section 4.1.2.1 of RFC6749}}.
It returns `invalid_request` for a missing `request_uri` or an attempt
to override pushed values. It returns `access_denied` for a failed
permission, approval or tenant check, a local prohibition, or
conflicting configuration.

## Token Endpoint Errors {#token-error}

At code redemption, the authorization server applies
{{Section 5.2 of RFC6749}} and the client authentication and proof
errors in {{par-error}}. A different proof key from PAR results in
`invalid_dpop_proof`.

`invalid_request`
: The request contains `authorization_details` or the client omitted
  `completion_mode` after including it at PAR.

`invalid_grant`
: Invalid code, denied approval or failed check. The server MUST NOT
  reveal which check failed or whether a connection exists.

HTTP 5xx
: A server failure prevented a check or commit.

See {{polling}} for polling errors.

## Configuration Endpoint Errors {#config-error}

The publisher applies {{Section 7.1 of RFC9449}}. It returns HTTP 400
`invalid_request` for a query component. A 401 response MUST include a
`WWW-Authenticate` header field with a `DPoP` challenge. If the request
used the Bearer authentication scheme, the challenge MUST NOT contain
an error code ({{Section 3.1 of RFC6750}}).

| 401 error | Condition |
| --- | --- |
| `invalid_token` | Invalid, expired, revoked or differently bound token |
| `invalid_dpop_proof` | DPoP authentication with a missing or invalid proof |
| `use_dpop_nonce` | Retry with the supplied nonce and a new proof for the same key ({{Section 9 of RFC9449}}) |
{: #config-errors title="DPoP Challenges"}

# Connection Management {#lifecycle}

## Identifying a Connection {#connection-state}

A provider identifies a connection by its `type` and both qualified
tenant identifiers. Each provider independently determines whether the
connection is active or disabled. A connection established after removal
or in place of a disabled connection is a new connection, even if these
values are the same.

A provider MUST NOT have more than one active connection for each
combination of `type` and both qualified tenant identifiers. It MUST
bind each connection to the OAuth client that was authenticated during
setup and MUST reject an attempt by a different client to replace the
binding or to create a parallel connection. A client identifier is local
to the issuer identifier of the authorization server. Key rotation
preserves the binding. A change of client requires removal of the
connection and a new authorization.

Knowledge of the qualified tenant identifiers does not authenticate a
caller.

## Repeated Setup {#update}

If the provider has no connection with the requested `type` and both
qualified tenant identifiers, the setup is new. Otherwise, each provider
MUST reject setup if the proposed terms differ from its connection,
whether active or disabled.

Each provider MUST compare the client, authorization details
({{details}}), verified identifiers and endpoints, including values
in referenced metadata and the configuration response. Verified key
rotation, other changes permitted by a metadata refresh
({{metadata-refresh}}), and changes to registered redirect URIs do not
count as differences.

Setup on identical terms requires fresh approval at each provider.

* For an active connection, the provider MUST preserve the existing
  connection. On this identical retry, the publisher returns the
  configuration that it committed, even if the application never
  committed it.
* For a disabled connection, the provider MUST follow {{restoration}}.

The configuration returned for a grant stays the same throughout its
lifetime.

Changing terms requires removal at each provider that still has the
connection, followed by a new setup. For example, if Payroll changes
its SCIM base URI and only Payroll removes the old connection, Login
learns of the change in the configuration response. Login MUST reject
that response. After local removal, Login can start setup again on the
terms Payroll just committed.

Providers MUST NOT adopt unrelated or manually created configurations.

### Changes After Approval {#changes-after-approval}

For every setup, a provider MUST reject the commit if its connection was
created or changed after approval, even if someone restored the earlier
values. After such a change, the application also MUST NOT send the
pushed authorization request. Two exceptions apply.

* The changes are permitted metadata changes ({{metadata-refresh}}).
* The active connection already has exactly the approved values.

## Handling Competing Setups {#competing}

The application MUST serialize competing setups at the step shown.
Once one setup takes that step, the other MUST wait there while the
first remains pending ({{commit-deadlines}}). These rules apply even
if several requesters start setup at the same time.

| Competing setups | When to wait |
| --- | --- |
| Same service for the same tenant pair | Before PAR |
| Any two SSO methods for the same tenant pair | Before PAR |
| SSO for different application tenants with the same issuer and publisher tenant, sharing an OIDC client ID or SAML service provider entity ID | Before sending the first token request to redeem the code |
{: #serialization title="When Competing Setups Must Wait"}

In the last case, parallel PAR requests prevent one customer from
blocking another by naming its publisher tenant. The application MUST
abandon the waiting setup if it cannot redeem its code within 600
seconds of receiving it.

### When Another Setup Can Begin {#commit-deadlines}

For these rules, a setup is pending from the time the application sends
the pushed authorization request until the application commits it or, if
the application abandons it, until the publisher can no longer commit
it.

Abandonment ends setup without a commit, for example after a failed
check or cancellation ({{disable}}). The application MUST NOT commit
an abandoned setup and MUST limit how long it waits for a code.

The publisher's deadline depends on the response.

* **Immediate response.** The publisher MUST NOT commit more than 600
  seconds after issuing the authorization code.
* **Deferred response.** The publisher MUST NOT commit after the
  deferral code expires.

If a token request or poll is outstanding or its outcome is unknown, the
application assumes that the publisher can still commit an abandoned
setup for the corresponding period. It measures that period from receipt
of the authorization code or deferral code. Canceling the deferral code
ends the wait if the authorization server metadata indicates support for
cancellation
({{Section 8.4 of I-D.ietf-oauth-deferred-token-response}}). An
`invalid_grant` response to a poll also ends the wait, because the
publisher has already committed or can no longer commit.

If the response to the initial token request is lost, 600 seconds are
sufficient even if the publisher deferred the response, because it
commits a deferred setup only while processing a poll ({{polling}}).

## Refreshing Metadata and Keys {#metadata-refresh}

A refresh MAY rotate verified keys. For the same exact issuer, the
following changes are also permitted.

* Authorization server or OpenID Provider endpoints and `jwks_uri`,
  subject to {{discovery}} or {{oidc-processing}}, respectively.
* Workload issuer `jwks_uri` only ({{workload-binding}}).
* Other changes expressly permitted by a service profile.

A SAML identity provider MAY change SSO service locations in metadata
validated at the approved URL for the approved entity and tenant
({{saml-validation}}, Section 2.4.3 of {{SAML2-METADATA}}).
A changed SAML value outside the peer's origin still requires
independent verification.

Without a new authorization, a refresh MUST NOT change any other
endpoint of the connection, including the registered ACS location
({{saml-refresh}}), or any identifier or tenant assignment. It MUST NOT
expand the approved resources or operations. The client registration
governs redirect URIs ({{client}}), and a change to them requires no new
authorization.

### Withdrawn Client and Workload Keys {#key-refresh}

When using client or workload issuer keys retrieved from the peer,
these rules apply separately to each metadata document and key set.
For SAML, see {{saml-refresh}}.

* If a copy is more than 24 hours old, the provider MUST attempt to
  retrieve a new one before using it. If the attempt fails or returns an
  invalid key set, the provider can continue to use the earlier copy,
  but MUST NOT use it once it is more than 7 days old.
* After a successful retrieval, the provider MUST stop using keys that
  the new copy omits or that came from an earlier `jwks_uri` value.
* If the provider rejects a retrieved metadata document, it MUST also
  stop using the earlier copy and its keys.
* The provider SHOULD also attempt a retrieval when it cannot verify a
  signature. It MUST limit the frequency of repeated attempts.

If an authorization server has no usable copy, it responds with HTTP
status code 503. If it rejected the metadata document, it instead
returns `invalid_client` for client authentication or `invalid_grant`
for a connection assertion or workload grant.

The 7-day limit is stricter than Section 6.1 of
{{I-D.ietf-oauth-client-id-metadata-document}}, which advises
authorization servers not to discard cached metadata after a temporary
failure.

## Disabling or Removing a Connection {#disable}

A provider MUST disable the connection if it learns from an
independently verified source that different customers own the two
tenants. The publisher MUST also do so if it learns that the
operator withdrew the client's permission for the tenant or service
({{client}}). Providers need not monitor for these changes, and expired
evidence alone does not require disablement.

Each provider MUST allow a connection to be reviewed, disabled, and
removed locally. When a provider disables or removes a connection, it
MUST do the following:

* Cancel any unfinished setup of that service for those tenants, and
  prevent responses to canceled requests from completing the setup.
* At the publisher, invalidate the setup grants and access tokens that
  it issued for the connection, and stop issuing access tokens for it.
* At the application, stop using the connection to obtain access tokens
  or to access protected resources.

These actions are local, and the peer is not notified ({{state}}). The
connections and grants of unrelated services are not affected.

## Restoring Service {#restoration}

Disabling a service creates a local prohibition on new setup of that
service between the same tenants, regardless of client. Removing the
disabled connection leaves the prohibition in place. Removing an active
connection creates no prohibition.

While a prohibition applies, the provider MUST reject setup unless a
local administrator authorized to configure the service explicitly
decides to lift it. The provider MAY obtain this separate decision when
it obtains approval. Approval alone MUST NOT lift the prohibition.

The decision applies only to that setup. The prohibition remains in
effect for all other setups until the provider commits. Only then does
the decision lift the prohibition.

Restoration requires a new setup. A provider MUST NOT resume canceled
work or reactivate a disabled connection.

For every service, the provider MUST replace the disabled connection
when it commits the new setup on identical terms ({{update}}). If the
commit fails, the connection remains disabled. Restoration MUST NOT
reinstate invalidated grants or access tokens.

# Access to Protected Resources {#access}

A service can give the application access to protected resources after
setup, without further administrator interaction. The connection
authorizes that access. The application obtains access tokens in one of
two ways.

| Grant | Who the publisher recognizes | Tenants and resource |
| --- | --- | --- |
| Client credentials ({{access-request}}) | The OAuth client, by client authentication | Request parameters |
| Connection assertion ({{access-assertion}}) | The application, by its signature | Signed claims for the tenants, request parameter for the resource |
{: #access-grants title="Grants for Access After Setup"}

Client credentials suit an application that uses one client registration
for many tenants. That grant requires access to be arranged in advance
and leaves the method open ({{Section 4.4 of RFC6749}}). Here, the
connection is the arrangement. Publishers of these services MUST support
it. With a connection assertion, the application acts as the party to
the connection and needs no client identifier in the request.

Each service specifies the resources and operations it authorizes
({{profiles}}). In this document, user provisioning ({{scim-token}}) and
API access ({{api-access-token}}) give access to protected
resources.

## Selecting the Connection {#access-scope}

Neither client authentication nor a signature shows the tenant for which
the application acts. The token request therefore names both tenants,
and the publisher grants access only under a connection between them.
The publisher MUST NOT grant access based on a connection unless both
tenants are named in `authorization_details` or in a connection
assertion.

The application MUST name one of its tenants only when acting for that
tenant and MUST prevent one of its tenants from causing it to use
another tenant's connection.

The publisher determines access from the connection that is active when
it authorizes the token request ({{access-processing}}).

The resulting access token gives no access to the tenant configuration
endpoint ({{read}}). The application reads the configuration only with
the access token issued during setup. The publisher MUST NOT treat a
token request or the resulting access token as administrator approval
or ownership evidence ({{ownership}}) and MUST NOT use either to
establish, change, or restore a connection or to lift a prohibition on
setup ({{restoration}}).

## Requesting a Token with Client Credentials {#access-request}

The client authenticates and sends a DPoP proof as described in
{{client-auth}}. It can use any DPoP key. The request contains the
following parameters.

| Parameter | Value |
| --- | --- |
| `grant_type` | REQUIRED. `client_credentials` |
| `authorization_details` | REQUIRED. Array of one object containing only the `type`, `tenant` and `aud_tenant` values of the connection |
| `resource` | REQUIRED. Exactly one resource that the connection authorizes ({{RFC8707}}) |
| `scope` | OPTIONAL. One or more of the approved scopes. The client MUST omit it if the service defines no scopes. |
{: #access-parameters title="Client Credentials Request"}

The three members have the values used at setup ({{details}}). Members
that a service adds at setup are not repeated, because the publisher
takes them from the connection.

Login requests a token to provision users for `AcmeStaff` in `AcmeProd`
at Payroll. The `resource` value is the SCIM base URI from
{{scim-response}}. Values are abbreviated as in {{authorization}}.

~~~ http-message
POST /token HTTP/1.1
Host: as.payroll.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ACCESS_PROOF
Content-Length: 397

grant_type=client_credentials
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_ACCESS_ASSERTION
  &authorization_details=%5B%7B%22type%22%3A%22urn%3Aietf%3Aparams
  %3Aoauth%3Atenant-connection%3Ascim%22%2C%22tenant%22%3A
  %22AcmeProd%22%2C%22aud_tenant%22%3A%22AcmeStaff%22%7D%5D
  &resource=https%3A%2F%2Fpayroll.example%2Fscim%2Fv2%2FAcmeProd
~~~

## Requesting a Token with a Connection Assertion {#access-assertion}

The application can instead act as itself, without `client_id` or client
authentication. It signs a Workload Authorization Grant ({{Section 5 of
I-D.carleton-workload-authz-grant}}) that identifies the
application itself, and exchanges it for an access token. This document
calls that grant a **connection assertion**.

This section and {{assertion-processing}} are a profile of the
Workload Authorization Grant. The application is both the issuer and the
only workload. The connection provides the registration that
{{Section 6 of I-D.carleton-workload-authz-grant}} requires, and determines
the permissions.

The signature takes the place of client authentication. This is a
departure from Section 5 of
{{I-D.ietf-oauth-client-id-metadata-document}}, which requires client
authentication from a client that supports `private_key_jwt`. The
signature gives the same proof, because the publisher verifies it with
the keys in the registration of the client that set up the connection.
If the client's metadata document is rejected, the result is therefore
`invalid_grant`, not `invalid_client` ({{key-refresh}}). The
authorization server MUST NOT require separate client authentication.

The application signs for itself, whereas {{Section 5 of
I-D.carleton-workload-authz-grant}} describes a third-party issuer.
This also departs from {{Section 6.2 of RFC7521}}, which advises a
client acting on its own behalf to use the client credentials grant with
a client assertion, as in {{access-request}}. A connection assertion
serves an application that acts under its connection without presenting
a client identifier, and its signature covers both tenants.

The request contains the following parameters and MUST include a DPoP
proof for the key named in the assertion.

| Parameter | Value |
| --- | --- |
| `grant_type` | REQUIRED. `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| `assertion` | REQUIRED. The connection assertion |
| `resource` | REQUIRED. Same value as in {{access-request}} |
{: #assertion-parameters title="Connection Assertion Request"}

The application MUST NOT include `authorization_details`, `scope`,
`client_id` or client authentication.

The `typ` JOSE header parameter MUST be set to `oauth-wag+jwt`, and the
`alg` JOSE header parameter MUST identify an asymmetric digital
signature algorithm ({{client-auth}}). A publisher that accepts
connection assertions MUST accept the algorithm that the client used for
client authentication during setup, unless the client's registration no
longer permits it.

The assertion contains the following claims ({{RFC7519}}). {{Section 3.1
of I-D.ietf-oauth-identity-assertion-authz-grant}} defines `tenant` and
`aud_tenant`. The `tenant` claim is the signer's tenant. Here, the
application signs instead of the publisher, so the two names are
reversed from those in `authorization_details`.

| Claim | Value |
| --- | --- |
| `iss`, `sub` | REQUIRED. Application origin ({{client}}), identical in both claims |
| `aud` | REQUIRED. Publisher's authorization server issuer identifier as a single string |
| `tenant` | REQUIRED. The application's tenant, which is `aud_tenant` in the connection |
| `aud_tenant` | REQUIRED. The publisher's tenant, which is `tenant` in the connection |
| `scope` | OPTIONAL. Same value and rules as the parameter in {{access-request}} |
| `iat` | REQUIRED. Issuance time |
| `exp` | REQUIRED. Expiration time, at most 300 seconds after issuance |
| `jti` | REQUIRED. Identifier unique to this assertion |
| `cnf` | REQUIRED. Object containing only `jkt`, the thumbprint of the DPoP key ({{Section 6.1 of RFC9449}}) |
{: #assertion-claims title="Connection Assertion Claims"}

A `sub` value equal to `iss` identifies the application itself. An
application that also issues grants to workloads MUST NOT issue one with
that `sub` value to a workload.

Login could sign the following claims to request the same access as in
{{access-request}}.

~~~ json
{
  "iss": "https://login.example",
  "sub": "https://login.example",
  "aud": "https://as.payroll.example",
  "tenant": "AcmeStaff",
  "aud_tenant": "AcmeProd",
  "iat": 1798000000,
  "exp": 1798000300,
  "jti": "b7c1f0a2e95d4c38",
  "cnf": {
    "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
  }
}
~~~

It sends the assertion, abbreviated here, to Payroll.

~~~ http-message
POST /token HTTP/1.1
Host: as.payroll.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ASSERTION_PROOF
Content-Length: 165

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
  &assertion=EXAMPLE_CONNECTION_ASSERTION
  &resource=https%3A%2F%2Fpayroll.example%2Fscim%2Fv2%2FAcmeProd
~~~

### Validating a Connection Assertion {#assertion-processing}

The authorization server MUST apply {{Section 3 of RFC7523}}, as updated
by {{Section 4 of RFC10070}}, and {{Section 6.1 of
I-D.carleton-workload-authz-grant}}. Because the same grant type serves
other kinds of assertions, the server MUST determine the kind before it
applies the rules in this section. A JWT is a connection assertion if
and only if `typ` is `oauth-wag+jwt` and `sub` equals `iss`. The server
MUST NOT match any other JWT to a connection, or a connection assertion
to any registration of a workload identity provider.

The active connections between one application and one pair of tenants
together serve as the registration that the assertion matches. After
checking the request parameters, the server MUST verify all of the
following in this order and report the first failure
({{access-error}}).

1. **Format.** Every required claim is present, and each claim has the
   type and syntax in {{access-assertion}}. The sole audience is this
   server's issuer identifier.
2. **Lifetime.** `iat` is not in the future, and `exp` has not passed,
   allowing for clock skew. Regardless of skew, `iat` is earlier than
   `exp`, and the lifetime is at most 300 seconds.
3. **Signature.** The signature is valid under the current keys
   ({{key-refresh}}) from the registration of a client bound to a
   matching connection ({{access-processing}}). Until then, the claims
   serve only to find such connections. The server MUST NOT use any other
   key source, even if it knows `iss` as the issuer identifier of an
   authorization server or a workload identity provider.
4. **Proof.** The DPoP proof is valid, and its key matches `cnf`. A
   valid proof for another key results in `invalid_grant`.
5. **Replay.** No access token was issued for an earlier connection
   assertion with the same `iss`, `tenant`, `aud_tenant` and `jti`
   values.

The server MUST record the `jti` value when it issues an access token and
retain it until the assertion has expired, allowing for clock skew. If
several requests present the same assertion at the same time, at most one
can succeed. A failed request, including one that results in a nonce
challenge, does not consume the `jti` value.

### Advertising Support {#assertion-support}

Support for connection assertions is OPTIONAL for both providers. The
`jwt-bearer` grant type and the grant profile in {{Section 8 of
I-D.carleton-workload-authz-grant}} do not show this support, because
a server can list them and accept grants only from workloads. A
publisher that accepts connection assertions MUST list both of the
following in its metadata.

* `urn:ietf:params:oauth:grant-type:jwt-bearer` in
  `grant_types_supported`.
* `urn:ietf:params:oauth:grant-profile:tenant-connection` in
  `authorization_grant_profiles_supported` ({{Section 7.2 of
  I-D.ietf-oauth-identity-assertion-authz-grant}}).

An application MUST NOT send a connection assertion unless both values
are present. A client shows that it uses connection assertions by listing
the same values in its `grant_types` and
`authorization_grant_profiles_supported` metadata ({{Section 8 of
I-D.ietf-oauth-identity-assertion-authz-grant}}).

## Checking the Connection {#access-processing}

Before issuing an access token, the authorization server MUST either
authenticate the client and validate the DPoP proof
({{access-request}}) or validate the connection assertion
({{assertion-processing}}). It MUST also verify all of the following in
this order, using the values in the request parameters or the assertion.

1. **Connection.** An active connection matches both tenants
   ({{comparison}}).
   * With client credentials, it is also bound to the authenticated
     client ({{connection-state}}) and has the requested `type`.
   * With a connection assertion, it is also bound to a client whose
     application origin is `iss` and whose keys verify the signature.
     Connections for several services can match.
2. **Permission.** The client still has permission for its tenant and
   the service ({{client}}). Otherwise, the connection does not match.
3. **Resource.** Exactly one matching connection authorizes the requested
   `resource` ({{profile-resources}}). The values are compared exactly
   ({{Section 6.2.1 of RFC3986}}). The remaining checks and the access
   token use only that connection.
4. **Grant.** The registration of that connection's client allows the
   grant that the request uses ({{client-document}}).
5. **Scope.** The connection authorizes every requested scope. If the
   request omits `scope`, the token has all the approved scopes.

## Token Response {#access-response}

The parameters and restrictions in {{token-response}} apply with the
following differences.

* With client credentials, the `authorization_details` parameter contains
  the array from this token request, unchanged. With a connection
  assertion, the response omits this parameter.
* The access token is valid only at the requested `resource`, for this
  application, connection and granted scopes.
* If the service defines scopes, the response MUST include `scope` with
  the granted scopes.

The authorization server MUST bind the access token to the key of the
DPoP proof in the token request.

## Errors and Retries {#access-error}

The authorization server applies {{Section 5.2 of RFC6749}} and the
client authentication and proof errors in {{par-error}}.

`invalid_request`
: A required parameter other than `resource` is missing, a parameter
  other than `resource` is repeated, or a request with a connection
  assertion contains a prohibited parameter or client authentication.

`unauthorized_client`
: The client's registration does not allow the grant
  ({{client-document}}).

`invalid_authorization_details`
: For client credentials, the value is invalid, no active connection
  matches the client and the value, or the client no longer has
  permission.

`invalid_grant`
: For a connection assertion, any check in {{assertion-processing}}
  failed or no connection matches. A missing or invalid DPoP proof
  results in `invalid_dpop_proof` instead ({{par-error}}).

`invalid_target`
: The `resource` parameter is missing or repeated, or no single matching
  connection authorizes the resource ({{Section 2 of RFC8707}}).

`invalid_scope`
: The matching connection does not authorize a requested scope, or the
  service defines no scopes.

For `invalid_authorization_details` and `invalid_grant`, the server MUST
NOT disclose which of the conditions applies. This takes precedence over
the advice in {{Section 7 of I-D.carleton-workload-authz-grant}} to
explain the failure. The server reports an unauthorized grant type,
resource or scope only after it has authenticated the client or verified
the assertion and matched an active connection.

If no available key verifies a connection assertion and the server cannot
currently retrieve the keys of a matching client, it responds with HTTP
status code 503 ({{key-refresh}}). That
response can show that a connection exists between the named tenants.

If the authorization server is unable to complete a check because of a
server failure, it responds with an HTTP 5xx status code. After such a
response, or if the response is lost, the application can repeat the
request with a new DPoP proof and a new client assertion or connection
assertion. After a nonce challenge, it can reuse an unexpired connection
assertion with a new proof for the same key. The restrictions on retries
in {{recovery}} apply only to setup requests.

# Single Sign-On {#sso}

OpenID Connect ({{oidc}}) and SAML 2.0 ({{saml}}) are OPTIONAL
services. In both, the publisher authenticates users and the
application signs them in to the approved tenant. Both services share
the rules for selecting a configuration, releasing attributes, linking
accounts, and disabling sign-in.

## Existing SSO Configurations {#sso-configurations}

An SSO configuration is any configuration that enables single sign-on
between two tenants, regardless of the sign-in protocol and of how it
was created. A disabled configuration still counts, but password login
does not.

Each provider MUST reject setup if an SSO configuration already exists
between the tenants, except for setup on identical terms under
{{update}} and {{restoration}}. This exception applies only to a
connection established under this section, including when only the
publisher committed. Any other configuration between these tenants
requires removal wherever it exists.

To identify the peer tenant, each provider checks the tenant and entity
identifiers of the existing configuration. If the identifiers
are inconclusive, the provider treats the configuration as a match
unless an authorized local administrator explicitly decides it belongs
to another tenant. The administrator makes that decision separately from
approving setup. An SSO configuration with a third tenant does not by
itself prevent setup.

### Selecting a Configuration at Sign-In {#sso-selection}

Application tenants MAY share a SAML service provider entity identifier,
metadata, ACS locations, or an OAuth client identifier ({{client}}).
Each validated assertion or ID Token MUST still select exactly one SSO
configuration, and therefore one tenant at each provider.

* Each provider MUST reject a configuration that would let one assertion
  or ID Token select several SSO configurations, including disabled
  ones. Otherwise, disabling one of them might not stop sign-in.
* When the application initiates sign-in for a specific application
  tenant, it MUST reject an assertion or ID Token that selects an SSO
  configuration of another application tenant.

## OpenID Connect {#oidc}

The service type is `urn:ietf:params:oauth:tenant-connection:oidc`. The
authenticated client acts as the OpenID Connect Relying Party and the
publisher as the OpenID Provider.

### Setup {#oidc-setup}

OpenID Connect adds no members to either message ({{service-fields}}).
Before PAR, the application MUST obtain explicit approval for the
issuer, client identifier and both tenants ({{admin-approval}}).
OpenID Connect permits the application to commit without confirmation
under {{completion}}.

### Sign-In and ID Token Validation {#oidc-processing}

The application uses the authorization code flow with PKCE and client
authentication.
Before issuing a sign-in code the publisher MUST verify both conditions.

* The issuer, client and user's tenant identify an active OIDC
  configuration.
* `redirect_uri` exactly matches a registered URI.

The client MUST use the issuer verified at setup and validate
discovery metadata and ID Tokens per {{OIDC-DISCOVERY}} and
{{OIDC-CORE}}.

For sign-in through this service, the OpenID Provider MUST include
both of the following claims in the ID Token, even if either provider
serves only one tenant:

`tenant`
: The approved `tenant` value, as a stable identifier of a specific
  tenant (Section 2.2 of {{OIDC-ENTERPRISE}}).

`aud_tenant`
: The application tenant identifier from the approved SSO
  configuration, as a string. The OpenID Provider MUST NOT let the user or the Authentication Request override this value.

The issuer identifier, client identifier, and publisher tenant together
select the SSO configuration ({{sso-selection}}). The client MUST
reject the ID Token unless both tenant claims are strings that exactly
match the corresponding identifiers in that configuration. It MUST NOT
use `aud_tenant` to select a configuration or as a substitute for
validating `aud` (Section 3.1.3.7 of {{OIDC-CORE}}).

Suppose Login switches SSO for `AcmeStaff` from `AcmeProd` to
`AcmeSandbox` while Payroll still expects `AcmeProd`. Even if the
issuer, client, and publisher tenant match, Payroll rejects an ID
Token with `aud_tenant` set to `AcmeSandbox`.

#### When Tenants Need Separate Clients {#oidc-clients}

For a given issuer and publisher tenant, each application tenant needs
a distinct client identifier. A different redirect URI alone is
insufficient. An application using Client ID Metadata Documents
publishes one document per client identifier.

Acme and Birch each have one tenant at Login (`https://login.example`)
and two at Payroll, a production tenant and a sandbox. Acme also
uses Gatehouse (`https://gatehouse.example`) as a second IdP for
developers signing in to its sandbox.

The table shows successive SSO setup requests. Payroll uses two
clients. Client 1 is `https://payroll.example/oauth/client`, and
client 2 is `https://payroll.example/oauth/client-2`. Both can
represent all four Payroll tenants.

| IdP | IdP tenant | Payroll tenant | Client | Allowed |
| --- | --- | --- | --- | --- |
| Login | AcmeStaff | AcmeProd | 1 | Yes |
| Login | BirchStaff | BirchProd | 1 | Yes |
| Login | AcmeStaff | AcmeSandbox | 1 | No |
| Login | AcmeStaff | AcmeSandbox | 2 | Yes |
| Login | BirchStaff | BirchSandbox | 2 | Yes |
| Gatehouse | AcmeDev | AcmeSandbox | 1 | Yes |
{: #oidc-sharing title="SSO for Production and Sandbox Tenants"}

* **Two customers.** Acme and Birch can share client 1 for production
  because Login distinguishes their tenants.
* **Two environments.** At Login, `AcmeStaff` and client 1 already
  select `AcmeProd`. Payroll needs a different client for
  `AcmeSandbox`. Both customers can use client 2 for their sandboxes.
* **Two identity providers.** Payroll can reuse client 1 at Gatehouse.
  The connection from `AcmeDev` permits sign-in only to `AcmeSandbox`.

## SAML 2.0 {#saml}

The service type is `urn:ietf:params:oauth:tenant-connection:saml`. The
application acts as the SAML service provider and the publisher as the
SAML identity provider. Each connection has one approved assertion
consumer service (ACS) location.

### Authorization Details {#saml-details}

The request adds two REQUIRED strings, the service provider's entity
identifier (`sp_entity_id`) and HTTPS metadata URL (`sp_metadata_uri`).

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:saml",
    "tenant": "AcmeStaff",
    "aud_tenant": "AcmeProd",
    "sp_entity_id": "https://payroll.example/sp/AcmeProd",
    "sp_metadata_uri": "https://payroll.example/md/AcmeProd"
  }
]
~~~

The service provider SHOULD list needed attributes in `RequestedAttribute`
and mark essential ones with `isRequired` (Section 2.4.4.2 of
{{SAML2-METADATA}}). Release requires permission ({{sso-attributes}}).

### Configuration Response {#saml-response}

The response adds three REQUIRED members.

* `idp_entity_id` and `idp_metadata_uri` are strings giving the identity
  provider's entity identifier and HTTPS metadata URL.
* `acs_location` MUST be a string containing the exact HTTPS URL
  registered for this connection ({{acs}}).

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:saml",
  "application": "https://payroll.example",
  "aud_tenant": "AcmeProd",
  "issuer": "https://login.example",
  "tenant": "AcmeStaff",
  "idp_entity_id": "https://login.example/saml/AcmeStaff",
  "idp_metadata_uri": "https://login.example/md/AcmeStaff",
  "acs_location": "https://payroll.example/acs/AcmeProd"
}
~~~

When reconnecting the same tenants, the identity provider SHOULD
reuse its earlier entity identifier if still applicable ({{accounts}}).

### Validating Metadata {#saml-validation}

Each provider MUST select exactly the named entity and role
({{SAML2-METADATA}}) and verify the metadata, keys, identifiers and
endpoints for the peer operator and tenant ({{tenant-substitution}}).
The publisher checks during tenant verification. The application checks
when validating the response.

For every setup, including a retry, each provider MUST
retrieve the peer's metadata again. The publisher does so after it
receives the pushed authorization request, and the application after it
receives the configuration response.

For the checks at commit ({{rechecks}}), each provider MUST use the
latest validated metadata. If that metadata has expired or is more
than 24 hours old, the provider MUST first retrieve and validate it
again.

The service provider's origin is the application origin, and the
identity provider's origin is the origin of the authorization server's
issuer identifier. An entity identifier that is not an HTTPS URL at the
peer's origin requires an independently trusted federation record or a
verified mapping.

Each provider MUST serve its metadata without a redirect, because the
peer does not follow redirects ({{ssrf}}). Section 4.3.2 of
{{SAML2-METADATA}} otherwise permits them.

A SAML certificate MUST NOT be used to verify OAuth tokens.

### Assertion Consumer Service Location {#acs}

The identity provider MUST register one exact HTTPS location listed in
service provider metadata for HTTP POST (Section 3.5 of
{{SAML2-BINDINGS}}). It MUST attribute the location to the requested
application tenant using trusted operator information. For example,
the operator's documentation can state that each tenant has its own
metadata URL or that all tenants share one location. Neither a tenant
name in a URL nor a shared metadata listing suffices.

If the identity provider has no connection of this type between the
tenants, it MUST register the metadata default ACS (Section 2.2.3 of
{{SAML2-METADATA}}) if that ACS qualifies. Otherwise, it MUST register
the first qualifying ACS in metadata order. If none qualifies, setup
fails.

If it already has such a connection, active or disabled, the identity
provider MUST keep the registered location, even if the metadata default
has changed. If the registered location no longer qualifies, the
identity provider MUST reject setup until the connection is removed
({{update}}).

The application MUST reject the response unless its metadata lists
the returned location with this binding and the location serves the
requested application tenant.

#### Sending and Receiving Assertions {#acs-delivery}

The following requirements apply to assertions for this connection.

* The application MUST request and accept assertions only at the
  returned location using HTTP POST. Any requested index MUST select
  that binding. If the metadata default selects a different location
  or binding, the application MUST explicitly select the registered
  HTTP POST endpoint in the request.
* The identity provider MUST send assertions only to that location
  using HTTP POST. It MUST NOT send one if the request selects another
  location or binding, whether by URL, index or use of the metadata
  default (Section 3.4.1 of {{SAML2-CORE}}). It MUST NOT send one if
  the latest validated metadata no longer lists the registered location
  with this binding.

### Validating Assertions at Sign-In {#saml-processing}

The application MUST validate assertions under {{SAML2-CORE}} and the
Web Browser SSO profile (Section 4.1 of {{SAML2-PROFILES}}, as corrected
by E26 of {{SAML2-ERRATA}}). The issuer, service provider audience and
receiving location matching the validated recipient together select
exactly one configuration ({{sso-selection}}).

Even across configurations created outside this protocol, the identity
provider MUST ensure only the approved tenant can cause issuance of an
assertion acceptable for this configuration. Tenants sharing an issuer
and key may need distinct issuers, keys or verified routing values.

### Metadata Refresh and Key Rotation {#saml-refresh}

While the connection is active, the identity provider and any service
provider relying on peer keys MUST attempt to retrieve metadata from
the approved URL at least every 24 hours, sooner if `cacheDuration`
or expiration requires it (Section 4.3.1 of {{SAML2-METADATA}}). Each
provider MUST validate retrieved metadata ({{saml-validation}}).
HTTPS authenticates metadata. XML signatures are OPTIONAL. Providers
SHOULD also refresh on signature failure and MUST rate-limit such
attempts.
After a successful refresh, the provider MUST stop using omitted keys.

#### Endpoint Changes {#saml-endpoint-changes}

The publisher MUST NOT register a new ACS location through a refresh.
Changes to the metadata listing affect delivery ({{acs-delivery}})
without invalidating the document. If an SSO service location outside
the peer's origin cannot be independently verified, the application
MUST ignore that location. It can use other verified locations and
keys but MUST NOT send requests without a verified location.

#### Failed Refreshes and Expiration {#saml-expiration}

A provider MUST NOT use retrieved metadata that fails validation.
Neither a retrieval failure nor a validation failure changes the
retrieval time or expiration of the last validated copy. Subject to
{{saml-keys}}, that copy remains usable until the earliest applicable
entity or role `validUntil` (E76 of {{SAML2-ERRATA}}) or 7 days after
retrieval, whichever comes first. `cacheDuration` governs refresh only
(E94 of {{SAML2-ERRATA}}). Without valid metadata, providers MUST stop
operations that depend on it.

#### Signing and Encryption Keys {#saml-keys}

* A provider MUST publish a new signing key at least 48 hours before
  using it, unless the earlier key is compromised.
* A provider MUST NOT sign with a key that its current metadata omits.
* A provider MUST NOT encrypt with a key from metadata that it retrieved
  more than 48 hours earlier and MUST NOT omit encryption for this
  reason.
* A provider MUST be able to decrypt with an encryption key for at least
  72 hours after removing it from its metadata, unless that key is
  compromised.

### Reusing Identifiers and Locations After Removal {#saml-reuse}

The peer may retain a removed configuration indefinitely ({{state}}).
The identity provider MUST NOT reuse its issuer, service provider
entity identifier and ACS location together for a different tenant at
either provider unless it verifies that the application removed the old
configuration or will reject new assertions under it, even across key
rotations.

## Releasing User Attributes {#sso-attributes}

Providers configure attribute mappings separately. The publisher MUST
release only attributes its administrator permits for that configuration
in SAML assertions, ID Tokens or UserInfo. Shared metadata or client
registrations confer no permission. Changes to either MUST NOT expand
release.

## Linking Existing Accounts {#accounts}

Setup MUST NOT by itself link an existing account. Linking requires
proof of account ownership or assignment by an application administrator
authorized to manage those bindings. One assignment can cover multiple
accounts. Except on restoration ({{restoration}}), a binding MUST NOT
authorize sign-in under another SSO configuration unless independently
established there.

The application MUST preserve existing bindings on an identical retry,
on restoration under {{restoration}}, and on permitted metadata changes.
Disabling the configuration blocks use of the bindings. After the
application removes it, existing accounts require new bindings, even
if the new configuration has identical terms.

Account creation and privileges require independent policy.

## Disabling Single Sign-On {#sso-disable}

Each provider MUST refuse sign-in through a configuration that is
disabled or removed locally. This applies even if sign-in began while
the configuration was active. The publisher MUST check that its
configuration is active before issuing a SAML assertion, a sign-in
authorization code, or an ID Token. The application MUST check that
its selected configuration is active before accepting the assertion
or ID Token to complete sign-in. Existing sessions and credentials
remain subject to their own revocation rules.

When a provider disables or removes an SSO configuration, it MUST
cancel unfinished setup of SSO between the same two tenants and apply
any prohibition on new setup ({{restoration}}) to all methods of SSO
between them, including SSO configurations established by profiles.

Restoring the same SSO method on identical terms preserves account
bindings ({{accounts}}). Changing methods requires removal first.
Removal leaves any prohibition in place for both methods.

# User Provisioning {#scim}

The application acts as the SCIM client and the publisher as the SCIM
service provider. This OPTIONAL service ({{RFC7643}}, {{RFC7644}})
reverses the roles in Acme's SSO connection ({{linked-setup}}).

| Service | Application | Publisher |
| --- | --- | --- |
| SSO | Payroll (`AcmeProd`) | Login (`AcmeStaff`) |
| User provisioning | Login (`AcmeStaff`) | Payroll (`AcmeProd`) |
{: #acme-roles title="Provider Roles for Acme"}

Login obtains SCIM access tokens as described in {{access}}.

## Authorization Details {#scim-details}

The service type is `urn:ietf:params:oauth:tenant-connection:scim`. The
request uses only the common members ({{details}}). Payroll is now
the publisher, so `tenant` is `AcmeProd`.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:scim",
    "tenant": "AcmeProd",
    "aud_tenant": "AcmeStaff"
  }
]
~~~

## Administrator Authority {#scim-approval}

In addition to {{admin-approval}}, each provider MUST verify its
administrator's authority for the relevant action.

* **Application.** Disclose the users and groups of `aud_tenant` to
  the publisher.
* **Publisher.** Manage the users and groups of `tenant`.

Before approval, the publisher MUST also tell its administrator whether
the application will be able to read users and groups from other sources
({{scim-operations}}).

## Configuration Response {#scim-response}

The REQUIRED string `scim_base_uri` is the SCIM base URI for `tenant`
({{Section 1.3 of RFC7644}}). It MUST be an absolute HTTPS URL
without user information, query or fragment and MUST differ from
`tenant_configuration_endpoint` ({{discovery}}).

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:scim",
  "application": "https://login.example",
  "aud_tenant": "AcmeStaff",
  "issuer": "https://as.payroll.example",
  "tenant": "AcmeProd",
  "scim_base_uri": "https://payroll.example/scim/v2/AcmeProd"
}
~~~

If `scim_base_uri` and `issuer` have different origins, the application
MUST reject the response unless it verifies, using trusted operator
information independent of the response, that the same operator runs
the publisher and the SCIM service at that URI.

## SCIM Access Tokens and Operations {#scim-access}

The publisher MUST support the client credentials grant as described in
{{access}} and advertise it ({{capabilities}}). The application MUST NOT
send a SCIM request before it commits the configuration.

### Obtaining a SCIM Access Token {#scim-token}

The application uses the exact `scim_base_uri` as `resource` in its
token request ({{access}}) and omits `scope`. The token is valid only
for SCIM endpoints under that URI ({{Section 3.2 of RFC7644}}). The
publisher MUST reject setup tokens at SCIM endpoints and SCIM tokens at
the configuration endpoint.

After a 401 due to expiration, the application can obtain a new token
and repeat the request.

### Authorizing SCIM Operations {#scim-operations}

For each SCIM request, the publisher MUST perform three checks.

1. **Token.** Verify the access token and DPoP proof ({{Section 7 of
   RFC9449}}). The publisher MUST NOT accept the access token as a
   bearer token.
2. **Tenant.** Restrict access to the connection's `tenant`, regardless
   of the request URI or content. A base URI can serve several tenants
   ({{Section 6 of RFC7644}}).
3. **Operation.** Permit only operations on users and groups
   ({{Section 4 of RFC7643}}) and retrieval from the service provider
   configuration endpoints ({{Section 4 of RFC7644}}). Other resource
   types require a separately defined service.

Unless the publisher restricts reads, the application can read all users
and groups of the tenant, including those from other sources.

#### Changes Requiring Separate Permission {#scim-permissions}

The publisher MUST reject the following changes unless an administrator
with authority over the affected accounts and groups explicitly
authorizes them for this connection, separately from service approval.

* Creating, modifying or deleting accounts or groups privileged before
  or after the operation, including privileged membership changes.
* Modifying or deleting accounts or groups provisioned by other means
  ({{scim-accounts}}).

When determining privilege, the publisher MUST consider attribute
changes (e.g., `roles` and `entitlements`) and nested or dynamic group
membership ({{Section 4.1.2 of RFC7643}}).

Authorization of these changes ends when the publisher disables or
removes the connection. Restoration ({{restoration}}) does not renew it.

#### Bulk Requests and Errors {#scim-bulk}

For bulk requests ({{Section 3.7 of RFC7644}}), the publisher MUST
apply all the requirements in {{scim-operations}} to each operation.

For each change prohibited on this connection, the publisher MUST
respond to that operation with HTTP status code 403 and a SCIM error
response ({{Section 3.12 of RFC7644}}).
The application SHOULD report the denial to its administrator and
SHOULD NOT automatically repeat the operation.

## Tracking Provisioned Accounts and Groups {#scim-accounts}

The publisher MUST distinguish the accounts and groups provisioned
through a connection from those provisioned through another connection
or by other means. They stay with that connection while it is active at
the publisher, even if the application removes the connection and sets
it up again.

When replacing a disabled connection under {{restoration}}, the
publisher MUST preserve the association of those accounts and groups
with the replacement connection.

After removing the connection, the publisher MUST NOT treat
earlier accounts or groups as provisioned through a new connection
unless both conditions hold:

* Both qualified tenant identifiers match those of the earlier
  connection.
* An administrator with authority over the affected accounts and groups
  explicitly decides to treat them as provisioned through the new
  connection. This decision is separate from approving the service.

The restrictions on privileged accounts and groups still apply
({{scim-permissions}}).

If a create request fails with HTTP status code 409 because a value is
already in use ({{Section 3.3 of RFC7644}}), the application MUST NOT
treat this alone as evidence that the existing resource represents the
intended user or group.

## Linking Provisioned Accounts to SSO {#scim-linking}

Provisioning never links an account by itself ({{accounts}}). An
administrator assigning SSO subjects by SCIM attribute MUST identify
both the provisioning connection and the SSO configuration.

* A value shared by several accounts on that connection MUST NOT be
  used. Even `externalId` can repeat ({{Section 3.1 of RFC7643}}).
* The assignment MUST NOT reuse a subject bound to another account
  under that configuration without a separate administrator decision.
* Attribute changes MUST NOT add, change or move bindings for an
  already bound account without new proof or assignment.

## Disabling Provisioning {#scim-disable}

Disabling or removing provisioning leaves SSO, accounts, groups and
sessions unchanged ({{disable}}). Restoration requires fresh setup
({{restoration}}).

# API Access {#api-access}

Acme wants Payroll to read its employee directory at Login without a
signed-in user. The application acts as the OAuth client. The publisher
operates the authorization server and the protected resources.

OAuth leaves open how a client is authorized to use the client
credentials grant ({{Section 4.4 of RFC6749}}). This OPTIONAL service
authorizes an application to obtain access tokens for one pair of
tenants, limited to the resources and scopes that the administrators
approved. It can use either grant in {{access}}. User provisioning
with SCIM has its own service ({{scim}}).

## Authorization Details {#api-access-details}

The service type is
`urn:ietf:params:oauth:tenant-connection:api-access`. The request
adds two members. They are REQUIRED at setup and absent from token
requests ({{access-request}}).

`locations`
: Nonempty array of distinct strings ({{Section 2.2 of RFC9396}}). Each
  is the absolute URI, without a fragment component, of a protected
  resource that the client will use as `resource` ({{RFC8707}}). The
  application obtains the exact values from the publisher, for example
  from its API documentation.

`scope`
: Nonempty string of distinct scopes ({{Section 3.3 of RFC6749}}). The
  scopes apply to every resource in `locations`. Their order is not
  significant in comparisons.

Payroll requests read access to the directory of `AcmeStaff`.

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-connection:api-access",
    "tenant": "AcmeStaff",
    "aud_tenant": "AcmeProd",
    "locations": ["https://api.login.example"],
    "scope": "directory.read"
  }
]
~~~

The publisher MUST reject a pushed request that names a resource or
scope it does not offer for this service, using the
`invalid_authorization_details` error code ({{par-error}}). It MUST NOT
offer a resource or scope that gives access to the tenant configuration
endpoint or to SCIM endpoints used for user provisioning ({{scim}}).

An application that does not divide its customers into tenants still
supplies an identifier that it controls, such as an account identifier.
An application that serves only one customer can use a fixed value.

The configuration response has no additional members, and the application
MAY commit without confirmation ({{completion}}).

## Client Permission {#api-access-permission}

For this service only, a client that the authorization server
authenticates using its Client ID Metadata Document
({{client-document}}) has permission to represent every tenant that its
origin assigns, unless the operator has limited or withdrawn that
permission. The origin itself identifies the operator. No earlier
relationship between the operators is needed, and the server can
retrieve the document without first verifying who the operator is
({{ssrf}}).

This is sufficient because a client that names a tenant falsely gains no
access beyond what the publisher's administrator approves for that
client. It does not let the client sign in users or act for another
client.

A publisher can still require registration or permission in advance. It
MUST be able to block a client identifier or an origin. When it blocks
either, it MUST disable the connections of every affected client for
this service ({{disable}}). It MUST NOT rely on this section for an
origin where it knows that parties other than the operator can publish
documents.

## Administrator Authority {#api-access-approval}

In addition to {{admin-approval}}, each provider MUST verify its
administrator's authority for the relevant action.

* **Application.** Let the application use the requested access on
  behalf of `aud_tenant`.
* **Publisher.** Give an external application the requested access to
  `tenant`.

Before approval, the publisher MUST also show its administrator all of
the following.

* The complete client identifier, and whether the publisher has
  independently verified who operates that exact client. Verifying the
  operator of the origin is not enough, because others might be able to
  publish documents there. If the publisher has not verified the client,
  it MUST mark the client's name, logo and tenant identifier as supplied
  by the client.
* Each requested resource, and what each scope permits.
* That access continues without a signed-in user until the connection is
  disabled or removed.

The administrator approves or denies the request as a whole. The
publisher MUST NOT commit with fewer or additional resources or scopes.
Changing them requires removal and new setup ({{update}}).

## Obtaining and Using Access Tokens {#api-access-token}

The publisher MUST support the client credentials grant as described in
{{access}} and advertise it ({{capabilities}}). The application MUST NOT
request an access token for this service before it commits the
configuration.

Payroll uses client credentials to request a token for the directory of
`AcmeStaff`. It omits `scope` because it needs all the approved scopes.

~~~ http-message
POST /token HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ACCESS_PROOF
Content-Length: 382

grant_type=client_credentials
  &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
  %3Aclient-assertion-type%3Ajwt-bearer
  &client_assertion=EXAMPLE_ACCESS_ASSERTION
  &authorization_details=%5B%7B%22type%22%3A%22urn%3Aietf%3Aparams
  %3Aoauth%3Atenant-connection%3Aapi-access%22%2C%22tenant%22%3A
  %22AcmeStaff%22%2C%22aud_tenant%22%3A%22AcmeProd%22%7D%5D
  &resource=https%3A%2F%2Fapi.login.example
~~~

For each request to a protected resource, the publisher MUST perform
three checks.

1. **Token.** Verify the access token and DPoP proof ({{Section 7 of
   RFC9449}}). The publisher MUST NOT accept the access token as a
   bearer token.
2. **Tenant.** Restrict access to the connection's `tenant`, regardless
   of the request URI or content.
3. **Scope.** Permit only operations that the granted scopes allow.

If the first check fails, the publisher responds as described in
{{Section 7.1 of RFC9449}}. If the scopes are insufficient, it uses the
`insufficient_scope` error code ({{Section 3.1 of RFC6750}}).

The token represents the application, not a user. It is not evidence that
a user is present or has consented.

# Workload Identity Provider Registration {#workload}

Acme wants workloads in `AcmeBuilds` at its build platform to request
access to `AcmeProd` at Payroll. The application registers the publisher's
workload identity provider at its own authorization server.

This OPTIONAL service supplies the registration procedure left open by
{{Section 6 of I-D.carleton-workload-authz-grant}}. A registration
binds one workload tenant to one application tenant. It grants no
permissions and creates no workload client or credential.

## Authorization Details {#workload-details}

The service type is `urn:ietf:params:oauth:tenant-connection:workload`.
The REQUIRED string `authorization_server` is the HTTPS issuer identifier
of the application's authorization server accepting workload grants
for `aud_tenant` ({{RFC8414}}).

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-connection:workload",
    "tenant": "AcmeBuilds",
    "aud_tenant": "AcmeProd",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

## Tenant Verification and Approval {#workload-verification}

This service requires ownership evidence ({{ownership}}). Both
providers MUST verify administrator authority to establish workload
trust for this pair. The publisher MUST verify that the application
designated `authorization_server` for `aud_tenant`.

Authenticated PAR suffices only for an issuer at the application origin
when registration or publisher policy confirms the operator permits
the client to designate servers. Otherwise, the publisher MUST use
trusted operator information. For a per-tenant issuer, the publisher
MUST verify assignment of that exact issuer identifier to `aud_tenant`,
using trusted operator information.

## Configuration Response {#workload-response}

The REQUIRED string `workload_issuer` names the HTTPS issuer that
signs grants for `tenant`. It can differ from the setup issuer.

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:workload",
  "application": "https://payroll.example",
  "aud_tenant": "AcmeProd",
  "issuer": "https://build.example",
  "tenant": "AcmeBuilds",
  "workload_issuer": "https://workloads.build.example"
}
~~~

The publisher MUST return a workload issuer only if `tenant` identifies
the same tenant at both `workload_issuer` and `issuer`.

If the issuers differ, the application MUST reject the response unless
it verifies, using trusted operator information and before retrieving
workload metadata, that the same operator runs both issuers.

The application retrieves workload issuer metadata as in
{{metadata-retrieval}}, including the 404 fallback. The metadata MUST
contain an `issuer` exactly matching `workload_issuer` and a `jwks_uri`.
No other checks from {{discovery}} apply.

## Binding the Workload Issuer to the Application {#workload-binding}

The application MUST bind the verified workload issuer, its `jwks_uri`
and `tenant` to the requested authorization server and `aud_tenant`.
Only `jwks_uri` can change on refresh ({{metadata-refresh}}).

### Application Tenant Identifiers {#workload-tenant-ids}

Grants omit the application origin. The application's authorization
server MUST ensure each `aud_tenant` identifies one tenant across all
origins under its issuer and MUST NOT reassign it, even after removal.

## Workload Authorization Grants {#workload-grants}

### Issuing a Grant {#workload-claims}

For these registrations the workload identity provider MUST sign
`iss`, `tenant` and `aud_tenant` as specified in {{workload-validation}},
even for single-tenant deployments (Section 2.2 of {{OIDC-ENTERPRISE}}).
This tightens {{Section 6.3 of I-D.carleton-workload-authz-grant}}.

Once the publisher has committed a registration that relies on an
issuer, a `tenant` claim in any grant that the issuer signs for that
authorization server MUST identify the tenant for which the grant is
signed. The issuer MUST NOT let a workload or tenant choose the value.
Both requirements continue after the publisher disables or removes the
registration, because the application might still accept grants
({{state}}).

The issuer MUST NOT sign a grant for a workload in which `sub` equals
`iss`. That value identifies a connection assertion
({{access-assertion}}).

The following example omits unrelated claims.

~~~ json
{
  "iss": "https://workloads.build.example",
  "tenant": "AcmeBuilds",
  "aud": "https://as.payroll.example",
  "aud_tenant": "AcmeProd"
}
~~~

### Validating a Grant {#workload-validation}

This section applies to registrations established by this service. The
application's authorization server applies {{Section 6 of
I-D.carleton-workload-authz-grant}}. It MUST verify the signature using
only keys obtained from the `jwks_uri` currently registered for the
workload issuer ({{workload-binding}}) and still current ({{key-refresh}}).

It MUST reject a grant in which `sub` equals `iss`, unless it accepts the
grant as a connection assertion under {{assertion-processing}}.

It MUST find exactly one active registration matching all four signed
claims. Caller-supplied routing hints provide no evidence.

| Claim | Required match |
| --- | --- |
| `iss` | Registered workload issuer |
| `tenant` | Registered workload tenant |
| `aud` | The authorization server itself |
| `aud_tenant` | Registered application tenant, requested resource's tenant and any independently selected tenant |
{: #workload-match title="Selecting a Workload Registration"}

Payroll rejects the example grant for `AcmeSandbox` even if `AcmeBuilds`
also has a registration there.

If a grant fails any of these rules, the server MUST return the
`invalid_grant` error code, even if the failure concerns the requested
resource. If a server failure prevents a check, it responds with an HTTP
5xx status code instead. {{key-refresh}} covers unavailable keys. If the
grant is valid but lacks a permission, the errors in
{{Section 7 of I-D.carleton-workload-authz-grant}} apply.

The server evaluates permissions only in the selected tenant. It MUST
NOT retry against another tenant's registration.

## Disabling and Replacing Registrations {#workload-disable}

The publisher MUST stop issuing grants for a registration when it
disables or removes that registration. The application's authorization
server MUST reject every grant that does not match an active
registration ({{workload-validation}}). Disabling a registration at one
provider does not notify the other ({{workload-security}}).

The comparison in {{update}} includes both the issuer and the workload
issuer. A disabled registration can be replaced only on identical terms
({{restoration}}).

The application MUST reject a registration if a grant could also match
another active or disabled registration, other than the registration
being preserved or replaced.

# Defining Additional Services {#profiles}

Each profile specifies the provider roles, a distinct authorization
details type, request and response members, ownership evidence and
permissions, and effects of disablement, removal and restoration. It
states whether a connection gives access to protected resources
({{access}}).

## Access to Resources {#profile-resources}

A profile that gives access to protected resources specifies which
resources and operations a connection authorizes, how the application
learns each `resource` value, and whether it defines scopes. A resource
MUST NOT be the tenant configuration endpoint.

A connection assertion does not name the service, so the resource
identifier has to identify it. A publisher MUST NOT use the same resource
identifier for more than one service type, even after it removes the
connections that used it. The application is not told about a removal and
could otherwise obtain access for a different service.

The URLs of different resources can overlap, for example if one resource
identifier is a prefix of another. The publisher MUST determine from the
access token, not from the URL, which connection and service a request
uses. It MUST NOT accept a token issued for one
connection as authorization under another.

## SSO and Confirmation Rules {#profile-approval}

A profile that establishes SSO MUST specify how existing SSO
configurations are handled and MUST apply the requirements in
{{sso-disable}}.

A profile MAY permit the application to commit without confirmation only
if the configuration response has no additional members
({{config-response}}). Without explicit permission, the application
obtains confirmation as described in {{completion}}.

Control of a connection does not establish who owns a tenant
({{ownership}}). Acceptance of an issuer, key, or configuration for one
service does not authorize another service.

# Security Considerations {#security}

The security considerations of {{RFC9700}}, {{RFC9126}}, {{RFC9396}},
and {{RFC9449}} apply.
For workload identity providers, those of
{{I-D.carleton-workload-authz-grant}} also apply.

## Tenant Substitution {#tenant-substitution}

Approval at both providers does not show that the same customer owns
both tenants. An attacker who controls a tenant at one provider can
persuade an administrator at the other provider to approve the pair. An
administrator at a managed service provider can pair the tenants of two
unrelated customers. With SSO, users of the wrong tenant could then sign
in to the application. With user provisioning, the wrong tenant could
change the customer's user accounts or receive its user data.

The following measures limit this risk but do not remove it:

* Each provider shows its administrator the exact identifiers of both
  tenants and whether it has verified their ownership
  ({{admin-approval}}).
* The application does not take the publisher or its tenant from a setup
  initiation request ({{initiation-request}}).
* The publisher verifies the requester's tenant
  ({{authorization-endpoint}}) and the client's permission
  ({{client-auth}}).

The client can have permission for all tenants of its operator. The
publisher's administrator might therefore be the only one who can notice
a wrong application tenant.

With API access, the publisher might have no earlier relationship
with the application's operator ({{api-access-security}}).

A provider that needs more assurance can require ownership evidence for
any service ({{ownership}}).

A shared hostname, or a key in metadata that a tenant can edit, does not
prove control of an identifier or endpoint. Each provider MUST verify
operator assignments, including independent verification of values
outside the peer's origin. The one exception is the metadata of a
verified issuer, whose operator controls the endpoints and key sources
in it ({{discovery}}). {{metadata-refresh}} limits the changes that a
later metadata refresh can make.

## Browser and Token Security {#browser}

Independent selection ({{initiation-request}}) limits forged requests.
A requester can still be misled into choosing the wrong issuer or
tenant ({{tenant-substitution}}).

The application MUST NOT let an initiation request change an existing
connection, a pending transaction, or a session, except by
authenticating the requester.

The client MUST bind the browser session, requester, approval, tenants,
issuer, client identifier, redirect URI, PKCE code verifier, and
approved terms to the transaction.

Setup and sign-in can share a client and redirect URI. The client
MUST bind each response to the initiating transaction's purpose and
MUST NOT accept a response for the other purpose. In OIDC, all
registered redirect URIs, even later additions, are trusted for all
tenants the client represents. Separate clients allow separate URIs.

Both providers MUST protect local actions against request forgery,
framing, and replay. Providers keep secrets and authorization responses
out of logs, referrers, and third-party content. An endpoint other than
the tenant configuration endpoint MUST NOT accept an access token issued
for setup.

## Separate Approval {#separate-security}

An administrator who did not initiate setup may know the peer tenant
only from the approval screen ({{admin-approval}},
{{separate-approval}}).
A malicious requester or someone using a compromised account can
exploit this by choosing a familiar name for a tenant they control.

A provider can notify administrators about a pending request. Following
a link in a notification MUST NOT by itself approve the request.
Providers SHOULD limit the number of pending requests for each tenant
and requester.

A deferral code can remain valid for days. The client protects it, and
the DPoP key to which it is bound, as described in
{{Section 11 of I-D.ietf-oauth-deferred-token-response}}.

## Token Requests for Many Tenants {#access-security}

One application can act for many tenants. Client authentication or the
signature on a connection assertion proves which application acted, and
that application alone determines the tenant ({{access-scope}}). A
publisher cannot detect that the application named the wrong one.

With client credentials, the tenants and resource are not signed, and a
DPoP proof does not protect them ({{Section 11.7 of RFC9449}}). A
component that forwards the request could replace them with those of
another connection of the same client. The application SHOULD therefore
build the request and sign the client assertion in the same component
and send the request directly to the publisher. If separate components
handle these steps, a connection assertion prevents changes to the
tenants and to its `scope` claim. It does not sign the resource, so a
component could still replace that with another resource approved for the
same tenants, including one of another service.

An authorization server MUST use mutually exclusive validation rules for
different kinds of JWTs ({{Section 3.12 of RFC8725}}). It MUST NOT
accept a connection assertion as client authentication, as a user grant
or as a grant from a workload, or any other JWT as a connection
assertion.

* **Workload grants.** These have the same `typ` value. If two providers
  connect for provisioning in one direction and register a workload
  identity provider in the other, `iss`, `aud` and both tenant claims can
  also be equal. Only a `sub` value equal to `iss` identifies a
  connection assertion, and each kind is verified with the keys of its
  own registration ({{assertion-processing}}, {{workload-validation}}).
* **Client assertions.** If a client identifier equals the application
  origin, both kinds have the same `iss` and `sub` values. The server
  MUST reject a client assertion whose `typ` value is `oauth-wag+jwt`.

A compromised client key exposes every connection relying on it until
the key is withdrawn. An attacker can also request new connections
without application approval. Only publisher approval and any required
ownership evidence then stand in the way.

## Server-Side Request Forgery {#ssrf}

Providers retrieve metadata and keys from URLs that the peer supplies.
For each back-channel request, including a refresh, the provider MUST
use HTTPS and verify the certificate and host. After DNS resolution,
it MUST check the destination address it will actually use. It MUST
exclude private, loopback, link-local, special-use, and infrastructure
addresses unless separately provisioned for that purpose.

The provider MUST NOT send ambient credentials. It MUST limit the
request duration, the response size, and the resources used for
decompression and parsing. When processing XML, it MUST disable
resolution of external entities and external references.

The provider MUST NOT follow redirects on back-channel requests
except for SCIM protocol requests ({{scim-access}}).
{{Section 3.12 of RFC7644}} describes how SCIM clients handle HTTP
status codes 307 and 308. The application MUST NOT follow a redirect
unless the target is a SCIM endpoint under the approved `scim_base_uri`
({{scim-token}}). When following a redirect, it MUST repeat the
destination checks above and send a fresh DPoP proof for the new
target URI ({{Section 7 of RFC9449}}).

## Independent Provider State {#state}

The publisher cannot tell whether the application committed. It can
retain a configuration the application never made effective. The
application can commit one the publisher withdrew during confirmation
({{completion}}).

Neither provider receives notice when the other disables or removes a
connection. Operators who need revocation at both providers are advised
to coordinate removal directly.

## Account Linking {#linking}

An attacker who controls a tenant could assert someone else's email
address (Section 5.7 of {{OIDC-CORE}}). Automatically linking that
address to an existing account could give the attacker control of it.
{{accounts}} requires proof or an administrator's assignment.

## User Provisioning {#scim-security}

A stolen client key can allow changes to accounts, recovery addresses
and group memberships until the key or connection is disabled. Changes
survive removal. In addition to {{scim-permissions}}, publishers SHOULD
limit operations and attributes to those needed. Disabling provisioning
can leave departed users' accounts active.

## Deceptive API Access Requests {#api-access-security}

Anyone who can publish a Client ID Metadata Document can ask an
administrator to approve API access. Authentication shows only that
the same client made each request. An attacker can choose a familiar
name or logo and send the administrator a link that starts setup. Once
approved, the attacker keeps access without further interaction.

The administrator therefore needs the client identifier, not only the
name, to decide ({{api-access-approval}}). A publisher SHOULD let
each customer limit which clients its administrators can approve, and
SHOULD limit setup requests from clients whose operator it has not
verified. {{disable}} requires each provider to let administrators
review and disable connections.

A party that gains control of the client identifier's URL, for example
after the domain expires, can publish its own keys and use every
connection of the client (Section 10.4 of
{{I-D.ietf-oauth-client-id-metadata-document}}). Because no user is
involved, nobody might notice. Administrators are advised to remove
connections that are no longer needed.

The approved scopes limit what a compromised client can do.
Applications SHOULD request only the scopes they need.

## Workload Trust {#workload-security}

Ownership evidence ({{workload-verification}}) addresses registration
by the wrong organization ({{Section 10 of
I-D.carleton-workload-authz-grant}}). Even one customer can own several
tenants. A wrong pairing can expose resources without user interaction,
so providers can require independent evidence of the intended pairing.

The application relies on the publisher to ensure `tenant` denotes the
same tenant at both issuers ({{workload-response}}). Registration
conveys no authority to issue user grants. After local disablement the
peer can still accept outstanding grants until expiration ({{state}}).
Tokens, sessions and credentials retain their own revocation rules.

# Privacy Considerations

Tenant identifiers can reveal customers and correlate them across
providers. Setup exchanges neither user lists nor workload lists and
requires no user identifier. PAR keeps authorization details out of
the browser URL, but an issuer or client identifier can reveal a tenant.

Publisher-initiated setup ({{initiation-request}}) can disclose the
publisher's tenant to the application before setup begins. The publisher
can omit `tenant` from the initiation URL, but `iss` alone identifies
the tenant when the issuer serves only that tenant. These rules
limit disclosure.

* The publisher MUST send this request only when the requester chooses
  to connect the application.
* The application SHOULD keep the parameters out of logs.
* The application SHOULD suppress the `Referer` header field, for
  example by including `Referrer-Policy: no-referrer` in its response
  ({{Section 4.2.4 of RFC9700}}).

Providers SHOULD use opaque tenant identifiers, discard transaction
secrets after use and retain only data needed for operation, compliance
and audit. Providers disclose tenant identifiers and sign-in endpoints
only to administrators of the connection. Some records remain
necessary after removal ({{restoration}}, {{saml-reuse}}).

Provisioning transfers personal data. The application SHOULD send only
necessary users, groups and attributes. It may also see data from
other sources ({{scim-operations}}).

# IANA Considerations

## OAuth URI Registration

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Each URN in the first group
identifies an authorization details type. Until IANA registers them, the values are
provisional.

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
* URN: `urn:ietf:params:oauth:tenant-connection:api-access`
* Common Name: Tenant Connection Authorization for API Access
* Change Controller: IETF
* Specification Document(s): {{api-access}} of this document

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:workload`
* Common Name: Tenant Connection Authorization for Workload Identity
  Provider Registration
* Change Controller: IETF
* Specification Document(s): {{workload}} of this document

The following URN identifies an authorization grant profile.

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:grant-profile:tenant-connection`
* Common Name: Connection Assertion Profile of the Workload
  Authorization Grant
* Change Controller: IETF
* Specification Document(s): {{assertion-support}} of this document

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

--- back

# Setup Examples

## Reusing Ownership Evidence {#ownership-example}

Both providers require ownership evidence in this example. When Acme
subscribes, Payroll verifies that Acme owns `AcmeProd` and Login
verifies that Acme owns `AcmeStaff`. Each provider independently checks
both assignments in an authoritative directory that covers both SSO
and provisioning. The directory distinguishes Payroll's application
origin from its authorization server issuer.

When the providers switch roles for provisioning, each rechecks the
assignments for the new roles and identifiers, including Payroll's
issuer, and obtains fresh approval. If the directory covered only SSO,
neither provider could reuse its answer for provisioning.

## SSO Followed by User Provisioning {#linked-setup}

After SSO setup, Acme's administrator chooses provisioning in the
same browser. This requires separate approvals with reversed roles.

1. Payroll redirects the browser to Login's registered
   `initiate_tenant_connection_uri` ({{initiation}}).

   ~~~ http-message
   GET /connection/start?iss=https%3A%2F%2Fas.payroll.example
     &tenant=AcmeProd
     &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Ascim
     HTTP/1.1
   Host: login.example
   ~~~

2. Login authenticates the requester, who selects `AcmeStaff` and
   Payroll and enters `AcmeProd`. To offer a previously associated
   tenant, Login must first verify that `AcmeProd` at Payroll's
   application origin and `https://as.payroll.example` designate
   the same tenant ({{evidence}}).
3. Login verifies the issuer, obtains approval and pushes the request
   in {{scim-details}}. Payroll authenticates the requester, performs
   its checks and obtains approval.
4. Login retrieves {{scim-response}} and commits after confirmation.

SSO remains available while provisioning awaits approval. A failed or
abandoned provisioning setup leaves SSO unchanged.

# Open Issues {#issues}
{:removeinrfc}

1. Should SSO and user provisioning require ownership evidence
   ({{ownership}}) in addition to approval at both providers?
2. Publishers must support client credentials for access after setup,
   and connection assertions are optional ({{access}}). Are both needed?
   Is it appropriate to accept a connection assertion without the client
   authentication that Section 5 of
   {{I-D.ietf-oauth-client-id-metadata-document}} requires, and to use
   a JWT grant where {{Section 6.2 of RFC7521}} advises client
   credentials? Is a profile of
   {{I-D.carleton-workload-authz-grant}} suitable for a grant that the
   application signs for itself?
3. {{I-D.ietf-oauth-identity-assertion-authz-grant}}
   defines `aud_tenant` for the tenant of a resource authorization
   server. Is it also the right claim for the tenant of a Relying Party
   ({{oidc-processing}})?
4. API access needs no permission from the application's operator in
   advance ({{api-access-permission}}). Is this appropriate, and
   should it apply to other services?
5. Changing the resources or scopes of API access requires removal and
   new setup ({{api-access-approval}}). Should an administrator be
   able to approve additional scopes for an active connection?
