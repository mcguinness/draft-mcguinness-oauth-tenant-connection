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

--- abstract

This document defines an OAuth 2.0 protocol for connecting two tenants
of the same customer. Each connection authorizes one service for one
pair of tenants. An administrator at each provider approves the service.
A provider can also require independent evidence of common ownership.

One provider requests the service using Rich Authorization Requests and
retrieves the approved configuration from the other. Where supported,
a JWT authorization grant provides access after setup.

This document defines services for single sign-on with OpenID Connect
or SAML 2.0, user provisioning with the System for Cross-domain Identity
Management (SCIM), and registration of a workload identity provider.

--- middle

# Introduction

An organization can have a separate administrative domain, or tenant,
at each of several online services. To enable services such as single
sign-on (SSO) and user provisioning, the providers need to identify the
organization's tenants and agree on the configuration of each service.

Administrators typically exchange identifiers, metadata, and keys
manually or through product-specific integrations. Replacing shared
secrets with federated credentials does not remove this step, because
administrators often still copy issuers, endpoints, and client
identifiers. Each provider is configured separately. An error at either
provider can give users of one tenant access to another customer's
resources.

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
configuration from the publisher. For user provisioning, it then uses
signed connection assertions to obtain access tokens ({{access}}).

A connection covers one service. An administrator at each provider
approves the service for the specified pair of tenants. SSO and user
provisioning require separate approvals even when the same person
configures both. Each provider can disable a connection independently
({{lifecycle}}).

Approval at both providers does not establish that the same customer
owns both tenants ({{tenant-substitution}}). Either provider can
require independent evidence of ownership. Registration of a workload
identity provider always requires it ({{ownership}}).

## Scope {#scope}

This document defines authorization details types for SSO using OpenID
Connect or SAML 2.0 ({{sso}}), user provisioning using the System for
Cross-domain Identity Management (SCIM) ({{scim}}), and registration
of workload identity providers ({{workload}}). Providers implement the
roles and services they need. {{profiles}} describes how to define
additional services.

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

The person who carries out setup in the browser is the requester.
Setup starts at the application or, if supported, at the publisher
({{initiation}}). In either case, the application requests the
configuration and the publisher supplies it.

At each provider, the requester can approve the service if authorized
({{approval}}). Another administrator can approve it, including in
advance ({{separate-approval}}).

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

The two commits are independent. If the token response is lost, Login
may already have committed. Payroll abandons the setup. If Login could
still commit it, Payroll waits until the commit deadline
({{commit-deadlines}}) before starting a new authorization with the
same details ({{recovery}}).

If verification and approval finish while the requester waits, an
application can set up SSO without publisher-initiated setup
({{initiation}}), deferred token responses ({{deferral}}), or connection
assertions ({{access}}).

## Services and Provider Roles {#service-comparison}

The service determines which provider takes each role. For user
provisioning, the roles reverse. Login requests the SCIM configuration
from Payroll ({{linked-setup}}). Disabling provisioning leaves SSO in
place.

| Service | Application | Publisher |
| --- | --- | --- |
| OpenID Connect | Relying Party | OpenID Provider |
| SAML 2.0 | Service provider | Identity provider |
| User provisioning | SCIM client | SCIM service provider |
| Workload | Operates the authorization server that accepts workload grants | Operates the workload identity provider |
{: #roles title="Provider Roles by Service"}

All four services use the same setup requirements ({{prerequisites}})
and exchange ({{authorization}}).
Either provider can require ownership evidence where the service makes
it optional. **Confirmation** is the application administrator's review
and acceptance of the returned configuration ({{completion}}). An
**update** changes an active connection ({{update}}).

| Service | Ownership evidence | Confirmation | Updates |
| --- | --- | --- | --- |
| OpenID Connect | Optional | Conditional | No |
| SAML 2.0 | Optional | Required | Yes |
| User provisioning | Optional | Required | Yes |
| Workload | Required | Required | No |
{: #service-rules title="Setup Requirements by Service"}

* **SSO.** Apply the shared rules in {{sso}} and the rules for
  OpenID Connect ({{oidc}}) or SAML ({{saml}}).
* **User provisioning.** Use SCIM ({{scim}}) with connection assertions
  ({{access}}) to obtain access tokens after setup.
* **Workload.** Register a workload identity provider ({{workload}})
  to establish which grants the application can accept.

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
: One attempt to establish or update a connection, also called a
  transaction. It ends when the application commits or abandons it.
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

The publisher verifies which tenants the client can represent. The
application verifies which issuer and endpoints to use. Both providers
verify the tenant pair and obtain approval. The timing of these checks
differs by role ({{check-schedule}}).

## Registering the Application {#client}

The authorization server obtains the application origin, redirect URIs,
and keys from a trusted registration. The application origin consists of
the `https` scheme, the lowercase host, and any non-default port. It has
no trailing slash.

The authorization server MUST associate each client identifier with
exactly one verified application origin and each origin with exactly one
application operator. It MUST reject a client that can act for multiple
operators.

A client can serve several tenants at one application origin. The
authorization server MUST verify that the operator permits the client to
represent the requested tenant. The operator can name the tenant or
grant permission for all tenants it assigns. Permission for all tenants
is given once for a client identifier and also covers customers that the
operator adds later.

The authorization server obtains this permission through a channel it
authenticates independently of the client, for example during partner
onboarding. Neither a tenant identifier in `client_id` nor a Client ID
Metadata Document alone grants permission. Registration can also limit
the client to specific services ({{Section 10 of RFC9396}}).

### Client ID Metadata Documents {#client-document}

An authorization server can register a client in advance, with or
without a Client ID Metadata Document.

The RECOMMENDED client identifier is the URL of a Client ID Metadata
Document ({{I-D.ietf-oauth-client-id-metadata-document}}). Authorization
servers SHOULD support these documents. An application can then use the
same client identifier at every publisher without registering separately
with each. One identifier can also serve all its tenants, except in the
case described in {{oidc-clients}}. The URL needs to be stable,
because a change of client requires a new connection
({{connection-state}}).

The following requirements apply whenever the authorization server uses
a Client ID Metadata Document, including for a client that it registered
in advance:

* The application origin is the origin of the client identifier. The
  authorization server MUST verify this origin and its operator before
  retrieving the document.
* The authorization server MUST reject the document if the redirect URIs
  or `jwks_uri` have another origin.
* The document MUST list `private_key_jwt` in
  `token_endpoint_auth_methods_supported`. The authorization server MUST
  reject a document that does not meet this requirement.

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
* `private_key_jwt` client authentication and Demonstrating Proof of
  Possession (DPoP) {{RFC9449}}, each with a signature algorithm that
  the client supports.

If any required endpoint or capability is missing or invalid, the client
MUST abort setup.

If the publisher has not registered the client in advance, the client
MUST NOT send a pushed authorization request unless the metadata also
contains `client_id_metadata_document_supported` with the value `true`
(Section 8 of {{I-D.ietf-oauth-client-id-metadata-document}}).

Support for connection assertions ({{access}}) is needed only for
services that use them, such as user provisioning ({{scim-access}}).
The client MUST NOT send a connection assertion unless
`grant_types_supported` includes the `jwt-pop` grant type and
`jwt_grant_cnf_methods_supported` includes `jkt`.

## Verifying the Tenant Pair {#evidence}

Each provider MUST obtain its own administrator's approval of the
service for the exact values of both qualified tenant identifiers
({{admin-approval}}). The same person can approve at both providers.

Each provider relies on the peer's operator to verify the peer tenant's
administrator. The application verifies the publisher's issuer
({{discovery}}). The publisher checks the client's permission for
`aud_tenant` ({{client}}) and that `tenant` is the requester's tenant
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

A provider might use an onboarding or federation record that documents
verified ownership, or a directory that is independent of the peer and
authoritative for tenant ownership. This document leaves the choice of
source to the provider. The provider MUST respect each source's scope
and validity. Within those limits, it can reuse evidence across
services ({{ownership-example}}).

Client permission, consent, browser or client input, approvals or their
results, existing connections, and a person's confirmation of a
particular tenant pair MUST NOT be used as ownership evidence.

The protocol does not report whether the peer verified ownership.
Common ownership alone grants no authority. Acme might own development
and production tenants but approve SSO only for production.

## Requester Authentication and Service Approval {#approval}

The requester uses one browser throughout setup and can use different
accounts at the two providers.

### Authenticating the Requester {#requester-auth}

Each provider MUST actively authenticate the requester and verify
permission to request the service for its tenant. The application does
so after setup starts. The publisher does so after accepting the pushed
authorization request.

An existing session alone is insufficient. A provider that uses SSO MUST
verify that the identity provider reauthenticated the requester after
the applicable event, for example by checking the `auth_time` claim
({{OIDC-CORE}}).

### What the Administrator Approves {#admin-approval}

The application obtains approval before PAR. The publisher obtains it
before issuing the authorization code or during deferral ({{deferral}}).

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

The provider MUST bind approval to one setup, the service type, both
qualified tenant identifiers, the client identifier, and all other
approved terms. {{separate-approval}} describes how to bind an approval
granted before setup starts.

The scope depends on the provider's role.

* At the application, approval covers the values known before the pushed
  authorization request. Any required confirmation covers the returned
  configuration ({{completion}}).
* At the publisher, approval covers the complete configuration it will
  commit.

In both cases, the covered values include verified identifiers,
endpoints, and tenant assignments in referenced metadata. If a covered
value changes during setup, even at the same URL, the provider MUST
stop. Verified key rotation alone does not invalidate approval.

Each provider MUST limit the approval's lifetime and allow revocation
until it commits.

## Separate and Advance Approval {#separate-approval}

Separate approval and advance approval are each OPTIONAL.

The requester may lack authority, or policy may require separate
approval. Whenever another administrator approves, the provider MUST
actively authenticate that administrator for the approval and MUST
identify the requester to that administrator.

An administrator can also approve a service before setup starts. The
provider MUST then identify to the administrator who can use the
approval, instead of the requester.

When a setup reaches the point where the provider would ask for
approval, the provider MUST bind the advance approval to that setup if
the approval is not yet bound, the requester is permitted to use it, and
all values that it covers match ({{admin-approval}}).

Once bound, the approval MUST NOT be used for another setup, even if
the first one fails or is abandoned. A setup with different values
needs its own approval and does not use up the advance approval.

For example, a Payroll administrator approves SSO in advance between
`AcmeStaff` at Login and `AcmeProd` at Payroll. A request to connect
`AcmeStaff` to Payroll's `AcmeSandbox` leaves that approval available.
Once Payroll binds the approval to a matching setup, a new setup needs
fresh approval even if the original setup failed.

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

When rechecking ownership evidence, verify that it remains valid for
both qualified tenant identifiers. For conflicts, check existing SSO
configurations ({{sso-configurations}}, {{sso-selection}}), connections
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
RFC6749}}) with the security requirements of {{RFC9700}}. The same
exchange applies to retries and updates ({{lifecycle}}). See
{{setup-errors}} for error responses and recovery.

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
| SAML 2.0 | `sp_entity_id`, `sp_metadata_uri` | `idp_entity_id`, `idp_metadata_uri`, `acs_locations` |
| User provisioning | None | `scim_base_uri` |
| Workload | `authorization_server` | `workload_issuer` |
{: #service-fields title="Service-Specific Request and Response Members"}

### Identifier and Comparison Rules {#comparison}

Both providers MUST control their tenant identifiers and MUST NOT
reassign them. A tenant identifier is an opaque string to the peer. The
`tenant` and `aud_tenant` members can have the same value.

The client identifier and the `aud_tenant` value in the authorization
details MUST be StringOrURI values ({{Section 2 of RFC7519}}) and MUST
differ from each other ({{assertion-security}}). A connection assertion
uses these values as `iss` and `sub`, respectively ({{assertion}}).

The client checks these conditions before sending the pushed
authorization request. The authorization server rejects a request that
fails any of them.

Clients and servers MUST reject duplicate member names, unknown members,
missing required members, and invalid values in both the authorization
details object and the configuration response ({{config-response}}).
Both objects use the same comparison rules.

* Compare strings, including URIs, exactly ({{Section 6.2.1 of
  RFC3986}}).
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

During setup, the client MUST authenticate at both the PAR and token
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

The client MUST include a DPoP proof in the DPoP HTTP header field,
using a key generated for this transaction. The proof binds the
authorization code to that key ({{Section 10.1 of RFC9449}}).

Before accepting the request, the authorization server MUST authenticate
the client, validate the DPoP proof and authorization details, and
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

A successful token response ({{Section 5.1 of RFC6749}},
{{Section 7 of RFC9396}}) contains four required parameters.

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

A successful response has HTTP status code 200, the media type
`application/json`, and the `Cache-Control: no-store` header field. The
body is a UTF-8 JSON object with five common string members and any
additional members defined for the service.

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

For OpenID Connect, the identity provider returns just the five common
members ({{oidc-setup}}).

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

The application completes setup by committing the verified
configuration. It MAY commit without administrator confirmation only
when all three conditions hold at the time of the commit.

* The service permits the application to commit without confirmation
  ({{profiles}}). OpenID Connect ({{oidc-setup}}) is the only such
  service defined here.
* The approval obtained before PAR is still valid.
* The original setup access token has not expired according to its
  `expires_in` value.

Otherwise, an administrator MUST confirm the request and the verified
configuration before the application commits. Confirmation cannot
replace an expired or revoked approval.

* The administrator who confirms can differ from the one who approved
  the service, but MUST have the authority to configure it.
* The application MUST actively authenticate that administrator for the
  confirmation, unless the administrator is the requester and the token
  response was not deferred ({{deferral}}).
* The access token can expire during confirmation. The application does
  not need to repeat the configuration request.

With or without confirmation, the application MUST perform the checks in
{{rechecks}} when it commits the configuration. It MUST NOT commit a
canceled setup. The publisher can disable or remove the
connection before the application commits, without the application's
knowledge ({{state}}).

# Setup Errors and Recovery {#setup-errors}

## When to Retry or Restart {#recovery}

The client MUST NOT replay an authorization code or automatically retry
a denied request. A failed authorization or token request requires a new
setup, except as shown in {{retry-actions}} or while a deferred token
response is pending ({{polling}}).

| Event | What the application does |
| --- | --- |
| Nonce challenge | Retry with a fresh proof for the same key and, where required, a fresh client assertion. |
| PAR response lost, or PAR returned an HTTP 5xx status code | Repeat the request in the same setup with a new DPoP proof and a new client assertion. |
| Response to code redemption lost, or redemption returned an HTTP 5xx status code | The publisher might have committed. Abandon the setup. When another setup can begin ({{commit-deadlines}}), start a new authorization with the same details. |
| Poll response lost, or a poll returned an HTTP 5xx status code | Poll again with the same deferral code. If the server returns `invalid_grant`, the publisher might have committed. Abandon the setup and start a new authorization with the same details ({{commit-deadlines}}). |
| Configuration GET interrupted | Retry the GET with a new proof while the token is valid. |
| Token expired before the configuration request succeeded | Abandon the unfinished setup and start a new authorization with the same details. |
| Confirmation refused or an approved value changed | Do not commit. If the publisher has already committed, different terms require an update or removal there ({{update}}). |
| Identical retry approved | Preserve the active connection ({{update}}). |
{: #retry-actions title="Recovery During Setup"}

Error responses do not always identify the failed check. A provider
SHOULD explain a setup failure to its own administrators who have
authority to configure the service and withhold the reason from the
peer.

## PAR Endpoint Errors {#par-error}

The PAR endpoint reports errors as defined in {{Section 2.3 of RFC9126}}.

`invalid_client`
: Client authentication failed, or the Client ID Metadata Document is
  not acceptable. If a temporary failure prevents retrieval of the
  document or the client's keys and no usable copy remains
  ({{key-refresh}}), the authorization server responds with HTTP status
  code 503 instead (Section 6.1 of
  {{I-D.ietf-oauth-client-id-metadata-document}}).

`invalid_dpop_proof`
: The DPoP proof is missing or invalid. A `dpop_jkt` parameter alone
  does not satisfy the proof requirement ({{client-auth}}).

`invalid_authorization_details`
: The authorization details are invalid, the type is not supported, or
  the client does not have permission for the tenant or type.

`invalid_request`
: The `S256` code challenge method is missing, the `scope` or
  `resource` parameter is present, or a supplied `dpop_jkt` value
  differs from the thumbprint of the key in a valid DPoP proof
  ({{Section 10.1 of RFC9449}}).

If the authorization server returns the `use_dpop_nonce` error code
({{Section 8 of RFC9449}}), the client can retry the request with the
supplied nonce, a new DPoP proof for the same key, and a new client
assertion.

## Authorization Endpoint Errors {#authorization-errors}

The authorization endpoint reports errors as defined in
{{Section 4.1.2.1 of RFC6749}}.

`invalid_request`
: The `request_uri` parameter is missing, or the request overrides a
  pushed parameter.

`access_denied`
: One of the following conditions applies:

  * Approval was denied, or no administrator with authority can approve
    the service.
  * The requester is not permitted to request the service.
  * The requester's tenant does not match the request.
  * Tenant verification failed ({{evidence}}).
  * A local prohibition applies ({{restoration}}).
  * The request conflicts with existing configuration.

## Token Endpoint Errors {#token-error}

At code redemption, the token endpoint reports errors as defined in
{{Section 5.2 of RFC6749}}. For polling errors, see {{polling}}.

`invalid_client`
: Client authentication failed, or the Client ID Metadata Document is
  not acceptable. {{par-error}} also describes the response to a
  temporary retrieval failure.

`invalid_dpop_proof`
: The DPoP proof is missing or invalid, or the proof uses a different
  key from the one used at the PAR endpoint.

`invalid_request`
: The `authorization_details` parameter is present, or the
  `completion_mode` parameter is missing although the pushed
  authorization request contained it.

`invalid_grant`
: The authorization code is invalid, approval was denied, or a check has
  failed. The authorization server MUST NOT reveal which
  check failed or whether a connection exists.

If the authorization server is unable to complete a check or the
commit because of a server failure, it responds with an HTTP 5xx status
code.

If the authorization server returns the `use_dpop_nonce` error code, the
client can retry the request as described in {{par-error}}.

## Configuration Endpoint Errors {#config-error}

The resource server reports errors as defined in {{Section 7.1 of
RFC9449}}.

400 `invalid_request`
: The target URI of the request contains a query component.

401 `invalid_token`
: The access token is invalid, expired, or revoked, or is bound to a
  different key.

401 `invalid_dpop_proof`
: The request presents an access token using the DPoP authentication
  scheme, but the DPoP proof is missing or invalid.

401 `use_dpop_nonce`
: The resource server requires a nonce in the DPoP proof. The client can
  retry the request with the supplied nonce and a new DPoP proof for the
  same key ({{Section 9 of RFC9449}}).

A 401 response MUST contain a `WWW-Authenticate` header field with a
`DPoP` challenge. If the request used the Bearer authentication scheme,
the challenge MUST NOT contain an error code, because the request did
not contain supported authentication information
({{Section 3.1 of RFC6750}}).

# Optional Setup Procedures {#optional}

## Publisher-Initiated Setup {#initiation}

A publisher can offer a setup link in its application catalog. Support
is OPTIONAL. To accept these requests, the application registers a
setup URL in its client metadata.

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

Anyone can construct this request. Its parameters are untrusted and
convey no approval. The application processes it in the following order.

1. **Validate the parameters.**

   * It MUST treat a parameter without a value as omitted
     ({{Section 3.1 of RFC6749}}) and MUST ignore parameters that it
     does not recognize.
   * It MUST reject a request that omits the `iss` parameter or contains
     any parameter defined in this section more than once.

2. **Authenticate the requester.** The application MUST actively
   authenticate the requester after receiving the request
   ({{requester-auth}}). It can use existing SSO. The request does
   not affect the authentication method. The application MUST NOT use
   `iss` to retrieve metadata or redirect the browser until the
   verification in step 4 succeeds.

3. **Select the tenants and service.** The requester selects the
   application tenant and supplies any missing service type.

   The requester MUST select the publisher and enter its tenant, or
   select a qualified tenant identifier that the application already
   associates with the application tenant. The application MUST NOT
   fill in or suggest these values from the request. It MUST stop if
   the `iss` or `tenant` value in the request differs from this
   selection.

   The application MUST NOT take the application tenant, client
   identifier, or redirect URI from the request. It MUST NOT substitute
   a different service for an unsupported `type`.

4. **Verify the selection.** The application MUST verify the issuer
   identifier ({{discovery}}) and complete tenant verification
   ({{evidence}}).

5. **Check approval.** The application MUST NOT send a pushed
   authorization request until an administrator has approved the
   service ({{admin-approval}}). The initiation request cannot change
   the terms of an existing approval ({{separate-approval}}).

Setup then continues as if the requester had started at the application.
The publisher authenticates the requester again after it accepts the
pushed authorization request ({{requester-auth}}).

## Deferred Token Response {#deferral}

The publisher can defer the token response while it obtains ownership
evidence ({{ownership}}) or approval ({{separate-approval}}). The
requester can leave while the client polls for the result.

Support for {{I-D.ietf-oauth-deferred-token-response}} is OPTIONAL for
both parties. The authorization server advertises support with the
`deferred_token_response_supported` metadata parameter.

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
I-D.ietf-oauth-deferred-token-response}}. Each poll includes client
authentication as described in {{client-auth}} and a DPoP proof for the
same key.

If a check at the application fails ({{rechecks}}), the client MUST stop
polling and SHOULD cancel the request as described in {{Section 8 of
I-D.ietf-oauth-deferred-token-response}}. The cancellation request
requires the same client authentication as a poll and a DPoP proof for
the same key ({{Section 11.1 of
I-D.ietf-oauth-deferred-token-response}}).

The authorization server MUST NOT commit when the administrator approves
the service. It commits only while processing a polling request that it
receives after tenant verification and approval are complete. It MUST
then make the checks and commit as described in
{{token-request}} before it returns the token response
({{token-response}}).

A poll that is already in progress can still result in a commit after
the client abandons the setup ({{commit-deadlines}}).

The error codes in {{Section 6.6 of
I-D.ietf-oauth-deferred-token-response}} apply to polling requests.

* The authorization server returns `invalid_dpop_proof` if the DPoP
  proof is missing or invalid, or if the proof uses a different key
  from the one bound to the deferral code. For a nonce challenge, it
  returns `use_dpop_nonce` ({{Section 8 of RFC9449}}).
* The authorization server returns the `access_denied` error code if
  approval is denied, or if tenant verification or a later check fails.
  It MUST NOT reveal which check failed.
* If a server failure prevents a check or the commit, the
  authorization server responds with an HTTP 5xx status code, and the
  deferral code remains usable until it expires.

### Approval and Session Lifetime {#approval-lifetime}

The customer that owns the publisher's tenant is the resource owner. The
administrator acts for that customer. For purposes of {{Section 11.7 of
I-D.ietf-oauth-deferred-token-response}}, this has two consequences.

* The administrator's approval is the consent that the authorization
  server re-evaluates.
* The customer has no session at the authorization server. The end of a
  session of the requester or the administrator does not end the pending
  request.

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

## Retries and Updates {#update}

Every setup uses the same request format. The publisher determines
the configuration as for a new setup, using current information.

If the provider has no connection with the requested `type` and both
qualified tenant identifiers, the setup is new. If the connection is
disabled, {{restoration}} applies.

For an active connection, compare the proposed configuration with the
current one. Verified key rotation, other changes permitted by a
metadata refresh ({{metadata-refresh}}), and changes to registered
redirect URIs do not count as differences.

Identical retry
: The client, the authorization details object ({{details}}), and the
  verified identifiers and endpoints, including those from referenced
  metadata, are the same. After approval, the provider MUST preserve the
  existing connection. The publisher returns the configuration that it
  committed, even if the application never committed it.

Update
: The client is the same and only values listed for the service in the
  table below differ. The provider MUST show the changes to the
  administrator who approves or confirms the update. All changes,
  including those to the authorization details, take effect together
  ({{rechecks}}).

Any other difference
: The provider MUST reject the setup, including any attempt to change
  clients. The existing connection has to be removed first.

| Service | Values that an update can change |
| --- | --- |
| OpenID Connect | None |
| SAML 2.0 | `sp_metadata_uri`, `idp_metadata_uri`, `acs_locations` |
| User provisioning | `scim_base_uri` |
| Workload | None |
{: #update-fields title="Permitted Changes to Active Connections"}

A provider MUST NOT reuse or update a configuration that it did not
establish using this protocol, adopt unrelated configuration, or
automatically reactivate a disabled connection.

The publisher commits an update first, which can interrupt the service
until the application commits it. For SAML, adding a new assertion
consumer service (ACS) location before removing the old one limits the
interruption. An application that does not commit the update keeps its
earlier configuration and can request the update again.

When the approved terms change, the publisher MUST invalidate the
access tokens it issued for the connection. In all other cases,
the configuration returned for a grant stays the same throughout the
grant's lifetime.

### Changes After Approval {#changes-after-approval}

For every setup, a provider MUST reject the commit if its connection was
created or changed after approval, even if someone restored the earlier
values. After such a change, the application also MUST NOT send the
pushed authorization request. Two exceptions apply.

* The changes are permitted metadata changes ({{metadata-refresh}}).
* The active connection already has exactly the approved values.

## Handling Competing Setups {#competing}

The application limits how far competing setups, including updates, can
proceed at the same time. Two setups compete if they involve any of the
following.

* The same service between the same two tenants.
* SSO between the same two tenants, with either SSO service.
* SSO for different application tenants, with the same issuer
  identifier, the same publisher tenant, and the same client identifier
  (OpenID Connect) or service provider entity identifier (SAML).

In the first two cases, the application MUST NOT send a pushed
authorization request while a competing setup is pending.

In the third case, the application can send pushed authorization requests
in parallel, so that an administrator of one customer cannot block
another customer's setup by naming its publisher tenant. The application
MUST NOT redeem an authorization code while a competing setup for which
it has sent a token request is pending. If it cannot redeem the code
within 600 seconds of receiving it, it MUST abandon the setup.

These rules apply even if several requesters start setup at the same
time.

### When Another Setup Can Begin {#commit-deadlines}

For these rules, a setup is pending from the time the application sends
the pushed authorization request until the application commits it or, if
the application abandons it, until the publisher can no longer commit
it.

The application abandons a setup when it ends the setup without
committing, for example because a check fails or the setup is canceled
({{disable}}). The application MUST NOT commit the configuration of an
abandoned setup. It MUST limit how long it waits for an authorization
code before it abandons the setup.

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

After setup, a refresh MAY rotate verified keys. Authorization server
or OpenID Provider metadata MAY change `jwks_uri` and endpoints if
retrieved for the same issuer, with an exact `issuer` match and the
applicable checks below.

* Publisher ({{discovery}}).
* OpenID Provider ({{oidc-processing}}).
* Workload issuer (exact `issuer` match and `jwks_uri` only).
* Other roles as specified by their profiles.

A SAML identity provider MAY change its SSO service locations (Section
2.4.3 of {{SAML2-METADATA}}) through metadata retrieved from the
approved `idp_metadata_uri` and validated for the approved
`idp_entity_id` and tenant ({{saml-validation}}).

A changed SAML value outside the peer's origin still requires
independent verification.

Without a new authorization, a refresh MUST NOT change any other
endpoint of the connection, including the registered ACS locations
({{saml-refresh}}), or any identifier or tenant assignment. It MUST NOT
expand the approved resources or operations. The client registration
governs redirect URIs ({{client}}), and a change to them requires no new
authorization.

### Withdrawn Client and Workload Keys {#key-refresh}

The following requirements apply whenever a provider uses keys of a
client or a workload issuer that it retrieved from the peer. They apply
separately to each metadata document and key set. {{saml-refresh}}
covers SAML metadata.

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
returns `invalid_client` for a client or `invalid_grant` for a workload
grant.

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
  it issued for the connection, and reject connection assertions.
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

Restoration does not resume canceled work. It requires a new setup,
unless the service permits a provider to re-enable a disabled connection
({{sso-enable}}).

A change of client requires removal of the disabled connection first
({{connection-state}}). A service can require removal in other cases.
Otherwise, the provider MUST replace the disabled connection when it
commits the new setup. If the commit fails, the connection remains
disabled.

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

Each provider MUST reject setup if the tenants already have an SSO
configuration. The only exceptions are identical retries and updates
({{update}}) of an active connection established under this section.
These exceptions apply even if only the publisher has committed. Any
other SSO configuration between the tenants has to be removed first,
wherever it exists.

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

As the Payroll example in {{authorization}} shows, OpenID Connect adds
no members to the authorization details or configuration response.
Sign-in uses the redirect URIs in the trusted registration ({{client}}).

Before sending the pushed authorization request, the application MUST
obtain explicit administrator approval ({{admin-approval}}) of the exact
issuer identifier, client identifier, and both tenants. This service
permits the application to commit without confirmation under the
conditions in {{completion}}.

### Sign-In and ID Token Validation {#oidc-processing}

Each sign-in uses the authorization code flow with PKCE and client
authentication. The publisher MUST NOT issue an authorization code for
sign-in unless it has verified both conditions below.

* An active SSO configuration that uses OpenID Connect exists for its
  issuer identifier, the client identifier, and the user's tenant.
* The `redirect_uri` parameter of the Authentication Request exactly
  matches a redirect URI in the trusted client registration.

The client MUST use the issuer verified during setup as the OpenID
Provider's Issuer Identifier. It validates discovery metadata and ID
Tokens as defined in {{OIDC-DISCOVERY}} and {{OIDC-CORE}}.

For sign-in through this service, the OpenID Provider MUST include
both of the following claims in the ID Token, even if either provider
serves only one tenant:

`tenant`
: The approved `tenant` value, as a stable identifier of a specific
  tenant (Section 2.2 of {{OIDC-ENTERPRISE}}).

`aud_tenant`
: The application tenant identifier from the approved SSO
  configuration, as a string. In this ID Token, the recipient is the
  Relying Party ({{assertion-tenants}}). The OpenID Provider MUST NOT
  let the user or the Authentication Request override this value.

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
SAML identity provider.

The providers exchange entity identifiers and metadata URLs. The
identity provider selects assertion consumer service (ACS) locations
from the service provider's metadata ({{acs}}). In these examples,
Payroll's operator has confirmed that each metadata URL serves one
tenant.

### Authorization Details {#saml-details}

SAML adds two strings to the authorization details ({{details}}).

`sp_entity_id`
: REQUIRED. The entity identifier of the service provider.

`sp_metadata_uri`
: REQUIRED. The HTTPS URL of the service provider's metadata document.

Payroll requests SSO for `AcmeProd`.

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

The service provider's metadata SHOULD list the attributes the
application needs in `RequestedAttribute` elements and mark essential
ones with `isRequired` (Section 2.4.4.2 of {{SAML2-METADATA}}). The
publisher can use this list during setup. Release still requires
permission ({{sso-attributes}}).

### Configuration Response {#saml-response}

SAML adds three members to the response ({{config-response}}).

`idp_entity_id`
: REQUIRED. The identity provider's entity identifier, as a string.

`idp_metadata_uri`
: REQUIRED. The HTTPS URL of the identity provider's metadata, as a
  string.

`acs_locations`
: REQUIRED. A nonempty array of distinct strings, each of which is the
  exact HTTPS URL of an ACS location. The array MUST contain every
  location that the identity provider registered for this connection and
  no others. The order has no meaning, but the identity provider MUST
  NOT change it while the set of locations is unchanged, because arrays
  are compared in order ({{comparison}}).

In this response, Login registers one ACS location for `AcmeProd`.

~~~ json
{
  "type": "urn:ietf:params:oauth:tenant-connection:saml",
  "application": "https://payroll.example",
  "aud_tenant": "AcmeProd",
  "issuer": "https://login.example",
  "tenant": "AcmeStaff",
  "idp_entity_id": "https://login.example/saml/AcmeStaff",
  "idp_metadata_uri": "https://login.example/md/AcmeStaff",
  "acs_locations": ["https://payroll.example/acs/AcmeProd"]
}
~~~

When setting up SSO again between the same tenants, the identity
provider SHOULD reuse its earlier entity identifier if it still
identifies the same provider and tenant. Otherwise, the application
might have to remove its connection and relink accounts ({{accounts}}).

### Validating Metadata {#saml-validation}

The publisher validates the service provider's metadata as part of
tenant verification ({{evidence}}). The application validates the
identity provider's metadata when it validates the configuration
response. Each provider MUST select exactly the named entity and role
({{SAML2-METADATA}}) and verify the peer's metadata, including keys,
identifiers, and endpoints for the operator and tenant
({{tenant-substitution}}).

For every setup, including a retry or an update, each provider MUST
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

### Assertion Consumer Service Locations {#acs}

This service uses only the HTTP POST binding (Section 3.5 of
{{SAML2-BINDINGS}}) for assertions. The identity provider MUST register
only exact HTTPS ACS locations that the service provider's metadata
lists with this binding. It MUST attribute each location to the
requested application tenant using trusted operator information. For
example, the operator's documentation can state that each tenant has its
own metadata URL, or that all tenants share one location. If no location
qualifies, setup fails.

A metadata URL in the request, a tenant identifier in that URL, or a
listing in shared metadata does not establish which tenant a location
serves.

The registered locations can be a subset of those in the metadata. The
application MUST reject the response unless its metadata lists each
location in `acs_locations` with the HTTP POST binding and the location
serves the requested application tenant.

#### Sending and Receiving Assertions {#acs-delivery}

The following requirements apply to assertions for this connection.

* The application MUST request and accept assertions only at the
  returned locations and only with the HTTP POST binding. If an
  authentication request contains an index, the metadata entry with that
  index MUST have this binding.
* The identity provider MUST send assertions only to a registered
  location and only with the HTTP POST binding. If the authentication
  request or the default in the metadata (Section 3.4.1 of
  {{SAML2-CORE}}) selects another location or binding, the identity
  provider does not send an assertion.
* The identity provider MUST NOT send an assertion to a registered
  location that the latest validated metadata of the service provider
  does not list with this binding. If no registered location is listed,
  it sends no assertions for the connection until one is listed again or
  an update ({{update}}) registers another. The connection remains
  active.

### Validating Assertions at Sign-In {#saml-processing}

Sign-in uses the Web Browser SSO profile (Section 4.1 of
{{SAML2-PROFILES}}), including the correction to its signature rules in
E26 of {{SAML2-ERRATA}}. The application MUST validate the assertion as
defined in that profile and in {{SAML2-CORE}}. Three values together
select the SSO configuration ({{sso-selection}}).

* The issuer.
* The service provider audience.
* The receiving location that matches the validated recipient.

An issuer that serves two application tenants therefore needs a distinct
audience or receiving location for each. The metadata URL does not
select an SSO configuration.

The identity provider MUST ensure that only the publisher tenant
authorized for an SSO configuration can cause it to issue assertions
that the application would accept for that configuration. This applies
even to configurations established outside this protocol. If tenants
that share an issuer and signing key cannot be isolated in this way,
each tenant needs a distinct issuer, signing key, or other independently
verified routing value.

### Metadata Refresh and Key Rotation {#saml-refresh}

An identity provider needs current service provider metadata to know
where it can send assertions ({{acs}}). While the connection is active,
the following requirements apply to every identity provider and to any
service provider that uses keys from the peer's metadata.

* The provider MUST attempt to retrieve metadata from the approved URL
  at least every 24 hours, or sooner if an applicable `cacheDuration`
  value is shorter or the metadata expires (Section 4.3.1 of
  {{SAML2-METADATA}}). HTTPS authenticates the metadata. An XML
  signature on it is OPTIONAL.
* The provider SHOULD also attempt a refresh when it cannot verify a
  signature and MUST limit the frequency of these attempts.
* After a successful refresh, the provider MUST stop using keys that
  the newly validated metadata omits.

Each provider MUST validate retrieved metadata ({{saml-validation}}).
{{metadata-refresh}} limits the changes it can apply.

#### Endpoint Changes {#saml-endpoint-changes}

* A change to the ACS locations listed in service provider metadata
  does not by itself invalidate the document. The identity provider
  applies {{acs}} to the latest validated list. It MUST NOT register a
  new ACS location through a refresh. Adding one to the connection
  requires an update ({{update}}).
* If a changed SSO service location is outside the identity provider's
  origin and the application cannot independently verify it, the
  application MUST ignore that location. This alone does not invalidate
  the document. The application can use the other verified locations
  and keys in the new metadata. If it lists no verified SSO service
  location, the application MUST NOT send an authentication request
  until a verified location is available.

#### Failed Refreshes and Expiration {#saml-expiration}

A provider MUST NOT use retrieved metadata that fails validation.
Neither a retrieval failure nor a validation failure changes the
retrieval time or expiration of the last successfully validated
metadata.

After either failure, the provider can use the last validated metadata
to verify signatures and send assertions to registered ACS locations
until that metadata expires, subject to the limit on encryption keys
below. Without valid metadata, the provider MUST stop operations that
depend on it until a refresh succeeds.

The provider MUST treat metadata as expired at the earliest `validUntil`
time that applies to the entity and role (E76 of {{SAML2-ERRATA}}) or 7
days after retrieving it, whichever comes first. This limits how long a
provider can trust a withdrawn key if refreshes keep failing. A
`cacheDuration` value affects only when to refresh the metadata, not
when it expires (E94 of {{SAML2-ERRATA}}).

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

The application can retain an SSO configuration that the identity
provider removed ({{state}}). A new assertion could select that
configuration if it uses the same issuer, service provider entity
identifier, and ACS location.

The identity provider MUST NOT reuse that combination in a
configuration for a different publisher tenant or application tenant
unless it has verified one of the following conditions.

* The application would reject the assertions of the new configuration
  for the removed one, for example because they are signed with a key
  that is not in the metadata for the removed configuration. This MUST
  remain true when either configuration's keys are rotated.
* The application no longer has the removed configuration. The passage
  of time alone does not establish this.

This rule also applies to an ACS location that an update removes.

## Releasing User Attributes {#sso-attributes}

Providers configure names and mappings for user attributes, such as
email addresses, separately. Setup does not check their compatibility.

The publisher MUST NOT release a user attribute through an SSO
configuration unless an administrator at the publisher has permitted its
release for that configuration, for example when approving the service.
This rule covers SAML assertions, ID Tokens, and UserInfo responses.

Permission is specific to each SSO configuration, even when several
share metadata or a client registration. A change to metadata or
registration MUST NOT expand the set of attributes released.

## Linking Existing Accounts {#accounts}

Setup MUST NOT by itself link an existing account. Linking requires
proof of account ownership or assignment by an application administrator
authorized to manage those bindings. One assignment can cover multiple
accounts. A binding MUST NOT authorize sign-in under another SSO
configuration unless independently established there.

* Identical retries, updates, and permitted metadata changes preserve
  bindings. This includes a setup after publisher-only removal if the
  application still has its active connection.
* If the application removes an SSO configuration, existing accounts
  have to be linked again before their users can sign in through a later
  one, even with identical terms.
* If the application disables an SSO configuration, its bindings do not
  authorize sign-in until it is re-enabled ({{sso-enable}}).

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

A disabled configuration blocks setup of both services until a local
administrator removes or re-enables it ({{sso-configurations}}).
Removal leaves the prohibition in place for both.

### Re-enabling Single Sign-On {#sso-enable}

A provider MAY allow a local administrator to re-enable a disabled SSO
configuration that was established as described in this section. The
provider MUST first complete these checks and actions.

* Actively authenticate the administrator, verify the administrator's
  authority to configure the service, and obtain an explicit decision to
  re-enable the configuration. The decision also lifts the prohibition
  created by disablement.
* Repeat the check of ownership in {{rechecks}} and check for conflicts
  with other SSO configurations.
* At the publisher, verify that the client still has permission
  ({{client}}).
* Verify that the identifiers, endpoints, and tenant assignments of the
  configuration are unchanged since the last commit, except as a
  metadata refresh permits ({{metadata-refresh}}).

Re-enabling does not restore invalidated grants or access tokens, or
change the state at the other provider.

# User Provisioning {#scim}

This OPTIONAL service lets the application create and manage users and
groups at the publisher using SCIM ({{RFC7643}}, {{RFC7644}}).

The application acts as the SCIM client and the publisher as the SCIM
service provider. When Login provisions users at Payroll, the providers
switch roles from those they filled for SSO.

| Service | Application | Publisher |
| --- | --- | --- |
| SSO | Payroll (`AcmeProd`) | Login (`AcmeStaff`) |
| User provisioning | Login (`AcmeStaff`) | Payroll (`AcmeProd`) |
{: #acme-roles title="Provider Roles for Acme"}

{{linked-setup}} shows both setups in one browser session. After
setup the application uses connection assertions ({{access}}) to
obtain SCIM access tokens.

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

SCIM adds one member to the response ({{config-response}}).

`scim_base_uri`
: REQUIRED. A string containing the base URI of the SCIM service
  provider for `tenant` ({{Section 1.3 of RFC7644}}). The value is an
  absolute HTTPS URL and MUST NOT contain user information, a query
  component, or a fragment component. It MUST differ from the
  `tenant_configuration_endpoint` value of the publisher
  ({{discovery}}).

Payroll returns a base URI for `AcmeProd` on a different origin from
its authorization server.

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

An update that changes the base URI ({{update}}) MUST preserve the `id`
values of existing users and groups and their association with the
connection.

## SCIM Access Tokens and Operations {#scim-access}

The publisher MUST accept connection assertions ({{access}}) for SCIM
access. Its metadata MUST include the values that {{discovery}} requires
for connection assertions. Before PAR, the application MUST check for
these values. If any are missing, it MUST abort setup. The application
MUST NOT send a SCIM request before it commits the configuration.

### Obtaining a SCIM Access Token {#scim-token}

The application uses the exact `scim_base_uri` as the `resource` claim
in a connection assertion ({{assertion}}). The resulting access token is
valid for the SCIM endpoints under that URI ({{Section 3.2 of
RFC7644}}). The publisher MUST NOT accept it at the tenant configuration
endpoint and MUST NOT accept a token for that endpoint in a SCIM
request.

If the publisher rejects a SCIM request because the token expired (HTTP
status code 401, {{Section 7.1 of RFC9449}}), the application can obtain
another token with a new assertion and repeat the request.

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

The publisher MUST reject the changes below unless an administrator
with authority over the affected accounts and groups explicitly permits
them for this connection. Approving the service alone is insufficient.

* Creating, changing, or deleting an account or group that is
  privileged before the operation or would be privileged after it.
  This includes changing the membership of a privileged group.
* Changing or deleting an account or group that was not provisioned
  through this connection ({{scim-accounts}}).

The publisher determines which accounts and groups are privileged.
It MUST consider the effects of changes to attributes such as `roles`
and `entitlements` and to group memberships, including nested and
dynamically calculated ones ({{Section 4.1.2 of RFC7643}}). It can
further restrict operations and attributes.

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

After disabling or removing the connection, the publisher MUST NOT treat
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

Creating or updating a user does not link the account to an SSO
identity. Linking requires proof or an assignment ({{accounts}}).
An administrator at the provider that holds the accounts makes the
assignment. For example, a Payroll administrator can specify that
`externalId` holds the SSO subject identifier for all accounts
provisioned through Acme's connection.

These rules apply to assignments that use a SCIM attribute.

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

Disabling or removing the connection ({{disable}}) does not delete,
deactivate, or change users, groups, or sessions, and does not affect
SSO. A disabled connection cannot be re-enabled. Restoration requires a
new setup ({{restoration}}).

# Access After Setup with Connection Assertions {#access}

A connection assertion is a JWT the application signs for its own
tenant. While the connection is active at the publisher, the
application can exchange the assertion for an access token without
administrator involvement. It uses the `jwt-pop` grant type
({{Section 3 of I-D.mcguinness-oauth-jwt-grant-pop}}).

The service specifies whether it uses connection assertions and which
resources they authorize ({{profiles}}). Of the services in this
document, only user provisioning uses them ({{scim-token}}). Other
grants use the same metadata ({{discovery}}), so that metadata alone
does not establish support.

## What an Assertion Authorizes {#assertion-scope}

An assertion gives no access to the tenant configuration endpoint
({{read}}). The application reads the configuration only with the access
token issued during setup.

An assertion identifies the application and its tenant. It conveys no
administrator authority and is not ownership evidence
({{ownership}}). The publisher MUST NOT use an assertion
or a resulting access token to establish, change, or restore a
connection or to lift a prohibition on setup ({{restoration}}).

The publisher determines access from the connection that is active when
it authorizes the token request ({{assertion-processing}}). If a
connection is updated, or is removed and set up again, the publisher can
therefore accept an unexpired assertion signed before the change. A
service that limits access to a particular authorization needs an
additional binding.

## Assertion Format {#assertion}

The `typ` JOSE header parameter MUST be set to
`oauth-tenant-connection+jwt`, and the `alg` JOSE header
parameter MUST identify an asymmetric digital signature algorithm
({{client-auth}}). A publisher that accepts connection assertions MUST
accept the algorithm that the client used for client authentication
during setup, unless the client's registration no longer permits it.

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
: REQUIRED. An absolute URI, as a single string, that identifies the one
  protected resource at the publisher that the application will access
  ({{RFC8707}}). The specification for the service defines the value
  ({{profiles}}).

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

### Tenant Identifiers in the Assertion {#assertion-tenants}

In a connection assertion, the application sends the JWT to the
publisher. The `tenant` claim identifies the sender's tenant and
`aud_tenant` the recipient's ({{Section 3.1 of
I-D.ietf-oauth-identity-assertion-authz-grant}}). The two values
therefore **swap places** between the setup request and the assertion.

| Object | tenant | aud_tenant |
| --- | --- | --- |
| Connection assertion | Application's | Publisher's |
| Authorization details | Publisher's | Application's |
| Configuration response | Publisher's | Application's |
| ID Token ({{oidc-processing}}) | Publisher's | Application's |
| Workload grant ({{workload-claims}}) | Publisher's | Application's |
{: #claim-direction title="Tenant Identifiers by Message"}

For provisioning, Login signs the assertion for `AcmeStaff` and sends it
to Payroll for `AcmeProd`. The `resource` claim is the SCIM base URI
from {{scim-response}}.

~~~ json
{
  "iss": "https://login.example/oauth/client",
  "sub": "AcmeStaff",
  "tenant": "AcmeStaff",
  "aud": "https://as.payroll.example",
  "aud_tenant": "AcmeProd",
  "resource": "https://payroll.example/scim/v2/AcmeProd",
  "iat": 1798000000,
  "exp": 1798000300,
  "jti": "b7c1f0a2e95d4c38",
  "cnf": {
    "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
  }
}
~~~

## Exchanging the Assertion for a Token {#assertion-request}

The application sends a DPoP proof for the key identified in `cnf`
and three token request parameters.

`grant_type`
: REQUIRED. The value is `urn:ietf:params:oauth:grant-type:jwt-pop`.

`assertion`
: REQUIRED. The connection assertion.

`resource`
: REQUIRED. The value of the `resource` claim in the assertion
  ({{RFC8707}}). The request MUST contain exactly one `resource`
  parameter, although {{RFC8707}} permits several.

The application MUST NOT include `authorization_details`, `scope`,
`client_id`, or separate client authentication. The assertion signature
authenticates the client with a key from its registration. The
connection authorizes the client to use this grant type without separate
registration.

For this grant, the assertion signature replaces the client
authentication that Section 5 of
{{I-D.ietf-oauth-client-id-metadata-document}} requires of a client that
supports `private_key_jwt`. The authorization server MUST NOT require a
separate client assertion.

A DPoP proof does not protect the integrity of request parameters
({{Section 11.7 of RFC9449}}). The signed assertion therefore includes
the requested resource.

Login sends the assertion from {{assertion-tenants}} in this request,
abbreviated as in {{authorization}}.

~~~ http-message
POST /token HTTP/1.1
Host: as.payroll.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ASSERTION_PROOF
Content-Length: 162

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-pop
  &assertion=EXAMPLE_CONNECTION_ASSERTION
  &resource=https%3A%2F%2Fpayroll.example%2Fscim%2Fv2%2FAcmeProd
~~~

## Validating the Assertion {#assertion-processing}

Before issuing an access token, the authorization server MUST perform
the checks in {{Section 3.2 of I-D.mcguinness-oauth-jwt-grant-pop}}.
It MUST also verify all of the following.

1. **Connection.** The `typ` value is correct, and exactly one active
   connection matches the `iss`, `tenant`, and `aud_tenant` claims and
   gives the application access to the resource identified by the
   `resource` claim. Until the signature is verified, these values
   serve only to select the connection. They are compared exactly
   ({{comparison}}). A connection gives access only to resources that
   the specification for the service allows ({{profiles}}).
2. **Signature.** The signature is valid under the current keys
   ({{key-refresh}}) from the registration of the client bound to that
   connection ({{client}}). No other key source is used.
3. **Claims.** Check the following values.

   * The `sub` claim equals the `tenant` claim and differs from the
     `iss` claim.
   * The `aud` claim is the authorization server's own issuer
     identifier.
   * The `cnf` claim contains only the `jkt` member.
   * The `resource` claim is a single string.

4. **Lifetime.** The `iat` value is not in the future, and `exp` has
   not passed, allowing for clock skew. The `exp` value is later than the
   `iat` value by at most 300 seconds, regardless of clock skew.
5. **Permission.** The client still has permission for its tenant and
   the service type ({{client}}).
6. **Resource.** The `resource` parameter exactly matches the
   `resource` claim ({{Section 6.2.1 of RFC3986}}).
7. **Replay.** The `jti` value has not already been accepted from this
   `iss`, including in a concurrent request.

The authorization server MUST NOT accept a `jti` value from the same
`iss` again until the assertion that contained it has expired, allowing
for clock skew. A failed request, including one that results in a nonce
challenge, does not consume the `jti` value.

## Token Response {#assertion-response}

The parameters and restrictions in {{token-response}} apply with two
exceptions.

* The `authorization_details` parameter contains the complete array that
  the publisher committed for the connection. The response is
  inconsistent if the `type`, `tenant`, or `aud_tenant` member does not
  match the connection for which the application requested the token.
  Other members can differ if the publisher updated or re-established
  the connection and the application still has an earlier configuration.
* The access token is valid only at the requested `resource`, for this
  client and connection.

The authorization server MUST bind the access token to the DPoP key
identified in the `cnf` claim.

## Errors and Retries {#assertion-error}

The authorization server reports errors as defined in {{Section 5.2 of
RFC6749}} and {{I-D.mcguinness-oauth-jwt-grant-pop}}.

`invalid_request`
: A required parameter is missing, the request contains more than one
  `resource` parameter, even with identical values, or the request
  contains the `authorization_details`, `scope`, or `client_id`
  parameter or client authentication.

`invalid_client`
: The Client ID Metadata Document is not acceptable. {{par-error}} also
  describes the response to a temporary retrieval failure.

`invalid_dpop_proof`
: The request includes a DPoP proof that fails validation
  ({{Section 4.3 of RFC9449}}).

`invalid_grant`
: The assertion is invalid or was already used, the client no longer has
  permission, or there is not exactly one active connection that matches
  the assertion and gives access to the signed resource. The signed
  resource is part of the grant because it selects the connection. This
  error also applies if the DPoP proof is missing or the key in a valid
  proof does not match the `jkt` thumbprint in the assertion's `cnf`
  claim ({{Section 3.2 of I-D.mcguinness-oauth-jwt-grant-pop}}). The
  restriction on disclosure in {{token-error}} also applies here.

`invalid_target`
: The assertion is valid, but the `resource` parameter does not match
  the `resource` claim.

If the authorization server is unable to complete a check because of a
server failure, it responds with an HTTP 5xx status code. After such a
response, or if the response is lost, the application can send a new
assertion with a new `jti` value. The restrictions on retries in
{{recovery}} apply only to setup requests.

If the authorization server returns the `use_dpop_nonce` error code, the
application can retry the request with the supplied nonce and a new DPoP
proof for the same key. It can reuse the assertion if it has not
expired.

# Workload Identity Provider Registration {#workload}

Acme wants workloads in its `AcmeBuilds` tenant at the build platform to
request access to its `AcmeProd` tenant at Payroll. Payroll is the
application and the build platform is the publisher. The application
registers the publisher's workload identity provider at its own
authorization server.

This OPTIONAL service defines the registration procedure left open by
{{Section 6 of I-D.carleton-workload-authz-grant}}. Each registration
binds one workload tenant (`tenant`) to one application tenant
(`aud_tenant`). It grants no permissions and creates no workload client
or credential. The grant rules below apply only to these registrations.

## Authorization Details {#workload-details}

The service type is `urn:ietf:params:oauth:tenant-connection:workload`.
The request adds one string to the common members ({{details}}).

`authorization_server`
: REQUIRED. The issuer identifier ({{RFC8414}}) of the application's
  authorization server that accepts workload authorization grants for
  `aud_tenant`. The identifier is an HTTPS URL.

In this example, the build platform has verified through trusted
operator information that Payroll designated this server for
`AcmeProd`.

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

This service requires ownership evidence ({{ownership}}). Each provider
MUST also verify that its administrator is authorized to establish
workload trust between these two tenants.

As part of tenant verification ({{evidence}}), the publisher MUST verify
that the application designated the `authorization_server` value for
`aud_tenant`.

* The authenticated pushed authorization request is sufficient if the
  issuer identifier has the application origin, and the client's
  registration or the publisher's policy records that the operator
  permits the client to designate authorization servers.
* Otherwise, the publisher uses trusted operator information that maps
  `aud_tenant` to the server.

For a per-tenant issuer, the publisher MUST also verify that the
operator assigned that exact issuer identifier to `aud_tenant`, using
trusted operator information. Neither the pushed authorization request
nor the origin establishes this assignment.

## Configuration Response {#workload-response}

The publisher adds one member to the response ({{config-response}}).

`workload_issuer`
: REQUIRED. A string containing the issuer identifier, an HTTPS URL, of
  the workload identity provider that signs grants for `tenant`. This
  is the workload issuer. It can be the same as `issuer`.

In this response, the build platform uses separate issuers for setup and
workload grants.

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

The application retrieves the metadata of the workload issuer using the
procedure in {{discovery}}, including the fallback to OpenID Connect
discovery. The metadata MUST contain an `issuer` exactly matching
`workload_issuer` and a `jwks_uri`. No other metadata checks from
{{discovery}} apply.

## Binding the Workload Issuer to the Application {#workload-binding}

The application MUST bind the configuration to the requested
authorization server. The registration has two parts.

* **Source.** The verified workload issuer, the `jwks_uri` from its
  metadata, and the workload tenant.
* **Target.** The issuer identifier of the application's authorization
  server and the exact application tenant.

Only the `jwks_uri` value can change without a new authorization, as
described in {{metadata-refresh}}.

### Application Tenant Identifiers {#workload-tenant-ids}

A grant does not contain the application origin. The application's
authorization server MUST therefore ensure that each `aud_tenant` value
identifies exactly one application tenant under its issuer identifier,
across all application origins. It MUST NOT reassign that value to
another tenant, even after the removal of every registration that uses
it.

## Workload Authorization Grants {#workload-grants}

### Issuing a Grant {#workload-claims}

The workload identity provider MUST include the following signed
claims in every grant for the registration, even if the issuer or the
recipient serves only one tenant.

* `iss` identifies the workload issuer.
* `tenant` identifies the approved workload tenant
  (Section 2.2 of {{OIDC-ENTERPRISE}}).
* `aud_tenant` identifies the approved application tenant.

Once the publisher has committed a registration that relies on an
issuer, a `tenant` claim in any grant that the issuer signs for that
authorization server MUST identify the tenant for which the grant is
signed. The issuer MUST NOT let a workload or tenant choose the value.
Both requirements continue after the publisher disables or removes the
registration, because the application might still accept grants
({{state}}).

These requirements are stricter than
{{Section 6.3 of I-D.carleton-workload-authz-grant}}, so that the
application does not have to establish how many tenants an issuer
serves.

The following claims select the registration in {{workload-response}}.
The example omits the other claims.

~~~ json
{
  "iss": "https://workloads.build.example",
  "tenant": "AcmeBuilds",
  "aud": "https://as.payroll.example",
  "aud_tenant": "AcmeProd"
}
~~~

### Validating a Grant {#workload-validation}

Before issuing an access token, the application's authorization server
applies all checks in {{Section 6 of I-D.carleton-workload-authz-grant}}
and the following rules. Routing hints from the caller provide no
evidence of either tenant.

1. **Issuer and audience.** The server verifies the signed issuer and
   checks that the `aud` claim identifies the server itself. It MUST verify the signature using
   only keys obtained from the `jwks_uri` currently registered for the
   workload issuer ({{workload-binding}}) and still current
   ({{key-refresh}}).
2. **Workload tenant.** The server MUST reject a grant if `tenant` is
   missing or does not exactly match the registered workload tenant.
3. **Application tenant.** The server MUST reject a grant if
   `aud_tenant` is missing, even if only one registration matches the
   source. The value MUST match the tenant of the requested resource
   and any tenant the server selects independently.
4. **Registration.** The server MUST find exactly one active
   registration for the source and target.

The grant above names `AcmeProd`. Payroll rejects it for a resource
in `AcmeSandbox` even if `AcmeBuilds` also has a registration for
that sandbox.

If a grant fails any of these rules, the server MUST return the
`invalid_grant` error code, even if the failure concerns the requested
resource. If a server failure prevents a check, it responds with an HTTP
5xx status code instead. {{key-refresh}} covers unavailable keys. If the
grant is valid but lacks a permission, the errors in
{{Section 7 of I-D.carleton-workload-authz-grant}} apply.

The server evaluates permissions only in the selected application
tenant. It MUST NOT retry a failed grant against another tenant's
registration.

## Disabling and Replacing Registrations {#workload-disable}

The publisher MUST stop issuing grants for a registration when it
disables or removes that registration. The application's authorization
server MUST reject every grant that does not match an active
registration ({{workload-validation}}). Disabling a registration at one
provider does not notify the other ({{workload-security}}).

To replace a disabled registration at commit ({{restoration}}), the
client, authorization details, issuer, and workload issuer MUST all
remain unchanged. If any of these values differ, the provider MUST
reject the replacement until the disabled registration is removed.

The application MUST reject a registration if a grant could also match
another active or disabled registration, other than the registration
being preserved or replaced.

# Defining Additional Services {#profiles}

A service profile specifies how to set up, use, and manage a connection.
It covers five topics.

* The roles of the two providers, a distinct authorization details type,
  and the members of the request and configuration response.
* The evidence and permissions each provider needs, including whether
  the service requires ownership evidence ({{ownership}}).
* Whether the service uses connection assertions and, if so, whether the
  publisher must accept them and which resources and operations they
  give access to ({{access}}).
* Which values an update can change, if any ({{update}}).
* How disablement affects the service, sessions, and credentials, and
  when a provider can re-enable or restore the service.

## Resource Identifiers for Connection Assertions {#profile-resources}

Each resource that connection assertions give access to MUST have its
own identifier, distinct from the configuration endpoint. A token for
one resource MUST NOT be accepted at another.

A publisher MUST NOT use the same resource identifier for more than one
service type, even after it removes the connections that used it.
Otherwise, it could accept an assertion that was signed for one service
as an assertion for another.

If a service can share a URL with another service, such as a SCIM base
URI, its profile MUST define a different resource identifier and specify
how the application obtains and validates both the identifier and the
URL. The publisher then uses the access token, not the URL, to determine
which resource a request can access.

A profile that requires the publisher to accept connection assertions
MUST also require its metadata to include the values that {{discovery}}
requires for them.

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
{{RFC9449}}, and {{I-D.mcguinness-oauth-jwt-grant-pop}} apply.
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

An attacker can craft an initiation request ({{initiation-request}})
that names the attacker's tenant or an issuer where a familiar tenant
identifier belongs to the attacker. Independent selection protects
against a forged request. It cannot prevent an attacker from persuading
the requester to select the wrong tenant ({{tenant-substitution}}).

The application MUST NOT let an initiation request change an existing
connection, a pending transaction, or a session, except by
authenticating the requester.

The client MUST bind the browser session, requester, approval, tenants,
issuer, client identifier, redirect URI, PKCE code verifier, and
approved terms to the transaction.

Setup and sign-in can use the same client and redirect URI. Both return
an authorization code. The client MUST bind each authorization response
to the purpose of the initiating transaction. It MUST NOT process a
setup response as a sign-in response or vice versa.

For OpenID Connect SSO, every registered redirect URI is trusted for
every tenant the client represents. This includes URIs registered after
approval. Deployments that need separate redirect URIs for each
application tenant can assign a distinct client identifier to each
tenant.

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

## Connection Assertion Misuse {#assertion-security}

The same key can sign connection assertions, client assertions, and
other grants. An authorization server MUST apply mutually exclusive
validation rules to each kind of JWT it accepts ({{Section 3.12 of
RFC8725}}). It MUST NOT accept a connection assertion for client
authentication or as a user or workload grant. It MUST NOT accept any
other JWT as a connection assertion.

The `sub` claim also distinguishes the two kinds of assertion. In a
client assertion, it contains the client identifier. In a connection
assertion, it contains a tenant identifier.

One key can sign for many tenants. The signature then proves which
application acted, and that application alone determines the tenant. It
MUST sign an assertion only when acting for the tenant named in it and
MUST prevent one tenant from causing it to sign for another.

The component that signs an assertion can differ from the one that
redeems it. The `resource` claim prevents the redeeming component from
using the assertion for a resource that the signer did not choose.

An attacker who obtains a signing key can use every connection that
relies on the key until the publisher stops trusting it. Connection
assertions cannot create or change a connection ({{assertion-scope}}).
However, if the key also authenticates the client, the attacker can
request a connection that the application's administrator did not
approve. Only approval by the publisher's administrator, and any
ownership evidence that the publisher requires, can then prevent it.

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
{{scim-permissions}} protect privileged accounts and accounts from
other sources. Publishers SHOULD also permit only the operations and
attributes that the service needs.

While provisioning is disabled, the publisher does not learn that a user
has left, and the user's account remains active.

## Workload Trust {#workload-security}

{{Section 10 of I-D.carleton-workload-authz-grant}} describes the risk
of a registration created by the wrong organization. The ownership
evidence that this service requires ({{workload-verification}})
addresses that risk.

Two tenants of one customer are not necessarily the intended pair
({{ownership}}). Workload trust lets the application's authorization
server accept grants from agents in the workload tenant without user
interaction, subject to its authorization policy. Connecting the wrong
pair can therefore expose resources without any user noticing. For this
reason, each provider can require evidence of the permitted assignment
in addition to approval.

The application can verify who operates the workload issuer, but relies
on the publisher to ensure that `tenant` identifies the same tenant
there ({{workload-response}}). If it does not, workloads of another
customer could obtain access.

A workload registration conveys no authority to issue user grants.

After a registration is disabled, the peer can continue to accept
outstanding grants until they expire ({{state}}). Access tokens,
sessions, and credentials remain subject to their own expiration and
revocation rules.

# Privacy Considerations

Tenant identifiers can reveal which customers use a provider and allow
observers to correlate customers across providers. Setup requires no
user identifiers, and configuration responses contain no lists of users
or workloads.

PAR keeps the authorization details, including both tenant identifiers,
out of the authorization request URL. A tenant-specific client
identifier or issuer identifier can still reveal the tenant.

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

Providers SHOULD use opaque tenant identifiers and discard transaction
secrets after use. Tenant identifiers and sign-in endpoints are
disclosed only to the parties that administer the connection.

Providers SHOULD retain only the information needed to operate the
service, meet the requirements of this specification, and support
audit. Some information can remain necessary after removal, for example
to enforce a local prohibition ({{restoration}}) or to prevent unsafe
reuse of SAML identifiers and locations ({{saml-reuse}}).

After setup, user provisioning ({{scim}}) transfers personal data. The
application SHOULD send only the users, groups, and attributes the
publisher needs. The application might also be able to read data about
users from other sources ({{scim-operations}}).

# IANA Considerations

## OAuth URI Registration

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Each URN identifies an
authorization details type. Until IANA registers them, the values are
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

Acme's administrator sets up SSO and user provisioning in one browser
session. The administrator is also the requester at both providers. Each
service has its own setup, and the providers switch roles for
provisioning ({{scim}}).

1. After committing the SSO configuration, Payroll offers to receive
   users from Login. The administrator accepts.
2. As the publisher for provisioning, Payroll redirects the browser to
   the `initiate_tenant_connection_uri` registered for Login's client
   ({{initiation}}).

   ~~~ http-message
   GET /connection/start?iss=https%3A%2F%2Fas.payroll.example
     &tenant=AcmeProd
     &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Ascim
     HTTP/1.1
   Host: login.example
   ~~~

3. Login now acts as the application. It actively authenticates the
   administrator, who selects `AcmeStaff` and Payroll and enters
   `AcmeProd`. Login can offer `AcmeProd` for selection if it
   already associates that tenant with `AcmeStaff` from SSO. The SSO
   connection uses Payroll's application origin, so Login first
   verifies from trusted operator information that `AcmeProd` at
   `https://as.payroll.example` is the same tenant ({{evidence}}).
4. Login verifies Payroll's issuer identifier.
5. The administrator approves provisioning. Login pushes the request
   in {{scim-details}} to Payroll. Payroll actively authenticates the
   administrator, performs its own checks, and obtains approval.
6. Login retrieves the configuration in {{scim-response}}. The
   administrator confirms it, and Login commits it.

If the requester lacks authority to approve provisioning at either
provider, another administrator can approve it there
({{separate-approval}}).

SSO remains available while provisioning awaits approval. A failed or
abandoned provisioning setup leaves SSO unchanged.

# Open Issues {#issues}
{:removeinrfc}

1. Should SSO and user provisioning require ownership evidence
   ({{ownership}}) in addition to approval at both providers?
2. For connection assertions, the assertion signature replaces the
   client authentication that Section 5 of
   {{I-D.ietf-oauth-client-id-metadata-document}} requires
   ({{assertion-request}}). Is this appropriate, and which document
   should define it?
3. {{I-D.ietf-oauth-identity-assertion-authz-grant}}
   defines `aud_tenant` for the tenant of a resource authorization
   server. Is it also the right claim for the tenant of a Relying Party
   ({{oidc-processing}})?
4. User provisioning requires connection assertions ({{scim-access}}).
   Should it also allow grants that publishers already accept for SCIM,
   and how would the publisher then limit the access token to one
   connection?
