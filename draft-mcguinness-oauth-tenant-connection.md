---
title: "Tenant Connection Authorization Using OAuth 2.0"
abbrev: "Tenant Connection Authorization"
category: std
docname: draft-mcguinness-oauth-tenant-connection-latest
submissiontype: IETF
number:
date:
v: 3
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

This document defines an OAuth 2.0 protocol for authorizing a service
between two tenants that belong to the same customer. Each provider
independently verifies that the customer owns both tenants and obtains
approval for the requested service.

One provider requests the service using Rich Authorization Requests and
retrieves the approved configuration from a protected resource at the
other provider. Where supported, a JWT authorization grant lets the
requesting provider obtain access tokens for the connection after setup.

This document defines authorization details types for single sign-on
using OpenID Connect or SAML 2.0, user provisioning using the System for
Cross-domain Identity Management (SCIM), and registration of workload
identity providers. Other specifications can define additional services.

--- middle

# Introduction

Consider an organization that wants employees to sign in to a payroll
service with their work accounts. To set up single sign-on (SSO), an
administrator connects the organization's tenant at its identity
provider to its tenant at the payroll service.

Administrators typically exchange identifiers, metadata, and keys
manually or through product-specific integrations. Even an administrator
with valid credentials at both providers can select the wrong tenant, or
be tricked into connecting one that an attacker controls. Users of that
tenant could then sign in to the organization's payroll service.

An application can serve many customers through one OAuth 2.0 client.
Registering that client leaves two questions open for each customer. Do
the selected tenants belong to the same customer? Has the customer
authorized this service between them? Each provider answers both
questions independently.

This protocol establishes a connection for one service between two
tenants. One provider, the application, requests the service using the
OAuth 2.0 authorization code grant. It retrieves the approved
configuration from the other provider, the publisher. Each provider
records its side of the connection and can disable it independently
({{lifecycle}}).

Different administrators can control SSO and user provisioning. Even
when the same person sets up both services, each requires separate
approval. A provider can reuse evidence of common ownership for the
purposes it covers ({{evidence}}).

This protocol specifies what each provider must verify. How providers
obtain evidence of tenant ownership is outside its scope.

## Scope {#scope}

Providers implement the roles and services they need. This document
covers SSO ({{sso}}), user provisioning ({{scim}}), and registration of
workload identity providers ({{workload}}). {{profiles}} describes how
to define other services.

FastFed {{FASTFED}} also automates setup of SSO and user provisioning
and requires administrator confirmation at both providers. One handshake
can configure several services within a federation relationship. FastFed
does not require the providers to verify that both tenants belong to the
same customer. This protocol requires each provider to do so, and gives
each service its own approval and lifecycle. It also supports other
services, such as registration of workload identity providers.

The following are outside the scope of this document:

* Discovering a peer provider from an email address or domain.
* Establishing trust between provider operators. Trust between operators
  does not establish who owns their tenants.
* Connecting tenants that belong to different customers.
* Migrating existing SSO configurations or preserving account continuity
  across independently established SSO configurations.

## Requirements Notation and Conventions

{::boilerplate bcp14-tagged}

## Terminology {#terminology}

This document uses the terms "access token", "authorization code",
"authorization endpoint", "authorization server", "client", "client
identifier", "refresh token", "resource server", and "token endpoint"
defined in {{RFC6749}} and "authorization details type" defined in
{{Section 2 of RFC9396}}.

This document defines the following terms:

Provider
: An online service in which each customer has its own tenants. In a
  setup, one provider is the application and the other is the publisher.

Operator
: The organization that runs a provider.

Trusted operator information
: Information about an operator that a provider obtained from an
  authenticated source, such as the issuer identifiers and URLs that the
  operator assigned to its tenants. The source is independent of the
  browser and of the requests and responses exchanged during setup.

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
: The combination of a provider identifier and the tenant identifier
  assigned by that provider. Different providers can assign the same
  tenant identifier.

  * For the application, the pair consists of the application origin
    ({{client}}) and `aud_tenant`.
  * For the publisher, the pair consists of the issuer identifier of its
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

During setup, providers **verify** facts such as tenant ownership.
Administrators **approve** a service for a specific pair of tenants and,
where required, **confirm** the returned configuration. Each provider
**commits** when it makes its own configuration effective.

# Protocol Overview {#overview}

The requester starts setup in a browser at the application or, if
supported, at the publisher ({{initiation}}). In either case, the
application requests the configuration and the publisher supplies it.
The service determines which provider takes each role.

## Connecting Acme to Payroll {#overview-example}

Acme wants employees with accounts in tenant `A17` at its identity
provider to sign in to tenant `P42` at Payroll. For SSO, Payroll is the
application and the identity provider is the publisher.

Payroll checks its records to verify that Acme owns both tenants and
obtains an administrator's approval for SSO. It then requests SSO from
the identity provider. The identity provider independently verifies
ownership and obtains approval before it commits the configuration.
Payroll retrieves and verifies the configuration, then installs it after
any required confirmation.

If Acme also wants its identity provider to provision users at Payroll,
the roles reverse. The identity provider becomes the application and
requests the configuration for provisioning. Payroll becomes the
publisher and supplies it ({{linked-setup}}). The two services run
independently. Disabling provisioning leaves SSO in place.

## Setup Flow {#setup-flow}

{{fig-flow}} shows setup with an immediate token response. Before step
(A), the application verifies tenant correspondence ({{evidence}}) and
obtains local approval ({{admin-approval}}).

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
1. The client sends a pushed authorization request (PAR) to the
   publisher. It uses Rich Authorization Requests (RAR) to identify the
   service and both tenants ({{details}}). The publisher returns a
   `request_uri`.
2. The client redirects the browser to the publisher with that
   reference. The publisher verifies the tenants and obtains approval.
3. The publisher returns an authorization code through the browser.
4. The client redeems the code. The publisher commits the configuration
   and issues an access token bound to a key using Demonstrating Proof
   of Possession (DPoP) {{RFC9449}}.
5. The client retrieves and verifies the configuration. After any
   required confirmation, the application commits by installing it
   ({{install}}).

The two commits are independent. If the response in step (D) is lost,
only the publisher knows whether it committed. {{recovery}} explains how
the application can recover.

If verification and approval finish while the requester waits, an
application can set up SSO without publisher-initiated setup
({{initiation}}), deferred token responses ({{deferral}}), or connection
assertions ({{access}}).

## Services {#service-comparison}

The authorization details object identifies the service and both tenants
({{details}}). The configuration response repeats these values and
identifies the two providers ({{config-response}}). The following table
shows what each service adds to them and how the services differ.

| Service | Request adds | Response adds | First contact | Updates |
| --- | --- | --- | --- | --- |
| OpenID Connect | Nothing | Nothing | Yes | No |
| SAML 2.0 | Entity identifier, metadata URL | Entity identifier, metadata URL, assertion consumer service locations | Yes | Yes |
| User provisioning | Nothing | SCIM base URI | Yes | Yes |
| Workload | Authorization server issuer | Workload issuer | No | No |

"Workload" is registration of a workload identity provider. "First
contact" shows whether a provider without ownership evidence can rely on
a confirmation that covers only the two tenants ({{contact}}).
"Updates" shows whether a later setup can change the configuration of an
active connection ({{update}}).

Two features each apply to one service. User provisioning requires
connection assertions, with which the application obtains access tokens
after setup ({{access}}). OpenID Connect permits the application to
install the returned configuration without an administrator's
confirmation, under the conditions in {{install}}.

# Setup Requirements {#prerequisites}

## Client Registration {#client}

The authorization server obtains the application origin, redirect URIs,
and keys from a trusted registration. The application origin consists of
the `https` scheme, the lowercase host, and any non-default port. It has
no trailing slash.

The authorization server MUST associate each client identifier with
exactly one verified application origin and each origin with exactly one
application operator. It MUST reject a client that can act for multiple
operators.

The RECOMMENDED client identifier is the URL of a Client ID Metadata
Document ({{I-D.ietf-oauth-client-id-metadata-document}}). Authorization
servers SHOULD support these documents. An application can then use the
same client identifier at every publisher without registering separately
with each. One identifier can also serve all its tenants, except in the
case described in {{oidc-processing}}. The URL needs to be stable,
because a change of client requires a new connection ({{records}}).

The following requirements apply whenever the authorization server uses a
Client ID Metadata Document, including for a client that it registered
in advance:

* The application origin is the origin of the client identifier. The
  authorization server MUST verify this origin and its operator before
  retrieving the document.
* The authorization server MUST reject the document if the redirect URIs
  or `jwks_uri` have another origin.
* The document MUST list `private_key_jwt` as a supported client
  authentication method. The authorization server MUST reject a document
  that does not meet this requirement.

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

An authorization server can also register a client in advance, with or
without such a document.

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

## Authorization Server Metadata {#discovery}

After authenticating at the application, the requester can suggest an
issuer identifier and enter the publisher's tenant identifier. The
client treats both values as untrusted input. Before retrieving
metadata, it MUST verify the following facts:

* The exact issuer identifier, including any path, matches trusted
  operator information that is independent of the browser, such as an
  application catalog.
* For a per-tenant issuer, the operator assigned that exact issuer
  identifier to the requested `tenant`. If the service permits first
  contact, a check described in {{contact}} can establish this
  assignment if it covers both values.

A matching hostname or metadata retrieved from the suggested issuer
cannot establish either fact.

The client MUST obtain and validate metadata as defined in {{RFC8414}}.
If and only if an OpenID Provider responds with HTTP status code 404,
the client MUST try the procedure in Section 4 of {{OIDC-DISCOVERY}} for
the same issuer identifier.

Throughout the transaction, the client MUST use a single metadata
document and only the endpoints it lists. This document defines one new
authorization server metadata parameter:

`tenant_configuration_endpoint`
: REQUIRED for the publisher's authorization server. The absolute
  HTTPS URL of the tenant configuration endpoint ({{read}}). The URL
  MUST have the same origin as the issuer identifier and MUST NOT
  contain user information, a query component, or a fragment component.

Other endpoints and the `jwks_uri` value can have a different origin from
the issuer identifier. Because the metadata comes from the verified
issuer, the client needs no other evidence for these values.

The metadata MUST contain `authorization_endpoint`, `token_endpoint`,
`pushed_authorization_request_endpoint`, and a
`tenant_configuration_endpoint` that meets these requirements. It MUST
also indicate support for the following. Otherwise, the client MUST
abort setup.

* The requested authorization details type.
* The `iss` authorization response parameter ({{RFC9207}}).
* The `S256` code challenge method.
* `private_key_jwt` client authentication and DPoP, each with a
  signature algorithm that the client supports.

If the publisher has not registered the client in advance, the client
MUST NOT send a pushed authorization request unless the metadata also
contains `client_id_metadata_document_supported` with the value `true`
(Section 8 of {{I-D.ietf-oauth-client-id-metadata-document}}).

Support for connection assertions ({{access}}) is needed only for
services that use them, such as user provisioning ({{scim-access}}).
The client MUST NOT send a connection assertion unless
`grant_types_supported` includes the `jwt-pop` grant type and
`jwt_grant_cnf_methods_supported` includes `jkt`.

## Tenant Verification {#evidence}

Each provider MUST independently verify the exact values of both
qualified tenant identifiers and establish that the same customer owns
both tenants. Each provider MUST complete verification before it asks
an administrator to approve the service. This applies even if the
provider seeks approval in advance ({{separate-approval}}) or the
publisher defers the token response ({{deferral}}).

Both providers recheck the evidence during setup ({{rechecks}}). In
particular, the application MUST verify tenant correspondence before
sending the pushed authorization request, even if it already has
approval.

Each provider MUST use one or both kinds of evidence described below,
along with any additional evidence the service requires. It MUST respect
the scope and validity of each source. How providers obtain evidence is
outside the scope of this document.

Ownership evidence
: Shows which customer owns a tenant, independently of any particular
  setup. Identifying the operator alone is insufficient. This evidence
  can be reused for the services and purposes that it covers while it
  remains valid ({{ownership-example}}).

Tenant pair confirmation
: Shows that two specific tenants belong to the same customer
  ({{pair-confirmation}}).

The following table shows what some common sources establish.

| Source | What it establishes |
| --- | --- |
| Onboarding or federation record, if ownership itself was verified | Ownership of the tenants it covers |
| Directory that is independent of the peer and authoritative for tenant ownership | Ownership of the tenants it covers |
| Directory that is independent of the peer but not authoritative for tenant ownership | One tenant pair, if the directory itself linked both tenants to the same customer |
| Previously verified customer contact who neither requests, approves, nor confirms this setup | The tenant pair that the contact checked |
| Administrator's approval of the service | Nothing |
| Existing connection for another service | Nothing |

Client permission, consent, browser or client input, earlier approvals
or their results, and service records MUST NOT substitute for
independent verification.

Evidence can identify a tenant differently when the providers reverse
roles ({{linked-setup}}). Whenever the evidence uses a different
identifier, the provider MUST verify from trusted operator information
that both identifiers designate the same tenant. A common operator or
matching tenant identifier alone is insufficient.

Verification fails if the evidence is insufficient or an independently
verified source contradicts it. A relationship with a third tenant does
not by itself contradict the evidence.

Common ownership alone grants no authority. For example, Acme might own
both development and production tenants but approve SSO only for the
production tenant.

### Tenant Pair Confirmation {#pair-confirmation}

A check with a customer contact provides only a tenant pair
confirmation. The same limit applies to a check with a directory that
is not authoritative for tenant ownership. Recording the result in a
directory, onboarding record, or federation does not change its scope.
A provider MUST NOT treat a tenant pair confirmation as ownership
evidence or combine confirmations to relate two tenants that no single
confirmation covers together.

When asking a customer contact, the provider MUST state whether it can
reuse the answer for other services. Without that statement, the answer
covers only the service being set up. The contact can limit the answer
without listing individual services.

A provider MAY reuse a confirmation while local policy accepts it and
the original limits allow it. Reuse for another service also depends on
whether that service permits it ({{contact}}). The provider MUST NOT use
the confirmation for any other tenant or for any purpose other than
establishing, updating, or re-enabling a service.

A confirmation can outlast a connection. By itself, it does not
authorize, restore, or re-enable a service. Each service requires its
own approval ({{admin-approval}}).

### First Contact {#contact}

A provider relies on first contact when it uses a tenant pair
confirmation because it lacks ownership evidence for the peer tenant
({{first-contact}}). It MUST NOT rely on first contact unless the
service profile permits it. It MUST NOT rely on a confirmation made for
another service unless the profile also permits that reuse.

At first contact, the provider MUST verify the peer tenant through one
of the following sources:

* A trusted directory independent of the peer. The provider relies on
  the directory's own checks linking both qualified tenant identifiers
  to the same customer. A directory that merely repeats identifiers
  supplied by the requester or the peer cannot confirm the pair.
  Unless the directory is authoritative for tenant ownership, its
  answer is only a tenant pair confirmation ({{pair-confirmation}}).
* A previously verified customer contact for its own tenant. The
  customer contact checks the operator and the tenant directly with the
  peer, outside the initiating browser.

The provider MUST NOT rely on a contact it identifies as the requester
or as an administrator approving or confirming this setup, even under a
different account. This restriction applies each time the provider uses
the check, including reuse for another service and rechecks at commit. A
contact's later approval of one service leaves existing connections for
other services unchanged.

For as long as the provider relies on the check, it MUST retain enough
information to identify the contact, the two tenants, and any limits.

The contact need not be an administrator. A customer with no independent
directory and no separate contact cannot use first contact.

If a check takes longer than the publisher can wait, the publisher
defers the token response if the client accepts this ({{deferral}}), or
denies the request. A check completed later can be used for a new setup.

## Requester Authentication and Administrator Approval {#approval}

The requester uses one browser throughout setup and can use different
accounts at the two providers. An administrator at each provider
approves the service. The requester can be that administrator at one
provider, both, or neither ({{separate-approval}}).

### Authenticating the Requester {#requester-auth}

Each provider MUST actively authenticate the requester and verify
permission to request the service for its tenant. The application does
so after setup starts. The publisher does so after accepting the pushed
authorization request.

An existing session alone is insufficient. A provider that uses SSO MUST
verify that the identity provider reauthenticated the requester after
the applicable event, for example by checking the `auth_time` claim
({{OIDC-CORE}}).

### Obtaining Approval {#admin-approval}

Each provider MUST verify the administrator's authority to configure the
service and obtain approval. It MUST show the administrator all of the
following information:

* The signed-in account, both providers, and both tenants.
* The requested service and the known endpoints and connections it
  affects.
* The resources the peer can access without further approval.

The provider MUST bind approval to one setup, the service type, both
qualified tenant identifiers, the client identifier, and all other
approved terms. The scope of approval depends on the provider's role:

* At the application, approval covers the values known before the pushed
  authorization request. Any required confirmation covers the returned
  configuration ({{install}}).
* At the publisher, approval covers the complete configuration it will
  commit.

In both cases, the covered values include verified identifiers,
endpoints, and tenant assignments in referenced metadata. If a covered
value changes during setup, even at the same URL, the provider MUST
stop. Verified key rotation alone does not invalidate approval.

Each provider MUST limit the approval's lifetime and allow revocation
until it commits.

## Checks During Setup {#rechecks}

Approvals, evidence, and local records can change during setup. Each
provider MUST perform the checks at the times shown below, along with
any checks the service adds.

For the application, "before every step" means before sending the pushed
authorization request, redeeming the code, sending each polling request,
and installing the configuration.

| Check | Application | Publisher |
| --- | --- | --- |
| The approval is valid, and the administrator still has authority ({{admin-approval}}). | Before every step | At commit |
| The evidence establishes tenant correspondence ({{evidence}}). | Before requesting approval and before every step | Before requesting approval and at commit |
| The client has permission for the tenant and service ({{client}}). | None | At PAR and at commit |
| Existing configuration, the service record and its client, and any local prohibition permit setup. | Before every step | At authorization and at commit |
| Every covered value in referenced metadata is unchanged ({{admin-approval}}). | At installation | At commit |

For existing configurations, see the SSO rules in
{{sso-configurations}}. {{records}} and {{update}} describe the checks
on service records and clients. {{restoration}} covers local
prohibitions.

When rechecking evidence, the provider verifies that it remains valid,
still covers the same qualified tenant identifiers, and does not
conflict with an independently verified source. The provider need not
ask the customer contact again.

At commit, each provider MUST check its own records atomically with the
change. If a check fails, the provider MUST stop setup and leave its
configuration unchanged. After PAR, the publisher returns
`access_denied` at the authorization endpoint
({{authorization-errors}}) or on a poll ({{polling}}). At code
redemption, it returns `invalid_grant` ({{token-error}}).

# Establishing a Connection {#authorization}

The application constructs the authorization request even when the
publisher initiates setup. Its client uses the authorization code grant
({{Section 4.1 of RFC6749}}) with the security requirements of
{{RFC9700}}.

The examples follow Payroll as it sets up SSO using OpenID Connect
({{oidc}}). Assertions, proofs, and access tokens are abbreviated.
Line breaks and indentation in form bodies are for display only and do
not count toward `Content-Length`.

## Authorization Details {#details}

The client identifies the service and both tenants in
`authorization_details` ({{Section 2 of RFC9396}}). The value MUST be a
JSON array containing exactly one object. The object includes the
following three members, each a nonempty string, plus any members
defined for the service:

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
The same comparison rules apply to both objects:

* Compare strings, including URIs, exactly ({{Section 6.2.1 of
  RFC3986}}).
* Compare array elements in order.
* Ignore member order when comparing JSON objects ({{RFC8259}}).

Payroll's decoded `authorization_details` parameter identifies `A17` at
the identity provider and `P42` at Payroll.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-connection:oidc",
    "tenant": "A17",
    "aud_tenant": "P42"
  }
]
~~~

## Pushed Authorization Request {#par}

After local approval, the client MUST send a pushed authorization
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
({{client}}). The publisher checks tenant correspondence at the
authorization endpoint.

### Example Request {#par-example}

Payroll sends the array in {{details}} as a single form parameter.

~~~ http-message
POST /par HTTP/1.1
Host: login.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_PAR_PROOF
Content-Length: 549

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
  %3Aoauth%3Atenant-connection%3Aoidc%22%2C%22tenant%22%3A%22A17%22
  %2C%22aud_tenant%22%3A%22P42%22%7D%5D
~~~

### Pushed Authorization Error Response {#par-error}

The authorization server reports errors as defined in {{Section 2.3 of
RFC9126}}. This protocol uses the following error codes:

`invalid_client`
: Client authentication failed, or the Client ID Metadata Document is
  not acceptable. If a temporary failure prevents its retrieval, the
  authorization server responds with HTTP status code 503 instead
  (Section 6.1 of {{I-D.ietf-oauth-client-id-metadata-document}}).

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
  to request the service ({{requester-auth}}).
* Verify that the tenant the requester selected matches the requested
  `tenant`.
* Complete tenant verification ({{evidence}}) and obtain administrator
  approval, unless the server defers the token response
  ({{deferral-request}}).

With deferral, only approval and tenant verification can remain pending.
Tenant verification includes any additional confirmation the service
requires from a customer contact.

The authorization server MUST bind the authorization code to the request
and MUST NOT change any configuration before the code is redeemed.

### Authorization Errors {#authorization-errors}

The authorization server reports errors as defined in {{Section 4.1.2.1
of RFC6749}}. This protocol uses the following error codes:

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

### Checking the Authorization Response {#authorization-response}

For both successful and error responses, the client MUST verify `state`
and `iss` ({{RFC9207}}) against the initiating transaction. The client
MUST reject a change of browser, requester, tenant, or issuer and MUST
NOT select the token endpoint based on the response.

## Token Request {#token-request}

After the checks in {{rechecks}}, the client sends a token request
({{Section 4.1.3 of RFC6749}}). The request MUST include `grant_type`
set to `authorization_code`, the `code`, the original `redirect_uri` and
the PKCE `code_verifier`. If PAR included `completion_mode`, the client
MUST repeat that value.

The client authenticates as described in {{client-auth}} and sends a
DPoP proof that uses the same key as the proof sent to the PAR endpoint.
The authorization server MUST reject a token request that contains the
`authorization_details` parameter.

The authorization server processes the request in this order:

1. It MUST validate the DPoP proof, including its key, and any nonce
   before consuming the authorization code. The code remains usable
   after a nonce challenge.
2. It validates the grant and then consumes the authorization code.
3. It MUST perform the checks that {{rechecks}} requires at commit.
4. It MUST commit all approved changes atomically.

If the server defers the token response, it postpones steps 3 and 4
until it processes a qualifying poll ({{polling}}).

If any check or change fails, the server MUST NOT issue a token and MUST
leave the configuration unchanged. Once consumed, the code remains
unusable even if a later check or the commit fails.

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

In the response to Payroll, the identity provider returns the original
`authorization_details` array and a token valid for 300 seconds.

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
      "tenant": "A17",
      "aud_tenant": "P42"
    }
  ]
}
~~~

## Token Error Response {#token-error}

The authorization server reports errors as defined in {{Section 5.2 of
RFC6749}}. This protocol uses the following error codes:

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

## Tenant Configuration Endpoint {#read}

All services use this protected resource to return the configuration the
publisher committed, even when the response contains only the common
members in {{config-response}}.

Separating the configuration request from the token request lets the
application retry a read without repeating authorization while the
access token is valid.

### Configuration Request {#config-request}

The client sends an HTTP GET request ({{RFC9110}}) to the URL in the
`tenant_configuration_endpoint` metadata parameter. The request uses the
DPoP authentication scheme and contains a new DPoP proof with the `ath`
claim ({{Section 7 of RFC9449}}). The resource server MUST reject a
request that uses the Bearer authentication scheme.

Payroll presents the access token and a fresh proof to read the
configuration.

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

For OpenID Connect, the identity provider returns just the five common
members ({{oidc-setup}}).

~~~ http-message
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{
  "type": "urn:ietf:params:oauth:tenant-connection:oidc",
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17"
}
~~~

### Configuration Error Response {#config-error}

The resource server reports errors as defined in {{Section 7.1 of
RFC9449}}. This protocol uses the following HTTP status codes and error
codes:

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

## Installation {#install}

The application commits by installing the verified configuration. It MAY
install without administrator confirmation only when all three
conditions hold:

* The service permits installation without confirmation ({{profiles}}).
* The approval obtained before PAR is still valid.
* The original setup access token has not expired according to its
  `expires_in` value. Queuing local work does not extend this deadline.

Otherwise, an administrator MUST confirm the request and the verified
configuration before installation. Confirmation cannot replace an
expired or revoked approval. The following rules govern confirmation:

* The administrator who confirms can differ from the one who approved
  the service, but MUST have the authority to configure it.
* The application MUST actively authenticate that administrator for the
  confirmation, unless the administrator is the requester and the token
  response was not deferred ({{deferral}}).
* The access token can expire during confirmation. The application does
  not need to repeat the configuration request.

With or without confirmation, the application MUST perform the checks in
{{rechecks}} before installation. It MUST commit atomically and MUST
discard a canceled transaction. The publisher can disable or remove the
connection before installation without the application's knowledge
({{state}}).

# Connection Management {#lifecycle}

## Service Records {#records}

Each provider stores its side of a connection in a local service record.
The publisher commits at successful code redemption or on a successful
poll. The application commits at installation.

The service record determines whether the connection is active or
disabled at that provider. It also identifies the source of any keys the
provider uses to verify the peer.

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

## Retries and Updates {#update}

The request does not distinguish a new setup from a retry or an update.
The publisher determines the configuration as it would for a new setup,
for example from current service provider metadata.

Each provider looks up its own service record for the requested `type`
and both qualified tenant identifiers. If there is no record, the setup
is new. If the record is disabled, {{restoration}} applies.

For an active record, the provider compares the proposed configuration
with the record. It disregards verified key rotation, other changes
permitted by a metadata refresh ({{metadata-refresh}}), and changes to
registered redirect URIs. The remaining differences determine how the
provider proceeds.

Identical retry
: The client, the authorization details object ({{details}}), and the
  verified identifiers and endpoints, including those from referenced
  metadata, match the record. After approval, the provider MUST reuse
  the record. The publisher returns the configuration that it committed,
  even if the application never installed it.

Update
: The client is the same and only values listed for the service in the
  table below differ. The provider MUST show the changes to the
  administrator who approves or confirms the update. It MUST change all
  values atomically, including the recorded authorization details.

Any other difference
: The provider MUST reject the setup, including any attempt to change
  clients. The existing connection has to be removed first.

| Service | Values that an update can change |
| --- | --- |
| OpenID Connect | None |
| SAML 2.0 | `sp_metadata_uri`, `idp_metadata_uri`, `acs_locations` |
| User provisioning | `scim_base_uri` |
| Workload | None |

A provider MUST NOT reuse or update a record that it did not establish
using this protocol, adopt unrelated configuration, or automatically
reactivate a disabled record.

### Changes Between Approval and Commit {#record-changes}

For every setup, a provider MUST reject the commit if its service record
was created or changed after approval, even if someone restored the
earlier values. There are two exceptions.

* The changes are permitted metadata changes ({{metadata-refresh}}).
* The active record already has exactly the approved values.

### Service Continuity During an Update {#update-continuity}

The publisher commits first, which can interrupt the service until the
application installs the update. For SAML, adding a new assertion
consumer service (ACS) location before removing the old one limits the
interruption. An application that does not install the update keeps its
earlier configuration and can request the update again.

## Competing Setups {#competing}

The application runs competing setups, including updates, one at a time.
Two setups compete if they are for one of the following:

* The same service between the same two tenants.
* SSO between the same two tenants, with either SSO service.
* SSO for different application tenants, with the same issuer
  identifier, the same publisher tenant, and the same client identifier
  (OpenID Connect) or service provider entity identifier (SAML).

The application MUST NOT send a pushed authorization request while a
competing setup is pending. After tenant verification ({{evidence}}) and
local approval, immediately before sending the request, it MUST perform
three actions atomically:

1. Check that no competing setup is pending.
2. Verify that the service record has not been created or changed since
   approval, subject to the exceptions in {{record-changes}}.
3. Record the new setup as pending.

### Pending Setups and Commit Deadlines {#commit-deadlines}

A setup remains pending until installation. If the application discards
it, the setup remains pending until the publisher can no longer commit
it. The application MUST NOT install the configuration of a discarded
setup.

If the publisher defers the token response, it MUST NOT commit after the
deferral code expires. Otherwise, it MUST NOT commit more than 600
seconds after issuing the authorization code.

If a token request or poll is outstanding or its outcome is unknown, the
application keeps a discarded setup pending for the corresponding
period. It measures that period from receipt of the authorization code
or deferral code. Canceling the deferral code ends the wait if the
authorization server metadata indicates support for cancellation
({{Section 8.4 of I-D.ietf-oauth-deferred-token-response}}).

If the response to the token request is lost, the application might not
know whether the publisher deferred it. The 600 seconds from receipt of
the authorization code are then sufficient, because the publisher
commits a deferred setup only while processing a poll, which requires
the deferral code ({{polling}}).

## Recovery {#recovery}

The client MUST NOT replay an authorization code or automatically retry
a denied request. A failed authorization or token request requires a new
transaction, except after a nonce challenge or while a deferred token
response is pending ({{polling}}).

| Event | What the application does |
| --- | --- |
| Nonce challenge | Retry with a fresh proof for the same key and, where required, a fresh client assertion. |
| Token response lost, including on a poll | When the earlier setup is no longer pending ({{commit-deadlines}}), start a new authorization with the same details. |
| Configuration GET interrupted | Retry the GET with a new proof while the token is valid. |
| Token expired before the configuration request succeeded | Discard the unfinished setup and start a new authorization with the same details. |
| Confirmation refused or an approved value changed | Do not install. If the publisher has already committed, different terms require an update or removal there ({{update}}). |
| Identical retry approved | Reuse the matching active record ({{update}}). |

Error responses do not always identify the failed check. A provider
SHOULD explain a setup failure to its own administrators who have
authority to configure the service and withhold the reason from the
peer.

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

A changed SAML value outside the peer's origin still requires independent
verification. A changed value in the metadata of a verified issuer does
not ({{discovery}}).

Without a new authorization, a refresh MUST NOT change any other
endpoint in the service record, including the registered ACS locations
({{saml-refresh}}), or any identifier or tenant assignment. It MUST NOT
expand the approved resources or operations. The client registration
governs redirect URIs ({{client}}), and a change to them requires no new
authorization.

### Withdrawn Client and Workload Keys {#key-refresh}

A provider can retrieve the keys of a client or a workload issuer from
the peer, either in a metadata document or from a `jwks_uri`. The
following requirements apply whenever the provider uses keys obtained in
this way, including during setup. They apply separately to each metadata
document and key set that the provider retrieves:

* Before using a copy that it retrieved more than 24 hours earlier, the
  provider MUST attempt to retrieve a new one. After a failed attempt,
  it can use the earlier copy while it waits to try again.
* The provider MUST NOT use a copy more than 7 days after retrieving it.
  A failed attempt, including one that returns an invalid key set, does
  not extend this period.
* After a successful retrieval, the provider MUST stop using keys that
  the new copy omits. If a new document contains a different `jwks_uri`
  value, the provider MUST stop using keys from the earlier location.
* If the provider retrieves a metadata document that it does not accept,
  it MUST stop using the earlier copy and the keys obtained through it.
* When it cannot verify a signature, the provider SHOULD also attempt to
  retrieve the keys again.
* The provider MUST limit the frequency of attempts that follow a failed
  attempt or a signature that it cannot verify.

If a copy that the provider needs is no longer usable, the provider MUST
NOT accept a signature that depends on it until a retrieval succeeds. An
authorization server that rejects a request for this reason responds as
follows:

* If it did not accept the metadata document, it returns `invalid_client`
  for a client and `invalid_grant` for a workload grant.
* Otherwise, it responds with HTTP status code 503.

The 7-day limit applies even if every failure is temporary. In this
respect, it is stricter than Section 6.1 of
{{I-D.ietf-oauth-client-id-metadata-document}}, which advises
authorization servers not to discard cached metadata after such
failures. {{saml-refresh}} defines the requirements for SAML metadata.

## Disablement and Removal {#disable}

Each provider MUST allow a service record to be reviewed, disabled, and
removed locally. When a provider disables or removes a service record,
it MUST do the following:

* Cancel any unfinished setup of that service for those tenants, and
  prevent responses to canceled requests from completing the setup.
* At the publisher, invalidate the setup grants and access tokens that
  it issued for the connection, and reject connection assertions.
* At the application, stop using the connection to obtain access tokens
  or to access protected resources.

These actions are local, and the peer is not notified ({{state}}). The
records and grants of unrelated services are not affected.

A provider MUST disable its service record if it learns from an
independently verified source that the two tenants no longer belong to
the same customer. The publisher MUST also disable its record if it
learns that the operator withdrew the client's permission for the tenant
or service ({{client}}). This document does not require providers to
monitor for these changes. Evidence that expires or can no longer be
reused does not by itself require disablement. As with any disablement,
a new setup requires an administrator to lift the prohibition described
in {{restoration}}.

The publisher MUST also invalidate the access tokens that it issued for
a connection when the approved terms change. In all other cases, the
configuration returned for a grant does not change during the lifetime
of the grant.

## Restoration {#restoration}

Disabling a service creates a local prohibition on new setup of that
service between the same tenants, regardless of client. Removing the
disabled record leaves the prohibition in place. Removing an active
record creates no prohibition.

While a prohibition applies, the provider MUST reject setup unless a
local administrator authorized to configure the service explicitly
decides to lift it. The provider MAY obtain this separate decision when
it obtains approval. Approval alone MUST NOT lift the prohibition.

The decision permits only the setup for which the administrator made it.
The prohibition remains in effect for all other setups until the
provider commits. Only then does the decision lift the prohibition.

Restoration does not resume canceled work. It requires a new setup,
unless the service permits a provider to re-enable a disabled record
({{sso-enable}}). Unless the service requires prior removal, the
provider MUST replace the disabled record atomically when it commits the
new setup. If the commit fails, the record remains disabled.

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
only.

~~~ http-message
GET /connection/start?iss=https%3A%2F%2Flogin.example
  &tenant=A17
  &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Asaml
  HTTP/1.1
Host: payroll.example
~~~

Anyone can construct an initiation request. Its parameters are untrusted
input and establish neither tenant correspondence nor publisher
approval. The application processes the request in this order:

1. The application validates the parameters:

   * It MUST treat a parameter without a value as omitted
     ({{Section 3.1 of RFC6749}}) and MUST ignore parameters that it
     does not recognize.
   * It MUST reject a request that omits the `iss` parameter or contains
     any parameter defined in this section more than once.

2. The application MUST actively authenticate the requester after it
   receives the request ({{requester-auth}}). The request does not
   affect how the requester authenticates, which can be through an
   existing SSO configuration. The application MUST NOT use the `iss`
   value to retrieve metadata or redirect the browser before the
   verification in step 4 succeeds.

3. The requester selects the application tenant and provides the
   publisher tenant or the service if the request omits it. The
   application MUST NOT take the application tenant, client identifier,
   or redirect URI from the request. It MUST NOT select a different
   service in place of a `type` value that it does not support.

4. The application MUST verify the issuer identifier as described in
   {{discovery}} and tenant correspondence as described in {{evidence}}.

5. The application MUST NOT send a pushed authorization request until an
   administrator has approved the service ({{admin-approval}}). The
   request cannot change the values that an existing approval covers
   ({{separate-approval}}).

Setup then continues as if the requester had started at the application.
The publisher authenticates the requester again after it accepts the
pushed authorization request ({{requester-auth}}).

## Approval by Another Administrator {#separate-approval}

Another administrator can approve the service if the requester lacks
authority or local policy requires separate approval. The application
obtains approval before PAR. The publisher obtains it before issuing the
authorization code or while the token response is deferred
({{deferral}}).

If another administrator approves the service, the provider MUST
actively authenticate that administrator for the approval and MUST
identify the requester to that administrator. For approval granted
before setup starts, the provider instead identifies who can use the
approval.

## Deferred Token Response {#deferral}

The publisher can defer the token response when verification or approval
takes longer than the requester can wait. For example, it might need to
consult a customer contact ({{contact}}) or another administrator
({{separate-approval}}).

Support for {{I-D.ietf-oauth-deferred-token-response}} is OPTIONAL for
both parties. The authorization server advertises support with the
`deferred_token_response_supported` metadata parameter.

### Requesting Deferral {#deferral-request}

A client accepting deferral MUST include `completion_mode` set to
`deferred` at both PAR and redemption. If PAR requested deferral,
the server MAY issue a code while verification or approval is pending.
Otherwise it MUST complete both before issuing a code. It MUST NOT
issue a code if a check has failed.

A client that includes `completion_mode` does not need to register the
grant type used for polling ({{Section 6.5 of
I-D.ietf-oauth-deferred-token-response}}). The server MUST NOT reject a
poll because the client registration omits that grant type.

The server validates and consumes the code at redemption
({{token-request}}). If either decision is still pending, it returns a
deferred response ({{Section 6.4 of
I-D.ietf-oauth-deferred-token-response}}) and MUST bind the deferral
code to the client and transaction DPoP key. The example below shows a
deferred response.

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
I-D.ietf-oauth-deferred-token-response}}.

The authorization server MUST NOT commit when the administrator approves
the service. It commits only while processing a polling request that it
receives after tenant verification and approval are complete. It MUST
then make the checks and the atomic commit described in
{{token-request}} before it returns the token response
({{token-response}}). A request that the client abandons therefore
changes no configuration.

The error codes in {{Section 6.6 of
I-D.ietf-oauth-deferred-token-response}} apply to polling requests.
The following rules apply to this protocol:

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

# Connection Assertions {#access}

A connection assertion is a JWT that the application signs for its own
tenant. While the connection is active at the publisher, the application
can exchange the assertion for an access token without involving an
administrator. It presents the assertion to the publisher's
authorization server using the `jwt-pop` grant type ({{Section 3 of
I-D.mcguinness-oauth-jwt-grant-pop}}).

The specification for a service determines whether the service uses
connection assertions and which resources they give access to
({{profiles}}). Of the services in this document, only user provisioning
uses them ({{scim-token}}). The metadata values in {{discovery}} also
apply to other grant profiles, so their presence alone does not
establish that a publisher accepts connection assertions.

## Scope of an Assertion {#assertion-scope}

An assertion gives no access to the tenant configuration endpoint
({{read}}). The application reads the configuration only with the access
token issued during setup.

An assertion identifies the application and its tenant. It conveys no
administrator authority and provides no evidence of tenant
correspondence ({{evidence}}). The publisher MUST NOT use an assertion
or a resulting access token to establish, change, or restore a
connection or to lift a prohibition on setup ({{restoration}}).

The publisher checks its own service records when it receives the
assertion. If a connection is updated, or is removed and set up again,
the publisher can therefore accept an unexpired assertion signed before
the change. The current service record determines what the application
can access. A service that limits access to a particular authorization
needs an additional binding.

## Assertion Format {#assertion}

A connection assertion is a signed JWT. The `typ` JOSE header parameter
MUST be set to `oauth-tenant-connection+jwt`, and the `alg` JOSE header
parameter MUST identify an asymmetric digital signature algorithm
({{client-auth}}). A publisher that accepts connection assertions MUST
accept the algorithm that the client used for client authentication
during setup, unless the client's registration no longer permits it.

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

The `tenant` and `aud_tenant` claims identify the sender's and
recipient's tenants, respectively ({{Section 3.1 of
I-D.ietf-oauth-identity-assertion-authz-grant}}). In a connection
assertion the application is the sender. The claims therefore reverse
the order of the tenants in the setup request.

| Object | tenant | aud_tenant |
| --- | --- | --- |
| Connection assertion | Application's | Publisher's |
| Authorization details | Publisher's | Application's |
| Configuration response | Publisher's | Application's |
| ID Token ({{oidc-processing}}) | Publisher's | Application's |
| Workload grant ({{workload-claims}}) | Publisher's | Application's |

For example, Acme's identity provider signs the following assertion to
provision users at Payroll. For this service, the identity provider is
the application ({{scim}}). The `resource` claim contains the SCIM base
URI from {{scim-response}}.

~~~ json
{
  "iss": "https://login.example/oauth/client",
  "sub": "A17",
  "tenant": "A17",
  "aud": "https://as.payroll.example",
  "aud_tenant": "P42",
  "resource": "https://payroll.example/scim/v2/P42",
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

The identity provider sends the assertion from {{assertion-tenants}} in
this request, abbreviated as in {{authorization}}.

~~~ http-message
POST /token HTTP/1.1
Host: as.payroll.example
Content-Type: application/x-www-form-urlencoded
DPoP: EXAMPLE_ASSERTION_PROOF
Content-Length: 157

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-pop
  &assertion=EXAMPLE_CONNECTION_ASSERTION
  &resource=https%3A%2F%2Fpayroll.example%2Fscim%2Fv2%2FP42
~~~

## Assertion Processing {#assertion-processing}

The authorization server MUST perform the checks in
{{Section 3.2 of I-D.mcguinness-oauth-jwt-grant-pop}}. It MUST also
complete the following checks before issuing an access token:

1. The `typ` value is correct, and exactly one active connection matches
   the `iss`, `tenant`, and `aud_tenant` claims and gives the application
   access to the resource identified by the `resource` claim. Until the
   signature is verified, these values serve only to select the
   connection. They are compared exactly ({{details}}). A connection
   gives access only to resources that the specification for the service
   allows ({{profiles}}).
2. The signature is valid under the keys from the registration of the
   client bound to that connection ({{client}}). No other key source is
   used. {{key-refresh}} limits how long retrieved keys can be used.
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
   of the connection ({{client}}).
6. The `resource` parameter exactly matches the `resource` claim
   ({{Section 6.2.1 of RFC3986}}).
7. The `jti` value has not already been accepted from this `iss`. The
   check and the recording of the value are atomic.

A failed request, including one that results in a nonce challenge, does
not consume the `jti` value. The authorization server retains each
accepted `jti` value until the assertion expires, allowing for clock
skew.

## Token Response {#assertion-response}

The token response has the parameters and restrictions defined in
{{token-response}}, with two exceptions:

* The `authorization_details` parameter contains the complete array that
  the publisher recorded for the connection. The response is
  inconsistent if the `type`, `tenant`, or `aud_tenant` member does not
  match the service record of the connection for which the application
  requested the token. Other members can differ if the publisher updated
  or re-established the connection and the application still has an
  earlier configuration.
* The access token is valid only at the requested `resource`, for this
  client and connection.

The authorization server MUST bind the access token to the DPoP key
identified in the `cnf` claim.

## Token Error Response {#assertion-error}

The authorization server reports errors as defined in {{Section 5.2 of
RFC6749}} and {{I-D.mcguinness-oauth-jwt-grant-pop}}. This protocol uses
the following error codes:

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

# Single Sign-On {#sso}

This section defines two OPTIONAL services for single sign-on (SSO), one
using OpenID Connect and one using SAML 2.0. The publisher acts as the
identity provider. Both services permit first contact, including with a
tenant pair confirmation made for another service ({{contact}}).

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
identifiers recorded for the existing configuration. If the identifiers
are inconclusive, the provider treats the configuration as a match
unless an authorized local administrator explicitly decides it belongs
to another tenant. The administrator makes that decision separately from
approving setup. An SSO configuration with a third tenant does not by
itself prevent setup.

### Selecting a Single Configuration {#sso-selection}

Application tenants MAY share a SAML service provider entity identifier,
metadata, ACS locations, or an OAuth client identifier ({{client}}).
Each validated assertion or ID Token MUST still select exactly one SSO
configuration, and therefore one tenant at each provider:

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

The requests and responses in {{authorization}} show Payroll setting up
this service with Acme's identity provider.

### Setup {#oidc-setup}

The authorization details object and the configuration response contain
only the members defined in {{details}} and {{config-response}}. The
redirect URIs for sign-in are those in the trusted client registration
({{client}}).

Before sending the pushed authorization request, the application MUST
obtain explicit administrator approval ({{admin-approval}}) of the exact
issuer identifier, client identifier, and both tenants. This service
permits installation without confirmation under the conditions in
{{install}}.

### Authentication Request and ID Token Processing {#oidc-processing}

Each sign-in uses the authorization code flow with PKCE and client
authentication. The publisher MUST NOT issue an authorization code for
sign-in unless it has verified the following:

* An active SSO configuration that uses OpenID Connect exists for its
  issuer identifier, the client identifier, and the user's tenant.
* The `redirect_uri` parameter of the Authentication Request exactly
  matches a redirect URI in the trusted client registration.

The client MUST use the issuer identifier verified during setup as the
Issuer Identifier for the OpenID Provider for this connection. The
client validates discovery metadata and ID Tokens as defined in
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}.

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

For example, the publisher might replace a configuration for `P42`
with one for `P99` while the application still has the one for `P42`.
If the issuer, client identifier, and publisher tenant are unchanged,
the check of `aud_tenant` prevents sign-in to `P42` with a token
issued for `P99`.

For a given issuer and publisher tenant, each application tenant
therefore needs a distinct client identifier. An application that uses
Client ID Metadata Documents publishes a separate document for each
client identifier. A different redirect URI alone is insufficient.

The following table shows successive setup requests at one issuer. Acme
owns all four tenants, and both clients have permission to represent
both application tenants. Client 1 is
`https://payroll.example/oauth/client`, and client 2 is
`https://payroll.example/oauth/client-2`.

| Publisher tenant | Application tenant | Client | Allowed |
| --- | --- | --- | --- |
| A17 | P42 | 1 | Yes |
| A66 | P99 | 1 | Yes |
| A17 | P99 | 1 | No, same issuer, client, and publisher tenant as row 1 |
| A17 | P99 | 2 | Yes |

## SAML 2.0 {#saml}

The service type is `urn:ietf:params:oauth:tenant-connection:saml`. The
application acts as the SAML service provider and the publisher as the
SAML identity provider.

During setup, the providers exchange entity identifiers and metadata
URLs. The identity provider also returns the ACS locations that it
selected from the service provider's metadata ({{acs}}). In the examples
below, Payroll's operator has confirmed that each metadata URL serves
one tenant.

### Authorization Details {#saml-details}

The authorization details object contains the following additional
string members:

`sp_entity_id`
: REQUIRED. The entity identifier of the service provider.

`sp_metadata_uri`
: REQUIRED. The HTTPS URL of the service provider's metadata document.

The service provider's metadata SHOULD list the user attributes that the
application needs in `RequestedAttribute` elements and use `isRequired`
to mark those that it cannot work without (Section 2.4.4.2 of
{{SAML2-METADATA}}). The publisher can use this information to configure
them during setup. Their release still requires permission
({{sso-attributes}}).

Payroll's decoded `authorization_details` parameter includes its entity
identifier and metadata URL for `P42`.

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
  provider. If the identity provider sets up SSO again between the same
  tenants, it SHOULD reuse the earlier identifier if that still
  identifies the same identity provider and tenant. Otherwise, the
  application might have to remove its connection. Existing accounts
  then have to be linked again ({{accounts}}).

`idp_metadata_uri`
: REQUIRED. A string containing the HTTPS URL of the identity provider's
  metadata document.

`acs_locations`
: REQUIRED. A nonempty array of distinct strings, each of which is the
  exact HTTPS URL of an ACS location. The array MUST contain every
  location that the identity provider registered for this connection and
  no others. The order has no meaning, but the identity provider MUST
  NOT change it while the set of locations is unchanged, because arrays
  are compared in order ({{details}}).

In this response, the identity provider registers one ACS location for
`P42`.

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
response. Each provider MUST verify the peer's metadata, select exactly
the named entity and role ({{SAML2-METADATA}}), and verify the keys,
identifiers, and endpoints for the operator and tenant
({{tenant-substitution}}).

For every setup, including a retry or an update, each provider MUST
retrieve the peer's metadata again, even if it has an earlier copy that
has not expired. The publisher does so after it receives the pushed
authorization request, and the application after it receives the
configuration response. The checks at commit and installation
({{rechecks}}) use the latest validated copy. If the provider retrieved
that copy more than 24 hours earlier, it MUST retrieve the metadata
again before the check.

The service provider's origin is the application origin, and the
identity provider's origin is the origin of the authorization server's
issuer identifier. An entity identifier that is not an HTTPS URL at the
peer's origin requires an independently trusted federation record or a
verified mapping.

Each provider MUST serve its metadata at the exact URL that it gives the
peer, without a redirect, because the peer does not follow redirects
({{ssrf}}). Section 4.3.2 of {{SAML2-METADATA}} otherwise permits
redirects.

A SAML certificate MUST NOT be used to verify OAuth tokens.

### Metadata Refresh and Key Rotation {#saml-refresh}

An identity provider needs current service provider metadata to know
where it can send assertions ({{acs}}). While the connection is active,
the following requirements apply to every identity provider and to any
service provider that uses keys from the peer's metadata:

* The provider MUST attempt to retrieve metadata from the approved URL
  at least every 24 hours, or sooner if an applicable `cacheDuration`
  value is shorter or the metadata expires (Section 4.3.1 of
  {{SAML2-METADATA}}). HTTPS authenticates the metadata. An XML
  signature on it is OPTIONAL.
* The provider SHOULD also attempt a refresh when it cannot verify a
  signature and MUST limit the frequency of these attempts.
* After a successful refresh, the provider MUST stop using keys that
  the newly validated metadata omits.

Each provider MUST validate the retrieved metadata as described in
{{saml-validation}}. {{metadata-refresh}} limits which changes the
provider can apply to the connection. During a refresh, the following
rules govern endpoint validation:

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

If the retrieved metadata fails validation, the provider MUST discard
it. Neither a retrieval failure nor a validation failure changes the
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

The following limits apply to key rotation:

* A provider MUST publish a new signing key at least 48 hours before
  using it, unless the earlier key is compromised.
* A provider MUST NOT sign with a key that its current metadata omits.
  The earlier key therefore stays in the metadata until the provider
  stops signing with it.
* A provider MUST NOT encrypt with a key from metadata that it retrieved
  more than 48 hours earlier and MUST NOT omit encryption for this
  reason.
* A provider MUST be able to decrypt with an encryption key for at least
  72 hours after removing it from its metadata, unless that key is
  compromised.

### Assertion Consumer Service Locations {#acs}

This service uses only the HTTP POST binding (Section 3.5 of
{{SAML2-BINDINGS}}) for assertions. The identity provider MUST register
only exact HTTPS ACS locations that the service provider's metadata
lists with this binding. It MUST attribute each location to the
requested application tenant using tenant-specific metadata or trusted
operator information. If no location qualifies, setup fails because of
insufficient evidence ({{evidence}}).

Metadata is tenant-specific if its URL serves only the requested
application tenant. The identity provider can establish this in either
of two ways:

* Use trusted operator information, such as documentation of a separate
  URL for each tenant.
* Include the URL in the check that provides a tenant pair confirmation
  ({{pair-confirmation}}).

A confirmation that omitted the URL is insufficient. Neither the URL's
presence in the request nor a tenant identifier in the URL establishes
that the metadata is tenant-specific. A listing in shared metadata alone
cannot establish which tenant an ACS location serves.

The registered locations can be a subset of those in the metadata. The
application MUST reject the response unless its metadata lists each
location in `acs_locations` with the HTTP POST binding and the location
serves the requested application tenant.

The following requirements apply to assertions for this connection:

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

### Assertion Processing {#saml-processing}

Sign-in uses the Web Browser SSO profile (Section 4.1 of
{{SAML2-PROFILES}}), including the correction to its signature rules in
E26 of {{SAML2-ERRATA}}. The application MUST validate the assertion as
defined in that profile and in {{SAML2-CORE}}. Three values together
select the SSO configuration ({{sso-selection}}):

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

### Reuse After Removal {#saml-reuse}

The application can retain an SSO configuration that the identity
provider removed ({{state}}). A new assertion could select that
configuration if it uses the same issuer, service provider entity
identifier, and ACS location.

The identity provider MUST NOT reuse that combination in a
configuration for a different publisher tenant or application tenant
unless it has verified one of the following conditions:

* The application would reject the assertions of the new configuration
  for the removed one, for example because they are signed with a key
  that is not in the metadata for the removed configuration. This MUST
  remain true when either configuration's keys are rotated.
* The application no longer has the removed configuration. The passage
  of time alone does not establish this.

This rule also applies to an ACS location that an update removes. To
apply it, the identity provider only needs to retain the two tenants,
these three values, and any restriction on signing keys.

## User Attributes {#sso-attributes}

An application usually needs attributes of the users who sign in, such
as an email address. Providers configure attribute names and mappings
separately. Successful setup does not establish that they are
compatible.

The publisher MUST NOT release a user attribute through an SSO
configuration unless an administrator at the publisher has permitted its
release for that configuration, for example when approving the service.
This rule covers SAML assertions, ID Tokens, and UserInfo responses.

Permission is specific to each SSO configuration, even when several
share metadata or a client registration. A change to metadata or
registration MUST NOT expand the set of attributes released.

## Existing Accounts {#accounts}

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

Because a disabled SSO configuration still exists
({{sso-configurations}}), it prevents setup of both services defined in
this section until a local administrator removes or re-enables it.
Removal does not lift the prohibition created by disablement, even for
the other service.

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

This OPTIONAL service lets the application create and manage users and
groups at the publisher using SCIM ({{RFC7643}}, {{RFC7644}}). It
permits first contact, including reuse of a tenant pair confirmation
made for another service ({{contact}}).

The application acts as the SCIM client and the publisher as the SCIM
service provider. When Acme's identity provider provisions users at
Payroll, the providers switch roles from those they filled for SSO.

| Service | Application | Publisher |
| --- | --- | --- |
| SSO | Payroll (`P42`) | Identity provider (`A17`) |
| User provisioning | Identity provider (`A17`) | Payroll (`P42`) |

The two connections are independent. {{linked-setup}} shows how an
administrator can set up both in one browser session.

After installing the configuration, the application uses connection
assertions to obtain access tokens for the SCIM service provider
({{scim-access}}).

## Authorization Details {#scim-details}

The service type is `urn:ietf:params:oauth:tenant-connection:scim`. The
authorization details object contains only the members defined in
{{details}}. In this request, `tenant` identifies Payroll's tenant
because Payroll is the publisher.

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

In addition to the requirements in {{admin-approval}}, each provider
MUST verify the following:

* At the publisher, the administrator has authority to manage the users
  and groups of `tenant`.
* At the application, the administrator has authority to disclose the
  users and groups of `aud_tenant` to the publisher.

Before approval, the publisher MUST tell its administrator whether the
application will be able to read users and groups that were not
provisioned through this connection ({{scim-operations}}).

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

Payroll returns the SCIM base URI for `P42`. In this example, its origin
differs from the origin of Payroll's authorization server.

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

If `scim_base_uri` and `issuer` have different origins, the application
MUST reject the response unless it verifies, using trusted operator
information independent of the response, that the same operator runs
the publisher and the SCIM service at that URI.

An update that changes the base URI ({{update}}) MUST preserve the `id`
values of existing users and groups and their association with the
connection.

## Access to the SCIM Service Provider {#scim-access}

The publisher MUST accept connection assertions ({{access}}) for SCIM
access. Its metadata MUST include the values that {{discovery}} requires
for connection assertions. Before PAR, the application MUST check for
these values. If any are missing, it MUST abort setup. The application
MUST NOT send a SCIM request before installing the configuration.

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

For each SCIM request, the publisher MUST apply the following checks:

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
and attributes that it permits.

The restrictions on accounts and groups from other sources apply to
changes. Unless the publisher also restricts reads, the application can
read all users and groups of the tenant.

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

After disabling or removing its record, the publisher MUST NOT treat
earlier accounts or groups as provisioned through a new connection
unless both conditions hold:

* Both qualified tenant identifiers match those of the earlier
  connection.
* An administrator with authority over the affected accounts and groups
  explicitly decides to treat them as provisioned through the new
  connection. This decision is separate from approving the service.

The restrictions on privileged accounts and groups still apply
({{scim-operations}}).

If a create request fails with HTTP status code 409 because a value is
already in use ({{Section 3.3 of RFC7644}}), the application MUST NOT
treat this alone as evidence that the existing resource represents the
intended user or group.

### Linking Provisioned Accounts to SSO {#scim-linking}

Creating or updating a user does not link the account to an SSO
identity. Linking requires proof or an assignment as described in
{{accounts}}. An administrator at the provider that holds the accounts
makes the assignment. In Acme's example, that provider is Payroll, the
publisher for provisioning and the application for SSO.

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

Disabling or removing the connection ({{disable}}) does not delete,
deactivate, or change users, groups, or sessions, and does not affect
SSO. A disabled connection cannot be re-enabled. Restoration requires a
new setup ({{restoration}}).

# Workload Identity Provider Registration {#workload}

This OPTIONAL service defines the registration procedure left open by
{{Section 6 of I-D.carleton-workload-authz-grant}}. The application
registers the publisher's workload identity provider at its own
authorization server.

Each registration binds one workload tenant (`tenant`) to one
application tenant (`aud_tenant`). Registration grants no permissions
and creates no workload client or credential. This profile applies only
to grants for these registrations.

In the examples below, Acme wants workloads in tenant `B9` at its build
platform to request access to Payroll tenant `P42`. Payroll acts as the
application and the build platform as the publisher. The build platform
has verified, using trusted operator information, that Payroll's
operator designated the authorization server that accepts grants for
`P42`.

## Authorization Details {#workload-details}

The service type is `urn:ietf:params:oauth:tenant-connection:workload`.
The authorization details object includes one additional string member:

`authorization_server`
: REQUIRED. The issuer identifier ({{RFC8414}}) of the application's
  authorization server that accepts workload authorization grants for
  `aud_tenant`. The identifier is an HTTPS URL.

Payroll's request identifies the server that accepts workload grants for
`P42`.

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
authorized to establish workload trust between these two tenants.

As part of tenant verification ({{evidence}}), the publisher MUST verify
that the application designated the `authorization_server` value for
`aud_tenant`:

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

## Configuration Response {#workload-response}

The configuration response ({{config-response}}) contains the following
additional member:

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
  "aud_tenant": "P42",
  "issuer": "https://build.example",
  "tenant": "B9",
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
`workload_issuer` and a `jwks_uri`, which can have a different origin. No
other metadata checks from {{discovery}} apply.

## Installation {#workload-install}

The application MUST bind the configuration to the requested
authorization server. Each registration binds a source to a target:

* The source consists of the verified workload issuer, the `jwks_uri`
  value from its metadata, and the workload tenant.
* The target consists of the issuer identifier of the application's
  authorization server and the exact application tenant.

Only the `jwks_uri` value can change without a new authorization, as
described in {{metadata-refresh}}.

## Workload Authorization Grants {#workload-grants}

### Grant Contents {#workload-claims}

The workload identity provider MUST include the following signed
claims in every grant for the registration, even if the issuer or the
recipient serves only one tenant:

* `iss` identifies the workload issuer.
* `tenant` identifies the approved workload tenant
  (Section 2.2 of {{OIDC-ENTERPRISE}}).
* `aud_tenant` identifies the approved application tenant.

Once the publisher has committed a registration that relies on an issuer,
a `tenant` claim in any grant that the issuer signs for that
authorization server MUST identify the tenant for which the grant is
signed. The issuer MUST NOT let a workload or tenant choose the value.
These two requirements continue to apply after the publisher disables or
removes the registration, because the application might still accept
grants under its own registration ({{state}}).

These requirements are stricter than
{{Section 6.3 of I-D.carleton-workload-authz-grant}}, so that the
application does not have to establish how many tenants an issuer
serves.

These claims select the registration in {{workload-response}}. The
example omits the other grant claims.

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
and the following rules. Routing hints from the caller provide no
evidence of either tenant.

1. The server verifies that it is the audience of the grant and verifies
   the signed issuer. It MUST verify the signature using only keys
   obtained from the `jwks_uri` currently registered for the workload
   issuer ({{workload-install}}). {{key-refresh}} limits how long it can
   use them.
2. It MUST reject a grant if `tenant` is missing or does not exactly
   match the registered workload tenant.
3. It MUST reject a grant if `aud_tenant` is missing, even if only one
   registration matches the source. The value MUST match the tenant of
   the requested resource and any tenant the server selects
   independently.
4. It MUST find exactly one active registration for the source and
   target. A missing, conflicting, or ambiguous match fails this rule.

If a grant fails any of these rules, the server MUST return the
`invalid_grant` error code. This includes a grant whose `aud_tenant`
value does not match the tenant of the requested resource. If the server
cannot complete a check because of a server failure, it responds with an
HTTP 5xx status code instead. {{key-refresh}} describes the response
when the keys are unavailable.

The server evaluates permissions only in the selected application
tenant. It MUST NOT retry a failed grant against another tenant's
registration.

For example, the grant above names `P42`. Payroll rejects it for a
resource in `P99` even if workload tenant `B9` also has a registration
for `P99`.

### Application Tenant Identifiers {#workload-tenant-ids}

A grant does not contain the application origin. The application's
authorization server MUST therefore ensure that each `aud_tenant` value
identifies exactly one application tenant under its issuer identifier,
across all application origins. It MUST NOT reassign that value to
another tenant, even after the removal of every registration that uses
it.

## Disabling and Replacing Registrations {#workload-disable}

The publisher MUST stop issuing grants for a registration when it
disables or removes that registration. The application's authorization
server MUST check the status of its local registration for every grant
({{workload-validation}}). Disabling a registration at one provider
does not notify the other ({{workload-security}}).

To replace a disabled registration at commit ({{restoration}}), the
client, authorization details, issuer, and workload issuer MUST all
remain unchanged. If any of these values differ, the provider MUST
reject the replacement until the disabled registration is removed.

The application MUST reject a registration if a grant could also match
another active or disabled registration, other than the registration
being reused or replaced.

# Defining Additional Services {#profiles}

A service profile describes how to set up, use, and manage a connection
for that service. It specifies the following details:

* The roles of the two providers, a distinct authorization details type,
  and the members of the request and configuration response.
* The evidence and permissions each provider needs. The profile states
  whether it permits first contact and, if so, whether it accepts a
  tenant pair confirmation made for another service ({{contact}}).
* Whether the service uses connection assertions and, if so, whether the
  publisher must accept them and which resources and operations they
  give access to ({{access}}).
* Which values an update can change, if any ({{update}}).
* How disablement affects the service, sessions, and credentials, and
  when a provider can re-enable or restore the service.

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

A profile that establishes SSO MUST specify how existing SSO
configurations are handled and MUST apply the requirements in
{{sso-disable}}.

A profile MAY permit installation without confirmation only if the
configuration response has no additional members ({{config-response}}).
Without explicit permission, the application obtains confirmation as
described in {{install}}.

Control of a service record does not establish tenant correspondence
({{evidence}}). Acceptance of an issuer, key, or configuration for one
service does not authorize another service.

# Security Considerations {#security}

The security considerations of {{RFC9700}}, {{RFC9126}}, {{RFC9396}},
{{RFC9449}}, and {{I-D.mcguinness-oauth-jwt-grant-pop}} apply. For
workload identity providers, the security considerations of
{{I-D.carleton-workload-authz-grant}} also apply. This
section describes additional considerations for tenant connections.

## Tenant Substitution {#tenant-substitution}

An administrator at a managed service provider can have valid
credentials for several unrelated customers at both providers.
Independent tenant verification ({{evidence}}) helps detect a request
that pairs one customer's tenant with another's. The permission check at
the PAR endpoint ({{client-auth}}) also prevents a client from acting
for a tenant it lacks permission to represent.

A contact check offers no independent verification if the requester or
approving administrator also serves as the contact. A provider rejects a
contact it recognizes in either role ({{contact}}), but cannot always
tell that two accounts belong to one person. When a provider reuses an
answer for another service, it does not ask the contact again. That
service still needs its own approvals.

A shared hostname, or a key in metadata that a tenant can edit, does not
prove control of an identifier or endpoint. Each provider MUST verify
operator assignments, including independent verification of values
outside the peer's origin. The one exception is the metadata that a
verified issuer publishes about itself ({{discovery}}). Its operator,
not a tenant, controls the endpoints and the `jwks_uri` value there, so
they need no such verification. {{metadata-refresh}} limits
the changes that a later metadata refresh can make.

## Browser and Token Security {#browser}

An attacker can send an application user a setup initiation request
({{initiation-request}}) naming the attacker's tenant at the publisher.
If SSO setup succeeded, users of that tenant could sign in to the
victim's application tenant. The application's independent check of
tenant correspondence prevents this.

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

A malicious requester or an attacker controlling a requester's account
might count on an administrator approving a service without examining
the request. An administrator who did not initiate setup relies on what
the provider verifies ({{evidence}}) and displays
({{admin-approval}}, {{separate-approval}}).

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
request a connection that the application did not approve. Only the
publisher's tenant verification and administrator approval then prevent
it.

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

The publisher cannot tell whether the application installed the
configuration it committed. It can retain a configuration the
application never installed. The application can also install a
configuration the publisher withdrew while confirmation was pending
({{install}}).

Neither provider receives notice when the other disables or removes a
connection. Successful setup therefore gives no assurance that the
connection remains active at the peer. When revocation at both providers
matters, operators are advised to coordinate removal directly.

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
{{scim-operations}} protect privileged accounts and accounts from other
sources. Publishers SHOULD also permit only the operations and
attributes that the service needs.

While provisioning is disabled, the publisher does not learn that a user
has left, and the user's account remains active.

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
the tenant when the issuer serves only that tenant. The following rules
limit disclosure:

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
audit. Some records remain necessary after removal. For example, a
provider that still relies on a customer contact's answer needs the
information specified in {{contact}}. A provider can also need records
to enforce a local prohibition ({{restoration}}) or to prevent unsafe
reuse of SAML identifiers and locations ({{saml-reuse}}).

After setup, user provisioning ({{scim}}) transfers personal data. The
application SHOULD send only the users, groups, and attributes the
publisher needs. The application can also read personal data of users
from other sources, unless the publisher restricts this
({{scim-operations}}).

# IANA Considerations

## OAuth URI Registration

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Each URN identifies an authorization
details type. Until IANA registers them, the values are provisional.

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

When Acme subscribes, Payroll verifies that Acme owns `P42` and the
identity provider verifies that Acme owns `A17`. Each provider
independently checks both assignments in an authoritative directory that
covers both SSO and provisioning. The directory distinguishes Payroll's
application origin from its authorization server issuer.

When the providers switch roles for provisioning, each rechecks the
assignments for the new roles and identifiers, including Payroll's
issuer, and obtains fresh approval. If the directory covered only SSO,
neither provider could reuse its answer for provisioning.

## First Contact {#first-contact}

Here, neither provider has ownership evidence for the peer tenant. Both
rely on first contact ({{contact}}). The same person requests and
approves SSO at both providers. Each provider has a previously verified
contact for its own tenant. Neither contact is the administrator.

Before asking for approval, Payroll asks its contact for `P42` whether
`A17` at `https://login.example` belongs to Acme. Payroll explains that
it can reuse the answer for other services. The contact checks directly
with the identity provider outside the initiating browser. If the check
fails, Payroll stops. If it succeeds, Payroll obtains approval for SSO
and sends the pushed authorization request.

The identity provider likewise asks its contact for `A17` whether `P42`
at Payroll belongs to Acme, and explains the same terms of reuse. If
verification fails, it returns `access_denied` and commits no
configuration. Otherwise, it asks the administrator to approve SSO.

## SSO Followed by User Provisioning {#linked-setup}

Acme's administrator sets up SSO and user provisioning in one browser
session. The administrator is also the requester at both providers. Each
service has its own setup, and the providers switch roles for
provisioning ({{scim}}).

1. After installing the SSO configuration, Payroll offers to receive
   users from the identity provider. The administrator accepts.
2. As the publisher for provisioning, Payroll redirects the browser to
   the `initiate_tenant_connection_uri` registered for the identity
   provider's client ({{initiation}}).

   ~~~ http-message
   GET /connection/start?iss=https%3A%2F%2Fas.payroll.example
     &tenant=P42
     &type=urn%3Aietf%3Aparams%3Aoauth%3Atenant-connection%3Ascim
     HTTP/1.1
   Host: login.example
   ~~~

3. The identity provider now acts as the application. It actively
   authenticates the administrator, who selects `A17`.
4. The identity provider verifies Payroll's issuer identifier and tenant
   correspondence. It can reuse evidence from SSO if that evidence
   covers provisioning ({{pair-confirmation}}). If the evidence
   identifies `P42` by Payroll's application origin, the identity
   provider uses trusted operator information to verify that `P42` at
   `https://as.payroll.example` is the same tenant ({{evidence}}).
5. The administrator approves provisioning. The identity provider pushes
   the request in {{scim-details}} to Payroll. Payroll actively
   authenticates the administrator, performs its own checks, and obtains
   approval.
6. The identity provider retrieves the configuration in
   {{scim-response}}. The administrator confirms it, and the identity
   provider installs it.

If the requester lacks authority to approve provisioning at either
provider, another administrator can approve it there
({{separate-approval}}). The provider can still reuse its SSO evidence
within the original limits. If the new administrator was the customer
contact who confirmed the tenants, the provider cannot rely on that
confirmation ({{contact}}).

SSO remains available while provisioning awaits approval. A failed or
abandoned provisioning setup leaves SSO unchanged.

# Open Issues {#issues}
{:removeinrfc}

Feedback on the following questions would help direct this document.

1. Tenant verification: Can providers obtain the evidence that
   {{evidence}} requires? Should another specification define an
   interoperable way to obtain it?
2. Client authentication: For connection assertions, the assertion
   signature replaces the client authentication that Section 5 of
   {{I-D.ietf-oauth-client-id-metadata-document}} requires
   ({{assertion-request}}). Is this appropriate, and which document
   should define it?
3. Tenant claim: {{I-D.ietf-oauth-identity-assertion-authz-grant}}
   defines `aud_tenant` for the tenant of a resource authorization
   server. Is it also the right claim for the tenant of a Relying Party
   ({{oidc-processing}})?
