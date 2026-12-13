---
title: "Tenant Pairing for Identity Services"
abbrev: "Tenant Pairing"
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

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC3986:
  RFC6749:
  RFC7515:
  RFC7518:
  RFC7519:
  RFC8414:
  RFC8615:
  RFC8628:
  RFC8725:
  RFC9126:
  RFC9207:
  I-D.ietf-oauth-client-id-metadata-document:
  I-D.ietf-oauth-identity-assertion-authz-grant:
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
  OIDC-ENTERPRISE:
    title: "OpenID Connect Enterprise Extensions 1.0 - draft 01"
    target: "https://openid.net/specs/openid-connect-enterprise-extensions-1_0.html"
    author:
      - ins: D. Hardt
      - ins: K. McGuinness
    date: false

informative:
  RFC3688:
  RFC6838:
  RFC7523:
  RFC7636:
  RFC9396:

  RFC9493:
  I-D.carleton-workload-authz-grant:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
    date: 2020-10-07
  SAML-SP-PROFILE:
    title: "OpenID Connect Migration Profile for SAML 2.0 Service Providers"
    target: "https://mcguinness.github.io/connect-saml-profiles/draft-connect-saml-migration-profile.html"
    author:
      - ins: K. McGuinness
    date: false
  SAML-MIGRATION:
    title: "SAML Connection Migration to OpenID Connect"
    target: "https://drafts.aaronpk.com/draft-openid-ipsie-saml-connection-migration/draft-openid-ipsie-saml-connection-migration.html"
    author:
      - ins: A. Parecki
    date: false
  DAI:
    title: "OAuth Domain-Authorized Issuer Trust Method"
    author:
      - ins: K. McGuinness
    date: false

--- abstract

Tenant Pairing lets an identity provider and an application use an
existing single sign-on connection to agree on an additional service
for two tenants. For example, they can configure Identity Assertion
JWT Authorization Grants for an application's API while users continue
to sign in through SAML. Each party identifies its own tenant and
verifies the other using its record of the connection. Each request
covers one service, which either party can later withdraw.

This document defines the exchange and services for identity assertion
grants, workload issuer trust, and SAML and OpenID Connect sign-in.
Parties without an existing connection can establish sign-in first.

--- middle

# Introduction

Acme employees sign in to Payroll through SAML. Acme now wants another
application to call the Payroll API on an employee's behalf using an
Identity Assertion JWT Authorization Grant (ID-JAG). The SAML connection
identifies Payroll as a service provider. It does not tell Acme's
identity provider which OAuth authorization server serves Payroll's
API or which Payroll tenant to name in a grant. Payroll in turn needs
to know which issuer and tenant to trust and how to find the employee's
account.

Tenant Pairing lets the parties exchange these settings using their
existing connection to verify each other. The administrators can
approve ID-JAG without changing how employees sign in. A client still
needs authorization to access the API.

A pairing records which identity provider tenant and which application
tenant work together. Each service has its own approval within that
pairing. The application's administrator proposes one complete service
and the identity provider's administrator, or a policy that administrator
recorded, approves the request in full or declines it. Each party records
how it verified the other for that service and enables its part.

Payroll supplies the identifier of its authorization server and Acme's
Payroll tenant. Acme's identity provider supplies its issuer and tenant.
The identity provider includes the employee's stable SAML NameID in
the grant. Payroll uses it to find the same account as at sign-in.
Either party can withdraw this approval while preserving SAML sign-in.

Each party verifies the other from what it already holds. Through the
single sign-on connection, the application holds the identity
provider's entity identifier or issuer and the key it verifies
assertions with, and the identity provider holds the application's
entity identifier or client identifier and the endpoints it delivers
assertions or authorization codes to. This document authenticates the
messages for each service using that evidence. Without an existing
connection the parties can first set up sign-in ({{no-connection}}).
The resulting approval shows that each party controls the identifier
it signs with. It does not establish that the two tenants belong to the
same enterprise.

A service approval records values the peer designated for the service,
such as an OAuth issuer or client identifier. Unless the peer's signing
keys verify a value ({{pairing-keys}}), the signature establishes who
designated it. The specification for the service defines how each party
uses the value.

{{pairing}} describes the tenants and their service approvals.
{{establishing}} defines how to obtain and withdraw service approvals.
{{verifying}} defines how the parties verify each other, and
{{capabilities}} defines the services.

## Relationship to Other Work

Section 5.2 of {{I-D.ietf-oauth-identity-assertion-authz-grant}} leaves
the association between a resource authorization server and a single
sign-on relationship to out-of-band configuration. The `id_jag`
service ({{assertion-grants}}) establishes that association. It also
supplies the recipient tenant for `aud_tenant` and the issuer and
tenant the resource authorization server trusts for that recipient
(Sections 6.4 and 4.4.1 of that document). For SAML, the connection
selects the NameID mapping used to resolve the subject as described
in Section 3.2.2 of that document.

FastFed {{FASTFED}} negotiates authentication and provisioning profiles.
The application requests attributes and administrators review their
release (Section 3.3.5). FastFed also supports updates to an existing
federation relationship. Completing an update that omits a previously
configured capability disables it (Section 7.2.2.4). In Tenant Pairing
each request addresses one service. Adding ID-JAG leaves sign-in in
place. Withdrawal names a particular request and also ends any approvals
that depend on a connection removed by that withdrawal ({{suspension}}).

{{SAML-MIGRATION}} defines how to move a SAML connection to OpenID
Connect. Its browser flow returns a code. When approval is deferred,
the application polls for the decision (Section 5.1). Tenant Pairing
adapts its approval link and identity provider initiation. With an
existing connection the application can obtain a decision entirely
through signed requests while the identity provider's administrator
acts in a separate console.

Section 12 of {{SAML-MIGRATION}} allows other configuration mechanisms
that give equivalent assurance that the same operator controls the SAML
identity provider and the OpenID Provider. Using the sign-in service
in {{replace}} for that purpose depends on resolving the SAML key
restriction in issue 10 of {{open-issues}}. The application still has
to preserve user identities and decide when to switch sign-in. Section
numbers for {{SAML-MIGRATION}} refer to its editor's copy of
11 December 2026.

The Workload Authorization Grant {{I-D.carleton-workload-authz-grant}}
leaves Workload Identity Provider registration out of scope (Section 6).
The `wag_issuer` capability ({{workload-grants}}) supplies the issuer
identifier and tenant for that registration.

Collection follows the polling rules of {{RFC8628}}. Capability objects
follow the shape of authorization details objects in {{RFC9396}}.
The application can identify itself with a Client ID Metadata Document
{{I-D.ietf-oauth-client-id-metadata-document}} or a registered client
identifier ({{pairing-keys}}).

# Conventions and Terminology

{::boilerplate bcp14-tagged}

connection:
: A SAML or OpenID Connect single sign-on connection between the two
  parties, as each party has recorded it. Its type is one of the
  Connection Types in {{connection-reference}}.

Enrollment:
: A sign-in request made without an existing connection, including
  tenant selection and confirmation ({{no-connection}}).

Independently managed configuration:
: Local configuration enabled outside a service approval, such as
  a manually registered client. Each party checks only its own
  configuration. Using an existing connection to verify a request
  does not give the approval control of that connection. Partial
  changes made for an unfinished request belong to that request.

identity provider:
: The party that asserts identities in the connection: the SAML identity
  provider or the OpenID Provider. For a pairing without a connection,
  the party that will assert identities.

application:
: The other party: the SAML service provider or the OpenID Connect
  Relying Party, including the APIs and authorization server it
  operates.

Party Identifier:
: The identifier of a party in this protocol. For the identity provider
  it is the party's OAuth issuer identifier {{RFC8414}}. For the
  application it is the URL of the designated Client ID Metadata
  Document or the registered client identifier selected for the
  request under {{pairing-keys}}.

Delivery Origin:
: For a SAML connection, the origin (scheme, host, and port) of an
  `AssertionConsumerService` location {{SAML2-METADATA}} in the identity
  provider's record of the connection. For an OpenID Connect connection,
  the origin of a redirect URI registered for the connection's client.

Pairing Key:
: The key a party signs Pairing Messages with, chosen by
  {{pairing-keys}} so that the other party can verify it from its own
  record of the connection. A `delete` is signed with a key that the
  other party obtains from the sender's Party Identifier ({{unpair}}).

Pairing Message:
: A Pairing Request or a Pairing Token.

Pairing:
: The relationship between one identity provider tenant and one
  application tenant, including the service approvals between them
  ({{paired-tenants}}). Each party derives the pairing locally from
  the verified requests and approvals. The parties exchange neither
  a pairing record nor a pairing identifier.

Capability:
: A named action that one party enables for the other, such as issuing
  identity assertion grants for an audience ({{capabilities}}).

Service:
: A complete set of capabilities approved and removed together.
  A service can require actions by one party or both.

Service approval:
: The record at each party of the terms both parties approved for one
  service, the evidence used to verify the peer and the configuration
  enabled under that approval ({{approval-scope}}).

Proposal:
: The complete set of capability objects for one service in a
  `create` request ({{pairing-request}}).

# Overview

~~~
 Application                         Identity provider   IdP admin
     |                                       |               |
     | (1) App admin approves the proposal   |               |
     | (2) create (signed)                   |               |
     |-------------------------------------->|               |
     |        (3) resolve connection, verify |               |
     | (4) approval_uri, interval            |               |
     |<--------------------------------------|               |
     |                                       |  (5) approve  |
     |                                       |<--------------|
     | (6) collect (signed)                  |               |
     |-------------------------------------->|               |
     | (7) Pairing Token (signed)            |               |
     |<--------------------------------------|               |
     | (8) App verifies token and enables its part           |
~~~

The steps below follow the Acme example of the Introduction, in which
the proposal is accepting ID-JAGs:

1. The application's administrator selects the connection and approves a
   proposal: the capabilities to enable on each side. Acme's payroll
   administrator proposes `id_jag_audience`, which the identity provider
   enables, and `id_jag_issuer`, which the application enables.
2. The application sends a signed `create` request naming the
   connection, its Party Identifier and party data, and the proposal
   ({{pairing-request}}).
3. The identity provider resolves the connection to one record of its
   own, which also fixes its tenant, and verifies the request with a key
   that record names or designates ({{pairing-keys}}).
4. The identity provider holds the request for the administrators of the
   tenant that holds that record, and returns an `approval_uri` and a
   collection interval.
5. One of those administrators approves the request in full or
   declines it in the identity provider's console or at the
   `approval_uri` ({{approval}}).
6. The application collects the decision with signed requests
   ({{collection}}).
7. On the first successful collection after approval, the identity
   provider re-checks the connection, enables its part of the service and
   returns a signed Pairing Token ({{pairing-token}}). For
   Acme, the identity provider starts issuing ID-JAGs for the payroll
   application's authorization server and Acme's payroll tenant, and the
   token carries its issuer and tenant in `idp`.
8. The application re-checks the connection and enables its part
   of the service. The payroll application accepts
   ID-JAGs from that issuer and tenant for Acme's payroll tenant.
9. Either party can later withdraw this service approval ({{unpair}}).
   The identity provider stops issuing ID-JAGs under it and the
   application stops accepting them.

If Acme also wants OpenID Connect sign-in, the application sends a
second request proposing `oidc_client` and `oidc_issuer` ({{replace}}).
The two decisions can appear on one screen. Sign-in can continue
after Acme withdraws the ID-JAG approval, just as if the administrators
had approved the requests months apart.

The application sends every `create` request, as in
{{SAML-MIGRATION}}. When the application publishes an initiation
endpoint, an administrator can also start in the identity provider's
console; the identity provider sends the administrator to the
application, which then sends the request ({{initiation}}). A pairing
without a connection adds a browser return to the application, because
no record selects the identity provider's tenant ({{no-connection}}).

## Implementing ID-JAG over an Existing SAML Connection {#id-jag-saml}

An implementation can support a single service on a single connection
type. For example, the parties in the Acme deployment implement
`id_jag` on `saml2`. They need neither enrollment nor the ability to
configure sign-in or workload issuer trust. They can omit identity
provider initiation. A request for an unsupported combination fails
with `invalid_request` ({{request-processing}}).

The parties use the following parts of this specification:

* Each party binds its own tenant to the request ({{paired-tenants}}).
  The SAML identifiers and assertion consumer service location select
  exactly one active record at the identity provider
  ({{connection-reference}}). The connection supplies a stable NameID.
* Both parties publish their pairing endpoints ({{discovery}}). The
  identity provider needs an OAuth issuer even though sign-in uses
  SAML. The identity provider's connection record or the application's
  well-known document designates the application's Client ID Metadata
  Document ({{pairing-keys}}).
* The parties implement the complete approval lifecycle
  ({{establishing}}), including recovery and withdrawal in either
  direction. They verify signed messages as in {{verifying}}. The
  identity provider signs the Pairing Token with its SAML key
  ({{saml-token}}) and signs a `delete` with a key from its issuer's
  `jwks_uri` ({{unpair}}).
* The application requests both `id_jag_audience` and `id_jag_issuer`
  ({{assertion-grants}}). If the parties advertise supported services,
  they list `id_jag` ({{discovery}}).

This deployment depends on the SAML signing key rules (issues 4 and
10 in {{open-issues}}) and on how the application discovers the issuer
and handles an unverified `approval_uri` (issues 6 and 12). The
application can avoid that redirect by collecting the decision after
an administrator approves in the identity provider's own console
({{approval}}).

# The Pairing {#pairing}

A pairing records the two tenants ({{paired-tenants}}) and their
service approvals ({{approval-scope}}). An existing approval confers
no authority to add another service. Each request binds the parties
and tenants independently.

## Paired Tenants {#paired-tenants}

The identity provider's side of the pairing is its Party Identifier
(`idp.issuer`) and, when present, `idp.tenant`. The application's
side is its Party Identifier (`app.client_id`) and, when present,
`app.tenant`. A client identifier assigned by an OpenID Provider is
scoped to that provider's issuer. {{party-data}} specifies when each
tenant identifier is required.

The resource authorization server is a term of the service that uses
it ({{assertion-grants}}, {{workload-grants}}). An application can
establish sign-in without operating an authorization server. When an
application changes authorization servers, it MUST verify from its
own records that the new server serves the intended local tenant.
Equal tenant strings at different servers alone are insufficient.

Each party states only its own tenant, and takes it from its own
records: the tenant that holds its record of the connection, or, for
enrollment, the tenant chosen by the approving administrator
({{no-connection}}). A party MUST NOT take its own
tenant from the other party's message or from the parameters of an
initiation ({{initiation}}). The other party's tenant is that party's
statement, bound to it by the Pairing Message signature, so a
multi-tenant party MUST NOT let one tenant's administrator state another
tenant's identifier.

Each party binds the two tenants to each request and records them
with the resulting approval. When the application enables `oidc_issuer`
or `id_jag_issuer`, it trusts `idp.issuer` and `idp.tenant` together for
`app.tenant` as the recipient tenant (Section 4.4.1 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}). When `idp.tenant` is
present, it rejects an assertion from `idp.issuer` whose tenant claim is
absent or different.

At each party the inputs defined for a service ({{capabilities}})
MUST select at most one configuration for issuance or acceptance.
Each party MUST compare proposed terms with its active and
suspended configurations, including those managed independently.
It MUST exclude the request's own record, ended approvals and records
kept only for recovery or removal. If an optional input can be absent,
the remaining inputs MUST distinguish the configurations in that case.
An unverified hint or a choice of local record cannot resolve ambiguity.

Each party MUST check for conflicts as soon as the inputs are known
and again at activation ({{recheck}}). The application MUST NOT send
a conflicting request. If it discovers the conflict after sending
the request, it MUST remove that request ({{unpair}}). The identity
provider rejects a known conflict at `create` ({{request-processing}})
or at tenant binding ({{no-connection}}) and fails the re-check for
a later conflict. Each party MUST check again before applying a
manual change or a metadata refresh that affects these inputs.
The check and the change MUST be atomic with respect to competing
activations and configuration changes. Each party MUST reject
ambiguous requests for issuance and ambiguous assertions.

## What an Approval Covers {#approval-scope}

Local policy determines who can approve a service for a tenant. Each
party MUST check that authority before accepting an administrator's
approval or recording an approval policy ({{approval}}). For example,
the identity provider can reserve approval of ID-JAG issuance for a
subset of the administrators of the SAML connection.

The two administrators approve at different times, so their approvals
cover the values a capability uses differently:

* An identity provider administrator approves after seeing the request.
  The approval screen shows all values the service uses from `app`
  and the capability objects ({{approval}}).
* An application administrator approves the proposal before the identity
  provider's values exist. Proposing a capability that the application
  enables authorizes the identity provider to designate, for this
  service only, the values that the capability takes from `idp` and the
  members that the identity provider adds to its object. The application
  records the values it receives in the Pairing Token.

The connection that verified the request is evidence of how the
parties established the approval. {{capabilities}} specifies which
connection, if any, the service needs after activation. Adding or
switching a sign-in connection MUST NOT transfer an approval to it.

The Party Identifiers, `idp`, `app`, the capability objects and any
Delivery Origins checked at activation stay fixed for the life of the
approval. Changing one of them requires a new request
({{changing-terms}}). A document that one of these values locates, such
as a Client ID Metadata Document, SAML metadata, or the key set at an
issuer's `jwks_uri`, is refreshed as its own specification describes,
so its keys, endpoints, and redirect URIs can change without a new
approval. A party MUST apply to each refreshed document the checks
it applied when it enabled the capability, using the Delivery Origins
recorded with the approval when applicable. It MUST NOT use a refreshed
document that fails those checks or describes a different entity,
such as SAML metadata with another `entityID`.

A specification that defines a capability MUST state the role that
enables it, what that role records and for which tenant, the values it
uses and which party chooses each, and what its approval covers and
when it ends where these differ from the rules above.

For example, Payroll records the Workforce issuer and tenant, its own
recipient tenant and authorization server, and the SSO connection it
uses to resolve employees. These values apply to the ID-JAG approval.
A later sign-in approval cannot change them.

## Party Data {#party-data}

Each party identifies itself and its tenant in one JSON object: the
application in the `app` member of its `create` request
({{pairing-request}}), and the identity provider in the `idp` member of
its Pairing Token ({{pairing-token}}). Other service terms appear in
the capability objects. A service definition can specify a value in
one object that both directions use ({{assertion-grants}}).

| Member | Carried in | Defined in |
| --- | --- | --- |
| `issuer`, `tenant` | `idp` | This section |
| `client_id`, `tenant` | `app` | This section |
| `authorization_server` | `id_jag_audience` object | {{assertion-grants}} |
| `authorization_server` | `wag_issuer` object | {{workload-grants}} |
| `saml_metadata_uri` | `saml_sp` and `saml_idp` objects | {{saml-sign-in}} |
| `tenant_claim` | `wag_issuer` object | {{workload-grants}} |

`idp`:
: JSON object with the identity provider's data, containing:

  * `issuer`: REQUIRED. Its Party Identifier.
  * `tenant`: its tenant identifier, the value it places in the `tenant`
    claim (Section 3.1 of
    {{I-D.ietf-oauth-identity-assertion-authz-grant}}). REQUIRED when
    its issuer is shared by several tenants.

`app`:
: JSON object with the application's data, containing:

  * `client_id`: REQUIRED. Its Party Identifier.
  * `tenant`: its tenant identifier. REQUIRED when the application or
    the named authorization server serves several tenants. For ID-JAG
    it is the value used in `aud_tenant` (Section 3.1 of
    {{I-D.ietf-oauth-identity-assertion-authz-grant}}).

# Managing Service Approvals {#establishing}

The identity provider decides the application's `create` request
({{pairing-request}}, {{approval}}). The application collects the
result ({{collection}}). Success returns a signed Pairing Token
({{pairing-token}}). Either party can remove that request or withdraw
the resulting approval ({{unpair}}). {{states}} gives the state of
each request at each party.

## Pairing Request {#pairing-request}

A party sends a Pairing Request as the body of an HTTP POST to the other
party's `tenant_pairing_endpoint` ({{discovery}}, {{retrieval}}) with
media type `application/pairing-request+jwt`. The `op` member names the
operation. Only the application sends `create` and `collect`
({{collection}}). Either party sends `delete` ({{unpair}}).

A `create` request contains, in addition to the members of
{{messages}}:

`op`:
: REQUIRED. `create`.

`app`:
: REQUIRED. The application's party data ({{party-data}}).

`capabilities`:
: REQUIRED. JSON array containing exactly one object for each
  capability of one service ({{capabilities}}). Each object carries
  the members the application supplies. Order is immaterial.

`redirect_uri`, `state`:
: REQUIRED when the request names no connection, and ignored otherwise.
  Where the administrator's user agent returns, and an opaque value
  bound to the administrator's session at the application
  ({{no-connection}}).

`idp_tenant`:
: OPTIONAL, and ignored when the request names a connection. The
  identity provider tenant that the application's administrator expects
  to pair with ({{no-connection}}).

The application's administrator MUST approve the entire request
before the application sends it ({{approval-scope}}). Each `create`
has a distinct `jti`. The application MUST NOT send a request that
would take over its own independently managed configuration or conflict
with an existing approval ({{paired-tenants}}).

### Request Processing {#request-processing}

The identity provider MUST:

1. Verify the request as in {{messages}}.
2. If the request names a connection, resolve it to one record
   ({{connection-reference}}) and verify that `iss` and `app.client_id`
   both equal the application's Party Identifier for that record.
   If the record holds the application's tenant, verify that
   `app.tenant` is present and equals it. For enrollment, verify that
   `app.client_id` equals `iss`. In both cases verify the signature
   with the key specified in {{pairing-keys}}.
3. Verify that the types form one complete service ({{capabilities}})
   with no duplicate, missing or extra type. Check the required members
   of `app` and the capability objects. If the request names a
   connection, verify support for the service on `connection.type`
   and check the service's requirements for that connection. For
   `saml2`, check for a suitable signing key ({{saml-token}}).
   If the request omits `connection`, verify support for enrollment
   for that service and enforce {{no-connection}}.
4. For sign-in, perform the document, identifier and origin checks
   in {{oidc-sign-in}} or {{saml-sign-in}}, as applicable.
5. Determine its tenant as {{paired-tenants}} requires. When enrollment
   defers tenant choice, perform the tenant-specific checks at binding,
   before asking for approval ({{no-connection}}).
6. Check for conflicts with its own independently managed configuration
   and other service records ({{paired-tenants}}) using the available
   inputs. For enrollment, repeat these checks at binding.
7. Verify that no request it retains from this application has the same
   `jti`.

If verification of the signature fails, the identity provider responds
with HTTP status 401 and the error code `invalid_client`. If any other
check fails, it responds with HTTP status 400 and `invalid_request`.
Errors use the JSON format of Section 5.2 of {{RFC6749}}. If step 3
fails because the identity provider does not support the requested
combination, it SHOULD include an `error_description` naming the
service and connection type, for example, `id_jag is unsupported on
saml2`. For a request without a connection, use `enrollment` in place
of the connection type.

Otherwise the identity provider holds the request for approval
({{approval}}) and responds with HTTP status 201 and a JSON object
containing:

`approval_uri`:
: A URL at the identity provider that opens the request for an
  authorized administrator ({{approval}}), like
  `verification_uri_complete` in Section 3.2 of {{RFC8628}}. It MUST NOT
  be guessable, as for `request_uri` in Section 2.2 of {{RFC9126}}.

`expires_in`:
: The number of seconds until the request expires if no one decides
  it.

`interval`:
: The minimum number of seconds between collections ({{collection}}).

The identity provider SHOULD limit the number of pending requests for
each connection.

## Approval {#approval}

The identity provider holds each request that passes
{{request-processing}} until an administrator decides it or it expires.

For a request with a connection, the identity provider makes the request
available only to administrators of the identity provider tenant that
holds the resolved record, for example under that connection in its
administrative console. The application can also send its
administrator's user agent to the request's `approval_uri`, which opens
the same request. The identity provider MUST ignore any parameter added
to that URL and MUST display an error if the `approval_uri` is unknown
or its request is no longer Pending ({{states}}). A decision submitted
after the request has left Pending has no effect. The browser carries no
result back: the application learns the decision only by collection
({{collection}}). A request without a connection is never listed, is
reached only through its `approval_uri`, and returns its decision
through the browser ({{no-connection}}).

The identity provider authenticates the user. In addition to checking
authority to approve the service ({{approval-scope}}), it checks that
the user can administer its side of the connection or, for enrollment,
establish sign-in for the chosen tenant. It MUST NOT ask any other
user to approve.

An authorized user is shown the connection, the application's Party
Identifier, both tenants, the service, the party that enables each
capability and the values each capability uses ({{approval-scope}}).

The administrator approves the entire request or declines it. The
identity provider MUST NOT approve a subset of the capabilities.
It MAY approve without asking only when a policy recorded beforehand
by an identity provider administrator covers the connection, the
application and the entire request.
A party that presents several requests together MUST record a separate
decision for each.

Approval in the identity provider's console shows that an authorized
administrator at each party acted on the same verified request. It does
not show that one browser visited both parties
({{approval-without-browser}}).

## Collection {#collection}

The application sends `collect` with `request_jti` set to the `jti`
of its `create` request. It MUST choose an unguessable `jti` for
`create` and a fresh `jti` for each `collect`. If the response to
`create` is lost, the application MUST collect using the original
identifier and MUST NOT resend `create`. If the application needs
a lost `approval_uri` to proceed, it can cancel that request and
start a new one with a fresh identifier.

Polling follows Sections 3.4 and 3.5 of {{RFC8628}}. The application
waits at least `interval` seconds between collections, using five
seconds if it did not receive the interval. Each `slow_down` increases
that minimum by five seconds for the next and all later collections
of this request. An `authorization_pending` response leaves it
unchanged.

The identity provider looks up the request by `iss` and `request_jti`,
and returns `invalid_grant` if it knows no such request. For a final
state or an Active request outside its recovery window ({{recovery}}),
it returns the response in {{states}} without verifying the message.

Otherwise the identity provider verifies `collect` as in {{messages}}
with the key source selected for that request ({{pairing-keys}}).
During recovery it can use retained material ({{recovery}}). Failed
verification receives HTTP status 401 and `invalid_client`. If the key
is temporarily unavailable, the identity provider returns `slow_down`
and names the unavailable document in `error_description`. In both
cases it changes nothing and records no `code`.

After verification, if `connection` differs in presence or value from
the original `create`, the identity provider returns HTTP status 400
and `invalid_grant` without recording a `code` or changing the request.
A verified collection before the minimum interval has elapsed
receives `slow_down` without activating the request. {{states}}
specifies when a code counts as presented.
Protocol errors use HTTP status 400 and the error codes of Section 3.5
of {{RFC8628}}.

An eligible `collect` for an Approved request attempts activation
({{states}}). Activation requires a successful re-check ({{recheck}})
and, for enrollment, presentation of the `code` ({{no-connection}}).
When enabling completes, the request becomes Active and the identity
provider returns the first Pairing Token ({{pairing-token}}).
Successful recovery returns a newly signed token and enables nothing.
Every token for the request MUST carry the same `capabilities` and `idp`.

The identity provider MUST retain the request state and approved
terms while the approval is Active. If activation has not completed
by the expiry time it sets, the Approved request expires and nothing
stays enabled for it.

### Re-checking the Connection {#recheck}

While the setup connection is suspended, both parties defer
activation ({{suspension}}). Before activation the identity provider
MUST perform these checks against its current records.

1. If the request names a connection, verify that the record remains
   active in the same tenant and still gives the application's Party
   Identifier as the request's `iss` ({{pairing-keys}}). If the record
   holds the application's tenant, `app.tenant` MUST still be present
   and equal that tenant.
2. For sign-in, repeat the document, identifier and origin checks
   of {{oidc-sign-in}} or {{saml-sign-in}}, including for enrollment.
3. If the request names a connection, repeat the checks in step 3
   of {{request-processing}}, including the signing key check for
   `saml2`. For enrollment, verify continued support for establishing
   the requested sign-in service without a connection. Check for
   conflicts with all other service records ({{paired-tenants}}).

If the checks pass but earlier ID-JAGs must expire before activation
({{assertion-grants}}), the identity provider leaves the request
Approved and returns `authorization_pending` without enabling
issuance. It repeats all checks on the next eligible collection.

The `collect` that activates the request is verified with a Pairing Key
that the current record gives ({{messages}}): a key that the application
has rotated since `create` is accepted, and one that the record no
longer gives is rejected with HTTP status 401, which changes nothing
({{collection}}). The `create` request is not verified again: its `exp`
and `jti` were checked when it arrived ({{request-processing}}). If a
check in this list fails, the request becomes Failed, the identity
provider disables whatever it had enabled for it, and it responds with
`invalid_grant`. If a document that a check needs cannot be retrieved,
the request stays Approved and the identity provider responds with
`slow_down`, so that the application keeps polling at a longer interval
(Section 3.5 of {{RFC8628}}), and names the document in
`error_description` (Section 5.2 of {{RFC6749}}) so that the application
can tell its administrator. For sign-in, the identity provider records
the verified origins with the approval ({{approval-scope}}).

Before activating, the application MUST verify that its original
connection, if any, is active in the same tenant and designates
the key used to verify the Pairing Token. When recovering after the
peer withdrew sign-in ({{recovery}}), it MUST instead check the same
peer, tenant, original reference and key against the retained record.
This exception applies only if the service does not depend on the
removed connection. In all cases the application MUST repeat the
service, ambiguity ({{paired-tenants}}) and local ownership checks
({{pairing-request}}). For enrollment it checks on
receipt of the token and again at confirmation. A failed re-check
at confirmation requires removal ({{unpair}}).

### Recovering a Lost Response {#recovery}

The identity provider can be Active while the application is still
Requested. Collection is outstanding from the first `collect` until
the application leaves Requested. The recovery window starts when the
identity provider first activates the request and ends 24 hours later.
Retries, suspension and connection removal do not reset that clock.

During the window the identity provider MUST allow recovery for
each Active approval even after removing the setup connection.
It retains the original reference, tenant binding, Party Identifiers
and means to verify `collect` and sign the token. The application
retains the corresponding material while collection is outstanding.
It retries with the original `request_jti` and `connection`, omitting
`connection` for enrollment. Recovery MUST NOT override key
revocation, authorize a new `create` or restore an ended approval.

At the deadline the identity provider MUST stop issuing Pairing
Tokens for that request and return `invalid_grant` to later collections.
It can discard keys kept solely for recovery. Expiry alone changes
neither party's approval and sends no `delete`. An application still
in Requested that receives `invalid_grant` cancels the unfinished
request ({{states}}). An Active application ignores that response.
The key sources needed for withdrawal remain available under {{unpair}}.

Before removing a connection locally, the application MUST resolve
any outstanding collection for a service that can survive removal or
explicitly cancel the request. If the peer withdraws sign-in first,
the application continues an outstanding collection only when the
service does not depend on the removed connection ({{capabilities}}).
It uses the retained record for the re-check ({{recheck}}). The
identity provider MUST commit dependent removals before sending the
withdrawal. A verified `delete` naming the outstanding request itself
always ends recovery.

## Pairing Token {#pairing-token}

A successful `collect` response has media type
`application/pairing+jwt`. The Pairing Token is signed with the identity
provider's Pairing Key and contains, in addition to the members of
{{messages}}:

`request_jti`:
: REQUIRED. The `jti` of the `create` request that the token answers.

`capabilities`:
: REQUIRED. JSON array containing the complete set of proposed
  capability objects. Each object is unchanged except for members
  the identity provider supplies as its definition permits
  ({{capabilities}}).

`idp`:
: REQUIRED. The identity provider's party data ({{party-data}}).

The application MUST verify the token as in {{messages}} and perform
all of these checks before enabling the service:

1. `request_jti` names a `create` request to that identity provider
   that is still Requested ({{states}}).
2. `connection` has the same presence and value as in that request.
3. The set of capability types equals the requested set. Each type
   occurs exactly once. Order is immaterial.
4. Each object preserves every requested member and value, includes
   all required members and adds only members the capability definition
   permits the identity provider to supply. Compare strings code point
   by code point.
5. `idp.issuer` equals `iss`. When the application's connection record
   holds the identity provider's tenant, `idp.tenant` equals it.

For a Requested request, if the verification key is temporarily
unavailable, the application MUST leave the state unchanged, enable
nothing and collect again after the polling interval. This includes
a failed retrieval when no usable cached key exists. If verification
fails with an available key, or any other check above or the re-check
in {{recheck}} fails, it MUST remove the request ({{unpair}}).

The identity provider activates on successful collection ({{states}}).
The application activates after verifying the Pairing Token and
performing the re-check. Enrollment also requires administrator
confirmation ({{no-connection}}).

Each party MUST identify the approval by the peer's Party Identifier
and `request_jti`. It MUST record the agreed terms and tenants, the
original connection reference or its absence, the connection the
service depends on after activation, if any, and the source of the
peer's keys for `delete` ({{unpair}}).

## Withdrawing a Service Approval {#unpair}

Either party can cancel a request or withdraw an approval. For an
administrator-initiated cancellation or withdrawal, the party MUST
verify that its local policy authorizes that administrator to take
that action for the service and tenant. Policy can grant withdrawal
and approval separately. Removing a connection still ends dependent
approvals ({{suspension}}) without a separate authorization decision
for each one. These local checks do not apply to a received `delete`
or to removals required by this protocol.

On local removal the party MUST send a signed `delete` identifying the
original `create` by its `jti` in `request_jti`. A `delete` MUST omit
`connection`. A sender that enables no capability for the service
MUST retain and retry the removal until it receives HTTP status 204.
Other senders SHOULD retry until they receive that response. Each
retry uses a fresh `jti` and the same `request_jti`. Senders SHOULD
increase the delay between unsuccessful attempts.

The recipient uses the sender's Party Identifier and key source
recorded for this request ({{pairing-keys}}). For a `delete` from the
identity provider, the application uses the issuer's `jwks_uri`, even
for a request verified through SAML. For a `delete` from the application,
the identity provider uses the designated Client ID Metadata Document
if the request used that document, or the registered public key if
the request used that key. If the registration is removed, the identity
provider MUST retain the verification key for `delete` while any such
request remains nonfinal. This grants no authority to issue or accept
assertions.

The recipient looks up the request by `iss` and `request_jti`. If it
holds a nonfinal request, it ignores any `connection` member and
verifies the `delete` as in {{messages}} with that key. If verification
fails, it responds with HTTP status 401 and `invalid_client`. Otherwise
it moves the request to Removed, applies the removal rules below and
responds with HTTP status 204. For a final or unknown request it
responds with HTTP status 204 and changes nothing,
so that a retry succeeds after the recipient has removed or forgotten
the request. Only a caller that knows the request's `jti` can tell these
cases apart ({{collection}}).

The application acts only on a Pairing Token for a request that is still
Requested ({{pairing-token}}), so a removal takes effect whether the
`delete` or a Pairing Token that answers an earlier `collect` arrives
first.

The following rules apply both to local removal and to receipt of a
verified `delete`. A party MUST disable what it enabled for the
removed request. Withdrawing sign-in MUST remove the connection
created by that approval. The connection used only to verify setup
remains in place.

### Suspending and Removing a Connection {#suspension}

Disabling a connection suspends it locally. Suspension leaves request
states and approvals in place and sends no `delete`. The suspending
party MUST stop issuing and accepting assertions under the connection
and approvals that depend on it. It MUST NOT use the connection to
create or activate requests. Other services, including active workload
issuer trust, continue. Suspension does not signal the peer.

Pending and Approved requests keep their expiry times. While the setup
connection is suspended, an otherwise eligible `collect` for an
Approved request receives `authorization_pending`. The application
defers collection and activation on a locally suspended connection
({{states}}). On re-enabling the same connection, the party can resume
use of surviving approvals. Outstanding requests still require all
activation checks. Withdrawal and `delete` remain available throughout.

Removal occurs when a party deletes the record, explicitly withdraws
the sign-in approval that created it, or changes its identifiers so
that the original reference no longer selects it
({{connection-reference}}). Switching the sign-in route, rotating a
key in place or temporarily losing access to a document does not remove
a connection. Recreating a removed record restores no approvals.

On removal the party MUST stop issuing and accepting assertions
under the affected approvals and MUST remove:

* each nonfinal request verified through that connection that it has
  not activated, including partial configuration, except for an
  outstanding collection at the application after peer withdrawal
  for a service that does not depend on the removed connection
  ({{recovery}}), and
* each active approval whose dependency in {{capabilities}} is that
  connection, including the sign-in approval that established it.

Each affected request moves to Removed once. A received `delete`
follows the `delete` row in {{states}} for the named request and
MUST NOT cause a reply `delete` for it. Each additional removal
follows the local Removal row and sends a `delete` for that request.

After determining all affected approvals, the party MUST preserve
independently managed configuration and configuration needed by
approvals that remain active. It MUST retain the means to sign and
verify outstanding removals even when the connection is gone.

For example, withdrawing OIDC sign-in ends an ID-JAG approval that
uses the resulting OIDC connection. An ID-JAG approval on the original
SAML connection and active workload issuer trust both survive.

## Request States {#states}

A request has a state at each party from `create` until it reaches a
final state. The tables below give the allowed states for each event,
the checks the party performs, the durable change to its state and its
response. A party MUST NOT change the state of a request except as
this section describes. An event in a state that its table does not
list changes nothing. Where several rows match, the first applies.

At the identity provider, a request is Pending until it is decided or
expires. Activation enables the approved capabilities that the identity
provider enables and fixes every member of the Pairing Token except
`iat`, `exp`, and `jti`. Each eligible `collect` for an Approved
request resumes any interrupted activation. The identity provider
MUST enable the capabilities of a request at most once, also when an
activation is interrupted and repeated, and MUST NOT return a Pairing
Token for a request until enabling has completed. It MUST NOT enable a
capability for a request that has left Approved, so that an interrupted
activation cannot enable anything after the request has expired, failed,
or been removed. When a request leaves Approved for any state other than
Active, the identity provider disables whatever it had enabled for it.
Declined, Expired, Failed, and Removed are final.

For an Approved request without a connection, presenting the correct
`code` is a durable change of its own. Once a `collect` has been
verified and its `connection` checked ({{collection}}), the identity
provider records a correct `code` as presented before matching the
table. This survives an early poll answered with `slow_down`. An
on-time collection can both present the code and activate the request.

| Event | In state | Checks | Change | Response |
| --- | --- | --- | --- | --- |
| `create` | None | {{request-processing}} | Pending | 201 |
| Binding, conflict | Pending, not bound | {{no-connection}} | Failed | Display error |
| Binding, no connection | Pending, not bound | {{no-connection}} | Pending, bound to a tenant | None |
| Resume enrollment | Pending, bound | {{no-connection}} | None | Same request |
| Decision | Pending | {{approval}} | Approved or Declined | None |
| Timeout | Pending, Approved | None | Expired, disabling what it enabled | None |
| `collect`, recovery window ended | Active | {{recovery}} | None | `invalid_grant` |
| `collect`, key unavailable | Pending, Approved, Active | {{collection}} | None | `slow_down` |
| `collect` that fails verification | Pending, Approved, Active | {{collection}} | None | 401 `invalid_client` |
| `collect`, wrong `connection` | Pending, Approved, Active | {{collection}} | None | `invalid_grant` |
| `collect` before interval | Pending, Approved, Active | {{collection}} | None | `slow_down` |
| `collect` | Pending | {{collection}} | None | `authorization_pending` |
| `collect`, setup suspended | Approved | {{suspension}} | None | `authorization_pending` |
| `collect` with a wrong or expired `code`, no connection | Approved, `code` not presented | {{no-connection}} | Failed | `invalid_grant` |
| `collect` without the `code`, no connection | Approved, `code` not presented | {{no-connection}} | None | `authorization_pending` |
| `collect`, re-check fails | Approved | {{recheck}} | Failed, disabling what it enabled | `invalid_grant` |
| `collect`, awaiting ID-JAG expiry | Approved | {{assertion-grants}} | None | `authorization_pending` |
| `collect`, document unavailable or enabling cannot complete | Approved | {{recheck}} | None | `slow_down` |
| `collect` | Approved | {{collection}}, {{recheck}} | Active | First Pairing Token |
| `collect` | Active | {{collection}}, {{recovery}} | None | Same Pairing Token, newly signed |
| `collect` | Declined | {{collection}} | None | `access_denied` |
| `collect` | Expired | {{collection}} | None | `expired_token` |
| `collect` | Failed, Removed, or none | None | None | `invalid_grant` |
| Removal | Pending, Approved, Active | {{unpair}} | Removed, disabling what it enabled; sends `delete` | None |
| `delete`, verification fails | Pending, Approved, Active | {{unpair}} | None | 401 `invalid_client` |
| `delete` | Pending, Approved, Active | {{unpair}} | Removed, disabling what it enabled | 204 |
{: title="Request States at the Identity Provider"}

At the application, a request is Requested from `create` until it is
activated or reaches a final state. A Pairing Token for a request
without a connection waits in Confirming for the administrator
({{no-connection}}). Ended and Removed are final. The application
records Ended when the identity provider rejects the request at
creation, declines it or lets it expire.

| Event | In state | Checks | Change | Response |
| --- | --- | --- | --- | --- |
| `create` rejected | Requested | {{request-processing}} | Ended | None |
| Peer removes setup connection, collection outstanding and service independent of it | Requested | {{recovery}} | None | Collect again |
| Pairing Token, setup suspended locally | Requested | {{suspension}} | None | Collect on resumption |
| Pairing Token, key unavailable | Requested | {{pairing-token}} | None | Collect again |
| Pairing Token, checks fail | Requested | {{pairing-token}}, {{recheck}} | Removed; sends `delete` | None |
| Pairing Token | Requested | {{pairing-token}}, {{recheck}} | Active, or Confirming without a connection | None |
| Decline, timeout, or `idp_tenant` mismatch | Confirming | {{no-connection}} | Removed; sends `delete` | None |
| Confirmation, re-check fails | Confirming | {{recheck}} | Removed; sends `delete` | None |
| Confirmation | Confirming | {{no-connection}}, {{recheck}} | Active | None |
| `authorization_pending` | Requested | {{collection}} | None | Wait current interval |
| `slow_down` | Requested | {{collection}} | Add 5 seconds to interval | Wait new interval |
| `access_denied` or `expired_token` | Requested | None | Ended | None |
| `invalid_grant` | Requested | None | Removed; sends `delete` | None |
| `invalid_grant` | Active | {{recovery}} | None | None |
| Removal | Requested, Confirming, Active | {{unpair}} | Removed, disabling if Active; sends `delete` | None |
| `delete`, verification fails | Requested, Confirming, Active | {{unpair}} | None | 401 `invalid_client` |
| `delete` | Requested, Confirming, Active | {{unpair}} | Removed, disabling if Active | 204 |
{: title="Request States at the Application"}

## Changing Service Terms {#changing-terms}

To change a service's terms, the application sends a new `create`
request for the complete service with a fresh `jti`. The two requests
are independent. The outcome of the new request has no effect on
the old approval.

When the parties can operate both configurations concurrently and
distinguish the traffic for each, they can keep the old approval
active during setup. For example, Payroll moves its API to a new
authorization server. Its new `create` request includes these members.

~~~
{
  "app": {
    "client_id": "https://payroll.example/client.json",
    "tenant": "P42"
  },
  "capabilities": [
    {
      "type": "id_jag_audience",
      "authorization_server": "https://new-as.payroll.example"
    },
    {
      "type": "id_jag_issuer"
    }
  ]
}
~~~

Payroll collects the new Pairing Token and activates the new approval.
The audience of each ID-JAG selects the applicable approval
({{assertion-grants}}). After switching traffic, Payroll withdraws the
old approval ({{unpair}}). The `delete` sets `request_jti` to the
`jti` of the old `create`. Retrying it cannot withdraw the new approval.

When the same assertion could match both approvals, {{paired-tenants}}
precludes overlap even while the new request awaits approval.
The administrators first withdraw the old approval or remove the
conflicting manual configuration. Service is then unavailable
for the entire approval and activation interval, including any wait
for earlier ID-JAGs to expire ({{assertion-grants}}). This interval
can last days. A change of subject mapping for the same ID-JAG
audience and tenants is one example ({{replace}}).

## Starting a Pairing at the Identity Provider {#initiation}

An administrator can start a pairing at the identity provider. The
identity provider sends the administrator's user agent to the
application, which authenticates the administrator and sends the Pairing
Request of {{pairing-request}}. This follows the login initiation of
Section 4 of {{OIDC-CORE}} and Section 11 of {{SAML-MIGRATION}}, which
sends the administrator to the service provider with an untrusted `iss`:
the identity provider passes hints, and the application acts only on
what it verifies. An initiation is never an approval: the identity
provider's administrator approves the resulting request as {{approval}}
describes, even when that administrator started it.

The identity provider sends the user agent to the application's
initiation endpoint ({{discovery}}) with the following parameters, as
query parameters or in an auto-submitted form POST as in Section 4 of
{{OIDC-CORE}}. `target_link_uri` is not used.

`iss`:
: REQUIRED. The identity provider's Party Identifier.

`login_hint`:
: OPTIONAL. As defined in Section 4 of {{OIDC-CORE}}.

`client_id`:
: OPTIONAL. For an `oidc` connection, the client identifier of the
  connection.

`idp_entity_id`, `sp_entity_id`:
: OPTIONAL. For a `saml2` connection, the entity identifiers of the
  connection.

`tenant`, `domain_hint`:
: OPTIONAL. As defined for login initiation in {{OIDC-ENTERPRISE}}.

`client_tenant`:
: OPTIONAL. The application's tenant, as the identity provider's record
  of the connection names it.

`services`:
: OPTIONAL. Space-separated service identifiers ({{capabilities}}),
  for example `oidc_sign_in id_jag`. The application ignores unknown
  identifiers and offers only services it supports.

Every parameter is a hint. The application:

1. Applies the protections against framing that Section 4 of
   {{OIDC-CORE}} recommends.
2. Selects the connection from its own records, using the connection
   hints, and authenticates the user. When it holds such a connection,
   it SHOULD authenticate the user through it, with an authentication
   request or SAML `AuthnRequest` that it sends. An unsolicited SAML
   response or ID Token is not an initiation. If the connection hints
   name no connection in its records, the application stops. If there
   are no connection hints and it holds no connection with the identity
   provider, the pairing has no connection ({{no-connection}}).
3. Determines its own tenant as {{paired-tenants}} describes.
   `client_tenant` only selects where the user signs in.
4. Checks `iss`. For an `oidc` connection, `iss` MUST equal the issuer
   of the connection. For a `saml2` connection, `iss` MUST be the issuer
   that the application already associates with that identity provider
   ({{discovery}}); an initiation cannot introduce one. When there is no
   connection, the application displays `iss` as unverified. If a check
   fails, the application stops.
5. Shows an authorized administrator `iss`, the connection or that there
   is none, its own tenant, and the proposed services. It MUST NOT
   send a Pairing Request as a result of an initiation until that
   administrator confirms. If the user is not authorized, the
   application displays an error, or it MAY hold the initiation for an
   authorized administrator and show who started it.
6. Sends a separate `create` request for each service the administrator
   approved ({{pairing-request}}). Without a connection it sends only
   one sign-in request ({{no-connection}}).

For a `saml2` connection, the application has verified `iss` only once
the identity provider's Pairing Token verifies with the key from the
application's record ({{pairing-keys}}).

# Verifying the Parties {#verifying}

Each party verifies the other's Pairing Messages from its own record of
the connection: the record selected by the Connection Reference
({{connection-reference}}), the key that record names or designates
({{pairing-keys}}), and the checks of {{messages}}. Without a
connection, the evidence is narrower and the identity provider's tenant
is chosen by its approving administrator ({{no-connection}}).

## Connection Reference {#connection-reference}

A `create` based on a connection carries a `connection` member. This
Connection Reference is a JSON object whose `type` member is one of:

`saml2`:
: A SAML 2.0 Web Browser SSO connection {{SAML2-CORE}}. The object also
  contains `idp_entity_id`, `sp_entity_id`, and `acs_url`, an
  `AssertionConsumerService` location {{SAML2-METADATA}} that the
  application uses for the connection.

`oidc`:
: An OpenID Connect connection {{OIDC-CORE}}. The object also contains
  `issuer` and `client_id`. When the ID Tokens that the application
  receives through the connection carry a `tenant` claim
  {{OIDC-ENTERPRISE}}, it also contains `tenant`, with that claim's
  value.

On receiving a `create` request with a `connection` member, the identity
provider MUST resolve it to exactly one active record of its own whose
identifiers equal those in `connection`, using simple string comparison
(Section 6.2.1 of {{RFC3986}}); for `acs_url`, the record lists that
location. It MUST reject a request whose `connection` resolves to no
record or to more than one. An enrollment request omits the member
({{no-connection}}). Each `collect` and Pairing Token MUST carry the
same `connection` as the original `create`, omitting it when absent
there. The identity provider checks this as in {{collection}} and
the application as in {{pairing-token}}. A `delete` identifies a
request independently of the connection ({{unpair}}).

The members of `connection` only select a record. The tenant that
holds the selected record ({{paired-tenants}}) is the one that the
approver administers at the identity provider ({{approval}}).

## Pairing Keys {#pairing-keys}

The table gives the keys for `create`, `collect` and the Pairing Token.
For `delete` in either direction, {{unpair}} specifies the keys.

| Connection | Identity provider (Pairing Token) | Application (create, collect) |
| --- | --- | --- |
| `saml2` | A SAML signing key ({{saml-token}}) | A key from the designated Client ID Metadata Document |
| `oidc` | A key from the `jwks_uri` of the connection's issuer | For sign-in, a key from the designated document. Otherwise a registered client key when present, or a key from the designated document |
| No connection | A key from the `jwks_uri` of the identity provider's issuer | A key from the Client ID Metadata Document at `iss` |

On an `oidc` connection, a sign-in request uses the designated
Client ID Metadata Document even if the existing client has a
registered key. The application uses the document URL as `iss` and
`app.client_id` and signs with the document's key. The `client_id`
in `connection` still identifies the existing client, for example
`pay-123`. For other services a registered key takes precedence
and the Party Identifier is then the registered client identifier.
The identity provider MUST derive the designation independently
before accepting the request. A sign-in request without a designated
document on an existing connection fails with `invalid_request`.
The choice of Party Identifier and key source applies to subsequent
messages about the request, including recovery ({{recovery}}).

For a connection established by a sign-in approval, the designated
Client ID Metadata Document is the approved `app.client_id` recorded
at activation ({{oidc-sign-in}}, {{saml-sign-in}}). A later metadata
refresh or discovery response cannot change this designation.

For other connections the designated document is the first of the
following that exists.

1. The document that the identity provider's record of the connection
   names: the connection's client identifier, when it is a Client ID
   Metadata Document URL, or the `ClientId` of a `PairingClient` element
   in the service provider metadata held in that record ({{discovery}}).
2. The document that the `client_id` member of the application's
   well-known document ({{discovery}}) names on the Delivery Origins of
   the connection, when they all name the same one. A well-known
   location represents the entire origin (Section 4.1 of {{RFC8615}}),
   so this designation is made by the origin's operator, not by a
   tenant that can publish content under a path on that origin.

The designated document's URL and its `jwks_uri` MUST have a Delivery
Origin of that connection. Sharing a Delivery Origin alone does not
designate a document.

A party MUST verify a Pairing Message only with a key it obtained as
this section describes, or, for a `delete`, as {{unpair}} describes. It
MUST NOT use any other key, key location, or certificate, whether
carried in the message, in a JWS header, or in discovery output other
than the designation above.

Even on `saml2` the identity provider's Party Identifier is its OAuth
issuer. Its Pairing Token carries that issuer in `iss` and the SAML
entity identifier in `connection`. The application verifies the token
with the key for that entity, retained as in {{recovery}} if needed.
A `delete` from the identity provider uses the issuer's keys ({{unpair}}).

### Pairing Tokens for SAML Connections {#saml-token}

For a request with `connection.type` equal to `saml2`, the identity
provider MUST sign the Pairing Token with a key it uses to sign SAML
assertions for that service provider. It MUST use one of the following
combinations of key and JWS `alg` value (Sections 3.3 and 3.4 of
{{RFC7518}}):

* An RSA key of at least 2048 bits with `RS256`.
* An EC key on the P-256 curve with `ES256`.

The application MUST support both combinations and MUST reject all
others for this token. If the identity provider has no suitable
signing key, the request fails the key check in
{{request-processing}} or {{recheck}}, as applicable.

The application selects keys from its record of the connection named
in the original request, including a retained record when permitted by
{{recovery}}. It MUST consider only keys trusted for assertion signing
on that connection. An eligible `KeyDescriptor` has `use="signing"`
or omits `use` (Section 2.4.1.1 of {{SAML2-METADATA}}). The application
MUST apply the same certificate validity policy, including any checks
of `notBefore` and `notAfter`, that it applies to SAML assertions on
that connection.

During rollover several signing keys can qualify. The application
MUST try each eligible key compatible with `alg` until one verifies the
signature or all have failed. It MAY use `kid` to order the attempts.
The presence, absence or value of `kid` MUST NOT change which keys
qualify. If no eligible key verifies the signature, verification fails.
{{pairing-token}} distinguishes failure from temporary unavailability
of verification keys.

## Signed Pairing Messages {#messages}

Pairing Messages are JWTs {{RFC7519}} signed as a JWS {{RFC7515}}. A
Pairing Request has `typ` `pairing-request+jwt` and a Pairing Token has
`typ` `pairing+jwt`, following Section 3.11 of {{RFC8725}}. Every
Pairing Message contains:

`iss`:
: The sender's Party Identifier.

`aud`:
: The recipient's Party Identifier.

`iat`, `exp`, `jti`:
: `exp` MUST be no more than five minutes after `iat`. The recipient
  MUST reject a `jti` it has already accepted from the same sender.

`connection`:
: The Connection Reference ({{connection-reference}}), omitted in
  `delete` and whenever the original request named no connection.

The recipient MUST verify `typ`, MUST reject `alg` values it does not
expect {{RFC8725}}, and MUST verify the signature with the Pairing Key
of {{pairing-keys}}, or, for a `delete`, with the key of {{unpair}}. It
MUST also verify that `iss` is the sender it expects (Section 3.8 of
{{RFC8725}}), that `aud` is its own Party Identifier (Section 3.9 of
{{RFC8725}}), and that `exp` has not passed. The expected sender of a
`create` request is determined as {{request-processing}} describes; for
any other Pairing Message, it is the peer recorded for the request
that the message concerns.

The application does not use OAuth client authentication, such as a JWT
(Section 2.2 of {{RFC7523}}), for its requests. Pairing Messages flow in
both directions, including `delete` from the identity provider to an
application that is not an authorization server, and a Pairing Token
from a SAML identity provider is signed with its SAML key
({{connection-key-use}}). One signed message format serves both
directions.

## Connection Key Use {#connection-key-use}

In this protocol the application MUST use the signing key from its
record of the SAML identity provider only to verify the Pairing Token
(`typ` `pairing+jwt`) for that connection. It MUST NOT use that record
to verify a Pairing Request, including a `delete` ({{unpair}}).
The token binds the OAuth issuer to the SAML entity only after all
the checks in {{pairing-token}} succeed.

Designation as a Pairing Key grants no authority outside this protocol.
A party MUST NOT accept a key for any other JOSE object solely because
it is a Pairing Key. Each service uses the keys its specification names.

## Establishing Sign-In Without a Connection {#no-connection}

Without a connection the application MUST request only OpenID Connect
or SAML sign-in ({{capabilities}}). The identity provider MUST reject
any other service in this mode. After enrollment, the application
MUST use the resulting active connection for subsequent services.
Each later service requires a separate request and approval.
It does not repeat the tenant choice, browser return or confirmation.

When the parties share no connection, Pairing Messages omit
`connection`, and neither party has a record to verify the other
against. Such a pairing establishes that the application controls the
key in the Client ID Metadata Document at its Party Identifier, that the
identity provider controls its issuer, and that an administrator at each
party chose that party's side of the pairing. It does not establish that
the identity provider tenant represents the enterprise behind the
application tenant; that rests on what the administrators knew when they
chose.

Each party MUST record on both the sign-in approval and the resulting
connection that its approving administrator chose its own tenant
during enrollment.

The administrator effort is at least one identifier entered at the
application, naming the identity provider, and one sign-in and approval
at the identity provider. A pairing started at the identity provider
({{initiation}}) moves the identifier to the identity provider and adds
a confirmation at the application.

In this mode no record selects the identity provider's tenant, so the
decision returns through the administrator's user agent:

* The identity provider never lists the request. The application sends
  its administrator's user agent to the request's `approval_uri`
  ({{approval}}). The identity provider MUST bind the request to a
  tenant that the user who presents it there administers. That tenant is
  the identity provider's side of the pairing ({{paired-tenants}}); an
  approver who administers several tenants chooses one. When the request
  carries `idp_tenant`, the identity provider MUST bind it only to that
  tenant, and its Pairing Token carries `idp.tenant`.
* Before completing the binding, the identity provider checks the
  selected tenant for conflicts ({{request-processing}}). On conflict
  the request becomes Failed. The identity provider displays an error
  and issues no code. Collection returns `invalid_grant`.
* At binding the identity provider MUST record the authenticated user
  and tenant. If the session expires, it MUST allow the same user
  to resume the bound Pending request at its `approval_uri` after
  reauthentication and a fresh check of authority for that tenant.
  Resuming cannot change the tenant, extend the deadline or repeat a
  decision. For a different user, lost authority or a request that
  has left Pending, it MUST display an error without redirecting or
  issuing a code.
* The identity provider MUST display the application's Party
  Identifier and state that no existing connection backs the request.
* After the decision, the identity provider redirects the user agent to
  the request's `redirect_uri` with `state`, `iss` (modelled on the
  `iss` parameter of Section 2 of {{RFC9207}}), and either `code`, a
  single-use value valid for no more than five minutes, or
  `error=access_denied`.
* The application MUST verify that `state` belongs to its
  administrator's session and that `iss` is the Party Identifier it sent
  the request to, and then sends `collect` with the member `code`. The
  identity provider activates the request only once the code it issued
  for that request has been presented in a verified `collect`. It
  records a correct code once, even on an early poll ({{states}}).
  If the key was unavailable, the code was not recorded. After
  `slow_down` or a lost response the application sends the code again
  if it cannot tell whether it was recorded. Once recorded, later
  collections need no code and the identity provider ignores any
  repetition. A wrong or expired code on the first eligible attempt
  fails the request ({{states}}). PKCE
  {{RFC7636}} is not used: a party that intercepts the code cannot
  redeem it, because only a `collect` signed with the application's
  Pairing Key and naming `request_jti` can.
* The application MUST NOT activate sign-in until its administrator,
  in the session that `state` belongs to, has been shown `idp.issuer`
  and `idp.tenant` from the Pairing Token and has confirmed them. When
  the request carried `idp_tenant`, the application first verifies that
  `idp.tenant` equals it. If it does not, or if the administrator
  declines or does not confirm within a time that the application sets,
  the application removes the request ({{unpair}}).
* Because any party with a Client ID Metadata Document can send a
  request, the identity provider SHOULD limit the rate of requests and
  the number of pending requests for each application and each tenant.
* The application publishes the discovery document of {{discovery}} at
  the origin of its Party Identifier, and its `redirect_uri` MUST have
  that origin.
* An identity provider that starts a pairing by initiation learns the
  application's Party Identifier from its administrator.

# Services and Capabilities {#capabilities}

Each row defines one service, its complete set of capability types
by enabling party and its connection dependency after activation.
A dash means that the party enables no capability. The last column
identifies the connection whose removal ends the approval ({{unpair}}).

| Service | Identity provider | Application | Dependency |
| --- | --- | --- | --- |
| `oidc_sign_in` | `oidc_client` | `oidc_issuer` | New OIDC connection |
| `saml_sign_in` | `saml_sp` | `saml_idp` | New SAML connection |
| `id_jag` | `id_jag_audience` | `id_jag_issuer` | Request's SSO connection |
| `wag` | - | `wag_issuer` | None |
{: title="Services, Required Capabilities and Dependencies"}

A proposal carries the types from both capability columns in a single
`capabilities` array. Each object has a `type` member and the shape of
an authorization details object (Section 2 of {{RFC9396}}). The service
defines the remaining members and which party supplies them.

Each capability type MUST belong to exactly one registered service
({{capability-registry}}). A service definition MUST list its required
types and the enabling party for each, the inputs that select an
approval at each party, any connection it establishes and its
dependency after activation. The service identifiers in the first
column are used in discovery and initiation ({{discovery}},
{{initiation}}).

## OpenID Connect Sign-In {#oidc-sign-in}

`oidc_client`:
: Enabled by the identity provider, which records `app.client_id` as an
  OpenID Connect client, with the redirect URIs of its Client ID
  Metadata Document. When the request names a connection, the identity
  provider enables it only if each redirect URI has a Delivery Origin
  ({{recheck}}). The same checks apply to each refresh of the
  document ({{approval-scope}}).

`oidc_issuer`:
: Enabled by the application, which records trust in ID Tokens from
  `idp.issuer` for sign-in. It applies the paired tenants as
  {{paired-tenants}} describes.

Both parties select the approval by issuer, issuing tenant when
present and client identifier (the ID Token audience). At activation
they MUST record these values and the redirect URIs as a new `oidc`
connection. The identity provider records the redirect URI origins
as Delivery Origins. For enrollment it MUST verify that the redirect
URIs have the origin of `app.client_id`. In either mode it MUST
verify that `app.client_id` is a Client ID Metadata Document URL and
that it and its `jwks_uri` have origins among the proposed redirect
URIs ({{pairing-keys}}).

### Moving a SAML Connection to OpenID Connect {#replace}

An OpenID Connect sign-in approval obtained using a `saml2` connection
establishes an OpenID Connect connection between the same parties,
with client `app.client_id` and issuer `idp.issuer`. The identity
provider MUST NOT disable the SAML connection as a consequence. Identity
continuity and downgrade follow Sections 8 and 13.10 of
{{SAML-MIGRATION}}; the `sub_id` format they rely on is defined in
Section 3.2 of {{I-D.ietf-oauth-identity-assertion-authz-grant}} and
{{RFC9493}}.

Switching sign-in to OpenID Connect, and rolling back, is the
application's own decision (Section 10 of {{SAML-MIGRATION}}).
Routing users back to SAML leaves the OIDC approval intact. Disabling
OIDC suspends it locally ({{suspension}}). Before removing SAML the
administrators should confirm that the application can use OIDC.
Active at the identity provider alone does not establish that the
application received the Pairing Token.

Removing SAML leaves the new OIDC sign-in approval in place.
Acme's ID-JAG approval still uses its SAML subject mapping and ends
when SAML is removed. Active workload issuer trust continues because
it uses neither subject mapping ({{capabilities}}).

To use OIDC for ID-JAG, Payroll needs a separate approval on OIDC.
With the same issuer, issuing tenant, audience and recipient tenant,
the two approvals cannot overlap ({{changing-terms}}). The issuance
time check in {{assertion-grants}} excludes grants issued under the
old approval.

If Payroll loses the first OIDC Pairing Token and the identity
provider then removes SAML, Payroll can collect again within the
24-hour window using the original SAML reference ({{recovery}}).
Payroll verifies the newly signed token and activates OIDC without
restoring SAML.

TODO: carry the continuity and downgrade rules of Sections 8 and
13.10 of {{SAML-MIGRATION}} into this document. Specify how to verify
that two subject mappings identify the same user before switching
ID-JAG to OIDC. An issuance time alone cannot establish identity.

## SAML Sign-In {#saml-sign-in}

`saml_sp`:
: The identity provider records the service provider described by
  the application's `saml_metadata_uri`.

`saml_idp`:
: The application records the identity provider described by the
  `saml_metadata_uri` that the identity provider adds to this object.

The application MUST supply `saml_metadata_uri` in `saml_sp`. The
identity provider MUST supply it in `saml_idp`. Before fetching
either document, including on refresh, the receiving party MUST
apply {{retrieval}}.

* For `saml_sp` with an existing connection, the metadata URL and
  each `AssertionConsumerService` location MUST have a Delivery Origin
  of that connection. For enrollment they MUST be HTTPS URLs with
  the origin of `app.client_id`.
* For `saml_idp` the application MUST verify the Pairing Token before
  using the metadata URL. The URL MUST have the origin of the verified
  `idp.issuer`.

For enrollment and for setup over an existing connection, each party
MUST verify that the peer is authorized to use the exact `entityID`
and signing keys in its metadata for the intended tenant. The
application checks the binding to `idp.issuer` and the identity
provider checks the binding to `app.client_id`. Either of the following
can establish that binding.

* An HTTPS `entityID` shares the verified Party Identifier's origin,
  the metadata comes from that origin, and the verifier knows that
  the peer controls that namespace exclusively. Origin equality
  alone is insufficient when tenants share an origin.
* A record the verifier trusts independently of this request binds
  the Party Identifier, tenant, `entityID` and keys. Examples include
  an administrator-provisioned mapping and a federation record
  authenticated under a preconfigured trust anchor. This path admits
  URNs and identifiers on other hosts.

A signature checked only with a key supplied by the peer does not
establish authority over an identifier. If neither check succeeds,
the receiving party MUST reject the proposed configuration. The
following checks also apply.

* Within the identity provider tenant that will hold the connection,
  the identity provider MUST reject a service provider `entityID`
  already held by another connection. For enrollment this check
  takes place when the tenant is selected. A different tenant can
  use the same service provider identifier subject to the unique
  connection lookup in {{connection-reference}}.
* Across all application tenants, the application MUST reject an
  identity provider `entityID` already recorded for the same service
  provider `entityID` and any of the same assertion consumer service
  URLs. This includes manual connections. A different signing key
  does not distinguish otherwise identical inputs.
* The identity provider MUST verify that `app.client_id` is a Client
  ID Metadata Document URL and that both it and its `jwks_uri` have
  origins among the proposed assertion consumer service locations.
  A `PairingClient` in the metadata MUST name that same document.

Each party checks as soon as the inputs are known, again at activation
and on refresh. The conflict rules in {{paired-tenants}} determine
which other records count. A refresh cannot change the approved entity
or introduce a conflict. For enrollment the identity provider repeats
tenant-specific checks when binding the request.

At activation both parties MUST record a new `saml2` connection for the
paired tenants with the two entity identifiers, the allowed assertion
consumer service locations and the identity provider's signing keys
from its metadata. The identity provider records the origins of those
locations as Delivery Origins and designates the approved
`app.client_id` for later requests ({{pairing-keys}}).

Both parties select the approval by the identity provider entity
identifier, service provider entity identifier and assertion consumer
service URL. The application checks the assertion issuer and audience
and uses the actual receiving URL, which MUST agree with the validated
recipient and the approved location. If those inputs cannot identify
one approval, {{paired-tenants}} applies.

## Identity Assertion JWT Authorization Grants {#assertion-grants}

`id_jag_audience`:
: The application supplies the REQUIRED `authorization_server` member
  in this object only. Its value is the issuer identifier of the
  resource authorization server. The identity provider records the
  audience, recipient tenant and SSO mapping. It issues ID-JAGs with
  `aud` set to this identifier, `tenant` set to `idp.tenant` and
  `aud_tenant` set to `app.tenant`, each tenant claim only when its
  member is present (Section 6.4 of
  {{I-D.ietf-oauth-identity-assertion-authz-grant}}).

`id_jag_issuer`:
: The application records trust in ID-JAGs from `idp.issuer` and
  `idp.tenant` at the server named by `id_jag_audience`. This object
  carries only `type`.

Both parties select the approval by issuer, issuing tenant when
present, audience and recipient tenant when present. The identity
provider MUST NOT enable a second subject mapping for the same inputs,
even if it never received a `delete` for the first.

The approved mapping is the subject identifier that the dependency
connection supplies for that user at this application. The application
MUST resolve the subject in the approved recipient tenant using that
mapping. The following requirements apply in addition to Section 3
of {{I-D.ietf-oauth-identity-assertion-authz-grant}}.

* For `saml2` the identity provider MUST include `sub_id` using the
  SAML NameID Subject Identifier Format of Sections 3.2.1 and 3.2.2
  of {{I-D.ietf-oauth-identity-assertion-authz-grant}}. It MUST use
  the stable NameID and applicable qualifiers for that connection.
  The `issuer` member of `sub_id` MUST equal the approved connection's
  `idp_entity_id`. When present, `sp_name_qualifier` MUST equal that
  connection's `sp_entity_id`. This service does not support a NameID
  scoped to an affiliation of service providers. The identity provider
  MUST reject setup if the connection supplies only transient NameIDs
  or its mapping cannot meet these requirements ({{request-processing}}).

  The application MUST compare `issuer` and, when present,
  `sp_name_qualifier` with the identifiers above using simple string
  comparison (Section 6.2.1 of {{RFC3986}}). It MUST apply the checks
  for a required SAML identifier in Section 3.2.2 of
  {{I-D.ietf-oauth-identity-assertion-authz-grant}}. It MUST
  resolve the subject only among accounts linked to that connection
  in the approved recipient tenant. A missing or invalid `sub_id`, a
  mismatch or failure to resolve a unique account MUST result in
  `invalid_grant`. The application MUST NOT fall back to `sub`.
* For `oidc` the identity provider MUST supply the `sub` it uses for
  the application's sign-in client on that connection. The application
  resolves it under the approved issuer and tenant.

The application MUST record the `iat` of the verified Pairing Token
it used for activation (Section 4.1.6 of {{RFC7519}}). It MUST reject
an ID-JAG unless the grant's `iat` is strictly greater than that
value. Both times come from the identity provider. A repeated
collection MUST NOT reset the boundary.

For the same matching inputs, the identity provider MUST ensure that
every Pairing Token for the new mapping has an `iat` at least as high
as that of any still valid grant issued under the old mapping. If it
cannot guarantee this ordering, it MUST wait until the old grants
expire before activating the new request ({{recheck}}).

## Workload Authorization Grants {#workload-grants}

`wag_issuer`:
: Enabled by the application, which records `idp.issuer` and its tenant
  claim as a Workload Identity Provider at the server named by
  `authorization_server`. It registers `idp.issuer` with its object's
  `tenant_claim` and `idp.tenant` as the registration's distinguishing
  claim and value (Section 6.3 of
  {{I-D.carleton-workload-authz-grant}}), for `app.tenant`. Because the
  identity provider now knows the application's tenant identifier, it
  MAY carry it as `aud_tenant`, as that section permits.

Both parties compare registrations by `idp.issuer`, the distinguishing
claim name and value when configured, the resource authorization
server and `aud_tenant` when present. The application uses the server
processing the grant and verifies the grant's audience for that
server. If the grant omits `aud_tenant`, the other inputs MUST select
a single recipient tenant. The identity provider applies the same
conflict check at `create` and at activation ({{paired-tenants}}).

Active issuer trust has no SSO dependency. Both parties MUST keep
the approval visible to the relevant tenant's administrators and
allow withdrawal after the connection used for setup is gone. The
identity provider enables no capability, so it MUST retry a `delete`
until acknowledged ({{unpair}}).

Enabling `wag_issuer` is not a client registration (Section 6 of
{{I-D.carleton-workload-authz-grant}}). It records issuer trust only;
the keys and permissions (Sections 6.1 and 6.2 of that document) remain
the authorization server's decision.

The `wag_issuer` object carries the following service terms.

`authorization_server`:
: REQUIRED. The issuer identifier of the application's resource
  authorization server, supplied by the application.

`tenant_claim`:
: Added by the identity provider. The name of the claim that carries
  `idp.tenant`, when it is not `tenant` (Section 6.3 of
  {{I-D.carleton-workload-authz-grant}}). Default `tenant`.

# Discovery {#discovery}

Each `tenant_pairing_endpoint` MUST be an HTTPS URL on the origin
of the metadata document that advertises it. Before sending a
Pairing Request the sender MUST check this binding and apply
{{retrieval}}, including on every retry of a `delete`. It MUST NOT
send a request to an endpoint that fails these checks.

Either party can advertise the complete services it supports using
`tenant_pairing_services_supported`. Each value is a registered service
identifier ({{capability-registry}}). For each service the list leaves
open which values of `connection.type` the party supports and whether
it accepts requests without a connection ({{request-processing}}).
Support includes processing the entire request even when only the
peer enables a capability. For example, an identity provider that
supports workload issuer trust includes `wag` when it publishes this
list.

The identity provider publishes the following members in its
authorization server metadata {{RFC8414}}:

`tenant_pairing_endpoint`:
: REQUIRED. URL at which the identity provider accepts Pairing Requests.

`tenant_pairing_services_supported`:
: OPTIONAL. JSON array of supported service identifiers.

The application publishes a JSON document at the well-known URI
`/.well-known/tenant-pairing` {{RFC8615}} on each of its Delivery
Origins, with the following members:

`tenant_pairing_endpoint`:
: REQUIRED. URL at which the application accepts `delete` requests
  ({{unpair}}).

`client_id`:
: OPTIONAL. The URL of the Client ID Metadata Document whose keys the
  application uses for pairings based on connections with this Delivery
  Origin ({{pairing-keys}}).

`tenant_pairing_initiation_endpoint`:
: OPTIONAL. URL at which the application accepts initiations
  ({{initiation}}).

`tenant_pairing_services_supported`:
: OPTIONAL. JSON array of supported service identifiers.

A SAML service provider MAY also publish its initiation endpoint and
its Client ID Metadata Document in `<md:Extensions>` elements of its
SAML metadata {{SAML2-METADATA}}, as Section 11 of {{SAML-MIGRATION}}
does for the start of a migration. Because SAML metadata describes one
entity, a service provider serving several tenants on one origin can
then give each tenant its own values:

~~~ xml
<tp:PairingInitiation
    xmlns:tp="urn:ietf:params:xml:ns:tenant-pairing"
    Location="https://app.example/t/acme/pair"/>
<tp:PairingClient
    xmlns:tp="urn:ietf:params:xml:ns:tenant-pairing"
    ClientId="https://app.example/t/acme/client.json"/>
~~~

The application locates the identity provider of an `oidc` connection
from the connection's issuer metadata {{OIDC-DISCOVERY}}. For a `saml2`
connection, the application can read the `issuer` attribute of
`<mig:OpenIDProvider>` in the identity provider's SAML metadata
(Section 3.2 of {{SAML-MIGRATION}}) when the identity provider also
operates an OpenID Provider. The application's administrator can also
supply the issuer. Either source gives the application a hint
for locating the issuer's metadata. Neither establishes the issuer's
binding to the SAML entity ({{connection-key-use}}).

The identity provider locates the application's endpoints at the
well-known URI on a Delivery Origin from its own record of the
connection, or, for a pairing without a connection, on the origin of the
application's Party Identifier ({{no-connection}}). It records that
origin with the request when it receives `create`, and locates the
application's `tenant_pairing_endpoint` there for every `delete` it
sends, also after it has removed its record of the connection. For a
`saml2` connection whose record holds service provider metadata with a
`PairingInitiation` element, it uses that element's `Location` as the
initiation endpoint instead. When there is a connection, the identity
provider MUST NOT send a user agent to an initiation endpoint that does
not have a Delivery Origin.

Discovery locates endpoints and does not establish trust, with one
exception: when the identity provider's record designates no Client ID
Metadata Document, the `client_id` member of the application's
well-known document does ({{pairing-keys}}).

# Security Considerations

TODO. This section records the rules the protocol depends on.

## Evidence Comes from the Verifier's Record

Every key a party relies on is named by its own record of the
connection, or published in a document that this record or the operator
of a Delivery Origin designates, and is never taken from the message,
other discovery output, or a JWS header ({{pairing-keys}}). Pairings
without a connection are the exception ({{no-connection}}), and so is a
`delete`, which can only disable ({{unpair}}).

## Verification Is Not Approval

Verifying the counterparty enables nothing. A capability is enabled
only by an approval from an administrator on the enabling side
({{approval-scope}}), given when the request is decided or through a
policy recorded beforehand ({{approval}}).

## Approval Without a Browser Return {#approval-without-browser}

For a pairing with a connection, the identity provider's tenant comes
from its own record ({{connection-reference}}), so an `approval_uri`
that leaks lets only administrators of that tenant act on the request,
and the application learns their decision by signed collection. The
protocol gives up evidence that the administrator who started the
request at the application and the one who approved it at the identity
provider used the same browser. Without a connection, the user who opens
the `approval_uri` selects the identity provider's tenant. The browser
return of {{no-connection}} stops an administrator of another tenant who
approves a leaked `approval_uri` first from completing the pairing on
their own, because the code reaches only their browser and the
application accepts it only with its own administrator's `state`.
Against one who can also make the application administrator's browser
load that callback, what remains is the application's administrator, who
confirms the identity provider tenant before the application activates
the pairing ({{no-connection}}). The same confirmation, or the identity
provider's binding to `idp_tenant`, keeps a request from being bound to
another tenant because the administrator's browser was signed in to it
at the identity provider, for example through login cross-site request
forgery.

On a SAML connection, the application can receive an `approval_uri`
before it verifies the issuer's binding to the SAML entity. An
incorrect issuer hint could direct an administrator to an unrelated
site. Verifying the eventual Pairing Token cannot protect an earlier
browser visit. The administrator can instead open the identity
provider's console independently and approve only a request listed
there ({{approval}}).

## Connection Key Confinement

A SAML certificate authenticates the Pairing Token for an existing
SAML connection ({{connection-key-use}}). The application verifies
ID-JAGs with the approved issuer's keys. Using the SAML certificate
for the Pairing Token conflicts with the restrictions in the two
migration specifications (issues 4 and 10 in {{open-issues}}).

## Tenant Confusion

A party states only its own tenant and takes it from its own records
({{paired-tenants}}). A multi-tenant party that let one tenant's
administrator state another tenant's identifier would let that
administrator receive approvals meant for the other tenant.

## Forged Initiations

Anyone can construct an initiation ({{initiation}}), so a forged one can
at most bring an administrator to the application's confirmation screen.
The application's checks of `iss` keep a forged initiation from sending
its Pairing Request, and its administrator's user agent, to an issuer it
does not associate with the connection, and an initiation cannot
introduce an issuer for a `saml2` connection. When there is no
connection, only the administrator's confirmation stands between the
administrator and an attacker's approval page, which can imitate the
identity provider's sign-in page. An issuer that the application's own
administrator associated with a SAML identity provider is verified only
when the Pairing Token arrives, after the administrator's user agent has
visited it.

## Delivery Origin Granularity

An origin is a coarse boundary. Path-based multi-tenant service
providers share one origin across tenants (Section 13.1 of
{{SAML-MIGRATION}}). The application's Pairing Key therefore comes only
from a Client ID Metadata Document that the identity provider's record
or the origin's operator designates ({{pairing-keys}}), never from any
document that merely has the origin. A service provider that lets
tenants write to its well-known locations defeats this (Section 4.1 of
{{RFC8615}}).

A Connection Reference resolves to exactly one record
({{connection-reference}}), so when the members of `connection` cannot
tell two connections apart, the request fails rather than binding to
either.

## Freshness

Approval can take days. Both parties re-check the connection
before a service approval takes effect ({{recheck}}).

## Pairings Without a Connection


See {{no-connection}}.

## Outbound Requests {#retrieval}

A signature authenticates the sender of a URL. It does not establish
that the destination is safe. Each party MUST apply the following
checks before every outbound HTTP request it makes under this
protocol, including initial discovery, refreshes, key retrieval,
Pairing Request POSTs and retries. They apply even before a signature
can be checked, including to an enrollment `jwks_uri`.

1. Require HTTPS and verify the server identity. Apply any origin
   restriction before connecting. This includes {{discovery}} for
   pairing endpoints, {{pairing-keys}} for designated client documents
   and key sets, and {{saml-sign-in}} for SAML metadata.
2. Validate the actual destination address against local network
   policy for each connection. Block access to loopback, link-local,
   private and other nonpublic destinations through peer-supplied
   URLs. Use only an address that passed the check, including when
   DNS results change.
3. Do not follow redirects for Pairing Request POSTs. For permitted
   retrieval redirects, check each new URL before following it and
   reject any change of origin. Discard responses that fail a check.

These rules cover OAuth and OpenID Provider metadata, the
application's well-known document, Client ID Metadata Documents,
SAML metadata and all key sets, including URLs learned indirectly.
The protections in Section 10.7 of
{{I-D.ietf-oauth-client-id-metadata-document}} also apply to these
retrievals.

# Privacy Considerations

TODO.

# IANA Considerations

TODO. Registrations expected:

* OAuth Authorization Server Metadata: `tenant_pairing_endpoint` and
  `tenant_pairing_services_supported`.
* Well-Known URIs: `tenant-pairing`, whose document has the members
  `tenant_pairing_endpoint`, `client_id`,
  `tenant_pairing_initiation_endpoint`, and
  `tenant_pairing_services_supported`.
* XML namespace {{RFC3688}}: `urn:ietf:params:xml:ns:tenant-pairing`,
  for the `PairingInitiation` and `PairingClient` elements.
* Media Types {{RFC6838}}: `application/pairing-request+jwt` and
  `application/pairing+jwt`.
* JSON Web Token Claims: `connection`, `op`, `capabilities`,
  `request_jti`, `idp_tenant`, `idp`, `app`.
* New registries: Tenant Pairing Connection Types and Tenant Pairing
  Capabilities ({{capability-registry}}).

## Tenant Pairing Capabilities {#capability-registry}

Each entry records a unique capability type, a service identifier,
the party that enables the capability, the connection type established
by the service (a dash for none) and a reference to its definition.
All entries for a service MUST agree on the connection type and
reference. Service identifiers are case-sensitive ASCII strings of
letters, digits and underscores. A service that establishes a
connection is a sign-in service. Its definition MUST specify the
checks and record needed for enrollment before it can support that
mode ({{no-connection}}).

| Type | Service | Enabled by | Creates | Reference |
| --- | --- | --- | --- | --- |
| `oidc_client` | `oidc_sign_in` | Provider | `oidc` | {{oidc-sign-in}} |
| `oidc_issuer` | `oidc_sign_in` | Application | `oidc` | {{oidc-sign-in}} |
| `saml_sp` | `saml_sign_in` | Provider | `saml2` | {{saml-sign-in}} |
| `saml_idp` | `saml_sign_in` | Application | `saml2` | {{saml-sign-in}} |
| `id_jag_audience` | `id_jag` | Provider | - | {{assertion-grants}} |
| `id_jag_issuer` | `id_jag` | Application | - | {{assertion-grants}} |
| `wag_issuer` | `wag` | Application | - | {{workload-grants}} |
{: title="Initial Tenant Pairing Capabilities"}

--- back

# Open Issues {#open-issues}

1. The `workgroup` and `category` are placeholders.
2. Discovering the identity provider from a domain for
   {{no-connection}}, for example through the DNS policy of {{DAI}},
   which defers client-side discovery.
3. Provisioning, Shared Signals, and logout capabilities.
4. The Protocol Confusion and Transport Security section of
   {{SAML-SP-PROFILE}} requires OAuth or OpenID Connect key discovery
   for JOSE objects. A SAML-signed Pairing Token ({{connection-key-use}})
   would require an exception.
5. Whether every identity provider must have an OAuth issuer.
6. {{discovery}} reuses `<mig:OpenIDProvider>` for an OpenID Provider.
   How should a SAML identity provider advertise an OAuth issuer that
   does not provide OpenID Connect?
7. The `PairingInitiation` element and the `MigrationInitiation` element
   of Section 11 of {{SAML-MIGRATION}} do the same thing for two flows;
   one element could serve both. The namespace is a placeholder.
8. WAG where the Workload Identity Provider's operator is the client,
   not the identity provider, in the connection: pairing roles
   would then differ from connection roles.
9. Whether `tenant_claim` is needed, or every issuer shared by several
   tenants should use the `tenant` claim, as Section 6.3 of
   {{I-D.carleton-workload-authz-grant}} recommends.
10. The `saml2` row of {{pairing-keys}} depends on verifying the
    Pairing Token with the SAML certificate. Section 13.6 of
    {{SAML-MIGRATION}} permits only the migration response. Without
    an exception or equivalent proof, the application cannot bind
    the OAuth issuer to the SAML entity. A proposed shared rule would
    permit only `saml-migration-response+jwt` in the migration exchange
    and `pairing+jwt` in this exchange, each subject to its own
    validation rules. This would also require coordination on issue 4.
11. {{OIDC-ENTERPRISE}} defines `tenant`, `domain_hint`, and
    `client_id` for login initiation, but not `client_tenant`. Align
    when a revision adds it.
12. How can the application verify the issuer and the `approval_uri`
    before sending an administrator's browser there? Neither issuer
    hint in {{discovery}} provides that assurance. Signing the response
    to `create` with the SAML key would require another exception to
    {{connection-key-use}}.
13. Service providers that share one entity identifier and one
    `AssertionConsumerService` location across tenants cannot be told
    apart by `connection`, so their connections cannot back a pairing at
    an identity provider that holds several of them
    ({{connection-reference}}).
14. How an identity provider tells its administrators that a request is
    waiting in its console ({{approval}}).
15. Reconciling a lost `delete`. Once the recovery window closes,
    `invalid_grant` cannot distinguish a removed request from an
    active approval ({{recovery}}). How should a party detect a
    removal that remains unacknowledged ({{unpair}})?
16. Whether to allow workload issuer trust without an SSO connection
    when the Workload Identity Provider does not provide sign-in.
    What evidence would bind the two tenants, and what would end the
    approval in the absence of a connection ({{no-connection}},
    {{workload-grants}})?
17. Whether an ID-JAG carrying both `sub` and a SAML NameID in `sub_id`
    could support a change of subject mapping without interrupting
    service ({{replace}}, {{assertion-grants}}). How would the parties
    verify that both identify the same user and handle grants issued
    before the change?

# Acknowledgments
{:numbered="false"}

This document builds on {{SAML-MIGRATION}} by Aaron Parecki.
