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
  RFC4648:
  RFC6234:
  RFC6749:
  RFC8259:
  RFC8414:
  RFC8615:
  RFC9110:
  RFC9111:
  I-D.carleton-workload-authz-grant:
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
  SAML-MIGRATION:
    title: "SAML Connection Migration to OpenID Connect"
    target: "https://drafts.aaronpk.com/draft-openid-ipsie-saml-connection-migration/draft-openid-ipsie-saml-connection-migration.html"
    author:
      - ins: A. Parecki
    date: false

informative:
  RFC3688:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
    date: 2020-10-07

--- abstract

Tenant Pairing lets an application tenant establish trust for one
purpose at a time. Two administrators can set up sign-in for the first
time, use an existing SAML connection to add OpenID Connect, or
authorize a workload issuer operated by a third party. The parties
exchange two short-lived HTTPS links. Each party reads the other's
configuration and decides what to enable in its own tenant. An
existing relationship can authenticate the source of a new
configuration without becoming a permanent dependency of the service.

--- middle

# Introduction

Acme buys Payroll. Its administrators first set up SAML sign-in.
A year later they add OpenID Connect using the SAML relationship.
Acme also wants its build service to obtain access to the Payroll
API. Its workload issuer is operated by a different company from
its workforce identity provider.

Payroll needs to answer three questions for each change:

* Which local tenant and service will this affect?
* Who is authorized to supply the configuration for that tenant?
* Which issuer, keys and tenant will the application trust when it
  receives an assertion?

The answers can name three different organizations. For instance,
Acme can authorize its workforce identity provider to introduce a
workload issuer to Payroll. Payroll verifies workload grants with
the workload issuer's keys. A workforce sign-in key has no role in
verifying those grants.

This document defines one exchange with two ways to establish the
authority of a publisher. In **direct establishment** an administrator
checks the other party and its tenant independently. In **establishment
using an anchor** a local record already identifies the other party
and the scope of its authority. Both require local authorization.

| Acme's task | Evidence at Payroll | Configuration Payroll keeps |
| --- | --- | --- |
| First sign-in | Administrator verifies Acme's identity provider and tenant | SAML connection |
| Move to OpenID Connect | Existing SAML relationship identifies Acme's operator and tenant | OpenID Connect connection |
| Add workload issuer | Administrator or authorized introducer identifies Acme's workload tenant | Workload issuer registration |

The two parties can use different evidence. An application can also
register a workload issuer directly, without first setting up sign-in.

## Relationship to Other Work

FastFed {{FASTFED}} automates federation setup and updates across
authentication and provisioning profiles. Here a request describes
one service. Omission of another service has no effect on it.

Section 12 of {{SAML-MIGRATION}} allows an alternative configuration
mechanism that establishes continuity of the operator. {{migration}}
states when this exchange supplies that evidence. Migration still
requires user account continuity and a cutover decision.

Section 6 of {{I-D.carleton-workload-authz-grant}} leaves registration
of a Workload Identity Provider to configuration. {{wag}} supplies that
configuration. {{id-jag}} associates a resource authorization server
with its sign-in relationship as needed by Sections 3.2.2 and 5.2 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}.

# Conventions and Terms

{::boilerplate bcp14-tagged}

Application:
: The party requesting a service for one local tenant. For an API
  this includes the resource authorization server.

Publisher:
: The party answering the request for one of its tenants. It can
  supply its own issuer or, for workload trust, introduce another
  issuer. Each party operates the HTTPS origin from which it serves
  its own document.

Issuer:
: The entity whose assertions the application will verify. A tenant
  identifier has meaning only within the authority that assigned it.

Anchor:
: A trusted local record identifying the peer, both tenants and
  what that peer can attest. It can be part of an existing federation
  connection or an administrative delegation.

Pairing:
: The relationship the parties record locally between their tenants.
  Each service has its own terms and lifecycle. The parties exchange
  no pairing identifier and maintain no shared status record.

# Exchange {#exchange}

The application publishes a request. The publisher reads it and
publishes an answer after local approval. The application reads the
answer and decides whether to install the service. Either party can
start the discussion, but the application always writes the request.

~~~
Application                                            Publisher
    |                                                      |
    |  1. Request link via administrator or trusted channel |
    |----------------------------------------------------->|
    |<--------------------------------------- GET request  |
    |---------------------------------------- 200 JSON --->|
    |                                   Check and approve  |
    |  2. Answer link via administrator or trusted channel  |
    |<-----------------------------------------------------|
    |  GET answer ---------------------------------------->|
    |<------------------------------------------ 200 JSON  |
    |  Check and approve                                   |
~~~

For example, the Payroll administrator copies the request link into
Acme's identity administration console. A different administrator can
return the answer link to the Payroll administrator. An existing
authenticated management channel can carry either link. The two
servers fetch the documents. An administrator need never visit a URL
supplied by the peer.

The links locate configuration. Possession of either link confers no
authority to install, alter or remove a service. Reading a document
has no effect on either party's configuration.

## Publish a Request {#request}

An authorized application administrator selects the local tenant,
the expected publisher origin, one service and, if applicable, an
anchor. The application takes the tenant and service parameters from
its own configuration. It MUST check that the administrator can
request that service for that tenant. It records those choices and
the exact document and link it publishes ({{links}}).

A request is a JSON object with the following members:

`tenant`:
: The application's local tenant identifier.

`publisher`:
: The HTTPS origin from which the application will accept an answer.

`publisher_tenant`:
: The expected tenant at that publisher. REQUIRED when known, including
  when the application's anchor supplies it. Otherwise omitted.

`service`:
: An object containing `type` and the request members for exactly one
  service ({{services}}).

`expires_at`:
: The last instant before which the exchange can be completed, in
  integer seconds since 1970-01-01T00:00:00Z, ignoring leap seconds.

The application MUST retain the original choices until it accepts an
answer, cancels the request or the link expires. If it omits
`publisher_tenant`, the application delegates no choice of tenant
to the holder of the link. An administrator has to confirm the
publisher tenant independently at import ({{accept}}).

## Answer a Request {#answer}

The publisher selects the local tenant from its own authenticated
context. It verifies the request origin before fetching the document,
then checks the application tenant ({{authority}}). It checks that
`publisher` names its own origin and, if supplied, that
`publisher_tenant` equals its selected tenant. It MUST reject any
mismatch. A value in the request never selects the tenant in which
the publisher acts.

The publisher checks the service requirements and obtains local
approval ({{approval}}). It records its part of the service, if any,
and makes the following JSON answer available. It MUST NOT publish
an answer until it commits that configuration. This need not switch
live traffic or start issuance ({{interrupted}}).

`request_hash`:
: The digest of the request link and request document ({{binding}}).

`tenant`:
: The publisher's local tenant identifier.

`service`:
: An object containing the same `type` as the request and the answer
  members for that service. An answer cannot change a request term.

`expires_at`:
: The answer's expiry in the same format as the request. It MUST be
  no later than the request's expiry.

A publisher declining a request creates no answer and enables nothing.
It can tell the requesting administrator why through the channel used
to exchange links. There is no polling step.

## Accept an Answer {#accept}

For a new import, the application MUST select a live request in the
local tenant and match the answer link's origin to the recorded
publisher before fetching the answer. It MUST verify the digest,
match the service type and check both expiry times. It MUST compare
the answer's tenant to the expected publisher tenant when recorded.
If the application has no expected tenant, its administrator MUST
independently verify the answer's tenant before approval ({{direct}}).

The application verifies the publisher's authority and the service
terms, including the actual issuer and its tenant. It obtains local
approval for the complete result and installs the service. It MUST
bind the result to the original local tenant. It MUST NOT accept a
second answer for that request or let an answer change an existing
configuration.

## Link and Document Format {#links}

Each link is an absolute HTTPS URL with this path:

~~~
/.well-known/tenant-pairing/{secret}
~~~

Each party MUST generate an independent, unpredictable value of at
least 128 random bits for its link and encode it as unpadded base64url
(Section 5 of {{RFC4648}}) for `{secret}`. A link MUST NOT contain
userinfo, a query or a fragment. A party MUST NOT reuse a link or
change the document it serves. Only the operator of the origin can
publish documents under this well-known path ({{RFC8615}}). It MUST
derive tenant identifiers from authenticated records and prevent
tenants from serving arbitrary content there.

A server retrieves a document with HTTPS GET ({{RFC9110}}), subject
to {{fetch}}. A successful response has status 200, media type
`application/json` and `Cache-Control: no-store` ({{RFC9111}}).
The body is UTF-8 JSON ({{RFC8259}}) without content coding. A link
MUST expire within 24 hours of publication. A recipient MUST reject
a document whose expiry is more than 24 hours ahead of its clock.
A server MUST stop serving the document at expiry or earlier local
withdrawal. It returns 404 for an unknown, withdrawn or expired link.

All members defined here are required unless stated otherwise.
Identifiers and URLs are nonempty strings. HTTPS origins use
`https://`, a lowercase ASCII host and, for a non-default port,
a colon and decimal port, with no trailing slash. Compare identifiers
and URLs by simple string comparison (Section 6.2.1 of {{RFC3986}}).
Both parties MUST reject duplicate JSON member names, missing required
members, unknown members, incorrect types, unsupported services and
invalid or expired documents. These rules apply to the setup documents.
Referenced metadata and assertions follow their own specifications.

## Binding and Retries {#binding}

The publisher computes `request_hash` as unpadded base64url of
SHA-256 ({{RFC6234}}) over the ASCII request URL, a single LF octet
(0x0a), and the exact request body octets it received, in that order.
The application computes it from its stored URL and bytes. Neither
side reserializes the JSON. This binds the answer to one invitation,
including its origin and all terms, without disclosing the request
link in the answer. The digest is a correlation value. HTTPS and the
checks in {{authority}} establish who supplied the configuration.

Retry a failed read with the same GET. If the response is lost, the
same link returns the same bytes while live. On repeated submission
of an approved request link the publisher MUST return the existing
answer link to an authorized administrator while both links are live.
It MUST reject a changed document at a known link, a different tenant
attempting to claim a bound request, or reuse after local cancellation
or withdrawal. A request with an expired answer needs a new exchange.

Each party MUST make the local decision and the record of its effect
atomic with respect to retries, concurrent imports and withdrawal.
For the publisher the lookup key is the request URL. For the
application it is the local request that matches the digest. Retain
the outcome at least through request expiry. During that period, a
repeat import of the same answer link reports the local result without
fetching or installing again. A new request
is subject to the conflict checks in {{lifecycle}}.

If a link expires before both parties finish, the administrator
checks for existing configuration before starting again. An exact
match to an existing, locally approved service can be confirmed again
after all checks, without creating another registration or changing
ownership. An expired link cannot authorize that operation.

# Authority and Approval {#authority}

Before installing configuration each party MUST establish who operates
the peer's document origin and which tenant it represents. There are
two ways to do so. The choice is local and cannot be overridden by
a document.

## Direct Establishment {#direct}

An administrator authorized for the local tenant verifies the other
party's exact origin and tenant through an independent source, such
as a customer onboarding record or a conversation with a known
counterpart using previously verified contact details. Each party
MUST record the confirmed values and match the fetched document to
them. An unsolicited link or a display name in a console is insufficient.

For example, the Acme identity administrator checks Payroll's origin
and Acme's Payroll account number before registering its service
provider. Payroll checks Acme's provider origin and directory tenant
before accepting assertions. HTTPS authenticates the origin. The
independent check establishes that this is the intended customer.

## Using an Existing Anchor {#anchor}

An anchor MUST identify a single active local relationship, its local
tenant, the expected peer origin and tenant, and the purpose for which
that peer is authoritative. A party MUST obtain these bindings from
its own trusted records independently of the incoming link. It checks
all of them again before installation. An ambiguous, suspended or
removed anchor fails the exchange. Failure MUST NOT cause automatic
fallback to direct establishment.

An authenticated management record can supply these bindings. A SAML
deployment can also record an operator's publishing origin and tenant
in authenticated metadata as described below. Sharing a DNS suffix,
an assertion consumer service origin or an OAuth discovery hint does
not by itself authorize an introduction.

### SAML Publisher Binding {#saml-binding}

Within the `md:Extensions` of the peer's `md:EntityDescriptor`, a
`tp:Publisher` element can identify the origin and tenant that speak
for the entity on this connection. For example, Acme's identity
provider can publish:

~~~ xml
<md:Extensions
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    xmlns:tp="urn:ietf:params:xml:ns:tenant-pairing">
  <tp:Publisher origin="https://login.example" tenant="A17"/>
</md:Extensions>
~~~

The empty element has two required attributes, `origin` and `tenant`.
It applies only to the entity containing it. A party relying on it
MUST verify the metadata using an independently trusted metadata
authority for that entity and check its validity and freshness
({{SAML2-METADATA}}). A certificate supplied by the document alone
does not establish this authority. The verifier MUST reject multiple
bindings or a conflict with the saved tenant. A shared entity that
cannot identify a single tenant this way requires a per-connection
administrative record.

The element designates where to obtain configuration for that entity.
Only local policy determines whether the peer may introduce other
issuers. An unverified `OpenIDProvider` hint as described in Sections
3.2 and 3.3 of {{SAML-MIGRATION}} can assist discovery but cannot
serve as this binding.

## Local Approval {#approval}

Each party MUST check authority for the particular action, tenant and
service. It presents the verified peer origin, both tenant identifiers,
the service, all relevant identifiers and endpoints, and any distinct
issuer and tenant to an authorized administrator. Local policy can
make the decision automatically only when it covers all these terms.
A party approves the service as a whole or declines it.

An introduction of a third party requires separate authorization.
It MUST cover the target service, recipient tenant, authorization
server and permitted issuer and tenant scope. It never grants a
further right of delegation. A party that can administer sign-in
need not have authority to add an issuer.

A failed check stops the local operation without installing any part
of the service. A party MUST NOT interpret a successful fetch as
approval by its own administrator.

# Services {#services}

The following members are inside `service` in addition to `type`.
A party can implement a single row. Both sign-in services support
first-time setup. Only `id_jag` requires an existing sign-in connection
for operation.

| Type | Request | Answer |
| --- | --- | --- |
| `saml_sign_in` | `entity_id`, `metadata_uri` | `entity_id`, `metadata_uri` |
| `oidc_sign_in` | `client_id`, optional `saml` | `issuer` |
| `wag` | `authorization_server` | `issuer`, conditional `selector` |
| `id_jag` | `authorization_server`, `connection` | `issuer` |

For the API services, `authorization_server` is the HTTPS issuer
identifier of the application's resource authorization server. The
application MUST verify that it serves the requesting tenant. The
publisher MUST verify the application's authority to designate that
server before configuring issuance.

For every OAuth issuer, the verifier MUST use the exact approved
issuer identifier and obtain keys from its authenticated metadata
({{RFC8414}} or {{OIDC-DISCOVERY}}, as applicable). A metadata issuer
mismatch fails verification. A publisher claiming its own issuer
MUST be authorized to operate that exact issuer for the approved
tenant. A shared host, or an issuer repeating a tenant's claim about
itself, is insufficient. Check the binding against a known operator
namespace or an independent administrative record ({{authority}}).
{{wag}} covers the case where the publisher operates a different
service from the issuer.

## First Sign-In with SAML {#saml}

Each side provides the HTTPS URL of its SAML metadata in
`metadata_uri` and its exact SAML entity identifier in `entity_id`.
The application describes its service provider. The publisher
describes its identity provider. Neither party needs an OAuth issuer
for this service.

Each side MUST retrieve and validate the peer's metadata
({{SAML2-METADATA}}), select exactly the named entity and role, and
verify authority over the entity identifier, endpoints and signing
keys for the peer tenant. Accept either an independently authenticated
metadata binding or an HTTPS entity identifier and metadata under
a namespace known to be controlled exclusively by that peer. Merely
copying a public certificate does not establish control of an entity.
For shared origins and non-HTTPS identifiers, require an independent
binding. Reject a conflicting or ambiguous record, including one
configured manually.

The publisher records the service provider and its approved HTTPS
assertion consumer service locations for its tenant. The application
records the identity provider and signing keys. Both record the tenant
pair and verified publishing origins. At sign-in the application MUST
validate SAML assertions ({{SAML2-CORE}}) and select a single tenant
using the validated issuer, service provider audience and actual
receiving location, which must match the validated recipient. It MUST
reject setup if those inputs could select two tenants.

## OpenID Connect Sign-In {#oidc}

The application's `client_id` is an HTTPS Client ID Metadata Document
URL ({{I-D.ietf-oauth-client-id-metadata-document}}). The publisher
MUST validate that document, its client identifier, its redirect URIs
and key location before approving the client. This profile uses a web
client, the authorization code flow and `private_key_jwt`. The client
identifier, `jwks_uri` and all redirect URIs MUST use the verified
application origin. Each URI MUST be authorized for the identified
application tenant. The publisher registers the exact redirect URIs.

The publisher's `issuer` is the OpenID Provider issuer identifier.
The application validates discovery and ID Tokens as specified by
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. It MUST bind the client and
issuer to the local tenant. If tenants share an issuer, the ID Token
MUST carry a `tenant` claim equal to the answer's `tenant`. The issuer,
client identifier and, when needed, issuing tenant MUST select one
connection. When an ID Token carries a `tenant` claim, the application
MUST check it even if the issuer serves a single tenant.

### Upgrading SAML to OpenID Connect {#migration}

The optional `saml` object requests migration of a particular
connection. It contains `idp_entity_id`, `sp_entity_id` and `acs_url`,
the exact identifiers and one registered assertion consumer service
location from the application's record. Both parties MUST resolve
these values and the verified tenants to one active SAML connection.
Both MUST use that connection as an anchor ({{anchor}}). An ordinary
new sign-in registration cannot link old accounts.

The application MUST confirm that the operator authorized by the
existing SAML record also operates the proposed OpenID Provider
(Section 12 of {{SAML-MIGRATION}}). For example, authenticated
metadata can designate the publisher for this entity ({{saml-binding}})
and that operator can identify its own issuer within its verified
namespace. Authority to introduce a third-party issuer does not
suffice. The publisher MUST verify the same service provider controls
the proposed client and that its origin equals that of `acs_url`.
A shared origin requires a tenant-specific binding of the client and
its endpoints. If either party lacks the evidence, it MUST refuse
migration. A new direct setup does not bypass these checks.

The parties install OpenID Connect alongside SAML. They MUST follow
the identity continuity, cutover and downgrade rules in Sections 8,
10 and 13.10 of {{SAML-MIGRATION}}. For identity provider initiated
sign-in, they also follow Section 9. These references use the editor's
copy of 11 December 2026. In particular:

* Use a previously linked issuer and subject first. To link an
  existing account, require the SAML NameID in `sub_id` to match a
  single account on the named connection using {{nameid}}. Never link
  by comparing an unqualified `sub` to an old NameID.
* Test account resolution before changing the sign-in route. Routing
  users back to SAML during rollout leaves OpenID Connect configured.
  After cutover, reject assertions on the retired route.
* Record the new issuer and subject on linked accounts. Removing the
  old connection leaves the new one in place and does not transfer
  any ID-JAG approval.

## Workload Issuer Trust {#wag}

The application requests trust at `authorization_server`. The answer's
`issuer` identifies the Workload Identity Provider. The answer's
top-level `tenant` identifies the publisher tenant, which can differ
from the workload tenant.

For a shared issuer, `selector` is REQUIRED. It contains `claim`,
a top-level claim name, and `value`, the exact string that identifies
the workload tenant. Omit `selector` for a dedicated issuer. The
application MUST verify whether the issuer is shared and how it
distinguishes tenants. Lack of a selector is insufficient evidence
that an issuer is dedicated.

There are two ways to supply this answer:

* The workload provider publishes its own configuration. The parties
  can use direct establishment without a workforce sign-in connection.
* An authorized introducer publishes the workload provider's issuer
  and selector. The application MUST check the introduction against
  the delegation in {{approval}}. The introducer MUST verify the
  issuer and the assignment of that workload tenant to its customer
  through an existing authenticated workload registration. The
  application MUST verify the issuer's metadata and selector semantics
  independently of the introducer, for example against its approved
  issuer catalog. If it cannot verify the mapping or delegation, it
  rejects the answer.

Only the application's authorization server installs issuer trust.
It records the issuer, its key source and any selector for the
application tenant. It MUST apply Section 6 of
{{I-D.carleton-workload-authz-grant}}. A grant has to match one
registration, including the selector when configured. If present,
`aud_tenant` MUST equal the application tenant. Reject ambiguous
registrations even if a particular grant might disambiguate them.
Use only the workload issuer's keys to verify workload grants.

Registration grants no permissions and creates no OAuth client.
A separate local policy decides which workloads may obtain which
permissions. Each new issuer requires its own exchange. Removing
one registration leaves the others in place. A direct answer from a
workload provider uses its own origin and tenant. With a shared issuer
the provider MUST bind the selector to that tenant even if it uses a
different identifier for the workload account.

## Identity Assertion JWT Authorization Grants {#id-jag}

The publisher is the issuer of ID-JAGs. The application requests a
mapping from `authorization_server` to an existing sign-in connection.
Both parties MUST use that connection as an anchor. The `connection`
object has one of these forms:

* `type` equal to `saml2`, with the three members defined for `saml`
  in {{migration}}.
* `type` equal to `oidc`, with the exact sign-in `issuer` and
  `client_id`. The answer's `issuer` MUST equal that issuer.

Both parties MUST resolve the reference and tenants to one active
record and verify that the answer's issuer represents that identity
provider. The publisher records the authorization server as audience
and the request tenant as recipient. The application records the
answer's issuer and tenant as trusted for that audience and recipient.

Apply {{I-D.ietf-oauth-identity-assertion-authz-grant}}. In this
profile the issuer MUST include `tenant` and `aud_tenant` with the
answer and request tenant values, respectively. The application MUST
check them, `iss` and `aud` against a single active mapping. For
OpenID Connect the issuer supplies the `sub` it uses for that sign-in
client. For SAML both parties apply {{nameid}}. Issuance and acceptance
require their own local enablement. Neither action grants a client
permission to call the API.

### SAML Subject Mapping {#nameid}

The identity provider MUST supply the stable SAML NameID and its
applicable qualifiers in `sub_id` as in Sections 3.2.1 and 3.2.2 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}. The application
MUST check that `sub_id.issuer` equals `idp_entity_id` and, when
present, `sub_id.sp_name_qualifier` equals `sp_entity_id`. Reject
setup for a transient-only mapping or an affiliation qualifier that
cannot meet these conditions.

Resolve only accounts linked to the approved connection in the local
tenant. For ID-JAG a missing or invalid identifier, a mismatch, or
failure to resolve exactly one account MUST yield `invalid_grant`
({{RFC6749}}). There is no fallback to `sub`.

# Local Lifecycle {#lifecycle}

Each party stores the service terms, both tenant identities, the
evidence for the decision, who authorized it and any connection needed
for operation. Configuration remains locally manageable after the
documents expire. Link expiry limits new installations. It never
switches off an installed service.

| Local action | Effect |
| --- | --- |
| Cancel an outstanding exchange | Stop serving the local document and refuse further local imports for it |
| Disable sign-in | Pause local sign-in and ID-JAG use on that connection |
| Re-enable the same connection | Resume locally authorized services that still pass their checks |
| Remove sign-in | End local ID-JAG mappings on that connection |
| Remove a workload issuer | Stop accepting its grants under that registration |
| Remove an introduction authority | Prevent further introductions and review earlier ones |

Before any local change a party MUST check the actor's authority for
that tenant and action. It MUST NOT take ownership of independently
managed configuration. A party MUST reject any setup or change that
would allow a single assertion to match more than one tenant or
service configuration. Include manual and suspended records. Check
again at commit. At use, reject an ambiguous match.

A change of identifiers removes the old connection. Key rotation under
the same verified authority can update keys in place. Apply the same
authority, endpoint and conflict checks on every metadata refresh.

A new exchange is required to change approved terms. Where assertion
inputs distinguish old and new configurations, the parties can run
both during cutover. Otherwise they MUST prevent overlap, including
with manual configuration. Before reusing the same matching inputs
for a different subject mapping, stop old issuance and wait until
previously issued grants can no longer be accepted. A replacement
can therefore require downtime.

Neither link is a revocation channel. The publisher can have installed
a client or issuance rule when the application declines the answer
or never retrieves it. Each party MUST make its own configuration
visible and removable by its administrators, including after a failed
handoff. Coordinate removal independently where both parties hold
configuration. The application MUST stop accepting new assertions under
a withdrawn local rule immediately. Stopping issuance at a peer alone
does not invalidate earlier grants or access tokens.

For example, deleting an introducer's SAML connection cannot revoke
a separate workload issuer's grants at Payroll. An administrator
revoking that trust removes the issuer registration at Payroll.

# Worked Examples {#examples}

These examples follow {{exchange}}. Each is a separate exchange
between Payroll tenant `P42` and Acme's directory tenant `A17`.
Payroll serves requests from
`https://payroll.example` and Acme's directory serves answers from
`https://login.example`. Each path below follows its corresponding
origin without a separating space. The illustrations use deterministic
link secrets for reproducibility. A deployment uses fresh random
values. Request bodies below use LF between lines and no final LF.

## First-Time Setup

The two administrators confirm origins and tenant identifiers using
Acme's onboarding records. Payroll publishes the request. Acme
validates the service provider metadata and installs the connection
before returning the answer. Payroll verifies Acme's metadata and
installs the identity provider. No previous sign-in is required.

Request at `/.well-known/tenant-pairing/AAECAwQFBgcICQoLDA0ODw`

~~~ json
{
  "tenant": "P42",
  "publisher": "https://login.example",
  "publisher_tenant": "A17",
  "service": {
    "type": "saml_sign_in",
    "entity_id": "https://payroll.example/sp/P42",
    "metadata_uri": "https://payroll.example/md/P42"
  },
  "expires_at": 1800000000
}
~~~

Answer at `/.well-known/tenant-pairing/EBESExQVFhcYGRobHB0eHw`

~~~ json
{
  "request_hash": "9S9eW2tH15pW11ihGkVl2y5GhchQmS2wMa6SSD84ZEc",
  "tenant": "A17",
  "service": {
    "type": "saml_sign_in",
    "entity_id": "https://login.example/saml/A17",
    "metadata_uri": "https://login.example/md/A17"
  },
  "expires_at": 1799999940
}
~~~

## Upgrading the Same Tenant

The administrators use the records from the first exchange.
Acme's operator also controls the OpenID Provider. The client and
redirects belong to the same Payroll tenant. After verifying user
continuity, Payroll can switch the sign-in route.

Request at `/.well-known/tenant-pairing/ICEiIyQlJicoKSorLC0uLw`

~~~ json
{
  "tenant": "P42",
  "publisher": "https://login.example",
  "publisher_tenant": "A17",
  "service": {
    "type": "oidc_sign_in",
    "client_id": "https://payroll.example/clients/P42",
    "saml": {
      "idp_entity_id": "https://login.example/saml/A17",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "acs_url": "https://payroll.example/acs/P42"
    }
  },
  "expires_at": 1800086400
}
~~~

Answer at `/.well-known/tenant-pairing/MDEyMzQ1Njc4OTo7PD0-Pw`

~~~ json
{
  "request_hash": "ivtp44IwJtgN8bjWnJ9lsJFudA6IKN6wHSOuSC1g_3k",
  "tenant": "A17",
  "service": {
    "type": "oidc_sign_in",
    "issuer": "https://login.example"
  },
  "expires_at": 1800086340
}
~~~

## Introducing an Independent Workload Issuer

Payroll has separately authorized the directory operator for A17 to
introduce Acme's workload tenant at the approved build platform for
P42. Acme verifies its build account `B9`. Payroll checks the delegation,
the issuer and its use of the `org` claim. A grant issued by
`https://build.example` for another organization cannot match this
registration. A grant signed by the directory cannot match it either.

Request at `/.well-known/tenant-pairing/QEFCQ0RFRkdISUpLTE1OTw`

~~~ json
{
  "tenant": "P42",
  "publisher": "https://login.example",
  "publisher_tenant": "A17",
  "service": {
    "type": "wag",
    "authorization_server": "https://as.payroll.example"
  },
  "expires_at": 1800172800
}
~~~

Answer at `/.well-known/tenant-pairing/UFFSU1RVVldYWVpbXF1eXw`

~~~ json
{
  "request_hash": "ZHfLPtS7d7PtXJBB1IXkfednPwnNOU32S4x5iAdw5os",
  "tenant": "A17",
  "service": {
    "type": "wag",
    "issuer": "https://build.example",
    "selector": {
      "claim": "org",
      "value": "B9"
    }
  },
  "expires_at": 1800172740
}
~~~

For direct registration Payroll would instead address a new request
to `https://build.example`, with `publisher_tenant` set to `B9`.
The build platform would answer for tenant `B9` with the same
`service` object. The new request would have a different digest.
No directory administrator or sign-in configuration is involved.

## Adding ID-JAG After Migration

The sign-in client from the second exchange now supplies the subject
mapping. The API audience is distinct from that client. Removing
SAML leaves this mapping intact. Removing the OpenID Connect client
ends it locally.

Request at `/.well-known/tenant-pairing/YGFiY2RlZmdoaWprbG1ubw`

~~~ json
{
  "tenant": "P42",
  "publisher": "https://login.example",
  "publisher_tenant": "A17",
  "service": {
    "type": "id_jag",
    "authorization_server": "https://as.payroll.example",
    "connection": {
      "type": "oidc",
      "issuer": "https://login.example",
      "client_id": "https://payroll.example/clients/P42"
    }
  },
  "expires_at": 1800259200
}
~~~

Answer at `/.well-known/tenant-pairing/cHFyc3R1dnd4eXp7fH1-fw`

~~~ json
{
  "request_hash": "tX9lgKGYiLUduMFg6Lupt-gMDfwFkkOAiGne1KlnVu0",
  "tenant": "A17",
  "service": {
    "type": "id_jag",
    "issuer": "https://login.example"
  },
  "expires_at": 1800259140
}
~~~

# Security Considerations

## Fetching Documents {#fetch}

Every fetch in this protocol, including metadata, key sets and
refreshes, MUST use HTTPS and validate the server certificate and
host. The verifier MUST check the destination against local policy
before connecting. For an administrator-supplied link, confirm the
intended origin before retrieval. Never follow redirects or send
cookies, bearer tokens or other ambient credentials.

Implementations MUST restrict actual connection addresses, including
after DNS changes, to prevent server-side requests to unintended
destinations. Exclude loopback, link-local, private, special-use and
infrastructure addresses unless an administrator has explicitly
provisioned a particular internal destination independently of the
link. Bound response size, time, decompression and parsing work.
Disable external entities and external references in XML processing.
Check applicable origin restrictions before each fetch.

## Substitution and Shared Infrastructure

A valid HTTPS response proves control of the responding origin.
It cannot prove which customer authorized an action. An origin that
lets customers serve arbitrary setup documents could allow one
customer to impersonate another. A party MUST refuse that origin
as a publisher. Verify each service's identifiers and endpoints for
the intended tenant even if the host is familiar.

A publisher can name a workload issuer whose keys it does not hold.
A grant from that issuer proves nothing about the administrator who
authorized the registration. Enforce the delegation check at setup
and the issuer, audience, tenant, signature and permissions checks at
use. Never use a setup link or digest as an API credential. Never use
a SAML certificate to verify an OAuth token on the strength of this
exchange.

## Interrupted Setup {#interrupted}

A publisher's decision can precede the application's decision.
Before issuing anything, the publisher MUST independently verify
the intended recipient and enforce normal client and user policy.
If that is unsafe without confirmation of installation, keep the
local service disabled until an administrator verifies readiness.
A GET, including one made by a link previewer, never signals readiness.

A withdrawn document cannot recall a copy already retrieved. Recheck
expiry, local cancellation, authority and conflicts immediately before
committing. If approval is delayed, fetch the document again and
require the same bytes. Treat an unavailable peer as a failed read,
never as evidence of withdrawal of an installed service.

# Privacy Considerations

Anyone possessing a live link can read its document. Exchange links
only over confidential channels between intended administrators.
Do not embed user identifiers, keys, credentials or shared secrets
in the documents. Use opaque tenant identifiers where possible.
Servers MUST redact link secrets from logs, analytics and diagnostics.
Avoid browser navigation and referrer disclosure. Interfaces SHOULD
display the peer and tenant without displaying the secret.

Keep only the configuration and evidence needed to administer the
service. After expiry, discard link secrets and unneeded copies.
A digest can support audit correlation but is not transferable proof
of who approved the terms.

# IANA Considerations

This document requests registration of the following well-known URI
under {{RFC8615}}:

* URI suffix: `tenant-pairing`
* Change controller: IETF
* Specification document: {{links}}
* Related information: The suffix is followed by one opaque path
  segment. No discovery document is defined at the bare suffix.

This document requests registration of
`urn:ietf:params:xml:ns:tenant-pairing` in the IETF XML Registry
under {{RFC3688}}. The registrant contact is the document author.
The namespace identifies the `Publisher` extension in {{saml-binding}}.
No XML schema is provided.

--- back

# Open Questions

* Can existing deployment metadata securely identify the origin and
  tenant without the SAML extension? Test a shared entity identifier
  with customer-specific administrative records.
* Which implementations need an authenticated management channel to
  carry links automatically or require confirmation before enabling
  issuance? Measure abandoned configurations as well as successful
  exchanges.
* Is a one-way import sufficient for workload registration when the
  issuer has no audience-specific configuration?
* Are the link lifetime and the exposure of tenant identifiers
  acceptable to administrators using separate consoles?
* The intended status, change controller and working group are
  provisional.

# Acknowledgments
{:numbered="false"}

This document builds on Aaron Parecki's work on SAML connection
migration and the OpenID Foundation's FastFed work.
