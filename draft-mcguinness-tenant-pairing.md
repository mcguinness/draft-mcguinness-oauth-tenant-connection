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
purpose at a time. Administrators can set up sign-in for the first time,
use an existing SAML connection to add OpenID Connect, or
authorize a workload issuer operated by a third party. The parties
exchange two short-lived HTTPS links through the administrator's
browser or by manual handoff. Each party reads the other's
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
workload issuer to Payroll. The workload provider then confirms
the mapping directly. Payroll verifies workload grants with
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
| Add workload issuer | Workload provider confirms the tenant, with or without an introduction | Workload issuer registration |

The parties can use different evidence. A direct workload registration
takes one exchange and requires no sign-in connection. An optional
introduction precedes that exchange and installs nothing ({{wag}}).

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

Console:
: A party's administrative interface. It can run on a different
  HTTPS origin from the one serving that party's documents.

Catalog:
: A locally trusted directory of applications and their configured
  destinations and supported features.

Launch:
: An invitation to open the application's setup page.

# Exchange {#exchange}

The application publishes a request. The publisher reads it and
publishes an answer after local approval. The application reads the
answer and decides whether to install the service. Either party can
start setup. The application always writes the request ({{start}}).

~~~
Application              Admin browser                 Publisher
    |                           |                          |
    |<----- Optional launch via catalog or sign-in ---------|
    |  Select tenant and service                           |
    |------ Request link ------>|------------------------->|
    |<---------------------------------------- GET request |
    |------------------------------------------ 200 JSON ->|
    |                                  Check and approve   |
    |<--------------------------|<------------ Answer link |
    | GET answer ----------------------------------------->|
    |<------------------------------------------- 200 JSON |
    |  Check and confirm        |                          |
~~~

The browser carries links between consoles. The servers fetch the
documents. A link grants no authority to install, alter or remove
a service. Reading a document changes no configuration.

## Starting Setup {#start}

An administrator can start in the application. A catalog can also
offer "Configure Payroll" using a destination from its own trusted
configuration. The catalog has two ways to open setup:

* For an existing OpenID Connect login, use third-party initiated
  login (Section 4 of {{OIDC-CORE}}). Send `iss` to the application's
  login initiation endpoint with `target_link_uri` set to its local
  setup page. The application MUST recognize the exact issuer for
  administrator login and match the target to a preconfigured local
  URL before initiating authentication. Reject an unknown issuer or
  target without redirecting or falling back to the launch form.
* Otherwise use the launch form in {{browser}}. The application
  uses its existing session or normal sign-in process. For example,
  a new customer can use a local administrator account.

A launch MUST NOT silently replace a signed-in session. Require an
explicit account switch before changing accounts. If each tenant
has its own login client, the application can use local discovery
or ask the administrator for a candidate tenant to route login.
After authentication the application MUST display the signed-in
account and local tenant and obtain explicit confirmation of both
before publishing. Check authority under {{approval}}. A launch
cannot establish an anchor, initiate publication or grant approval.

## Browser Handoff {#browser}

Use browser handoff when each party has recorded the other's
support for the forms below, for example in a catalog or during
onboarding. Otherwise use {{manual}}. Submit a top-level HTML form
by POST to the receiving party's document origin at the exact path
`/.well-known/tenant-pairing`. Use UTF-8
`application/x-www-form-urlencoded` (Appendix B of {{RFC6749}}).

| Destination | Form fields | Purpose |
| --- | --- | --- |
| Application | `issuer_hint`, optional `tenant` and `service` | Open setup |
| Publisher | `request_uri` | Review a request |
| Application | `answer_uri` and `request_hash` | Review an answer |

The receiver MUST decode the body once and reject any submission
that does not match exactly one form for its role. It MUST reject
a query string, wrong media type, missing required field, empty
value, repeated or unexpected field, or mixed forms. No form accepts
a return URL. Apply {{browser-security}} to every submission.

The launch form suggests an HTTPS issuer identifier, a tenant at
that issuer and a service type from {{services}}. Use these hints
only to preselect matching entries already held by the application.
They MUST NOT supply the publisher origin, publisher tenant or issuer,
select a login route, cause a fetch or direct browser navigation.
Ignore unmatched hints. For first-time setup obtain the values
independently under {{direct}}. The login provider can differ from
the publisher and the workload issuer.

### Checking the Sender {#sender}

For both link forms the receiver MUST validate the exact document
link under {{links}} and require a single `Origin` header containing
one origin. It MUST match the document origin or an exact HTTPS
console origin previously registered locally for that specific
document origin. The receiver MUST reject absent, multiple, null
or mismatched origins. It MUST NOT learn bindings from the form
or document or match by site or DNS suffix. A sender can relay
through a page on its document origin that emits only its own
authorized live links.

Before fetching a `request_uri` or showing an approval, the publisher
MUST also match the document origin to a trusted catalog entry for
the selected tenant, an active anchor for it, or a launch the
publisher initiated for that tenant and application. For a launch,
require the same administrator and a live local record of the trusted
application document origin selected when launching. The publisher
MUST discard an unsolicited submission even if `Origin` matches
the link. The administrator can separately start a manual import
with direct verification ({{manual}}, {{direct}}). All service-specific
evidence requirements still apply.

### Passing the Links {#passing}

1. The application publishes under {{request}} and MUST record the
   initiating administrator's stable local account identifier and
   tenant with the request. Send `request_uri` only to the verified
   publisher origin for that request.
2. The publisher authenticates its administrator, confirms the
   local tenant, checks {{sender}} and processes the request under
   {{answer}}. Before approval it MUST prominently display the
   verified application origin and application tenant alongside its
   own tenant. After approval send `answer_uri` and the digest from
   {{binding}} to the verified origin of the original request.
   A refusal stops at the publisher.
3. On return the application MUST check {{sender}} and match the
   posted digest to one local request for the same authenticated
   administrator and tenant. It MUST match the answer link's origin
   to the publisher recorded for that request. On failure stop
   before fetching or consuming the request. Apply {{binding}} for
   retries. For a new import apply {{accept}}, matching both digests
   to the one computed locally. Present the verified result for
   confirmation. A return cannot confirm import to the publisher
   ({{id-jag}}).

The application MUST allow the same authorized administrator to
sign in again while the request and answer remain live. A session
ID or display name cannot establish the match. To resume an
interrupted handoff, resend the live link from the originating console.

## Manual Handoff {#manual}

Either link can instead travel as text between authorized
administrators or over an authenticated management channel. Use this
option when browser support is unknown, a different administrator
must approve, or the browser handoff is unavailable. Each
recipient signs in independently and selects the local tenant. To
import an answer manually, select the original request in that
tenant. The same document, authority and approval checks apply.
A receiver MUST NOT automatically switch a rejected submission to
manual import. For an unknown peer start afresh, independently
verify the peer and tenant and obtain the link from that peer.

## Publish a Request {#request}

The application selects the local tenant, expected publisher origin
and tenant, one service and, if applicable, an anchor. It obtains its
own terms from local configuration and verifies the intended publisher
and tenant under {{authority}} before publishing. Record these choices
and the exact document and link ({{links}}).

A request is a JSON object with the following members:

`tenant`:
: The application's local tenant identifier.

`publisher`:
: The HTTPS origin from which the application will accept an answer.

`publisher_tenant`:
: REQUIRED. The exact tenant identifier at the expected publisher.

`service`:
: An object containing `type` and the request members for exactly one
  service ({{services}}).

`expires_at`:
: Expiry as a JSON integer in seconds since 1970-01-01T00:00:00Z,
  ignoring leap seconds. Use decimal digits without a fraction or
  exponent.

The application retains the original choices until acceptance,
cancellation or expiry.

## Answer a Request {#answer}

The publisher selects the local tenant from its authenticated session
and verifies the request origin before fetching the document. It MUST
match `publisher` to its own origin and `publisher_tenant` to the
selected tenant before reserving the request or showing it for
approval. A missing or mismatched value stops this import without
binding or consuming the link. Verify the application tenant under
{{authority}}. A value in a document never selects the local tenant.

The publisher checks the service requirements and obtains local
approval ({{approval}}). It records its part of the service, if any,
and makes the following JSON answer available. It MUST NOT publish
an answer until it commits that configuration. ID-JAG issuance remains
disabled pending confirmation ({{id-jag}}). A workload introduction
creates no registration ({{wag}}).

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
match the service type and check both expiry times. The answer's
`tenant` MUST equal the recorded `publisher_tenant`.

The application verifies the publisher's authority and the service
terms, including the actual issuer and its tenant. It obtains approval
for the complete result in the original local tenant ({{approval}}).
For an introduction, the only permitted result is a proposal for
direct confirmation ({{wag}}). Otherwise it installs the approved
service. It MUST NOT accept a second answer for that request or let
an answer change existing configuration.

## Link and Document Format {#links}

Each link is an absolute HTTPS URL with this path:

~~~
/.well-known/tenant-pairing/{secret}
~~~

The link MUST be the ASCII concatenation of the publishing origin
and the path above. An origin consists of `https://`, a lowercase
ASCII DNS host without a trailing dot and, only for a port other
than 443, a colon and its decimal number without leading zeroes.
Generate an independent secret of at least 16 cryptographically
random octets per document. Encode it as unpadded base64url with
zero pad bits (Sections 3.5 and 5 of {{RFC4648}}). Reject any other
form before URL parsing can normalize it. This excludes percent
escapes, userinfo, queries, fragments and additional path segments.
A party MUST NOT reuse a link or change the bytes served there.

When browser handoff is supported, the bare path in {{browser}}
accepts POST. Document paths accept GET and HEAD. For other
recognized methods the server MUST return 405 with `Allow: POST`
on the bare path or `Allow: GET, HEAD` on a document path
(Section 15.5.6 of {{RFC9110}}). HEAD returns no body and cannot
replace a document GET.

Retrieve the link with HTTPS GET ({{RFC9110}}, {{fetch}}) and
`Accept-Encoding: identity`. The server MUST send 200,
`Content-Type: application/json`, `Cache-Control: no-store`
({{RFC9111}}) and UTF-8 JSON ({{RFC8259}}) without content coding.
Check the media type case-insensitively, ignoring parameters. Reject
any `Content-Encoding` field, including one added by an intermediary,
and any status other than 200. Always fetch directly without a cache,
regardless of response cache directives. Those directives do not
affect validity. The server returns 404 for an unknown, withdrawn
or expired link.

A document expires within 24 hours of publication. Each party MUST
check its own UTC clock at import and again at commit. Require
`now < expires_at <= now + 86400`. Use synchronized clocks with no
grace after expiry. The server MUST stop serving the document at
expiry or earlier local withdrawal.

All members are required unless stated otherwise. Identifiers and
URLs are nonempty strings. Compare them by simple string comparison
(Section 6.2.1 of {{RFC3986}}). Reject duplicate JSON member names,
missing required members, unknown members, incorrect types and
unsupported services in either setup document. Referenced metadata
and assertions follow their own specifications.

## Binding and Retries {#binding}

The publisher computes `request_hash` as unpadded base64url of
SHA-256 ({{RFC6234}}) over the ASCII request URL, a single LF octet
(0x0a), and the exact request body octets it received, in that order.
The application computes it from its stored URL and bytes. Neither
side reserializes the JSON. This binds the answer to one invitation,
including its origin and all terms, without disclosing the request
link in the answer. The digest is a correlation value. HTTPS and the
checks in {{authority}} establish who supplied the configuration.

For a transport failure, 429 or 5xx, retry the same GET at most
twice per import, waiting at least one second and observing any
`Retry-After`. Stop at known expiry. Do not retry other failures
automatically. On repeated submission of an approved request link
the publisher MUST return the existing answer link to an authorized
administrator while both links are live.
It MUST reject a changed document at a known link, a different tenant
attempting to claim a bound request, or reuse after local cancellation
or withdrawal. A request with an expired answer needs a new exchange.

Each party MUST make the local decision and the record of its effect
atomic with respect to retries, concurrent imports and withdrawal.
For the publisher the lookup key is the request URL. For the
application it is the local request that matches the digest. Retain
the outcome at least through request expiry. During that period, a
repeat import of the same answer link reports the local result without
fetching or installing again.

After expiry, start a fresh exchange. An exact match means the
same active, locally managed service with the same parties, tenants,
authority, dependency and approved configuration ({{lifecycle}}).
Compare JSON by value, ignoring object member order. Exclude links,
digests, expiry times and rotated key material. After repeating all
checks a party can confirm that single record in place. Never create
a second record, revive a suspended or withdrawn service, or adopt
manual configuration through this exception.

# Authority and Approval {#authority}

Each party verifies the peer origin and tenant before relying on a
document. Service rules can require a particular source of evidence.
A document cannot select a weaker method.

## What an Origin Can Assert {#origin}

This protocol assumes the operator exclusively controls publication
under its well-known path and generates documents from authenticated
tenant records. Section 4.1 of {{RFC8615}} discusses control of that
path. Implementations MUST reject an origin where tenants can serve
arbitrary documents there.

Within that assumption, an operator binds the named tenant to HTTPS
identifiers on that exact origin, including client and entity IDs.
For service metadata it also vouches for same-origin endpoints and
keys at those endpoints only when it controls the tenant assignment
of the metadata, endpoints and key source. An operator MUST verify
those assignments before publishing. A tenant-editable document, a
shared hostname alone or a matching DNS suffix is insufficient.

For an off-origin identifier, including a different subdomain, or a
non-HTTPS identifier, require independent evidence of the exact
binding. Apply stricter service rules where specified. In particular
a workload introduction cannot establish a workload tenant binding.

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

An authenticated management record can supply these bindings except
where a service requires stronger evidence. For SAML migration and
ID-JAG on SAML, both parties MUST apply {{saml-binding}}.

### SAML Publisher Binding {#saml-binding}

Use the peer origin and tenant verified and saved when establishing
the SAML connection ({{saml}}). If either was absent at establishment,
the only alternative is the following authenticated metadata binding.
A later administrator entry, a link or a fresh direct exchange cannot
supply or replace this evidence for an existing connection.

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

The element requires `origin` and `tenant`. It applies only to its
enclosing entity. Accept it only from one of these sources:

* Metadata fetched from the exact HTTPS metadata URL trusted for
  this entity when the connection was established. Use the saved URL,
  never a URL from this exchange. Do not follow redirects for this
  proof. Apply any signature requirements of the original record.
* Metadata whose signature covers the selected entity descriptor and
  extension, verified under a key authorized for metadata at setup
  or a federation authority then trusted for that entity. Such an
  authority is a federation metadata signer whose verification key
  and entity scope the verifier already holds for this connection.
  A certificate supplied by the new document is insufficient.

Verify metadata validity, freshness, entity identifier and role
({{SAML2-METADATA}}). Require one binding for the selected entity and
one unambiguous match to the existing connection and tenant. Reject
conflicts with saved values. A shared entity without evidence specific
to the intended tenant cannot supply this binding. Preserve the
evidence and pin the verified values. Never retrofit a publisher by
editing the record, replacing its metadata URL or uploading unsigned
metadata. An `OpenIDProvider` hint (Sections 3.2 and 3.3 of
{{SAML-MIGRATION}}) does not suffice.

If neither source nor an original verified binding is available, stop.
The parties can set up a new connection independently, without linking
existing accounts or authorizing grants on the old connection.

## Local Approval {#approval}

These are local controls. Each party MUST check the actor's authority
for the tenant, service and action, including publication, approval,
policy changes and withdrawal. Before approval it presents the
verified peer origin, both tenant identifiers,
the service, all relevant identifiers and endpoints, and any distinct
issuer and tenant to an authorized administrator. Local policy can
make the decision automatically only when it covers all these terms.
A party approves the service as a whole or declines it.

An introduction requires a separate delegation naming the introducer
origin and tenant, service, recipient tenant, exact authorization
server and exact workload issuer, with the permitted workload tenant
scope. It never confers a further right to delegate. Sign-in authority
alone is insufficient.

A failed check stops local installation. To the authorized operator,
report the reason, such as an invalid link or document, expired link,
failed fetch, wrong origin or tenant, digest mismatch, insufficient
anchor evidence, unsupported terms, missing authority or configuration
conflict. Do not reveal another tenant's data or a link secret.
There is no remote error callback.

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

For API services, `authorization_server` is the exact HTTPS issuer
identifier of the application's resource authorization server. The
application checks that it serves the requesting tenant. The publisher
MUST check the binding under {{origin}}. For another origin, require
an existing trusted mapping of application origin, application tenant
and exact authorization server, or have an authorized administrator
verify those three values with the known customer contact through
an independent channel and record the confirmation. The request alone
cannot establish this mapping. In the examples Payroll's API server
at `https://as.payroll.example` requires this separate check.

## Issuer Metadata {#issuer-metadata}

Verify authority over the exact issuer and tenant under {{origin}}
and the applicable service rules. For OpenID Connect use Section 4
of {{OIDC-DISCOVERY}}. For WAG and ID-JAG first use Section 3 of
{{RFC8414}}. Only an HTTP 404 permits fallback to OpenID Connect
Discovery. For issuer `https://login.example/acme`, the respective
paths for the two attempts are:

~~~
/.well-known/oauth-authorization-server/acme
/acme/.well-known/openid-configuration
~~~

Require an exact metadata `issuer` match and an HTTPS `jwks_uri`.
Reject malformed metadata or a mismatch without fallback. Obtain
issuer keys only from that authenticated source. This profile requires
metadata even for WAG. Directly entered keys and independently
supplied key set URLs allowed by Section 6.1 of
{{I-D.carleton-workload-authz-grant}} are outside this exchange.

## First Sign-In with SAML {#saml}

Each side provides the HTTPS URL of its SAML metadata in
`metadata_uri` and its exact SAML entity identifier in `entity_id`.
The application describes its service provider. The publisher
describes its identity provider. Neither party needs an OAuth issuer
for this service.

Each side MUST validate the peer's metadata ({{SAML2-METADATA}}),
select exactly the named entity and role, and verify the entity,
endpoints and keys for the peer tenant under {{origin}}. For an
independent binding require an authenticated federation record
or a previously verified mapping of those exact values. Merely
copying a public certificate does not establish control of an entity.
Reject a conflicting or ambiguous record, including a manual one.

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

The publisher's `issuer` identifies the OpenID Provider. Validate
discovery and ID Tokens under {{issuer-metadata}} and {{OIDC-CORE}}.
For every paired client the provider MUST include the `tenant` claim
of Section 2.2 of {{OIDC-ENTERPRISE}} in every ID Token. Require the
stable identifier equal to the answer's `tenant`, even for a dedicated
issuer. The generic values `personal` and `organization` cannot identify
a paired tenant. The application MUST reject a missing or mismatched
claim. Issuer, client identifier and tenant MUST select one connection.

### Upgrading SAML to OpenID Connect {#migration}

The optional `saml` object requests migration of a particular
connection. It contains `idp_entity_id`, `sp_entity_id` and `acs_url`,
the exact identifiers and one registered assertion consumer service
location from the application's record. Both parties MUST resolve
these values and the verified tenants to one active SAML connection.
Both MUST use that connection as an anchor under {{saml-binding}}.
An ordinary new sign-in registration cannot link old accounts.

The application MUST confirm continuity of the SAML operator under
Section 12 of {{SAML-MIGRATION}}. The OpenID issuer MUST be on the
verified publisher origin and bound to the original provider tenant
under {{origin}}. An introduction cannot substitute for this proof.
The publisher verifies the client and its endpoints under {{oidc}}
and requires the client's origin to equal the origin of `acs_url`.
Refuse migration if any check fails.

The parties install OpenID Connect alongside SAML. The resulting
client is a Migrated Client under Section 8 of {{SAML-MIGRATION}}.
The OpenID Provider MUST include the SAML NameID in `sub_id` in every
ID Token for that client. The parties MUST follow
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

Only a direct exchange with the workload provider can establish
a registration. An introduction is optional.

1. If an introducer answers, check the delegation in {{approval}}
   against the exact issuer, selector and request. Its answer is a
   suggestion. It MUST NOT create, reserve, replace or block any
   registration. Discard it on mismatch.
2. Use {{direct}} to verify the workload provider and its tenant.
   The provider MUST publish from the origin of the exact workload
   issuer. If starting from an introduction, make a fresh request
   to that provider for the same application origin, application
   tenant and authorization server. Record the proposed issuer and
   selector locally for comparison. Otherwise start here with a
   single request.
3. The workload provider verifies the application, tenant and server
   and obtains approval in its own tenant. It MUST derive the exact
   issuer and any selector from its own authenticated record for
   that tenant. It confirms the assignment to this recipient by
   answering the request under {{answer}}. A selector value can
   differ from the provider's local tenant identifier.
4. The application MUST verify the direct answer under {{accept}},
   including its binding to this fresh request, the provider tenant
   and the issuer's authority under {{origin}}. Verify issuer metadata
   under {{issuer-metadata}}. For an introduction also require the
   same issuer and the same selector (both absent or identical claim
   and value), and recheck the delegation. Reject a mismatch. Never
   accept an introduction as confirmation, even if a grant carries
   `aud_tenant`.

This check prevents an administrator of another application tenant
from claiming a customer's workloads by naming that customer's
selector first (Section 10 of {{I-D.carleton-workload-authz-grant}}).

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
one registration leaves the others in place. A direct registration
can proceed even while an introduction for the same issuer and
selector awaits confirmation.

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
record. On SAML both MUST use {{saml-binding}}. The answer's issuer
MUST be on the origin verified for that identity provider and bound
to its original tenant under {{origin}}. A later administrative
association cannot authorize an issuer for this connection.

The publisher records the server as audience and the application
tenant as recipient, initially with issuance disabled. The application
imports the answer and records the trusted issuer and tenant for that
audience and recipient. Before enabling issuance, the publisher MUST
have an authorized administrator confirm the import with the known
application administrator, matching the request digest, tenants and
audience. Recheck the active connection and conflicts at enablement.
An abandoned setup cannot issue grants. No receipt message is needed.

Apply {{I-D.ietf-oauth-identity-assertion-authz-grant}}. Section 3.1
of that draft conditions the tenant claims on deployment. This
profile requires both claims on every paired grant. The issuer MUST
set `tenant` to the answer tenant and `aud_tenant` to the request
tenant. The application MUST match both claims, `iss` and `aud` to a
single active mapping. Deployments unable to supply both identifiers
cannot use this profile.

The grant's REQUIRED `client_id` identifies the calling client at the
resource authorization server. The issuer MUST use the independently
established mapping in Section 5.1 of that draft and refuse issuance
when it cannot identify that client. The OpenID Connect identifier
`connection.client_id` selects the sign-in subject mapping. It does
not establish the calling client's identity. Pairing confers no API
permissions.

For OpenID Connect the issuer supplies the `sub` it uses for the
sign-in client. For SAML both parties apply {{nameid}}.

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

Apply {{approval}} to local changes. A party MUST NOT take ownership
of independently managed configuration. Confirming an exact match
under {{binding}} reuses one record. Reject any setup or change that
would allow a single assertion to match more than one tenant or
service configuration. Include manual and suspended records. Check
again at commit. At use, reject an ambiguous match.

On metadata refresh a party MUST update only keys under the same
verified authority. Repeat all origin, endpoint and conflict checks.
Pin the approved identifiers, publishing origins, tenant assignments,
selectors, metadata and key set URLs, redirect URIs, assertion consumer
service locations and other service endpoints. Reject a refresh
changing any of those values, even if it also rotates keys. Never use
an expired or revoked key on the strength of the previous configuration.
Obtaining evidence under {{saml-binding}} does not change the original
connection's identifiers or endpoints.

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

Payroll tenant `P42` serves requests from `https://payroll.example`.
Acme's directory tenant `A17` serves answers from `https://login.example`
except where the build platform answers directly. The publishers
independently confirmed that `https://as.payroll.example` serves
Payroll tenant `P42`. Each path below follows its corresponding
origin without a separating space. The illustrations use deterministic
link secrets for reproducibility. A deployment uses fresh random
values. Request bodies below use LF between lines and no final LF.

## First-Time Setup

Two administrators use {{manual}} and verify origins and tenants
against Acme's onboarding records. Payroll publishes the request. Acme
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

An administrator selects "Configure Payroll" in Acme's catalog.
Payroll has no OpenID Connect client at Acme yet. The catalog
submits this launch form to Payroll. In the form examples, join
the body lines without whitespace. Other headers are omitted.

~~~
POST /.well-known/tenant-pairing HTTP/1.1
Host: payroll.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 71

issuer_hint=https%3A%2F%2Flogin.example&tenant=A17&service=oidc_sign_in
~~~

Payroll uses its usual sign-in discovery to select SAML independently
of the hints. After sign-in the administrator confirms the displayed
account and tenant `P42`. Payroll obtains the publisher origin and
`A17` from the saved SAML connection. Acme previously recorded
`https://admin.payroll.example` as a console for Payroll's document
origin. Both parties recorded browser support during onboarding.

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

Payroll's console submits the request link. Acme stages it without
fetching the document.

~~~
POST /.well-known/tenant-pairing HTTP/1.1
Host: login.example
Origin: https://admin.payroll.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 97

request_uri=https%3A%2F%2Fpayroll.example%2F.well-known%2F
tenant-pairing%2FICEiIyQlJicoKSorLC0uLw
~~~

An authenticated administrator at Acme chooses to review the
request for `A17`. Acme checks the console binding and matches the
document origin to the SAML connection before fetching. It verifies
the request and shows Payroll tenant `P42` beside Acme tenant `A17`.
After approval the browser returns the answer link.

~~~
POST /.well-known/tenant-pairing HTTP/1.1
Host: payroll.example
Origin: https://login.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 151

answer_uri=https%3A%2F%2Flogin.example%2F.well-known%2F
tenant-pairing%2FMDEyMzQ1Njc4OTo7PD0-Pw&
request_hash=ivtp44IwJtgN8bjWnJ9lsJFudA6IKN6wHSOuSC1g_3k
~~~

Payroll stages the return. The original session has expired.
The same administrator signs in again and continues for `P42`.
Payroll checks the account, tenant, request and publisher before
fetching the answer and verifying the digest. The administrator
reviews the issuer and confirms installation.
Payroll tests account continuity before changing the sign-in route.

## Introducing an Independent Workload Issuer

Payroll has authorized directory tenant `A17` to introduce Acme's
workload tenant at exactly `https://build.example` for `P42` at
`https://as.payroll.example`. The following answer proposes
`org=B9`. It reserves nothing.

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

Payroll verifies the build account independently and requests
confirmation directly from the build platform. A customer starting
without an introduction begins here.

Request at `/.well-known/tenant-pairing/gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaX`

~~~ json
{
  "tenant": "P42",
  "publisher": "https://build.example",
  "publisher_tenant": "B9",
  "service": {
    "type": "wag",
    "authorization_server": "https://as.payroll.example"
  },
  "expires_at": 1800173100
}
~~~

The operator of `https://build.example` verifies Payroll and derives
`org=B9` from its record for the approving tenant. It serves this
answer at that origin.

Answer at `/.well-known/tenant-pairing/mJmam5ydnp-goaKjpKWmp6ipqqusra6v`

~~~ json
{
  "request_hash": "58j3Kpq7hl1xPfA4fbbegbtnjvGXcvOOCXMB9_wQZl4",
  "tenant": "B9",
  "service": {
    "type": "wag",
    "issuer": "https://build.example",
    "selector": {
      "claim": "org",
      "value": "B9"
    }
  },
  "expires_at": 1800173040
}
~~~

Payroll verifies this second digest, the provider, tenant and
selector before registering the issuer. An answer for `P42` cannot
confirm a request from `P99`. Only the workload issuer's keys can
verify the grants.

## Adding ID-JAG After Migration

Now Acme is an established provider for administrator sign-in.
Acme can open Payroll's setup page through third-party initiated
login. This example shows the GET request with line breaks added
for display. Payroll has configured this exact target.

~~~
GET /initiate-login?iss=https%3A%2F%2Flogin.example&
target_link_uri=https%3A%2F%2Fpayroll.example%2Fadmin%2Fpairing
 HTTP/1.1
Host: payroll.example
~~~

After OpenID Connect authentication, the administrator selects
`P42` and requests ID-JAG. Payroll uses the same two link forms as
in the previous sign-in example.

The sign-in client from the second exchange now supplies the subject
mapping. The API audience is distinct from that client. Removing
SAML leaves this mapping intact. Removing the OpenID Connect client
ends it locally. After Payroll imports the answer, Acme's administrator
confirms that import before enabling issuance.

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

## Browser Sessions {#browser-security}

A POST under {{browser}} only stages fields for review. It MUST NOT
fetch a document, publish, approve, import or cancel anything. A
cross-site POST can arrive without login cookies. The receiver MUST
isolate each submission, including concurrent tabs, and bind the
staged fields and received `Origin` to the submitting browser with
a short-lived, unpredictable, single-use handle.

For example, retain the fields on the server. Return a 303 to a
local review page with a fresh submission identifier in its path.
Set a distinct `__Host-` cookie for that identifier containing the
random handle, with `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax`,
a short lifetime and no `Domain`. On the local page verify the
cookie and atomically redeem the handle into a private review for
that browser. Clear the cookie. Preserve the review locally through
login if needed. Missing, expired or reused handles MUST fail
without affecting the underlying request.

Before fetching a link or applying staged values, the receiver MUST
require an authenticated, authorized local action protected against
cross-site request forgery. Prevent framing of setup and approval
pages. The handle binds only the staging step. Check the account,
tenant and peer independently under {{passing}}.

Use `Cache-Control: no-store` and `Referrer-Policy: strict-origin`
on handoff pages. Exclude third-party resources. Encode untrusted
values as data. Never forward a form body through a redirect, put
link secrets or handles in navigation URLs or send them through a
login flow. Apply {{fetch}} to the server's subsequent GETs.

## Fetching Documents {#fetch}

Every server fetch, including documents, metadata, key sets and
refreshes, MUST use HTTPS and validate the server certificate and
host. The verifier MUST check the destination against local policy
before connecting. For an administrator-supplied link, confirm the
intended origin before retrieval. Do not send cookies, bearer tokens
or other ambient credentials.

Reject redirects for setup links and for the original metadata URL
used as evidence in {{saml-binding}}. For other metadata and key sets
a fetcher MAY follow up to three HTTPS redirects within the original
origin when the underlying specification permits. Before each hop
repeat all destination, origin and address checks. A redirect never
updates a pinned URL.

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
authorized the registration. Require direct confirmation at setup
and check delegation for any introduction. Verify issuer, audience,
tenant, signature and permissions at use. Never use a setup link or
digest as an API credential. Never use a SAML certificate to verify
an OAuth token on the strength of this exchange.

## Interrupted Setup {#interrupted}

A publisher's decision can precede the application's decision.
Before issuing anything, the publisher MUST independently verify
the intended recipient and enforce normal client and user policy.
ID-JAG requires confirmation of import ({{id-jag}}). Sign-in has
no such step and a workload answer enables no issuance. A GET,
including one made by a link previewer, never signals readiness.

A withdrawn document cannot recall a copy already retrieved. Recheck
expiry, local cancellation, authority and conflicts immediately before
committing. If approval is delayed, fetch the document again and
require the same bytes. Treat an unavailable peer as a failed read,
never as evidence of withdrawal of an installed service.

# Privacy Considerations

Anyone possessing a live link can read its document. Exchange links
only through the protected browser handoff or confidential channels
between intended administrators.
Do not embed user identifiers, keys, credentials or shared secrets
in the documents. Use opaque tenant identifiers where possible.
Servers MUST redact link secrets from logs, analytics and diagnostics.
Redact form bodies as well. Never navigate to a document link.
Interfaces SHOULD display the peer and tenant without the secret.

Keep only the configuration and evidence needed to administer the
service. After expiry, discard link secrets and unneeded copies.
A digest can support audit correlation but is not transferable proof
of who approved the terms.

# IANA Considerations

This document requests registration of the following well-known URI
under {{RFC8615}}:

* URI suffix: `tenant-pairing`
* Change controller: Karl McGuinness (the author)
* Status: provisional
* Specification document: {{browser}} and {{links}}
* Related information: The bare suffix accepts HTTPS form POSTs
  ({{browser}}). One opaque path segment identifies an HTTPS JSON
  document retrieved with GET ({{links}}).

This document requests registration of
`urn:ietf:params:xml:ns:tenant-pairing` in the IETF XML Registry
under {{RFC3688}}. The registrant contact is the document author.
The namespace identifies the `Publisher` extension in {{saml-binding}}.
No XML schema is provided.

--- back

# Open Questions

* Test browser handoff across separate administrative and document
  origins and measure how often administrators need manual handoff.
* Test the availability of authenticated metadata for older SAML
  deployments and the impact of excluding ambiguous shared entities.
* Evaluate the handoff cost of workload introductions compared with
  going directly to the workload provider.
* Check the exposure of tenant identifiers and the 24-hour link
  lifetime with administrators working in separate consoles.
* Before publication, review the normative dependencies on the
  editor's copy of {{SAML-MIGRATION}} and the individual Internet-Draft
  {{I-D.carleton-workload-authz-grant}}. Recheck the referenced sections
  and replace unstable references when published revisions are available.
* The intended status and working group are provisional.

# Acknowledgments
{:numbered="false"}

This document builds on Aaron Parecki's work on SAML connection
migration and the OpenID Foundation's FastFed work.
