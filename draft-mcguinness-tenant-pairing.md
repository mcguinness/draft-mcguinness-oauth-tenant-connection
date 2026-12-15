---
title: "OAuth 2.0 Tenant Pairing"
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
 - OAuth

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  RFC3986:
  RFC6749:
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

informative:
  RFC6750:
  FASTFED:
    title: "FastFed Core 1.0 - draft 03"
    target: "https://openid.net/specs/fastfed-core-1_0.html"
    author:
      - ins: D. McAdams
        org: Amazon
    date: 2020-10-07

--- abstract

Tenant Pairing uses OAuth to record that two specific tenants at
different providers belong to the same customer. Either party can
initiate setup. Both parties approve the exact pair. A later operation
can reuse the verified relationship, but requires its own authorization.
Either party can disable further use locally.

--- middle

# Introduction

Acme uses Payroll tenant P42 and identity provider tenant A17.
After establishing that relationship once, Acme can request SAML
sign-in and later authorize provisioning on the same pairing.
Each approval concerns one operation, except that a new pair and its
first operation can be approved together ({{combined}}). The
administrators who approve the pairing and each operation may differ.

Section 7.2 of {{FASTFED}} combines establishing a federation with
configuring services. This protocol separates three decisions.

| Decision | Authority |
| --- | --- |
| Can this client represent P42? | Publisher's client policy |
| Do P42 and A17 belong to Acme? | Both parties, at pairing |
| May this client perform this operation for this pair? | Both parties, under the applicable profile and current policy |

The core defines a pairing operation and the checks to reuse its result.
It defines no capability negotiation, service configuration format,
user identity mapping or synchronized teardown. A pairing grants no
sign-in, provisioning, workload token issuance or service API access. FastFed is a design
precedent. Existing FastFed handshakes are unchanged.

## Applicability

The application uses a confidential OAuth web client. The publisher
operates an authorization server (AS) and a protected resource. Start
with trusted operator information and an exact AS issuer. This protocol
does not discover a peer from an email address or domain.

One administrator with authority on both sides completes each exchange
in one browser. The local accounts can differ. No administrator handoff
is defined. Either side can invite the other to start ({{start}}).
The OAuth roles stay fixed.

A first setup for a new customer assumes that the publisher has already
authorized the application's client, either for that application tenant
or, by the application operator's designation, for every tenant the
operator assigns ({{client}}). A publisher can then admit an application
once and serve many of its customers without configuring each tenant
pair in advance.

# Roles and Conventions

{::boilerplate bcp14-tagged}

A **pairing** is a durable association of two qualified identities.
For example, the following two rows identify one pair.

| Role | Assigning authority | Tenant |
| --- | --- | --- |
| Application | `https://payroll.example` | `P42` (`aud_tenant`) |
| Publisher | `https://login.example` | `A17` (`tenant`) |

The application authority is its verified HTTPS origin from {{client}}.
The publisher authority is the exact verified AS issuer, including any
path. Each MUST control its tenant namespace and use stable identifiers
that it does not reassign. A deployment sharing an origin across
independent application operators without a unique authority cannot use
this profile. An issuer, client identifier or hostname alone is
insufficient. The setup token's audience is the protected resource.

Use the application HTTPS origin with lowercase host, no path or
trailing slash and no default port. Preserve the exact issuer string.
Both parties MUST bind transactions, approvals and stored relationships
to all four values. Each MUST retain an opaque local reference, status,
evidence, authenticated client binding and audit record. Local
references never travel on the wire.
Neither a reference nor knowledge of the tuple authenticates a caller.

# Before Authorization {#before}

## Identify the Customer {#customer}

Each party MUST independently verify the peer operator, its exact
HTTPS origin and its authority for the proposed relationship. The
application takes the publisher's exact AS issuer from its own policy,
never from a browser parameter alone. The publisher verifies the client
and the application tenants it may represent ({{client}}).

## Evidence for Pairing {#evidence}

Before accepting a pairing, each party MUST independently verify that
the two tenants belong to one customer. The application completes this
check before PAR and the publisher before approval. Section 2.1 of
{{RFC9126}} allows a publisher to complete checks requiring administrator
interaction at authorization. Each party uses one of the following.

Federation:
: An existing verified federation relationship between the two
  tenants, within its original scope.

Onboarding record:
: A customer onboarding record, or confirmation from a known
  administrator reached through previously verified contact details,
  obtained independently of any setup attempt for this pair.

First contact:
: A new relationship, where the party holds neither of the above for
  these two tenants. The party verifies, outside this exchange, that the
  peer's tenant belongs to the customer: through a contact for its own
  tenant whose details it verified before this request, who is shown the
  peer operator and tenant identifier and checks them with that operator
  without using the initiating browser, or through an enterprise
  directory, other than the peer, that it trusts to identify the peer's
  tenant. Identifiers supplied by the client or the browser never suffice. A
  party can rely on an earlier confirmation in a later transaction only
  for the same two operators, publisher issuer, tenant identifiers and
  pairing purpose, and only while local policy still accepts it. Such a
  confirmation remains first-contact evidence and never becomes an
  onboarding record.

First contact concerns the requested pair of tenants. A relationship
that either tenant already has with a third tenant does not preclude
another, since one customer can hold several tenants at a party, for
subsidiaries or regions, for example. A party MUST stop the setup if
evidence it verified independently contradicts the correspondence, such
as a record that assigns the peer's tenant to another customer. The
application sends no PAR, redeems no code and installs nothing. The
publisher rejects the request ({{errors}}).

## Administrator authentication {#authentication}

For pairing and where a profile requires it, both parties MUST
authenticate the administrator afresh, regardless of evidence.
Afresh means after the party's part of this setup began, when the
administrator selected the operation at the application or when the publisher
accepted the pushed request, and not from an earlier session. Single
sign-on counts only if the identity provider serving that login
reauthenticates the administrator after that point and the party
verifies it, for example with `max_age` and the returned `auth_time`
(Section 3.1.2.1 of {{OIDC-CORE}}).

FastFed {{FASTFED}} likewise has each provider authenticate the
administrator, verify their authority and obtain explicit confirmation
before federating (Sections 7.2.1.1, 7.2.1.5, 7.2.2.1 and 7.2.2.5).

An operator can attest to a tenant's identifiers and endpoints on
its own origin only when it controls their assignment. A shared host,
tenant-editable metadata or a supplied public key is insufficient.
Independently verify off-origin assignments, including other
subdomains. An OAuth login or an administrator's consent alone never
establishes which two customers correspond.

### First Contact Example {#first-contact}

Acme has used Payroll as `P42` with password sign-in and now deploys an
identity provider that knows it as `A17`. Neither party holds a
federation relationship or record for the other's tenant.

1. Acme's administrator, at Payroll, chooses pairing with
   `https://login.example` for tenant `P42` and enters `A17`. Payroll
   then authenticates the administrator afresh as an administrator of
   `P42`, who confirms both tenants.
2. Payroll asks the security contact it verified for `P42` when Acme
   subscribed whether `A17` at `https://login.example` is Acme's. The
   contact looks up Acme's tenant with the identity provider, not
   through the setup browser, and confirms. Payroll sends PAR.
3. The identity provider authenticates Payroll's client. The identity
   provider's client policy records that Payroll designated the client
   for every Payroll tenant, so it accepts the request for `P42`. It
   authenticates the administrator afresh as an administrator of `A17`
   and asks the contact it verified for `A17` to confirm Payroll tenant
   `P42`, which the contact checks with Payroll, again not through the
   setup browser. The administrator, shown the signed-in account, both
   tenants and the pairing proposal, then approves. Had the confirmation not
   arrived in time, the identity provider would deny with
   `access_denied`. A fresh transaction for the same issuer, tenants and
   operation could rely on a confirmation the contact gives later.
4. Payroll verifies the callback and redeems the code. The publisher
   records the pair. Payroll checks the result, confirms it with the
   administrator and records its own pairing. No login route changes.

## Obtain Metadata for the Trusted Issuer {#discovery}

Retrieve AS metadata for the verified issuer using the well-known
suffix `oauth-authorization-server` (Section 3 of {{RFC8414}}).
For an OpenID Provider, if and only if that request returns HTTP
404, try the same issuer's `openid-configuration` document under
Section 4 of {{OIDC-DISCOVERY}}. Never combine documents or fall
back after a validation failure. For example, the paths for
`https://login.example/acme`, in order, are:

~~~
/.well-known/oauth-authorization-server/acme
/acme/.well-known/openid-configuration
~~~

In either document require an exact `issuer` match, the authorization,
token and pushed authorization request endpoints and these values:

* `authorization_details_types_supported` includes each requested
  type ({{details}}).
* `authorization_response_iss_parameter_supported` is true.
* `code_challenge_methods_supported` includes `S256`.
* `dpop_signing_alg_values_supported` includes an algorithm the client
  supports (Section 5.1 of {{RFC9449}}).
* `token_endpoint_auth_methods_supported` includes `private_key_jwt`,
  and `token_endpoint_auth_signing_alg_values_supported` includes an
  algorithm the client supports.
* `tenant_configuration_endpoint` is the absolute HTTPS URL of the
  protected resource in {{read}}, on the issuer's origin, without
  userinfo, query or fragment.

Use only endpoints from this verified metadata. Pin them for the
exchange. The path `/tenant-configuration` below is illustrative. If a
requested type is unavailable, stop. A generic OAuth grant cannot substitute
for a pairing approval.

## Identify the Application {#client}

Use a client registered with the publisher or an HTTPS Client ID
Metadata Document ({{I-D.ietf-oauth-client-id-metadata-document}}) when
supported. A document lets the publisher obtain client metadata before
the first pairing exists. Client authority and tenant correspondence
are separate checks.

For a document, the publisher MUST verify the client origin before
retrieval, require the exact URL as `client_id`, and require the
redirect URIs and `jwks_uri` on that origin. For a registered client
obtain the application origin from its trusted registration. Scope local
client identifiers to the issuing AS. In both cases verify the exact
redirect URI and key source against the operator's assignments.

A client has authority for an `aud_tenant` value only if the publisher's
record of the client names that tenant or records that the application
operator designated the client for every tenant the operator assigns.
That record is the client's registration or, for a document, the
publisher's client policy. Neither the document nor verification as one
of the operator's clients confers such authority by itself. The
publisher obtains a designation from the application operator through a
channel it authenticates independently of the client, such as partner
onboarding. Reject a client that can act for more than one application
operator. Bind each verified client identifier to exactly one
application authority at a given issuer. An origin or issuer change
requires new pairing.

Where client registration uses `authorization_details_types` (Section 10
of {{RFC9396}}), include each type the client requests in that array.
The server's advertised support alone does not grant client access.
Check the publisher's policy for the authenticated client separately
from tenant correspondence ({{evidence}}).

Authenticate the client at the pushed request and token endpoints using
`private_key_jwt` ({{RFC7523}}, {{OIDC-CORE}}). At both endpoints the
assertion's audience is the publisher's issuer identifier as its sole
value (Sections 4 and 5 of {{RFC10070}}). Use a fresh short-lived
assertion with a unique `jti` for each request. Reject replays. Only
keys trusted for this client may verify the assertion. Never fall back
to unauthenticated access.

# Pairing Proposal {#details}

Use a single object in the `authorization_details` array ({{RFC9396}}),
except when combining the pairing with a profile operation
({{combined}}).
For pairing these are the only members.

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/pair",
    "tenant": "A17",
    "aud_tenant": "P42"
  }
]
~~~

The type above identifies the pairing operation. `tenant` names the
publisher tenant and `aud_tenant` the application tenant. The authenticated
client registration and selected issuer fix the two authorities. Both
sides MUST verify those authorities on every operation. Reject
replacements from the browser. A profile defines a different type for
each independently authorized operation ({{profiles}}).

Require nonempty strings for identifiers and URLs. Compare them exactly
(Section 6.2.1 of {{RFC3986}}). Reject duplicate names, unexpected types,
missing or unknown members and unsupported combinations in details and
results. Compare JSON by value, ignoring object member order. OAuth
envelopes and referenced metadata retain their own extension rules.

# Authorization Code Flow {#flow}

Apply {{RFC6749}} and {{RFC9700}} with the following restrictions.
The browser carries the authorization request reference and code.
Only the servers exchange the result. The example shows establishment.
A separate profile approval uses the same steps with the operation
and result defined by the profile. A combined request ({{combined}})
uses them once for both.

~~~
Payroll                 Administrator                 Publisher
   |<-- Confirm account and tenants -|                    |
   |--- PAR with authorization_details ------------------>|
   |<------------------------------------- request_uri --|
   |--- Redirect ------------------>|--- Authorize ------>|
   |                                |  Review both tenants|
   |<-- Callback -------------------|<-- code, state, iss |
   |--- Redeem code with PKCE verifier ------------------>|
   |<---------------- access_token, authorization_details |
   |--- GET accepted pair with access token ------------->|
   |<-------------------------------------- accepted pair |
   |<-- Confirm installation -------|                     |
   |--- GET accepted pair again ------------------------->|
   |<--------------------------------- same accepted pair |
   |    Install locally             |                     |
~~~

## Start in the Application {#start}

Either administrator console can initiate pairing. A publisher can
invite the administrator to open the application's known setup page.
The application always constructs the proposal and the publisher always
answers it. An invitation carries no authority and cannot select a tenant
or a return URL.

An administrator can open Payroll directly or follow a catalog
link to its local setup page. Where Payroll already uses the
initiating issuer for administrator login, a catalog can use
third-party initiated login (Section 4 of {{OIDC-CORE}}). Require
a known login issuer and an exact preconfigured local
`target_link_uri`. Otherwise use ordinary application login, such
as the existing SAML connection. A launch MUST NOT silently replace
a session or supply the trust decision.

The application MUST authenticate the administrator, afresh where
{{authentication}} requires it, and obtain their positive confirmation of the
signed-in account, both qualified tenants and the operation. A candidate tenant used
to route login requires the same confirmation. Check local authority to
configure that operation. Take the publisher from the application's own
policy ({{customer}}). The publisher tenant can come from a record or
from the administrator. The publisher verifies it at approval.

## Push and Redirect

Send a pushed authorization request (PAR, {{RFC9126}}) with
`response_type=code`, `client_id`, the registered `redirect_uri`, fresh
unpredictable `state`, a fresh PKCE challenge with
`code_challenge_method=S256` ({{RFC7636}}), client authentication, a
`DPoP` header for a key generated for this transaction (Section 10.1 of
{{RFC9449}}) and the JSON array from {{details}} encoded as one form
parameter. Do not request additional permissions, scopes or resources.

Bind the transaction to the initiating browser, administrator, both
qualified tenants, client, redirect URI, verifier and exact terms.
Protect local actions against cross-site request forgery.

The publisher MUST authenticate the client and, before accepting PAR,
check under {{client}} the client's permission for each requested type
and its authority for `aud_tenant`. If either check fails, reject
the request
before approval without disclosing other tenants' data. Validate the
proposal and profile evidence required at PAR. Pin the verified metadata
and recheck it before committing. Stop if terms change. Reject invalid details with
`invalid_authorization_details` ({{RFC9396}}). The publisher MUST reject
authorization requests for these types outside PAR and any attempt to
override pushed terms. Require an S256 code challenge.

Redirect to the verified authorization endpoint with only
`client_id` and the returned `request_uri`, once and before expiry.

## Approve and Return {#approve}

The publisher authenticates the administrator in its own console, afresh
where {{authentication}} requires it. It MUST match the selected tenant to
`tenant`, verify authority for each requested operation and any named
connection, and
establish or verify tenant correspondence under {{evidence}} or {{profiles}}. The
administrator approves the whole request or denies it, having been shown
the signed-in account, the verified application, both qualified
tenants, each
operation, the relevant endpoints and any existing connection. Do not
substitute another tenant. Use OAuth errors, including `access_denied`
for refusal, and never redirect to an invalid URI.

Bind the code to the exact proposal, authorities and decision. Commit
nothing before the code is redeemed. On success or error the application
MUST verify the transaction, `state` and exact expected `iss`
({{RFC9207}}) before acting on the response. Never select a token
endpoint from the callback. Require the same authenticated administrator
and tenant. If the transaction binding is lost, start again.

## Redeem the Code {#redeem}

Before redemption the application MUST recheck its administrator's
authority, the evidence in {{evidence}} if the request proposes a
pairing or the active pairing if it does not, and any profile
requirements ({{profiles}}).
Send `grant_type=authorization_code`, the code, original
redirect URI, client authentication, PKCE verifier and a DPoP proof for
the same key (Section 5 of {{RFC9449}}) to the token endpoint. Redeem
the code once. The publisher MUST check the DPoP proof, including any
nonce, before the code, so that a `use_dpop_nonce` error (Section 8 of
{{RFC9449}}) leaves the code unused for the retry in {{errors}}. Do not
resubmit or change the authorization details. The publisher MUST reject
`authorization_details` in the token request. Before issuing a token the
publisher MUST recheck authority, dependencies and conflicts and commit
its local pairing record, the profile's approved change or, for a
combined request, both, atomically.
Failure MUST leave no partial change. Pairing alone creates no service.

Issue only a DPoP-bound access token with `token_type` `DPoP` (Section 5
of {{RFC9449}}), restricted to the configuration endpoint and the
approved result. The client MUST reject any other `token_type`,
compared case-insensitively (Section 5.1 of {{RFC6749}}). Require
integer `expires_in` from 1 to 300 seconds. Do not issue a refresh token
or grant other access. The token response MUST include the complete
granted `authorization_details` (Section 7 of {{RFC9396}}). The client
MUST reject a missing or changed grant before using the token. Require
the same array by JSON value, in the same order and including every
member. The publisher MUST return the result only at the protected
resource. These types permit no omission or enrichment (Section 7.1 of
{{RFC9396}}). The publisher MUST bind the token to the approved terms,
client, qualified pair and result. The resource can obtain them from a local grant
record.

## Retrieve and Confirm {#read}

Use HTTPS GET ({{RFC9110}}) and send the token only to the pinned
configuration endpoint, with the `DPoP` authentication scheme and a
DPoP proof that includes `ath` (Section 7 of {{RFC9449}}).
For the example in {{details}}:

~~~
GET /tenant-configuration HTTP/1.1
Host: login.example
Authorization: DPoP EXAMPLE_ACCESS_TOKEN
DPoP: EXAMPLE_DPOP_PROOF
Accept: application/json
~~~

The resource MUST validate the token, its audience, expiry, grant and
DPoP proof (Section 7 of {{RFC9449}}). It supports only the DPoP scheme
and MUST reject the token when presented with the Bearer scheme,
answering as to a request without authentication: a `DPoP` challenge
with no error code (Section 3.1 of {{RFC6750}}, Section 7.1 of
{{RFC9449}}). Select the approved result from the grant alone.
Reject caller-supplied selectors. Invalid, expired or withdrawn tokens,
proofs whose key differs from the token's binding and otherwise invalid
proofs get 401 with a `DPoP` challenge carrying the error in {{errors}}.

~~~
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
~~~

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://login.example",
  "tenant": "A17"
}
~~~

For pairing, return exactly these four members derived from the
authenticated application origin, exact issuer and accepted proposal.
The application MUST match all four to the initiating transaction. Each profile
defines its result. Require UTF-8 JSON ({{RFC8259}}), an object except
for the array of a combined grant ({{combined}}), HTTP 200, media type
`application/json` (ignore parameters) and `Cache-Control: no-store`.
Fail closed on any mismatch.

Present the validated result and proposal to the same administrator.
After local confirmation and immediately before installing, repeat
the GET with a new DPoP proof. Require the same result. Check current
authority, cancellation, evidence and conflicts atomically with local
installation. A failed read or check prevents installation. Reads
have no activation effect. On expiry see {{lifecycle}}.

## Errors {#errors}

Use these errors. A code that reaches the final recheck is consumed even
if the grant has become invalid or the publisher cannot commit. Issue no
token on failure. Except after `use_dpop_nonce`, the client MUST start a
fresh transaction to try again ({{lifecycle}}). After `use_dpop_nonce`
at PAR or the token endpoint, retry the same request with a new DPoP
proof for the same key carrying the supplied nonce and a fresh client
assertion. The publisher rejects a reused assertion as a replay.

| Step | Condition | Error |
| --- | --- | --- |
| PAR or token | Client authentication fails | `invalid_client` |
| PAR or token | Invalid DPoP proof | `invalid_dpop_proof` |
| PAR or token | DPoP nonce required or stale (retry) | `use_dpop_nonce` |
| PAR | Client lacks permission for a requested type or authority for `aud_tenant`, invalid terms, evidence or combination, or a profile object with no pairing | `invalid_authorization_details` |
| PAR | Missing S256 challenge, or any scope or resource | `invalid_request` |
| Authorization | Missing pushed `request_uri` or attempt to override pushed terms | `invalid_request` |
| Authorization | Denial, tenant mismatch, missing authority, no accepted evidence of correspondence or contradicting evidence | `access_denied` |
| Token | Invalid code, mismatched redirect URI or verifier, or a recheck invalidates the grant | `invalid_grant` |
| Token | Server failure prevents rechecking or committing the approved setup | HTTP 5xx ({{RFC9110}}) |
| Token | `authorization_details` present | `invalid_request` |
| Resource | Invalid, expired or withdrawn token, or proof key differing from the token's binding | 401 `invalid_token` |
| Resource | Bearer presentation | 401 `DPoP` challenge without an error code |
| Resource | Invalid DPoP proof | 401 `invalid_dpop_proof` |
| Resource | DPoP nonce required or stale (retry) | 401 `use_dpop_nonce` |
| Resource | Caller-supplied selector | 400 `invalid_request` |

# Using a Pairing {#profiles}

An operation relying on a pairing MUST resolve the exact qualified
tuple to one active local record at each party, unless the same request
proposes that pairing ({{combined}}). The application checks
before sending a request. The publisher checks after authenticating the
client and before accepting a request. Both recheck at commit. A party
MUST reject an absent, ambiguous, disabled or contradicted pairing.
Never select another tenant by client, host or issuer alone.

A profile specifies the permitted operation, evidence, administrator
rights, authenticated request and result, and effects on existing
configuration, sessions and credentials when pairing is disabled.
An existing authenticated management API can carry an operation if
it binds the two authorities, tenant identifiers and exact terms to
an independently authorized caller and enforces these checks.

Profiles using {{flow}} require a fresh grant with their own
authorization detail type, the same `tenant` and `aud_tenant` members
and any profile terms. The original authenticated client MUST match
the pairing's client binding. Require a new pairing decision to change
that binding. Check client and administrator rights for the operation
separately. At PAR reject with `invalid_authorization_details` a
profile object that has neither an active pairing nor a pairing
proposal in the same request, or that lacks evidence required at that
step. Check the pairing in place of repeating
first contact. A profile can require stronger evidence. Record and
validate the profile result under its own rules. When a profile
requires an operation-specific configuration or credential, issue
it only under that profile's approval. Never accept a token granted for
pairing alone as approval of a profile operation, or a grant without the
pairing object as approval to pair.

For example, after approving sign-in, Acme might authorize a provisioning
client through a separate API. Both decisions can use the same pairing.
Removing provisioning leaves sign-in and the pairing in place. A
workload issuer operated by another provider needs its own pairing.
Accepting an issuer for one purpose never authorizes another purpose.

## Pairing with the First Operation {#combined}

An application that holds no active pairing for the tuple can propose
the pairing and its first profile operation in one exchange of
{{flow}}. The `authorization_details` array then holds exactly two
objects: the pairing object of {{details}} first, then one profile
object with the same `tenant` and `aud_tenant`. Reject any other
combination. A publisher MUST accept this form at PAR for every profile
type it supports. At a publisher that already holds an active pairing
for the tuple, the pairing object is an identical proposal
({{lifecycle}}).

Each party applies the checks for both objects. The pairing object is
subject to every pairing rule, including those for disabled pairings
({{lifecycle}}). The proposed pairing
stands in for an active pairing wherever {{profiles}} or a profile
requires one, including the rechecks at commit. Each object keeps its
own evidence rule, so a profile that requires stronger evidence than
first contact still requires it. At each party the administrator needs
authority for the pairing and for the operation. One fresh
authentication ({{authentication}}) per party covers the exchange, and
one approval page shows both objects. If a check fails for either
object, the whole request fails with the error for that check
({{errors}}).

At redemption the publisher commits the pairing record and the
operation together or not at all. The granted `authorization_details`
holds both objects in request order. The protected resource returns a
JSON array holding the pairing result of {{read}} and then the profile
result. The application validates each under its own rules and, after
the final re-read, records its pairing and installs the operation
together. After a lost token response, the application starts a fresh
transaction with the same `authorization_details`, and each object
follows the rule for an identical proposal ({{lifecycle}}).

A publisher whose policy requires different administrators for the
pairing and the operation denies a combined request at authorization
with `access_denied`. As after any denial, the application does not
retry automatically. The administrators can then use separate
exchanges, as they can whenever local policy calls for separate
approvals.

# Failure and Local Lifecycle {#lifecycle}

Each side keeps at most one active pairing per qualified tuple. The
publisher records acceptance at code redemption. The application records
acceptance only after {{read}}. The parties can therefore temporarily
or permanently differ. Both must be able to review and disable local
records, including ones the peer never installed.

| Event | Action |
| --- | --- |
| Lost PAR response or expired request URI | Start a new transaction |
| Denial or callback mismatch | Stop without local installation |
| Lost token response or server error | Start over with fresh approval. Never replay a redeemed code |
| Interrupted read | Retry with the same live token and a new DPoP proof |
| Expired token | Obtain fresh approval before installing |
| Identical proposal: the same pair, client, type and terms as an active pairing or a committed operation | Recheck authority and evidence, then reuse the existing record after approval. It is not an overlap |

Evidence can change without creating a second record. A retry MUST NOT
adopt unrelated configuration, revive disabled records or change terms.
Return the same result on each read of a live grant. Invalidate
outstanding reads on withdrawal or changes to approved terms.

Either party MAY disable its local pairing at any time. It MUST then
reject new and unfinished operations using it, invalidate local grants
and pending approvals for it, and prevent stale replies from committing.
Bind pending work to the local record instance. On disablement
cancel outstanding work for the tuple, including pairing attempts.
Reject attempts to reuse disabled pairings at PAR. Re-establishment
requires an explicit local decision to allow a new pairing attempt,
fresh approval at both parties and a new reference on the disabled
side. It never revives pending work. No notification or remote
teardown is assumed. A peer may continue local use until it learns of
the change. Profiles specify the fate of installed services.

# Security Considerations

A client permitted to represent many tenants still needs authority for
this tenant and operation every time. A catalog entry, administrator
login, operator-wide client designation or control of a domain alone
cannot establish customer correspondence. A managed service provider
can authenticate successfully for several unrelated customers.

Bind the callback to its initiating browser and administrator. An
administrator who forwards the response can defeat that safeguard.
Check correspondence independently even with fresh authentication.
A contact reached outside the initiating browser adds useful evidence
only if the contact checks with the peer operator. Do not rely on
redisplaying information from the request.

Use HTTPS with certificate and host verification throughout. Before
server requests, verify the destination and actual connection
address against local policy, including after DNS changes. Exclude
private, loopback, link-local, special-use and infrastructure
destinations unless independently provisioned. Never follow
redirects on back-channel requests. Send no ambient credentials.
Bound response sizes, time, decompression and parsing work. Disable
XML external entities and references. Apply these checks on refresh.

Keep client credentials, codes, verifiers, state and setup tokens
out of logs and third-party content. Prevent framing and referrer
leakage on approval and callback pages. Reject stale or replayed
transactions. A setup token MUST NOT be accepted at a sign-in,
workload or management endpoint.

The setup token is sender-constrained with DPoP ({{RFC9449}}), as
Section 2.2.1 of {{RFC9700}} recommends. It lasts at most 300 seconds,
travels only over a back channel to one pinned resource and grants no
other access. Attaching the transaction's DPoP key to PAR also binds
the code to that key (Section 10.1 of {{RFC9449}}).

# Privacy Considerations

PAR keeps tenant identifiers and service terms out of authorization
URLs. Use opaque tenant identifiers. Limit records to approved
terms, evidence and the authorizing accounts needed for audit.
Discard transaction secrets and tokens when no longer needed.
Do not include user or workload lists in configuration.

# IANA Considerations

This document requests one entry in the OAuth Authorization
Server Metadata registry ({{RFC8414}}).

* Metadata Name: `tenant_configuration_endpoint`
* Metadata Description: URL of the protected tenant pairing and profile results resource
* Change Controller: Karl McGuinness
* Specification Document: {{discovery}} and {{read}}

--- back

# Implementation Questions

* Can two independent implementations reuse one pair for sign-in and
  provisioning without a common wire identifier?
* Which deployments need a separate authorization server for setup?
* Choose a permanent namespace for the experimental authorization
  detail types before publication (Section 2.1 of {{RFC9396}}).
