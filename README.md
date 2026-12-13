<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Pairing for Identity Services

This is the working area for the individual Internet-Draft, "Tenant Pairing for Identity Services".

Payroll can set up sign-in for a new customer, use a SAML relationship
to add OpenID Connect, or register an independent workload issuer.
The [draft](draft-mcguinness-tenant-pairing.md) defines one exchange
for all three. An ID-JAG example shows how to reuse the resulting
sign-in mapping for API access.

## How it works

An administrator can start in Payroll or select **Configure Payroll**
in an identity provider's catalog. If Payroll already uses that provider
for administrator login, [OIDC third-party initiated login](https://openid.net/specs/openid-connect-core-1_0.html#ThirdPartyInitiatedLogin)
can open the setup page. Otherwise a catalog can send `issuer_hint`,
`tenant` and `service` to suggest existing records. Payroll uses its
normal sign-in process and verifies new relationships independently.

1. The administrator confirms the signed-in account, Payroll tenant
   and service. Payroll verifies the publisher and publishes its request.
2. The browser posts the link to the publisher. The publisher checks
   the sender and a prior catalog, connection or launch record for
   the selected tenant. Its administrator requests review, then sees
   both tenants before approving.
3. The browser returns the answer link and request digest. Payroll
   checks the original administrator, tenant, publisher and request
   before retrieving the answer. The administrator can sign in again.

A POST to `/.well-known/tenant-pairing` stages the form. Only servers
fetch documents. Link forms come from the document origin or an exact
console origin registered beforehand for that peer. For an unknown
peer, begin a separate manual exchange with independent verification.
Administrators can also copy links as text when working separately.

For a SAML upgrade or ID-JAG on SAML, each party needs the binding
verified at setup or metadata authenticated through the original
connection. Adding an origin to an old record by hand cannot authorize
account linking.

For workload trust, go straight to the workload provider. An authorized
directory can optionally suggest an issuer and tenant first. Payroll
then runs the same exchange with the workload provider. The suggestion
reserves nothing. Only the provider can confirm the mapping.

For ID-JAG, the publisher waits for an administrator to confirm that
Payroll imported the mapping before enabling issuance.

This is an experimental, incompatible revision of the unsubmitted
draft. It removes polling, signed Pairing Tokens and remote deletion.
Revocation is local. Removing a document prevents later fetches and
does not retract installed configuration. The other party may need
to remove its configuration separately.

The draft is unsubmitted. The working group and category are provisional.
See Open Questions in the draft.

* [Editor's Copy](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-mcguinness-tenant-pairing)
* [Compare Editor's Copy to Individual Draft](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.diff)


## Checking the examples

Run `python3 tests/check_examples.py -v` with Python 3.9 or newer.
It checks the OIDC launch, the three form examples and five request
and answer pairs without network access. It does not run a browser
or authenticate the operators.

## Interoperability cases

Use separate implementations for Payroll and the publisher, the example
tenant identifiers, fresh secrets and current expiry times. Run the
upgrade with the registered Payroll console shown in the draft, then
repeat with separate administrators copying links between consoles.
Both runs should install the same configuration. Only the servers
fetch the documents.

On rejection, check that the authorized administrator sees the reason
(invalid link or document, expiry, fetch failure, wrong origin or tenant,
digest mismatch, insufficient evidence, unsupported terms, missing
authority or conflict) without a secret or another tenant's details.

| Scenario | Expected result |
| --- | --- |
| Start at the catalog before OIDC setup | Sign in to Payroll locally or via SAML. Hints can preselect a saved record. Ignore an unknown issuer or tenant even if the user clicks through. |
| Start with OIDC after migration | Authenticate through the known issuer and land on the preconfigured local setup page. Reject a different target or unknown issuer. |
| Start login for another tenant under an existing session | Require an explicit account switch. Confirm the signed-in account and tenant after login even when a candidate tenant selected the client. |
| Receive a request from an unknown application with matching `Origin` | No fetch or approval page. Begin manual verification independently. |
| Receive a link from a separate console | Accept only a previously registered exact origin for that document origin. Reject a sibling host or an origin recorded for another peer. |
| Stage two forms without session cookies | Keep reviews separate. Fail closed on a reused, expired or missing handle. Neither POST fetches a document. |
| GET the bare endpoint or POST a document path | Return 405 with `Allow: POST` or `Allow: GET, HEAD`, respectively. |
| Send a mixed form or repeat a field | Reject before fetching a link. Reject a link form with a missing or mismatched Origin. |
| Exchange two answer links across concurrent tabs | Check the posted digest against the fetched answer. Neither request can install the other's answer. |
| Return after session expiry | Allow reauthentication as the same administrator for P42. Reject a different account or tenant before fetching or consuming the request. |
| Close the browser after publisher approval | Sign in again and resend the original live request link. Return the same answer without creating a second configuration. |
| First sign-in, no existing anchor | Verify both origins and tenants independently. Only P42 accepts assertions from A17 for this service provider. |
| Missing `publisher_tenant` or import in another directory tenant | Reject before reserving the link. A wrong-tenant attempt leaves the valid request available to A17. |
| Upgrade the first connection to OpenID Connect | Verify both saved bindings and require a matching `tenant` and SAML `sub_id`. Test the original account before switching traffic. |
| Upgrade a legacy connection | Accept the tenant-specific binding from the original trusted metadata URL or metadata signed by an originally trusted signer. |
| Supply only an issuer hint, a later administrator entry or a replacement metadata URL | Refuse both migration and ID-JAG on that SAML connection. No account is linked. |
| Introduce the build platform through A17 | Check the exact delegation. No grant matches until the build platform confirms the same issuer and selector for P42 in a fresh exchange. |
| A P99 introducer proposes Acme's `org=B9` | The proposal cannot receive grants or block P42. P42's direct answer cannot confirm P99. |
| Register the build platform directly | B9 approves P42 and the exact API server. Only the workload issuer's keys verify grants. No workforce connection is required. |
| Supply an unverified off-origin API server | Refuse approval until the publisher independently confirms that server for the application origin and tenant. |
| Add ID-JAG on OIDC | Keep issuance off until import is confirmed. Check both tenant claims and resolve the sign-in subject in P42. Removing SAML preserves this mapping. |
| Add ID-JAG on SAML | Require a stable NameID scoped to the approved connection. Reject another connection's subject. |
| Drop a GET response or import an answer twice | Retry returns identical bytes while live. Install at most once. |
| Modify a request, swap answers or import at expiry | Reject the import and preserve earlier installations. |
| Rotate keys, then change a redirect URI or assertion consumer service location | Accept the verified key rotation. Refuse the endpoint change on refresh. |
| Cancel before import, then use a fetched answer | Local cancellation prevents installation. The publisher can remove an unused client. |
| Withdraw workload trust at Payroll | Reject new grants under that registration. Other registrations and sign-in continue. |

## Contributing

See the
[guidelines for contributions](https://github.com/mcguinness/draft-mcguinness-tenant-pairing/blob/main/CONTRIBUTING.md).

The contributing file also has tips on how to make contributions, if you
don't already know how to do that.

## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

Command line usage requires that you have the necessary software installed.  See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).

