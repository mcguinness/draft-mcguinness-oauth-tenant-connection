<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Pairing for Identity Services

This is the working area for the individual Internet-Draft, "Tenant Pairing for Identity Services".

Payroll can set up sign-in for a new customer, use a SAML relationship
to add OpenID Connect, or register an independent workload issuer.
The [draft](draft-mcguinness-tenant-pairing.md) defines one exchange
for all three. An ID-JAG example shows how to reuse the resulting
sign-in mapping for API access.

## How it works

1. Payroll verifies the publisher origin and tenant, then shares an
   HTTPS link to a request for one service.
2. The publisher reads the request, checks the tenant, approves the
   configuration and returns a link to its answer.
3. Payroll reads the answer, verifies the binding to the original
   request and decides whether to install the service.

An administrator or an existing management channel carries each link.
Both network reads use GET. Retry a lost response at the same link.
Neither link grants access to the API.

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
It checks five request and answer pairs across four scenarios, including
the separate introduction and confirmation, without using the network.
It checks the examples only. It cannot authenticate the operators.

## Interoperability cases

Use separate implementations for Payroll and the publisher, the example
tenant identifiers, fresh secrets and current expiry times. Copy the
request link as text into the publisher's console and the answer link
into Payroll's console. Let the servers perform both GETs. Repeat the
handoff with the build platform if testing an introduction.

On rejection, check that the authorized administrator sees the reason
(invalid link or document, expiry, fetch failure, wrong origin or tenant,
digest mismatch, insufficient evidence, unsupported terms, missing
authority or conflict) without a secret or another tenant's details.

| Scenario | Expected result |
| --- | --- |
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

