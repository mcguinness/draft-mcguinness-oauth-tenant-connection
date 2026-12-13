<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Pairing for Identity Services

This is the working area for the individual Internet-Draft, "Tenant Pairing for Identity Services".

Payroll can set up sign-in for a new customer, use a SAML relationship
to add OpenID Connect, or register an independent workload issuer.
The [draft](draft-mcguinness-tenant-pairing.md) defines one exchange
for all three. An ID-JAG example shows how to reuse the resulting
sign-in mapping for API access.

## How it works

1. Payroll publishes one service request and shares its HTTPS link.
2. The publisher reads the request, checks the tenant, approves the
   configuration and returns a link to its answer.
3. Payroll reads the answer, verifies the binding to the original
   request and decides whether to install the service.

An administrator or an existing management channel carries each link.
Both network reads use GET. Retry a lost response at the same link.
Neither link grants access to the API.

The parties verify each other through independent administrator
checks or an existing trusted record. For example, a directory can
introduce a workload issuer only if Payroll has granted that authority
for this customer. Payroll still checks workload grants with the
workload issuer's keys.

This is an experimental, incompatible revision of the unsubmitted
draft. It removes polling, signed Pairing Tokens and remote deletion.
Revocation is local. Removing a document prevents later fetches and
does not retract installed configuration. The other party may need
to remove its configuration separately.

Status: unsubmitted. Workgroup and category are placeholders; see the
Open Issues appendix.

* [Editor's Copy](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-mcguinness-tenant-pairing)
* [Compare Editor's Copy to Individual Draft](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.diff)


## Checking the examples

Run `python3 tests/check_examples.py` with Python 3.9 or newer. It
checks the exact bytes and request digests of the four exchanges in
the draft, including the links between the SAML, OIDC and ID-JAG
examples. It needs no network access.

## Interoperability cases

Use separate implementations for Payroll and the publisher. Start
with the tenant identifiers in the worked examples. Use fresh links
and expiry times for live tests.

| Scenario | Expected result |
| --- | --- |
| First sign-in, no existing anchor | Independently verify both origins and tenants. Only P42 accepts the assertions from A17 for the selected service provider. |
| Use the SAML connection for OpenID Connect | Verify both operator bindings. The employee reaches the original account. A test sign-in does not switch production traffic. |
| Substitute an unverified OpenID Provider hint | Migration fails. No account is linked and SAML keeps working. |
| Introduce the build platform via A17 | Only a delegation covering the service, server, issuer and tenant allows registration. Only grants from the approved issuer for B9 match. |
| Register the same workload issuer directly in a fresh installation | The workload operator answers for B9. No workforce connection is required. |
| Add ID-JAG on the new OIDC connection | Payroll resolves the sign-in client's subject in P42. Retiring SAML preserves that mapping. |
| Drop either GET response or submit an answer twice | A retry while live returns identical bytes. Imports create at most one local configuration. |
| Modify a request, answer for the wrong tenant or swap answer links | Reject the import. An earlier installation remains unchanged. |
| Cancel before import, then try a previously fetched answer | Local cancellation prevents installation. The publisher can independently remove any unused client. |
| Withdraw workload trust at Payroll | New grants under that registration fail. Other registrations and sign-in continue. |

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

