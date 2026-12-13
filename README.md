<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Pairing for Identity Services

This is the working area for the individual Internet-Draft, "Tenant Pairing for Identity Services".

Acme employees already sign in to Payroll with SAML. To accept Identity
Assertion JWT Authorization Grants (ID-JAGs), Payroll and Acme's identity
provider also need to agree on the API's authorization server, the two
tenants and the identifier that selects the employee's account.

Tenant Pairing lets the parties verify each other through the existing
connection and approve that service independently. Either party
can withdraw ID-JAG while employees continue to sign in. The draft also
defines services for OpenID Connect sign-in, SAML sign-in and workload
issuer trust. Parties without a connection can establish sign-in first.

Status: unsubmitted. Workgroup and category are placeholders; see the
Open Issues appendix.

* [Editor's Copy](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-mcguinness-tenant-pairing)
* [Compare Editor's Copy to Individual Draft](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.diff)


## First interoperability test

Use an independently implemented identity provider and application.
Start with an existing SAML connection that supplies a stable NameID.
[Section 3.1](draft-mcguinness-tenant-pairing.md#implementing-id-jag-over-an-existing-saml-connection-id-jag-saml) lists the
endpoint and key requirements. Record any changes needed to meet them
and any values an administrator has to copy between consoles.

Use issuer `https://idp.example`, issuing tenant `A17`, resource
authorization server `https://as.payroll.example` and recipient tenant
`P42`. Have each party obtain its own tenant from local configuration.
Use a second Payroll tenant on the same server to check isolation.
Run each case from the indicated starting state.

| Case | Expected result |
| --- | --- |
| Request `id_jag` with a connection reference that matches two active records | The identity provider returns `invalid_request` before approval. |
| Request a complete service on a connection type the identity provider does not support for that service | Expect `invalid_request`. Check whether `error_description` identifies the service and connection type. |
| Give an administrator permission to manage SAML only | That administrator cannot approve ID-JAG or set a policy to approve it. |
| Approve both capabilities and collect the Pairing Token | Both parties activate one approval. A subsequent ID-JAG has `iss=https://idp.example`, `aud=https://as.payroll.example`, `tenant=A17`, `aud_tenant=P42` and the SAML NameID in `sub_id`. |
| Present the grant to Payroll | Payroll resolves the same account as SAML sign-in in P42. The grant cannot select an account in the second tenant. |
| Lose the first successful collection response | A new `collect` for the same request within 24 hours recovers the terms without creating another approval. |
| Suspend the SAML connection at Payroll, then re-enable it | Payroll stops accepting grants during suspension and can resume under the surviving approval. |
| Give an administrator approval permission but withhold withdrawal permission | A direct withdrawal attempt leaves the approval active and sends no `delete`. |
| Withdraw the active approval, once from each side in separate runs | After delivery of `delete`, issuance and acceptance under that approval stop. SAML sign-in still works. Retrying `delete` is harmless. |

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

