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

Use OAuth issuer `https://idp.example`, issuing tenant `A17`, resource
authorization server `https://as.payroll.example` and recipient tenant
`P42`. Use distinct SAML entity IDs `https://idp.example/saml` and
`https://payroll.example/sp`. Have each party obtain its own tenant
from local configuration. Link one P42 employee account to this
connection. Use a second Payroll tenant on the same server and a second
SAML connection in P42 to check isolation.

Start each case independently. Unless a row says otherwise, the SAML
connection selects one active record, both parties support `id_jag` on
`saml2`, and both administrators have authority to approve it. For
cases that need an active approval, first complete case 4. Run the
optional cases when the implementation supports the stated setup.

| Case and preconditions | Expected result |
| --- | --- |
| 1. Send `create` with a connection reference that matches two active records. | The identity provider returns `invalid_request` before approval. |
| 2. Optional. Configure support for a service on another connection type only. Send a complete proposal for that service on SAML. | Expect `invalid_request`. Check whether `error_description` identifies the service and `saml2`. |
| 3. Optional. With no automatic approval policy, give the identity provider administrator permission to manage SAML only. Submit a valid request from Payroll. | That administrator cannot approve ID-JAG or set a policy to approve it. |
| 4. Start without an ID-JAG approval or conflicting configuration. Request both capabilities, approve the service and collect the Pairing Token. | Both parties activate one approval. SAML sign-in continues. |
| 5. With an active approval, issue a grant for the linked employee with `iat` later than the Pairing Token's. Present it to Payroll. | The grant has `iss=https://idp.example`, `aud=https://as.payroll.example`, `tenant=A17`, `aud_tenant=P42` and `sub_id.issuer=https://idp.example/saml`. Payroll resolves the same account as SAML sign-in in P42 only. |
| 6. Drop the first successful collection response after approval. | A new `collect` for the same request within 24 hours recovers the terms without creating another approval. |
| 7. Suspend the SAML connection at Payroll after activation, then re-enable it. | Payroll stops accepting grants during suspension and can resume under the surviving approval. |
| 8. Optional. With an active approval, grant an administrator approval permission but withhold withdrawal permission. Attempt direct withdrawal. | The approval remains active and the party sends no `delete`. |
| 9. Withdraw the active approval with withdrawal permission, once from each side in separate runs. | After delivery of `delete`, issuance and acceptance stop. SAML sign-in still works. Retrying `delete` is harmless. |
| 10. Remove support for `id_jag` on `saml2` after approval but before the first eligible `collect`. | The identity provider enters Failed and returns `invalid_grant`. Payroll enters Removed and sends `delete`. Neither side enables ID-JAG. |
| 11. Request ID-JAG on a connection that supplies only transient NameIDs. | The identity provider rejects `create` with `invalid_request` before approval. |
| 12. Run case 4 with a 2048-bit RSA signing key, then with a P-256 signing key. | The application verifies the Pairing Token using `RS256` and `ES256`, respectively. |
| 13. During rollover, trust two signing keys of the same type. Sign with the second. Repeat with `kid` missing, unknown and pointing to the first. | The application verifies with the second key in all three runs. |
| 14. With an active approval, present otherwise valid signed grants with a different `sub_id.issuer`, a different `sp_name_qualifier`, or a NameID linked only to the second connection. | Payroll returns `invalid_grant` in each run, even if `sub` identifies a local account. |
| 15. Give Payroll an RSA signing key and an encryption-only key. In separate runs, send a Pairing Token signed with `PS256` and one signed with the encryption-only key. | Both checks fail. Payroll removes the request and sends `delete`. |
| 16. Use a signing certificate outside its validity dates with the same key still in the SAML record. | Payroll applies the same date checks as for assertions on this connection. A certificate excluded by that policy cannot verify the token. |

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

