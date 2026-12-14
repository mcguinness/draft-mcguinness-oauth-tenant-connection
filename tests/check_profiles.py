"""Executable decision examples. OAuth and signature validation are assumed."""

import unittest
from dataclasses import dataclass, replace

from check_examples import DRAFT, MIGRATION, WORKLOAD, examples


@dataclass(frozen=True)
class Pair:
    application: str
    aud_tenant: str
    issuer: str
    tenant: str


class LocalRecord:
    """One side's pairing. Pending operations remember this record's identity."""

    def __init__(self, pair, client):
        self.pair = pair
        self.client = client
        self.active = True
        self.services = set()

    def approve(self, pair, client, operation, permissions):
        if not (self.active and self.pair == pair and self.client == client
                and operation in permissions):
            raise PermissionError
        return self, operation

    def commit(self, approval):
        record, operation = approval
        if record is not self or not self.active:
            raise PermissionError
        self.services.add(operation)


class Migration:
    """A pending route. A test can look up an account but cannot create a link."""

    def __init__(self, record, connection, issuer):
        self.record = record
        self.connection = connection
        self.issuer = issuer
        self.route = "saml"
        self.tested = False
        self.accounts = {"qualified-Alice": "account-1"}
        self.links = {}

    def stage(self, approval, connection, issuer):
        if approval[1] != "migrate" or issuer != self.issuer or connection != self.connection:
            raise PermissionError
        self.record.commit(approval)
        self.tested = False

    def test_sign_in(self, name):
        if not self.record.active or "migrate" not in self.record.services:
            raise PermissionError
        account = self.accounts.get(name)
        self.tested = account is not None
        return account

    def cut_over(self):
        if not self.record.active or not self.tested:
            raise PermissionError
        self.route = "oidc"


class Reuse(unittest.TestCase):
    def setUp(self):
        _, result = examples(DRAFT)
        self.pair = Pair(**result)
        self.client = "payroll"
        self.app = LocalRecord(self.pair, self.client)
        self.publisher = LocalRecord(self.pair, self.client)
        request, response, saml, sign_in = examples(MIGRATION)
        self.connection = request[0]["connection"]
        original = dict(self.connection, sp_entity_id=saml[0]["sp_entity_id"],
                        idp_entity_id=sign_in["idp_entity_id"])
        self.migration = Migration(self.app, original, self.pair.issuer)
        self.issuer = response["issuer"]

    def approve(self, operation):
        return self.app.approve(self.pair, self.client, operation, {operation})

    def test_one_pair_independent_permissions(self):
        for side in (self.app, self.publisher):
            self.assertFalse(side.services)
            side.commit(side.approve(self.pair, self.client, "saml", {"saml"}))
            for other in ("scim", "migrate", "workload", "xaa"):
                with self.assertRaises(PermissionError):
                    side.approve(self.pair, self.client, other, {"saml"})
            side.commit(side.approve(self.pair, self.client, "scim", {"scim"}))
            self.assertEqual(side.services, {"scim", "saml"})

    def test_each_party_checks_all_qualifiers_and_client(self):
        for side in (self.app, self.publisher):
            for change in ({"aud_tenant": "P99"}, {"tenant": "A66"},
                           {"issuer": self.pair.issuer + "/other"},
                           {"application": "https://other.example"}):
                with self.subTest(change=change), self.assertRaises(PermissionError):
                    side.approve(replace(self.pair, **change), self.client, "scim", {"scim"})
            with self.assertRaises(PermissionError):
                side.approve(self.pair, "another-client", "scim", {"scim"})

    def test_local_disable_cancels_pending_work(self):
        for side in (self.app, self.publisher):
            approval = side.approve(self.pair, self.client, "scim", {"scim"})
            side.active = False
            with self.assertRaises(PermissionError):
                side.commit(approval)
            with self.assertRaises(PermissionError):
                side.approve(self.pair, self.client, "scim", {"scim"})
            with self.assertRaises(PermissionError):
                LocalRecord(self.pair, self.client).commit(approval)

    def test_pending_route_and_read_only_test(self):
        m = self.migration
        before = m.accounts.copy()
        m.stage(self.approve("migrate"), self.connection, self.issuer)
        with self.assertRaises(PermissionError):
            m.cut_over()
        self.assertEqual(m.test_sign_in("qualified-Alice"), "account-1")
        self.assertEqual((m.route, m.accounts, m.links), ("saml", before, {}))
        m.cut_over()
        self.assertEqual(m.route, "oidc")

    def test_pair_alone_does_not_prove_migration(self):
        m = self.migration
        approval = self.approve("migrate")
        with self.assertRaises(PermissionError):
            m.stage(approval, dict(self.connection, acs_url="https://payroll.example/acs/P99"),
                    self.issuer)
        with self.assertRaises(PermissionError):
            m.stage(approval, self.connection, self.issuer + "/other")
        m.stage(approval, self.connection, self.issuer)
        m.test_sign_in("qualified-Alice")
        self.app.active = False
        with self.assertRaises(PermissionError):
            m.cut_over()
        self.assertEqual(m.route, "saml")


class SharedRecipient(unittest.TestCase):
    def setUp(self):
        details, provider = examples(WORKLOAD)
        self.claim = provider["selector"]["claim"]
        self.grant = {"iss": provider["issuer"], "aud": details[0]["authorization_server"],
                      self.claim: provider["selector"]["value"],
                      "aud_tenant": details[0]["aud_tenant"]}
        self.registrations = [self.grant.copy()]

    def eligible(self, grant, target):
        # Only signed claims reach this point. Eligibility still requires local policy.
        return (grant.get("aud_tenant") == target
                and sum(all(grant.get(k) == v for k, v in r.items())
                        for r in self.registrations) == 1)

    def test_shared_recipient_requires_signed_target(self):
        self.assertTrue(self.eligible(self.grant, "P42"))
        self.assertFalse(self.eligible(self.grant, "P99"))
        for member in ("iss", "aud", self.claim, "aud_tenant"):
            with self.subTest(member=member):
                self.assertFalse(self.eligible({k: v for k, v in self.grant.items()
                                                if k != member}, "P42"))
                self.assertFalse(self.eligible(dict(self.grant, **{member: "other"}), "P42"))

    def test_same_source_two_targets_and_ambiguity(self):
        other = dict(self.grant, aud_tenant="P99")
        self.assertFalse(self.eligible(other, "P99"))
        self.registrations.append(other)
        self.assertTrue(self.eligible(other, "P99"))
        self.assertFalse(self.eligible(self.grant, "P99"))
        self.assertFalse(self.eligible(other, "P42"))
        self.registrations.append(self.grant.copy())
        self.assertFalse(self.eligible(self.grant, "P42"))


if __name__ == "__main__":
    unittest.main()
