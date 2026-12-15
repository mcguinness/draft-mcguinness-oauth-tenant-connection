"""Executable decision examples. OAuth and signature validation are assumed."""

import re
import unittest
from dataclasses import dataclass, replace

from check_examples import OIDC, OVERVIEW, WORKLOAD, examples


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


class Reuse(unittest.TestCase):
    def setUp(self):
        _, results = examples(OVERVIEW)
        self.pair = Pair(**results[0])
        self.client = "payroll"
        self.app = LocalRecord(self.pair, self.client)
        self.publisher = LocalRecord(self.pair, self.client)

    def test_one_pair_independent_permissions(self):
        for side in (self.app, self.publisher):
            self.assertFalse(side.services)
            side.commit(side.approve(self.pair, self.client, "saml", {"saml"}))
            for other in ("scim", "oidc", "workload", "xaa"):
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


class InitialSignIn(unittest.TestCase):
    """A route is any SAML or OIDC configuration a party holds for the pair."""

    @staticmethod
    def may_set_up(routes, peer, terms):
        # Only a route this profile committed with identical terms is reused.
        return all(route == (peer, terms, "profile")
                   for route in routes if route[0] == peer)

    def test_existing_route_blocks_either_protocol(self):
        terms = ("saml", "https://payroll.example/sp/P42")
        committed = ("A17", terms, "profile")
        self.assertTrue(self.may_set_up([], "A17", ("oidc",)))
        self.assertFalse(self.may_set_up([committed], "A17", ("oidc",)))
        other = ("saml", "https://payroll.example/sp/2")
        self.assertFalse(self.may_set_up([committed], "A17", other))
        self.assertTrue(self.may_set_up([committed], "A66", ("oidc",)))
        self.assertTrue(self.may_set_up([committed], "A17", terms))

    def test_manual_route_is_never_adopted(self):
        manual = ("A17", ("saml", "https://payroll.example/sp/P42"), "manual")
        self.assertFalse(self.may_set_up([manual], "A17", manual[1]))
        self.assertFalse(self.may_set_up([manual], "A17", ("oidc",)))


class SharedRecipient(unittest.TestCase):
    def setUp(self):
        details, provider, self.grant = examples(WORKLOAD)
        self.claim = provider["selector"]["claim"]
        self.assertEqual(self.grant, {
            "iss": provider["issuer"], "aud": details[0]["authorization_server"],
            self.claim: provider["selector"]["value"], "aud_tenant": details[0]["aud_tenant"],
        })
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


class WorkloadResumption(unittest.TestCase):
    """A suspended registration returns only through a fresh approval."""

    TERMS = {"tenant": "B9", "aud_tenant": "P42",
             "authorization_server": "https://as.payroll.example"}

    @staticmethod
    def overlaps(a, b):
        # A grant from the same source for the same target could match both.
        return (a["tenant"], a["aud_tenant"]) == (b["tenant"], b["aud_tenant"])

    def approve(self, registrations, client, terms, pairing_active):
        if not pairing_active:
            raise PermissionError
        identical = [r for r in registrations
                     if r["client"] == client and r["terms"] == terms]
        if any(self.overlaps(r["terms"], terms)
               for r in registrations if r not in identical):
            raise PermissionError
        kept = [r for r in registrations if r not in identical]
        return kept + [{"client": client, "terms": terms, "state": "active"}]

    @staticmethod
    def reestablish(registrations):
        # Re-establishing the pairing changes no registration.
        return [dict(r) for r in registrations]

    def test_fresh_approval_replaces_identical_suspended_registration(self):
        suspended = [{"client": "payroll", "terms": self.TERMS,
                      "state": "suspended"}]
        after = self.reestablish(suspended)
        self.assertEqual([r["state"] for r in after], ["suspended"])
        with self.assertRaises(PermissionError):
            self.approve(after, "payroll", self.TERMS, pairing_active=False)
        replaced = self.approve(after, "payroll", self.TERMS,
                                pairing_active=True)
        self.assertEqual(replaced, [{"client": "payroll",
                                     "terms": self.TERMS, "state": "active"}])
        with self.assertRaises(PermissionError):
            self.approve(after, "payroll-2", self.TERMS, pairing_active=True)
        other = dict(self.TERMS, authorization_server="https://as2.example")
        with self.assertRaises(PermissionError):
            self.approve(after, "payroll", other, pairing_active=True)


class SharedSignInValues(unittest.TestCase):
    """Only the values compared at sign-in select a route."""

    @staticmethod
    def add(routes, key, aud_tenant):
        # A key that already selects another application tenant is ambiguous.
        if routes.get(key, aud_tenant) != aud_tenant:
            return False
        routes[key] = aud_tenant
        return True

    def test_oidc_example_table(self):
        _, result = examples(OIDC)
        rows = re.findall(r"^\| (A\d+) \| (P\d+) \| `([^`]+)` \| (Yes|No)",
                          OIDC, re.M)
        self.assertEqual(len(rows), 4)
        routes = {}
        for tenant, aud_tenant, client, allowed in rows:
            key = (result["issuer"], client, tenant)
            self.assertEqual(self.add(routes, key, aud_tenant),
                             allowed == "Yes")

    def test_saml_shared_audience_and_location(self):
        a17 = "https://login.example/saml/A17"
        a66 = "https://login.example/saml/A66"
        audience = "https://payroll.example/sp"
        acs = "https://payroll.example/acs"
        routes = {}
        self.assertTrue(self.add(routes, (a17, audience, acs), "P42"))
        self.assertTrue(self.add(routes, (a66, audience, acs), "P99"))
        # A third route with the same issuer, audience and location.
        self.assertFalse(self.add(routes, (a17, audience, acs), "P77"))
        self.assertTrue(self.add(routes, (a17, audience, acs + "/P77"),
                                 "P77"))


if __name__ == "__main__":
    unittest.main()
