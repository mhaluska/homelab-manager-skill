"""Zabbix plan: lists Zabbix returns in its own order compare as multisets (GitHub issue #246).

    python3 -m unittest tests.test_zabbix_compare -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_zabbix import CFG, INV, FakeZabbix, base_data  # noqa: E402
import zbx_sync  # noqa: E402

CONDS = [{"conditiontype": "22", "operator": "2", "value": "web"},
         {"conditiontype": "24", "operator": "2", "value": ":Linux:"},
         {"conditiontype": "24", "operator": "2", "value": ":KVM:"},
         {"conditiontype": "24", "operator": "3", "value": ":old:"}]


def server_action(conditions, evaltype="1", ops=None):
    # as Zabbix returns it: its own order, formulaid assigned, extra fields
    return {"actionid": "40", "name": "Autoreg Linux", "eventsource": "2", "status": "0",
            "filter": {"evaltype": evaltype, "formula": "", "eval_formula": "A and B and C and D",
                       "conditions": [{**c, "formulaid": chr(65 + i)} for i, c in enumerate(conditions)]},
            "operations": ops or [], "recovery_operations": [], "update_operations": []}


class CompareTests(unittest.TestCase):
    def plan(self, conf_action, server):
        d = base_data()
        d["action"] = [server]
        c = FakeZabbix(d)
        st = zbx_sync.read_state(c, c)
        return zbx_sync.build_plan(CFG, {"objects": {"action": [conf_action]}}, st, INV, admin=True)

    def test_reordered_conditions_give_no_change(self):
        server = server_action([CONDS[3], CONDS[1], CONDS[0], CONDS[2]])
        p = self.plan({"name": "Autoreg Linux", "params": {"filter": {"evaltype": 1, "conditions": CONDS}}}, server)
        self.assertEqual((p.ops, p.errors), ([], []))

    def test_changed_value_still_shows(self):
        server = server_action([CONDS[3], CONDS[1], CONDS[0], CONDS[2]])
        want = [dict(c) for c in CONDS]
        want[2]["value"] = ":LXC:"
        p = self.plan({"name": "Autoreg Linux", "params": {"filter": {"evaltype": 1, "conditions": want}}}, server)
        self.assertEqual([o["changes"] for o in p.ops], [["~ action: filter"]])
        p = self.plan({"name": "Autoreg Linux", "params": {"filter": {"evaltype": 1, "conditions": CONDS[:3]}}},
                      server)
        self.assertEqual(len(p.ops), 1)                     # one fewer is a change too

    def test_duplicates_need_distinct_matches(self):
        self.assertFalse(zbx_sync._multiset([{"a": "1"}, {"a": "1"}], [{"a": "1", "b": "x"}, {"a": "2"}],
                                            frozenset(), ()))
        # a greedy pick of the first fit would fail here: {} fits both, {"b": "2"} only the first
        self.assertTrue(zbx_sync._multiset([{}, {"b": "2"}], [{"b": "2"}, {"b": "3"}], frozenset(), ()))

    def test_custom_expression_keeps_formulaid(self):
        server = server_action([CONDS[1], CONDS[0]], evaltype="3")
        server["filter"]["formula"] = "A and B"
        want = [{**CONDS[0], "formulaid": "B"}, {**CONDS[1], "formulaid": "A"}]
        p = self.plan({"name": "Autoreg Linux",
                       "params": {"filter": {"evaltype": 3, "formula": "A and B", "conditions": want}}}, server)
        self.assertEqual(p.ops, [])
        want = [{**CONDS[0], "formulaid": "A"}, {**CONDS[1], "formulaid": "B"}]
        p = self.plan({"name": "Autoreg Linux",
                       "params": {"filter": {"evaltype": 3, "formula": "A and B", "conditions": want}}}, server)
        self.assertEqual(len(p.ops), 1)                     # which condition is A matters in an expression

    def test_operations_and_their_lists(self):
        ops = [{"operationtype": "4", "opgroup": [{"groupid": "100"}, {"groupid": "101"}]},
               {"operationtype": "6", "optemplate": [{"templateid": "501"}]},
               {"operationtype": "0", "opmessage_grp": [{"usrgrpid": "7"}, {"usrgrpid": "8"}],
                "opmessage_usr": []}]
        server = server_action(CONDS[:1], ops=[{**ops[2], "opmessage_grp": [{"usrgrpid": "8"}, {"usrgrpid": "7"}],
                                                "operationid": "3"},
                                               {**ops[0], "opgroup": [{"groupid": "101"}, {"groupid": "100"}],
                                                "operationid": "1"},
                                               {**ops[1], "operationid": "2"}])
        p = self.plan({"name": "Autoreg Linux", "params": {"operations": ops}}, server)
        self.assertEqual(p.ops, [])

    def test_order_still_matters_elsewhere(self):
        self.assertFalse(zbx_sync._subset({"parameters": [{"name": "a"}, {"name": "b"}]},
                                          {"parameters": [{"name": "b"}, {"name": "a"}]},
                                          zbx_sync.UNORDERED["action"]))


if __name__ == "__main__":
    unittest.main()
