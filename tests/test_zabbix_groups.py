"""Zabbix: new host and template groups need the admin token and inherit their parent's rights (GitHub issue #245).

    python3 -m unittest tests.test_zabbix_groups -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_zabbix import CFG, INV, FakeZabbix, base_data  # noqa: E402
import zbx_sync  # noqa: E402


def data():
    d = base_data()
    d["hostgroup"] += [{"groupid": "110", "name": "Home"}, {"groupid": "111", "name": "Home/PVE"},
                       {"groupid": "112", "name": "Home/PVE/LXC"}]
    d["usergroup"] = [
        {"usrgrpid": "7", "name": "homelab-rw", "gui_access": "0", "users_status": "0",
         "hostgroup_rights": [{"id": "110", "permission": "3"}, {"id": "111", "permission": "3"},
                              {"id": "112", "permission": "2"}],
         "templategroup_rights": [{"id": "200", "permission": "3"}]},
        {"usrgrpid": "8", "name": "homelab-ro", "gui_access": "0", "users_status": "0",
         "hostgroup_rights": [{"id": "110", "permission": "2"}], "templategroup_rights": []},
        {"usrgrpid": "9", "name": "Other team", "gui_access": "0", "users_status": "0",
         "hostgroup_rights": [{"id": "102", "permission": "3"}], "templategroup_rights": []}]
    d["user"] = [{"userid": "5", "username": "homelab-ro", "role": {"type": "2"}, "usrgrps": [{"name": "homelab-ro"}]}]
    return d


class GroupTests(unittest.TestCase):
    def plan(self, conf, d=None, admin=True):
        c = FakeZabbix(d or data())
        st = zbx_sync.read_state(c, c if admin else None)
        return zbx_sync.build_plan(CFG, conf, st, INV, admin=admin)

    def test_create_needs_the_admin_token(self):
        p = self.plan({"host_groups": ["Home/PVE/KVM"], "template_groups": ["Templates/Home/Net"],
                       "hosts": {"web1": {"groups": ["Home/PVE/KVM"]}}}, admin=False)
        self.assertFalse(any(o["method"].endswith("group.create") for o in p.ops))   # errors: nothing is saved
        errs = [e for e in p.errors if "needs the admin token" in e]
        self.assertEqual(len(errs), 2)
        self.assertIn("plan --admin", errs[0])
        self.assertFalse(any("don't exist" in e for e in p.errors))
        p = self.plan({"host_groups": ["Home/PVE/KVM"]})
        create = p.ops[0]
        self.assertEqual((create["method"], create["admin"]), ("hostgroup.create", True))

    def test_subgroup_inherits_the_nearest_parent_and_siblings_stay(self):
        p = self.plan({"host_groups": ["Home/PVE/KVM", "Home/PVE/KVM/Win", "Home/Net"],
                       "hosts": {"web1": {"groups": ["Home/PVE/KVM"]}}})
        self.assertEqual(p.errors, [])
        methods = [o["method"] for o in p.ops]
        # order: groups, then rights, then the hosts that move into them
        self.assertEqual(methods, ["hostgroup.create"] * 3 + ["usergroup.update"] * 2 + ["host.update"])
        self.assertEqual([o["target"] for o in p.ops[:3]], ["Home/Net", "Home/PVE/KVM", "Home/PVE/KVM/Win"])
        ug = {o["target"]: o for o in p.ops if o["method"] == "usergroup.update"}
        self.assertNotIn("Other team", ug)                                   # no right on the parents
        rw = ug["homelab-rw"]["params"]
        self.assertTrue(ug["homelab-rw"]["admin"])
        # the full current list (siblings unchanged), then the new groups
        self.assertEqual(rw["hostgroup_rights"][:3], [{"id": "110", "permission": "3"},
                                                      {"id": "111", "permission": "3"},
                                                      {"id": "112", "permission": "2"}])
        self.assertEqual(rw["hostgroup_rights"][3:], [
            {"id": {"$ref": "hostgroup", "name": "Home/Net"}, "permission": "3"},       # from Home
            {"id": {"$ref": "hostgroup", "name": "Home/PVE/KVM"}, "permission": "3"},   # from Home/PVE
            {"id": {"$ref": "hostgroup", "name": "Home/PVE/KVM/Win"}, "permission": "3"}])  # from the new one
        self.assertNotIn("templategroup_rights", rw)
        self.assertIn("+ read-write on Home/PVE/KVM", ug["homelab-rw"]["changes"][0])
        ro = ug["homelab-ro"]["params"]["hostgroup_rights"]
        # read on Home only: Home/Net inherits it, Home/PVE/KVM (nearest parent Home/PVE) doesn't
        self.assertEqual(ro[1:], [{"id": {"$ref": "hostgroup", "name": "Home/Net"}, "permission": "2"}])

    def test_template_groups_and_explicit_rights(self):
        p = self.plan({"template_groups": ["Templates/Home/OS/Extra"],
                       "host_groups": [{"name": "Home/Lab", "rights": {"Other team": "read"}},
                                       {"name": "Home/Quiet", "rights": "none"}]})
        self.assertEqual(p.errors, [])
        ug = {o["target"]: o["params"] for o in p.ops if o["method"] == "usergroup.update"}
        self.assertEqual(ug["homelab-rw"]["templategroup_rights"][-1],
                         {"id": {"$ref": "templategroup", "name": "Templates/Home/OS/Extra"}, "permission": "3"})
        self.assertEqual(ug["Other team"]["hostgroup_rights"][-1],
                         {"id": {"$ref": "hostgroup", "name": "Home/Lab"}, "permission": "2"})
        self.assertFalse(any("Home/Quiet" in str(v) for v in ug.values()))
        p = self.plan({"host_groups": [{"name": "Home/Lab", "rights": {"Nobody": "read"}},
                                       {"name": "Home/X", "rights": {"homelab-rw": "all"}}]})
        self.assertTrue(any("no user group 'Nobody'" in e for e in p.errors))
        self.assertTrue(any("read-write, read or deny" in e for e in p.errors))

    def test_top_level_group_warns_about_the_api_users(self):
        cfg = {**CFG, "zabbix": {**CFG["zabbix"], "managed_scope": {**CFG["zabbix"]["managed_scope"],
                                                                     "host_groups": ["Home/*", "Lab/*"]}}}
        c = FakeZabbix(data())
        p = zbx_sync.build_plan(cfg, {"host_groups": ["Lab"]}, zbx_sync.read_state(c, c), INV, admin=True)
        self.assertEqual([o["method"] for o in p.ops], ["hostgroup.create"])
        self.assertTrue(any("top-level" in n and "homelab-ro" in n and "rights:" in n for n in p.notes), p.notes)

    def test_apply_resolves_the_new_group_id(self):
        c = FakeZabbix(data(), role="rw")
        p = zbx_sync.build_plan(CFG, {"host_groups": ["Home/PVE/KVM"]}, zbx_sync.read_state(c, c), INV, admin=True)
        st = zbx_sync.read_state(c, c)
        res = zbx_sync.Resolver(c, st, CFG, env={})
        for o in p.ops:
            zbx_sync.check_ids(o, p)
            res.created(o, c.call(o["method"], res(o["params"])))
        gid = "90001"                          # the first id the fake server hands out: the new group's
        rw = next(w for m, w in c.writes if m == "usergroup.update" and w["usrgrpid"] == "7")
        self.assertIn({"id": gid, "permission": "3"}, rw["hostgroup_rights"])


if __name__ == "__main__":
    unittest.main()
