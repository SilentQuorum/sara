"""Skills (on-demand detection-only playbooks) and static JS-bundle mining."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from sara.react import ReActAgent
from sara.skills import SkillStore
from sara.tools.webrecon_tool import _mine_js

_JS = '''
fetch("/api/v1/users/123");
fetch(`/api/v2/export`, {method: "POST"});
axios.get("/internal/health");
axios.post("/api/v1/login");
axios({method: "put", url: "/api/v1/profile"});
$.ajax({url: "/admin/settings", method: "DELETE"});
const q = gql`query GetUser($id: ID!) { user(id: $id) { name } }`;
const m = gql`mutation UpdateUser($id: ID!) { updateUser(id: $id) { ok } }`;
const chunk = "/_next/static/chunks/123.js";
'''


class JsMining(unittest.TestCase):
    def test_extracts_api_paths(self):
        paths = _mine_js(_JS)["paths"]
        self.assertIn("/api/v1/users/123", paths)
        self.assertIn("/admin/settings", paths)
        self.assertNotIn("/_next/static/chunks/123.js", paths)

    def test_extracts_method_and_url_call_sites(self):
        calls = _mine_js(_JS)["calls"]
        self.assertIn(("POST", "/api/v1/login"), calls)
        self.assertIn(("PUT", "/api/v1/profile"), calls)
        self.assertIn(("DELETE", "/admin/settings"), calls)

    def test_extracts_named_graphql_operations(self):
        ops = _mine_js(_JS)["graphql_ops"]
        self.assertIn("GetUser", ops)
        self.assertIn("UpdateUser", ops)

    def test_empty_text_yields_nothing(self):
        out = _mine_js("")
        self.assertEqual(out["paths"], set())
        self.assertEqual(out["calls"], set())
        self.assertEqual(out["graphql_ops"], [])


class SkillStoreTests(unittest.TestCase):
    def test_loads_seeded_skills_from_the_repo(self):
        store = SkillStore()  # default path: sara/skills/
        names = store.names()
        self.assertIn("js-api-recon", names)
        self.assertIn("wordpress-deep-dive", names)
        self.assertIn("infra-correlation", names)
        for s in store.list():
            self.assertTrue(s["description"])

    def test_load_returns_full_body_list_returns_summary_only(self):
        store = SkillStore()
        body = store.load("js-api-recon")
        self.assertIsNotNone(body)
        self.assertIn("## Procedure", body)
        self.assertNotIn("---", body.splitlines()[0])  # frontmatter stripped
        self.assertIsNone(store.load("no-such-skill"))

    def test_custom_root_parses_frontmatter(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "test-skill"
            d.mkdir()
            (d / "SKILL.md").write_text(
                "---\nname: test-skill\ndescription: a test skill\n---\n\nBody text here.")
            store = SkillStore(tmp)
            self.assertEqual(store.names(), ["test-skill"])
            self.assertEqual(store.load("test-skill"), "Body text here.")
            self.assertEqual(store.list(), [{"name": "test-skill", "description": "a test skill"}])


class SkillToolDispatch(unittest.TestCase):
    def _agent(self, skills):
        return ReActAgent(MagicMock(), MagicMock(), MagicMock(), Path("."), skills=skills)

    def test_loads_a_known_skill(self):
        agent = self._agent(SkillStore())
        out = agent._exec("skill", {"name": "wordpress-deep-dive"}, 1)
        self.assertIn("SKILL 'wordpress-deep-dive'", out)
        self.assertIn("wp-login.php", out)

    def test_unknown_skill_lists_available_names(self):
        agent = self._agent(SkillStore())
        out = agent._exec("skill", {"name": "nope"}, 1)
        self.assertIn("no such skill", out)
        self.assertIn("js-api-recon", out)

    def test_no_skill_store_configured(self):
        agent = self._agent(None)
        out = agent._exec("skill", {"name": "js-api-recon"}, 1)
        self.assertIn("no such skill", out)


if __name__ == "__main__":
    unittest.main()
