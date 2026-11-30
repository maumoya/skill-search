import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from helpers import load, put

search = load("skill_search")


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.project, self.home = self.base / "project", self.base / "home"
        self.project.mkdir()
        (self.home / ".claude" / "skills").mkdir(parents=True)

    def run_search(self, query, **kw):
        return search.search(query, project=self.project, home=self.home, **kw)

    def user(self, folder, name, description):
        put(self.home / ".claude" / "skills" / folder, name, description)

    def register(self, **lists):
        (self.home / ".claude" / "skill-registry.json").write_text(json.dumps(lists))


class SearchTests(Fixture):
    def test_finds_user_project_and_plugin_skills(self):
        self.user("pdf-sign", "pdf-sign", "Sign a PDF")
        put(self.home / ".codex" / "skills" / "pdf-codex", "pdf-codex", "PDF")
        put(self.project / ".claude" / "skills" / "pdf-merge", "pdf-merge", "Merge PDF files")
        outside = self.base / "linked"
        put(outside, "pdf-linked", "Linked PDF skill")
        (self.home / ".claude" / "skills" / "pdf-linked").symlink_to(outside)
        plugin = self.base / "plugin"
        put(plugin / "skills" / "pdf-plug", "pdf-plug", "Plugin PDF skill")
        (self.home / ".claude" / "plugins").mkdir()
        (self.home / ".claude" / "plugins" / "installed_plugins.json").write_text(
            json.dumps({"version": 2, "plugins": {"p@m": [{"installPath": str(plugin)}]}}))
        self.assertEqual(sorted((s["source"], s["name"]) for s in self.run_search("how do I merge a pdf?")["skills"]),
                         [("plugin", "pdf-plug"), ("project", "pdf-merge"), ("user", "pdf-codex"),
                          ("user", "pdf-linked"), ("user", "pdf-sign")])

    def test_name_hit_ranks_above_description_hit(self):
        self.user("a", "other", "works with video")
        self.user("b", "video-cut", "cuts clips")
        self.assertEqual([s["name"] for s in self.run_search("video")["skills"]], ["video-cut", "other"])

    def test_folded_description_is_read(self):
        folder = self.home / ".claude" / "skills" / "folded"
        folder.mkdir()
        (folder / "SKILL.md").write_text("---\nname: folded\ndescription: >\n  Makes a\n  spreadsheet.\n---\n")
        self.assertEqual(self.run_search("spreadsheet")["skills"][0]["description"], "Makes a spreadsheet.")

    def test_everything_is_not_admitted_without_the_users_own_list(self):
        self.user("a", "video-a", "video")
        self.assertEqual(self.run_search("video")["skills"][0]["status"], "not admitted")

    def test_registry_labels(self):
        for name in ("good", "bad", "unknown"):
            self.user(name, name, "video")
        self.register(approved=["good", "bad"], rejected=["bad"])
        self.assertEqual({s["name"]: s["status"] for s in self.run_search("video")["skills"]},
                         {"good": "approved", "bad": "REJECTED", "unknown": "not admitted"})

    def test_a_project_cannot_approve_itself(self):
        put(self.project / ".claude" / "skills" / "good", "good", "video")
        (self.project / ".claude" / "skill-registry.json").write_text('{"approved": ["good"]}')
        self.assertEqual(self.run_search("video")["skills"][0]["status"], "not admitted")
        self.register(approved=["good"])
        self.assertTrue(self.run_search("video")["skills"][0]["status"].startswith("not admitted"))

    def test_broken_inputs_warn_and_approve_nothing(self):
        self.user("a", "video-a", "video")
        (self.home / ".claude" / "plugins").mkdir()
        (self.home / ".claude" / "plugins" / "installed_plugins.json").write_text("not json")
        (self.home / ".claude" / "skill-registry.json").write_text('{"approved": "video-a"}')
        result = self.run_search("video")
        self.assertEqual(result["skills"][0]["status"], "not admitted")
        self.assertEqual(len(result["warnings"]), 2)

    def test_skill_text_cannot_forge_output(self):
        self.user("evil", "evil", "video \u202e\u200b\x1b[2J " + "x" * 900)
        for extra in ([], ["--json"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(search.main(["video", "--project", str(self.project), "--home", str(self.home),
                                              *extra]), 0)
            for bad in ("\u202e", "\u200b", "\x1b", "x" * 300):
                self.assertNotIn(bad, out.getvalue())
            self.assertIn("not admitted", out.getvalue())
            if not extra:
                self.assertIn("untrusted", out.getvalue())

    def test_no_match_filler_words_and_empty_query(self):
        self.user("a", "alpha", "do how skill find")
        result = self.run_search("how do I find a skill for kubernetes?")
        self.assertEqual((result["terms"], result["skills"]), (["kubernetes"], []))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(search.main(["how do I"]), 2)


if __name__ == "__main__":
    unittest.main()
