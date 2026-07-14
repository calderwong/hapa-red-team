import json
import re
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from hapa_red_team.service import RedTeamService
from hapa_red_team.cli import _parser


ROOT = Path(__file__).resolve().parents[1]


def assert_schema_shape(testcase, payload, schema, path="$"):
    """Validate the JSON Schema features used by the published local contracts."""
    type_map = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }
    if "const" in schema:
        testcase.assertEqual(payload, schema["const"], path)
    if "enum" in schema:
        testcase.assertIn(payload, schema["enum"], path)
    declared = schema.get("type")
    if declared:
        names = declared if isinstance(declared, list) else [declared]
        expected = tuple(type_map[name] for name in names)
        testcase.assertIsInstance(payload, expected, path)
        if any(name in {"integer", "number"} for name in names):
            testcase.assertNotIsInstance(payload, bool, path)
    if "minimum" in schema and isinstance(payload, (int, float)):
        testcase.assertGreaterEqual(payload, schema["minimum"], path)
    if "minLength" in schema and isinstance(payload, str):
        testcase.assertGreaterEqual(len(payload), schema["minLength"], path)
    if "pattern" in schema and isinstance(payload, str):
        testcase.assertIsNotNone(re.search(schema["pattern"], payload), path)
    if schema.get("format") == "date-time" and isinstance(payload, str):
        datetime.fromisoformat(payload.replace("Z", "+00:00"))
    if isinstance(payload, list):
        testcase.assertGreaterEqual(len(payload), schema.get("minItems", 0), path)
        if "items" in schema:
            for index, item in enumerate(payload):
                assert_schema_shape(testcase, item, schema["items"], f"{path}[{index}]")
    if isinstance(payload, dict):
        for key in schema.get("required", []):
            testcase.assertIn(key, payload, path)
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            testcase.assertEqual(set(payload) - set(properties), set(), path)
        for key, value in payload.items():
            if key in properties:
                assert_schema_shape(testcase, value, properties[key], f"{path}.{key}")


class ContractTests(unittest.TestCase):
    def test_manifest_identity_and_truth_boundaries(self):
        manifest = json.loads((ROOT / "hapa-node.json").read_text())
        self.assertEqual(manifest["canonical_id"], "hapa-red-team-node")
        self.assertEqual(manifest["default_port"], 8891)
        self.assertFalse(manifest["parity"]["desktop"])
        self.assertIn("unavailable", manifest["hapa_bank"]["settlement_status"])
        self.assertIn("scaffold", manifest["scanner_adapters"]["strix"])

    def test_manifest_cli_commands_match_the_parser(self):
        manifest = json.loads((ROOT / "hapa-node.json").read_text())
        command_action = next(
            action for action in _parser()._actions if action.dest == "command"
        )
        self.assertEqual(set(manifest["cli"]["commands"]), set(command_action.choices))
        cli_doc = (ROOT / "docs" / "CLI.md").read_text()
        self.assertIn("python3 -m hapa_red_team dashboard", cli_doc)
        self.assertNotIn("python3 -m hapa_red_team overview", cli_doc)

    def test_required_docs_exist(self):
        names = [
            "THREAT_MODEL.md",
            "RULES_OF_ENGAGEMENT.md",
            "ARCHITECTURE.md",
            "STRIX_REVIEW.md",
            "CARD_AND_MEMORY_CONTRACT.md",
            "XP_AND_REWARDS.md",
            "CONTINUOUS_WATCHTOWER.md",
            "NODE_TO_NODE.md",
            "HAPA_CONNECTIVITY.md",
            "PUBLICATION_BOUNDARY.md",
            "API.md",
            "CLI.md",
            "UI.md",
            "FEATURE_PARITY.md",
        ]
        for name in names:
            path = ROOT / "docs" / name
            self.assertTrue(path.is_file(), name)
            self.assertGreater(len(path.read_text()), 120, name)

    def test_json_contracts_parse_and_have_stable_ids(self):
        expected = {
            "scope-grant.schema.json": "hapa.red-team.scope-grant.v1",
            "red-team-experience-event.schema.json": "hapa.red-team.experience-event.v1",
            "reward-proposal.schema.json": "hapa.red-team.reward-proposal.v1",
            "assessment-offer.schema.json": "hapa.red-team.assessment-offer.v1",
            "avatar-memory-packet.schema.json": "hapa.avatar-memory-packet.v1",
        }
        for filename, contract_id in expected.items():
            payload = json.loads((ROOT / "docs" / "contracts" / filename).read_text())
            self.assertEqual(payload["$id"], contract_id)
            self.assertEqual(payload["type"], "object")
            self.assertTrue(payload["required"])

    def test_assessment_offer_forbids_arbitrary_commands(self):
        payload = json.loads(
            (ROOT / "docs" / "contracts" / "assessment-offer.schema.json").read_text()
        )
        self.assertEqual(payload["properties"]["arbitrary_command"], {"const": None})
        self.assertFalse(payload["additionalProperties"])

    def test_bank_docs_require_receipt_for_paid_truth(self):
        reward_doc = (ROOT / "docs" / "XP_AND_REWARDS.md").read_text().lower()
        self.assertIn("never displays `paid`", reward_doc)
        self.assertIn("bank receipt", reward_doc)

    def test_emitted_xp_reward_and_memory_records_match_published_schemas(self):
        with tempfile.TemporaryDirectory() as state_root:
            service = RedTeamService(
                Path(state_root), allow_training_actor_compatibility=True
            )
            self.assertTrue(service.smoke()["ok"])
            cases = (
                (service.scopes()[0], "scope-grant.schema.json"),
                (service.xp_events()[0], "red-team-experience-event.schema.json"),
                (service.rewards()[0], "reward-proposal.schema.json"),
                (service.memories()[0], "avatar-memory-packet.schema.json"),
            )
            for record, filename in cases:
                with self.subTest(contract=filename):
                    schema = json.loads((ROOT / "docs" / "contracts" / filename).read_text())
                    assert_schema_shape(self, record, schema)
            superseded = dict(service.rewards()[0])
            superseded.update(
                {
                    "status": "superseded",
                    "state": "superseded",
                    "prior_state": "awaiting_approval",
                    "superseded_by_regression_id": "regression-contract-example",
                    "regression_epoch": 1,
                    "recorded_at": superseded["proposed_at"],
                }
            )
            reward_schema = json.loads(
                (ROOT / "docs" / "contracts" / "reward-proposal.schema.json").read_text()
            )
            assert_schema_shape(self, superseded, reward_schema)


if __name__ == "__main__":
    unittest.main()
