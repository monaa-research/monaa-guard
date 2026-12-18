import unittest
from src.yaml_mini import parse_yaml_mapping


class YamlMiniTests(unittest.TestCase):
    def test_multi_level_dedent_returns_to_root(self) -> None:
        doc = """
extensions:
  monaa-guard:
    env:
      LOG_LEVEL: info
      ENABLED: true
telemetry: false
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed["extensions"]["monaa-guard"]["env"]["ENABLED"], True)
        self.assertIn("telemetry", parsed)
        self.assertEqual(parsed["telemetry"], False)

    def test_folded_scalar_preserves_paragraph_newline(self) -> None:
        doc = """
description: >
  first line wraps
  second line

  second paragraph
version: 2
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed["description"], "first line wraps second line\nsecond paragraph")
        self.assertEqual(parsed["version"], 2)

    def test_comments_and_quotes(self) -> None:
        doc = """
# Header comment
name: "monaa-guard"
retries: 3
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed, {"name": "monaa-guard", "retries": 3})
