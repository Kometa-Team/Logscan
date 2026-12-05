"""Merge semantics and safe, bounded construction across PyYAML updates."""

import unittest

import yaml

from logscan_web.config_yaml import ConfigSafeLoader, safe_load_config


class ConfigYamlTests(unittest.TestCase):
    def test_first_mapping_wins_for_distinct_and_aliased_key_nodes(self):
        for shared_key in (False, True):
            for first, second in (("true", "60"), ("60", "true")):
                with self.subTest(shared_key=shared_key, first=first):
                    key = "*key" if shared_key else "timeout"
                    config = f"key: &key timeout\nfirst: &first {{{key}: {first}}}\nsecond: &second {{{key}: {second}}}\nresult: {{<<: [*first, *second]}}"
                    value = safe_load_config(config)["result"]["timeout"]
                    self.assertIs(value, True) if first == "true" else self.assertEqual(value, 60)

    def test_shared_merge_sequence_is_not_reversed_in_place(self):
        config = "first: &first {timeout: true}\nsecond: &second {timeout: 60}\nmerges: &merges [*first, *second]\na: {<<: *merges}\nb: {<<: *merges}"
        result = safe_load_config(config)
        self.assertIs(result["a"]["timeout"], True)
        self.assertIs(result["b"]["timeout"], True)

    def test_explicit_override_and_nested_merges_keep_source_nodes(self):
        config = "first: &first {timeout: true}\nsecond: &second {timeout: 60}\nnested: &nested {<<: [*first, *second]}\nresult: {<<: *nested, timeout: 90}"
        loader = ConfigSafeLoader(config)
        try:
            node = loader.get_single_node()
            result = loader.construct_document(node)
            self.assertIs(result["nested"]["timeout"], True)
            self.assertEqual(result["result"]["timeout"], 90)
            nested = next(value for key, value in node.value if key.value == "nested")
            winner = next(value for key, value in reversed(nested.value) if key.value == "timeout")
            self.assertEqual(winner.start_mark.line, 0)
        finally:
            loader.dispose()

    def test_repeated_anchor_merges_do_not_expand_exponentially(self):
        lines = ["base: &base {one: 1, two: 2}"]
        previous = "base"
        for index in range(20):
            name = f"level{index}"
            lines.append(f"{name}: &{name} {{<<: [*{previous}, *{previous}]}}")
            previous = name
        loader = ConfigSafeLoader("\n".join(lines))
        try:
            node = loader.get_single_node()
            result = loader.construct_document(node)
            self.assertEqual(result[previous], {"one": 1, "two": 2})
            self.assertTrue(all(len(value.value) == 2 for _key, value in node.value))
        finally:
            loader.dispose()

    def test_merge_only_self_reference_is_bounded(self):
        self.assertEqual(safe_load_config("a: &a {<<: [*a], timeout: 60}"), {"a": {"timeout": 60}})

    def test_malformed_merge_and_unsafe_object_tags_are_rejected(self):
        for config in ("result: {<<: [42]}", "result: {<<: 42}", "!!python/object/apply:os.system ['not-executed']"):
            with self.subTest(config=config), self.assertRaises(yaml.constructor.ConstructorError):
                safe_load_config(config)
