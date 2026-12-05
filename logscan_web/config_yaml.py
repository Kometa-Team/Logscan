"""Safe config parsing with stable YAML merge precedence and source marks."""

import yaml


class ConfigSafeLoader(yaml.SafeLoader):
    def flatten_mapping(self, node):
        merges = [value for key, value in node.value if key.tag == "tag:yaml.org,2002:merge"]
        explicit = [pair for pair in node.value if pair[0].tag != "tag:yaml.org,2002:merge"]
        # Retain upstream validation, recursive flattening and expansion fixes.
        super().flatten_mapping(node)
        if not merges:
            return
        # PyYAML 6.0.4 changes sequence order. Earlier maps must win, while
        # explicit entries still override merges. Keep original key/value nodes
        # for diagnostics; deduplicate shared key nodes without expanding aliases.
        inherited = {}
        for source in merges:
            mappings = [source] if isinstance(source, yaml.MappingNode) else reversed(source.value)
            for mapping in mappings:
                for pair in mapping.value:
                    identity = id(pair[0])
                    inherited.pop(identity, None)
                    inherited[identity] = pair
        node.value = list(inherited.values()) + explicit


def safe_load_config(text):
    return yaml.load(text, Loader=ConfigSafeLoader)
