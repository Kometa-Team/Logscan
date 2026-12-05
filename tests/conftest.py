"""Isolated test-only OAuth key; never use deployment credentials in tests."""

import base64
import json
import os

# Set before collection: several existing regression modules create their Flask
# application at import time. Spawned Windows test processes inherit this key.
os.environ.pop("DISCORD_OAUTH_KEYRING_FILE", None)
os.environ["DISCORD_OAUTH_KEYRING"] = json.dumps({"active": "test", "keys": {"test": base64.b64encode(b"\x71" * 32).decode()}})
