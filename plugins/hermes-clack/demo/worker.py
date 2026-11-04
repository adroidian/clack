"""One deterministic Hermes tool turn; stdin/stdout pipe stays private."""
import json
import sys
from hermes_cli.plugins import PluginManager
from tools.registry import registry

manager = PluginManager()
manager.discover_and_load()
assert len(registry.get_tool_names_for_toolset("clack")) == 8, "native tool registration incomplete"
assert manager.find_plugin_skill("clack:clack-messaging") is not None, "bundled skill missing"
request = json.load(sys.stdin)
result = registry.dispatch(request["tool"], request.get("args", {}))
print(result if isinstance(result, str) else json.dumps(result))
