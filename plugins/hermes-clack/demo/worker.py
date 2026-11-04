"""Disposable demo-driver plugin: public CLI and PluginContext seams only."""
import json
import sys


def register(ctx):
    def turn(args):
        request = json.load(sys.stdin)
        result = ctx.dispatch_tool(request["tool"], request.get("args", {}))
        print(result if isinstance(result, str) else json.dumps(result))

    ctx.register_cli_command(name="clack-demo-turn", help="Disposable deterministic demo turn",
                             setup_fn=lambda parser: None, handler_fn=turn)
