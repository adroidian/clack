"""Native Hermes plugin: registration is offline and side-effect free."""
from pathlib import Path
from .tools import ClackTools, SCHEMAS


def register(ctx):
    tools = ClackTools(ctx)
    for name, schema in SCHEMAS.items():
        ctx.register_tool(name=name, toolset="clack", schema=schema,
                          handler=tools.handler(name), check_fn=lambda: True)
    ctx.register_skill("clack-messaging", Path(__file__).parent / "skills/clack-messaging/SKILL.md",
                       description="Encrypted Clack coordination, consent and explicit acknowledgements.")
