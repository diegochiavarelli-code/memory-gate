"""server.json, the MCP Registry entry, stays in step with the package and the README, and starts the server."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from memory_gate.config import load_config
from memory_gate.server import _arguments

REPO = Path(__file__).resolve().parent.parent


def server_json() -> dict:
    return json.loads((REPO / "server.json").read_text(encoding="utf-8"))


def test_server_json_names_the_package_version_and_the_readme_ownership_line():
    server = server_json()
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    (package,) = server["packages"]
    assert server["version"] == package["version"] == project["version"]
    assert package["registryType"] == "pypi" and package["identifier"] == project["name"]
    assert len(server["description"]) <= 100
    # The registry proves ownership of the PyPI package by this line in its description, which is the README.
    assert project["readme"] == "README.md"
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert re.search(rf"mcp-name: {re.escape(server['name'])}(?=\s|-->)", readme)


def command_line(package: dict) -> list[str]:
    """The arguments a registry client passes: a positional verbatim, a named one as `--name=value`."""
    argv = []
    for argument in package["packageArguments"]:
        if argument["type"] == "positional":
            argv.append(argument["value"])
        else:
            argv.append(f"{argument['name']}={argument['value']}")
    return argv


def test_server_json_starts_the_stdio_mode_for_the_consumer_whose_dsn_it_asks_for():
    (package,) = server_json()["packages"]
    (variable,) = package["environmentVariables"]
    assert variable["isSecret"] and variable["isRequired"]
    options = _arguments(command_line(package))
    assert options.stdio
    config = load_config({variable["name"]: "postgresql://assistant@localhost/memorygate"}, stdio=True,
                         consumer=options.consumer)
    assert config.stdio_consumer == "assistant"
