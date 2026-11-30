"""The SQL files of this folder, shipped as the data of the package `memory_gate.schema`.

pyproject.toml maps that package name to this folder, so the files stay where the documents, the demo and the
tests expect them (schema/ at the repository root) and are still inside an installed wheel, where
`memory-gate-admin schema apply` reads them with importlib.resources. This file exists only to make the folder a
regular package: an editable install (`uv sync`) cannot find a namespace package nested under `memory_gate`.
"""
