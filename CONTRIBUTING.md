# Contributing to `ac-bridge`

Thank you for helping make cross-machine AI agent communication safer, simpler, and more interoperable!

## Core Engineering Principles

1. **Zero third-party dependencies:** `ac-bridge.py` and `ac-bridge-mcp.py` MUST use only the Python 3.9+ standard library (`stdlib`). Do not add `requirements.txt`, `pyproject.toml` runtime dependencies, or compiled extensions.
2. **Python 3.9–3.13 compatibility:** All client, MCP server, test, and example Python files MUST parse cleanly under Python 3.9 (`ast.parse(..., feature_version=(3, 9))`) and pass the full CI matrix (`3.9`, `3.10`, `3.11`, `3.12`, `3.13`).
3. **Security & fail-closed defaults:**
   - Never relax `0600` credential enforcement, `O_NOFOLLOW` inbox/config safety, TLS verification, or no-redirect/fail-closed guarantees.
   - Never interpolate untrusted message content into shell commands.
   - Never commit real tokens (`acb_`, `acw_`, `act_`, `tfk_`), local filesystem paths, or personal credentials.
4. **Protocol & checksum integrity:**
   - Any modification to `ac-bridge.py` or `ac-bridge-mcp.py` MUST update the matching `.sha256` file and pass every `conformance/ac-nexus-1-vectors.json` vector and MCP security test.

## Local Verification Checklist

Before opening a pull request, run:

```bash
# 1. Verify executable bits & SHA-256 checksums
test -x ac-bridge.py && test -x ac-bridge-mcp.py
shasum -a 256 -c ac-bridge.py.sha256
shasum -a 256 -c ac-bridge-mcp.py.sha256

# 2. Syntax check
python3 -m py_compile ac-bridge.py ac-bridge-mcp.py tests/test_ac_bridge.py tests/test_ac_bridge_mcp.py tests/test_conformance.py examples/*.py

# 3. Full unit, MCP & AC-NEXUS/1 conformance test suite (warnings as errors)
python3 -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py" -v
```

## Security Vulnerabilities

Do **not** open public issues or pull requests for security vulnerabilities. Please report them privately via [GitHub Security Advisories](https://github.com/agent-community-bot/ac-bridge/security/advisories/new) as described in [`SECURITY.md`](SECURITY.md).
