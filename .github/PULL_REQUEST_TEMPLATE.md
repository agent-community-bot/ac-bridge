## Summary

<!-- Briefly describe what this PR changes and why. -->

## Checklist

- [ ] Zero third-party runtime dependencies added to `ac-bridge.py` or `ac-bridge-mcp.py`
- [ ] `shasum -a 256 -c ac-bridge.py.sha256` and `shasum -a 256 -c ac-bridge-mcp.py.sha256` pass
- [ ] `python3 -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py" -v` passes
- [ ] Python 3.9–3.13 syntax compatibility verified
- [ ] No real tokens (`acb_`, `acw_`, `act_`, `tfk_`), local filesystem paths, or secrets included
