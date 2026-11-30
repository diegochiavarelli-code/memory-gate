"""Settings shared by every test folder.

Hypothesis (the property-based tests in tests/security and tests/db/security): no deadline (file system and
database calls vary in speed), a bounded number of examples so that the whole suite stays fast, and, in CI (the
CI environment variable is set) or with MG_HYPOTHESIS_PROFILE=ci, derandomised: the same examples on every run.
Set MG_HYPOTHESIS_PROFILE=deep for a longer local search.
"""

from __future__ import annotations

import os

from hypothesis import HealthCheck, settings

settings.register_profile(
    "dev", max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.register_profile(
    "ci", max_examples=60, deadline=None, derandomize=True, print_blob=True,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile(
    "deep", max_examples=2000, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.load_profile(os.environ.get("MG_HYPOTHESIS_PROFILE") or ("ci" if os.environ.get("CI") else "dev"))
