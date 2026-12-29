"""Synthetic installed metadata shared by the demo and benchmark fixtures."""

from .dependencies import Installed

DEMO_ENVIRONMENTS = {
    "healthy": {"example-core": Installed("2.1")},
    "broken": {},
    "simulated": {
        "releaseguard-fixture-risk": Installed(
            "2.0",
            ("releaseguard-fixture-helper>=1", "releaseguard-fixture-shared==1"),
        ),
        "releaseguard-fixture-helper": Installed("1.2", ("releaseguard-fixture-shared==1",)),
        "releaseguard-fixture-shared": Installed("1"),
    },
}
