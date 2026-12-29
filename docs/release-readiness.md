# Release readiness

ReleaseGuard uses a deterministic checklist and a severity-ordered finding list. The checklist covers packaging, dependencies, hygiene, CI, security audit coverage, README, license, changelog, test directory presence and scan coverage.

| Priority | State | Condition |
| --- | --- | --- |
| 1 | Blocked | At least one nonsimulated critical finding, such as invalid TOML or a packaging version placeholder |
| 2 | Needs Attention | At least one nonsimulated low, medium or high finding, or a missing README, license, changelog or test directory |
| 3 | Insufficient Evidence | Remaining uncertainty in audit, discovery, installed metadata, version verification or supported Git tracking |
| 4 | Ready based on evaluated checks | Applicable checks pass with complete eligible live audit coverage |

The most severe applicable state wins. Every state retains the audit coverage row, including scans that already have blocking findings. Simulated results appear in reports and the dashboard without counting as real vulnerabilities or satisfying live audit coverage. Dynamic versions remain unverified after a static scan. A test directory is evidence of test layout and reports cannot attest to test execution in the scanned project.

Each finding records its rule ID, severity, affected relative path, sanitized evidence, explanation and recommended remediation. Engineers can use the checklist and reports to decide what to fix, then compare a new snapshot with a prior one.
