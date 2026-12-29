# ReleaseGuard benchmark

From the repository root with ReleaseGuard installed, run:

```sh
python benchmarks/run.py
```

The harness launches one Python process for each of three shipped fixtures and measures one read-only scan per process. It times in-memory generation of JSON, CSV and Markdown together. Linux peak RSS includes the scanner interpreter and imports. The scan and report timers exclude interpreter startup. The result file records filesystem entries, recognized inventory files, declared dependency entries, observed installed versions, resolved versions and exact expected versus observed finding counts per rule.

The synthetic environment is deterministic. No project code was run and no advisory service was contacted. Resolved versions remain unknown because ReleaseGuard did not run a resolver. The fixture named `healthy` passes static checks, with simulated audit coverage leaving release readiness at Insufficient Evidence.

[Measured results](results.json)
