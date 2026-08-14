# Reproducible public report

The `harnessfs-benchmark-analysis` binary renders the public Markdown report
from a canonical evidence bundle and the two immutable input files:

```text
harnessfs-benchmark-analysis render BUNDLE PROTOCOL_JSON RUN_PREREG_JSON REPORT_MD
harnessfs-benchmark-analysis verify  BUNDLE PROTOCOL_JSON RUN_PREREG_JSON REPORT_MD
```

`render` retains all raw outcomes while computing the sealed p50/p95/p99,
throughput and resource summaries, paired percentile intervals, practical
labels, thresholds, composites, and the release decision. `verify` reruns the
same computation and rejects any altered report field or checksum. A failed
oracle still writes a complete report (and exits non-zero), so failures and
exclusions cannot be hidden by publication tooling.
