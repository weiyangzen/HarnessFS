# HarnessFS Community Benchmark Evidence

This report is reproducible from the checksum-bound evidence bundle. No aggregate replaces a raw outcome.

- Schema: `harnessfs-community-evidence-v1`
- Evidence bundle SHA-256: `a0ad7911b3e7e63226f0f1a34a865ec3ef4554c464373b93f02365f656cf8622`
- Manifest SHA-256: `b76b225b56f741228b4321fef3a270f7284259dd6f8a4d77c470d7c5dc29d5fc`
- Sealed protocol SHA-256: `16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7`
- Decision: **FAIL**

Local NVMe is a single-host hardware ceiling and is excluded from distributed competitive wins; its durability label is shown, never inferred.

## Claims

- `qualified:distributed-performance`
- `qualified:design-thresholds`
- `diagnostic:local-nvme-ceiling`

## Completeness and retained outcomes

| kind | key | detail |
|---|---|---|
| `failed_run` | `cephfs:68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839:20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | excluded outcome is retained and blocks release |
| `failed_run` | `beegfs:68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839:20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | excluded outcome is retained and blocks release |
| `failed_run` | `local-nvme:287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97:ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | excluded outcome is retained and blocks release |
| `failed_run` | `nfsv4.2:287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97:ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | excluded outcome is retained and blocks release |
| `failed_run` | `harnessfs-community:68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839:20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | excluded outcome is retained and blocks release |
| `failed_run` | `local-nvme:68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839:20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | excluded outcome is retained and blocks release |
| `failed_run` | `cephfs:287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97:ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | excluded outcome is retained and blocks release |
| `failed_run` | `harnessfs-community:287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97:ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | excluded outcome is retained and blocks release |
| `failed_run` | `beegfs:287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97:ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | excluded outcome is retained and blocks release |
| `failed_run` | `nfsv4.2:68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839:20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | excluded outcome is retained and blocks release |
| `missing_composite_input` | `nfsv4.2` | all real workloads are required for the composite |
| `missing_composite_input` | `beegfs` | all real workloads are required for the composite |
| `missing_composite_input` | `cephfs` | all real workloads are required for the composite |

Every raw outcome, parser input, digest, status, and metric remains visible below.

| run | system | cell | block | status | correctness | durability | raw outcome | parser input | metrics |
|---|---|---|---|---|---|---|---|---|---|
| `335fb363f9547343f80a1490d988dae06bb5d424dff7a2fda8ac1d8e3cb97220` | `cephfs` | `68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` | `20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/cephfs/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`92f885e768af6a683cafb58681c3239f0179d1e96171450c180625b324a6ce3e`) | `fixture-parser:unavailable/cephfs/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`3edafdb7ca63424375a6de3651ca623c07fbd981609d868c5be68c7ffa1b2233`) | `elapsed_ms=240,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=120,cpu_cycles_per_byte=2000,peak_rss_bytes=1000240,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `432014ed8c6717a77603ca64431b73228a257b61ceb6c4773c6ada415597d4b9` | `beegfs` | `68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` | `20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/beegfs/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`ab93873478e8dea17686f8c2698c545a8dbb98ca707a4e6797b020576d7bca29`) | `fixture-parser:unavailable/beegfs/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`9c18b4b7a83beae99fef637bb00ecf0a974a2dd79c130dc01856b044229954ee`) | `elapsed_ms=250,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=125,cpu_cycles_per_byte=2000,peak_rss_bytes=1000250,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `4a6c3d66e058fb506bf6bb32450c5b73ce9eb988a2f36c1ab0ead9c5be6f31ae` | `local-nvme` | `287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` | `ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | `excluded` | `false` | `local-single-host-fsync-v1` | `fixture:unavailable/local-nvme/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`8398689d9572f082ee924446759ff57469bb7b7d9af7a816a603407c62c63aa4`) | `fixture-parser:unavailable/local-nvme/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`cbb84c5f749954765bb319c7818a4b1ed9c588e8135652946e8592dfeb1993b6`) | `elapsed_ms=60,throughput=3000,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=30,cpu_cycles_per_byte=2000,peak_rss_bytes=1000060,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `658bdb05f48e259348f16862fa1ce2408480f0277e5507aaa1346791005085e1` | `nfsv4.2` | `287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` | `ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/nfsv4.2/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`2531072f98be142d3caa990185c5b5cb6f4696cd0d6755a066918e455857330b`) | `fixture-parser:unavailable/nfsv4.2/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`75335422a31f8bd96d20d112a38ca21194601624fc49fc957fddfae02468b433`) | `elapsed_ms=130,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=65,cpu_cycles_per_byte=2000,peak_rss_bytes=1000130,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `9d27b3a135c62333f0a0481f2d54227a26f40b6a51cc6d8daec461e5b826b07d` | `harnessfs-community` | `68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` | `20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/harnessfs-community/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`339be5b589bb5316c49bbe169f5b0571f706ee16ec4f9a206ab324df059d90cf`) | `fixture-parser:unavailable/harnessfs-community/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`b79460e144eac19a9477d0fb72107bb2e0014b330b5c7a1246e6f9b248dc58f3`) | `elapsed_ms=200,throughput=2000,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=100,cpu_cycles_per_byte=2000,peak_rss_bytes=1000200,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `a3b7256243919fb52352b12ce7caff8815cc8feeb2ca24b2d85b9c5cdd838ef1` | `local-nvme` | `68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` | `20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | `excluded` | `false` | `local-single-host-fsync-v1` | `fixture:unavailable/local-nvme/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`f14086e667e969686009e6737c6b2f5ed1b06141ace4c57c64e9a8d57b264a1f`) | `fixture-parser:unavailable/local-nvme/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`d49f935308c1488f957991e0d7799383c8c521e6fc22214c77afd1ec9d7bb2c2`) | `elapsed_ms=120,throughput=3000,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=60,cpu_cycles_per_byte=2000,peak_rss_bytes=1000120,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `c7ce8c3161e0fafb379437a8619a877c5b724208f98c33db52ef3060fe3758ad` | `cephfs` | `287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` | `ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/cephfs/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`bb99d2407257c7fa80f6793ae823e6dfd126501b0d7655599651db06ffaa95b7`) | `fixture-parser:unavailable/cephfs/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`1f21b908ea32e3db60bb383e74af72c0b06171cc3445fddc56671d5cd0e09df8`) | `elapsed_ms=125,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=62,cpu_cycles_per_byte=2000,peak_rss_bytes=1000125,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `dacf18e44de93478661a8c9cce93daae817b14fae199f86aa0468ad5ac1cf603` | `harnessfs-community` | `287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` | `ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/harnessfs-community/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`ade765c36f7e3b186a05f2a2924f4e09b20294bf04557f8e88af4d3d50f5f37f`) | `fixture-parser:unavailable/harnessfs-community/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`070ab8eb4670a2173dffa348087ae9f8ae07d4d4f086baf789e46442ec53da1a`) | `elapsed_ms=100,throughput=2000,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=50,cpu_cycles_per_byte=2000,peak_rss_bytes=1000100,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `e62fb6d41afccf704eccf31efac76f5b9c330a349981762f1de768dd3c4b52bd` | `beegfs` | `287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` | `ea7462f19d1322da3b84540a45df729834f590d6804c476b681ff028619be5ee` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/beegfs/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`f9f053158ad30cd788e9137e926983e9741f93476caab52b5ab23acd34fb072a`) | `fixture-parser:unavailable/beegfs/287880d82f694d7f00b1336bf7de375dc16532fc248ec0a64313d42e51953a97` (`332140e9cff821dc869577b74a04cc6269b0959c6394caf86aca347e63b997b5`) | `elapsed_ms=130,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=65,cpu_cycles_per_byte=2000,peak_rss_bytes=1000130,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |
| `eeb0a09dedf0d37358cfdf8fd7848be6f8240e7d43488fcb239d093e65e83acb` | `nfsv4.2` | `68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` | `20559eea062efe0d0348efabcf83402338401e0f4304cea0b2a11a0060f1084a` | `excluded` | `false` | `stable-all-required-members-v1` | `fixture:unavailable/nfsv4.2/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`652dc2595902b52365b523254838c8689dc8051931ead199c4af9e970e52fad3`) | `fixture-parser:unavailable/nfsv4.2/68fbc6e141e47dd51d92c3d46fc0f9375b936136e6f7cad1fe5f0ff4f0570839` (`1058dd157e7180f7f020b97fc8b28e692ec2d9281477c4cf56c469583b48d3b3`) | `elapsed_ms=260,throughput=1400,latency_p50_ns=500,latency_p95_ns=750,latency_p99_ns=900,cpu_time_ms=130,cpu_cycles_per_byte=2000,peak_rss_bytes=1000260,network_bytes_per_logical_byte=2,ec_amplification=1,rebuild_time_ms=50,foreground_latency_p99_under_repair_ns=800` |

## Metric summaries

| cell | system | metric | mean | p50 | p95 | p99 | max |
|---|---|---|---:|---:|---:|---:|---:|

## Paired 95% intervals (competitor / HarnessFS, or the higher-is-better inverse)

| cell | competitor | point ratio | CI lower | CI upper | practical label |
|---|---|---:|---:|---:|---|

## Threshold oracle

| threshold | observed | pass |
|---|---:|---|

## Composite release oracle

| competitor | point ratio | CI lower | CI upper | pass |
|---|---:|---:|---:|---|
| `beegfs` | 0.000000000 | 0.000000000 | 0.000000000 | false |
| `cephfs` | 0.000000000 | 0.000000000 | 0.000000000 | false |
| `nfsv4.2` | 0.000000000 | 0.000000000 | 0.000000000 | false |

Report SHA-256: `c56ee1060418d6cfe34992981f49738cb811af17e1b46e0a3c0c9dda1a347af7`
