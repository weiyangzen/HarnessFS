# HarnessFS Community Gantt

> Generated from `Docs/HarnessFS_Community_Blueprint.md` at `2026-08-09T14:20:01+00:00`. The blueprint remains the SSOT; this file is a derived progress board.

## Execution summary

- Checklist: `[ ]` 92, `[_]` 2, `[x]` 0 / 94
- Worker target/cap: **12**; authenticated live: **0**; starting: **0**
- Integration cap: **1**; active: **0**
- Scheduler cadence: **120 seconds**; route: `gpt-5.6-sol`, `xhigh`, service tier `fast`
- Last tick: `2026-08-09T14:20:01+00:00`; last progress: `2026-08-09T14:08:02+00:00`

### Lane occupancy

| Lane | Item | State | Claim | Since | Binding reason |
|---:|---|---|---|---|---|
| 1 | `HFS-C-0001` | `handoff_ready` | `hfs-c-0001-1786282493-deb7306243` | `2026-08-09T13:34:53+00:00` | — |
| 2 | `HFS-C-0005` | `repair_blocked` | `hfs-c-0005-1786282493-ffde95ddb3` | `2026-08-09T13:34:54+00:00` | — |
| 3 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 4 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 5 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 6 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 7 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 8 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 9 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 10 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 11 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |
| 12 | — | `empty` | — | — | controller:admission-drain:missing-preclaim-authority-selector-ledger-and-sealed-successor |

## DAG checklist

| Item | Mark | Runtime state | Depends on | LOC budget | Technology | Claim / evidence | Block |
|---|:---:|---|---|---:|---|---|---|
| `HFS-C-0001` | [_] | `handoff_ready` | — | 2600 | `mixed` | `hfs-c-0001-1786282493-deb7306243` | — |
| `HFS-C-0005` | [_] | `repair_blocked` | — | 1200 | `not_applicable` | `hfs-c-0005-1786282493-ffde95ddb3` | — |
| `HFS-C-0002` | [ ] | `unclaimed` | `HFS-C-0001` | 4550 | `mixed` | `pending` | dependency:HFS-C-0001 |
| `HFS-C-0003` | [ ] | `unclaimed` | `HFS-C-0001`, `HFS-C-0002` | 4050 | `mixed` | `pending` | dependency:HFS-C-0001,HFS-C-0002 |
| `HFS-C-0006` | [ ] | `unclaimed` | `HFS-C-0001`, `HFS-C-0002`, `HFS-C-0005` | 4650 | `cpp20` | `pending` | dependency:HFS-C-0001,HFS-C-0002,HFS-C-0005 |
| `HFS-C-0008` | [ ] | `unclaimed` | `HFS-C-0001`, `HFS-C-0002` | 3250 | `rust` | `pending` | dependency:HFS-C-0001,HFS-C-0002 |
| `HFS-C-0004` | [ ] | `unclaimed` | `HFS-C-0003` | 3950 | `cpp20` | `pending` | dependency:HFS-C-0003 |
| `HFS-C-0007` | [ ] | `unclaimed` | `HFS-C-0006` | 4600 | `mixed` | `pending` | dependency:HFS-C-0006 |
| `HFS-C-0063` | [ ] | `unclaimed` | `HFS-C-0008` | 4100 | `rust` | `pending` | dependency:HFS-C-0008 |
| `HFS-C-0064` | [ ] | `unclaimed` | `HFS-C-0008` | 3500 | `rust` | `pending` | dependency:HFS-C-0008 |
| `HFS-C-0065` | [ ] | `unclaimed` | `HFS-C-0008`, `HFS-C-0063`, `HFS-C-0064` | 4100 | `rust` | `pending` | dependency:HFS-C-0008,HFS-C-0063,HFS-C-0064 |
| `HFS-C-0009` | [ ] | `unclaimed` | `HFS-C-0004`, `HFS-C-0005`, `HFS-C-0007`, `HFS-C-0065` | 1550 | `mixed` | `pending` | — |
| `HFS-C-0010` | [ ] | `unclaimed` | `HFS-C-0009` | 3700 | `cpp20` | `pending` | dependency:HFS-C-0009 |
| `HFS-C-0066` | [ ] | `unclaimed` | `HFS-C-0010` | 3700 | `cpp20` | `pending` | dependency:HFS-C-0010 |
| `HFS-C-0067` | [ ] | `unclaimed` | `HFS-C-0010`, `HFS-C-0066` | 4200 | `cpp20` | `pending` | dependency:HFS-C-0010,HFS-C-0066 |
| `HFS-C-0011` | [ ] | `unclaimed` | `HFS-C-0002`, `HFS-C-0003`, `HFS-C-0067` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0002,HFS-C-0003,HFS-C-0067 |
| `HFS-C-0068` | [ ] | `unclaimed` | `HFS-C-0011` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0011 |
| `HFS-C-0012` | [ ] | `unclaimed` | `HFS-C-0065`, `HFS-C-0067`, `HFS-C-0068` | 4150 | `mixed` | `pending` | dependency:HFS-C-0065,HFS-C-0067,HFS-C-0068 |
| `HFS-C-0013` | [ ] | `unclaimed` | `HFS-C-0002`, `HFS-C-0012`, `HFS-C-0065`, `HFS-C-0068` | 3950 | `cpp20` | `pending` | dependency:HFS-C-0002,HFS-C-0012,HFS-C-0065,HFS-C-0068 |
| `HFS-C-0069` | [ ] | `unclaimed` | `HFS-C-0012`, `HFS-C-0063` | 4150 | `cpp20` | `pending` | dependency:HFS-C-0012,HFS-C-0063 |
| `HFS-C-0014` | [ ] | `unclaimed` | `HFS-C-0013`, `HFS-C-0068` | 4500 | `cpp20` | `pending` | dependency:HFS-C-0013,HFS-C-0068 |
| `HFS-C-0070` | [ ] | `unclaimed` | `HFS-C-0069` | 4000 | `cpp20` | `pending` | dependency:HFS-C-0069 |
| `HFS-C-0015` | [ ] | `unclaimed` | `HFS-C-0006`, `HFS-C-0014`, `HFS-C-0068` | 4600 | `cpp20` | `pending` | dependency:HFS-C-0006,HFS-C-0014,HFS-C-0068 |
| `HFS-C-0071` | [ ] | `unclaimed` | `HFS-C-0012`, `HFS-C-0069`, `HFS-C-0070` | 4350 | `mixed` | `pending` | dependency:HFS-C-0012,HFS-C-0069,HFS-C-0070 |
| `HFS-C-0016` | [ ] | `unclaimed` | `HFS-C-0065`, `HFS-C-0067`, `HFS-C-0071` | 4200 | `cpp20` | `pending` | dependency:HFS-C-0065,HFS-C-0067,HFS-C-0071 |
| `HFS-C-0072` | [ ] | `unclaimed` | `HFS-C-0013`, `HFS-C-0071` | 4000 | `cpp20` | `pending` | dependency:HFS-C-0013,HFS-C-0071 |
| `HFS-C-0074` | [ ] | `unclaimed` | `HFS-C-0016`, `HFS-C-0063` | 4350 | `cpp20` | `pending` | dependency:HFS-C-0016,HFS-C-0063 |
| `HFS-C-0073` | [ ] | `unclaimed` | `HFS-C-0013`, `HFS-C-0014`, `HFS-C-0072` | 4100 | `cpp20` | `pending` | dependency:HFS-C-0013,HFS-C-0014,HFS-C-0072 |
| `HFS-C-0075` | [ ] | `unclaimed` | `HFS-C-0016`, `HFS-C-0074`, `HFS-C-0064` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0016,HFS-C-0074,HFS-C-0064 |
| `HFS-C-0076` | [ ] | `unclaimed` | `HFS-C-0016`, `HFS-C-0070`, `HFS-C-0074`, `HFS-C-0075`, `HFS-C-0065` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0016,HFS-C-0070,HFS-C-0074,HFS-C-0075,HFS-C-0065 |
| `HFS-C-0017` | [ ] | `unclaimed` | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0068`, `HFS-C-0076` | 4600 | `cpp20` | `pending` | dependency:HFS-C-0014,HFS-C-0015,HFS-C-0068,HFS-C-0076 |
| `HFS-C-0018` | [ ] | `unclaimed` | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0071`, `HFS-C-0076` | 4250 | `cpp20` | `pending` | dependency:HFS-C-0014,HFS-C-0015,HFS-C-0017,HFS-C-0071,HFS-C-0076 |
| `HFS-C-0020` | [ ] | `unclaimed` | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0073`, `HFS-C-0076` | 3750 | `rust` | `pending` | dependency:HFS-C-0014,HFS-C-0015,HFS-C-0017,HFS-C-0073,HFS-C-0076 |
| `HFS-C-0019` | [ ] | `unclaimed` | `HFS-C-0018`, `HFS-C-0071`, `HFS-C-0073`, `HFS-C-0076` | 3700 | `mixed` | `pending` | dependency:HFS-C-0018,HFS-C-0071,HFS-C-0073,HFS-C-0076 |
| `HFS-C-0021` | [ ] | `unclaimed` | `HFS-C-0019`, `HFS-C-0020` | 1550 | `mixed` | `pending` | — |
| `HFS-C-0022` | [ ] | `unclaimed` | `HFS-C-0016`, `HFS-C-0021` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0016,HFS-C-0021 |
| `HFS-C-0077` | [ ] | `unclaimed` | `HFS-C-0022` | 4400 | `cpp20` | `pending` | dependency:HFS-C-0022 |
| `HFS-C-0023` | [ ] | `unclaimed` | `HFS-C-0077` | 4250 | `cpp20` | `pending` | dependency:HFS-C-0077 |
| `HFS-C-0024` | [ ] | `unclaimed` | `HFS-C-0023` | 3500 | `cpp20` | `pending` | dependency:HFS-C-0023 |
| `HFS-C-0078` | [ ] | `unclaimed` | `HFS-C-0024` | 3900 | `cpp20` | `pending` | dependency:HFS-C-0024 |
| `HFS-C-0079` | [ ] | `unclaimed` | `HFS-C-0023`, `HFS-C-0078` | 4200 | `cpp20` | `pending` | dependency:HFS-C-0023,HFS-C-0078 |
| `HFS-C-0025` | [ ] | `unclaimed` | `HFS-C-0003`, `HFS-C-0006`, `HFS-C-0068`, `HFS-C-0079` | 4200 | `cpp20` | `pending` | dependency:HFS-C-0003,HFS-C-0006,HFS-C-0068,HFS-C-0079 |
| `HFS-C-0080` | [ ] | `unclaimed` | `HFS-C-0006`, `HFS-C-0025` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0006,HFS-C-0025 |
| `HFS-C-0026` | [ ] | `unclaimed` | `HFS-C-0077`, `HFS-C-0079`, `HFS-C-0080` | 4300 | `mixed` | `pending` | dependency:HFS-C-0077,HFS-C-0079,HFS-C-0080 |
| `HFS-C-0027` | [ ] | `unclaimed` | `HFS-C-0007`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0080` | 4100 | `cpp20` | `pending` | dependency:HFS-C-0007,HFS-C-0015,HFS-C-0017,HFS-C-0080 |
| `HFS-C-0081` | [ ] | `unclaimed` | `HFS-C-0027`, `HFS-C-0080` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0027,HFS-C-0080 |
| `HFS-C-0082` | [ ] | `unclaimed` | `HFS-C-0081`, `HFS-C-0015` | 4100 | `cpp20` | `pending` | dependency:HFS-C-0081,HFS-C-0015 |
| `HFS-C-0028` | [ ] | `unclaimed` | `HFS-C-0018`, `HFS-C-0082` | 4500 | `cpp20` | `pending` | dependency:HFS-C-0018,HFS-C-0082 |
| `HFS-C-0029` | [ ] | `unclaimed` | `HFS-C-0026`, `HFS-C-0028`, `HFS-C-0082` | 2150 | `mixed` | `pending` | — |
| `HFS-C-0030` | [ ] | `unclaimed` | `HFS-C-0029`, `HFS-C-0080`, `HFS-C-0082` | 4700 | `cpp20` | `pending` | dependency:HFS-C-0029,HFS-C-0080,HFS-C-0082 |
| `HFS-C-0031` | [ ] | `unclaimed` | `HFS-C-0005`, `HFS-C-0006`, `HFS-C-0007`, `HFS-C-0029` | 4100 | `cpp20` | `pending` | dependency:HFS-C-0005,HFS-C-0006,HFS-C-0007,HFS-C-0029 |
| `HFS-C-0033` | [ ] | `unclaimed` | `HFS-C-0014`, `HFS-C-0016`, `HFS-C-0029` | 4650 | `cpp20` | `pending` | dependency:HFS-C-0014,HFS-C-0016,HFS-C-0029 |
| `HFS-C-0036` | [ ] | `unclaimed` | `HFS-C-0022`, `HFS-C-0023`, `HFS-C-0028`, `HFS-C-0029` | 4750 | `mixed` | `pending` | dependency:HFS-C-0022,HFS-C-0023,HFS-C-0028,HFS-C-0029 |
| `HFS-C-0083` | [ ] | `unclaimed` | `HFS-C-0031`, `HFS-C-0076` | 3900 | `cpp20` | `pending` | dependency:HFS-C-0031,HFS-C-0076 |
| `HFS-C-0034` | [ ] | `unclaimed` | `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0033`, `HFS-C-0082` | 4650 | `cpp20` | `pending` | dependency:HFS-C-0015,HFS-C-0017,HFS-C-0033,HFS-C-0082 |
| `HFS-C-0095` | [ ] | `unclaimed` | `HFS-C-0003`, `HFS-C-0011`, `HFS-C-0012`, `HFS-C-0036` | 4300 | `mixed` | `pending` | dependency:HFS-C-0003,HFS-C-0011,HFS-C-0012,HFS-C-0036 |
| `HFS-C-0084` | [ ] | `unclaimed` | `HFS-C-0031`, `HFS-C-0083`, `HFS-C-0076`, `HFS-C-0081` | 4300 | `cpp20` | `pending` | dependency:HFS-C-0031,HFS-C-0083,HFS-C-0076,HFS-C-0081 |
| `HFS-C-0085` | [ ] | `unclaimed` | `HFS-C-0034`, `HFS-C-0033`, `HFS-C-0076` | 4400 | `cpp20` | `pending` | dependency:HFS-C-0034,HFS-C-0033,HFS-C-0076 |
| `HFS-C-0038` | [ ] | `unclaimed` | `HFS-C-0018`, `HFS-C-0030`, `HFS-C-0082`, `HFS-C-0084` | 4550 | `cpp20` | `pending` | dependency:HFS-C-0018,HFS-C-0030,HFS-C-0082,HFS-C-0084 |
| `HFS-C-0035` | [ ] | `unclaimed` | `HFS-C-0014`, `HFS-C-0033`, `HFS-C-0085` | 4250 | `cpp20` | `pending` | dependency:HFS-C-0014,HFS-C-0033,HFS-C-0085 |
| `HFS-C-0037` | [ ] | `unclaimed` | `HFS-C-0036`, `HFS-C-0085` | 4750 | `mixed` | `pending` | dependency:HFS-C-0036,HFS-C-0085 |
| `HFS-C-0094` | [ ] | `unclaimed` | `HFS-C-0006`, `HFS-C-0036`, `HFS-C-0038` | 3900 | `mixed` | `pending` | dependency:HFS-C-0006,HFS-C-0036,HFS-C-0038 |
| `HFS-C-0096` | [ ] | `unclaimed` | `HFS-C-0036`, `HFS-C-0038`, `HFS-C-0081`, `HFS-C-0084` | 3700 | `mixed` | `pending` | dependency:HFS-C-0036,HFS-C-0038,HFS-C-0081,HFS-C-0084 |
| `HFS-C-0086` | [ ] | `unclaimed` | `HFS-C-0035` | 4200 | `cpp20` | `pending` | dependency:HFS-C-0035 |
| `HFS-C-0039` | [ ] | `unclaimed` | `HFS-C-0028`, `HFS-C-0036`, `HFS-C-0037`, `HFS-C-0094`, `HFS-C-0095`, `HFS-C-0096` | 4000 | `mixed` | `pending` | dependency:HFS-C-0028,HFS-C-0036,HFS-C-0037,HFS-C-0094,HFS-C-0095,HFS-C-0096 |
| `HFS-C-0087` | [ ] | `unclaimed` | `HFS-C-0035`, `HFS-C-0086`, `HFS-C-0033`, `HFS-C-0085` | 4600 | `mixed` | `pending` | dependency:HFS-C-0035,HFS-C-0086,HFS-C-0033,HFS-C-0085 |
| `HFS-C-0091` | [ ] | `unclaimed` | `HFS-C-0039` | 4500 | `rust` | `pending` | dependency:HFS-C-0039 |
| `HFS-C-0040` | [ ] | `unclaimed` | `HFS-C-0030`, `HFS-C-0033`, `HFS-C-0036`, `HFS-C-0037`, `HFS-C-0038`, `HFS-C-0039`, `HFS-C-0084`, `HFS-C-0085`, `HFS-C-0087`, `HFS-C-0094`, `HFS-C-0095`, `HFS-C-0096` | 2350 | `mixed` | `pending` | — |
| `HFS-C-0041` | [ ] | `unclaimed` | `HFS-C-0038`, `HFS-C-0040` | 3900 | `rust` | `pending` | dependency:HFS-C-0038,HFS-C-0040 |
| `HFS-C-0047` | [ ] | `unclaimed` | `HFS-C-0020`, `HFS-C-0040` | 2450 | `rust` | `pending` | — |
| `HFS-C-0048` | [ ] | `unclaimed` | `HFS-C-0026`, `HFS-C-0040` | 3400 | `rust` | `pending` | — |
| `HFS-C-0049` | [ ] | `unclaimed` | `HFS-C-0026`, `HFS-C-0027`, `HFS-C-0040` | 2900 | `rust` | `pending` | — |
| `HFS-C-0051` | [ ] | `unclaimed` | `HFS-C-0027`, `HFS-C-0040` | 2300 | `rust` | `pending` | — |
| `HFS-C-0052` | [ ] | `unclaimed` | `HFS-C-0038`, `HFS-C-0040`, `HFS-C-0084` | 2200 | `rust` | `pending` | — |
| `HFS-C-0053` | [ ] | `unclaimed` | `HFS-C-0037`, `HFS-C-0039`, `HFS-C-0040` | 2600 | `rust` | `pending` | — |
| `HFS-C-0056` | [ ] | `unclaimed` | `HFS-C-0022`, `HFS-C-0026`, `HFS-C-0033`, `HFS-C-0040`, `HFS-C-0087` | 3100 | `rust` | `pending` | — |
| `HFS-C-0057` | [ ] | `unclaimed` | `HFS-C-0040`, `HFS-C-0087` | 2600 | `rust` | `pending` | — |
| `HFS-C-0058` | [ ] | `unclaimed` | `HFS-C-0036`, `HFS-C-0039`, `HFS-C-0040` | 2500 | `rust` | `pending` | — |
| `HFS-C-0059` | [ ] | `unclaimed` | `HFS-C-0025`, `HFS-C-0026`, `HFS-C-0040` | 2200 | `rust` | `pending` | — |
| `HFS-C-0088` | [ ] | `unclaimed` | `HFS-C-0041`, `HFS-C-0040` | 4500 | `mixed` | `pending` | dependency:HFS-C-0041,HFS-C-0040 |
| `HFS-C-0092` | [ ] | `unclaimed` | `HFS-C-0039`, `HFS-C-0053`, `HFS-C-0091` | 4400 | `mixed` | `pending` | dependency:HFS-C-0039,HFS-C-0053,HFS-C-0091 |
| `HFS-C-0089` | [ ] | `unclaimed` | `HFS-C-0041`, `HFS-C-0088` | 4600 | `rust` | `pending` | dependency:HFS-C-0041,HFS-C-0088 |
| `HFS-C-0090` | [ ] | `unclaimed` | `HFS-C-0041`, `HFS-C-0088`, `HFS-C-0089` | 4500 | `rust` | `pending` | dependency:HFS-C-0041,HFS-C-0088,HFS-C-0089 |
| `HFS-C-0042` | [ ] | `unclaimed` | `HFS-C-0012`, `HFS-C-0090` | 4300 | `mixed` | `pending` | dependency:HFS-C-0012,HFS-C-0090 |
| `HFS-C-0043` | [ ] | `unclaimed` | `HFS-C-0012`, `HFS-C-0090` | 4200 | `mixed` | `pending` | dependency:HFS-C-0012,HFS-C-0090 |
| `HFS-C-0044` | [ ] | `unclaimed` | `HFS-C-0025`, `HFS-C-0090` | 4100 | `cpp20` | `pending` | dependency:HFS-C-0025,HFS-C-0090 |
| `HFS-C-0045` | [ ] | `unclaimed` | `HFS-C-0042`, `HFS-C-0043`, `HFS-C-0044`, `HFS-C-0090` | 1900 | `not_applicable` | `pending` | — |
| `HFS-C-0046` | [ ] | `unclaimed` | `HFS-C-0042`, `HFS-C-0043`, `HFS-C-0044`, `HFS-C-0045` | 1900 | `mixed` | `pending` | — |
| `HFS-C-0054` | [ ] | `unclaimed` | `HFS-C-0046`, `HFS-C-0090` | 1950 | `rust` | `pending` | — |
| `HFS-C-0055` | [ ] | `unclaimed` | `HFS-C-0038`, `HFS-C-0046`, `HFS-C-0090` | 1950 | `rust` | `pending` | — |
| `HFS-C-0062` | [ ] | `unclaimed` | `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0090` | 4050 | `rust` | `pending` | — |
| `HFS-C-0093` | [ ] | `unclaimed` | `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0058`, `HFS-C-0062`, `HFS-C-0091`, `HFS-C-0092` | 4500 | `rust` | `pending` | dependency:HFS-C-0054,HFS-C-0055,HFS-C-0058,HFS-C-0062,HFS-C-0091,HFS-C-0092 |
| `HFS-C-0061` | [ ] | `unclaimed` | `HFS-C-0091`, `HFS-C-0092`, `HFS-C-0093` | 1100 | `not_applicable` | `pending` | — |
| `HFS-C-0060` | [ ] | `unclaimed` | `HFS-C-0046`, `HFS-C-0047`, `HFS-C-0048`, `HFS-C-0049`, `HFS-C-0051`, `HFS-C-0052`, `HFS-C-0053`, `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0056`, `HFS-C-0057`, `HFS-C-0058`, `HFS-C-0059`, `HFS-C-0061`, `HFS-C-0062` | 1350 | `not_applicable` | `pending` | — |

## Validation deployment

| Surface | Current state |
|---|---|
| Local 1 TiB backing file | `/home/sansha/.local/share/harnessfs-community/storage/node-local.img` allocated |
| Remote 1 TiB backing file | `sansha@192.168.50.220:/home/sansha/.local/share/harnessfs-community/storage/node-remote.img` allocated |
| Unified namespace | `/hfs` pending the relevant accepted implementation/deployment gates |
| Edition scope | Community only; Enterprise activation forbidden |
