# HarnessFS Community Gantt

> Generated from `Docs/HarnessFS_Community_Blueprint.md` at `2026-08-14T19:52:03+00:00`. The blueprint remains the SSOT; this file is a derived progress board.

## Execution summary

- Checklist: `[ ]` 4, `[_]` 1, `[x]` 98 / 103
- Worker target/cap: **12**; authenticated live: **0**; starting: **0**
- Integration cap: **1**; active: **0**
- Scheduler cadence: **120 seconds**; route: `gpt-5.6-sol`, `xhigh`, service tier `default`
- Last tick: `2026-08-14T19:52:03+00:00`; last progress: `2026-08-13T23:06:02+00:00`

### Lane occupancy

| Lane | Item | State | Claim | Since | Binding reason |
|---:|---|---|---|---|---|
| 1 | `HFS-C-0054` | `repair_exhausted` | `hfs-c-0054-1786656485-c5f84848d7` | `2026-08-13T21:28:06+00:00` | — |
| 2 | — | `empty` | — | — | dependency:HFS-C-0054 |
| 3 | — | `empty` | — | — | dependency:HFS-C-0054,HFS-C-0061,HFS-C-0062 |
| 4 | — | `empty` | — | — | dependency:HFS-C-0054,HFS-C-0062 |
| 5 | — | `empty` | — | — | dependency:HFS-C-0093 |
| 6 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 7 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 8 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 9 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 10 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 11 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |
| 12 | — | `empty` | — | — | dependency:no additional conflict-safe dependency-ready item |

## DAG checklist

| Layer | Item | Mark | Runtime state | Unlocks | Depends on | LOC budget | Technology | Claim / evidence | Block |
|---:|---|:---:|---|---:|---|---:|---|---|---|
| 0 | `HFS-C-0055` | [x] | `accepted` | 3 | `HFS-C-0038`, `HFS-C-0046`, `HFS-C-0090` | 1950 | `rust` | `hfs-c-0055-1786656488-21177f418b` | — |
| 0 | `HFS-C-0090` | [x] | `accepted` | 2 | `HFS-C-0041`, `HFS-C-0088`, `HFS-C-0089` | 4500 | `rust` | `hfs-c-0090-1786562905-ddc6534758` | — |
| 0 | `HFS-C-0058` | [x] | `accepted` | 2 | `HFS-C-0036`, `HFS-C-0039`, `HFS-C-0040` | 2500 | `rust` | `hfs-c-0058-1786460524-0e2060bb4c` | — |
| 0 | `HFS-C-0091` | [x] | `accepted` | 2 | `HFS-C-0039` | 4600 | `rust` | `hfs-c-0091-1786589739-de49e81326` | — |
| 0 | `HFS-C-0092` | [x] | `accepted` | 2 | `HFS-C-0039`, `HFS-C-0053`, `HFS-C-0091` | 4400 | `mixed` | `hfs-c-0092-1786629628-a348ab7367` | — |
| 0 | `HFS-C-0046` | [x] | `accepted` | 1 | `HFS-C-0042`, `HFS-C-0043`, `HFS-C-0044`, `HFS-C-0045` | 1900 | `mixed` | `hfs-c-0046-1786647964-5f8b90b383` | — |
| 0 | `HFS-C-0053` | [x] | `accepted` | 1 | `HFS-C-0037`, `HFS-C-0039`, `HFS-C-0040` | 2600 | `rust` | `hfs-c-0053-1786460523-3d841241fc` | — |
| 0 | `HFS-C-0047` | [x] | `accepted` | 1 | `HFS-C-0020`, `HFS-C-0040` | 2450 | `rust` | `hfs-c-0047-1786460525-2daadc1a88` | — |
| 0 | `HFS-C-0048` | [x] | `accepted` | 1 | `HFS-C-0026`, `HFS-C-0040` | 3400 | `rust` | `hfs-c-0048-1786460526-5ebce99826` | — |
| 0 | `HFS-C-0049` | [x] | `accepted` | 1 | `HFS-C-0026`, `HFS-C-0027`, `HFS-C-0040` | 2900 | `rust` | `hfs-c-0049-1786460527-ac845f3139` | — |
| 0 | `HFS-C-0051` | [x] | `accepted` | 1 | `HFS-C-0027`, `HFS-C-0040` | 2300 | `rust` | `hfs-c-0051-1786460528-ed431b5ca7` | — |
| 0 | `HFS-C-0052` | [x] | `accepted` | 1 | `HFS-C-0038`, `HFS-C-0040`, `HFS-C-0084` | 2200 | `rust` | `hfs-c-0052-1786460529-5d9d672840` | — |
| 0 | `HFS-C-0056` | [x] | `accepted` | 1 | `HFS-C-0022`, `HFS-C-0026`, `HFS-C-0033`, `HFS-C-0040`, `HFS-C-0087` | 3100 | `rust` | `hfs-c-0056-1786460530-0011089bca` | — |
| 0 | `HFS-C-0057` | [x] | `accepted` | 1 | `HFS-C-0040`, `HFS-C-0087` | 2600 | `rust` | `hfs-c-0057-1786460531-067390d81d` | — |
| 0 | `HFS-C-0059` | [x] | `accepted` | 1 | `HFS-C-0025`, `HFS-C-0026`, `HFS-C-0040` | 2200 | `rust` | `hfs-c-0059-1786460532-b1fb901d89` | — |
| 0 | `HFS-C-0102` | [x] | `accepted` | 1 | `HFS-C-0009` | 4400 | `python` | `hfs-c-0102-1786318340-572dcedba1` | — |
| 0 | `HFS-C-0105` | [x] | `accepted` | 1 | `HFS-C-0104` | 4800 | `python` | `hfs-c-0105-1786377961-9ee376b004` | — |
| 0 | `HFS-C-0001` | [x] | `accepted` | 0 | — | 2600 | `mixed` | `hfs-c-0001-1786285934-7300efb3e1` | — |
| 0 | `HFS-C-0002` | [x] | `accepted` | 0 | `HFS-C-0001` | 4550 | `mixed` | `hfs-c-0002-1786287384-04b88723e2` | — |
| 0 | `HFS-C-0003` | [x] | `accepted` | 0 | `HFS-C-0001`, `HFS-C-0002` | 4050 | `mixed` | `hfs-c-0003-1786290207-1d1455fe4b` | — |
| 0 | `HFS-C-0004` | [x] | `accepted` | 0 | `HFS-C-0003` | 3950 | `cpp20` | `hfs-c-0004-1786291801-13defcf25b` | — |
| 0 | `HFS-C-0005` | [x] | `accepted` | 0 | `HFS-C-0097` | 1200 | `not_applicable` | `hfs-c-0005-1786306430-6c33cff2d0` | — |
| 0 | `HFS-C-0006` | [x] | `accepted` | 0 | `HFS-C-0001`, `HFS-C-0002`, `HFS-C-0005` | 4650 | `cpp20` | `hfs-c-0006-1786307050-18befeaef4` | — |
| 0 | `HFS-C-0007` | [x] | `accepted` | 0 | `HFS-C-0006` | 4600 | `mixed` | `hfs-c-0007-1786309732-b7fb78b36d` | — |
| 0 | `HFS-C-0008` | [x] | `accepted` | 0 | `HFS-C-0001`, `HFS-C-0002`, `HFS-C-0099` | 3250 | `rust` | `hfs-c-0008-1786304297-68b1147084` | — |
| 0 | `HFS-C-0009` | [x] | `accepted` | 0 | `HFS-C-0004`, `HFS-C-0005`, `HFS-C-0007`, `HFS-C-0065` | 1550 | `mixed` | `master-only-hfs-c-0009-1786311429-b462308c` | — |
| 0 | `HFS-C-0010` | [x] | `accepted` | 0 | `HFS-C-0009` | 3700 | `cpp20` | `hfs-c-0010-1786316453-cf72927dc8` | — |
| 0 | `HFS-C-0011` | [x] | `accepted` | 0 | `HFS-C-0002`, `HFS-C-0003`, `HFS-C-0067` | 4300 | `cpp20` | `hfs-c-0011-1786321322-703ad3db43` | — |
| 0 | `HFS-C-0012` | [x] | `accepted` | 0 | `HFS-C-0065`, `HFS-C-0067`, `HFS-C-0068` | 4150 | `mixed` | `hfs-c-0012-1786323875-f5e0cc06f1` | — |
| 0 | `HFS-C-0013` | [x] | `accepted` | 0 | `HFS-C-0002`, `HFS-C-0012`, `HFS-C-0065`, `HFS-C-0068` | 3950 | `cpp20` | `hfs-c-0013-1786325437-b7d50b12f5` | — |
| 0 | `HFS-C-0014` | [x] | `accepted` | 0 | `HFS-C-0013`, `HFS-C-0068` | 4500 | `cpp20` | `hfs-c-0014-1786327052-cfdafc073c` | — |
| 0 | `HFS-C-0015` | [x] | `accepted` | 0 | `HFS-C-0006`, `HFS-C-0014`, `HFS-C-0068` | 4600 | `cpp20` | `hfs-c-0015-1786328402-e4950b15f6` | — |
| 0 | `HFS-C-0016` | [x] | `accepted` | 0 | `HFS-C-0065`, `HFS-C-0067`, `HFS-C-0071` | 4200 | `cpp20` | `hfs-c-0016-1786328796-8bb80dbc1d` | — |
| 0 | `HFS-C-0017` | [x] | `accepted` | 0 | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0068`, `HFS-C-0076` | 4600 | `cpp20` | `hfs-c-0017-1786335351-dd5c1fd502` | — |
| 0 | `HFS-C-0018` | [x] | `accepted` | 0 | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0071`, `HFS-C-0076` | 4250 | `cpp20` | `hfs-c-0018-1786337340-984465ca88` | — |
| 0 | `HFS-C-0019` | [x] | `accepted` | 0 | `HFS-C-0018`, `HFS-C-0071`, `HFS-C-0073`, `HFS-C-0076` | 3700 | `mixed` | `hfs-c-0019-1786338761-9c48399329` | — |
| 0 | `HFS-C-0020` | [x] | `accepted` | 0 | `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0073`, `HFS-C-0076` | 3750 | `rust` | `hfs-c-0020-1786337340-2053f8e38b` | — |
| 0 | `HFS-C-0021` | [x] | `accepted` | 0 | `HFS-C-0019`, `HFS-C-0020`, `HFS-C-0103`, `HFS-C-0104` | 1550 | `mixed` | `sha256:89a73c1115eece18d20e69c080fa58ca1741bbd63eaa9261797bdeadb502b8e3@Artifact` | — |
| 0 | `HFS-C-0022` | [x] | `accepted` | 0 | `HFS-C-0016`, `HFS-C-0021` | 4300 | `cpp20` | `hfs-c-0022-1786394900-74ce8665bb` | — |
| 0 | `HFS-C-0023` | [x] | `accepted` | 0 | `HFS-C-0077` | 4250 | `cpp20` | `hfs-c-0023-1786401483-50d8c521af` | — |
| 0 | `HFS-C-0024` | [x] | `accepted` | 0 | `HFS-C-0023` | 3500 | `cpp20` | `hfs-c-0024-1786402952-9ae603c37e` | — |
| 0 | `HFS-C-0025` | [x] | `accepted` | 0 | `HFS-C-0003`, `HFS-C-0006`, `HFS-C-0068`, `HFS-C-0079` | 4200 | `cpp20` | `hfs-c-0025-1786406760-0585fd4bdc` | — |
| 0 | `HFS-C-0026` | [x] | `accepted` | 0 | `HFS-C-0077`, `HFS-C-0079`, `HFS-C-0080` | 4300 | `mixed` | `hfs-c-0026-1786409595-e9183bbefc` | — |
| 0 | `HFS-C-0027` | [x] | `accepted` | 0 | `HFS-C-0007`, `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0080` | 4100 | `cpp20` | `hfs-c-0027-1786409595-af7e2a8073` | — |
| 0 | `HFS-C-0028` | [x] | `accepted` | 0 | `HFS-C-0018`, `HFS-C-0082` | 4500 | `cpp20` | `hfs-c-0028-1786415250-80a21e9201` | — |
| 0 | `HFS-C-0029` | [x] | `accepted` | 0 | `HFS-C-0026`, `HFS-C-0028`, `HFS-C-0082` | 2150 | `mixed` | `master-only-hfs-c-0029-1786418816-25490832` | — |
| 0 | `HFS-C-0030` | [x] | `accepted` | 0 | `HFS-C-0029`, `HFS-C-0080`, `HFS-C-0082` | 4700 | `cpp20` | `hfs-c-0030-1786419936-c2217ca4a1` | — |
| 0 | `HFS-C-0031` | [x] | `accepted` | 0 | `HFS-C-0005`, `HFS-C-0006`, `HFS-C-0007`, `HFS-C-0029` | 4100 | `cpp20` | `hfs-c-0031-1786419935-8db8e75590` | — |
| 0 | `HFS-C-0033` | [x] | `accepted` | 0 | `HFS-C-0014`, `HFS-C-0016`, `HFS-C-0029` | 4650 | `cpp20` | `hfs-c-0033-1786419935-e69407680b` | — |
| 0 | `HFS-C-0034` | [x] | `accepted` | 0 | `HFS-C-0015`, `HFS-C-0017`, `HFS-C-0033`, `HFS-C-0082` | 4650 | `cpp20` | `hfs-c-0034-1786427234-0656c039f1` | — |
| 0 | `HFS-C-0035` | [x] | `accepted` | 0 | `HFS-C-0014`, `HFS-C-0033`, `HFS-C-0085` | 4250 | `cpp20` | `hfs-c-0035-1786430813-eeb584c65f` | — |
| 0 | `HFS-C-0036` | [x] | `accepted` | 0 | `HFS-C-0022`, `HFS-C-0023`, `HFS-C-0028`, `HFS-C-0029` | 4750 | `mixed` | `hfs-c-0036-1786419934-9f1b31fc7a` | — |
| 0 | `HFS-C-0037` | [x] | `accepted` | 0 | `HFS-C-0036`, `HFS-C-0085` | 4750 | `mixed` | `hfs-c-0037-1786430812-7f0ac96b57` | — |
| 0 | `HFS-C-0038` | [x] | `accepted` | 0 | `HFS-C-0018`, `HFS-C-0030`, `HFS-C-0082`, `HFS-C-0084` | 4550 | `cpp20` | `hfs-c-0038-1786429562-aa9b67b562` | — |
| 0 | `HFS-C-0039` | [x] | `accepted` | 0 | `HFS-C-0028`, `HFS-C-0036`, `HFS-C-0037`, `HFS-C-0094`, `HFS-C-0095`, `HFS-C-0096` | 4000 | `mixed` | `hfs-c-0039-1786435082-96f8c52af3` | — |
| 0 | `HFS-C-0040` | [x] | `accepted` | 0 | `HFS-C-0030`, `HFS-C-0033`, `HFS-C-0036`, `HFS-C-0037`, `HFS-C-0038`, `HFS-C-0039`, `HFS-C-0084`, `HFS-C-0085`, `HFS-C-0087`, `HFS-C-0094`, `HFS-C-0095`, `HFS-C-0096` | 2350 | `mixed` | `hfs-c-0040-1786443979-b426a98888` | — |
| 0 | `HFS-C-0041` | [x] | `accepted` | 0 | `HFS-C-0038`, `HFS-C-0040` | 3900 | `rust` | `hfs-c-0041-1786460521-db79c19618` | — |
| 0 | `HFS-C-0042` | [x] | `accepted` | 0 | `HFS-C-0012`, `HFS-C-0090` | 4300 | `mixed` | `hfs-c-0042-1786563964-9f1e49edcd` | — |
| 0 | `HFS-C-0043` | [x] | `accepted` | 0 | `HFS-C-0012`, `HFS-C-0090` | 4200 | `mixed` | `hfs-c-0043-1786577363-ac93cf1b5e` | — |
| 0 | `HFS-C-0044` | [x] | `accepted` | 0 | `HFS-C-0025`, `HFS-C-0090` | 4100 | `cpp20` | `hfs-c-0044-1786589743-dbdf35ca34` | — |
| 0 | `HFS-C-0045` | [x] | `accepted` | 0 | `HFS-C-0042`, `HFS-C-0043`, `HFS-C-0044`, `HFS-C-0090` | 1900 | `not_applicable` | `master-only-hfs-c-0045-1786646989-20f0e0e8` | — |
| 0 | `HFS-C-0063` | [x] | `accepted` | 0 | `HFS-C-0008` | 4100 | `rust` | `hfs-c-0063-1786306430-c5064ab553` | — |
| 0 | `HFS-C-0064` | [x] | `accepted` | 0 | `HFS-C-0008` | 3500 | `rust` | `hfs-c-0064-1786306430-f5f41dcde8` | — |
| 0 | `HFS-C-0065` | [x] | `accepted` | 0 | `HFS-C-0008`, `HFS-C-0063`, `HFS-C-0064` | 4100 | `rust` | `hfs-c-0065-1786307881-42c8507e8d` | — |
| 0 | `HFS-C-0066` | [x] | `accepted` | 0 | `HFS-C-0010` | 3700 | `cpp20` | `hfs-c-0066-1786318340-e667873007` | — |
| 0 | `HFS-C-0067` | [x] | `accepted` | 0 | `HFS-C-0010`, `HFS-C-0066` | 4200 | `cpp20` | `hfs-c-0067-1786320204-aaa7284b1c` | — |
| 0 | `HFS-C-0068` | [x] | `accepted` | 0 | `HFS-C-0011` | 4300 | `cpp20` | `hfs-c-0068-1786322352-eef3864761` | — |
| 0 | `HFS-C-0069` | [x] | `accepted` | 0 | `HFS-C-0012`, `HFS-C-0063` | 4150 | `cpp20` | `hfs-c-0069-1786325437-6faf597681` | — |
| 0 | `HFS-C-0070` | [x] | `accepted` | 0 | `HFS-C-0069` | 4000 | `cpp20` | `hfs-c-0070-1786326362-6f1942886d` | — |
| 0 | `HFS-C-0071` | [x] | `accepted` | 0 | `HFS-C-0012`, `HFS-C-0069`, `HFS-C-0070` | 4350 | `mixed` | `hfs-c-0071-1786327475-508492c928` | — |
| 0 | `HFS-C-0072` | [x] | `accepted` | 0 | `HFS-C-0013`, `HFS-C-0071` | 4000 | `cpp20` | `hfs-c-0072-1786328796-445a4e1673` | — |
| 0 | `HFS-C-0073` | [x] | `accepted` | 0 | `HFS-C-0013`, `HFS-C-0014`, `HFS-C-0072` | 4100 | `cpp20` | `hfs-c-0073-1786331162-fb0b17b3e0` | — |
| 0 | `HFS-C-0074` | [x] | `accepted` | 0 | `HFS-C-0016`, `HFS-C-0063` | 4350 | `cpp20` | `hfs-c-0074-1786330544-6ccfb18daf` | — |
| 0 | `HFS-C-0075` | [x] | `accepted` | 0 | `HFS-C-0016`, `HFS-C-0074`, `HFS-C-0064` | 4300 | `cpp20` | `hfs-c-0075-1786331960-5e2858e796` | — |
| 0 | `HFS-C-0076` | [x] | `accepted` | 0 | `HFS-C-0016`, `HFS-C-0070`, `HFS-C-0074`, `HFS-C-0075`, `HFS-C-0065` | 4300 | `cpp20` | `hfs-c-0076-1786333322-7a11f0493f` | — |
| 0 | `HFS-C-0077` | [x] | `accepted` | 0 | `HFS-C-0022` | 4400 | `cpp20` | `hfs-c-0077-1786396370-7dabbbf03a` | — |
| 0 | `HFS-C-0078` | [x] | `accepted` | 0 | `HFS-C-0024` | 3900 | `cpp20` | `hfs-c-0078-1786404242-6722591853` | — |
| 0 | `HFS-C-0079` | [x] | `accepted` | 0 | `HFS-C-0023`, `HFS-C-0078` | 4200 | `cpp20` | `hfs-c-0079-1786405480-46871247f5` | — |
| 0 | `HFS-C-0080` | [x] | `accepted` | 0 | `HFS-C-0006`, `HFS-C-0025` | 4300 | `cpp20` | `hfs-c-0080-1786408202-8094964ee2` | — |
| 0 | `HFS-C-0081` | [x] | `accepted` | 0 | `HFS-C-0027`, `HFS-C-0080` | 4300 | `cpp20` | `hfs-c-0081-1786411081-8cd05492b9` | — |
| 0 | `HFS-C-0082` | [x] | `accepted` | 0 | `HFS-C-0081`, `HFS-C-0015` | 4100 | `cpp20` | `hfs-c-0082-1786413200-7fa0fd63c7` | — |
| 0 | `HFS-C-0083` | [x] | `accepted` | 0 | `HFS-C-0031`, `HFS-C-0076` | 3900 | `cpp20` | `hfs-c-0083-1786422607-ba2700ab49` | — |
| 0 | `HFS-C-0084` | [x] | `accepted` | 0 | `HFS-C-0031`, `HFS-C-0083`, `HFS-C-0076`, `HFS-C-0081` | 4300 | `cpp20` | `hfs-c-0084-1786427234-d64d1d5654` | — |
| 0 | `HFS-C-0085` | [x] | `accepted` | 0 | `HFS-C-0034`, `HFS-C-0033`, `HFS-C-0076` | 4400 | `cpp20` | `hfs-c-0085-1786428242-0d1889664f` | — |
| 0 | `HFS-C-0086` | [x] | `accepted` | 0 | `HFS-C-0035` | 4200 | `cpp20` | `hfs-c-0086-1786435960-1569f96787` | — |
| 0 | `HFS-C-0087` | [x] | `accepted` | 0 | `HFS-C-0035`, `HFS-C-0086`, `HFS-C-0033`, `HFS-C-0085` | 4600 | `mixed` | `hfs-c-0087-1786437071-90301f147f` | — |
| 0 | `HFS-C-0088` | [x] | `accepted` | 0 | `HFS-C-0041`, `HFS-C-0040` | 4500 | `mixed` | `hfs-c-0088-1786483998-4a5651148a` | — |
| 0 | `HFS-C-0089` | [x] | `accepted` | 0 | `HFS-C-0041`, `HFS-C-0088` | 4600 | `rust` | `hfs-c-0089-1786529932-be9dcf351d` | — |
| 0 | `HFS-C-0094` | [x] | `accepted` | 0 | `HFS-C-0006`, `HFS-C-0036`, `HFS-C-0038` | 3900 | `mixed` | `hfs-c-0094-1786431603-b54deb4266` | — |
| 0 | `HFS-C-0095` | [x] | `accepted` | 0 | `HFS-C-0003`, `HFS-C-0011`, `HFS-C-0012`, `HFS-C-0036` | 4300 | `mixed` | `hfs-c-0095-1786423550-d887e8428b` | — |
| 0 | `HFS-C-0096` | [x] | `accepted` | 0 | `HFS-C-0036`, `HFS-C-0038`, `HFS-C-0081`, `HFS-C-0084` | 3700 | `mixed` | `hfs-c-0096-1786431603-7f891aa6e3` | — |
| 0 | `HFS-C-0097` | [x] | `accepted` | 0 | `HFS-C-0001`, `HFS-C-0099` | 4200 | `rust` | `hfs-c-0097-1786304297-75f8d6d3bb` | — |
| 0 | `HFS-C-0098` | [x] | `accepted` | 0 | `HFS-C-0001`, `HFS-C-0002`, `HFS-C-0003` | 4200 | `cpp20` | `hfs-c-0098-1786295809-4ebd19eddf` | — |
| 0 | `HFS-C-0099` | [x] | `accepted` | 0 | `HFS-C-0101` | 2400 | `python` | `hfs-c-0099-1786303681-2e569a5e99` | — |
| 0 | `HFS-C-0100` | [x] | `accepted` | 0 | `HFS-C-0098` | 3200 | `python` | `hfs-c-0100-1786300293-55ad5929bd` | — |
| 0 | `HFS-C-0101` | [x] | `accepted` | 0 | `HFS-C-0100` | 3200 | `python` | `hfs-c-0101-1786303100-506018c0d4` | — |
| 0 | `HFS-C-0103` | [x] | `accepted` | 0 | `HFS-C-0010`, `HFS-C-0012`, `HFS-C-0014`, `HFS-C-0015`, `HFS-C-0016`, `HFS-C-0017`, `HFS-C-0018` | 4800 | `mixed` | `hfs-c-0103-1786343162-8b4bbb4d13` | — |
| 0 | `HFS-C-0104` | [x] | `accepted` | 0 | `HFS-C-0019`, `HFS-C-0071`, `HFS-C-0103` | 4800 | `mixed` | `hfs-c-0104-1786362241-f4a5924ddb` | — |
| 1 | `HFS-C-0054` | [_] | `repair_exhausted` | 3 | `HFS-C-0046`, `HFS-C-0090` | 1950 | `rust` | `hfs-c-0054-1786656485-c5f84848d7` | — |
| 2 | `HFS-C-0062` | [ ] | `unclaimed` | 2 | `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0090` | 4050 | `rust` | `pending` | dependency:HFS-C-0054 |
| 3 | `HFS-C-0093` | [ ] | `unclaimed` | 1 | `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0058`, `HFS-C-0062`, `HFS-C-0091`, `HFS-C-0092` | 4500 | `rust` | `pending` | dependency:HFS-C-0054,HFS-C-0062 |
| 4 | `HFS-C-0061` | [ ] | `unclaimed` | 1 | `HFS-C-0091`, `HFS-C-0092`, `HFS-C-0093` | 1100 | `not_applicable` | `pending` | dependency:HFS-C-0093 |
| 5 | `HFS-C-0060` | [ ] | `unclaimed` | 0 | `HFS-C-0047`, `HFS-C-0048`, `HFS-C-0049`, `HFS-C-0051`, `HFS-C-0052`, `HFS-C-0053`, `HFS-C-0054`, `HFS-C-0055`, `HFS-C-0056`, `HFS-C-0057`, `HFS-C-0058`, `HFS-C-0059`, `HFS-C-0061`, `HFS-C-0062`, `HFS-C-0102`, `HFS-C-0105` | 1350 | `not_applicable` | `pending` | dependency:HFS-C-0054,HFS-C-0061,HFS-C-0062 |

## Validation deployment

| Surface | Current state |
|---|---|
| Local 1 TiB backing file | `/home/sansha/.local/share/harnessfs-community/storage/node-local.img` allocated |
| Remote 1 TiB backing file | `sansha@192.168.50.220:/home/sansha/.local/share/harnessfs-community/storage/node-remote.img` allocated |
| Unified namespace | `/hfs` pending the relevant accepted implementation/deployment gates |
| Edition scope | Community only; Enterprise activation forbidden |
