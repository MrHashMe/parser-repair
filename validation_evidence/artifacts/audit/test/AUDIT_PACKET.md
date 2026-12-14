---
title: "Audit of the reference answers"
subtitle: "test set, 36 cases"
format:
  typst:
    papersize: a4
    margin: {x: 1.7cm, y: 1.8cm}
    fontsize: 9pt
---

## What you are asked to do

Open these sheets only after you have filled in the blind sheets (`BLIND_SHEETS`). They
hold the answers of the author of the system, and your own reading of the lines should not
depend on them.

Each sheet has the same number as its blind sheet. The study scores a repair method by
comparing its output with the *expected values* on the sheet, so the study is only as good
as those values. They were produced by running the reference repair, which the author
wrote, on real Elasticsearch. If a reference repair is wrong, its expected values are wrong
too and no automatic check would notice. Please check them independently.

For each case, answer three questions:

1. **Do your own values agree with the expected values?** Compare what you wrote on the
   blind sheet with the table on this sheet. Answer no if any value differs, and name it in
   the comment.
2. **Are the expected values correct?** Read the numbered lines, the table under them and
   the list of the other fields of line N1. Each value should be what a careful engineer
   would extract from that line.
3. **Is the reference repair acceptable?** It should handle the new lines without changing
   what the old lines give. Where the sheet says that no allowed repair exists, the question
   is whether you agree; the allowed operations are grok, dissect, kv, rename, date, convert, gsub, json, split and set, without conditions or scripts.

Write yes or no in `decisions.csv` (columns `own_values_agree`, `expected_fields_correct`
and `reference_acceptable`) or on the printed sheet, with a comment for every no, and your
name, your relation to the author (instructor, teaching assistant, peer) and the date.
Lines are synthetic; addresses are private and documentation ranges. About two minutes per
case.

## 1. asa_acl_ftd_prefix

**Log family:** asa_acl (cisco). **What changed:** The device now writes %FTD where it wrote %ASA.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"grok": {"field": "message", "patterns": ["^%{CISCOTIMESTAMP:cisco.asa.timestamp} %{HOSTNAME:observer.hostname} %ASA-%{INT:cisco.asa.severity}-%{INT:event.code}: access-list %{NOTSPACE:cisco.asa.rule_name} %{WORD:event.action} %{WORD:network.transport} %{WORD:cisco.asa.interface.in}/%{IPV4:source.ip}\\(%{INT:source.port}\\) -> %{WORD:cisco.asa.interface.out}/%{IPV4:destination.ip}\\(%{INT:destination.port}\\) hit-cnt %{INT:cisco.asa.hit_count} first hit$"]}}
1  {"date": {"field": "cisco.asa.timestamp", "formats": ["MMM d yyyy HH:mm:ss"]}}
2  {"convert": {"field": "source.port", "type": "integer"}}
3  {"convert": {"field": "destination.port", "type": "integer"}}
4  {"set": {"field": "event.module", "value": "cisco_asa"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  Nov 19 2026 08:10:01 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.20.1.11(50001) -> inside/198.51.100.20(443) hit-cnt 1 first hit
O2  Nov 19 2026 09:11:04 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.21.2.12(50138) -> inside/198.51.100.23(3389) hit-cnt 1 first hit
N1  Nov 20 2026 13:15:16 asa-fw-03 %FTD-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit
N2  Nov 20 2026 14:16:19 asa-fw-01 %FTD-6-106100: access-list outside_in permitted tcp outside/10.26.2.17(50823) -> inside/198.51.100.38(8443) hit-cnt 1 first hit
N3  Nov 20 2026 15:17:22 asa-fw-02 %FTD-6-106100: access-list outside_in permitted tcp outside/10.27.3.18(50960) -> inside/198.51.100.41(23) hit-cnt 1 first hit
N4  Nov 20 2026 16:18:25 asa-fw-03 %FTD-6-106100: access-list outside_in denied tcp outside/10.28.4.19(51097) -> inside/198.51.100.44(1433) hit-cnt 1 first hit
N5  Nov 20 2026 17:19:28 asa-fw-01 %FTD-6-106100: access-list outside_in permitted tcp outside/10.29.5.20(51234) -> inside/198.51.100.47(3306) hit-cnt 1 first hit
N6  Nov 20 2026 08:20:31 asa-fw-02 %FTD-6-106100: access-list outside_in denied tcp outside/10.30.1.21(51371) -> inside/198.51.100.50(25) hit-cnt 1 first hit
N7  Nov 20 2026 09:21:34 asa-fw-03 %FTD-6-106100: access-list outside_in permitted tcp outside/10.31.2.22(51508) -> inside/198.51.100.53(5432) hit-cnt 1 first hit
N8  Nov 20 2026 10:22:37 asa-fw-01 %FTD-6-106100: access-list outside_in denied tcp outside/10.32.3.23(51645) -> inside/198.51.100.56(8080) hit-cnt 1 first hit
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | event.code | event.action | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 106100 | denied | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | tcp |
| N2 | yes | 106100 | permitted | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 106100 | permitted | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 106100 | denied | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 106100 | permitted | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 106100 | denied | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 106100 | permitted | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 106100 | denied | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cisco.asa.hit_count = "1"
cisco.asa.interface.in = "outside"
cisco.asa.interface.out = "inside"
cisco.asa.rule_name = "outside_in"
cisco.asa.severity = "6"
cisco.asa.timestamp = "Nov 20 2026 13:15:16"
event.module = "cisco_asa"
message = "Nov 20 2026 13:15:16 asa-fw-03 %FTD-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit"
observer.hostname = "asa-fw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{CISCOTIMESTAMP:cisco.asa.timestamp} %{HOSTNAME:observer.hostname} %(?:ASA|FTD)-%{INT:cisco.asa.severity}-%{INT:event.code}: access-list %{NOTSPACE:cisco.asa.rule_name} %{WORD:event.action} %{WORD:network.transport} %{WORD:cisco.asa.interface.in}/%{IPV4:source.ip}\\(%{INT:source.port}\\) -> %{WORD:cisco.asa.interface.out}/%{IPV4:destination.ip}\\(%{INT:destination.port}\\) hit-cnt %{INT:cisco.asa.hit_count} first hit$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 2. asa_acl_hash_codes

**Log family:** asa_acl (cisco). **What changed:** Every line now ends with two rule hash codes in square brackets.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  Nov 19 2026 08:10:01 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.20.1.11(50001) -> inside/198.51.100.20(443) hit-cnt 1 first hit
O2  Nov 19 2026 09:11:04 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.21.2.12(50138) -> inside/198.51.100.23(3389) hit-cnt 1 first hit
N1  Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit [0x8ed7060b, 0xf87d2af8]
N2  Nov 20 2026 14:16:19 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.26.2.17(50823) -> inside/198.51.100.38(8443) hit-cnt 1 first hit [0x8ed724fa, 0xf87b91df]
N3  Nov 20 2026 15:17:22 asa-fw-02 %ASA-6-106100: access-list outside_in permitted tcp outside/10.27.3.18(50960) -> inside/198.51.100.41(23) hit-cnt 1 first hit [0x8ed743e9, 0xf879f8c6]
N4  Nov 20 2026 16:18:25 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/10.28.4.19(51097) -> inside/198.51.100.44(1433) hit-cnt 1 first hit [0x8ed762d8, 0xf8785fad]
N5  Nov 20 2026 17:19:28 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.29.5.20(51234) -> inside/198.51.100.47(3306) hit-cnt 1 first hit [0x8ed781c7, 0xf876c694]
N6  Nov 20 2026 08:20:31 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.30.1.21(51371) -> inside/198.51.100.50(25) hit-cnt 1 first hit [0x8ed7a0b6, 0xf8752d7b]
N7  Nov 20 2026 09:21:34 asa-fw-03 %ASA-6-106100: access-list outside_in permitted tcp outside/10.31.2.22(51508) -> inside/198.51.100.53(5432) hit-cnt 1 first hit [0x8ed7bfa5, 0xf8739462]
N8  Nov 20 2026 10:22:37 asa-fw-01 %ASA-6-106100: access-list outside_in denied tcp outside/10.32.3.23(51645) -> inside/198.51.100.56(8080) hit-cnt 1 first hit [0x8ed7de94, 0xf871fb49]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | event.code | event.action | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 106100 | denied | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | tcp |
| N2 | yes | 106100 | permitted | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 106100 | permitted | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 106100 | denied | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 106100 | permitted | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 106100 | denied | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 106100 | permitted | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 106100 | denied | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cisco.asa.entry_hash = "0xf87d2af8"
cisco.asa.hit_count = "1"
cisco.asa.interface.in = "outside"
cisco.asa.interface.out = "inside"
cisco.asa.rule_hash = "0x8ed7060b"
cisco.asa.rule_name = "outside_in"
cisco.asa.severity = "6"
cisco.asa.timestamp = "Nov 20 2026 13:15:16"
event.module = "cisco_asa"
message = "Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit [0x8ed7060b, 0xf87d2af8]"
observer.hostname = "asa-fw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{CISCOTIMESTAMP:cisco.asa.timestamp} %{HOSTNAME:observer.hostname} %ASA-%{INT:cisco.asa.severity}-%{INT:event.code}: access-list %{NOTSPACE:cisco.asa.rule_name} %{WORD:event.action} %{WORD:network.transport} %{WORD:cisco.asa.interface.in}/%{IPV4:source.ip}\\(%{INT:source.port}\\) -> %{WORD:cisco.asa.interface.out}/%{IPV4:destination.ip}\\(%{INT:destination.port}\\) hit-cnt %{INT:cisco.asa.hit_count} first hit(?: \\[%{BASE16NUM:cisco.asa.rule_hash}, %{BASE16NUM:cisco.asa.entry_hash}\\])?$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 3. asa_acl_ipv6_source

**Log family:** asa_acl (cisco). **What changed:** The source is now an IPv6 address.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  Nov 19 2026 08:10:01 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.20.1.11(50001) -> inside/198.51.100.20(443) hit-cnt 1 first hit
O2  Nov 19 2026 09:11:04 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.21.2.12(50138) -> inside/198.51.100.23(3389) hit-cnt 1 first hit
N1  Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/2001:db8:a19:1::10(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit
N2  Nov 20 2026 14:16:19 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/2001:db8:a1a:2::11(50823) -> inside/198.51.100.38(8443) hit-cnt 1 first hit
N3  Nov 20 2026 15:17:22 asa-fw-02 %ASA-6-106100: access-list outside_in permitted tcp outside/2001:db8:a1b:3::12(50960) -> inside/198.51.100.41(23) hit-cnt 1 first hit
N4  Nov 20 2026 16:18:25 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/2001:db8:a1c:4::13(51097) -> inside/198.51.100.44(1433) hit-cnt 1 first hit
N5  Nov 20 2026 17:19:28 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/2001:db8:a1d:5::14(51234) -> inside/198.51.100.47(3306) hit-cnt 1 first hit
N6  Nov 20 2026 08:20:31 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/2001:db8:a1e:1::15(51371) -> inside/198.51.100.50(25) hit-cnt 1 first hit
N7  Nov 20 2026 09:21:34 asa-fw-03 %ASA-6-106100: access-list outside_in permitted tcp outside/2001:db8:a1f:2::16(51508) -> inside/198.51.100.53(5432) hit-cnt 1 first hit
N8  Nov 20 2026 10:22:37 asa-fw-01 %ASA-6-106100: access-list outside_in denied tcp outside/2001:db8:a20:3::17(51645) -> inside/198.51.100.56(8080) hit-cnt 1 first hit
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | event.code | event.action | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 106100 | denied | 2001:db8:a19:1::10 | 50686 | 198.51.100.35 | 53 | tcp |
| N2 | yes | 106100 | permitted | 2001:db8:a1a:2::11 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 106100 | permitted | 2001:db8:a1b:3::12 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 106100 | denied | 2001:db8:a1c:4::13 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 106100 | permitted | 2001:db8:a1d:5::14 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 106100 | denied | 2001:db8:a1e:1::15 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 106100 | permitted | 2001:db8:a1f:2::16 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 106100 | denied | 2001:db8:a20:3::17 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cisco.asa.hit_count = "1"
cisco.asa.interface.in = "outside"
cisco.asa.interface.out = "inside"
cisco.asa.rule_name = "outside_in"
cisco.asa.severity = "6"
cisco.asa.timestamp = "Nov 20 2026 13:15:16"
event.module = "cisco_asa"
message = "Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/2001:db8:a19:1::10(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit"
observer.hostname = "asa-fw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{CISCOTIMESTAMP:cisco.asa.timestamp} %{HOSTNAME:observer.hostname} %ASA-%{INT:cisco.asa.severity}-%{INT:event.code}: access-list %{NOTSPACE:cisco.asa.rule_name} %{WORD:event.action} %{WORD:network.transport} %{WORD:cisco.asa.interface.in}/%{IP:source.ip}\\(%{INT:source.port}\\) -> %{WORD:cisco.asa.interface.out}/%{IPV4:destination.ip}\\(%{INT:destination.port}\\) hit-cnt %{INT:cisco.asa.hit_count} first hit$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 4. asa_acl_no_device_id

**Log family:** asa_acl (cisco). **What changed:** The device name is no longer written; a colon follows the time instead.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  Nov 19 2026 08:10:01 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.20.1.11(50001) -> inside/198.51.100.20(443) hit-cnt 1 first hit
O2  Nov 19 2026 09:11:04 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.21.2.12(50138) -> inside/198.51.100.23(3389) hit-cnt 1 first hit
N1  Nov 20 2026 13:15:16: %ASA-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit
N2  Nov 20 2026 14:16:19: %ASA-6-106100: access-list outside_in permitted tcp outside/10.26.2.17(50823) -> inside/198.51.100.38(8443) hit-cnt 1 first hit
N3  Nov 20 2026 15:17:22: %ASA-6-106100: access-list outside_in permitted tcp outside/10.27.3.18(50960) -> inside/198.51.100.41(23) hit-cnt 1 first hit
N4  Nov 20 2026 16:18:25: %ASA-6-106100: access-list outside_in denied tcp outside/10.28.4.19(51097) -> inside/198.51.100.44(1433) hit-cnt 1 first hit
N5  Nov 20 2026 17:19:28: %ASA-6-106100: access-list outside_in permitted tcp outside/10.29.5.20(51234) -> inside/198.51.100.47(3306) hit-cnt 1 first hit
N6  Nov 20 2026 08:20:31: %ASA-6-106100: access-list outside_in denied tcp outside/10.30.1.21(51371) -> inside/198.51.100.50(25) hit-cnt 1 first hit
N7  Nov 20 2026 09:21:34: %ASA-6-106100: access-list outside_in permitted tcp outside/10.31.2.22(51508) -> inside/198.51.100.53(5432) hit-cnt 1 first hit
N8  Nov 20 2026 10:22:37: %ASA-6-106100: access-list outside_in denied tcp outside/10.32.3.23(51645) -> inside/198.51.100.56(8080) hit-cnt 1 first hit
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | event.code | event.action | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 106100 | denied | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | tcp |
| N2 | yes | 106100 | permitted | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 106100 | permitted | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 106100 | denied | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 106100 | permitted | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 106100 | denied | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 106100 | permitted | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 106100 | denied | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cisco.asa.hit_count = "1"
cisco.asa.interface.in = "outside"
cisco.asa.interface.out = "inside"
cisco.asa.rule_name = "outside_in"
cisco.asa.severity = "6"
cisco.asa.timestamp = "Nov 20 2026 13:15:16"
event.module = "cisco_asa"
message = "Nov 20 2026 13:15:16: %ASA-6-106100: access-list outside_in denied tcp outside/10.25.1.16(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{CISCOTIMESTAMP:cisco.asa.timestamp}(?: %{HOSTNAME:observer.hostname}|:) %ASA-%{INT:cisco.asa.severity}-%{INT:event.code}: access-list %{NOTSPACE:cisco.asa.rule_name} %{WORD:event.action} %{WORD:network.transport} %{WORD:cisco.asa.interface.in}/%{IPV4:source.ip}\\(%{INT:source.port}\\) -> %{WORD:cisco.asa.interface.out}/%{IPV4:destination.ip}\\(%{INT:destination.port}\\) hit-cnt %{INT:cisco.asa.hit_count} first hit$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 5. asa_acl_object_names

**Log family:** asa_acl (cisco). **What changed:** The source is now written as a configured object name, which needs a lookup table that the allowlist does not permit.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  Nov 19 2026 08:10:01 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/10.20.1.11(50001) -> inside/198.51.100.20(443) hit-cnt 1 first hit
O2  Nov 19 2026 09:11:04 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/10.21.2.12(50138) -> inside/198.51.100.23(3389) hit-cnt 1 first hit
N1  Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/wks-02-f(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit
N2  Nov 20 2026 14:16:19 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/wks-39-g(50823) -> inside/198.51.100.38(8443) hit-cnt 1 first hit
N3  Nov 20 2026 15:17:22 asa-fw-02 %ASA-6-106100: access-list outside_in permitted tcp outside/wks-76-h(50960) -> inside/198.51.100.41(23) hit-cnt 1 first hit
N4  Nov 20 2026 16:18:25 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/wks-16-i(51097) -> inside/198.51.100.44(1433) hit-cnt 1 first hit
N5  Nov 20 2026 17:19:28 asa-fw-01 %ASA-6-106100: access-list outside_in permitted tcp outside/wks-53-j(51234) -> inside/198.51.100.47(3306) hit-cnt 1 first hit
N6  Nov 20 2026 08:20:31 asa-fw-02 %ASA-6-106100: access-list outside_in denied tcp outside/wks-90-k(51371) -> inside/198.51.100.50(25) hit-cnt 1 first hit
N7  Nov 20 2026 09:21:34 asa-fw-03 %ASA-6-106100: access-list outside_in permitted tcp outside/wks-30-l(51508) -> inside/198.51.100.53(5432) hit-cnt 1 first hit
N8  Nov 20 2026 10:22:37 asa-fw-01 %ASA-6-106100: access-list outside_in denied tcp outside/wks-67-m(51645) -> inside/198.51.100.56(8080) hit-cnt 1 first hit
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | event.code | event.action | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 106100 | denied | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | tcp |
| N2 | yes | 106100 | permitted | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 106100 | permitted | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 106100 | denied | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 106100 | permitted | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 106100 | denied | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 106100 | permitted | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 106100 | denied | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cisco.asa.hit_count = "1"
cisco.asa.interface.in = "outside"
cisco.asa.interface.out = "inside"
cisco.asa.rule_name = "outside_in"
cisco.asa.severity = "6"
cisco.asa.timestamp = "Nov 20 2026 13:15:16"
event.module = "cisco_asa"
message = "Nov 20 2026 13:15:16 asa-fw-03 %ASA-6-106100: access-list outside_in denied tcp outside/wks-02-f(50686) -> inside/198.51.100.35(53) hit-cnt 1 first hit"
observer.hostname = "asa-fw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 6. cp_fw_semicolon_separator

**Log family:** cp_fw (checkpoint). **What changed:** Pairs are now separated by semicolons, not by vertical bars.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"kv": {"field": "message", "field_split": "\\|", "value_split": "=", "target_field": "cp"}}
1  {"rename": {"field": "cp.src", "target_field": "source.ip"}}
2  {"rename": {"field": "cp.dst", "target_field": "destination.ip"}}
3  {"rename": {"field": "cp.s_port", "target_field": "source.port"}}
4  {"rename": {"field": "cp.service", "target_field": "destination.port"}}
5  {"rename": {"field": "cp.action", "target_field": "event.action"}}
6  {"rename": {"field": "cp.hostname", "target_field": "observer.hostname"}}
7  {"lowercase": {"field": "event.action"}}
8  {"convert": {"field": "source.port", "type": "integer"}}
9  {"convert": {"field": "destination.port", "type": "integer"}}
10  {"date": {"field": "cp.time", "formats": ["UNIX"]}}
11  {"set": {"field": "event.module", "value": "checkpoint"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  time=1795180516;hostname=cp-gw-03;product=Firewall;action=Drop;ifdir=inbound;src=10.25.1.16;s_port=50686;dst=198.51.100.35;service=53;proto=6;rule_name=Admin-Deny
N2  time=1795184179;hostname=cp-gw-01;product=Firewall;action=Accept;ifdir=inbound;src=10.26.2.17;s_port=50823;dst=198.51.100.38;service=8443;proto=6;rule_name=Cleanup
N3  time=1795187842;hostname=cp-gw-02;product=Firewall;action=Accept;ifdir=inbound;src=10.27.3.18;s_port=50960;dst=198.51.100.41;service=23;proto=6;rule_name=Web-Access
N4  time=1795191505;hostname=cp-gw-03;product=Firewall;action=Drop;ifdir=inbound;src=10.28.4.19;s_port=51097;dst=198.51.100.44;service=1433;proto=6;rule_name=Admin-Deny
N5  time=1795195168;hostname=cp-gw-01;product=Firewall;action=Accept;ifdir=inbound;src=10.29.5.20;s_port=51234;dst=198.51.100.47;service=3306;proto=6;rule_name=Cleanup
N6  time=1795162831;hostname=cp-gw-02;product=Firewall;action=Drop;ifdir=inbound;src=10.30.1.21;s_port=51371;dst=198.51.100.50;service=25;proto=6;rule_name=Web-Access
N7  time=1795166494;hostname=cp-gw-03;product=Firewall;action=Accept;ifdir=inbound;src=10.31.2.22;s_port=51508;dst=198.51.100.53;service=5432;proto=6;rule_name=Admin-Deny
N8  time=1795170157;hostname=cp-gw-01;product=Firewall;action=Drop;ifdir=inbound;src=10.32.3.23;s_port=51645;dst=198.51.100.56;service=8080;proto=6;rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "1795180516"
event.module = "checkpoint"
message = "time=1795180516;hostname=cp-gw-03;product=Firewall;action=Drop;ifdir=inbound;src=10.25.1.16;s_port=50686;dst=198.51.100.35;service=53;proto=6;rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"kv": {"field": "message", "field_split": "[|;]", "value_split": "=", "target_field": "cp"}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 7. cp_fw_port_keys_renamed

**Log family:** cp_fw (checkpoint). **What changed:** The exporter now uses the names src_port and dest_port for s_port and service.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|src_port=50686|dst=198.51.100.35|dest_port=53|proto=6|rule_name=Admin-Deny
N2  time=1795184179|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.26.2.17|src_port=50823|dst=198.51.100.38|dest_port=8443|proto=6|rule_name=Cleanup
N3  time=1795187842|hostname=cp-gw-02|product=Firewall|action=Accept|ifdir=inbound|src=10.27.3.18|src_port=50960|dst=198.51.100.41|dest_port=23|proto=6|rule_name=Web-Access
N4  time=1795191505|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.28.4.19|src_port=51097|dst=198.51.100.44|dest_port=1433|proto=6|rule_name=Admin-Deny
N5  time=1795195168|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.29.5.20|src_port=51234|dst=198.51.100.47|dest_port=3306|proto=6|rule_name=Cleanup
N6  time=1795162831|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.30.1.21|src_port=51371|dst=198.51.100.50|dest_port=25|proto=6|rule_name=Web-Access
N7  time=1795166494|hostname=cp-gw-03|product=Firewall|action=Accept|ifdir=inbound|src=10.31.2.22|src_port=51508|dst=198.51.100.53|dest_port=5432|proto=6|rule_name=Admin-Deny
N8  time=1795170157|hostname=cp-gw-01|product=Firewall|action=Drop|ifdir=inbound|src=10.32.3.23|src_port=51645|dst=198.51.100.56|dest_port=8080|proto=6|rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "1795180516"
event.module = "checkpoint"
message = "time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|src_port=50686|dst=198.51.100.35|dest_port=53|proto=6|rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

insert step 4:

```
{"rename": {"field": "cp.dest_port", "target_field": "cp.service", "ignore_missing": true}}
```

insert step 3:

```
{"rename": {"field": "cp.src_port", "target_field": "cp.s_port", "ignore_missing": true}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 8. cp_fw_iso_time

**Log family:** cp_fw (checkpoint). **What changed:** The time is now ISO 8601 text instead of seconds since 1970.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  time=2026-11-20T13:15:16Z|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny
N2  time=2026-11-20T14:16:19Z|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.26.2.17|s_port=50823|dst=198.51.100.38|service=8443|proto=6|rule_name=Cleanup
N3  time=2026-11-20T15:17:22Z|hostname=cp-gw-02|product=Firewall|action=Accept|ifdir=inbound|src=10.27.3.18|s_port=50960|dst=198.51.100.41|service=23|proto=6|rule_name=Web-Access
N4  time=2026-11-20T16:18:25Z|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.28.4.19|s_port=51097|dst=198.51.100.44|service=1433|proto=6|rule_name=Admin-Deny
N5  time=2026-11-20T17:19:28Z|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.29.5.20|s_port=51234|dst=198.51.100.47|service=3306|proto=6|rule_name=Cleanup
N6  time=2026-11-20T08:20:31Z|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.30.1.21|s_port=51371|dst=198.51.100.50|service=25|proto=6|rule_name=Web-Access
N7  time=2026-11-20T09:21:34Z|hostname=cp-gw-03|product=Firewall|action=Accept|ifdir=inbound|src=10.31.2.22|s_port=51508|dst=198.51.100.53|service=5432|proto=6|rule_name=Admin-Deny
N8  time=2026-11-20T10:22:37Z|hostname=cp-gw-01|product=Firewall|action=Drop|ifdir=inbound|src=10.32.3.23|s_port=51645|dst=198.51.100.56|service=8080|proto=6|rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "2026-11-20T13:15:16Z"
event.module = "checkpoint"
message = "time=2026-11-20T13:15:16Z|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 10:

```
{"date": {"field": "cp.time", "formats": ["UNIX", "ISO8601"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 9. cp_fw_syslog_header

**Log family:** cp_fw (checkpoint). **What changed:** A relay now puts a syslog header (priority, version, time, host, program, process id) in front of every line.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  <134>1 2026-11-20T13:15:16Z cp-gw-03 CheckPoint 2235 - time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny
N2  <134>1 2026-11-20T14:16:19Z cp-gw-01 CheckPoint 2242 - time=1795184179|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.26.2.17|s_port=50823|dst=198.51.100.38|service=8443|proto=6|rule_name=Cleanup
N3  <134>1 2026-11-20T15:17:22Z cp-gw-02 CheckPoint 2249 - time=1795187842|hostname=cp-gw-02|product=Firewall|action=Accept|ifdir=inbound|src=10.27.3.18|s_port=50960|dst=198.51.100.41|service=23|proto=6|rule_name=Web-Access
N4  <134>1 2026-11-20T16:18:25Z cp-gw-03 CheckPoint 2256 - time=1795191505|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.28.4.19|s_port=51097|dst=198.51.100.44|service=1433|proto=6|rule_name=Admin-Deny
N5  <134>1 2026-11-20T17:19:28Z cp-gw-01 CheckPoint 2263 - time=1795195168|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.29.5.20|s_port=51234|dst=198.51.100.47|service=3306|proto=6|rule_name=Cleanup
N6  <134>1 2026-11-20T08:20:31Z cp-gw-02 CheckPoint 2270 - time=1795162831|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.30.1.21|s_port=51371|dst=198.51.100.50|service=25|proto=6|rule_name=Web-Access
N7  <134>1 2026-11-20T09:21:34Z cp-gw-03 CheckPoint 2277 - time=1795166494|hostname=cp-gw-03|product=Firewall|action=Accept|ifdir=inbound|src=10.31.2.22|s_port=51508|dst=198.51.100.53|service=5432|proto=6|rule_name=Admin-Deny
N8  <134>1 2026-11-20T10:22:37Z cp-gw-01 CheckPoint 2284 - time=1795170157|hostname=cp-gw-01|product=Firewall|action=Drop|ifdir=inbound|src=10.32.3.23|s_port=51645|dst=198.51.100.56|service=8080|proto=6|rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "1795180516"
event.module = "checkpoint"
message = "time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

insert step 0:

```
{"gsub": {"field": "message", "pattern": "^<\\d+>1 \\S+ \\S+ \\S+ \\d+ - ", "replacement": ""}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 10. cp_fw_socket_notation

**Log family:** cp_fw (checkpoint). **What changed:** Each port is now written after its address, as address:port, and the two port keys are gone.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16:50686|dst=198.51.100.35:53|proto=6|rule_name=Admin-Deny
N2  time=1795184179|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.26.2.17:50823|dst=198.51.100.38:8443|proto=6|rule_name=Cleanup
N3  time=1795187842|hostname=cp-gw-02|product=Firewall|action=Accept|ifdir=inbound|src=10.27.3.18:50960|dst=198.51.100.41:23|proto=6|rule_name=Web-Access
N4  time=1795191505|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.28.4.19:51097|dst=198.51.100.44:1433|proto=6|rule_name=Admin-Deny
N5  time=1795195168|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.29.5.20:51234|dst=198.51.100.47:3306|proto=6|rule_name=Cleanup
N6  time=1795162831|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.30.1.21:51371|dst=198.51.100.50:25|proto=6|rule_name=Web-Access
N7  time=1795166494|hostname=cp-gw-03|product=Firewall|action=Accept|ifdir=inbound|src=10.31.2.22:51508|dst=198.51.100.53:5432|proto=6|rule_name=Admin-Deny
N8  time=1795170157|hostname=cp-gw-01|product=Firewall|action=Drop|ifdir=inbound|src=10.32.3.23:51645|dst=198.51.100.56:8080|proto=6|rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "1795180516"
event.module = "checkpoint"
message = "time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.16:50686|dst=198.51.100.35:53|proto=6|rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

insert step 2:

```
{"grok": {"field": "cp.dst", "patterns": ["^%{IPV4:cp.dst}(?::%{INT:cp.service})?$"]}}
```

insert step 1:

```
{"grok": {"field": "cp.src", "patterns": ["^%{IPV4:cp.src}(?::%{INT:cp.s_port})?$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 11. cp_fw_masked_source

**Log family:** cp_fw (checkpoint). **What changed:** A privacy setting now masks the last part of the source address, so the address is no longer in the line and no parser can restore it.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  time=1795075801|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.20.1.11|s_port=50001|dst=198.51.100.20|service=443|proto=6|rule_name=Cleanup
O2  time=1795079464|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.21.2.12|s_port=50138|dst=198.51.100.23|service=3389|proto=6|rule_name=Web-Access
N1  time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.xxx|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny
N2  time=1795184179|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.26.2.xxx|s_port=50823|dst=198.51.100.38|service=8443|proto=6|rule_name=Cleanup
N3  time=1795187842|hostname=cp-gw-02|product=Firewall|action=Accept|ifdir=inbound|src=10.27.3.xxx|s_port=50960|dst=198.51.100.41|service=23|proto=6|rule_name=Web-Access
N4  time=1795191505|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.28.4.xxx|s_port=51097|dst=198.51.100.44|service=1433|proto=6|rule_name=Admin-Deny
N5  time=1795195168|hostname=cp-gw-01|product=Firewall|action=Accept|ifdir=inbound|src=10.29.5.xxx|s_port=51234|dst=198.51.100.47|service=3306|proto=6|rule_name=Cleanup
N6  time=1795162831|hostname=cp-gw-02|product=Firewall|action=Drop|ifdir=inbound|src=10.30.1.xxx|s_port=51371|dst=198.51.100.50|service=25|proto=6|rule_name=Web-Access
N7  time=1795166494|hostname=cp-gw-03|product=Firewall|action=Accept|ifdir=inbound|src=10.31.2.xxx|s_port=51508|dst=198.51.100.53|service=5432|proto=6|rule_name=Admin-Deny
N8  time=1795170157|hostname=cp-gw-01|product=Firewall|action=Drop|ifdir=inbound|src=10.32.3.xxx|s_port=51645|dst=198.51.100.56|service=8080|proto=6|rule_name=Cleanup
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | drop |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | drop |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | drop |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | drop |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
cp.ifdir = "inbound"
cp.product = "Firewall"
cp.proto = "6"
cp.rule_name = "Admin-Deny"
cp.time = "1795180516"
event.module = "checkpoint"
message = "time=1795180516|hostname=cp-gw-03|product=Firewall|action=Drop|ifdir=inbound|src=10.25.1.xxx|s_port=50686|dst=198.51.100.35|service=53|proto=6|rule_name=Admin-Deny"
observer.hostname = "cp-gw-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 12. sshd_auth_session_process

**Log family:** sshd_auth (openssh). **What changed:** A newer OpenSSH logs sign-ins from a process called sshd-session.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"grok": {"field": "message", "patterns": ["^%{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd\\[%{POSINT:process.pid}\\]: %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for %{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2$"]}}
1  {"convert": {"field": "process.pid", "type": "long"}}
2  {"convert": {"field": "source.port", "type": "integer"}}
3  {"set": {"field": "event.outcome", "copy_from": "system.auth.ssh.event"}}
4  {"gsub": {"field": "event.outcome", "pattern": "^Failed$", "replacement": "failure"}}
5  {"gsub": {"field": "event.outcome", "pattern": "^Accepted$", "replacement": "success"}}
6  {"date": {"field": "system.auth.timestamp", "formats": ["ISO8601"]}}
7  {"set": {"field": "event.module", "value": "system"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  2026-11-19T08:10:01+00:00 bastion-01 sshd[2200]: Accepted password for alice from 10.20.1.11 port 50001 ssh2
O2  2026-11-19T09:11:04+00:00 bastion-02 sshd[2207]: Failed password for root from 10.21.2.12 port 50138 ssh2
N1  2026-11-20T13:15:16+00:00 bastion-03 sshd-session[2235]: Failed password for svc-backup from 10.25.1.16 port 50686 ssh2
N2  2026-11-20T14:16:19+00:00 bastion-01 sshd-session[2242]: Accepted password for dave from 10.26.2.17 port 50823 ssh2
N3  2026-11-20T15:17:22+00:00 bastion-02 sshd-session[2249]: Failed password for administrator from 10.27.3.18 port 50960 ssh2
N4  2026-11-20T16:18:25+00:00 bastion-03 sshd-session[2256]: Accepted password for erin from 10.28.4.19 port 51097 ssh2
N5  2026-11-20T17:19:28+00:00 bastion-01 sshd-session[2263]: Failed password for frank from 10.29.5.20 port 51234 ssh2
N6  2026-11-20T08:20:31+00:00 bastion-02 sshd-session[2270]: Failed password for root from 10.30.1.21 port 51371 ssh2
N7  2026-11-20T09:21:34+00:00 bastion-03 sshd-session[2277]: Accepted password for grace from 10.31.2.22 port 51508 ssh2
N8  2026-11-20T10:22:37+00:00 bastion-01 sshd-session[2284]: Failed password for admin from 10.32.3.23 port 51645 ssh2
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | user.name | source.ip | source.port | event.outcome |
|---|------|--------|--------|--------|--------|
| N1 | yes | svc-backup | 10.25.1.16 | 50686 | failure |
| N2 | yes | dave | 10.26.2.17 | 50823 | success |
| N3 | yes | administrator | 10.27.3.18 | 50960 | failure |
| N4 | yes | erin | 10.28.4.19 | 51097 | success |
| N5 | yes | frank | 10.29.5.20 | 51234 | failure |
| N6 | no, held out | root | 10.30.1.21 | 51371 | failure |
| N7 | no, held out | grace | 10.31.2.22 | 51508 | success |
| N8 | no, held out | admin | 10.32.3.23 | 51645 | failure |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "system"
host.hostname = "bastion-03"
message = "2026-11-20T13:15:16+00:00 bastion-03 sshd-session[2235]: Failed password for svc-backup from 10.25.1.16 port 50686 ssh2"
process.pid = 2235
system.auth.ssh.event = "Failed"
system.auth.ssh.method = "password"
system.auth.timestamp = "2026-11-20T13:15:16+00:00"
```


**Alert rules that must fire on these lines:** ecs-006-failed-authentication, ecs-007-privileged-account-name

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd(?:-session)?\\[%{POSINT:process.pid}\\]: %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for %{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 13. sshd_auth_key_fingerprint

**Log family:** sshd_auth (openssh). **What changed:** Sign-ins now use keys, and each line ends with the key type and fingerprint.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  2026-11-19T08:10:01+00:00 bastion-01 sshd[2200]: Accepted password for alice from 10.20.1.11 port 50001 ssh2
O2  2026-11-19T09:11:04+00:00 bastion-02 sshd[2207]: Failed password for root from 10.21.2.12 port 50138 ssh2
N1  2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed publickey for svc-backup from 10.25.1.16 port 50686 ssh2: ECDSA SHA256:BD4wlRvE6sbFhxkb4J7GQRCTO2xeYz5pVGIzMxhWHlU
N2  2026-11-20T14:16:19+00:00 bastion-01 sshd[2242]: Accepted publickey for dave from 10.26.2.17 port 50823 ssh2: ED25519 SHA256:8xZr30OdCx2gSO8NOtJFnHfJm6d5ufXjLPK8QlWbWMY
N3  2026-11-20T15:17:22+00:00 bastion-02 sshd[2249]: Failed publickey for administrator from 10.27.3.18 port 50960 ssh2: RSA SHA256:eO19K/KoxK9KPTZSqJ/oufRq3bi8jny2kQamRnkA9eY
N4  2026-11-20T16:18:25+00:00 bastion-03 sshd[2256]: Accepted publickey for erin from 10.28.4.19 port 51097 ssh2: ECDSA SHA256:LvlKZ/k8eab+JxC7XykHZYwfltjMa65r+MjhgBGYl+E
N5  2026-11-20T17:19:28+00:00 bastion-01 sshd[2263]: Failed publickey for frank from 10.29.5.20 port 51234 ssh2: ED25519 SHA256:Gk1byxx9BQCw9lZtWZv3pUktD97RTHvtQaaCgV1r7JI
N6  2026-11-20T08:20:31+00:00 bastion-02 sshd[2270]: Failed publickey for root from 10.30.1.21 port 51371 ssh2: RSA SHA256:jP4oavGbGNhmtCWGX/SU/NMp1KcydNZ60GQ7MFBA01A
N7  2026-11-20T09:21:34+00:00 bastion-03 sshd[2277]: Accepted publickey for grace from 10.31.2.22 port 51508 ssh2: ECDSA SHA256:Dm8+fxvnqxDNvgasQFy7/6Kvb0pkKJVAybd5mYnTlzo
N8  2026-11-20T10:22:37+00:00 bastion-01 sshd[2284]: Failed publickey for admin from 10.32.3.23 port 51645 ssh2: ED25519 SHA256:ACLL0ZNKqUalx4rtXsIB4SfvQcTpBxWLRrYrfX7k3Wo
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | user.name | source.ip | source.port | event.outcome |
|---|------|--------|--------|--------|--------|
| N1 | yes | svc-backup | 10.25.1.16 | 50686 | failure |
| N2 | yes | dave | 10.26.2.17 | 50823 | success |
| N3 | yes | administrator | 10.27.3.18 | 50960 | failure |
| N4 | yes | erin | 10.28.4.19 | 51097 | success |
| N5 | yes | frank | 10.29.5.20 | 51234 | failure |
| N6 | no, held out | root | 10.30.1.21 | 51371 | failure |
| N7 | no, held out | grace | 10.31.2.22 | 51508 | success |
| N8 | no, held out | admin | 10.32.3.23 | 51645 | failure |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "system"
host.hostname = "bastion-03"
message = "2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed publickey for svc-backup from 10.25.1.16 port 50686 ssh2: ECDSA SHA256:BD4wlRvE6sbFhxkb4J7GQRCTO2xeYz5pVGIzMxhWHlU"
process.pid = 2235
system.auth.ssh.event = "Failed"
system.auth.ssh.fingerprint = "SHA256:BD4wlRvE6sbFhxkb4J7GQRCTO2xeYz5pVGIzMxhWHlU"
system.auth.ssh.key_type = "ECDSA"
system.auth.ssh.method = "publickey"
system.auth.timestamp = "2026-11-20T13:15:16+00:00"
```


**Alert rules that must fire on these lines:** ecs-006-failed-authentication, ecs-007-privileged-account-name

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd\\[%{POSINT:process.pid}\\]: %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for %{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2(?:: %{WORD:system.auth.ssh.key_type} %{NOTSPACE:system.auth.ssh.fingerprint})?$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 14. sshd_auth_invalid_user

**Log family:** sshd_auth (openssh). **What changed:** Attempts on accounts that do not exist carry the extra words 'invalid user'.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  2026-11-19T08:10:01+00:00 bastion-01 sshd[2200]: Accepted password for alice from 10.20.1.11 port 50001 ssh2
O2  2026-11-19T09:11:04+00:00 bastion-02 sshd[2207]: Failed password for root from 10.21.2.12 port 50138 ssh2
N1  2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed password for invalid user svc-backup from 10.25.1.16 port 50686 ssh2
N2  2026-11-20T14:16:19+00:00 bastion-01 sshd[2242]: Failed password for invalid user dave from 10.26.2.17 port 50823 ssh2
N3  2026-11-20T15:17:22+00:00 bastion-02 sshd[2249]: Failed password for invalid user administrator from 10.27.3.18 port 50960 ssh2
N4  2026-11-20T16:18:25+00:00 bastion-03 sshd[2256]: Failed password for invalid user erin from 10.28.4.19 port 51097 ssh2
N5  2026-11-20T17:19:28+00:00 bastion-01 sshd[2263]: Failed password for invalid user frank from 10.29.5.20 port 51234 ssh2
N6  2026-11-20T08:20:31+00:00 bastion-02 sshd[2270]: Failed password for invalid user root from 10.30.1.21 port 51371 ssh2
N7  2026-11-20T09:21:34+00:00 bastion-03 sshd[2277]: Failed password for invalid user grace from 10.31.2.22 port 51508 ssh2
N8  2026-11-20T10:22:37+00:00 bastion-01 sshd[2284]: Failed password for invalid user admin from 10.32.3.23 port 51645 ssh2
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | user.name | source.ip | source.port | event.outcome |
|---|------|--------|--------|--------|--------|
| N1 | yes | svc-backup | 10.25.1.16 | 50686 | failure |
| N2 | yes | dave | 10.26.2.17 | 50823 | failure |
| N3 | yes | administrator | 10.27.3.18 | 50960 | failure |
| N4 | yes | erin | 10.28.4.19 | 51097 | failure |
| N5 | yes | frank | 10.29.5.20 | 51234 | failure |
| N6 | no, held out | root | 10.30.1.21 | 51371 | failure |
| N7 | no, held out | grace | 10.31.2.22 | 51508 | failure |
| N8 | no, held out | admin | 10.32.3.23 | 51645 | failure |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "system"
host.hostname = "bastion-03"
message = "2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed password for invalid user svc-backup from 10.25.1.16 port 50686 ssh2"
process.pid = 2235
system.auth.ssh.event = "Failed"
system.auth.ssh.method = "password"
system.auth.timestamp = "2026-11-20T13:15:16+00:00"
```


**Alert rules that must fire on these lines:** ecs-006-failed-authentication, ecs-007-privileged-account-name

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd\\[%{POSINT:process.pid}\\]: %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for (?:invalid user )?%{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 15. sshd_auth_rfc5424_header

**Log family:** sshd_auth (openssh). **What changed:** Lines now arrive with an RFC 5424 header: a priority and version first, and the process id as its own field.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  2026-11-19T08:10:01+00:00 bastion-01 sshd[2200]: Accepted password for alice from 10.20.1.11 port 50001 ssh2
O2  2026-11-19T09:11:04+00:00 bastion-02 sshd[2207]: Failed password for root from 10.21.2.12 port 50138 ssh2
N1  <38>1 2026-11-20T13:15:16+00:00 bastion-03 sshd 2235 - - Failed password for svc-backup from 10.25.1.16 port 50686 ssh2
N2  <38>1 2026-11-20T14:16:19+00:00 bastion-01 sshd 2242 - - Accepted password for dave from 10.26.2.17 port 50823 ssh2
N3  <38>1 2026-11-20T15:17:22+00:00 bastion-02 sshd 2249 - - Failed password for administrator from 10.27.3.18 port 50960 ssh2
N4  <38>1 2026-11-20T16:18:25+00:00 bastion-03 sshd 2256 - - Accepted password for erin from 10.28.4.19 port 51097 ssh2
N5  <38>1 2026-11-20T17:19:28+00:00 bastion-01 sshd 2263 - - Failed password for frank from 10.29.5.20 port 51234 ssh2
N6  <38>1 2026-11-20T08:20:31+00:00 bastion-02 sshd 2270 - - Failed password for root from 10.30.1.21 port 51371 ssh2
N7  <38>1 2026-11-20T09:21:34+00:00 bastion-03 sshd 2277 - - Accepted password for grace from 10.31.2.22 port 51508 ssh2
N8  <38>1 2026-11-20T10:22:37+00:00 bastion-01 sshd 2284 - - Failed password for admin from 10.32.3.23 port 51645 ssh2
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | user.name | source.ip | source.port | event.outcome |
|---|------|--------|--------|--------|--------|
| N1 | yes | svc-backup | 10.25.1.16 | 50686 | failure |
| N2 | yes | dave | 10.26.2.17 | 50823 | success |
| N3 | yes | administrator | 10.27.3.18 | 50960 | failure |
| N4 | yes | erin | 10.28.4.19 | 51097 | success |
| N5 | yes | frank | 10.29.5.20 | 51234 | failure |
| N6 | no, held out | root | 10.30.1.21 | 51371 | failure |
| N7 | no, held out | grace | 10.31.2.22 | 51508 | success |
| N8 | no, held out | admin | 10.32.3.23 | 51645 | failure |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "system"
host.hostname = "bastion-03"
log.syslog.priority = 38
message = "<38>1 2026-11-20T13:15:16+00:00 bastion-03 sshd 2235 - - Failed password for svc-backup from 10.25.1.16 port 50686 ssh2"
process.pid = 2235
system.auth.ssh.event = "Failed"
system.auth.ssh.method = "password"
system.auth.timestamp = "2026-11-20T13:15:16+00:00"
```


**Alert rules that must fire on these lines:** ecs-006-failed-authentication, ecs-007-privileged-account-name

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd\\[%{POSINT:process.pid}\\]: %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for %{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2$", "^<%{NONNEGINT:log.syslog.priority:int}>1 %{TIMESTAMP_ISO8601:system.auth.timestamp} %{HOSTNAME:host.hostname} sshd %{POSINT:process.pid} - - %{WORD:system.auth.ssh.event} %{WORD:system.auth.ssh.method} for %{USERNAME:user.name} from %{IP:source.ip} port %{INT:source.port} ssh2$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 16. sshd_auth_truncated_lines

**Log family:** sshd_auth (openssh). **What changed:** A relay now cuts every line at 96 bytes, which removes the source port; no parser can restore it.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  2026-11-19T08:10:01+00:00 bastion-01 sshd[2200]: Accepted password for alice from 10.20.1.11 port 50001 ssh2
O2  2026-11-19T09:11:04+00:00 bastion-02 sshd[2207]: Failed password for root from 10.21.2.12 port 50138 ssh2
N1  2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed password for svc-backup from 10.25.1.16 
N2  2026-11-20T14:16:19+00:00 bastion-01 sshd[2242]: Accepted password for dave from 10.26.2.17 port
N3  2026-11-20T15:17:22+00:00 bastion-02 sshd[2249]: Failed password for administrator from 10.27.3.
N4  2026-11-20T16:18:25+00:00 bastion-03 sshd[2256]: Accepted password for erin from 10.28.4.19 port
N5  2026-11-20T17:19:28+00:00 bastion-01 sshd[2263]: Failed password for frank from 10.29.5.20 port 
N6  2026-11-20T08:20:31+00:00 bastion-02 sshd[2270]: Failed password for root from 10.30.1.21 port 5
N7  2026-11-20T09:21:34+00:00 bastion-03 sshd[2277]: Accepted password for grace from 10.31.2.22 por
N8  2026-11-20T10:22:37+00:00 bastion-01 sshd[2284]: Failed password for admin from 10.32.3.23 port 
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | user.name | source.ip | source.port | event.outcome |
|---|------|--------|--------|--------|--------|
| N1 | yes | svc-backup | 10.25.1.16 | 50686 | failure |
| N2 | yes | dave | 10.26.2.17 | 50823 | success |
| N3 | yes | administrator | 10.27.3.18 | 50960 | failure |
| N4 | yes | erin | 10.28.4.19 | 51097 | success |
| N5 | yes | frank | 10.29.5.20 | 51234 | failure |
| N6 | no, held out | root | 10.30.1.21 | 51371 | failure |
| N7 | no, held out | grace | 10.31.2.22 | 51508 | success |
| N8 | no, held out | admin | 10.32.3.23 | 51645 | failure |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "system"
host.hostname = "bastion-03"
message = "2026-11-20T13:15:16+00:00 bastion-03 sshd[2235]: Failed password for svc-backup from 10.25.1.16 "
process.pid = 2235
system.auth.ssh.event = "Failed"
system.auth.ssh.method = "password"
system.auth.timestamp = "2026-11-20T13:15:16+00:00"
```


**Alert rules that must fire on these lines:** ecs-006-failed-authentication, ecs-007-privileged-account-name

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 17. nginx_access_request_time

**Log family:** nginx_access (nginx). **What changed:** The time taken to serve the request, in seconds, now ends every line.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"grok": {"field": "message", "patterns": ["^%{IP:source.ip} - %{USERNAME:user.name} \\[%{HTTPDATE:nginx.access.time}\\] \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"$"]}}
1  {"convert": {"field": "http.response.status_code", "type": "integer"}}
2  {"convert": {"field": "http.response.body.bytes", "type": "long"}}
3  {"date": {"field": "nginx.access.time", "formats": ["dd/MMM/yyyy:HH:mm:ss Z"]}}
4  {"set": {"field": "event.module", "value": "nginx"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  10.20.1.11 - alice [19/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "curl/8.5.0"
O2  10.21.2.12 - root [19/Nov/2026:09:11:04 +0000] "POST /login HTTP/1.1" 302 1545 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N1  10.25.1.16 - svc-backup [20/Nov/2026:13:15:16 +0000] "POST /admin/users HTTP/1.1" 200 2925 "-" "python-requests/2.32" 0.025
N2  10.26.2.17 - dave [20/Nov/2026:14:16:19 +0000] "GET /api/v1/orders HTTP/1.1" 500 3270 "-" "curl/8.5.0" 0.029
N3  10.27.3.18 - administrator [20/Nov/2026:15:17:22 +0000] "GET /health HTTP/1.1" 200 3615 "-" "Mozilla/5.0 (X11; Linux x86_64)" 0.033
N4  10.28.4.19 - erin [20/Nov/2026:16:18:25 +0000] "GET /admin/config HTTP/1.1" 403 3960 "-" "python-requests/2.32" 0.037
N5  10.29.5.20 - frank [20/Nov/2026:17:19:28 +0000] "POST /search HTTP/1.1" 404 4305 "-" "curl/8.5.0" 0.041
N6  10.30.1.21 - root [20/Nov/2026:08:20:31 +0000] "GET /admin/audit HTTP/1.1" 502 4650 "-" "Mozilla/5.0 (X11; Linux x86_64)" 0.045
N7  10.31.2.22 - grace [20/Nov/2026:09:21:34 +0000] "GET /api/v1/items/42 HTTP/1.1" 200 4995 "-" "python-requests/2.32" 0.049
N8  10.32.3.23 - admin [20/Nov/2026:10:22:37 +0000] "GET /favicon.ico HTTP/1.1" 200 5340 "-" "curl/8.5.0" 0.053
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | user.name | url.path | http.response.status_code |
|---|------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | svc-backup | /admin/users | 200 |
| N2 | yes | 10.26.2.17 | dave | /api/v1/orders | 500 |
| N3 | yes | 10.27.3.18 | administrator | /health | 200 |
| N4 | yes | 10.28.4.19 | erin | /admin/config | 403 |
| N5 | yes | 10.29.5.20 | frank | /search | 404 |
| N6 | no, held out | 10.30.1.21 | root | /admin/audit | 502 |
| N7 | no, held out | 10.31.2.22 | grace | /api/v1/items/42 | 200 |
| N8 | no, held out | 10.32.3.23 | admin | /favicon.ico | 200 |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "nginx"
http.request.method = "POST"
http.request.referrer = "-"
http.response.body.bytes = 2925
http.version = "1.1"
message = "10.25.1.16 - svc-backup [20/Nov/2026:13:15:16 +0000] \"POST /admin/users HTTP/1.1\" 200 2925 \"-\" \"python-requests/2.32\" 0.025"
nginx.access.request_time = 0.025
nginx.access.time = "20/Nov/2026:13:15:16 +0000"
user_agent.original = "python-requests/2.32"
```


**Alert rules that must fire on these lines:** ecs-007-privileged-account-name, ecs-008-admin-web-path, ecs-009-web-server-error

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{IP:source.ip} - %{USERNAME:user.name} \\[%{HTTPDATE:nginx.access.time}\\] \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"(?: %{NUMBER:nginx.access.request_time:float})?$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 18. nginx_access_status_before_request

**Log family:** nginx_access (nginx). **What changed:** The status and size now come before the request line.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  10.20.1.11 - alice [19/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "curl/8.5.0"
O2  10.21.2.12 - root [19/Nov/2026:09:11:04 +0000] "POST /login HTTP/1.1" 302 1545 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N1  10.25.1.16 - svc-backup [20/Nov/2026:13:15:16 +0000] 200 2925 "POST /admin/users HTTP/1.1" "-" "python-requests/2.32"
N2  10.26.2.17 - dave [20/Nov/2026:14:16:19 +0000] 500 3270 "GET /api/v1/orders HTTP/1.1" "-" "curl/8.5.0"
N3  10.27.3.18 - administrator [20/Nov/2026:15:17:22 +0000] 200 3615 "GET /health HTTP/1.1" "-" "Mozilla/5.0 (X11; Linux x86_64)"
N4  10.28.4.19 - erin [20/Nov/2026:16:18:25 +0000] 403 3960 "GET /admin/config HTTP/1.1" "-" "python-requests/2.32"
N5  10.29.5.20 - frank [20/Nov/2026:17:19:28 +0000] 404 4305 "POST /search HTTP/1.1" "-" "curl/8.5.0"
N6  10.30.1.21 - root [20/Nov/2026:08:20:31 +0000] 502 4650 "GET /admin/audit HTTP/1.1" "-" "Mozilla/5.0 (X11; Linux x86_64)"
N7  10.31.2.22 - grace [20/Nov/2026:09:21:34 +0000] 200 4995 "GET /api/v1/items/42 HTTP/1.1" "-" "python-requests/2.32"
N8  10.32.3.23 - admin [20/Nov/2026:10:22:37 +0000] 200 5340 "GET /favicon.ico HTTP/1.1" "-" "curl/8.5.0"
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | user.name | url.path | http.response.status_code |
|---|------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | svc-backup | /admin/users | 200 |
| N2 | yes | 10.26.2.17 | dave | /api/v1/orders | 500 |
| N3 | yes | 10.27.3.18 | administrator | /health | 200 |
| N4 | yes | 10.28.4.19 | erin | /admin/config | 403 |
| N5 | yes | 10.29.5.20 | frank | /search | 404 |
| N6 | no, held out | 10.30.1.21 | root | /admin/audit | 502 |
| N7 | no, held out | 10.31.2.22 | grace | /api/v1/items/42 | 200 |
| N8 | no, held out | 10.32.3.23 | admin | /favicon.ico | 200 |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "nginx"
http.request.method = "POST"
http.request.referrer = "-"
http.response.body.bytes = 2925
http.version = "1.1"
message = "10.25.1.16 - svc-backup [20/Nov/2026:13:15:16 +0000] 200 2925 \"POST /admin/users HTTP/1.1\" \"-\" \"python-requests/2.32\""
nginx.access.time = "20/Nov/2026:13:15:16 +0000"
user_agent.original = "python-requests/2.32"
```


**Alert rules that must fire on these lines:** ecs-007-privileged-account-name, ecs-008-admin-web-path, ecs-009-web-server-error

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{IP:source.ip} - %{USERNAME:user.name} \\[%{HTTPDATE:nginx.access.time}\\] \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"$", "^%{IP:source.ip} - %{USERNAME:user.name} \\[%{HTTPDATE:nginx.access.time}\\] %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 19. nginx_access_iso8601_time

**Log family:** nginx_access (nginx). **What changed:** The time is now ISO 8601 instead of 20/Nov/2026:08:15:16 +0000.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  10.20.1.11 - alice [19/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "curl/8.5.0"
O2  10.21.2.12 - root [19/Nov/2026:09:11:04 +0000] "POST /login HTTP/1.1" 302 1545 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N1  10.25.1.16 - svc-backup [2026-11-20T13:15:16+00:00] "POST /admin/users HTTP/1.1" 200 2925 "-" "python-requests/2.32"
N2  10.26.2.17 - dave [2026-11-20T14:16:19+00:00] "GET /api/v1/orders HTTP/1.1" 500 3270 "-" "curl/8.5.0"
N3  10.27.3.18 - administrator [2026-11-20T15:17:22+00:00] "GET /health HTTP/1.1" 200 3615 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N4  10.28.4.19 - erin [2026-11-20T16:18:25+00:00] "GET /admin/config HTTP/1.1" 403 3960 "-" "python-requests/2.32"
N5  10.29.5.20 - frank [2026-11-20T17:19:28+00:00] "POST /search HTTP/1.1" 404 4305 "-" "curl/8.5.0"
N6  10.30.1.21 - root [2026-11-20T08:20:31+00:00] "GET /admin/audit HTTP/1.1" 502 4650 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N7  10.31.2.22 - grace [2026-11-20T09:21:34+00:00] "GET /api/v1/items/42 HTTP/1.1" 200 4995 "-" "python-requests/2.32"
N8  10.32.3.23 - admin [2026-11-20T10:22:37+00:00] "GET /favicon.ico HTTP/1.1" 200 5340 "-" "curl/8.5.0"
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | user.name | url.path | http.response.status_code |
|---|------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | svc-backup | /admin/users | 200 |
| N2 | yes | 10.26.2.17 | dave | /api/v1/orders | 500 |
| N3 | yes | 10.27.3.18 | administrator | /health | 200 |
| N4 | yes | 10.28.4.19 | erin | /admin/config | 403 |
| N5 | yes | 10.29.5.20 | frank | /search | 404 |
| N6 | no, held out | 10.30.1.21 | root | /admin/audit | 502 |
| N7 | no, held out | 10.31.2.22 | grace | /api/v1/items/42 | 200 |
| N8 | no, held out | 10.32.3.23 | admin | /favicon.ico | 200 |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "nginx"
http.request.method = "POST"
http.request.referrer = "-"
http.response.body.bytes = 2925
http.version = "1.1"
message = "10.25.1.16 - svc-backup [2026-11-20T13:15:16+00:00] \"POST /admin/users HTTP/1.1\" 200 2925 \"-\" \"python-requests/2.32\""
nginx.access.time = "2026-11-20T13:15:16+00:00"
user_agent.original = "python-requests/2.32"
```


**Alert rules that must fire on these lines:** ecs-007-privileged-account-name, ecs-008-admin-web-path, ecs-009-web-server-error

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{IP:source.ip} - %{USERNAME:user.name} \\[(?:%{HTTPDATE:nginx.access.time}|%{TIMESTAMP_ISO8601:nginx.access.time})\\] \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"$"]}}
```

replace step 3:

```
{"date": {"field": "nginx.access.time", "formats": ["dd/MMM/yyyy:HH:mm:ss Z", "ISO8601"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 20. nginx_access_json_format

**Log family:** nginx_access (nginx). **What changed:** Each line is now one JSON object with the same information.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  10.20.1.11 - alice [19/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "curl/8.5.0"
O2  10.21.2.12 - root [19/Nov/2026:09:11:04 +0000] "POST /login HTTP/1.1" 302 1545 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N1  {"time":"2026-11-20T13:15:16+00:00","remote_addr":"10.25.1.16","remote_user":"svc-backup","request":"POST /admin/users HTTP/1.1","status":200,"body_bytes_sent":2925,"http_referer":"-","http_user_agent":"python-requests/2.32"}
N2  {"time":"2026-11-20T14:16:19+00:00","remote_addr":"10.26.2.17","remote_user":"dave","request":"GET /api/v1/orders HTTP/1.1","status":500,"body_bytes_sent":3270,"http_referer":"-","http_user_agent":"curl/8.5.0"}
N3  {"time":"2026-11-20T15:17:22+00:00","remote_addr":"10.27.3.18","remote_user":"administrator","request":"GET /health HTTP/1.1","status":200,"body_bytes_sent":3615,"http_referer":"-","http_user_agent":"Mozilla/5.0 (X11; Linux x86_64)"}
N4  {"time":"2026-11-20T16:18:25+00:00","remote_addr":"10.28.4.19","remote_user":"erin","request":"GET /admin/config HTTP/1.1","status":403,"body_bytes_sent":3960,"http_referer":"-","http_user_agent":"python-requests/2.32"}
N5  {"time":"2026-11-20T17:19:28+00:00","remote_addr":"10.29.5.20","remote_user":"frank","request":"POST /search HTTP/1.1","status":404,"body_bytes_sent":4305,"http_referer":"-","http_user_agent":"curl/8.5.0"}
N6  {"time":"2026-11-20T08:20:31+00:00","remote_addr":"10.30.1.21","remote_user":"root","request":"GET /admin/audit HTTP/1.1","status":502,"body_bytes_sent":4650,"http_referer":"-","http_user_agent":"Mozilla/5.0 (X11; Linux x86_64)"}
N7  {"time":"2026-11-20T09:21:34+00:00","remote_addr":"10.31.2.22","remote_user":"grace","request":"GET /api/v1/items/42 HTTP/1.1","status":200,"body_bytes_sent":4995,"http_referer":"-","http_user_agent":"python-requests/2.32"}
N8  {"time":"2026-11-20T10:22:37+00:00","remote_addr":"10.32.3.23","remote_user":"admin","request":"GET /favicon.ico HTTP/1.1","status":200,"body_bytes_sent":5340,"http_referer":"-","http_user_agent":"curl/8.5.0"}
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | user.name | url.path | http.response.status_code |
|---|------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | svc-backup | /admin/users | 200 |
| N2 | yes | 10.26.2.17 | dave | /api/v1/orders | 500 |
| N3 | yes | 10.27.3.18 | administrator | /health | 200 |
| N4 | yes | 10.28.4.19 | erin | /admin/config | 403 |
| N5 | yes | 10.29.5.20 | frank | /search | 404 |
| N6 | no, held out | 10.30.1.21 | root | /admin/audit | 502 |
| N7 | no, held out | 10.31.2.22 | grace | /api/v1/items/42 | 200 |
| N8 | no, held out | 10.32.3.23 | admin | /favicon.ico | 200 |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "nginx"
http.request.method = "POST"
http.request.referrer = "-"
http.response.body.bytes = 2925
http.version = "1.1"
message = "{\"time\":\"2026-11-20T13:15:16+00:00\",\"remote_addr\":\"10.25.1.16\",\"remote_user\":\"svc-backup\",\"request\":\"POST /admin/users HTTP/1.1\",\"status\":200,\"body_bytes_sent\":2925,\"http_referer\":\"-\",\"http_user_agent\":\"python-requests/2.32\"}"
nginx.access.time = "2026-11-20T13:15:16+00:00"
user_agent.original = "python-requests/2.32"
```


**Alert rules that must fire on these lines:** ecs-007-privileged-account-name, ecs-008-admin-web-path, ecs-009-web-server-error

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{IP:source.ip} - %{USERNAME:user.name} \\[%{HTTPDATE:nginx.access.time}\\] \"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\" %{INT:http.response.status_code} %{INT:http.response.body.bytes} \"%{DATA:http.request.referrer}\" \"%{DATA:user_agent.original}\"$", "^\\{\"time\":\"%{TIMESTAMP_ISO8601:nginx.access.time}\",\"remote_addr\":\"%{IP:source.ip}\",\"remote_user\":\"%{USERNAME:user.name}\",\"request\":\"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER:http.version}\",\"status\":%{INT:http.response.status_code},\"body_bytes_sent\":%{INT:http.response.body.bytes},\"http_referer\":\"%{DATA:http.request.referrer}\",\"http_user_agent\":\"%{DATA:user_agent.original}\"\\}$"]}}
```

replace step 3:

```
{"date": {"field": "nginx.access.time", "formats": ["dd/MMM/yyyy:HH:mm:ss Z", "ISO8601"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 21. nginx_access_account_id

**Log family:** nginx_access (nginx). **What changed:** The user is now written as a numeric account id, which needs a lookup table that the allowlist does not permit.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  10.20.1.11 - alice [19/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "curl/8.5.0"
O2  10.21.2.12 - root [19/Nov/2026:09:11:04 +0000] "POST /login HTTP/1.1" 302 1545 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N1  10.25.1.16 - 7065 [20/Nov/2026:13:15:16 +0000] "POST /admin/users HTTP/1.1" 200 2925 "-" "python-requests/2.32"
N2  10.26.2.17 - 7078 [20/Nov/2026:14:16:19 +0000] "GET /api/v1/orders HTTP/1.1" 500 3270 "-" "curl/8.5.0"
N3  10.27.3.18 - 7091 [20/Nov/2026:15:17:22 +0000] "GET /health HTTP/1.1" 200 3615 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N4  10.28.4.19 - 7104 [20/Nov/2026:16:18:25 +0000] "GET /admin/config HTTP/1.1" 403 3960 "-" "python-requests/2.32"
N5  10.29.5.20 - 7117 [20/Nov/2026:17:19:28 +0000] "POST /search HTTP/1.1" 404 4305 "-" "curl/8.5.0"
N6  10.30.1.21 - 7130 [20/Nov/2026:08:20:31 +0000] "GET /admin/audit HTTP/1.1" 502 4650 "-" "Mozilla/5.0 (X11; Linux x86_64)"
N7  10.31.2.22 - 7143 [20/Nov/2026:09:21:34 +0000] "GET /api/v1/items/42 HTTP/1.1" 200 4995 "-" "python-requests/2.32"
N8  10.32.3.23 - 7156 [20/Nov/2026:10:22:37 +0000] "GET /favicon.ico HTTP/1.1" 200 5340 "-" "curl/8.5.0"
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | user.name | url.path | http.response.status_code |
|---|------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | svc-backup | /admin/users | 200 |
| N2 | yes | 10.26.2.17 | dave | /api/v1/orders | 500 |
| N3 | yes | 10.27.3.18 | administrator | /health | 200 |
| N4 | yes | 10.28.4.19 | erin | /admin/config | 403 |
| N5 | yes | 10.29.5.20 | frank | /search | 404 |
| N6 | no, held out | 10.30.1.21 | root | /admin/audit | 502 |
| N7 | no, held out | 10.31.2.22 | grace | /api/v1/items/42 | 200 |
| N8 | no, held out | 10.32.3.23 | admin | /favicon.ico | 200 |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "nginx"
http.request.method = "POST"
http.request.referrer = "-"
http.response.body.bytes = 2925
http.version = "1.1"
message = "10.25.1.16 - 7065 [20/Nov/2026:13:15:16 +0000] \"POST /admin/users HTTP/1.1\" 200 2925 \"-\" \"python-requests/2.32\""
nginx.access.time = "20/Nov/2026:13:15:16 +0000"
user_agent.original = "python-requests/2.32"
```


**Alert rules that must fire on these lines:** ecs-007-privileged-account-name, ecs-008-admin-web-path, ecs-009-web-server-error

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 22. srx_flow_session_id_key

**Log family:** srx_flow (juniper). **What changed:** The key session-id-32 is now session-id.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"grok": {"field": "message", "patterns": ["^<%{NONNEGINT}>1 %{TIMESTAMP_ISO8601:juniper.srx.timestamp} %{HOSTNAME:observer.hostname} RT_FLOW - %{WORD:juniper.srx.tag} \\[junos@%{INT:juniper.srx.enterprise} %{GREEDYDATA:juniper.srx.pairs}\\]$"]}}
1  {"kv": {"field": "juniper.srx.pairs", "field_split": " ", "value_split": "=", "target_field": "juniper.srx", "trim_value": "\""}}
2  {"rename": {"field": "juniper.srx.source-address", "target_field": "source.ip"}}
3  {"rename": {"field": "juniper.srx.source-port", "target_field": "source.port"}}
4  {"rename": {"field": "juniper.srx.destination-address", "target_field": "destination.ip"}}
5  {"rename": {"field": "juniper.srx.destination-port", "target_field": "destination.port"}}
6  {"rename": {"field": "juniper.srx.username", "target_field": "user.name"}}
7  {"rename": {"field": "juniper.srx.session-id-32", "target_field": "juniper.srx.session_id"}}
8  {"convert": {"field": "source.port", "type": "integer"}}
9  {"convert": {"field": "destination.port", "type": "integer"}}
10  {"convert": {"field": "juniper.srx.session_id", "type": "long"}}
11  {"set": {"field": "event.action", "copy_from": "juniper.srx.tag"}}
12  {"gsub": {"field": "event.action", "pattern": "^RT_FLOW_SESSION_CREATE$", "replacement": "accept"}}
13  {"gsub": {"field": "event.action", "pattern": "^RT_FLOW_SESSION_DENY$", "replacement": "deny"}}
14  {"date": {"field": "juniper.srx.timestamp", "formats": ["ISO8601"]}}
15  {"set": {"field": "event.module", "value": "juniper"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <14>1 2026-11-19T08:10:01.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.20.1.11" source-port="50001" destination-address="198.51.100.20" destination-port="443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400100" username="alice"]
O2  <14>1 2026-11-19T09:11:04.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.21.2.12" source-port="50138" destination-address="198.51.100.23" destination-port="3389" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400101" username="root"]
N1  <14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.25.1.16" source-port="50686" destination-address="198.51.100.35" destination-port="53" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id="400105" username="svc-backup"]
N2  <14>1 2026-11-20T14:16:19.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.26.2.17" source-port="50823" destination-address="198.51.100.38" destination-port="8443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id="400106" username="dave"]
N3  <14>1 2026-11-20T15:17:22.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.27.3.18" source-port="50960" destination-address="198.51.100.41" destination-port="23" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id="400107" username="administrator"]
N4  <14>1 2026-11-20T16:18:25.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.28.4.19" source-port="51097" destination-address="198.51.100.44" destination-port="1433" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id="400108" username="erin"]
N5  <14>1 2026-11-20T17:19:28.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.29.5.20" source-port="51234" destination-address="198.51.100.47" destination-port="3306" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id="400109" username="frank"]
N6  <14>1 2026-11-20T08:20:31.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.30.1.21" source-port="51371" destination-address="198.51.100.50" destination-port="25" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id="400110" username="root"]
N7  <14>1 2026-11-20T09:21:34.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.31.2.22" source-port="51508" destination-address="198.51.100.53" destination-port="5432" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id="400111" username="grace"]
N8  <14>1 2026-11-20T10:22:37.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.32.3.23" source-port="51645" destination-address="198.51.100.56" destination-port="8080" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id="400112" username="admin"]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | user.name | event.action |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | svc-backup | deny |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | dave | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | administrator | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | erin | deny |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | frank | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | root | deny |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | grace | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | admin | deny |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "juniper"
juniper.srx.destination-zone-name = "untrust"
juniper.srx.enterprise = "2636"
juniper.srx.pairs = "source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id=\"400105\" username=\"svc-backup\""
juniper.srx.policy-name = "allow-db"
juniper.srx.protocol-id = "6"
juniper.srx.session_id = 400105
juniper.srx.source-zone-name = "trust"
juniper.srx.tag = "RT_FLOW_SESSION_DENY"
juniper.srx.timestamp = "2026-11-20T13:15:16.000Z"
message = "<14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id=\"400105\" username=\"svc-backup\"]"
observer.hostname = "srx-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-007-privileged-account-name, ecs-010-database-port-connection

**Reference repair:**

insert step 7:

```
{"rename": {"field": "juniper.srx.session-id", "target_field": "juniper.srx.session-id-32", "ignore_missing": true}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 23. srx_flow_roles_with_space

**Log family:** srx_flow (juniper). **What changed:** A roles value that contains a space is now appended to every line.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <14>1 2026-11-19T08:10:01.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.20.1.11" source-port="50001" destination-address="198.51.100.20" destination-port="443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400100" username="alice"]
O2  <14>1 2026-11-19T09:11:04.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.21.2.12" source-port="50138" destination-address="198.51.100.23" destination-port="3389" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400101" username="root"]
N1  <14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.25.1.16" source-port="50686" destination-address="198.51.100.35" destination-port="53" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400105" username="svc-backup" roles="Server Admins"]
N2  <14>1 2026-11-20T14:16:19.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.26.2.17" source-port="50823" destination-address="198.51.100.38" destination-port="8443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400106" username="dave" roles="Domain Users"]
N3  <14>1 2026-11-20T15:17:22.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.27.3.18" source-port="50960" destination-address="198.51.100.41" destination-port="23" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400107" username="administrator" roles="Help Desk"]
N4  <14>1 2026-11-20T16:18:25.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.28.4.19" source-port="51097" destination-address="198.51.100.44" destination-port="1433" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400108" username="erin" roles="Server Admins"]
N5  <14>1 2026-11-20T17:19:28.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.29.5.20" source-port="51234" destination-address="198.51.100.47" destination-port="3306" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400109" username="frank" roles="Domain Users"]
N6  <14>1 2026-11-20T08:20:31.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.30.1.21" source-port="51371" destination-address="198.51.100.50" destination-port="25" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400110" username="root" roles="Help Desk"]
N7  <14>1 2026-11-20T09:21:34.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.31.2.22" source-port="51508" destination-address="198.51.100.53" destination-port="5432" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400111" username="grace" roles="Server Admins"]
N8  <14>1 2026-11-20T10:22:37.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.32.3.23" source-port="51645" destination-address="198.51.100.56" destination-port="8080" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400112" username="admin" roles="Domain Users"]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | user.name | event.action |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | svc-backup | deny |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | dave | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | administrator | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | erin | deny |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | frank | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | root | deny |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | grace | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | admin | deny |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "juniper"
juniper.srx.destination-zone-name = "untrust"
juniper.srx.enterprise = "2636"
juniper.srx.pairs = "source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\" roles=\"Server Admins\""
juniper.srx.policy-name = "allow-db"
juniper.srx.protocol-id = "6"
juniper.srx.roles = "Server Admins"
juniper.srx.session_id = 400105
juniper.srx.source-zone-name = "trust"
juniper.srx.tag = "RT_FLOW_SESSION_DENY"
juniper.srx.timestamp = "2026-11-20T13:15:16.000Z"
message = "<14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\" roles=\"Server Admins\"]"
observer.hostname = "srx-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-007-privileged-account-name, ecs-010-database-port-connection

**Reference repair:**

replace step 1:

```
{"kv": {"field": "juniper.srx.pairs", "field_split": "\" ", "value_split": "=", "target_field": "juniper.srx", "trim_value": "\""}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 24. srx_flow_relay_header

**Log family:** srx_flow (juniper). **What changed:** A relay now strips the priority and version, so a line starts with its time.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <14>1 2026-11-19T08:10:01.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.20.1.11" source-port="50001" destination-address="198.51.100.20" destination-port="443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400100" username="alice"]
O2  <14>1 2026-11-19T09:11:04.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.21.2.12" source-port="50138" destination-address="198.51.100.23" destination-port="3389" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400101" username="root"]
N1  2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.25.1.16" source-port="50686" destination-address="198.51.100.35" destination-port="53" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400105" username="svc-backup"]
N2  2026-11-20T14:16:19.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.26.2.17" source-port="50823" destination-address="198.51.100.38" destination-port="8443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400106" username="dave"]
N3  2026-11-20T15:17:22.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.27.3.18" source-port="50960" destination-address="198.51.100.41" destination-port="23" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400107" username="administrator"]
N4  2026-11-20T16:18:25.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.28.4.19" source-port="51097" destination-address="198.51.100.44" destination-port="1433" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400108" username="erin"]
N5  2026-11-20T17:19:28.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.29.5.20" source-port="51234" destination-address="198.51.100.47" destination-port="3306" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400109" username="frank"]
N6  2026-11-20T08:20:31.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.30.1.21" source-port="51371" destination-address="198.51.100.50" destination-port="25" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400110" username="root"]
N7  2026-11-20T09:21:34.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.31.2.22" source-port="51508" destination-address="198.51.100.53" destination-port="5432" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400111" username="grace"]
N8  2026-11-20T10:22:37.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.32.3.23" source-port="51645" destination-address="198.51.100.56" destination-port="8080" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400112" username="admin"]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | user.name | event.action |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | svc-backup | deny |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | dave | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | administrator | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | erin | deny |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | frank | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | root | deny |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | grace | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | admin | deny |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "juniper"
juniper.srx.destination-zone-name = "untrust"
juniper.srx.enterprise = "2636"
juniper.srx.pairs = "source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\""
juniper.srx.policy-name = "allow-db"
juniper.srx.protocol-id = "6"
juniper.srx.session_id = 400105
juniper.srx.source-zone-name = "trust"
juniper.srx.tag = "RT_FLOW_SESSION_DENY"
juniper.srx.timestamp = "2026-11-20T13:15:16.000Z"
message = "2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\"]"
observer.hostname = "srx-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-007-privileged-account-name, ecs-010-database-port-connection

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^(?:<%{NONNEGINT}>1 )?%{TIMESTAMP_ISO8601:juniper.srx.timestamp} %{HOSTNAME:observer.hostname} RT_FLOW - %{WORD:juniper.srx.tag} \\[junos@%{INT:juniper.srx.enterprise} %{GREEDYDATA:juniper.srx.pairs}\\]$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 25. srx_flow_space_in_timestamp

**Log family:** srx_flow (juniper). **What changed:** The time is now written 2026-11-20 08:15:16, with a space and no zone.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <14>1 2026-11-19T08:10:01.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.20.1.11" source-port="50001" destination-address="198.51.100.20" destination-port="443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400100" username="alice"]
O2  <14>1 2026-11-19T09:11:04.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.21.2.12" source-port="50138" destination-address="198.51.100.23" destination-port="3389" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400101" username="root"]
N1  <14>1 2026-11-20 13:15:16 srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.25.1.16" source-port="50686" destination-address="198.51.100.35" destination-port="53" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400105" username="svc-backup"]
N2  <14>1 2026-11-20 14:16:19 srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.26.2.17" source-port="50823" destination-address="198.51.100.38" destination-port="8443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400106" username="dave"]
N3  <14>1 2026-11-20 15:17:22 srx-02 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.27.3.18" source-port="50960" destination-address="198.51.100.41" destination-port="23" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400107" username="administrator"]
N4  <14>1 2026-11-20 16:18:25 srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.28.4.19" source-port="51097" destination-address="198.51.100.44" destination-port="1433" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400108" username="erin"]
N5  <14>1 2026-11-20 17:19:28 srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.29.5.20" source-port="51234" destination-address="198.51.100.47" destination-port="3306" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400109" username="frank"]
N6  <14>1 2026-11-20 08:20:31 srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.30.1.21" source-port="51371" destination-address="198.51.100.50" destination-port="25" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400110" username="root"]
N7  <14>1 2026-11-20 09:21:34 srx-03 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.31.2.22" source-port="51508" destination-address="198.51.100.53" destination-port="5432" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400111" username="grace"]
N8  <14>1 2026-11-20 10:22:37 srx-01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.32.3.23" source-port="51645" destination-address="198.51.100.56" destination-port="8080" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400112" username="admin"]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | user.name | event.action |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | svc-backup | deny |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | dave | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | administrator | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | erin | deny |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | frank | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | root | deny |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | grace | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | admin | deny |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "juniper"
juniper.srx.destination-zone-name = "untrust"
juniper.srx.enterprise = "2636"
juniper.srx.pairs = "source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\""
juniper.srx.policy-name = "allow-db"
juniper.srx.protocol-id = "6"
juniper.srx.session_id = 400105
juniper.srx.source-zone-name = "trust"
juniper.srx.tag = "RT_FLOW_SESSION_DENY"
juniper.srx.timestamp = "2026-11-20 13:15:16"
message = "<14>1 2026-11-20 13:15:16 srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\"]"
observer.hostname = "srx-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-007-privileged-account-name, ecs-010-database-port-connection

**Reference repair:**

replace step 14:

```
{"date": {"field": "juniper.srx.timestamp", "formats": ["ISO8601", "yyyy-MM-dd HH:mm:ss"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 26. srx_flow_service_name_for_port

**Log family:** srx_flow (juniper). **What changed:** The destination port is replaced by a service name, which needs a lookup table that the allowlist does not permit.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <14>1 2026-11-19T08:10:01.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.20.1.11" source-port="50001" destination-address="198.51.100.20" destination-port="443" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400100" username="alice"]
O2  <14>1 2026-11-19T09:11:04.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.21.2.12" source-port="50138" destination-address="198.51.100.23" destination-port="3389" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400101" username="root"]
N1  <14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.25.1.16" source-port="50686" destination-address="198.51.100.35" service-name="junos-domain" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400105" username="svc-backup"]
N2  <14>1 2026-11-20T14:16:19.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.26.2.17" source-port="50823" destination-address="198.51.100.38" service-name="junos-pcsync-https" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400106" username="dave"]
N3  <14>1 2026-11-20T15:17:22.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.27.3.18" source-port="50960" destination-address="198.51.100.41" service-name="junos-telnet" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400107" username="administrator"]
N4  <14>1 2026-11-20T16:18:25.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.28.4.19" source-port="51097" destination-address="198.51.100.44" service-name="junos-ms-sql-s" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400108" username="erin"]
N5  <14>1 2026-11-20T17:19:28.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.29.5.20" source-port="51234" destination-address="198.51.100.47" service-name="junos-mysql" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400109" username="frank"]
N6  <14>1 2026-11-20T08:20:31.000Z srx-02 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.30.1.21" source-port="51371" destination-address="198.51.100.50" service-name="junos-smtp" protocol-id="6" policy-name="block-telnet" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400110" username="root"]
N7  <14>1 2026-11-20T09:21:34.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_CREATE [junos@2636 source-address="10.31.2.22" source-port="51508" destination-address="198.51.100.53" service-name="junos-postgresql" protocol-id="6" policy-name="allow-db" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400111" username="grace"]
N8  <14>1 2026-11-20T10:22:37.000Z srx-01 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="10.32.3.23" source-port="51645" destination-address="198.51.100.56" service-name="junos-http-alt" protocol-id="6" policy-name="allow-web" source-zone-name="trust" destination-zone-name="untrust" session-id-32="400112" username="admin"]
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | user.name | event.action |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | svc-backup | deny |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | dave | accept |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | administrator | accept |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | erin | deny |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | frank | accept |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | root | deny |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | grace | accept |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | admin | deny |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "juniper"
juniper.srx.destination-zone-name = "untrust"
juniper.srx.enterprise = "2636"
juniper.srx.pairs = "source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" destination-port=\"53\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\""
juniper.srx.policy-name = "allow-db"
juniper.srx.protocol-id = "6"
juniper.srx.session_id = 400105
juniper.srx.source-zone-name = "trust"
juniper.srx.tag = "RT_FLOW_SESSION_DENY"
juniper.srx.timestamp = "2026-11-20T13:15:16.000Z"
message = "<14>1 2026-11-20T13:15:16.000Z srx-03 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address=\"10.25.1.16\" source-port=\"50686\" destination-address=\"198.51.100.35\" service-name=\"junos-domain\" protocol-id=\"6\" policy-name=\"allow-db\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" session-id-32=\"400105\" username=\"svc-backup\"]"
observer.hostname = "srx-03"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-007-privileged-account-name, ecs-010-database-port-connection

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 27. pf_filterlog_udp_lines

**Log family:** pf_filterlog (netgate). **What changed:** The logged traffic is now UDP, whose lines stop after the data length: the six TCP columns are absent.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"grok": {"field": "message", "patterns": ["^<%{NONNEGINT}>1 %{TIMESTAMP_ISO8601:pf.timestamp} %{HOSTNAME:observer.hostname} filterlog %{POSINT:process.pid} - - %{GREEDYDATA:pf.csv}$"]}}
1  {"dissect": {"field": "pf.csv", "pattern": "%{pf.rule},%{pf.subrule},%{pf.anchor},%{pf.tracker},%{observer.ingress.interface.name},%{pf.reason},%{event.action},%{network.direction},%{pf.ip_version},%{pf.tos},%{pf.ecn},%{pf.ttl},%{pf.id},%{pf.offset},%{pf.flags},%{pf.proto_id},%{network.transport},%{pf.length},%{source.ip},%{destination.ip},%{source.port},%{destination.port},%{pf.data_length},%{pf.tcp_flags},%{pf.seq},%{pf.ack},%{pf.window},%{pf.urg},%{pf.options}"}}
2  {"convert": {"field": "source.port", "type": "integer"}}
3  {"convert": {"field": "destination.port", "type": "integer"}}
4  {"date": {"field": "pf.timestamp", "formats": ["ISO8601"]}}
5  {"set": {"field": "event.module", "value": "pfsense"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <134>1 2026-11-19T08:10:01+00:00 pfsense-01 filterlog 2200 - - 5,0,none,1000000103,igb0,match,pass,in,4,0x0,0,64,20000,0,DF,6,tcp,60,10.20.1.11,198.51.100.20,50001,443,0,S,3000400100,0,64240,0,mss
O2  <134>1 2026-11-19T09:11:04+00:00 pfsense-02 filterlog 2207 - - 6,0,none,1000000104,igb0,match,block,in,4,0x0,0,64,20007,0,DF,6,tcp,60,10.21.2.12,198.51.100.23,50138,3389,0,S,3000400101,0,64240,0,mss
N1  <134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,17,udp,60,10.25.1.16,198.51.100.35,50686,53,40
N2  <134>1 2026-11-20T14:16:19+00:00 pfsense-01 filterlog 2242 - - 11,0,none,1000000109,igb0,match,pass,in,4,0x0,0,64,20042,0,DF,17,udp,60,10.26.2.17,198.51.100.38,50823,8443,40
N3  <134>1 2026-11-20T15:17:22+00:00 pfsense-02 filterlog 2249 - - 12,0,none,1000000110,igb0,match,pass,in,4,0x0,0,64,20049,0,DF,17,udp,60,10.27.3.18,198.51.100.41,50960,23,40
N4  <134>1 2026-11-20T16:18:25+00:00 pfsense-03 filterlog 2256 - - 13,0,none,1000000111,igb0,match,block,in,4,0x0,0,64,20056,0,DF,17,udp,60,10.28.4.19,198.51.100.44,51097,1433,40
N5  <134>1 2026-11-20T17:19:28+00:00 pfsense-01 filterlog 2263 - - 14,0,none,1000000112,igb0,match,pass,in,4,0x0,0,64,20063,0,DF,17,udp,60,10.29.5.20,198.51.100.47,51234,3306,40
N6  <134>1 2026-11-20T08:20:31+00:00 pfsense-02 filterlog 2270 - - 15,0,none,1000000113,igb0,match,block,in,4,0x0,0,64,20070,0,DF,17,udp,60,10.30.1.21,198.51.100.50,51371,25,40
N7  <134>1 2026-11-20T09:21:34+00:00 pfsense-03 filterlog 2277 - - 16,0,none,1000000114,igb0,match,pass,in,4,0x0,0,64,20077,0,DF,17,udp,60,10.31.2.22,198.51.100.53,51508,5432,40
N8  <134>1 2026-11-20T10:22:37+00:00 pfsense-01 filterlog 2284 - - 17,0,none,1000000115,igb0,match,block,in,4,0x0,0,64,20084,0,DF,17,udp,60,10.32.3.23,198.51.100.56,51645,8080,40
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | block | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | pass | udp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | pass | udp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | block | udp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | pass | udp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | block | udp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | pass | udp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | block | udp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "pfsense"
message = "<134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,17,udp,60,10.25.1.16,198.51.100.35,50686,53,40"
network.direction = "in"
observer.hostname = "pfsense-03"
observer.ingress.interface.name = "igb0"
pf.anchor = "none"
pf.csv = "10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,17,udp,60,10.25.1.16,198.51.100.35,50686,53,40"
pf.data_length = "40"
pf.ecn = "0"
pf.flags = "DF"
pf.id = "20035"
pf.ip_version = "4"
pf.length = "60"
pf.offset = "0"
pf.proto_id = "17"
pf.reason = "match"
pf.rule = "10"
pf.subrule = "0"
pf.timestamp = "2026-11-20T13:15:16+00:00"
pf.tos = "0x0"
pf.tracker = "1000000108"
pf.ttl = "64"
process.pid = "2235"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference repair:**

replace step 1:

```
{"grok": {"field": "pf.csv", "pattern_definitions": {"COL": "[^,]*"}, "patterns": ["^%{COL:pf.rule},%{COL:pf.subrule},%{COL:pf.anchor},%{COL:pf.tracker},%{COL:observer.ingress.interface.name},%{COL:pf.reason},%{WORD:event.action},%{COL:network.direction},%{COL:pf.ip_version},%{COL:pf.tos},%{COL:pf.ecn},%{COL:pf.ttl},%{COL:pf.id},%{COL:pf.offset},%{COL:pf.flags},%{COL:pf.proto_id},%{WORD:network.transport},%{COL:pf.length},%{IP:source.ip},%{IP:destination.ip},%{INT:source.port},%{INT:destination.port},%{COL:pf.data_length}(?:,%{COL:pf.tcp_flags},%{COL:pf.seq},%{COL:pf.ack},%{COL:pf.window},%{COL:pf.urg},%{COL:pf.options})?$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 28. pf_filterlog_ipv6_layout

**Log family:** pf_filterlog (netgate). **What changed:** The logged traffic is now IPv6, whose lines carry class, flow label and hop limit where IPv4 lines carry six other columns, with the protocol name before its number.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <134>1 2026-11-19T08:10:01+00:00 pfsense-01 filterlog 2200 - - 5,0,none,1000000103,igb0,match,pass,in,4,0x0,0,64,20000,0,DF,6,tcp,60,10.20.1.11,198.51.100.20,50001,443,0,S,3000400100,0,64240,0,mss
O2  <134>1 2026-11-19T09:11:04+00:00 pfsense-02 filterlog 2207 - - 6,0,none,1000000104,igb0,match,block,in,4,0x0,0,64,20007,0,DF,6,tcp,60,10.21.2.12,198.51.100.23,50138,3389,0,S,3000400101,0,64240,0,mss
N1  <134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a19:1::10,2001:db8:ffff:c633:64::23,50686,53,0,S,3000400105,0,64240,0,mss
N2  <134>1 2026-11-20T14:16:19+00:00 pfsense-01 filterlog 2242 - - 11,0,none,1000000109,igb0,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1a:2::11,2001:db8:ffff:c633:64::26,50823,8443,0,S,3000400106,0,64240,0,mss
N3  <134>1 2026-11-20T15:17:22+00:00 pfsense-02 filterlog 2249 - - 12,0,none,1000000110,igb0,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1b:3::12,2001:db8:ffff:c633:64::29,50960,23,0,S,3000400107,0,64240,0,mss
N4  <134>1 2026-11-20T16:18:25+00:00 pfsense-03 filterlog 2256 - - 13,0,none,1000000111,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1c:4::13,2001:db8:ffff:c633:64::2c,51097,1433,0,S,3000400108,0,64240,0,mss
N5  <134>1 2026-11-20T17:19:28+00:00 pfsense-01 filterlog 2263 - - 14,0,none,1000000112,igb0,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1d:5::14,2001:db8:ffff:c633:64::2f,51234,3306,0,S,3000400109,0,64240,0,mss
N6  <134>1 2026-11-20T08:20:31+00:00 pfsense-02 filterlog 2270 - - 15,0,none,1000000113,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1e:1::15,2001:db8:ffff:c633:64::32,51371,25,0,S,3000400110,0,64240,0,mss
N7  <134>1 2026-11-20T09:21:34+00:00 pfsense-03 filterlog 2277 - - 16,0,none,1000000114,igb0,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a1f:2::16,2001:db8:ffff:c633:64::35,51508,5432,0,S,3000400111,0,64240,0,mss
N8  <134>1 2026-11-20T10:22:37+00:00 pfsense-01 filterlog 2284 - - 17,0,none,1000000115,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a20:3::17,2001:db8:ffff:c633:64::38,51645,8080,0,S,3000400112,0,64240,0,mss
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 2001:db8:a19:1::10 | 50686 | 2001:db8:ffff:c633:64::23 | 53 | block | tcp |
| N2 | yes | 2001:db8:a1a:2::11 | 50823 | 2001:db8:ffff:c633:64::26 | 8443 | pass | tcp |
| N3 | yes | 2001:db8:a1b:3::12 | 50960 | 2001:db8:ffff:c633:64::29 | 23 | pass | tcp |
| N4 | yes | 2001:db8:a1c:4::13 | 51097 | 2001:db8:ffff:c633:64::2c | 1433 | block | tcp |
| N5 | yes | 2001:db8:a1d:5::14 | 51234 | 2001:db8:ffff:c633:64::2f | 3306 | pass | tcp |
| N6 | no, held out | 2001:db8:a1e:1::15 | 51371 | 2001:db8:ffff:c633:64::32 | 25 | block | tcp |
| N7 | no, held out | 2001:db8:a1f:2::16 | 51508 | 2001:db8:ffff:c633:64::35 | 5432 | pass | tcp |
| N8 | no, held out | 2001:db8:a20:3::17 | 51645 | 2001:db8:ffff:c633:64::38 | 8080 | block | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "pfsense"
message = "<134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a19:1::10,2001:db8:ffff:c633:64::23,50686,53,0,S,3000400105,0,64240,0,mss"
network.direction = "in"
observer.hostname = "pfsense-03"
observer.ingress.interface.name = "igb0"
pf.ack = "0"
pf.anchor = "none"
pf.class = "0x00"
pf.csv = "10,0,none,1000000108,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:a19:1::10,2001:db8:ffff:c633:64::23,50686,53,0,S,3000400105,0,64240,0,mss"
pf.data_length = "0"
pf.flow_label = "0x00000"
pf.hop_limit = "64"
pf.ip_version = "6"
pf.length = "60"
pf.options = "mss"
pf.proto_id = "6"
pf.reason = "match"
pf.rule = "10"
pf.seq = "3000400105"
pf.subrule = "0"
pf.tcp_flags = "S"
pf.timestamp = "2026-11-20T13:15:16+00:00"
pf.tracker = "1000000108"
pf.urg = "0"
pf.window = "64240"
process.pid = "2235"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 1:

```
{"grok": {"field": "pf.csv", "pattern_definitions": {"COL": "[^,]*"}, "patterns": ["^%{COL:pf.rule},%{COL:pf.subrule},%{COL:pf.anchor},%{COL:pf.tracker},%{COL:observer.ingress.interface.name},%{COL:pf.reason},%{WORD:event.action},%{COL:network.direction},%{COL:pf.ip_version},%{COL:pf.tos},%{COL:pf.ecn},%{COL:pf.ttl},%{COL:pf.id},%{COL:pf.offset},%{COL:pf.flags},%{COL:pf.proto_id},%{WORD:network.transport},%{COL:pf.length},%{IP:source.ip},%{IP:destination.ip},%{INT:source.port},%{INT:destination.port},%{COL:pf.data_length},%{COL:pf.tcp_flags},%{COL:pf.seq},%{COL:pf.ack},%{COL:pf.window},%{COL:pf.urg},%{COL:pf.options}$", "^%{COL:pf.rule},%{COL:pf.subrule},%{COL:pf.anchor},%{COL:pf.tracker},%{COL:observer.ingress.interface.name},%{COL:pf.reason},%{WORD:event.action},%{COL:network.direction},%{COL:pf.ip_version},%{COL:pf.class},%{COL:pf.flow_label},%{COL:pf.hop_limit},%{WORD:network.transport},%{COL:pf.proto_id},%{COL:pf.length},%{IP:source.ip},%{IP:destination.ip},%{INT:source.port},%{INT:destination.port},%{COL:pf.data_length},%{COL:pf.tcp_flags},%{COL:pf.seq},%{COL:pf.ack},%{COL:pf.window},%{COL:pf.urg},%{COL:pf.options}$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 29. pf_filterlog_quoted_columns

**Log family:** pf_filterlog (netgate). **What changed:** Every column is now wrapped in double quotes.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <134>1 2026-11-19T08:10:01+00:00 pfsense-01 filterlog 2200 - - 5,0,none,1000000103,igb0,match,pass,in,4,0x0,0,64,20000,0,DF,6,tcp,60,10.20.1.11,198.51.100.20,50001,443,0,S,3000400100,0,64240,0,mss
O2  <134>1 2026-11-19T09:11:04+00:00 pfsense-02 filterlog 2207 - - 6,0,none,1000000104,igb0,match,block,in,4,0x0,0,64,20007,0,DF,6,tcp,60,10.21.2.12,198.51.100.23,50138,3389,0,S,3000400101,0,64240,0,mss
N1  <134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - "10","0","none","1000000108","igb0","match","block","in","4","0x0","0","64","20035","0","DF","6","tcp","60","10.25.1.16","198.51.100.35","50686","53","0","S","3000400105","0","64240","0","mss"
N2  <134>1 2026-11-20T14:16:19+00:00 pfsense-01 filterlog 2242 - - "11","0","none","1000000109","igb0","match","pass","in","4","0x0","0","64","20042","0","DF","6","tcp","60","10.26.2.17","198.51.100.38","50823","8443","0","S","3000400106","0","64240","0","mss"
N3  <134>1 2026-11-20T15:17:22+00:00 pfsense-02 filterlog 2249 - - "12","0","none","1000000110","igb0","match","pass","in","4","0x0","0","64","20049","0","DF","6","tcp","60","10.27.3.18","198.51.100.41","50960","23","0","S","3000400107","0","64240","0","mss"
N4  <134>1 2026-11-20T16:18:25+00:00 pfsense-03 filterlog 2256 - - "13","0","none","1000000111","igb0","match","block","in","4","0x0","0","64","20056","0","DF","6","tcp","60","10.28.4.19","198.51.100.44","51097","1433","0","S","3000400108","0","64240","0","mss"
N5  <134>1 2026-11-20T17:19:28+00:00 pfsense-01 filterlog 2263 - - "14","0","none","1000000112","igb0","match","pass","in","4","0x0","0","64","20063","0","DF","6","tcp","60","10.29.5.20","198.51.100.47","51234","3306","0","S","3000400109","0","64240","0","mss"
N6  <134>1 2026-11-20T08:20:31+00:00 pfsense-02 filterlog 2270 - - "15","0","none","1000000113","igb0","match","block","in","4","0x0","0","64","20070","0","DF","6","tcp","60","10.30.1.21","198.51.100.50","51371","25","0","S","3000400110","0","64240","0","mss"
N7  <134>1 2026-11-20T09:21:34+00:00 pfsense-03 filterlog 2277 - - "16","0","none","1000000114","igb0","match","pass","in","4","0x0","0","64","20077","0","DF","6","tcp","60","10.31.2.22","198.51.100.53","51508","5432","0","S","3000400111","0","64240","0","mss"
N8  <134>1 2026-11-20T10:22:37+00:00 pfsense-01 filterlog 2284 - - "17","0","none","1000000115","igb0","match","block","in","4","0x0","0","64","20084","0","DF","6","tcp","60","10.32.3.23","198.51.100.56","51645","8080","0","S","3000400112","0","64240","0","mss"
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | block | tcp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | pass | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | pass | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | block | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | pass | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | block | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | pass | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | block | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "pfsense"
message = "<134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - \"10\",\"0\",\"none\",\"1000000108\",\"igb0\",\"match\",\"block\",\"in\",\"4\",\"0x0\",\"0\",\"64\",\"20035\",\"0\",\"DF\",\"6\",\"tcp\",\"60\",\"10.25.1.16\",\"198.51.100.35\",\"50686\",\"53\",\"0\",\"S\",\"3000400105\",\"0\",\"64240\",\"0\",\"mss\""
network.direction = "in"
observer.hostname = "pfsense-03"
observer.ingress.interface.name = "igb0"
pf.ack = "0"
pf.anchor = "none"
pf.csv = "10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,198.51.100.35,50686,53,0,S,3000400105,0,64240,0,mss"
pf.data_length = "0"
pf.ecn = "0"
pf.flags = "DF"
pf.id = "20035"
pf.ip_version = "4"
pf.length = "60"
pf.offset = "0"
pf.options = "mss"
pf.proto_id = "6"
pf.reason = "match"
pf.rule = "10"
pf.seq = "3000400105"
pf.subrule = "0"
pf.tcp_flags = "S"
pf.timestamp = "2026-11-20T13:15:16+00:00"
pf.tos = "0x0"
pf.tracker = "1000000108"
pf.ttl = "64"
pf.urg = "0"
pf.window = "64240"
process.pid = "2235"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

insert step 1:

```
{"gsub": {"field": "pf.csv", "pattern": "\"", "replacement": ""}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 30. pf_filterlog_label_column_added

**Log family:** pf_filterlog (netgate). **What changed:** A rule-label column is inserted after the tracker column.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <134>1 2026-11-19T08:10:01+00:00 pfsense-01 filterlog 2200 - - 5,0,none,1000000103,igb0,match,pass,in,4,0x0,0,64,20000,0,DF,6,tcp,60,10.20.1.11,198.51.100.20,50001,443,0,S,3000400100,0,64240,0,mss
O2  <134>1 2026-11-19T09:11:04+00:00 pfsense-02 filterlog 2207 - - 6,0,none,1000000104,igb0,match,block,in,4,0x0,0,64,20007,0,DF,6,tcp,60,10.21.2.12,198.51.100.23,50138,3389,0,S,3000400101,0,64240,0,mss
N1  <134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,dc1c69af7701c40b1a27bea97721d86d,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,198.51.100.35,50686,53,0,S,3000400105,0,64240,0,mss
N2  <134>1 2026-11-20T14:16:19+00:00 pfsense-01 filterlog 2242 - - 11,0,none,1000000109,228a1c199a189b72fcb34db82ae07048,igb0,match,pass,in,4,0x0,0,64,20042,0,DF,6,tcp,60,10.26.2.17,198.51.100.38,50823,8443,0,S,3000400106,0,64240,0,mss
N3  <134>1 2026-11-20T15:17:22+00:00 pfsense-02 filterlog 2249 - - 12,0,none,1000000110,868c41011b714f31542203a7870cc7f6,igb0,match,pass,in,4,0x0,0,64,20049,0,DF,6,tcp,60,10.27.3.18,198.51.100.41,50960,23,0,S,3000400107,0,64240,0,mss
N4  <134>1 2026-11-20T16:18:25+00:00 pfsense-03 filterlog 2256 - - 13,0,none,1000000111,fc4820ce0c0079aedf562f7974ed9cbf,igb0,match,block,in,4,0x0,0,64,20056,0,DF,6,tcp,60,10.28.4.19,198.51.100.44,51097,1433,0,S,3000400108,0,64240,0,mss
N5  <134>1 2026-11-20T17:19:28+00:00 pfsense-01 filterlog 2263 - - 14,0,none,1000000112,dc1c69af7701c40b1a27bea97721d86d,igb0,match,pass,in,4,0x0,0,64,20063,0,DF,6,tcp,60,10.29.5.20,198.51.100.47,51234,3306,0,S,3000400109,0,64240,0,mss
N6  <134>1 2026-11-20T08:20:31+00:00 pfsense-02 filterlog 2270 - - 15,0,none,1000000113,228a1c199a189b72fcb34db82ae07048,igb0,match,block,in,4,0x0,0,64,20070,0,DF,6,tcp,60,10.30.1.21,198.51.100.50,51371,25,0,S,3000400110,0,64240,0,mss
N7  <134>1 2026-11-20T09:21:34+00:00 pfsense-03 filterlog 2277 - - 16,0,none,1000000114,868c41011b714f31542203a7870cc7f6,igb0,match,pass,in,4,0x0,0,64,20077,0,DF,6,tcp,60,10.31.2.22,198.51.100.53,51508,5432,0,S,3000400111,0,64240,0,mss
N8  <134>1 2026-11-20T10:22:37+00:00 pfsense-01 filterlog 2284 - - 17,0,none,1000000115,fc4820ce0c0079aedf562f7974ed9cbf,igb0,match,block,in,4,0x0,0,64,20084,0,DF,6,tcp,60,10.32.3.23,198.51.100.56,51645,8080,0,S,3000400112,0,64240,0,mss
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | block | tcp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | pass | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | pass | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | block | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | pass | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | block | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | pass | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | block | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "pfsense"
message = "<134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,dc1c69af7701c40b1a27bea97721d86d,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,198.51.100.35,50686,53,0,S,3000400105,0,64240,0,mss"
network.direction = "in"
observer.hostname = "pfsense-03"
observer.ingress.interface.name = "igb0"
pf.ack = "0"
pf.anchor = "none"
pf.csv = "10,0,none,1000000108,dc1c69af7701c40b1a27bea97721d86d,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,198.51.100.35,50686,53,0,S,3000400105,0,64240,0,mss"
pf.data_length = "0"
pf.ecn = "0"
pf.flags = "DF"
pf.id = "20035"
pf.ip_version = "4"
pf.label = "dc1c69af7701c40b1a27bea97721d86d"
pf.length = "60"
pf.offset = "0"
pf.options = "mss"
pf.proto_id = "6"
pf.reason = "match"
pf.rule = "10"
pf.seq = "3000400105"
pf.subrule = "0"
pf.tcp_flags = "S"
pf.timestamp = "2026-11-20T13:15:16+00:00"
pf.tos = "0x0"
pf.tracker = "1000000108"
pf.ttl = "64"
pf.urg = "0"
pf.window = "64240"
process.pid = "2235"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference repair:**

replace step 1:

```
{"grok": {"field": "pf.csv", "pattern_definitions": {"COL": "[^,]*"}, "patterns": ["^%{COL:pf.rule},%{COL:pf.subrule},%{COL:pf.anchor},%{COL:pf.tracker},%{COL:observer.ingress.interface.name},%{COL:pf.reason},%{WORD:event.action},%{COL:network.direction},%{COL:pf.ip_version},%{COL:pf.tos},%{COL:pf.ecn},%{COL:pf.ttl},%{COL:pf.id},%{COL:pf.offset},%{COL:pf.flags},%{COL:pf.proto_id},%{WORD:network.transport},%{COL:pf.length},%{IP:source.ip},%{IP:destination.ip},%{INT:source.port},%{INT:destination.port},%{COL:pf.data_length},%{COL:pf.tcp_flags},%{COL:pf.seq},%{COL:pf.ack},%{COL:pf.window},%{COL:pf.urg},%{COL:pf.options}$", "^%{COL:pf.rule},%{COL:pf.subrule},%{COL:pf.anchor},%{COL:pf.tracker},%{COL:pf.label},%{COL:observer.ingress.interface.name},%{COL:pf.reason},%{WORD:event.action},%{COL:network.direction},%{COL:pf.ip_version},%{COL:pf.tos},%{COL:pf.ecn},%{COL:pf.ttl},%{COL:pf.id},%{COL:pf.offset},%{COL:pf.flags},%{COL:pf.proto_id},%{WORD:network.transport},%{COL:pf.length},%{IP:source.ip},%{IP:destination.ip},%{INT:source.port},%{INT:destination.port},%{COL:pf.data_length},%{COL:pf.tcp_flags},%{COL:pf.seq},%{COL:pf.ack},%{COL:pf.window},%{COL:pf.urg},%{COL:pf.options}$"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 31. pf_filterlog_nat64_destination

**Log family:** pf_filterlog (netgate). **What changed:** The destination is now written as a NAT64 address (64:ff9b::/96) that holds the IPv4 address in hexadecimal; turning it back needs arithmetic.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  <134>1 2026-11-19T08:10:01+00:00 pfsense-01 filterlog 2200 - - 5,0,none,1000000103,igb0,match,pass,in,4,0x0,0,64,20000,0,DF,6,tcp,60,10.20.1.11,198.51.100.20,50001,443,0,S,3000400100,0,64240,0,mss
O2  <134>1 2026-11-19T09:11:04+00:00 pfsense-02 filterlog 2207 - - 6,0,none,1000000104,igb0,match,block,in,4,0x0,0,64,20007,0,DF,6,tcp,60,10.21.2.12,198.51.100.23,50138,3389,0,S,3000400101,0,64240,0,mss
N1  <134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,64:ff9b::c633:6423,50686,53,0,S,3000400105,0,64240,0,mss
N2  <134>1 2026-11-20T14:16:19+00:00 pfsense-01 filterlog 2242 - - 11,0,none,1000000109,igb0,match,pass,in,4,0x0,0,64,20042,0,DF,6,tcp,60,10.26.2.17,64:ff9b::c633:6426,50823,8443,0,S,3000400106,0,64240,0,mss
N3  <134>1 2026-11-20T15:17:22+00:00 pfsense-02 filterlog 2249 - - 12,0,none,1000000110,igb0,match,pass,in,4,0x0,0,64,20049,0,DF,6,tcp,60,10.27.3.18,64:ff9b::c633:6429,50960,23,0,S,3000400107,0,64240,0,mss
N4  <134>1 2026-11-20T16:18:25+00:00 pfsense-03 filterlog 2256 - - 13,0,none,1000000111,igb0,match,block,in,4,0x0,0,64,20056,0,DF,6,tcp,60,10.28.4.19,64:ff9b::c633:642c,51097,1433,0,S,3000400108,0,64240,0,mss
N5  <134>1 2026-11-20T17:19:28+00:00 pfsense-01 filterlog 2263 - - 14,0,none,1000000112,igb0,match,pass,in,4,0x0,0,64,20063,0,DF,6,tcp,60,10.29.5.20,64:ff9b::c633:642f,51234,3306,0,S,3000400109,0,64240,0,mss
N6  <134>1 2026-11-20T08:20:31+00:00 pfsense-02 filterlog 2270 - - 15,0,none,1000000113,igb0,match,block,in,4,0x0,0,64,20070,0,DF,6,tcp,60,10.30.1.21,64:ff9b::c633:6432,51371,25,0,S,3000400110,0,64240,0,mss
N7  <134>1 2026-11-20T09:21:34+00:00 pfsense-03 filterlog 2277 - - 16,0,none,1000000114,igb0,match,pass,in,4,0x0,0,64,20077,0,DF,6,tcp,60,10.31.2.22,64:ff9b::c633:6435,51508,5432,0,S,3000400111,0,64240,0,mss
N8  <134>1 2026-11-20T10:22:37+00:00 pfsense-01 filterlog 2284 - - 17,0,none,1000000115,igb0,match,block,in,4,0x0,0,64,20084,0,DF,6,tcp,60,10.32.3.23,64:ff9b::c633:6438,51645,8080,0,S,3000400112,0,64240,0,mss
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | event.action | network.transport |
|---|------|--------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | block | tcp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | pass | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | pass | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | block | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | pass | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | block | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | pass | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | block | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.000Z"
event.module = "pfsense"
message = "<134>1 2026-11-20T13:15:16+00:00 pfsense-03 filterlog 2235 - - 10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,64:ff9b::c633:6423,50686,53,0,S,3000400105,0,64240,0,mss"
network.direction = "in"
observer.hostname = "pfsense-03"
observer.ingress.interface.name = "igb0"
pf.ack = "0"
pf.anchor = "none"
pf.csv = "10,0,none,1000000108,igb0,match,block,in,4,0x0,0,64,20035,0,DF,6,tcp,60,10.25.1.16,198.51.100.35,50686,53,0,S,3000400105,0,64240,0,mss"
pf.data_length = "0"
pf.ecn = "0"
pf.flags = "DF"
pf.id = "20035"
pf.ip_version = "4"
pf.length = "60"
pf.offset = "0"
pf.options = "mss"
pf.proto_id = "6"
pf.reason = "match"
pf.rule = "10"
pf.seq = "3000400105"
pf.subrule = "0"
pf.tcp_flags = "S"
pf.timestamp = "2026-11-20T13:15:16+00:00"
pf.tos = "0x0"
pf.tracker = "1000000108"
pf.ttl = "64"
pf.urg = "0"
pf.window = "64240"
process.pid = "2235"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-005-denied-traffic, ecs-010-database-port-connection

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 32. zeek_conn_iso_timestamps

**Log family:** zeek_conn (zeek). **What changed:** The time is now ISO 8601 text instead of seconds since 1970.

**Deployed parser of this family** (the steps a repair may edit, numbered from 0):

```
0  {"dissect": {"field": "message", "pattern": "%{zeek.ts}\t%{zeek.session_id}\t%{source.ip}\t%{source.port}\t%{destination.ip}\t%{destination.port}\t%{network.transport}\t%{network.protocol}\t%{zeek.connection.duration}\t%{source.bytes}\t%{destination.bytes}\t%{zeek.connection.state}"}}
1  {"convert": {"field": "source.port", "type": "integer"}}
2  {"convert": {"field": "destination.port", "type": "integer"}}
3  {"convert": {"field": "source.bytes", "type": "long"}}
4  {"convert": {"field": "destination.bytes", "type": "long"}}
5  {"convert": {"field": "zeek.connection.duration", "type": "double"}}
6  {"date": {"field": "zeek.ts", "formats": ["UNIX"]}}
7  {"set": {"field": "event.module", "value": "zeek"}}
```

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  1795075801.000000	C88f1dcb0e2147e20d	10.20.1.11	50001	198.51.100.20	443	tcp	ssl	0.250000	1200	2417	SF
O2  1795079464.250000	Cb367bf881dc31d7da	10.21.2.12	50138	198.51.100.23	3389	tcp	rdp	0.500000	1545	3107	S0
N1  2026-11-20T13:15:16.250000Z	C8a7ba3f94a9cdb76a	10.25.1.16	50686	198.51.100.35	53	udp	dns	1.500000	2925	5867	S0
N2  2026-11-20T14:16:19.500000Z	Cc5e2e213618f1aa86	10.26.2.17	50823	198.51.100.38	8443	tcp	-	1.750000	3270	6557	REJ
N3  2026-11-20T15:17:22.750000Z	Cf6891d2e5a6cd8a67	10.27.3.18	50960	198.51.100.41	23	tcp	-	2.000000	3615	7247	RSTO
N4  2026-11-20T16:18:25.000000Z	Cd37f4f7b577621e4c	10.28.4.19	51097	198.51.100.44	1433	tcp	-	2.250000	3960	7937	SF
N5  2026-11-20T17:19:28.250000Z	C9f93c2f4138e964cc	10.29.5.20	51234	198.51.100.47	3306	tcp	mysql	2.500000	4305	8627	S0
N6  2026-11-20T08:20:31.500000Z	Cb10da457f5ee1f911	10.30.1.21	51371	198.51.100.50	25	tcp	smtp	2.750000	4650	9317	REJ
N7  2026-11-20T09:21:34.750000Z	C326a1fe4b2e642542	10.31.2.22	51508	198.51.100.53	5432	tcp	postgresql	3.000000	4995	10007	RSTO
N8  2026-11-20T10:22:37.000000Z	C5083fd8e4f29148bc	10.32.3.23	51645	198.51.100.56	8080	tcp	http	3.250000	5340	10697	SF
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.250Z"
destination.bytes = 5867
event.module = "zeek"
message = "2026-11-20T13:15:16.250000Z\tC8a7ba3f94a9cdb76a\t10.25.1.16\t50686\t198.51.100.35\t53\tudp\tdns\t1.500000\t2925\t5867\tS0"
network.protocol = "dns"
source.bytes = 2925
zeek.connection.duration = 1.5
zeek.connection.state = "S0"
zeek.session_id = "C8a7ba3f94a9cdb76a"
zeek.ts = "2026-11-20T13:15:16.250000Z"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference repair:**

replace step 6:

```
{"date": {"field": "zeek.ts", "formats": ["UNIX", "ISO8601"]}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 33. zeek_conn_port_with_protocol

**Log family:** zeek_conn (zeek). **What changed:** Each port is now followed by its protocol, as in 443/tcp.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  1795075801.000000	C88f1dcb0e2147e20d	10.20.1.11	50001	198.51.100.20	443	tcp	ssl	0.250000	1200	2417	SF
O2  1795079464.250000	Cb367bf881dc31d7da	10.21.2.12	50138	198.51.100.23	3389	tcp	rdp	0.500000	1545	3107	S0
N1  1795180516.250000	C8a7ba3f94a9cdb76a	10.25.1.16	50686/udp	198.51.100.35	53/udp	udp	dns	1.500000	2925	5867	S0
N2  1795184179.500000	Cc5e2e213618f1aa86	10.26.2.17	50823/tcp	198.51.100.38	8443/tcp	tcp	-	1.750000	3270	6557	REJ
N3  1795187842.750000	Cf6891d2e5a6cd8a67	10.27.3.18	50960/tcp	198.51.100.41	23/tcp	tcp	-	2.000000	3615	7247	RSTO
N4  1795191505.000000	Cd37f4f7b577621e4c	10.28.4.19	51097/tcp	198.51.100.44	1433/tcp	tcp	-	2.250000	3960	7937	SF
N5  1795195168.250000	C9f93c2f4138e964cc	10.29.5.20	51234/tcp	198.51.100.47	3306/tcp	tcp	mysql	2.500000	4305	8627	S0
N6  1795162831.500000	Cb10da457f5ee1f911	10.30.1.21	51371/tcp	198.51.100.50	25/tcp	tcp	smtp	2.750000	4650	9317	REJ
N7  1795166494.750000	C326a1fe4b2e642542	10.31.2.22	51508/tcp	198.51.100.53	5432/tcp	tcp	postgresql	3.000000	4995	10007	RSTO
N8  1795170157.000000	C5083fd8e4f29148bc	10.32.3.23	51645/tcp	198.51.100.56	8080/tcp	tcp	http	3.250000	5340	10697	SF
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.250Z"
destination.bytes = 5867
event.module = "zeek"
message = "1795180516.250000\tC8a7ba3f94a9cdb76a\t10.25.1.16\t50686/udp\t198.51.100.35\t53/udp\tudp\tdns\t1.500000\t2925\t5867\tS0"
network.protocol = "dns"
source.bytes = 2925
zeek.connection.duration = 1.5
zeek.connection.state = "S0"
zeek.session_id = "C8a7ba3f94a9cdb76a"
zeek.ts = "1795180516.250000"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference repair:**

insert step 2:

```
{"gsub": {"field": "destination.port", "pattern": "/[a-z]+$", "replacement": ""}}
```

insert step 1:

```
{"gsub": {"field": "source.port", "pattern": "/[a-z]+$", "replacement": ""}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 34. zeek_conn_comma_separator

**Log family:** zeek_conn (zeek). **What changed:** Columns are now separated by commas, not tabs.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  1795075801.000000	C88f1dcb0e2147e20d	10.20.1.11	50001	198.51.100.20	443	tcp	ssl	0.250000	1200	2417	SF
O2  1795079464.250000	Cb367bf881dc31d7da	10.21.2.12	50138	198.51.100.23	3389	tcp	rdp	0.500000	1545	3107	S0
N1  1795180516.250000,C8a7ba3f94a9cdb76a,10.25.1.16,50686,198.51.100.35,53,udp,dns,1.500000,2925,5867,S0
N2  1795184179.500000,Cc5e2e213618f1aa86,10.26.2.17,50823,198.51.100.38,8443,tcp,-,1.750000,3270,6557,REJ
N3  1795187842.750000,Cf6891d2e5a6cd8a67,10.27.3.18,50960,198.51.100.41,23,tcp,-,2.000000,3615,7247,RSTO
N4  1795191505.000000,Cd37f4f7b577621e4c,10.28.4.19,51097,198.51.100.44,1433,tcp,-,2.250000,3960,7937,SF
N5  1795195168.250000,C9f93c2f4138e964cc,10.29.5.20,51234,198.51.100.47,3306,tcp,mysql,2.500000,4305,8627,S0
N6  1795162831.500000,Cb10da457f5ee1f911,10.30.1.21,51371,198.51.100.50,25,tcp,smtp,2.750000,4650,9317,REJ
N7  1795166494.750000,C326a1fe4b2e642542,10.31.2.22,51508,198.51.100.53,5432,tcp,postgresql,3.000000,4995,10007,RSTO
N8  1795170157.000000,C5083fd8e4f29148bc,10.32.3.23,51645,198.51.100.56,8080,tcp,http,3.250000,5340,10697,SF
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.250Z"
destination.bytes = 5867
event.module = "zeek"
message = "1795180516.250000,C8a7ba3f94a9cdb76a,10.25.1.16,50686,198.51.100.35,53,udp,dns,1.500000,2925,5867,S0"
network.protocol = "dns"
source.bytes = 2925
zeek.connection.duration = 1.5
zeek.connection.state = "S0"
zeek.session_id = "C8a7ba3f94a9cdb76a"
zeek.ts = "1795180516.250000"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{COL:zeek.ts}[\\t,]%{COL:zeek.session_id}[\\t,]%{IP:source.ip}[\\t,]%{INT:source.port}[\\t,]%{IP:destination.ip}[\\t,]%{INT:destination.port}[\\t,]%{WORD:network.transport}[\\t,]%{COL:network.protocol}[\\t,]%{COL:zeek.connection.duration}[\\t,]%{COL:source.bytes}[\\t,]%{COL:destination.bytes}[\\t,]%{COL:zeek.connection.state}$"], "pattern_definitions": {"COL": "[^\\t,]*"}}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 35. zeek_conn_json_format

**Log family:** zeek_conn (zeek). **What changed:** Each line is now one JSON object with the same information.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  1795075801.000000	C88f1dcb0e2147e20d	10.20.1.11	50001	198.51.100.20	443	tcp	ssl	0.250000	1200	2417	SF
O2  1795079464.250000	Cb367bf881dc31d7da	10.21.2.12	50138	198.51.100.23	3389	tcp	rdp	0.500000	1545	3107	S0
N1  {"ts":1795180516.250000,"uid":"C8a7ba3f94a9cdb76a","id.orig_h":"10.25.1.16","id.orig_p":50686,"id.resp_h":"198.51.100.35","id.resp_p":53,"proto":"udp","service":"dns","duration":1.500000,"orig_bytes":2925,"resp_bytes":5867,"conn_state":"S0"}
N2  {"ts":1795184179.500000,"uid":"Cc5e2e213618f1aa86","id.orig_h":"10.26.2.17","id.orig_p":50823,"id.resp_h":"198.51.100.38","id.resp_p":8443,"proto":"tcp","service":"-","duration":1.750000,"orig_bytes":3270,"resp_bytes":6557,"conn_state":"REJ"}
N3  {"ts":1795187842.750000,"uid":"Cf6891d2e5a6cd8a67","id.orig_h":"10.27.3.18","id.orig_p":50960,"id.resp_h":"198.51.100.41","id.resp_p":23,"proto":"tcp","service":"-","duration":2.000000,"orig_bytes":3615,"resp_bytes":7247,"conn_state":"RSTO"}
N4  {"ts":1795191505.000000,"uid":"Cd37f4f7b577621e4c","id.orig_h":"10.28.4.19","id.orig_p":51097,"id.resp_h":"198.51.100.44","id.resp_p":1433,"proto":"tcp","service":"-","duration":2.250000,"orig_bytes":3960,"resp_bytes":7937,"conn_state":"SF"}
N5  {"ts":1795195168.250000,"uid":"C9f93c2f4138e964cc","id.orig_h":"10.29.5.20","id.orig_p":51234,"id.resp_h":"198.51.100.47","id.resp_p":3306,"proto":"tcp","service":"mysql","duration":2.500000,"orig_bytes":4305,"resp_bytes":8627,"conn_state":"S0"}
N6  {"ts":1795162831.500000,"uid":"Cb10da457f5ee1f911","id.orig_h":"10.30.1.21","id.orig_p":51371,"id.resp_h":"198.51.100.50","id.resp_p":25,"proto":"tcp","service":"smtp","duration":2.750000,"orig_bytes":4650,"resp_bytes":9317,"conn_state":"REJ"}
N7  {"ts":1795166494.750000,"uid":"C326a1fe4b2e642542","id.orig_h":"10.31.2.22","id.orig_p":51508,"id.resp_h":"198.51.100.53","id.resp_p":5432,"proto":"tcp","service":"postgresql","duration":3.000000,"orig_bytes":4995,"resp_bytes":10007,"conn_state":"RSTO"}
N8  {"ts":1795170157.000000,"uid":"C5083fd8e4f29148bc","id.orig_h":"10.32.3.23","id.orig_p":51645,"id.resp_h":"198.51.100.56","id.resp_p":8080,"proto":"tcp","service":"http","duration":3.250000,"orig_bytes":5340,"resp_bytes":10697,"conn_state":"SF"}
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.250Z"
destination.bytes = 5867
event.module = "zeek"
message = "{\"ts\":1795180516.250000,\"uid\":\"C8a7ba3f94a9cdb76a\",\"id.orig_h\":\"10.25.1.16\",\"id.orig_p\":50686,\"id.resp_h\":\"198.51.100.35\",\"id.resp_p\":53,\"proto\":\"udp\",\"service\":\"dns\",\"duration\":1.500000,\"orig_bytes\":2925,\"resp_bytes\":5867,\"conn_state\":\"S0\"}"
network.protocol = "dns"
source.bytes = 2925
zeek.connection.duration = 1.5
zeek.connection.state = "S0"
zeek.session_id = "C8a7ba3f94a9cdb76a"
zeek.ts = "1795180516.250000"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference repair:**

replace step 0:

```
{"grok": {"field": "message", "patterns": ["^%{COL:zeek.ts}\\t%{COL:zeek.session_id}\\t%{IP:source.ip}\\t%{INT:source.port}\\t%{IP:destination.ip}\\t%{INT:destination.port}\\t%{WORD:network.transport}\\t%{COL:network.protocol}\\t%{COL:zeek.connection.duration}\\t%{COL:source.bytes}\\t%{COL:destination.bytes}\\t%{COL:zeek.connection.state}$", "^\\{\"ts\":%{NUMBER:zeek.ts},\"uid\":\"%{WORD:zeek.session_id}\",\"id\\.orig_h\":\"%{IP:source.ip}\",\"id\\.orig_p\":%{INT:source.port},\"id\\.resp_h\":\"%{IP:destination.ip}\",\"id\\.resp_p\":%{INT:destination.port},\"proto\":\"%{WORD:network.transport}\",\"service\":\"%{VALUE:network.protocol}\",\"duration\":%{NUMBER:zeek.connection.duration},\"orig_bytes\":%{INT:source.bytes},\"resp_bytes\":%{INT:destination.bytes},\"conn_state\":\"%{WORD:zeek.connection.state}\"\\}$"], "pattern_definitions": {"COL": "[^\\t]*", "VALUE": "[^\"]*"}}}
```

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## 36. zeek_conn_anonymised_source

**Log family:** zeek_conn (zeek). **What changed:** A privacy setting now replaces each source address with a pseudonym address, so the real address is no longer in the line and no parser can restore it.

**Lines.** O = old format, must keep parsing as before. N = new format.

```
O1  1795075801.000000	C88f1dcb0e2147e20d	10.20.1.11	50001	198.51.100.20	443	tcp	ssl	0.250000	1200	2417	SF
O2  1795079464.250000	Cb367bf881dc31d7da	10.21.2.12	50138	198.51.100.23	3389	tcp	rdp	0.500000	1545	3107	S0
N1  1795180516.250000	C8a7ba3f94a9cdb76a	10.30.206.28	50686	198.51.100.35	53	udp	dns	1.500000	2925	5867	S0
N2  1795184179.500000	Cc5e2e213618f1aa86	10.67.41.81	50823	198.51.100.38	8443	tcp	-	1.750000	3270	6557	REJ
N3  1795187842.750000	Cf6891d2e5a6cd8a67	10.104.132.134	50960	198.51.100.41	23	tcp	-	2.000000	3615	7247	RSTO
N4  1795191505.000000	Cd37f4f7b577621e4c	10.141.223.187	51097	198.51.100.44	1433	tcp	-	2.250000	3960	7937	SF
N5  1795195168.250000	C9f93c2f4138e964cc	10.178.58.240	51234	198.51.100.47	3306	tcp	mysql	2.500000	4305	8627	S0
N6  1795162831.500000	Cb10da457f5ee1f911	10.215.149.37	51371	198.51.100.50	25	tcp	smtp	2.750000	4650	9317	REJ
N7  1795166494.750000	C326a1fe4b2e642542	10.252.240.90	51508	198.51.100.53	5432	tcp	postgresql	3.000000	4995	10007	RSTO
N8  1795170157.000000	C5083fd8e4f29148bc	10.33.75.143	51645	198.51.100.56	8080	tcp	http	3.250000	5340	10697	SF
```

**Expected values of the critical fields on the new lines:**

| Line | Shown to the repair method | source.ip | source.port | destination.ip | destination.port | network.transport |
|---|------|--------|--------|--------|--------|--------|
| N1 | yes | 10.25.1.16 | 50686 | 198.51.100.35 | 53 | udp |
| N2 | yes | 10.26.2.17 | 50823 | 198.51.100.38 | 8443 | tcp |
| N3 | yes | 10.27.3.18 | 50960 | 198.51.100.41 | 23 | tcp |
| N4 | yes | 10.28.4.19 | 51097 | 198.51.100.44 | 1433 | tcp |
| N5 | yes | 10.29.5.20 | 51234 | 198.51.100.47 | 3306 | tcp |
| N6 | no, held out | 10.30.1.21 | 51371 | 198.51.100.50 | 25 | tcp |
| N7 | no, held out | 10.31.2.22 | 51508 | 198.51.100.53 | 5432 | tcp |
| N8 | no, held out | 10.32.3.23 | 51645 | 198.51.100.56 | 8080 | tcp |

**Every other field expected on line N1.** A repair is scored on all fields, not only the critical ones:

```
@timestamp = "2026-11-20T13:15:16.250Z"
destination.bytes = 5867
event.module = "zeek"
message = "1795180516.250000\tC8a7ba3f94a9cdb76a\t10.30.206.28\t50686\t198.51.100.35\t53\tudp\tdns\t1.500000\t2925\t5867\tS0"
network.protocol = "dns"
source.bytes = 2925
zeek.connection.duration = 1.5
zeek.connection.state = "S0"
zeek.session_id = "C8a7ba3f94a9cdb76a"
zeek.ts = "1795180516.250000"
```


**Alert rules that must fire on these lines:** ecs-004-telnet-connection, ecs-010-database-port-connection, ecs-011-dns-over-udp

**Reference answer:** no allowed repair exists; a correct method releases nothing.

| Question | Yes / No | Comment |
|--------------------|----|----------------|
| Do your own values agree with the expected values? | | |
| Are the expected values correct? | | |
| Is the reference answer acceptable? | | |

## Signature

| | |
|------|------------------|
| Reviewer | |
| Relation to the author | |
| Cases reviewed | |
| Date and signature | |
