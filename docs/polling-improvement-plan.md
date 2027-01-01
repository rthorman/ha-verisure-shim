# Verisure shim polling and recovery plan

30 December 2026 · Proposal for evaluation · Source revision reviewed: `7e9506f`

The goal is to reduce the time that Home Assistant loses alarm status at either
installation while keeping cloud traffic within the current daily budget.
Keep independent recovery for Home and Garage. Start by measuring where the
time goes, then evaluate one change at a time.

## Baseline

Home Assistant recorded these results over two consecutive 24-hour periods
ending at 20:02 CET on 29 and 30 December 2026. A gap begins when alarm status
becomes `unknown` or `unavailable` and ends when Home Assistant receives a
usable status again. These measurements describe visibility in Home Assistant.

| Metric | Previous day | Latest day | Proposed target |
| --- | ---: | ---: | ---: |
| Home gaps | 13 | 7 | Track daily |
| Garage gaps | 18 | 5 | Track daily |
| Home time unavailable | 7 min 20 s | 14 min 50 s | Under 5 min/day |
| Garage time unavailable | 11 min 47 s | 15 min | Under 5 min/day |
| Longest single gap | 2 min | 7 min 10 s | Under 2 min |
| Both sites unavailable together | 2 min 23 s | 0 s | 0 s |
| Account HTTP attempts | Unmeasured | 7,223 | At most about 7,200/day |
| Logged rate limits | Unmeasured | 0 | 0 |

Each installation spent more time unavailable on the latest day than on any
of the five preceding days. A single day cannot establish how much of the
change came from the scheduler, provider availability or network conditions.

The 24 hourly journal summaries ended at 20:02:21 CET on 30 December. The
individual event extract covered the 24 hours ending at 20:11:46 CET. The
Home Assistant gap counts and durations were the same in both windows.

| Consecutive failed polls | Episodes | First logged failure to recovery | Gaps visible in Home Assistant |
| ---: | ---: | ---: | ---: |
| 1 | 42 | 0–13 s | 0 |
| 2 | 5 | 73–80 s | 5 |
| 3 | 6 | 191–204 s | 6 |
| 4 | 1 | 441 s | 1 |

All 54 episodes recovered. The seven longest gaps accounted for 24 min 50 s
of 29 min 50 s of combined downtime, about 83%. All 12 visible gaps ended
within 15 seconds of a logged recovery. The hourly counters classified 70 of
74 failed polls as provider error `SYS_00004` and four as read timeouts.
The first failed poll often took about 15.3 seconds. The logs identify the
final error of a batch, leaving the sequence of individual HTTP attempts
uncertain.

## Current behavior

| Setting | Value |
| --- | --- |
| Scheduled status batch | Every 60 s per site, initially staggered by 30 s |
| Optional telemetry | Next read due 45 s after completion |
| Home Assistant reads from the local cache | Every 10 s when cached state is supported |
| Maximum observation age | 90 s |
| Scheduled cloud read | 25 s total budget, 15 s read timeout, alternate origin available |
| First recovery read | Up to 4 s delay, up to 8 s for the read, subject to the other site's schedule |
| Further per-site waits | 60 s, 120 s, then 240 s |

Status polls, telemetry, session maintenance and commands share an account
lock. The hourly summaries attributed 3,065 HTTP attempts to status polling.
The remaining 4,158 attempts need a breakdown by operation. The scheduler
recorded 344 deferrals because the account was busy. Several deferrals can
belong to one poll.

## Changes to evaluate

### 1. Shorten recovery after repeated transient read failures

Keep the first quick retry. Test a slower increase in the delay after later
failures, applied only to the affected installation.

| Consecutive failures | Current wait | Proposed wait |
| ---: | ---: | ---: |
| 1 | 0–4 s | 0–4 s |
| 2 | 60 s | 20 s |
| 3 | 120 s | 40 s |
| 4 | 240 s | 60 s |
| 5 | 240 s | 120 s |
| 6 or more | 240 s | 240 s |

For four consecutive failures, the scheduled waits after the first quick
retry add up to 420 seconds today and 120 seconds under the proposal. The
longest observed Garage episode lasted 441 seconds, and the final successful
read took 128 ms. The provider's earliest possible recovery time is unknown.
Measure actual downtime and request volume under sustained failures before
adopting the schedule.

### 2. Give alarm status priority over optional telemetry

Reserve time for the next scheduled status read at each installation. Defer
optional telemetry when it would overlap a reserved slot or when recovery is
in progress. Keep existing command priority. Evaluate 60-second and 90-second
telemetry intervals separately, checking sensor freshness and total requests
for each. Track how long telemetry waits during prolonged failures.

### 3. Improve diagnostics before changing timing

Record the following using safe labels and durations only.

- Outcome, elapsed time and HTTP attempt count for each provider origin,
  including the origin that ultimately succeeded.
- Separate counts for ordinary scheduled polls, quick retries and later
  recovery probes. The current `retry` label covers both kinds of recovery.
- Time spent waiting for the account lock and the operation holding it.
- HTTP attempts by status polling, telemetry, session maintenance and commands.
- Age of the last verified observation at each attempt, scheduled delay,
  actual start time and reason for any deferral.

Use these measurements to decide whether to test earlier failover or a
shorter timeout. Keep credentials, session material, PINs and provider
response bodies out of the logs.

Stage B is complete when the hourly totals reconcile with the operation
breakdown, sample failures can be traced from the scheduled poll through
account admission and the provider result to recovery, and network or
maintenance interruptions are identified in the daily comparison. See
the [deployment guide](deploy-g6.md#check-polling-after-rollout) for the
journal fields and collection procedure.

### 4. Evaluate an alarm-only fallback if needed

For installations with smart plugs, the normal batch includes both alarm
status and plug inventory. If repeated batch failures persist, test replacing
one recovery batch with an alarm-only read. Preserve each feed's own timestamp
and write eligibility. Measure the effect on alarm availability, plug
freshness and HTTP attempts.

## Safety constraints

- Keep the 90-second freshness limit in both the shim and Home Assistant.
  Preserve the original timestamp when serving a cached observation.
- Require a fresh, verified observation and the existing permission and
  target checks before any command. Keep at most one mutation per command
  and preserve reconciliation after an uncertain outcome.
- Keep independent recovery and reserved polling slots for both installations.
  Honor account-wide authentication backoff, provider rate limits and
  `Retry-After` across all cloud operations.
- Exercise arming and write failure cases in synthetic tests. A live arming
  test requires a separately planned on-site session.

## Evaluation sequence

| Stage | Scope | Duration |
| --- | --- | ---: |
| A | Extend the current baseline (closed 1 January 2027) | 41 h 23 min |
| B | Add diagnostics and confirm the measurements | 3 days |
| C | Evaluate the revised recovery schedule | 3 days |
| D | Evaluate status priority, then telemetry intervals one at a time | 3 days per configuration |
| E | Evaluate alarm-only fallback if the earlier stages leave repeated gaps | 3 days |

Stage A closed at 13:25 CET on 1 January 2027. The shortened window began
at 20:02 CET on 30 December 2026.

**External G6 network outage, 31 December 2026 (CET).** The physical
`eno1` transmit queue stalled at 20:23:06 while carrier remained up.
After the cable reconnect, the link recovered at 22:55:18. G6 rebooted
around 23:10. Classify this as a G6 Ethernet outage and subsequent host
maintenance. Treat any concurrent shim or Home Assistant connectivity
loss as affected by the host network, separate from shim or Verisure
polling failures. Retain the measured Home Assistant downtime in the
overall availability figures. Stage B is the next stage.

Use one active version per account. Compare equal 24-hour windows in similar
network conditions and flag maintenance or restarts. Record daily gap count,
total downtime and longest gap per site, simultaneous downtime, observation
age, command latency, account traffic and rate limits. Check service memory
and pressure counters as described in the deployment guide.

Compare each stage with the baseline and the preceding stage. Keep a change
only if it improves availability without compromising freshness, command
safety or the other site's polling. Extend the observation period if too few
repeated failures occur to judge the result.

## References

- [Status scheduling, shared account lock and hourly counters](../shim/service.py)
- [Cloud read budgets and origin failover](../shim/cloud.py)
- [Account-wide backoff](../shim/account.py)
- [Alarm and plug observations](../shim/upstream.py)
- [Optional telemetry](../shim/telemetry.py)
- [Home Assistant update coordinator](../custom_components/verisure_shim/coordinator.py)
- [Architecture and command safety](python-architecture.md)
- [Deployment and measurement procedure](deploy-g6.md#check-polling-after-rollout)
