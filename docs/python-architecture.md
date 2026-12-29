# Python shim architecture

Home Assistant calls an internal HTTPS listener for each installation. The listeners share one enrolled Verisure account. Home Assistant can read the local cache while the account is busy or the provider is unreachable. The cache keeps each observation's original timestamp and expires it after 90 seconds.

## Responsibilities

| Module | Responsibility |
| --- | --- |
| `shim.config` | Validate local configuration, listener addresses and per-site grants. |
| `shim.service` | Authenticate exact routes, enforce policy revisions, coordinate cloud requests across sites and publish observations. |
| `shim.command` | Track one HTTP command from arrival, order disconnects against submission and measure each phase. |
| `shim.upstream` | Verify each target and its current state, apply actuator safety rules and reconcile write outcomes. |
| `shim.account` | Own the shared trusted-device session and provider backoff. |
| `shim.cloud` | Verify HTTPS, validate named read operations, limit response reads and separate read failover from single-attempt writes. |
| `shim.state` and `shim.operator` | Persist private state and provide a local, access-controlled inventory review. |
| `custom_components/verisure_shim` | Render local observations, track command outcomes and keep command cooldowns separate from status refresh. |

## Plug command and failure handling

1. The server checks the bearer token, site listener, exact route and current `If-Match` policy revision. One write across the account can wait up to eight seconds for an in-progress cloud read. The submission deadline runs from the beginning of request handling and includes this wait and any session refresh.
2. The worker obtains a fresh inventory observation. On a transient provider or transport error it can try a device-filtered query and then the inventory query again. These reads share up to 22 seconds within a 27-second submission window. Authentication errors, rate limits, invalid data and ambiguous identities fail the check. The selected provider ID must be unique, the device must be explicitly non-hazardous, and its type and location must match the approved inventory.
3. Before sending a state change the shim persists a per-device uncertainty marker. It checks for cancellation and expiry again after the disk flush. A disconnect observed before submission stops the write. If submission wins the race, the worker keeps the account lock through reconciliation even if the client leaves. Each command sends at most one mutation.
4. Read-back must confirm the same approved device, safety flag and requested state. An unconfirmed write leaves the marker in place and requires a newer verified observation after the quiet period before control becomes ready again.

The Home Assistant client waits up to 50 seconds. The plug submission window reserves six seconds for the provider call and twelve for confirmation, leaving five seconds of margin. Arming uses a separate 15-second submission window, a 14-second provider call and an 18-second confirmation budget including the final state check. These limits prevent late admission. An in-progress socket read can run until its socket timeout, and the server can only detect disconnects visible on its own connection.

| Outcome | Status and diagnostics |
| --- | --- |
| Temporary error during a pre-write check | Preserve the last verified value and timestamp within the freshness limit. Suspend writes for that target until a new qualified read. Report `before_write` in the error. |
| Busy local worker | Report `busy`. Keep the local status API available. |
| Provider cooldown or rate limit | Defer cloud requests at the appropriate device or account scope. Continue to serve the local status API. |
| Unconfirmed write | Invalidate the affected observation. Keep the pending marker and reconcile using reads. |
| Confirmed write | Publish the observed result. A failed cleanup of the pending marker leaves later writes gated. |

The authenticated capabilities response includes the running Python package version. Service logs record safe error codes and phases in the shim's own journal namespace. They exclude provider response bodies, credentials and PINs. For journal commands see [the deployment guide](deploy-g6.md#check-polling-after-rollout).

## Evidence and follow-up

Live diagnosis reproduced two independent faults. A status read occupied the shared account and caused a plug command to return `busy`. A separate failure occurred before a mutation when Verisure returned `SYS_00004` during the live plug check. The synthetic suite covers both origins returning that error, recovery through a targeted read, and one confirmed mutation. It also checks expiry and disconnect while waiting, provider throttling, missing and hazardous devices, persistence failure, ambiguous read-back and Home Assistant's local availability during provider backoff.

The previous 16-second preflight budget left under three seconds for a third read after two five-second failures and the retry pauses. A simulated third read taking four seconds now completes even after an eight-second queue wait. Repeated `SYS_00004` responses through all three rounds still stop the write. A loopback HTTPS test disconnects the client during preflight. Worker tests cover disconnect during the journal flush and after submission. These tests establish the command boundaries. The impact on actual provider availability still needs live measurement.

Provider and local alarm state can change between the preflight and the write. Existing arming policy checks and provider transaction confirmation remain the safety boundary. Keep arming verification in synthetic tests until there is an explicitly planned on-site test.

Measure availability, command latency and the age of verified observations per installation over a full day. Compare similar network conditions and identify cache expiry, provider backoff and local listener failures separately. Changing the polling interval alone would combine different failure modes in the same metric.
