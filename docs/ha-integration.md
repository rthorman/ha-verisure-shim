# Verisure Shim for Home Assistant

Start with read-only access in Home Assistant. Leave arming and both smart-plug
write directions disabled in the shim while verifying status. The shim runs
separately and keeps the Verisure credentials, any stored PIN and the trusted
session. Install the shim first and manage its upgrades separately from the
Home Assistant integration. See the [guest deployment guide](deploy-g6.md).

Live write testing to date covers one Swedish Verisure installation. See the
[compatibility notes](../README.md#compatibility-and-verification) for the
live and simulated test coverage.

## Deploy and roll back

1. Make separate backups of Home Assistant and the shim. Keep the shim backup
   local-only even when encrypted and protect the HA backup as a credential.
   See [backup boundaries](deploy-g6.md#backup-boundaries). Keep manual alarm
   controls available. Upgrade the shim first and preserve its existing config.
   Replace any wildcard bind with the reserved shim service address before
   upgrading. New sample configs start with `allow_arm = false`. That is also
   the default when the setting is omitted. To revoke arming permission, set
   `allow_arm = false` and restart the shim. Legacy plug mappings remain read-only.
2. With the older HA REST or shell-command examples still installed, check their read-only status call. The v1 read routes remain compatible. Write calls require the reviewed policy revision in an If-Match header. Run the operator inventory review described below. Keep protected physical loads out of the granted policy.
3. Install **Verisure Shim** from Marketplace using the [repository link](https://my.home-assistant.io/redirect/marketplace_repository/?owner=rthorman&repository=ha-verisure-shim&category=integration). For manual installation, copy `custom_components/verisure_shim` from the matching release into `/config/custom_components/verisure_shim` and restart HA. In **Settings → Devices & services → Add integration**, select **Verisure Shim**. Enter the bare HTTPS origin, for example `https://192.0.2.10:8443`, and the dedicated shim bearer token. With a trusted public certificate, leave the PEM field empty. With private trust, paste the private CA certificate or the exact self-signed server certificate. The URL host or IP must match the server certificate's subject alternative name. The TLS context verifies the chain, identity and expiry with either trust setup.
4. Verify the HA status entities and inspect the controls before wiring them into automations. Use the existing authorized on-site test process for any real action. Disable duplicate legacy automations only after migration is verified. For rollback, disable the custom integration and restore the old examples against the shim. If reverting the shim as well, disable the custom integration first. Its discovery requires v1 capabilities and state. Keep the provider's independent manual alarm controls available.

Keep the shim listener and firewall limited to the intended internal connection.
Use trusted HTTPS for Home Assistant clients.

## Revoke and replace a shim token after a restore

The Home Assistant configuration backup includes the scoped shim token from the
integration's config entry. Treat it as a credential. If the restored entry
holds a token that was already revoked, reconfigure it with the current token.
If the token in the backup may have been exposed or needs to be retired, rotate
it on the shim.

1. Generate a fresh token in a private terminal on the shim guest. Keep the
   resulting value private.

   ```sh
   cd /opt/verisure-shim/current
   .venv/bin/python -m shim token
   ```

2. Edit the private `/etc/verisure-shim/config.toml` file. Replace the top-level
   `token` in a single-site configuration or the affected site's `token` under
   `[sites.<alias>]` in a multi-site configuration.
3. Run `sudo systemctl restart verisure-shim` on the shim guest. The restarted
   shim accepts the replacement token and rejects the old one.
4. In Home Assistant, go to **Settings → Devices & services**, open the menu
   for the affected **Verisure Shim** entry, and select **Reconfigure**. Keep
   the same HTTPS origin and trust certificate, enter the replacement token,
   and confirm that status updates. Update the token in any read-only YAML or
   curl connection checks you still use.

Token rotation leaves the enrolled Verisure session on the shim.

## Multiple installations on one account

A single shim process can serve multiple installations on separate HTTPS ports.
Keep `host`, the TLS paths and the Verisure credentials at the top level, and
add one table per installation. The aliases and ports below are fictional examples:

```toml
[sites.example-a]
port = 9443
installation = "REPLACE_WITH_FIRST_INSTALLATION_ID"
token = "REPLACE_WITH_FIRST_GENERATED_TOKEN"
arm_mode = "away"
allow_arm = false

[sites.example-b]
port = 9444
installation = "REPLACE_WITH_SECOND_INSTALLATION_ID"
token = "REPLACE_WITH_SECOND_GENERATED_TOKEN"
arm_mode = "away"
allow_arm = false
```

Generate each token separately with `python -m shim token`. Place any plug
grants under `[sites.example-a.plugs.<alias>]` or the matching installation.
Grant a plug direction by explicitly setting that direction to `true`. For
stored-PIN arming, explicitly grant arming and set the site's numeric
`arm_pin`. Run `shim enroll` once for the shared Verisure account. Add an HA integration
entry per port with a distinct installation name, the corresponding token,
and the shared certificate. The listener port selects the installation. Set `telemetry = true` explicitly under each site that should send detector and camera metadata to HA.
Inventory CLI commands take the configured alias, for example `--site example-a`. If migrating
an existing per-device approval baseline, keep it under
`sites/<alias>/inventory-approved.json` for its original installation.
The account session stays in the root of the configured state directory.

## Opt in to arming with a PIN prompt

For a per-request PIN on an Away installation, set `allow_arm = true`,
`arm_mode = "away"`, and `arm_pin_from_request = true` for that installation.
Omit `arm_pin` for that site. The optional `deploy/verisure-shim-arm.js` card
sends the entered PIN through the HA integration's administrator-only arm
endpoint. It clears the input on submission and does not store a default PIN
or put it in an HA service call. Use a trusted HTTPS connection to Home
Assistant. The provider account must have arming permission for that site.
The integration does not expose a disarm action.

## Entity and failure behavior

The alarm status is a sensor. An arm button exists only for a locally granted fixed mode. Read-only plugs are binary sensors. A one-way plug gets a binary sensor and its permitted button. Two directions get a switch and retain a separate read-only status sensor. The Control status sensor reports read-only authorization or the current reason an authorized action is blocked. Use that sensor for conditional dashboard controls and keep the status entity visible. Entity IDs remain stable across refreshes and permission changes. A previously created actuator can remain in the entity registry as unavailable after its grant is removed. Granted controls accept HA service calls during temporary blocks so the integration can report the failure. A switch shows unknown when its observation is stale or missing. Home Assistant checks permissions and readiness before contacting the shim, and the shim enforces its own policy before any provider write.

If you change the fixed arming mode, reload this integration entry in
**Settings → Devices & services** to refresh the named arming button. The
previous button stays unavailable while its label differs from the policy.
Commands waiting for a refresh stop if their policy has changed. Check the
updated controls and automations before issuing a new command.

The shim polls Verisure once a minute per site, batching the alarm and configured plug inventory in one request. Site polls are spaced evenly across the minute. Home Assistant reads capabilities and the local snapshot together every 10 seconds when the shim advertises cached state. It retains a 30-second interval with older shims. The cache starts empty and reports each site's state after its first successful poll.

The alarm and plug feeds are evaluated independently. A temporarily failed feed can retain its previous observation with writes disabled, up to 90 seconds from the original observation. Timestamps track when Verisure was read and are preserved across local refreshes. Keep both systems' clocks synchronized. The shim checks safety and preconditions again immediately before sending a write. A confirmed write refreshes its target's cached observation. An unconfirmed write clears that observation until a new poll obtains the state. The live alarm state check and provider write are separate, with the documented race limitation.

A plug command can wait up to eight seconds for an in-progress cloud read. Only one write can reserve that slot across the account. The shim drops a command if it detects a client disconnect before submission. The plug check uses fresh inventory requests, with a targeted read as a fallback after a transient error. A write requires an exact device match and sends at most one provider mutation. Once submitted, read-back continues even if the client disconnects and verifies identity, safety and the requested state. See [the Python architecture](python-architecture.md) for the timing limits and full sequence.

Failed HA service actions raise a user-visible error and appear as failures in automation traces. A diagnostic sensor for the device records its last failed outcome separately from observed state. For opt-in alerts use the `verisure_shim_command_failed` event. For example, an automation can use this trigger:

```yaml
triggers:
  - trigger: event
    event_type: verisure_shim_command_failed
    event_data:
      category: unconfirmed
```

Event data includes the site and config-entry ID as well as `target`, `alias`, `direction`, `category`, `reason`, and UTC `timestamp`. Some events include `before_write: true` when the shim knows it stopped before sending a provider mutation. Categories distinguish local denial, provider denial, safety veto, busy, cooldown, unavailable and unconfirmed. A command cooldown applies only to its alarm or plug. Status refresh and other authorized controls continue during that cooldown. Keep repeat suppression in the notification automation if desired. Each action reports to its caller. An unconfirmed write may have happened. The shim persists a per-device uncertainty marker and uses a two-minute quiet period followed by live read-back before accepting another write. The verifying read must start after the quiet period. A failed journal cleanup leaves the write blocked. Provider throttling after submission also leaves the outcome unconfirmed. HA also requires a newer observation. A write is sent at most once. An already satisfied target returns success with `changed: false`.

## Read-only sensors and HA areas

The shim projects the current readings the account returns for climate sensors,
door/window contacts, lock and door status, panel broadband, and camera
configuration and last-capture metadata. Humidity is exposed only for channels
that Verisure marks enabled. A camera with no last capture reports an unknown
timestamp. The camera feed requests no images, URLs or stream, and the sensor
API has no control routes. A background worker refreshes telemetry at most every 45 seconds per installation and serves the cached result in status snapshots. Temperature and humidity become unavailable when the provider report is older than 90 minutes. Broadband shows the last provider test, and contacts retain an available state when the provider has reported no change. Sensor reads that
are unavailable do not invalidate alarm or plug observations.

In Home Assistant, open **Settings → Devices & services → Devices**, select a
shim device, click the pencil, and choose its **Area**. Assign the device once
to move all its measurements together. Use an Area card on custom dashboards
or add the individual sensor entities to a dashboard section.

Home Assistant controls access to the switch and button entities. A dashboard
layout only changes what it displays. Use the administrator-only PIN prompt
over HTTPS for per-request Away arming, and review which users and automations
can control entities before enabling any stored-PIN arm button.

Use a new alias for a replacement plug, even if it serves the same room.
Review affected Home Assistant automations before reassigning an alias or
moving a site to another listener. Resolve any unconfirmed commands before
moving or renaming a site's state directory.

## Review inventory on the shim VM

The running shim shares its existing session and single-flight guard with a local Unix socket under its private state directory. Review from the shim VM as the service user:

```sh
cd /opt/verisure-shim/current
sudo -u verisure-shim .venv/bin/python -m shim inventory-review
```

Compare configured and observed identities with the actual physical loads. A successful answer identifies new and missing provider IDs, changes in the hazard flag, identity type or location since acknowledgement, and the current observed inventory. A read failure gives an unavailable result without reporting removals. Unknown or hazardous flags block writes. A write requires an approved device type and location that match the live inventory. A change to either blocks writes until reviewed. A missing provider ID and a new ID must be reviewed independently. Metadata cannot prove physical identity if a provider reuses an identifier and returns the same metadata.

After reviewing, acknowledge the baseline with the exact revision printed by the review:

```sh
sudo -u verisure-shim .venv/bin/python -m shim inventory-approve --revision REVIEWED_REVISION
```

The shim re-reads inventory and refuses a changed revision or missing configured devices. Acknowledgement updates the local comparison baseline for already configured IDs. Aliases, directions, and approved physical mappings still require an explicit TOML edit and restart. Keep the raw report on the shim VM. If it reports busy, wait for the in-flight operation and request another read.

## HTTPS contract v1

Every request requires the shim bearer token and HTTPS. Write requests also require `If-Match: "<policy_revision>"` from trusted capability discovery. Pin a reviewed revision for static REST or shell call sites. Paths are exact, and requests take no query or body. Capability discovery is local and does not request Verisure data.

| Request | Successful response |
| --- | --- |
| `GET /v1/capabilities` | `version: 1`, optional `server_version` and `cached_state: true`, `alarm` with `state_type: arm_state` and fixed `arm_mode` or `null`, and `plugs` keyed by local alias with `state_type: boolean`, `on` and `off` permission flags. |
| `GET /v1/state` | `version: 1`, `alarm`, and `plugs` keyed by authorized aliases. Each observation has `availability` (`available`, `unknown`, `unavailable`), `state`, `observed_at` (UTC Unix seconds or `null`), and `write_ready` (a current observation under which a write may be considered). The snapshot can include a `retry_after` in seconds and a `sensors` map of typed read-only readings, each with a stable local device key, a display name, an observation time and an optional provider report time. When `cached_state` is true, the snapshot is served locally even during cloud backoff. |
| `GET /v1/alarm` | `state` with the confirmed recognized arm status from a live read. |
| `GET /v1/plugs/<alias>` | `on` with the confirmed boolean state from a live read. |
| `POST /v1/alarm/arm` or `POST /v1/plugs/<alias>/on` or `/off` | The corresponding `state` or `on` with `changed: true` or `false`. Routes are registered only for granted actions. |

Errors use `{"error":"<stable_reason>"}`. `unknown_route` and `unauthorized` indicate local rejection. `provider_rejected` reflects an explicit provider rejection. Safety checks return `plug_write_safety_unverified` or `plug_identity_unverified`. Cooldown and provider-backoff responses may carry `Retry-After`. A local `busy` response leaves the snapshot accessible. The `*_command_unconfirmed` and `command_unconfirmed` codes mean a mutation may have happened. A transport failure after a request could have been sent is treated the same way. HA normalizes and displays these codes without forwarding raw errors. The authority of a capability is limited to the running shim's current local policy. Backend availability and the provider's account permissions are evaluated independently.

## Version 0.2 activation

The provider session uses validated JSON bound to the exact enrolled credentials.
Re-enroll on upgrade from pickle, when the account changes, or after an untrusted
restore. Do not copy legacy cookie files into the new release. Apply matched HA
client and shim releases. Existing read-only clients can continue using v1.

Manage room dashboards in the Home Assistant configuration. Add the shim's
entities to the appropriate views in the dashboard you use.
