# Verisure Shim

I created Verisure Shim because I was concerned that Verisure's account roles
were too broad for the access I wanted to give Home Assistant. I wanted to
grant individual actions without handing over the broader account permissions.
The shim lets the operator set permissions per installation, device, and action.

Give Home Assistant a token for **optional fixed-mode arming** and **explicitly selected
smart plugs and directions**. The Verisure account credentials and trusted
session stay on the separate shim host. Optional prompt-based arming sends a
PIN for one request over HTTPS without saving it in Home Assistant. The shim
offers no endpoint for disarming, controlling locks, or arbitrary cloud requests.

## Compatibility and verification

Live testing covers one Swedish Verisure account and setup. In that setup, Home
Assistant read status, switched explicitly authorized plugs, and confirmed one
Away arm via the PIN prompt with an account that had the provider's arming
permission. Other countries, account roles, device combinations, and arming
modes have not been verified against live Verisure systems.

The custom integration requires a separately installed Verisure Shim service.
CI runs the integration tests on Home Assistant Core 2026.11.0 and 2026.12.2.

## How-to guides

1. [Run KVM under WSL2 for local testing](docs/wsl-kvm.md).
2. [Create the small Debian guest and install the shim](docs/deploy-g6.md).
3. [Enroll Verisure, configure TLS and connect Home Assistant](docs/home-assistant.md).
   Use the [local certificate procedure](docs/home-assistant.md#local-certificate-with-shell_command)
   when HA has no trusted certificate for the shim.
4. [Install the capability-driven Home Assistant integration](docs/ha-integration.md).

The guest profile starts at **one vCPU, 384 MiB of RAM and a 4 GiB sparse disk**.
The shim uses one Python process with one cloud operation at a time. Home
Assistant coordinates status reads, and writes require provider confirmation.
The WSL KVM smoke test and its measured
footprint are recorded in the [guest deployment guide](docs/deploy-g6.md#guest-profile).

## Interface

| Method | Path | Action |
| --- | --- | --- |
| GET | `/v1/capabilities` | Read the configured permissions without calling Verisure |
| GET | `/v1/state` | Read timestamped alarm and allowlisted plug observations |
| GET | `/v1/alarm` | Read the arm state |
| POST | `/v1/alarm/arm` | Arm in the guest's configured mode when granted |
| GET | `/v1/plugs/<alias>` | Read one approved plug |
| POST | `/v1/plugs/<alias>/on` | Turn one approved plug on when explicitly granted |
| POST | `/v1/plugs/<alias>/off` | Turn one approved plug off when explicitly granted |

Requests take no body or query parameters. The shim checks that the alarm is
disarmed before changing its state and waits for Verisure to confirm the command.
If it is already in the configured mode, the shim returns that state without
sending a write. The shim reads back arm and plug changes. Plug writes require a
current explicit safe flag from Verisure and a 15-second cooldown applies per
device after each write attempt. Authenticated write requests log the configured
route and outcome to the guest journal without credentials. Each request sends
at most one cloud write. HA should read the current state after an unconfirmed
result before requesting another change.

The Verisure state check and arming call are separate requests. An action from a
different Verisure client can occur between them. The HA token can still request
an allowed action at an unwanted time. The Verisure credentials remain accessible
to a compromise of the shim guest or its hypervisor.

## Development

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r deploy/build-requirements.txt
.venv/bin/python -m pip install --require-hashes --no-build-isolation -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
for script in deploy/*.sh; do bash -n "$script"; done
```

The tests use simulated cloud responses. Run the HA contract and entity tests
with `python -m unittest discover -s tests/ha -v` in a Python 3.14 environment
containing Home Assistant Core 2026.11.0 and the same locked shim dependencies.
See [paired release preparation](docs/paired-releases.md) for staging artifacts.

The KVM smoke test used a local HTTPS connection. Live Verisure enrollment
and a physical host deployment were outside that test.

## License and attribution

Copyright © 2026 Rickard Thorman. Developed by Rickard Thorman with assistance
from OpenAI Codex. Project code is licensed under
[GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only).

The shim uses [vsure](https://pypi.org/project/vsure/) by Per Sandstrom, an
independent MIT-licensed library for communicating with Verisure. This project
is an independent integration.
