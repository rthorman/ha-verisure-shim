# Deploy the shim on a Fedora KVM host

Run the shim in a separate guest from Home Assistant and start with read-only
access. Arming and each smart-plug write direction require an explicit grant in
the shim. The authorization boundary assumes Fedora and its hypervisor are
trusted. A compromise of Fedora can expose both guests.

## Guest profile

Use the [Debian 13 amd64 genericcloud image](https://cloud.debian.org/images/cloud/trixie/latest/).
The provisioner creates a **one-vCPU, 384 MiB RAM guest with a 4 GiB sparse
disk**, UEFI firmware, one virtio interface and a serial console. The systemd
unit sets a 112 MiB memory pressure threshold (`MemoryHigh`) and a 128 MiB
hard limit (`MemoryMax`). Crossing `MemoryHigh` triggers memory reclaim and
can slow requests. If first boot or package upgrades run short of guest RAM,
raise it to 512 MiB and remeasure after the update.

The 384 MiB Debian guest booted under UEFI and KVM in WSL and passed a local
HTTPS smoke test with the supplied systemd unit. At the end of the test the
guest reported 181 MiB of available RAM, and the unit's peak memory was about
27 MiB. These measurements exclude package updates and live cloud commands.

## Prepare the service VLAN

Use an isolated service bridge such as `br-service` and reserve the shim guest's
address before issuing its TLS certificate. Give the shim guest one interface.
Restrict inbound HTTPS to your Home Assistant host and SSH to trusted management
clients. Apply equivalent policy to both IP families.

| Source | Destination | Allow |
| --- | --- | --- |
| Home Assistant | Reserved shim IP | TCP 8443, or the configured shim HTTPS port |
| Trusted management clients | Shim guest | SSH |
| Shim guest | Verisure, approved update services, DNS and time services | HTTPS, plus the required DNS and time traffic |

Keep SSH, Cockpit and libvirt management out of Home Assistant's reach. The shim
HTTPS endpoint can remain internal.
[UniFi firewall policies](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)

## Create the guest on Fedora

Use the host's system libvirt instance with `virt-install`, `qemu-img` and
x86-64 UEFI firmware available. Download the official Debian image and verify
it with [Debian's signed cloud-image checksums](https://ftp5.gwdg.de/pub/linux/debian/debian-cloud-image/cloud/HEADER.html).
For a temporary private bridge, start and verify the host firewall guard
before provisioning the guest, because the provisioning helper starts it.
Run this from a copy of the repo on Fedora. Supply a **new** disk path and your
administrator's **public** SSH key.

```sh
sudo ./deploy/create-vm.sh /path/to/debian-13-genericcloud-amd64.qcow2 \
  /var/lib/libvirt/images/verisure-shim.qcow2 br-service ~/.ssh/id_ed25519.pub
```

The helper defines the guest for autostart and uses cloud-init to install the
SSH key for the `debian` account. Password and root SSH logins are disabled.
Find its address in the service VLAN's DHCP leases. You can identify its MAC
address on the host with the following command.

```sh
sudo virsh --connect qemu:///system domiflist verisure-shim
```

## Install in the Debian guest

From the WSL checkout on the trusted management network, transfer the
committed source to the guest. The example uses a documentation IP. Verify
the guest's SSH host key through its console before accepting it.

```sh
shim_ip=192.0.2.10
git archive --prefix=verisure-ha-security-shim/ HEAD \
  | ssh "debian@$shim_ip" 'tar -xf -'
```

Connect as `debian` and run the installer **inside the guest**.

```sh
cd ~/verisure-ha-security-shim
sudo ./deploy/install-debian.sh
```

The installer creates the service account, private configuration and state
directories, virtual environment and systemd unit. Continue with
[Verisure enrollment and Home Assistant setup](home-assistant.md).

For a temporary private bridge, start the shim VM only after its verified host
firewall guard. Adapt the example staging VM unit to the local guard service,
then disable direct libvirt autostart for the shim. This leaves the HA VM's normal
boot configuration in place.

## Check service memory

During normal polling, check the service's current usage, peak, and effective
limits. If requests stall, compare the cgroup's `memory.events` counters across
two readings. A rising `high` counter indicates repeated pressure at the
threshold. Rising `oom` or `oom_kill` counters indicate an out-of-memory event.

```sh
systemctl show verisure-shim.service \
  -p MemoryCurrent -p MemoryPeak -p MemoryHigh -p MemoryMax -p DropInPaths
sudo cat /sys/fs/cgroup/system.slice/verisure-shim.service/memory.events
```

On an existing guest, verify the limits after activating the updated unit.
If the effective values differ from 112 MiB and 128 MiB, review the listed
drop-ins for locally configured limits.

## Check polling after rollout

The status worker schedules a read-only batch once per minute per installation.
A batch has a 15-second read timeout and shares a 25-second budget across known
Verisure origins, reserving part of the budget for the alternate origin. A
socket read already in progress can finish or reach its timeout after the
deadline. An isolated transient batch failure can get one short read retry
before the next scheduled batch. Each installation tracks its own transient failures.
Recovery reads use the time available before the next healthy site's slot.
The retry delay shortens as the oldest observation approaches expiry.
Repeated failures delay probes for the affected site by up to four minutes. Rate limits pause polling across the account. The pause starts at
one minute, backs off up to 15 minutes on repeated limits, and honors longer
provider `Retry-After` values. Write checks and optional telemetry use the same
account lock.

Poll warning logs identify the site, the affected feed or batch, the failure
category, the elapsed time and the age of the last available observation.
Each service hour, the journal counts scheduled and recovery polls, failed
polls, safe error codes, deferred polls by reason and HTTP attempts for each
site's polling. The account total includes commands, telemetry and session
maintenance. Each attempted origin counts, including failed attempts.
Debug logs include successful poll durations. Only the projected local
observations are retained in the status cache.

For the three-day diagnostics run, use `poll_id` within each service
invocation to follow `poll_due`, `account_lock`, `poll_start`, provider
events and `poll_result`, or to see why a poll was deferred. The hourly
account line breaks HTTP attempts down by operation. Use that line for
totals. `provider_read` describes the result after processing the reply
and overlaps with `provider_http`. Save each day's measurements before
the size-limited journal rotates.

Read the service's own journal namespace when investigating provider timeouts
or plug command failures.

```bash
sudo journalctl --namespace=verisure-shim -u verisure-shim.service --since=-30min
```

For a slow command compare `wait_ms` (request handling and account wait),
`preflight_ms` (including session refresh and journal flush), `mutation_ms`,
`confirm_ms` and `elapsed_ms`. The two provider write timings appear only
when the worker reached submission. Plug read warnings include the read
attempt, query type and duration. A `submission_deadline` or
`client_disconnect` during preflight ends the command before submission.
After an uncertain outcome wait for a fresh observation and reconciliation.
Never replay a write from a log entry.

Compare one full day on each version, outside the network rebuild and under
similar network conditions. Use one version at a time for the account. For
each site, compare the count, total duration and longest span of unavailable
observations in Home Assistant. Review poll warnings and observation ages to
associate gaps with individual feeds, slow requests, or provider backoff.
Record `MemoryCurrent`, `MemoryPeak` and changes in `memory.events` for the
same periods.

## Backup boundaries

Keep shim configuration and state backups on **local-only storage, even when
encrypted**. This includes `/etc/verisure-shim/`, `/var/lib/verisure-shim/`, and
any TLS private key stored at a custom path. The configuration contains the
Verisure credentials and shim tokens. The state directory contains
`session.json`. Exclude these files and any copies containing them, including
VM snapshots and disk images, from cloud and off-site backup or sync jobs.

Keep the Home Assistant backup separate. In a shim-only setup, the Home
Assistant configuration backup contains the scoped shim token. Only the shim
and its local backups hold the Verisure credentials and session data. Treat
the token as a credential and restrict access to the Home Assistant backup.
Older Home Assistant backups that still contain data from a direct Verisure
integration follow the shim's local-only rule, even when encrypted.

Before starting a restored shim, review the restored permission grants and
replace any previously revoked tokens in the restored configuration. To revoke
a token from a Home Assistant backup or reconnect a restored integration, follow
the [token replacement procedure](ha-integration.md#revoke-and-replace-a-shim-token-after-a-restore).
