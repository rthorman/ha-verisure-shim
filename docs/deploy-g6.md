# Deploy the shim on a Fedora KVM host

Run the shim in a separate guest from Home Assistant. The authorization boundary
assumes Fedora and its hypervisor are trusted. A compromise of Fedora can
expose both guests.

## Guest profile

Use the [Debian 13 amd64 genericcloud image](https://cloud.debian.org/images/cloud/trixie/latest/).
The provisioner creates a **one-vCPU, 384 MiB RAM guest with a 4 GiB sparse
disk**, UEFI firmware, one virtio interface and a serial console. The systemd
unit caps service memory at 128 MiB. If first boot or package upgrades run
short of guest RAM, raise it to 512 MiB and remeasure after the update.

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
