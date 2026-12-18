# KVM on Ubuntu in WSL2

Use this setup to run local test guests on the Windows workstation. For the
always-on shim, see [G6 deployment](deploy-g6.md).

## Check nested virtualization

In PowerShell, confirm Ubuntu is running as WSL2.

```powershell
wsl --list --verbose
wsl --version
```

Inside Ubuntu, confirm that the KVM device exists.

```sh
ls -l /dev/kvm
```

On the workstation used for the smoke test, Ubuntu in WSL2 already exposed
`/dev/kvm` as `root:kvm`. Nested virtualization defaults to enabled on supported
setups. To enable it explicitly, add the setting under the existing `[wsl2]`
section of `%UserProfile%\.wslconfig` on Windows, or create that section if needed.

```ini
[wsl2]
nestedVirtualization=true
```

If you edit the setting, finish any running WSL work before running
`wsl --shutdown` from PowerShell. This stops all WSL distributions. Reopen
Ubuntu and check for the device again.
[Microsoft's WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)

## Install QEMU and test access

On x86-64 Ubuntu, install the QEMU tools and add your Linux user to the `kvm`
group. The OVMF package provides the firmware for x86-64 UEFI test guests.
[Canonical's QEMU guide](https://documentation.ubuntu.com/_/downloads/public-images/en/latest/pdf/#page=14)

```sh
sudo apt update
sudo apt install --no-install-recommends qemu-system-x86 qemu-utils ovmf
sudo usermod -aG kvm "$USER"
```

Close the Ubuntu session and reopen it to pick up the group membership. Run
this probe inside Ubuntu. QEMU starts with the guest CPU paused, reports its
acceleration status and exits.

```sh
id -nG
printf 'info kvm\nquit\n' | qemu-system-x86_64 \
  -machine q35,accel=kvm -cpu host -m 128 \
  -nodefaults -display none -monitor stdio -S
```

Expect `kvm support: enabled`. The explicit `accel=kvm` setting makes QEMU
fail if the accelerator is unavailable. If it reports a permission error,
check that `id -nG` includes `kvm` and your account has access to `/dev/kvm`.

For a real UEFI test guest, use a separate writable disk or overlay and a
per-guest copy of the OVMF variables file. Store the disks in Ubuntu's Linux
filesystem, for example below `/home/your-user/`, for better I/O performance
inside WSL.
[Microsoft's filesystem guidance](https://learn.microsoft.com/en-us/windows/dev-environment/wsl/filesystems)
