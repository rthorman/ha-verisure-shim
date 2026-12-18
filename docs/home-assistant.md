# Enroll Verisure and configure Home Assistant

Start with read-only access. Leave `allow_arm = false` and keep both plug write
directions disabled. Use the [Home Assistant integration](ha-integration.md)
for status and any controls you opt in to later. The read-only YAML examples
support connection checks during migration and rollback.

Run the guest commands in this guide inside the Debian shim VM. Apply the HA
configuration on Home Assistant. The [G6 deployment guide](deploy-g6.md) installs the
service and creates `/etc/verisure-shim/config.toml`.

## Configure and enroll on the shim guest

Use a dedicated restricted Verisure account. Confirm its actual permissions
for this installation, including disarm and security-related plugs, before
relying on it. Generate a random token for Home Assistant and edit the private
configuration.

```sh
cd /opt/verisure-shim/current
.venv/bin/python -m shim token
sudoedit /etc/verisure-shim/config.toml
```

| Setting | Value |
| --- | --- |
| `host` and `port` | The guest's reserved service IP and HTTPS port, normally 8443 |
| `username` and `password` | The dedicated Verisure account |
| `arm_pin` | The Verisure alarm PIN as a quoted string, required for stored-PIN arming |
| `token` | The generated HA token |
| `allow_arm` | Leave `false` for read-only access |
| `arm_mode` | One fixed mode, either `away` or `home` |
| `certificate` and `private_key` | Absolute paths to the shim's TLS certificate and key |

Leave the sample `installation` ID and an empty `[plugs]` section for initial
enrollment. Run this as the service user and enter the Verisure one-time code
if prompted. The command prints the available installation IDs.

```sh
cd /opt/verisure-shim/current
sudo -u verisure-shim .venv/bin/python -m shim enroll
```

Set `installation` to the intended ID in the TOML file. Then list that
installation's plugs from the guest.

```sh
sudo -u verisure-shim .venv/bin/python -m shim inventory
```

Match each eligible device identifier to a real load and add it under a
lowercase alias. Keep both write directions disabled in the initial setup.

```toml
[plugs.example-plug]
device_id = "REPLACE_WITH_VERISURE_DEVICE_ID"
allow_on = false
allow_off = false
```

Entries in the old `alias = "device-id"` format also give read-only access.
Keep the shim's config and state backups local-only even when encrypted. The
separate Home Assistant backup contains the scoped shim token, a credential
that grants the configured access. See the
[backup boundaries](deploy-g6.md#backup-boundaries).

## Choose a TLS setup

Use **one** of the following options. Start the shim after its certificate and
key are in place.

### Already trusted certificate with rest_command

Install the server certificate and any intermediate certificates in the file
specified by `certificate`. Use the same hostname in HA that appears in the
certificate. With internal DNS, a certificate obtained through a public CA's
DNS challenge can be used without opening a WAN port. Make the private key
readable by the service account, for example as `root:verisure-shim` with mode
`0640`.

Merge the [REST commands](../deploy/home-assistant.example.yaml) into HA's
`configuration.yaml` and substitute the hostname in the URLs. In HA's
`secrets.yaml`, set `verisure_shim_authorization` to the full header value
`Bearer <generated-token>`. The example uses `verify_ssl: true`.

### Local certificate with shell_command

Generate a self-signed certificate for the guest's reserved service IP. This
procedure uses OpenSSL 3. Replace the documentation IP with the real address
and keep it consistent in the certificate, shim config and HA URLs.

```sh
(
  set -eu
  shim_ip=192.0.2.10
  tls=$(mktemp -d)
  trap 'rm -f -- "$tls/tls.key" "$tls/tls.crt"; rmdir -- "$tls"' EXIT
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -noenc -sha256 -days 365 -subj "/CN=$shim_ip" \
    -addext "subjectAltName=IP:$shim_ip" \
    -addext 'basicConstraints=critical,CA:FALSE' \
    -addext 'keyUsage=critical,digitalSignature' \
    -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$tls/tls.key" -out "$tls/tls.crt"
  sudo install -o root -g verisure-shim -m 0640 "$tls/tls.key" /etc/verisure-shim/tls.key
  sudo install -o root -g root -m 0644 "$tls/tls.crt" /etc/verisure-shim/tls.crt
)
```

Transfer the public `/etc/verisure-shim/tls.crt` through your trusted
management connection and save it on Home Assistant as `/config/verisure-shim.crt`.
Leave `tls.key` on the Debian guest.

Copy [the curl settings](../deploy/verisure-shim.curl.example) to
`/config/verisure-shim.curl` on Home Assistant and replace the token placeholder.
Protect this file like `secrets.yaml`. Merge
[the shell commands](../deploy/home-assistant-private-tls.example.yaml) into
`configuration.yaml` and set the service IP in each URL. Each command runs
curl with the supplied certificate as its trust file and still verifies the
IP in the certificate. This requires neither public DNS nor a system-wide
trust change.
[Home Assistant Shell Command](https://www.home-assistant.io/integrations/shell_command/) ·
[curl certificate verification](https://curl.se/docs/sslcerts.html)

When renewing the local certificate, replace the guest's certificate and key,
copy the new public certificate to Home Assistant, and restart the shim. In scripts
and automations, check the shell command's `returncode` before acting on the
response. A curl code of `60` indicates a certificate verification error. Check
the certificate file, its dates and the address in the URL.

## Start the shim and cut over Home Assistant

On the Debian guest, enable and start the service.

```sh
sudo systemctl enable --now verisure-shim
sudo systemctl status verisure-shim
```

For a read-only connection check, apply Home Assistant's YAML changes and run
`rest_command.verisure_alarm_status` or `shell_command.verisure_alarm_status`,
depending on the TLS setup. The action should return the alarm state.

When migrating from Home Assistant's direct Verisure integration, remove it
and its stored Verisure credentials. Confirm revocation of any credentials or
trusted sessions it previously held with the provider. Keep older HA backups
that contain those secrets local-only, even when encrypted.

## Opt in to writes

After verifying read-only status, use the [custom integration](ha-integration.md)
for any writes you choose to enable. To grant arming, set `allow_arm = true`
for the installation and pick one fixed mode. Set a quoted numeric `arm_pin`
for stored-PIN arming, or [opt in to the Away PIN prompt](ha-integration.md#opt-in-to-arming-with-a-pin-prompt).

For smart plugs, verify the physical load before granting each direction with
`allow_on = true` or `allow_off = true`. Keep controls for security equipment
and its power path disabled. A write requires Verisure's current hazardous flag
to be explicitly false. Restart the shim after editing its policy. Test only
the actions you granted, with someone on site. Keep the independent keypad or
provider app available for manual recovery.

## Maintenance

To enroll again, stop the shim, run `enroll` as the service user and restart
it. For updates, stop the shim before rerunning the guest installer and start
it again afterward. The installer preserves an existing TOML config, verifies
package hashes and uses the separately pinned build backend for the vsure
source release. Inspect approved write outcomes with
`sudo journalctl --namespace=verisure-shim -u verisure-shim`. The guest journal
uses a separate, persistent namespace with a small storage budget. Re-enroll if
the provenance of a restored session file is uncertain.
