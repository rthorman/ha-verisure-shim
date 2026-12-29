# Olimex ESP32-P4-DevKit

The Olimex firmware runs the Verisure shim over its built-in Ethernet port. It
offers the same Home Assistant HTTPS API as the Debian shim. This development
build is intended for bench validation. Use a test installation and begin with
read-only access.

## Select the image and flash over USB

Use ESP-IDF **v5.5.5**, the version pinned in the build workflow. Identify the
chip revision with esptool over the USB Serial/JTAG connector.

| P4 silicon | Build command |
| --- | --- |
| 0.x or 1.x | `firmware/olimex-esp32-p4/build.sh early` |
| 3.x | `firmware/olimex-esp32-p4/build.sh production` |

The `production` build key selects the production *silicon family*. Both images
are unsigned development builds. A hardened release requires separate
signing, recovery, and device-lockdown validation. Espressif specifically
requires revision 3.1 or later for Secure Boot on this silicon family.
[ROM-764 erratum](https://docs.espressif.com/projects/esp-chip-errata/en/latest/esp32p4/03-errata-description/esp32p4/secure-boot-buffer-address-error-in-rom.html)

For a build artifact, use its own `flash_args` and USB serial device. For the
example below, run from the unzipped image directory.

```sh
esptool.py --chip esp32p4 --port /dev/ttyACM0 write_flash @flash_args
```

The image has one factory application partition and an encrypted settings
partition. It exposes no Ethernet update, install, or configuration route.
The development board's factory ROM also supports UART0 download. Physical
USB-only enforcement requires a signed USB recovery path and a verified ROM
and JTAG lockdown profile. Keep development boards and artifacts on the bench.
[ESP32-P4 serial connection guide](https://docs.espressif.com/projects/esp-idf/en/stable/esp32p4/get-started/establish-serial-connection.html)

## Prepare credentials and enroll

1. Inspect the board's eFuse status over USB. Follow Espressif’s HMAC NVS
   example to provision a unique `HMAC_UP` key in `BLOCK_KEY0` for this unit.
   eFuse programming is irreversible. The firmware checks the key purpose
   and all key protections before initializing NVS. A storage error does
   not erase or reinitialize the data. [Espressif HMAC NVS example](https://github.com/espressif/esp-idf/tree/v5.5.5/examples/security/nvs_encryption_hmac)
2. Reserve an Ethernet address with DHCP. Give it a DNS name or use its reserved
   address. Create a server certificate for that name or address and configure
   its trust in Home Assistant. Generate a distinct scoped token per site with
   `python -m shim token`. [Home Assistant certificate setup](ha-integration.md)
3. Copy `config.example.json` to `config.local.json` on your workstation and
   set its mode and the private key’s mode to `0600`. Set the relative or
   absolute paths to the certificate and key. Keep these files and any copies
   local. Connect USB directly to the trusted provisioning workstation.
4. Use PySerial and the USB CLI from the artifact directory.

   ```sh
   python provision.py --port /dev/ttyACM0 configure config.local.json
   python provision.py --port /dev/ttyACM0 status
   python provision.py --port /dev/ttyACM0 enroll
   ```

   The board restarts after saving the configuration. Plug in Ethernet and
   wait for `status` to report `ready` before enrollment. Enter the Verisure
   one-time code when prompted. The board keeps credentials and trusted-device
   cookies in encrypted NVS. Replacing the configuration clears the enrolled
   session. Persisted uncertain writes survive a configuration replacement.
5. Connect Home Assistant to `https://<board-host-or-ip>:8443` or the port
   configured for that site. Start by checking `/v1/capabilities` and
   `/v1/state` through the integration. A missing or stale observation appears
   as unavailable.

Up to four sites can use the same Verisure account. Each site has its own
installation ID, HTTPS port, token, and up to 16 plug aliases. Set
`"telemetry": true` on a site to enable read-only sensor telemetry.

## Review and enable optional actions

Leave `allow_arm`, `allow_on`, and `allow_off` unset for read-only access.
Enable only the actions you want the site's token to allow. Set
`"arm_pin_from_request": true` with `"allow_arm": true` to get a PIN prompt
for each arming request. Pick `"arm_mode": "home"` or `"away"`.

Plug writes also require a reviewed safe device identity. Review the current
inventory over USB and approve the displayed revision from the same
operator session. A change to the inventory invalidates that revision.

```sh
python provision.py --port /dev/ttyACM0 inventory 8443
python provision.py --port /dev/ttyACM0 approve 8443 <reviewed-revision>
```

Validate write authorization, interrupted commands, and vendor readback
with a dedicated test installation before enabling writes in a live
installation. Alarm disarming and door-lock control have no route.

## Availability and command handling

The authenticated v1 capabilities include the running shim version. The
service staggers site snapshots across each minute. It budgets a short retry
for a temporary batch failure when the next site and session refresh permit
it. Repeated failures slow polling across the account. Optional sensor reads
run separately every 45 seconds. A missing sensor feed retains its identities
with empty values. The P4 accepts up to 64 rows per sensor feed.

The listener serves cached state during live requests. Temporary alarm or
plug read failures preserve the last verified observation for at most 90
seconds from its original timestamp and disable affected writes. A provider
cooldown suspends writes across all sites. A busy local worker returns
`busy` without imposing a provider cooldown.

One command across the account may wait up to eight seconds for a read.
The wait counts toward a 27-second plug or 15-second arming submission limit.
Transient plug preflight errors can trigger a device-filtered read and a
final full inventory read. Only reads may fail over between origins. A
plug must match its approved ID, type, location and explicit safe flag
again at confirmation. Arming requires transaction and final-state checks.

The firmware checks client connectivity before submitting, including after
the durable NVS write. A TCP disconnect visible at that point cancels the
command. It cannot detect every network interruption immediately. Each
connection carries one live command. The worker finishes reconciliation
after submission even if Home Assistant leaves. A lost or throttled response
can mean the action happened. Check the device before taking further action.
An uncertain command requires a two-minute quiet period and a new qualified
read before another write. Journal cleanup must succeed.

When upgrading ESP-IDF, recheck the HTTP server's private header layout in
`main/main.c`. The pinned 5.5.5 API exposes only the first matching header
through its public getter. The shim inspects the full parsed list to reject
duplicates, including ambiguous PIN and policy revision headers.

## Optional local display

Use `panelctl.py` from the artifact directory to check or change the panel
mode over USB. Use the same command on the separate Mail Lab board.

```sh
python panelctl.py --port /dev/ttyACM0
python panelctl.py --port /dev/ttyACM0 display-only
```

The saved mode takes effect at the next boot. Saving it does not restart
the board or change Verisure enrollment. Fresh boards default to
`headless`. An existing Verisure configuration with `"display": true`
starts in `two-buttons` until a USB preference is saved.

| Mode | Hardware and behavior |
| --- | --- |
| `headless` | Leave the display and buttons disconnected. The firmware leaves their pins alone. |
| `display-only` | Connect the display only. One always-on dashboard shows service, stats, and notices. |
| `one-button` | Connect the display and GPIO20 button. Tap to change pages. Hold for about a second to acknowledge a notice. |
| `two-buttons` | Connect the display and both buttons. Next changes pages. Acknowledge clears the local notice marker. |

With either button mode, the first press after the backlight times out
wakes the screen. Use the Waveshare **18366** 2.4-inch ILI9341 SPI module.
It comes with an eight-wire harness. Add GPIO headers or an equivalent
connection for a bare DevKit. Use normally open momentary switches.

| Signal | Olimex connection |
| --- | --- |
| VCC and GND | 3.3 V and GND |
| CLK | GPIO4 |
| DIN | GPIO53 |
| CS | GPIO5 |
| DC | GPIO22 |
| RST | GPIO23 |
| BL | GPIO32 |
| Next button | GPIO20 to GND |
| Acknowledge button | GPIO21 to GND |

Button actions affect the local panel only. The panel
shows service health, installation counts, and aggregate checks. It has no
alarm state or account details.
[Waveshare connector and specifications](https://www.waveshare.com/wiki/2.4inch_LCD_Module)
[Olimex board manual](https://github.com/OLIMEX/ESP32-P4-DevKit/blob/main/DOCUMENTS/ESP32-P4-DevKit-user-manual.pdf)

## Verification

The portable contract test exercises provider enrollment, allowed actions,
freshness, and durable-write reconciliation with a simulated Verisure provider.
Home Assistant's real API client consumes the resulting firmware payloads
through a localhost HTTPS fixture. This covers the application protocol and
leaves Ethernet, on-device HTTP transport, USB, display wiring and eFuse
checks for the physical bench run. On hardware, also check that a
parallel cache request succeeds during the longest cloud command, verify
disconnect handling during a write to NVS, and test recovery across a power
cycle using a dedicated test load.
