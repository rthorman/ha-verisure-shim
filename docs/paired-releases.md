# Paired release preparation

The Debian shim and the Home Assistant client share a source repository and a release version. The HTTPS contract has a separate version.

For an authorized release, test the matching pair and check the previous supported pairing in the upgrade order. The first client release keeps the previous HA REST/shell pairing working against the upgraded shim. The new HA client refuses the old shim that lacks discovery. Keep the previous supported artifacts available for rollback. See the [installation and rollback instructions](ha-integration.md).

Align `shim.__version__`, the HA `manifest.json` version, the firmware `SHIM_VERSION` and the reviewed `vX.Y.Z` tag. The local `deploy/build-pair.sh vX.Y.Z <new-output-directory>` command exports that commit's shim bundle and HA integration, along with SHA-256 checksums. Document both versions, contract compatibility and test results in the release notes. Installing the HA integration does not install or update the guest. The standard `custom_components/verisure_shim` directory is the only Marketplace item. The current minimum tested HA Core version is 2026.11.0.

Keep credentials, generated dashboards, saved sessions and deployment-specific state
out of release archives. Review the [security reporting instructions](../SECURITY.md)
and [project license](../LICENSE) when preparing an artifact.

## Update the Marketplace listing

The [catalog submission](https://github.com/hacs/default/pull/16692) has merged.
Publish the matching full GitHub release from the validated commit and allow
time for catalog refresh. No new submission is needed for routine releases.
Check the PNGs in the packaged integration as well as the source. Home
Assistant requires [256 × 256 for `icon.png` and 512 × 512 for `icon@2x.png`](https://contributors.home-assistant.io/core/integrations/brands/).
The shim test job checks both file headers and all three version markers.
Keep P4 development images separate from the Marketplace integration.

## Initial publication checklist

1. Review the exact release commit, all refs and their reachable history, and the
   files that will appear in release archives. Check GitHub issues, pull requests,
   Actions logs and artifacts before changing visibility. Remove credentials,
   tokens, PINs, private keys, provider IDs, session files, backups, and household
   details from the publication set. Use synthetic values in examples and tests.
   Start the public repository from a reviewed file snapshot with a new root
   commit. Keep development and staging commit history private.
2. Keep the release notes aligned with the [compatibility notes](../README.md#compatibility-and-verification).
   Package the HA client and matching shim with installation instructions. Set
   a repository description and topics, keep issues enabled, and make the reviewed
   release repository public when ready.
3. Follow the [Marketplace repository requirements](https://contributors.home-assistant.io/marketplace/reference/repository-structure/).
   Run HACS validation with every check enabled and run hassfest. Publish a full
   GitHub release whose tag matches the integration version.
4. Install from the public custom-repository link on a clean HA test instance and
   verify that it can connect to the matching shim. The owner or a major contributor
   can then submit the repository to the [Marketplace catalog](https://contributors.home-assistant.io/marketplace/guides/catalog/).
