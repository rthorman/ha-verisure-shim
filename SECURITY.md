# Security reporting

Contact the repository owner privately about authorization, TLS, credential storage, or other security issues. Include the shim and integration versions, the expected behavior, and a description using synthetic IDs or mocked responses. Keep bearer tokens, Verisure credentials, PINs, session files, private keys, installation identifiers and raw provider payloads out of reports.

If a shim token is exposed, rotate it in the shim and restart the service. Update HA with the replacement token through Reconfigure. Review any allowed action that may have been requested while the old token was valid. A suspected Verisure credential or session compromise requires provider-side revocation as well.
