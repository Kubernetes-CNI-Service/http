# Switch Hardware Firmware Packages (`firmware/`)

Place approved switch BIOS (`.cab`), CPLD (`.vme`), and transceiver firmware packages referenced by `01-global.yaml` in this directory (or link them into `DAY0-Prepare/<project>/firmware/`).

All binary firmware files under `firmware/*` are ignored by Git. Authoritative firmware upgrade rules are documented in [`../user-manual.html`](../user-manual.html).
