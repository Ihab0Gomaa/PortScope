# Safe live-scan scope

PortScope is designed to review Nmap XML imports and compare historical scan results. Direct Nmap execution is **disabled by default**.

## Default behavior

The example environment file keeps these settings:

```env
PORTSCOPE_LIVE_SCANNING=false
PORTSCOPE_AUTHORIZED_CIDRS=
```

With the default settings, the `/run_scan` endpoint refuses to start a worker. XML imports remain available.

## Optional local lab configuration

Only when you own or administer the lab and have permission to assess it, configure the exact private lab network in your local `.env`:

```env
PORTSCOPE_LIVE_SCANNING=true
PORTSCOPE_AUTHORIZED_CIDRS=192.168.56.0/24
```

Replace the example range with the actual RFC1918 lab range used in your own isolated environment. Do not use a network merely because it is reachable. Every configured range and every submitted target is checked by the application:

- IPv4 RFC1918 private ranges only; public, link-local, loopback, and other special ranges are rejected.
- Each configured range and requested target is limited to at most 256 addresses.
- The requested target must be fully contained in one configured authorized range.
- The user must confirm authorization in the interface before the request is accepted.
- Progress requests accept only generated PortScope log filenames.

Keep `.env` local and do not commit actual secrets or lab-specific authorization settings.
