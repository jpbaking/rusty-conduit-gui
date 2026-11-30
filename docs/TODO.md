# TODO

- **Code signing.** Releases are ad-hoc signed on macOS and unsigned on Windows unless the
  signing secrets in [RELEASING.md](RELEASING.md#4-signing-and-notarization) are set, so
  Gatekeeper and SmartScreen warn users. Decide whether to get an Apple Developer ID and a
  Windows Authenticode certificate. What ad-hoc signing costs on macOS today:
  - A copy of the app downloaded through a browser is blocked by Gatekeeper (`spctl` rejects
    it) until the user opens it with right-click → Open, or clears its quarantine attribute.
  - Every upgrade asks again for Keychain access to the vault key, because each ad-hoc build
    has a different code signature and the Keychain only trusts the build that saved the key.
- **Advanced routing & HTTP/SOCKS split UX.** The Advanced routing drawer (multi-condition
  rules, failover chains, bypass/inbound) and HTTP/SOCKS split override tables in Proxy
  Routing are hidden from the UI for now (`SHOW_ADVANCED_ROUTING` in
  `ProxyRoutingTab.svelte`) because their UX is incomplete. Rework their UX and re-enable
  (or remove) them in a future pass.
- **Inline access-log actions.** Inline action buttons on Proxy access log rows in
  `LogDrawer.svelte` are hidden for now (`SHOW_INLINE_LOG_ACTIONS`) to keep log rows clean
  until their UX is revisited:
  - **Test route** — jump to the Route Tester prefilled with the row's target and inbound
    protocol.
  - **Create rule for this host…** — create a routing rule prefilled with the row's host.
- **Docker Compose project exporter.** Export a Proxy with the Tunnels it routes through as a
  zip holding a runnable Compose project (`rusty-conduit-switch` plus one `rusty-conduit-ssh`
  service per Tunnel) and a generated `README.md`, with secrets as placeholders by default.
  Packaging the real secrets needs an owner-approved exception to the "never in exports" rule
  in the Project Contract. Design, mapping, limits, and phases are in
  [FUTURE-EXPORTER.md](FUTURE-EXPORTER.md).
