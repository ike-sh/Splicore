# tsudoku source provenance

Copyright (C) 2026 saba. [GPL-3.0-or-later](../../licenses/third-party/github.com/SUDOKU-ASCII/tsudoku/v2.0.0/LICENSE).

The Sudoku codecs, authentication and session state, tsumux, HTTPHT and their
tests are adapted from [tsudoku v2.0.0](https://github.com/SUDOKU-ASCII/tsudoku/tree/853aaf6ea9e3bf03cf75402841efc94bb65f7e95).
The wire version is 1. Keep the protocol separate from VLESS FinalMask.

Splicore changes include local package paths, bounded HTTPHT admission and
shutdown, redirect policy and the existing quic-go transport. The native UDP
framing and TLS bindings are adapted from upstream proxy/udp.go and proxy/quic.go.
Splicore owns protected dialing, admission, DNS, routing, credentials, relay,
and the lifetime of all listeners and sessions. No upstream executable or
management service is used by the production runtime.
