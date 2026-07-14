# Notices and design provenance

Hapa Red Team is original Hapa software licensed under MIT.

The architecture was informed by a review of Strix at commit `bf29ac9fc6412231e287415f1125f190b2b44d0c`:

- Project: Strix — https://github.com/usestrix/strix
- License: Apache License 2.0
- Ideas studied: root/child agent coordination, resumable sessions, Markdown skill packs, scanner backend boundaries, scan modes/budgets, event projections, structured findings, and SARIF reporting.

No Strix source code is vendored in this repository. If a future adapter imports or modifies Strix code, preserve its Apache-2.0 license and notices, mark modifications, pin exact source and image digests, and inventory all bundled offensive-tool licenses.
