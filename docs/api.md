# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Verified Cloudflare Access assertion and configured subject role | Mobile administrative status page |
| `GET /v1/admin/status` | Same assertion and role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

The foundation exposes no application endpoint. The internal Durable Object access contract grants only an access token, its expiry and version after explicit credential authorization. Treat all future access-token responses as sensitive.
