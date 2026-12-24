# iya-pep-c

The iya-sts remote Policy Enforcement Point, embedded in a C or C++ application. `local` mode (the default) evaluates the bound application's cached XACML policies in process; `central` mode asks iya-sts for every decision. `PepConfig::FromJson` reads a camelCase `pep` section (`name` and `assertionKey` required; `mode` defaults to `local`). `Decide` returns a decision whose HTTP status is 200 only for a Permit and 403 for a Deny, an Unavailable, or any fault. The library is not yet published.

## Modes

| Mode | What it does |
|---|---|
| `local` (the default) | Pulls the bound application's XACML policy set and the realm's AuthZEN attribute catalogue, compiles them, and decides in process. Attributes the request does not carry are asked of the service's PIP. A `pep-policies-changed` Shared Signals event (`OnPolicyEvent`) or the poll brings a new set; a set that does not compile leaves the one held. Nothing is permitted before the first pull. |
| `central` | Sends every decision to the service's AuthZEN evaluation endpoint. Permits may be cached for `permitCacheMs`; the cache is dropped by the event and by any failed evaluation or heartbeat until one succeeds. |

In both modes the PEP registers itself, sends a heartbeat, and ships decision records. It authenticates as a service account with an RFC 7523 assertion signed by its own key (`assertionKey`) to the client `sts-remote-pep`, and its tokens are DPoP-bound. Every failure is HTTP 403: no policy, an unreachable or failing service, a bad answer, an engine fault, and an exception while deciding. A missing attribute is a Deny, and a Permit carrying an obligation the host did not declare in `supportedObligations` is a Deny.

## Policy revisions (`local` mode)

iya-sts numbers every change to its policies. `GET /xacml/pep/policies` carries the repository's `revision` at the top, a `revision` on each policy row, and a `Policy-Revision` header on the 200 and on the 304. Two pulls, a poll and the refresh a `pep-policies-changed` event asks for, can be answered by two nodes of the service a moment apart, and the revision is how the PEP tells the newer answer from the older one:

- The PEP holds the revision of the set it last installed. A set whose `revision` is strictly lower is discarded and the held set kept; it is not an error and is counted in the status's `pulls_stale` (`pullsStale`), which counts nothing else. A set at the held revision is installed and its sync token adopted: the service changes the token without a new revision for a change that alters no decision (a description, a policy marked orphaned), and refusing it would leave the PEP on a stale token, never current and pulling the set again every poll.
- Each document keeps its highest revision: a row older than the copy held of the same policy (by its name, or its `PolicyId` when it has none) is replaced by that copy, so no document goes back even inside a newer set.
- A 304's `Policy-Revision` raises the held revision when it is higher. A lower one lowers it only after three agreeing answers (next point).
- **When the service's revision goes down, the PEP follows it after three agreeing answers.** A restore of the service's database from a backup rolls the revision back with the policies, and a memory store that restarts numbers from 1 again. A single stale answer from a node a moment behind is refused, but `kRegressionAgreements` (3) answers in a row that say the same lower revision under the same token are the service, not a race. An answer says so when its set is older than the one held, when one of its documents is older than the copy held (which was kept in its place), or when it is a 304 that names a lower `Policy-Revision` or confirms such a set. The third makes the PEP pull again with no token (a full pull) and install the service's set as it is sent, its revision and document revisions replacing those held: the service's set wins whole. A normal install, or an answer that names another revision or token, starts the count again. Pulls run one at a time, so each of the three was asked after the one before was answered; with the default poll interval the PEP has recovered within three polls (sooner on a `pep-policies-changed` event, or by calling `PullNow`). The start of a refusal for a revision and token, and the adoption, are each written once to stderr as `iya-pep warn:` lines (the package has no logger).
- **A full pull is authoritative.** A pull sent with no sync token (the first pull, and the one the three agreeing answers make) is installed whatever its revision. There is no public call that drops the token and forces one.
- Two answers at the same revision under different tokens: pulls run one at a time, so the answer installed last was also asked last, and its token is kept.
- Every heartbeat reports the revision held as `policyRevision`. The service counts a PEP that reports one current only while it holds the repository's revision as well as its sync token.
- A `503 temporarily_unavailable` (the service is still numbering a change) keeps the held set, is not a pull failure, and is counted in `pulls_deferred` (`pullsDeferred`). The PEP pulls again after `Retry-After`, or at its next poll if that is sooner, and never sooner than a second.
- A revision that is not an integer from 0 to 2^53 - 1 (negative, fractional, too large, or a string) fails the pull and the held set stays.
- The revision is compared, the agreeing answers counted and the set installed in one step, under the lock the set is published under, so pulls finishing in either order leave the newest set held.
- A service that sends no revision is followed by its sync token alone, exactly as before: nothing is discarded, the heartbeat carries no `policyRevision`, and the status has none. A set without a revision installed after one that had it clears the held revision, and the next heartbeat sends `"policyRevision": null` to clear it at the service.

`Status::policy_revision` (`policyRevision` in `iya_pep_status_json`, left out until one is held) is the revision held.

`central` mode pulls no policies, so revisions change nothing there: every decision is the service's, and a `pep-policies-changed` event still drops the Permit cache and bumps its generation, so no Permit evaluated before the event is cached after it.

## Configuration

`PepConfig::FromJson` (and `iya_pep_create`) reads the `pep` section. A member that is not listed here is refused.

| Member | Default | Meaning |
|---|---|---|
| `name` | required | The PEP's name at the service: 1 to 128 characters of `[A-Za-z0-9._-]`. It is the service account the assertion is issued by. |
| `assertionKey` | required | Path of the PEP's private key (EC P-256, or RSA of 2048 bits or more), PEM, unencrypted. A host refuses a key that is one of its own keys (compare the thumbprints). |
| `mode` | `local` | `local` or `central`. |
| `clientId` | `sts-remote-pep` | The client the assertion is presented to. |
| `pdpUrl` | the host's | The service's base URL with the realm (`https://sts.example.com/realm/r1`), http(s) and without a query. |
| `application` | the host's | The application the PEP is bound to. |
| `pollIntervalMs` | `15000` | How often a PEP without a signal stream pulls (1000 to 86400000). |
| `fallbackPollMs` | `300000` | How often a PEP with a signal stream pulls anyway (1000 to 86400000). |
| `heartbeatIntervalMs` | `30000` | The heartbeat's period (1000 to 86400000). |
| `decisionRecords` | `true` | Ship a record of each decision to the service. |
| `permitCacheMs` | `0` | `central` only: how long a Permit is reused, at most 60000. `0` is no cache. |
| `permitCacheMaxEntries` | `10000` | `central` only: the most Permits the cache holds (1 to 1000000). It is a least-recently-used cache: a hit makes an entry the most recent, and a Permit over the cap evicts the least recent. Expired Permits are dropped when read, on each insert and on the worker's tick. |
| `signals` | `false` | The host forwards `pep-policies-changed` events from its Shared Signals stream. |
| `supportedObligations` | `[]` | The obligation types the host discharges. |
| `tlsCa` | the system's | PEM file of the trust anchors for the service's TLS certificate. |
| `timeoutMs` | `10000` | Each HTTP call's timeout (100 to 86400000). |

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Thread safety

One `Pep` (or one `iya_pep *`) is meant to be shared by every request thread of the application: `Decide`, `iya_pep_decide`, `iya_pep_decide_json`, `GetStatus`, `iya_pep_status_json`, `OnPolicyEvent`, `SetEventStream`, `PullNow`, `ReloadKey` and the thumbprints may be called from any number of threads at once.

- A decision never waits for a pull or for another decision. In `local` mode the held policy set is published whole and replaced, never changed in place; a decision evaluates the set it started with. Pulls run one at a time, and the revision of a pulled set is compared with the one held and the set installed in one step under the lock it is published under, so an older set is never installed over a newer one, whichever pull finishes last.
- In `central` mode the Permit cache is keyed by the whole evaluation request, the subject's id and claims included, so one subject's Permit is never another's. A Permit evaluated before a `pep-policies-changed` event, or before a failed evaluation or heartbeat drops the cache, is not cached after it.
- `Start` and `Stop` may be called from any thread. `Start` registers and pulls without blocking `GetStatus` or `Stop`; a `Stop` during a `Start` waits for it and leaves nothing running; after `Stop` returns the PEP's thread has ended.
- `Create` is the one call that must finish before the object is shared, and `iya_pep_destroy` (or the `Pep`'s destructor) must not race with any other call on the same object.
- The library never reads or changes the process's locale (`setlocale`) or any other process-wide state.
- Every string the C API returns is the caller's, freed with `iya_pep_string_free`; none points into the `iya_pep` handle.

The concurrency tests (`tests/concurrency_tests.cpp`, named `concurrency_*`) and a ThreadSanitizer build of the whole suite (`tests/tsan.sh`) run in `docker build --target test .` and in CI.

## The C API

`include/iya_pep.h` calls the C++ classes; nothing behind it is implemented twice. No exception crosses into C, and every decision call answers 403 on any failure.

| Function | What it does |
|---|---|
| `iya_pep_create(config_json, default_pdp_url, default_application, &pep, error, len)` | Reads the `pep` section. 0, or -1 with the reason in `error`. |
| `iya_pep_start`, `iya_pep_stop`, `iya_pep_destroy` | Registration, the heartbeat and the pulls run on the PEP's own thread between start and stop. |
| `iya_pep_decide(pep, subject_id, action, resource_type, resource_id)` | The HTTP status only: 200 for a Permit, 403 for anything else. |
| `iya_pep_decide_json(pep, subject_json, access_json, &status, &decision_json)` | The full request: the subject's claims, the action's and the resource's properties, and the context. `decision_json` is `{"kind","why","httpStatus","obligations","advice"}`, each obligation `{"id","type","properties"}`. -1 (and 403) when the arguments cannot be read. |
| `iya_pep_key_thumbprint(pep)` | The RFC 7638 thumbprint of the PEP's key. |
| `iya_pep_pem_thumbprint(pem)`, `iya_pep_jwk_thumbprint(jwk_json)` | The thumbprint of another key, to refuse a PEP key that is one of the host's. NULL when it is not a key. |
| `iya_pep_reload_key(pep, &changed, error, len)` | Reads `assertionKey` again; a different key drops the tokens. A bad file is -1 and the key held stays. |
| `iya_pep_on_policy_event(pep, event_json)` | A `pep-policies-changed` event: 1 when acted on, 0 when it names another PEP. |
| `iya_pep_set_event_stream(pep, state)` | `IYA_PEP_EVENT_STREAM_NONE`, `_REQUESTED`, `_EXCLUDED` or `_DOWN`, as the heartbeat reports it. |
| `iya_pep_pull_now(pep, error, len)` | Pulls now. -1 with the reason; what is held stays. |
| `iya_pep_status_json(pep)` | The status as camelCase JSON: counters, what is held (`syncToken`, `policyRevision`, `policyCount`), and the times in milliseconds. Holds no secret. |
| `iya_pep_string_free(s)` | Frees every string the functions above return. |

```c
iya_pep *pep = NULL;
char error[512];
if (iya_pep_create(section_json, "https://sts.example.com/realm/r1", "orders", &pep, error, sizeof error) != 0) {
  /* refuse to start */
}
iya_pep_start(pep, error, sizeof error);
int status = 403;
char *decision = NULL;
iya_pep_decide_json(pep, "{\"id\":\"alice\",\"properties\":{\"acr\":\"phr\"}}",
                    "{\"action\":{\"name\":\"read\"},\"resource\":{\"type\":\"order\",\"id\":\"42\"}}",
                    &status, &decision);
/* answer with status; discharge decision's obligations before giving access */
iya_pep_string_free(decision);
iya_pep_stop(pep);
iya_pep_destroy(pep);
```
