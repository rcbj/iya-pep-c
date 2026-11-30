# iya-pep-c

The iya-sts remote Policy Enforcement Point, embedded in a C or C++ application. `local` mode (the default) evaluates the bound application's cached XACML policies in process; `central` mode asks iya-sts for every decision. `PepConfig::FromJson` reads a camelCase `pep` section (`name` and `assertionKey` required; `mode` defaults to `local`). `Decide` returns a decision whose HTTP status is 200 only for a Permit and 403 for a Deny, an Unavailable, or any fault. The library is not yet published.

## Modes

| Mode | What it does |
|---|---|
| `local` (the default) | Pulls the bound application's XACML policy set and the realm's AuthZEN attribute catalogue, compiles them, and decides in process. Attributes the request does not carry are asked of the service's PIP. A `pep-policies-changed` Shared Signals event (`OnPolicyEvent`) or the poll brings a new set; a set that does not compile leaves the one held. Nothing is permitted before the first pull. |
| `central` | Sends every decision to the service's AuthZEN evaluation endpoint. Permits may be cached for `permitCacheMs`; the cache is dropped by the event and by any failed evaluation or heartbeat until one succeeds. |

In both modes the PEP registers itself, sends a heartbeat, and ships decision records. It authenticates as a service account with an RFC 7523 assertion signed by its own key (`assertionKey`) to the client `sts-remote-pep`, and its tokens are DPoP-bound. Every failure is HTTP 403: no policy, an unreachable or failing service, a bad answer, an engine fault, and an exception while deciding. A missing attribute is a Deny, and a Permit carrying an obligation the host did not declare in `supportedObligations` is a Deny.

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
| `signals` | `false` | The host forwards `pep-policies-changed` events from its Shared Signals stream. |
| `supportedObligations` | `[]` | The obligation types the host discharges. |
| `tlsCa` | the system's | PEM file of the trust anchors for the service's TLS certificate. |
| `timeoutMs` | `10000` | Each HTTP call's timeout (100 to 86400000). |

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
| `iya_pep_status_json(pep)` | The status as camelCase JSON: counters, what is held, and the times in milliseconds. Holds no secret. |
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
