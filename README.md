# iya-pep-c

The iya-sts remote Policy Enforcement Point, embedded in a C or C++ application. `local` mode (the default) evaluates the bound application's cached XACML policies in process; `central` mode asks iya-sts for every decision. `PepConfig::FromJson` reads a camelCase `pep` section (`name` and `assertionKey` required; `mode` defaults to `local`). `Decide` returns a decision whose HTTP status is 200 only for a Permit and 403 for a Deny, an Unavailable, or any fault. The library is not yet published.
