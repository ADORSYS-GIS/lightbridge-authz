# Changelog

## [11.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v10.0.0...v11.0.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **budget:** POST /budget/v1/fund and the credit-pool/settlement config keys (server.budget.settlement_seconds, server.budget_internal.funding) are removed. Leftover keys only log an unknown-key warning.
* **usage:** usage_events.total_cost is micro-USD from every writer ([#745](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/745)) (#746)
* **deps:** responses the rate-limit and idempotency middleware emit themselves (the 429, an identity refusal, a store-failure refusal, an idempotency conflict) now carry the codec-negotiated error envelope instead of a bare text/plain body, and a store outage refuses with 503 rather than 500. `CratestackError` gained an additive `TooManyRequests` variant. Clients that parsed those bodies as text must decode the envelope; the console's authz-rpc runtime moves with this in converse-frontends.

### Features

* **693:** generic replay job promotion rehearsal for the raw otlp archive ([946db9f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/946db9f8d88f9cc58845758fcb0f97518367b6d9))
* **authz:** build-info surface on every service, RPC, CLI and startup log ([#663](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/663)) ([509005e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/509005ede47ed13cd2fbb3be0f7bb5bfbf029039)), closes [#573](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/573)
* **budget:** add `budget schedule create|list` so a Job can author a reset schedule ([#703](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/703)) ([cfe24bd](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/cfe24bdba7edaea9cd28467c370d0be4a4b4eb49))
* **budget:** ADR-0034 + the mTLS-only GET /budget/v1/remaining read ([#676](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/676)) ([adaab0a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/adaab0a2cc5b783a1a37770516ff24e19fee955e))
* **budget:** book a starting grant when an account is created ([#701](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/701)) ([851e8c1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/851e8c14a0c7cff1f894f38b78f39780cddfc133))
* **budget:** credit pools, lots, settlement and the funding port (ADR-0035) ([#774](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/774)) ([8d74bd3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8d74bd3f60567dfd94a13eab8aa679f4c3b508d2))
* **budget:** fold the gateway's budget read into the existing introspection ([#685](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/685)) ([2982884](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2982884f5de7297bfe8cec91ee81132e642dc2e1))
* **budget:** give GET /budget/v1/remaining a span, so its p99 exists ([#680](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/680)) ([b999bdc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b999bdc919178be45eace3ca3e623a47705055c6))
* **budget:** let an operator force a reset schedule's next execution onto a date ([#669](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/669)) ([0d993c5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0d993c5da4ea10eb72e5e8e801f3a66131e53b7c))
* **chart:** expose ingest_auth so the authenticated ingest surface is deployable ([2b38542](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2b385423a66d138e8e8c722edd5bb70ccd96a0ed))
* **cli:** add `lightbridge-authz budget grant` for unattended grants ([#695](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/695)) ([b0b7904](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b0b790487026ee9b14cfebed508266be5b1611e8))
* **config:** warn on unknown and deprecated configuration keys ([b725452](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b725452974f92ba39654ee4eef8b66890a3f2702))
* **config:** warn on unknown and deprecated configuration keys ([89806e8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/89806e86f8f80768dfb9cde9c40f86faa7e3630b)), closes [#529](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/529)
* **deps:** upgrade cratestack 0.10.0 -&gt; 0.11.0, keeping rate limiting fail-closed ([#675](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/675)) ([faa21ac](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/faa21accff37d0391d3c9e10cf51c1119c34b2d3))
* **identity:** resolve API-key names in resolveActorLabels, row-scoped ([#674](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/674)) ([9f03f74](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9f03f742a94f988145466af39bb9e871e2df2f59))
* implement authenticated ingest surface for telemetry ([a9ba6f8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a9ba6f82617cdeae1dc597328dee0a116e501ced))
* implement authenticated ingest surface for telemetry ([e0fe2af](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e0fe2af34e997360fb6f791b9a6d85d5577898e7))
* implement normalizer registry and opencode pricing ([6413db1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6413db1846c6992dd4fa0cdae2bd968296efff49))
* **mcp:** bring the MCP tool surface to parity with the api/budget RPC surfaces ([#670](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/670)) ([74c1713](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/74c1713d2f5cac64fed55ec54a9cab3dad220a7e)), closes [#122](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/122)
* **oauth2:** remove allowed_models/model_policy/quota_tier claims from minted tokens ([#430](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/430)) ([#454](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/454)) ([6261693](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6261693fca37699ab8c544ce219f20f9cc5bd8ed))
* **oauth2:** RFC 8252 §7.3 loopback redirect URIs for public native-app clients ([#539](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/539)) ([4096c47](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4096c4799e89490c321d400b804e7d373c103e50))
* **rest:** admin-gated provisionAccount RPC for accountless subjects ([#720](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/720)) ([2916ab4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2916ab4be69854c94e69b2753501dfe1e70ab0ac))
* **rest:** admin-gated provisionAccount RPC for accountless subjects ([#720](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/720)) ([daf429a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/daf429a4a67ec1d598287dae22c1af43d2602f52))
* **usage:** add execution grain tables for per-agent-run activity ([#708](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/708)) ([a405bdb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a405bdb33f3d3c4623f0d8d5084900fc9a0fcadf))
* **usage:** add generalized day/seat grain tables ([#583](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/583)) ([#714](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/714)) ([91b5d65](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/91b5d6580eaa12228bcf08523d543480a0a7b3e1))
* **usage:** add nullable cached and reasoning token columns ([#782](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/782)) ([edba317](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/edba3179f558c339d94d06db25889e7412674956))
* **usage:** add source as a queryable dimension and harden ingest path ([#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584)) ([908de7b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/908de7baf030ca9415402757815298456d8ff87f))
* **usage:** add source-agnostic replay job for the raw OTLP archive ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([f30e897](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f30e8977ad698a55c92fd43750b0d99e2357ace3))
* **usage:** add usage_events.source migration and close [#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584) AC gaps ([6ad5798](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6ad57988b6fc3fe57d8539882c0e2906085847ab))
* **usage:** day facts query endpoint ([#727](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/727)) ([e5dd818](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e5dd81818c37e7db19ca55d2a7caafddd74fdf95))
* **usage:** day facts query endpoint ([#727](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/727)) ([e2f3f03](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e2f3f03ee2a98f083098e1fbf95f51821b7827b9))
* **usage:** day facts query endpoint ([#727](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/727)) ([f21c561](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f21c561fddc91ec2a6354674514f6040d39fcaba))
* **usage:** day facts query endpoint ([#727](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/727)) ([bc9cfa7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bc9cfa78458ffebc2a8634dbc5493b3af1883c06))
* **usage:** day facts query endpoint ([#727](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/727)) ([38937da](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/38937da0a276eb05c05dcd1c1f241d637e616d07))
* **usage:** day-grain + execution-grain ingest and cutover count-ass… ([4ed92a6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4ed92a655385b4ea85e298290b6fe2c5e30a63ec))
* **usage:** day-grain + execution-grain ingest and cutover count-assertion harness ([#588](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/588)) ([b1b0b14](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b1b0b14a9493310712636327bf74f189c18240cc))
* **usage:** execution grain query endpoint ([#732](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/732)) ([29665bb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/29665bbe04b27200c4c3aba2f075d652bd7b127c))
* **usage:** extract shared ownership gate from query handler ([#725](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/725)) ([ca68fd8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ca68fd8c823ec42af04097a4dee5372ff4c44584))
* **usage:** extract shred ownership gate from query handler ([#725](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/725)) ([ed35918](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ed359180ab13081e7d0c02f3348c6ae249eedc01))
* **usage:** harden the replay job with timeouts, bounded concurrency, and no body clone ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([8bc5d64](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8bc5d6492d1d856b8c3ca019ae5525d05328d73c))
* **usage:** implement daily rollup retention and drop write-only attributes blob ([#549](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/549)) ([7c7eea3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7c7eea3ba1ef0bfa9a31cd9c76257f47a65631c8))
* **usage:** named KPI aggregates per measure on plain Postgres ([#587](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/587)) ([#761](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/761)) ([6f9200a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6f9200a499444975869535b6c6163bdda604e8a4))
* **usage:** preserve cached and reasoning token details end to end ([#783](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/783)) ([da4b480](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/da4b4803f93bd2a500d292a035d9b803a7aff6d2))
* **usage:** seat snapshots query endpoint ([#728](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/728)) ([0f1e2fa](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0f1e2fa53d8ccd6b4b505b9d285801eeaff24e4f))
* **usage:** seat snapshots query endpoint ([#728](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/728)) ([bb9b754](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bb9b754acec6ef3995be2f3be7cf1ac014457d0c))
* **usage:** seed usage_events for local and demo runs ([#528](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/528)) ([#715](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/715)) ([6eed482](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6eed482e2cf524f4cb2caba9aa52b56e4638ad8e))


### Bug Fixes

* address PR [#724](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/724) review comments ([a002f6c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a002f6c8f04450319b40da818c1e2714c88a5305))
* **api-key,core,rest:** address [#760](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/760) review — restore doc comments, re-narrow visibility, fix stale refs ([e47d72a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e47d72ae47a868184d4ec00cbd961b43b5b3424e))
* **api-key,core:** restore remaining stripped docs from repo.rs split ([#760](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/760) review) ([e5a901b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e5a901bd14638f077729dab252e3379292d9c369))
* **budget:** a snapshot touch failing after the grant committed is not a failed booking ([#765](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/765)) ([7d3b24f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7d3b24f2f156a495fc0c2536a4b58807b2c12b16))
* **budget:** an unknown account id on /budget/v1/remaining is a 404, not a zero balance ([#681](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/681)) ([9341d7b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9341d7b1c408749b40c964afb6bed85d1cb6c49c))
* **budget:** balance RPCs report granted credit, not granted minus settled spend ([#776](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/776)) ([2d5c0d5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2d5c0d58d41090bb3f73f73a866dcce80d867170))
* **budget:** book the month-start grant for every account when a period begins ([7137a5d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7137a5dc15f16ad185c2eabe288d1c672338bfc5))
* **budget:** book the month-start grant for every account, ahead of the boundary ([#765](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/765)) ([7061eed](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7061eedf8c4902eee34758cc959e6c5d1fbd5b08))
* **budget:** count ADR-0035 reset-down `expiry` rows as credit, not spend ([#778](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/778)) ([8c23ddb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8c23ddb23a5fe077c55adc42805532585e0d4dc1))
* **budget:** pre-book the next month's grant in the last hour of a month ([#765](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/765)) ([978a434](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/978a434eaefd74364fe13600df22e772da509ad7))
* **budget:** scope the snapshot refresher's advisory lock to a transaction ([#689](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/689)) ([2ad4a24](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2ad4a241498f075ddfd45638b11758d8f98f4ab0))
* **budget:** seed and slow-lane the remaining-snapshot refresher (ADR-0034 §15.6) ([#694](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/694)) ([e2501ea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e2501ea176ac13a47b751c5dc934e7b070134f64))
* **budget:** stop the lock-scope test from racing the thing it measures ([#696](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/696)) ([064debb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/064debba98bebc4f12556586eaf1a73f88e119ff))
* **budget:** the remaining read takes a shared secret, because Authorino cannot present a client certificate ([#679](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/679)) ([3a513e9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3a513e983a8d22bca6e75ac1caba3fa7996f149b))
* **budget:** validate_total_cost_micros must scale dollars to micro-USD ([#737](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/737)) ([b592297](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b592297aa7ac6f2a9db075df449536ec9fb684ed))
* **ci:** bump cookie for RUSTSEC-2026-0594 and give Trivy the zip triage ([5af7279](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5af72796dc0fdb221434a22655ef9311a6a4be68))
* **ci:** clear the advisories and Rust 1.100 lints that stopped main's image builds ([0a28055](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0a28055fd43fa9ddc512de733fd0dfbf13973073))
* **ci:** let container-build's image scan pass the unused libssl3 in distroless ([276249e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/276249ef227eebf51a6d46b2811e9bef5ef6c154))
* **ci:** pin Helm and unbreak the Helm chart tests job ([#668](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/668)) ([617a09f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/617a09fff9a58c21f54523bd40c8d02ae39e0ce2))
* **config:** repair unknown-key sync tests and split KNOWN_KEYS under the LoC gate ([81a24c8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/81a24c8731397642b251758cac2aaf0b5005379c))
* **core,api-key:** restore [#760](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/760) review round 3 — instrument spans, serde-helper scope, honest LoC note ([29ed180](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/29ed18048506fe24a6cfb5bf121f3aab86048cdc))
* **deps:** clear the RustSec advisories that stopped main's image builds ([#775](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/775)) ([0ee8072](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0ee8072770c14c00402cc40c1efbd0c7f90b0d8b))
* **idp:** restore self-service account provisioning at first federated login ([#740](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/740)) ([dfb191b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/dfb191b460add2365427bcb4fdec08f9300a9824))
* **it:** unbreak it-servers, and make its MCP tool list machine-checked ([#672](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/672)) ([ab11479](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ab11479ad2f94efb3f949cdad3e2e35b18f70a91)), closes [#645](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/645)
* **mcp:** add provision-account MCP tool for parity ([#720](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/720)) ([bfd6f1a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bfd6f1a2f1aef5ba884b4c041df8159001f11cdf))
* **migrations,rest:** migration-own cratestack's bootstrap tables ([#684](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/684)) ([#686](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/686)) ([f26aaf9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f26aaf9bb6fc5ee6abcd11d952f42f5fb76ec631))
* **rest:** repair the lib.rs split so it compiles and passes the LoC gate ([9b3ebec](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9b3ebec02b8202fb552db088f3905b206ce5aabd))
* **rest:** satisfy loc-gate ceilings and restore missing client_id fix ([21495f4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/21495f47b7f8fb839d49552718b1635bdd4512b5))
* **uage:** address day-facts query review findings ([#733](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/733)). ([8599c84](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8599c8400dbd326902aa1cea753563a66bc3ebfb))
* **uage:** address day-facts query review findings ([#733](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/733)). ([d4a4d4d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d4a4d4d1995807ff3dc445d8da682952680c3ab3))
* **usage:** add seat_query_it_tests to justfile it-tests recipe ([#728](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/728)) ([00a1c76](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/00a1c768bc284a538f26a4c8f3dfb2e064039479))
* **usage:** address [#751](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/751) review findings on day/execution-grain ingest ([6f4c299](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6f4c2999923ce7c87257bd5f3b1192f46da7cede))
* **usage:** address the two surviving P2s from [#751](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/751) review ([1f8e524](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1f8e524130d3966af43d8a6377143a2cdfe4782b))
* **usage:** bound request-pool queries with a 60s statement_timeout ([#786](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/786)) ([a8e6445](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a8e644551addb54851258485162a293dacfeb797))
* **usage:** correct the replay job's re-run-safety docs, stream bodies, and move tests to tests/ ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([5af5bd0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5af5bd0874f37567bf3c34ed403fce3a2306be7c))
* **usage:** correct three cost fixtures [#745](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/745) left encoding the dollars unit ([#747](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/747)) ([2794bc9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2794bc9348b79f70bfa1c106d5d5e45088a2f352))
* **usage:** dedupe combine_token_total and cover source in the query covering index ([#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584)) ([28325ae](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/28325ae1480333e5d73be4a43e2180f5e1c0f43d))
* **usage:** drop orphaned usage_repo_trait re-export and dead module ([6ed7fb2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6ed7fb2c37b489fb8a1d3d835874de99bc2f3d68))
* **usage:** eaig cost unit bug, wrong claude_code/foundry keys, opencode $0 cost, gzip size cap ([#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584)) ([2c7c6c4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2c7c6c4e605b63acdcfda96d55262771a2d67dbf))
* **usage:** fix P1 build break, clippy warnings, and missing field in test files ([7a793fe](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7a793fec6598d987639d9cb576a5f6b6564124b7))
* **usage:** make the concurrency abort test's ok-call assertion lenient ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([3206699](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3206699263240d2acf0bdaf23e2341077c77c089))
* **usage:** NULL cost survives as null, never 0.0 ([#729](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/729)) ([367cb9f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/367cb9f74a4ac1e973023d909d412dc7bae0a3d4))
* **usage:** NULL cost survives as null, never 0.o ([#729](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/729)) ([8a69061](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8a69061d39608502327da14b13a2947c765b10f8))
* **usage:** partition day-facts by subject_kind to close the overlap gap ([#733](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/733)) ([208aa03](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/208aa034cd963e22b94c2d6316bd5c382f5cc859))
* **usage:** read eaig cost from the real wire key and dedupe extract helpers ([#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584)) ([e870320](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e870320e4ac98ebd71a3d5bc42548d22ce624824))
* **usage:** read eaig micro-USD cost when it arrives as a double ([#584](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/584)) ([d58176c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d58176cf5968c932519747c3e682799f3cfd0395))
* **usage:** remove stray reviewer comment accidentally injected into day_grain.rs ([bd04153](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bd04153b4783a3f551e8f693d9d75e48097f8824))
* **usage:** renumber retention_state migration to resolve version collision ([#733](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/733)) ([0fe8923](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0fe89238058371b8b50c828fa279bc97d6c6dba8))
* **usage:** renumber retention_state migration to resolve version collision ([#733](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/733)) ([da81dea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/da81deabcf85a5db17e3c8693f15c292b09bec9b))
* **usage:** restore 20260911000001 to the file prod actually applied ([#741](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/741)) ([#742](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/742)) ([aafcbe9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/aafcbe9f6f032e5e184b8ade3c8bbdd57913d358))
* **usage:** split replay.rs and lib.rs to satisfy the LoC gate; drop tautological test assertion ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([b6699cb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b6699cb40606c99ae3677dc57ee2739a61874e20))
* **usage:** stop deriving request_count from a metric's raw value ([#764](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/764)) ([37dd2f4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/37dd2f42bc259298a35b739cff4aaf003290a44e))
* **usage:** survive [#549](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/549), gate authenticated ingest on an audience, scope it to D8 leg 3 ([a53ee95](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a53ee95ca7d5cf4fb73f7979d245c8e93bef2fb9))
* **usage:** trust resource identity/source over payload, prepare dedup and rollup source-preservation ([#762](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/762)) ([c27e14c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c27e14c45e9633bbd0dfa5be8d9b88bfaa7e0235))
* **usage:** usage_events.total_cost is micro-USD from every writer ([#745](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/745)) ([#746](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/746)) ([f061d1e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f061d1ef1f468fdfdd2386a873e620d2f6f58b9a))
* **usage:** wire day_seat_grain_it_tests into CI, ignore the 4 Timescale-only tests ([5b96aa7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5b96aa7bede8b2f6be403baec5710d89417b2dab))
* **usage:** wire day_seat_grain_it_tests into CI, ignore the 4 Timescale-only tests ([#583](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/583)) ([9b1b1c7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9b1b1c7b5a52668777305d7940c42abe1215f5fc))
* **usage:** wire replay_tests into CI and just it-tests ([#693](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/693)) ([cdce6a4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/cdce6a4596a545ef320e232c72ea60af9ce0291e))
* **usage:** wire seat it-test into CI and pin seat bucketing to UTC ([#728](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/728)) ([166ef9d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/166ef9d0094fddbc875ab4a37e6e4d1672e8fb3b))


### Performance Improvements

* **usage:** one-scan usage query, a covering index, and quiet ingest logs ([#665](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/665)) ([96f675b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/96f675b00531030e336447954c3f97dd9f52babd))


### Reverts

* **budget:** withdraw ADR-0035 credit pools, lots, settlement and the funding port ([#777](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/777)) ([5069969](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5069969fd99c68f7d793758fce5f53f205171b4a))


### Code Refactoring

* **budget:** drop the withdrawn ADR-0035 schema (contract half) ([#779](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/779)) ([c1ccdca](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c1ccdca8cd8cef768bdcaf49f94699a776cc8a00))
* **core,api-key:** split config/mod.rs and repo.rs by domain ([#521](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/521)) ([df4fab5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/df4fab53f3d3cd43c9c52e64f55a0ccf6b88500a))
* **core,api-key:** split config/mod.rs and repo.rs by domain ([#521](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/521)) ([6694d50](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6694d503b77e14b416deebe4b879dabfc7d5ec8e))
* **rest:** split lib.rs into cohesive modules ([#519](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/519)) ([60e7305](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/60e73058c1a8f84c6a373247fb2cc1e5b5594ce9))
* **usage:** address review feedback on normalizers and ingest handlers ([#716](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/716)) ([ae9ca69](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ae9ca693f6cfec3fe134dfced8d0568bb186d5df))
* **usage:** address review feedback on normalizers and ingest handlers ([#716](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/716)) ([c8f972b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c8f972b04cf6eccbbf01ab6900f877702b6cb4ed))


### Continuous Integration

* **loc-gate:** forbid the grandfather baseline itself from rising in the same change ([1313b68](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1313b685c3830a3c717c9cc9b5f41512bf261291))
* **loc-gate:** forbid the grandfather baseline itself from rising in the same change ([1696146](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/16961464841118416cab7c4cc2995cdb8b42fc76))


### Documentation

* **adr:** re-ground ADR-0034 on the deployed Authorino CRD, not upstream source ([#677](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/677)) ([0aab88d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0aab88d103b607695d60e57f1ab71f731201e3f3))
* **adr:** say where §10's p99 exit criterion actually comes from ([#682](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/682)) ([6fe895b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6fe895bdc166df2e35ee47eb78f2a8f50d051a0d))
* **agents:** document 2026-09-02/03, add skills and agents, and link every harness ([#673](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/673)) ([0d913ba](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0d913ba2d2a038aec51e90b0d74fdf61573e8a41))
* **budget:** correct usage_events.total_cost unit contract post-[#737](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/737) ([98848a1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/98848a1ac4db6ddbcf3e70b521255e1d7c9ab6d8))
* **budget:** record the Dynamic Budget Limiter enforcing in production ([#698](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/698)) ([3cd02fb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3cd02fba1aaefc5d957efd849e70fc4bf0194b27))
* **budget:** record the owner ruling on empty-spend resets, and mark the row unverified ([#765](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/765)) ([7817e8a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7817e8aff2d8deaaf268825494f8219fe1b62442))
* **budget:** total_cost is micro-USD again, per [#745](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/745)/[#746](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/746) -- update the three docs still describing [#737](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/737)'s dollars interpretation ([#749](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/749)) ([6dfd445](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6dfd445d80141f8a1ba203414176f2a2a0481dce))
* document the authenticated ingest surface and correct the stale [#585](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/585) note ([52ebbb8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/52ebbb8ff8ace4370c9d4ef2b9b36adf4791c909))
* **github:** add SOLID/DRY design review checklist to PR template ([#518](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/518)) ([da77cc9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/da77cc9dbf32dd2e5644ecbd51927e1ffae4f26a))
* **github:** add SOLID/DRY design review checklist to PR template (#… ([29b933c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/29b933cac3d0c96ac3bf626ba15d8349f929288f))
* **github:** restore dropped design questions in the Design Review checklist ([2277c25](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2277c2569211b86fe7a3025b616dc73d7cafea83))
* **identity:** cite [#740](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/740), not [#739](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/739), for the FederatedIdentity reversal ([#744](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/744)) ([1f5db65](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1f5db6524ae3ef357973153a7371d2984c51c7b6))
* **roadmap:** [#684](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/684)'s row claims CI never ran it; CI has since run it ([#691](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/691)) ([43f0a52](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/43f0a5274da387ac0a891a3bf33d3db449effd1d))
* **roadmap:** a standing status matrix for every workstream ([#683](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/683)) ([8d55d6a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8d55d6af20cfafbab3b507bfaeb8e36c391da0b2))
* **usage:** correct stale day-grain doc — report-less records are refused, not re-routed ([12ac182](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/12ac18230b3fc0252eaedfb4886dac6c8e84bcc0))
* **usage:** total_cost is micro-USD, and null means unknown not zero ([#748](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/748)) ([70593e2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/70593e2bc2a6e6c50111ab3172d733926ffc0c77))

## [10.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v9.0.0...v10.0.0) (2026-09-03)


### ⚠ BREAKING CHANGES

* **chart:** one sharedConfig object instead of five copies of config.yaml ([#662](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/662))

### Features

* **authz:** admin identity resolution RPCs behind a new `user:read` permission ([#655](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/655)) ([14cc374](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/14cc374931a80a8c4a9c7d3891769da966e6dfb5)), closes [#647](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/647)
* **authz:** platform roles are a table, stamped at mint ([#650](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/650)) ([#656](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/656)) ([a7b4fbc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a7b4fbc4c43b7328a2b00d7a053de3a120a0735c))
* **authz:** readable, paged sessions plus a per-session revoke ([#649](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/649)) ([#657](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/657)) ([c3a3b6a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c3a3b6aaf3422af743cab5eb3013b3fd91be3c93))
* **bearer:** oauth2.jwks_ca_bundle_path, so JWKS can be fetched in-cluster ([#625](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/625)) ([#642](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/642)) ([1d7623c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1d7623ca3a27a90fa0d808ba0d1e90752104dbc9))
* **budget:** persist the requester on budget refill requests ([#654](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/654)) ([6c0fc32](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6c0fc323641d31adf5ef5eebb6b70656fe6fcd3c)), closes [#646](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/646)
* **budget:** reset schedules — table, replica-safe scheduler, dry-run RPCs ([#653](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/653)) ([7addf8e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7addf8e8ecb6a5119402b8974dde39b89ed2d1f0)), closes [#651](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/651)
* **chart:** one sharedConfig object instead of five copies of config.yaml ([#662](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/662)) ([005c634](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/005c634c707544fba4f5d8ac630429266c0842d1)), closes [#661](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/661)
* **idp:** add jwk {list,new,rotate} signing-key management subcommand ([#634](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/634)) ([2140be0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2140be0e2fbae7b1b31ac2d0cdb2e047a869beeb))
* **idp:** per-client refresh TTLs, refusal-reason logging, global cap validation ([#637](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/637)) ([4a83a58](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4a83a58fef90200eabcece0502b9cad9a22394f2))
* **usage:** bridge azp, operation and billing_plan onto usage_events ([#652](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/652)) ([8019375](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/801937553d0bdee91e2084f59b1cb5b1b9015e2c)), closes [#648](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/648)


### Bug Fixes

* **authz:** browser sessions record the client that started the login ([#659](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/659)) ([6cb3869](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6cb38691dadcced6ea6d2ac96fb59c7c0b75e163))


### Documentation

* **adr:** ADR-0031 -- migrations run in init containers, backward-compatible for one release ([#632](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/632)) ([23b6144](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/23b61442f4ad5986d8b6e772edddd858f395fea1))
* **auth-flows:** add the refresh-token lifecycle as a state machine (§3a) ([#635](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/635)) ([c2a71b6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c2a71b6cad7655d37e386b5736f394d6055329bd))
* **runbooks:** signing-key management via `idp jwk` ([#636](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/636)) ([7eb58b6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7eb58b6f42025af80a44efcd267872e5d8872f7e))

## [9.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v8.0.0...v9.0.0) (2026-09-02)


### ⚠ BREAKING CHANGES

* **idp:** refresh tokens are RS256 JWTs, with a replay guard ([#628](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/628))

### Features

* **idp:** refresh tokens are RS256 JWTs, with a replay guard ([#628](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/628)) ([e878631](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e878631121dd89e111d7dc3a904200ded6edd1b0))
* **idp:** refresh tokens get their own signing key, kept out of the JWKS ([#631](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/631)) ([7f7ca4b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7f7ca4b3436e04f1255ed980dacd0ccbb057556d))


### Bug Fixes

* **idp:** browser logout must not revoke other clients' offline_access ([#627](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/627)) ([c500fcf](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c500fcfca27f8df85c95263ae276f6e8f72f1168))

## [8.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v7.0.0...v8.0.0) (2026-09-01)


### ⚠ BREAKING CHANGES

* **idp:** the RP leg takes its keys from discovery, not oauth2.jwks_url ([#624](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/624))
* **idp:** the RP leg hands off to the SPA; /ui becomes a route allowlist ([#607](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/607))
* **usage:** scope=all estate-wide usage query, scope=user self-ownership ([#605](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/605))
* **build:** authz-idp serves the pinned external authz-ui bundle; delete web/hosted-login ([#599](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/599))

### Features

* **build:** authz-idp serves the pinned external authz-ui bundle; delete web/hosted-login ([#599](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/599)) ([c4f2411](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c4f2411f419bc74864807ba7f2ac5f40c04a7dbd))
* **idp:** first-class client_credentials (M2M) grant, private_key_jwt-only ([#534](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/534)) ([#604](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/604)) ([66ce232](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/66ce232215acf4cb03446ea6338cee897a4755c4))
* **idp:** the RP leg hands off to the SPA; /ui becomes a route allowlist ([#607](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/607)) ([cbc9bd1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/cbc9bd198b67fdb030d55a50983e5843a7dfde72))
* **usage:** scope=all estate-wide usage query, scope=user self-ownership ([#605](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/605)) ([a9bf3ed](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a9bf3ed3aded5928b46b8ef03d8b63024630e8f5))


### Bug Fixes

* **authz-idp:** enforce PKCE unconditionally at the authorization-code token endpoint; migrate authkestra to 0.7.0 ([#616](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/616)) ([4f9e901](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4f9e901985854683a6a2f7ffcab7f5cdd6b5a89e))
* **chart:** render the required server.query listener in lightbridge-authz-usage, mTLS on by default ([#593](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/593)) ([6b4f83d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6b4f83daa1b2112583bfc3c348e37608f11c32bf))
* **idp:** the RP leg takes its keys from discovery, not oauth2.jwks_url ([#624](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/624)) ([8f2b7c7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8f2b7c70837134906de59b5fa6b5056bcb35f58e))


### Continuous Integration

* **loc-gate:** block new or changed non-test Rust files over 200 LoC ([fe66b31](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/fe66b31547902fddc1968bee0da0599fdd228194))
* **loc-gate:** block new or changed Rust files over 200 LoC (port from lightbridge-governance) ([c42079c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c42079c5c758e1f0b8bb1296f14efa4c53f54ee2))
* **usage:** run lightbridge-authz-usage-rest it-tests in CI and just it-tests ([#592](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/592)) ([6025cf4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6025cf4bda301f8514b65c05c114e538e493fa1c))


### Documentation

* **adr:** ADR-0028 — FinOps first settles the usage-store conventions ([#581](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/581)) ([#595](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/595)) ([888ac7f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/888ac7ff69f7bf0882339493b61e468981f1a204))
* **architecture:** mermaid diagrams for the human plane ([#610](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/610)) ([4da6420](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4da6420f951453c5cb4424b3c112ba630f5cf2c9))
* sweep stale claims after the 2026-08-31 merges ([#581](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/581)) ([#612](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/612)) ([69443aa](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/69443aad4cf38d9322415b7c6d5660ef0058fc4a))
* the human plane — SPA-rendered pages, artifact contract, /ui allowlist ([#609](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/609)) ([43ab30a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/43ab30a6e69707a1533198000f4ef4920026dfc6))

## [7.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v6.0.0...v7.0.0) (2026-08-31)


### ⚠ BREAKING CHANGES

* **ci:** tests and Trivy gate the cosign signature ([#499](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/499)) (#590)
* **deps:** cratestack family 0.8.12 -> 0.9.4, lockstep ([#574](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/574))
* **authz:** `procedure.createAccount` no longer returns 409 on a second call for the same subject -- it returns 200 and a new account. `Account` gains a `userId` field. `StoreRepo::create_account` takes `&AccountId` instead of `&str`.
* **idp:** mint and serve profile claims — the browser grant dropped every identity claim ([#565](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/565))

### Features

* **authz:** one identity may own many accounts (ADR-0026) ([#564](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/564)) ([8625902](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8625902e959ca0e5c1ae758f5f4f3f13eb2a0810))
* **idp:** 30s refresh-reuse grace window — a racing client no longer kills its own chain ([#569](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/569)) ([8abf756](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8abf7567daf0f7ddc16289d4cadcaaeacc725630))
* **idp:** mint and serve profile claims — the browser grant dropped every identity claim ([#565](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/565)) ([50a8c13](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/50a8c13b38fbb813423eb8747e2482bd3403137a))


### Bug Fixes

* **ci:** tests and Trivy gate the cosign signature ([#499](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/499)) ([#590](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/590)) ([6d33df4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6d33df4fb054165e8ca42d92c3ba4b962513d9ca))
* heal the [#564](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/564) x [#565](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/565) merge seam — migration version collision and AccountId call site ([#568](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/568)) ([5f41e22](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5f41e2268a8efea16f1f1cd94e1def2adf7933ce))
* **it:** repair it-idp's stale assertions and run it in CI ([#580](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/580)) ([b3a47d1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b3a47d11966c735f95e28834680a07bf783de9c5))


### Build System

* **deps:** cratestack family 0.8.12 -&gt; 0.9.4, lockstep ([#574](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/574)) ([25f0417](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/25f04174154fbbf37efe0afec233e81a2765043b))


### Documentation

* **adr:** ADR-0027 — one usage store, partitioned by grain, source is a dimension ([#579](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/579)) ([01ecfd0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/01ecfd072daf828e4df1e12af8e1bc0bb311cd81))
* record the ADR-0026 migration renumber, and guard the collision ([#576](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/576)) ([27dd878](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/27dd87859d29e43ae10a9242d8d9e162bac22ab2))

## [6.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v5.0.0...v6.0.0) (2026-08-29)


### ⚠ BREAKING CHANGES

* **mcp:** hand API key secrets over as single-use claims, never in tool results ([#540](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/540))
* **idp:** split issuer identity from discovery location, one issuer field, + local testing guide ([#504](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/504))

### Features

* **api:** give Account a human-facing name ([#551](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/551)) ([b531109](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b531109c4fb8515614ff0d8ba15a8d7e5dc7d9b9))
* **idp:** browser authorization_code grant mints the same claims as every other grant ([#542](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/542)) ([689ea19](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/689ea1943a9e9b3a67dedffc60014a0cff535e64))
* **idp:** declared claim mappers + authkestra 0.6.3 ([#541](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/541)) ([ed33486](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ed334860ca9e0e985e1e98e3ac90126d3c17168c))
* **idp:** RFC 7662 introspection, OIDC session management, spec-complete discovery + e2e suite ([#502](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/502)) ([8d4ff7a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8d4ff7a6aff95a2ff28ec3b36ad99025250eb01b))
* **idp:** RP-initiated logout + UserInfo ([#544](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/544)) ([#545](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/545)) ([f670ccc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f670ccc727b51ca39ef200a7e7fc92c55c137077))
* **idp:** split issuer identity from discovery location, one issuer field, + local testing guide ([#504](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/504)) ([4f9e17d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4f9e17d63d543c57318b8b12835578fc8351fcec))
* **mcp:** hand API key secrets over as single-use claims, never in tool results ([#540](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/540)) ([8f998e1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8f998e1730523d62b3354e9d4f96e37a9f381684))
* **usage:** capture request latency and report real percentiles ([#552](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/552)) ([1af2f3d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1af2f3d12c3619e5fc2792dded0a6068b45d16a4))


### Bug Fixes

* **idp:** give logout's failure a name instead of Result&lt;bool, ()&gt; ([#554](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/554)) ([127daf9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/127daf990965c6392e54b6cf2ebfc7605610d017))
* **idp:** RP-initiated logout terminates the upstream Keycloak SSO session ([#550](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/550)) ([a08e89c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a08e89c7b12843b9cffc6c2d854b7bfca5ebd097))
* **idp:** take the authorization_code grant scope from the code, not the request ([#543](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/543)) ([797b95a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/797b95a7b0f4130cf54a093dd079050fec3b9b3e))
* **it:** register update-account-name in the expected MCP tool set ([#555](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/555)) ([d95b2aa](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d95b2aa6348bd367669eee42509d59640e1a2a34))
* **test:** restore main by giving CreateAccount its required name ([#553](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/553)) ([566c9f1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/566c9f1990bd156221b6ea805ef9c5a792f502ab))


### Documentation

* record the code-size baseline and the compose.it ports trap ([#537](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/537)) ([2c5c0e3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2c5c0e36bee647f1059425b690bbc4d0f1cd7759)), closes [#517](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/517) [#515](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/515)

## [5.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v4.0.0...v5.0.0) (2026-08-25)


### ⚠ BREAKING CHANGES

* **oauth2:** lightbridge owns its subjects — ADR-0025 stages 1-3 ([#498](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/498))
* **budget:** every reported budget spend figure drops ~10^6x at deploy — this is the intended, correct behavior, not a regression. usage_events.total_cost is micro-USD as emitted verbatim by the gateway's llm_custom_total_cost CEL (ai-helm docs/models-chart-docs/cost-tracking.md), not US dollars. cost_to_micros (renamed validate_total_cost_micros) was multiplying an already-micro-USD value by 1_000_000.0, inflating every spend readout ~10^6x and driving self-service refill decisions to the fail-closed floor. The function now only validates (finite, non-negative, round-trips into i64) and no longer scales its input; the doc comment states the unit contract explicitly and cites #488 plus the ai-helm source.
* **idp:** federated identities link to accounts, not users (ADR-0024 correction) ([#487](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/487))

### Features

* **oauth2:** lightbridge owns its subjects — ADR-0025 stages 1-3 ([#498](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/498)) ([bffeaf5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bffeaf57d8e5b9bfad1dc15b3be3ae1e367bc88c))


### Bug Fixes

* **budget:** usage_events.total_cost is micro-USD — stop multiplying by 1e6 ([#488](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/488)) ([#496](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/496)) ([0dde42f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0dde42f3324baa3aab69422583c54a83a275a84a))
* **charts:** migrate Job name hash covers the config content, not only the image ([#480](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/480)) ([#485](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/485)) ([460b3fe](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/460b3fe0db7e53dd64df09b78b7b236d01267565))
* **idp:** federated identities link to accounts, not users (ADR-0024 correction) ([#487](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/487)) ([afda936](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/afda9364473211deebe3b215fcd702e110ee624f))
* **oauth2:** issuer-pinned bootstrap window for the Stage-2..5 gap (ADR-0025) ([#500](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/500)) ([9ab88af](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9ab88af4a02878fa851eb015590fcabb20acbaa6))
* **sessions:** revoke_sessions_and_cascade targets the actor, not the project owner ([#492](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/492)) ([#494](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/494)) ([d36381a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d36381a42bde80be5d8e616f52ad779c8d24cfbc))


### Documentation

* **research:** GenAI observability ingestion audit for the usage DB ([#490](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/490)) ([f526ccd](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f526ccdc894ea781730f0af5c16c1ee50dfbd710))

## [4.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.10.1...v4.0.0) (2026-08-24)


### ⚠ BREAKING CHANGES

* **idp:** own our users — accounts become federated identities with sealed Keycloak tokens (ADR-0024) ([#482](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/482))
* **idp:** authz-idp now refuses to start without a complete oauth2.relying_party block and an enabled oauth2.token_exchange block whose allowed_scopes includes "openid". There is no compatibility window and no opt-out flag -- every authz-idp deployment must supply both.

### Features

* **idp:** own our users — accounts become federated identities with sealed Keycloak tokens (ADR-0024) ([#482](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/482)) ([fbeb08b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/fbeb08b6c252fdde31ec8b1dc37184047648a696))
* **idp:** serve the hosted login SPA under /ui instead of the router root ([#476](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/476)) ([65d7936](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/65d7936c4009e3727527be5ccde20d5f4a713952))
* **idp:** the authz-idp surface is mandatory — full IdP, spec-complete discovery ([#479](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/479)) ([18e57bb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/18e57bbe431ab4917f3d685d676172d72d151d20))

## [3.10.1](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.10.0...v3.10.1) (2026-08-24)


### Bug Fixes

* **idp:** gate oauth2.relying_party requirement on the RP-leg actually mounting ([#473](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/473)) ([468084a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/468084a0aea43cdf9ddd50044e3da7e51402c9c1))
* **oauth2:** close four browser-SSO/authorization-code/token-exchange identity gaps ([#472](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/472)) ([f2f8894](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f2f88943fb1b57288ad17d38a77e3c95e1eb296b))
* **oauth2:** require PKCE for all authorization_code clients, not only Public ([#471](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/471)) ([06cd7b9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/06cd7b9374d0dddc1b4d8eb04e657e7832c1c46d))


### Continuous Integration

* run every it-tests file in lightbridge-authz-rest, not a stale allowlist ([#474](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/474)) ([a1a5b0a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a1a5b0ab5fc8d21700a98c7391e436212dffb540))

## [3.10.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.9.0...v3.10.0) (2026-08-24)


### Features

* **idp:** add Authorization Code flow with PKCE ([#466](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/466)) ([b4ff5ee](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b4ff5ee3d35c9789f106760ffeefe43376d86d2e))
* **idp:** add Keycloak RP device verification flow ([#463](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/463)) ([9e0ef4d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9e0ef4d800762538372ad94f5d3d4d28775046e4))
* **oauth2:** advertise mounted flow capabilities ([#467](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/467)) ([2ea13a7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2ea13a7cb761ee2720b0b8556a31d29c5d7837a7))
* **oauth2:** implement device authorization grant ([#464](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/464)) ([ea6e72d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ea6e72de4b13ede6d4a045f419a79f768c22e060))
* **oauth2:** publish truthful authorization metadata ([#460](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/460)) ([004fc9f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/004fc9fab5ddef1ee7ea8bf520c477a4c13bf8cb))


### Bug Fixes

* **idp:** reserve protocol namespaces from SPA fallback ([#462](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/462)) ([494df43](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/494df4344136251732446ed8122f3258ac3ec22f))
* **oauth:** conform token exchange responses ([#461](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/461)) ([db9b266](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/db9b266aa1f78ddfcb292f26b64c3136d3d5a767))


### Documentation

* **oauth2:** add standards gap and delivery roadmap ([#458](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/458)) ([974d882](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/974d8821b56ca5a21c37f19a8137c50e2d949cdd))

## [3.9.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.8.0...v3.9.0) (2026-08-23)


### Features

* **api-key:** add listMyExpiringApiKeys visibility surface ([#436](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/436)) ([#451](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/451)) ([f061b41](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f061b411922fc99a14ecb926f71481648eea8ad8))
* **idp:** real, CAS-consuming DeviceCodeStore replacing NoDeviceCodeStore ([#423](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/423)) ([#452](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/452)) ([a9ba5cc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a9ba5cc066bb0606338f96e481353785f8bd7599))
* **rest:** add axum-extra cookie crate + __Host- session cookie helper ([#443](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/443)) ([#445](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/445)) ([66630d6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/66630d6dd70fe079f4710830707ea04e80e82b78))
* **sessions:** first-class revocable sessions table + fail-closed introspection ([#440](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/440), [#441](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/441), [#437](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/437)) ([#447](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/447)) ([ecd0e39](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ecd0e392bd56c31a06b67ebc63d04101208a4c2a))


### Bug Fixes

* **ci:** stage dist/static before the integration-test compose build ([#455](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/455)) ([f37e0f4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f37e0f4a00c620f4638227c6cc98b5c1876c6c9d))
* **config:** stop database.url from silently ignoring DATABASE_URL ([#450](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/450)) ([a000aa2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a000aa26a9b859613f4c56ef7abf769ea9f52616))
* **docs:** correct ADR-0021 Decision 5's nonce defect to fail-closed, not fail-open ([#448](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/448)) ([b8fcf33](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b8fcf33b154b410ca3bb9799564ed374139270af))


### Documentation

* **adr:** ADR-0021 -- browser SSO at authz-idp via a hosted login page + session cookie ([#438](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/438)) ([b2a1f54](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b2a1f54776bd57622926e426cab08e041c2db123))
* **adr:** ADR-0022 -- conversational usage analytics via function-calling over the closed usage query schema ([#453](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/453)) ([5539c29](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5539c29b869ce2b51b0be35a2e1911e2c2ebabd9))

## [3.8.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.7.0...v3.8.0) (2026-08-23)


### Features

* **authz:** add model_policy enum on projects (ADR-0018) ([#418](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/418)) ([d23db66](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d23db664220b65c2e64e66253855c9483421e12e))
* **authz:** add setProjectModelPolicy write path (ADR-0018 Decision 5) ([#431](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/431)) ([23c3c20](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/23c3c20ef089a57eb15ad3b234ec89f364aa645f))
* **opa:** resolve exchange-token authorization live via introspection ([#429](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/429)) ([2fb068e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2fb068e5d767bb1d71ff4ee7a0a2afe3d4dd68a8))


### Bug Fixes

* **api-key:** require and bound expiresAt on every write path ([#402](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/402)) ([aa8f418](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/aa8f418e13c5fd922c44755cc72eb180a982d735))
* **authz:** backfill model_policy=allowlist for allow_all projects with a real allowed_models list ([#432](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/432)) ([edac511](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/edac511418e70f8d811dfb21390d245005a46ae1))
* **authz:** enforce quota-tier catalogue on the 3 generic cratestack write paths ([#379](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/379)) ([#397](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/397)) ([8e45eec](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8e45eec440c767e4b12442fb7c3c755cf3e6dd78))
* **authz:** validate Project.allowedModels against the model catalogue at write time ([#415](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/415)) ([#417](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/417)) ([4d01ed3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4d01ed378d7a61b56b85812011b6bd215d403397))
* **budget:** delete the caller_kind gate on requestBudgetRefill ([#419](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/419)) ([#428](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/428)) ([7f671d3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7f671d3fb8afea5709d9c854bd5569fb271af7ae))
* **budget:** drop transitional MyBudgetRefillLadder legacy fields ([#387](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/387)) ([#412](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/412)) ([47c89ff](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/47c89ff1ff083c403700a56efe04099fb7549518))
* **idp:** stamp quota_tier claim on human-plane token exchange (ADR-0017) ([#396](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/396)) ([b090733](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b09073341d75e980a2a0f484e8c465df6225ef5a))
* **rbac:** remove model.Account.update RPC verb, 422 on every call ([#398](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/398)) ([#409](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/409)) ([d36a85f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d36a85f19b1d1ceb9293ec339544adefc7033616))


### Documentation

* **adr:** add ADR-0018 for the model_policy enum on projects ([#413](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/413)) ([9d7104a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9d7104ada26cb8372ff49355a12791a9316e75fa))
* **adr:** add ADR-0019 for authz-idp authorization-code + device grant ([#337](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/337)) ([#422](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/422)) ([cfd4c97](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/cfd4c97f21326ec806d24f37644fdb908217cbb7))
* **adr:** propose first-class, revocable sessions (ADR-0020) ([#435](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/435)) ([a55a010](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a55a010b0e4fcf05309e8732fc75388d3a71b872))
* **rbac:** record model.* read-verb filter-not-refuse as a decided contract ([#401](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/401)) ([#410](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/410)) ([92caca8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/92caca81941ae48ec10fafa0debbd53bf3664f38))
* **test-protocol:** replace pre-cratestack /api/v1 examples with the RPC/CBOR surface ([#433](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/433)) ([47025f3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/47025f301ecc8372d822dae15cff37968df5cfb7))

## [3.7.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.6.1...v3.7.0) (2026-08-19)


### Features

* **budget:** ADR-0015 -- refill amounts become admin-configured policy ranges ([#386](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/386)) ([b7a09d7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b7a09d72f0d7b3975ee7a56005e979148d6b7e38))
* **budget:** paginate listPendingAugmentationRequests + add listMyAugmentationRequests ([#296](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/296), [#295](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/295)) ([#376](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/376)) ([3b3f447](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3b3f44752c383462af8357155694488373e828c9))
* **budget:** read-only getMyBudgetRefillLadder for tier visibility ([#380](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/380)) ([9800cac](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9800cac2c526d99b181355523beeac6b81db6441))
* **budget:** stamp budget_tier claim at token-mint time (ADR-0014, [#196](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/196)) ([#381](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/381)) ([3e62041](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3e62041dd390bc9a7212e57b8c596ab4500047da))
* **rest:** add read-only listModelCatalog RPC procedure ([#392](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/392)) ([fc2bbb2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/fc2bbb23b57f6c8aba62a157e31c7a0bcb93fc3e))
* **rest:** enable native redis TLS (tls-rustls) for rediss:// ([#363](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/363)) ([#374](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/374)) ([a700e90](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a700e90da1b9efad15c6a52e3149380830ec64f2))


### Bug Fixes

* **authz:** enforce QuotaTiers catalogue on createAccount and setProjectMemberQuotaTier ([#177](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/177)) ([#375](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/375)) ([e0a6310](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e0a6310f45cec8e52076ead4f3851bcd92d27c54))
* **charts:** replace migrate Job's Helm hook with an ArgoCD sync-wave ([#394](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/394)) ([45a4493](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/45a449305799e4809020e2053bb498aacdaa3214))
* **rest:** correct CoolContext/CoolError typo in getMyBudgetRefillLadder ([#382](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/382)) ([fad91a3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/fad91a33dace9530b36fdb9fc6aab67d41d130b1))
* **rest:** stop /rpc/batch mis-encoding every null as CBOR empty array ([#391](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/391)) ([c066ddd](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c066ddd0ac36de86a465b12512460fad2764a555))
* **tests:** port TLS test helpers to rcgen 0.14's Issuer-based signed_by ([#378](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/378)) ([4a5db94](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4a5db94b083f5dc812850209f5b2d183ec9e7ea9))

## [3.6.1](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.6.0...v3.6.1) (2026-08-18)


### Code Refactoring

* **rest:** remove authz-api's OIDC discovery/token-exchange surface ([#370](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/370)) ([3ccf8d3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3ccf8d3d0eddb58e1718245f77e3dbc053219d8b))

## [3.6.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.5.0...v3.6.0) (2026-08-17)


### Features

* **rest:** add listBillingPlans RPC procedure ([#368](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/368)) ([e248cba](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e248cbaf3052c4fcd765fe0a7b268cbc3593a8f7))


### Bug Fixes

* **charts:** rolling-update deployments instead of Recreate ([#369](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/369)) ([69cd2d8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/69cd2d8d966df158567cc5fcf0a55e698f93af18))


### Code Refactoring

* **rest:** CBOR is the only transport codec for the RPC/CRUD surface (ADR-0013) ([#366](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/366)) ([c912be2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c912be2580e10321cced5512bc09ea3fd28f60f5))

## [3.5.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.4.0...v3.5.0) (2026-08-17)


### Features

* **authz:** make Redis mandatory for api/idp/budget, freed for opa/mcp ([#365](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/365)) ([7e79e0c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7e79e0cb3509112a5ee50ce60d9d048c633b84fc)), closes [#364](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/364)
* **usage:** require mTLS on the usage service's query listener ([#347](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/347)) ([#361](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/361)) ([a5c7716](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a5c7716f40f78b0ec57ade722558d2e156ce59a1))

## [3.4.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.3.0...v3.4.0) (2026-08-17)


### Features

* **charts:** add authz-budget workload to lightbridge-authz-stack ([#356](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/356)) ([#357](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/357)) ([d590aea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d590aea06bbdee2936734da9fadad519fef4d2ea))


### Documentation

* **architecture:** add authz-idp to service docs ([#344](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/344) follow-up) ([#358](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/358)) ([81db3a2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/81db3a21d83692a515cc6e51586b06ba36ccba42))

## [3.3.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.2.0...v3.3.0) (2026-08-17)


### Features

* **budget:** split the budget domain into its own authz-budget microservice ([#351](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/351)) ([7e99fd9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7e99fd9711828f8e020f94aadfce75b8f7f54e38))
* **budget:** verify usage-service TLS cert via ca_bundle_path ([#352](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/352)) ([#353](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/353)) ([3d9d69c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3d9d69cdef5a96a7de2871fe4d80237eb1d8f0e5))
* **charts:** add authz-idp workload to lightbridge-authz-stack ([#342](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/342)) ([b30c421](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b30c42179adfca39b599a62659365ab034a21273))
* **idp:** stand up authz-idp OIDC broker server (ADR-0012 Phase 1) ([#344](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/344)) ([22f335f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/22f335f7246057fae4fa879b9e02e2ca62380b0d))


### Bug Fixes

* **ci:** gate helm chart publish on release tags, refuse to overwrite published versions ([#349](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/349)) ([c749111](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c74911197907dcf390020042a9bd0250d3de4507))
* **rest:** pass ca_bundle_path at the authz-budget UsageServiceSpendReader call site ([#355](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/355)) ([3c7d7bf](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3c7d7bf5af14d79b37adb35b41223edacf2673b8)), closes [#354](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/354)


### Code Refactoring

* **budget:** invert spend-data dependency onto usage service HTTP API ([#346](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/346)) ([3b34de2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3b34de20bf5d8125645aa561542c144bad799f50))


### Documentation

* **adr:** ADR-0012 — device authorization grant brokered via a new IdP microservice ([#339](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/339)) ([a965efc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a965efc05ea39b856e0e9b2ee0625e7c4fddb03c))

## [3.2.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.1.0...v3.2.0) (2026-08-15)


### Features

* **budget:** wire up the five inert budget:* permissions ([#325](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/325)) ([9f095e0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9f095e0a3eeddc817bbd8d46b72b11f9e563fbac))


### Bug Fixes

* **rbac:** grant account:create to lightbridge-viewer/lightbridge-editor ([#322](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/322)) ([95327d6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/95327d67632b72acfa21f87c713f74d2a4c7c0b2))
* **rest:** validate refresh_absolute_ttl_seconds at startup ([#335](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/335)) ([5c4db33](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5c4db334d54191087c086e0cb5d6d534e1fd83da))


### Documentation

* **architecture:** add auth-flows document with mermaid sequence diagrams ([#331](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/331)) ([22b5854](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/22b5854c644bf7e4be68956bc263f2788a79c3b7))
* **architecture:** add system architecture and deployment docs ([#328](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/328)) ([edcc788](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/edcc7885d4f63a34503f1a39bbc133146da7e0f5)), closes [#327](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/327)
* **architecture:** document data model and budget domain with Mermaid diagrams ([#329](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/329)) ([f22e1e5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f22e1e5be2d8454495701bec3c4b446afdc2b828))
* **oauth2:** fix stale refresh-token + budget-refill-delay docs ([#333](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/333)) ([c33bcc4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c33bcc49ee776c16baeebe8b41ae9812ef2ea028)), closes [#332](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/332)

## [3.1.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v3.0.0...v3.1.0) (2026-08-15)


### Features

* **oauth2:** refresh-token revocation surface (RFC 7009 + self/admin RPC) ([#318](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/318)) ([43c26be](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/43c26be01d8441f1007d24c040485f5e84fc0222))
* **rbac:** grant budget:self-refill to lightbridge-editor ([#294](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/294)) ([#299](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/299)) ([4adbe4f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4adbe4f5fb13d8f19e6ade2d4a83dd08432ae84e))


### Bug Fixes

* consolidate ADR-0011 token-exchange work-stream follow-ups ([#290](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/290)) ([2ec252f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2ec252fe90862067afdea4158f2591fe11b4992e))
* **oauth2:** drop token_endpoint from OIDC discovery when token-exchange is disabled ([#301](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/301)) ([3f00ca6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3f00ca69dad9aa5ec91a18caf376999fcb68b928)), closes [#300](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/300)
* **oauth2:** harden refresh-token grant with absolute cap, re-validation, reuse cascade ([#316](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/316)) ([7c7e0ab](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7c7e0ab61b57a1e1f733d2132899df0eb556b981))
* **oauth2:** resolve caller's default project when token-exchange omits project_id ([#309](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/309)) ([e34c3ca](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e34c3ca230292f86849176ab4ee061503d1689f4))
* **oauth2:** stop discovery from advertising an authorization endpoint that never existed ([#305](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/305)) ([1f05b4d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1f05b4d6368721327fa6ed77c9912ba58c80794d))


### Documentation

* add auth/token surface reference dictionary ([#307](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/307)) ([72efa5d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/72efa5de534a18b24c28569b1d11575cbbb12418))
* add RFC 8693 token-exchange integration guide ([#313](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/313)) ([14b17a1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/14b17a172e31d8afb1f35ab097e6b208763a3fcb))
* **auth-reference:** fix response_types_supported gating claim ([#314](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/314)) ([7c77511](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7c775117ed9156c5865bdb0f939861a2c4339d04))
* fix stale OPA/Authorino validate endpoint references ([#311](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/311)) ([aa63dfb](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/aa63dfb050d634ddb3eb0875b1145ffbf74d21a5))
* **usage:** fix dangerous usage-query base URL, warn about no auth ([#298](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/298)) ([c86f5e0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c86f5e059f488b7a822578c5402bcdfce8011330)), closes [#297](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/297)

## [3.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v2.1.1...v3.0.0) (2026-08-14)


### ⚠ BREAKING CHANGES

* **security:** enforce model allowlists -- untag legacy cratestack Value JSON, bump family to 0.7.16 ([#283](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/283))

### Features

* **oauth2:** adopt authkestra-op's handle_token dispatch with a real client registry (ADR-0011 phase 2) ([#288](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/288)) ([70b0a88](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/70b0a8851fd66e356c273fad6cf3cfa69279f9dd))
* **oauth2:** issue a full derived OIDC token object via token-exchange (ADR-0011 phase 1) ([#286](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/286)) ([7194f6b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7194f6b4232ce704aaaa378895f9c19bbcd72b45))


### Bug Fixes

* **security:** enforce model allowlists -- untag legacy cratestack Value JSON, bump family to 0.7.16 ([#283](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/283)) ([c043a64](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c043a64152617f042828051e36f75b869d56bc17))


### Documentation

* **adr:** ADR-0011 — authz issues a derived OIDC token object via token-exchange ([#279](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/279)) ([b723c79](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b723c79abcb2384352379b7ba084ef822bd2648e))
* **adr:** ADR-0011 — reverse Decision 6, allow offline_access for all clients ([#281](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/281)) ([65fc495](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/65fc49579a474d664753e70ac9dfd5a79e3dc24b))

## [2.1.1](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v2.1.0...v2.1.1) (2026-08-14)


### Documentation

* **agents:** add ADR-0038 persistence rule, correct SQLx-as-design spots ([#235](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/235)) ([653d2da](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/653d2da7d535cecf329cda5c00b33a6a45299993))
* **agents:** add house CUID2 identifier rule (ADR 0039) ([#234](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/234)) ([d4efea9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d4efea92063586b08310cf3e5b90019a834a12b9))

## [2.1.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v2.0.0...v2.1.0) (2026-08-07)


### Features

* **authz:** add budget:* permissions and RBAC default-grants fallback ([#207](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/207)) ([952bd73](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/952bd73df8ba468e86369199cbc81f769926e361))
* **budget:** add admin review queue (approve/reject) ([#215](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/215)) ([1016450](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1016450fee2a7334e1f6050e877273513a327ebe))
* **budget:** add ADR-0010 and lightbridge-authz-budget crate skeleton ([#199](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/199)) ([7eccd77](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7eccd7761c38d66d84433c4ebdeee4584498b667))
* **budget:** add augmentation-request ledger and repository ([#213](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/213)) ([938f976](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/938f976016226d46394b2fb28754fab14b38a55d))
* **budget:** add budget_balances table and transactional grant-write path ([#203](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/203)) ([0b9aeaf](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0b9aeafdaadce43f65b637770b36ac9bf9e77ea7))
* **budget:** add budget_grants ledger migration with append-only enforcement ([#202](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/202)) ([284f8d5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/284f8d57317cf8ad4068a9718ef3cbfd7df50ead))
* **budget:** add core domain types (AmountMicros, Period, GrantSource, BudgetTier, BudgetError) ([#201](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/201)) ([c642c8a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c642c8a072ddae1d68ef9bc0459a3922fabd707b))
* **budget:** add DB-backed policy storage tied to the rule-data engine ([#209](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/209)) ([f8211d0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f8211d041f21b52b4078025e4badc6fa70df678f))
* **budget:** add decision contract, facts, and PolicyEngine trait ([#206](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/206)) ([8dade72](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8dade72f03f3f70f3db8843abfb297f9a0140ec8))
* **budget:** add ledger replay and expiry-aware balance read ([#205](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/205)) ([15ddf57](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/15ddf5710f89a05c260b33a885f5a560984b0ef6))
* **budget:** add rule-data policy evaluator ([#208](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/208)) ([bf405b0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bf405b03cdc16384f4dbf38e7729223c8b284ed8))
* **budget:** add self-service refill orchestration (RefillService) ([#214](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/214)) ([523abe7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/523abe7b0be5a03b7653f6d31087b86e894b43c7))
* **budget:** add simulateBudgetPolicy RPC procedure ([#212](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/212)) ([2508aa2](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2508aa2a3c193daf4c5e9cdbcbda64f611f8b45a))
* **budget:** add spend adapter reading usage_events directly ([#204](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/204)) ([3d0cdf1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3d0cdf10fe70eb8eef2144e160edb5cc2d9219b2))
* **budget:** stamp and enforce a caller-kind claim to close [#216](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/216) for oauth2.type: self ([#218](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/218)) ([52bc3aa](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/52bc3aaf5f3fd6e93b1807965eb80b788dc4a785))
* **budget:** wire policy activation and status into the RPC surface ([#210](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/210)) ([e0e658a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e0e658a287482cd19213f8b15057108219451c9b))
* **budget:** wire self-service refill and review queue into the RPC surface ([#217](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/217)) ([1924413](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1924413f15c85b4dc31e9400b649b291fa26b3a7))


### Bug Fixes

* **deps:** declare jsonwebtoken's crypto backend explicitly ([#186](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/186)) ([84f08dc](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/84f08dc3fe1c7fe22a37cb8abc0ca537ae3124d6))


### Documentation

* **adr,rfc,runbook:** correct budget period to calendar month ([#200](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/200)) ([581fb48](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/581fb483609eebe8dd03b228b202248de71cf41a))
* **adr:** renumber budget-grants ledger ADR 0006 -&gt; 0009 ([#198](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/198)) ([2dfdc39](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2dfdc39e46940019bbc44a76f0ccadd39418763e))
* budget domain visibility across AGENTS.md/README/architecture.md + fix create_project SQL bug (closes [#211](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/211)) ([#221](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/221)) ([c21b95e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c21b95eb2d56d8e7ae5952f835a1953bf269fd27))

## [2.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v1.1.0...v2.0.0) (2026-08-01)


### ⚠ BREAKING CHANGES

* **authz:** type ids as String, not Cuid, in the cratestack schema ([#137](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/137))
* **authz:** migrate authz-api CRUD to cratestack (RPC, CBOR/JSON, RBAC gate) ([#135](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/135))

### Features

* **authz:** add listProjectRoster — the roster had no read path at all ([d81b4ed](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d81b4ed62c1c42b3ee5bcd4a6397f150fef3d39a))
* **authz:** allow reassigning the default account/project ([#152](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/152)) ([8dce0d0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8dce0d06371cec42d5d330aa258e3f3f8dd7062b))
* **authz:** make the RPC surface mount path configurable (server.api.rpc_base_path) ([#136](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/136)) ([92808ea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/92808eab6a4c5e4afa209ba51a0d8bcb6bc4b900))
* **authz:** migrate authz-api CRUD to cratestack (RPC, CBOR/JSON, RBAC gate) ([#135](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/135)) ([dcf1e71](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/dcf1e715230b25099adc727bd968ad0f4dec3a0e))
* **authz:** project-based governance — project membership supersedes account roles (ADR-0006) ([5b8f605](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5b8f605279df00df38318cb59b81ad8ccb251ee8))
* **authz:** project-based governance — project membership supersedes account roles (ADR-0006) ([#163](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/163)) ([5b8f605](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5b8f605279df00df38318cb59b81ad8ccb251ee8))
* **authz:** reconcile ADR-0006 migrations with upstream, remap account ids to subjects ([3fed6a4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3fed6a45fb4a02cbcd5de5c919dd89549b3b9aee))
* **authz:** reconcile Phase B schema pivot with upstream [#148](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/148)/[#152](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/152) ([a43e8b5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a43e8b543356d2b4660130e28f01c0c3abd5e86c))
* **authz:** resolve the per-member quota tier at introspection ([c4c160b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c4c160b5ede48464590920a6ff533cb4c8adad96))
* **authz:** resolve the per-member quota tier at introspection (ADR-0006 follow-up) ([25a4c8b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/25a4c8bdc2ad9e6de4bbcf091550e0e971ca5a66))
* **authz:** rewrite the repository layer off account_memberships ([a12cda3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a12cda3832ee4d5db47fd6024bada16cacdde1ab))
* **authz:** structured env-driven billing plans on API-key creation ([#125](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/125)) ([7e43957](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7e43957baa780db3edb8108a566b4b95e12fb9f7))
* **bearer:** cut over from authkestra-guard to authkestra-resource ([#146](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/146)) ([25202b7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/25202b7f15c7c2ce2dda07bf68845957c879369e))
* **deps:** move to authkestra 0.3.2 + jsonwebtoken 11, together ([#185](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/185)) ([7ce3c8a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7ce3c8a4a8bff05a7a7a83424de4336db3b2c717))


### Bug Fixes

* **authz:** accept CBOR undefined as null in RPC create/update inputs ([#144](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/144)) ([9f115c3](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9f115c3d4ca63b9c4a0b9b20a33419f23a3f4b53))
* **authz:** append the new view columns instead of inserting them mid-list ([0e8e40d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0e8e40d79472bd1384a94f794f9dfd838876c191))
* **authz:** clean up incorrect multi-default backfill from 20260725000001 ([#156](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/156)) ([52d8895](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/52d8895c88512538bec40e2a29676f085bf74046))
* **authz:** cratestack-redis connection reuse + RPC batch per-frame RBAC ([#165](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/165)) ([1f645d9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1f645d968476de7a75f92a2511571bad3940a44c))
* **authz:** drop the unused ProjectMember.account relation — it was the OOM ([bf5a148](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bf5a1485bd5840a59084c925bfa5bc0871254742))
* **authz:** finish the ADR-0006 migration on the MCP surface (Phase D gap) ([a7eab6b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/a7eab6b27b026122636e6ab52675935b1c03e467))
* **authz:** make the default account/project undeletable, only suspendable ([#148](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/148)) ([65fc730](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/65fc73088edc63ff100b3777acf37f7e289eb5d0))
* **authz:** normalize legacy jsonb-null allowed_models (Project list/get 500) ([#138](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/138)) ([8bb0ff9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8bb0ff98a77fd323d9ae707eb8ed09f5b9df9cd6))
* **authz:** normalize legacy plain-{} default_limits (Project list/get 500) ([#139](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/139)) ([b757e5a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/b757e5a74c4c1d4e42a22d82a7dba36eb4c1156f))
* **authz:** scope the Billing imports to the it-tests module ([136ae55](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/136ae55942208a3ac41b5824ce40c3b94e26662f))
* **authz:** type ids as String, not Cuid, in the cratestack schema ([#137](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/137)) ([17cf528](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/17cf528878dda57b56e8429bf49fd3e18edf71c7))
* **charts:** backstop migrate hook Job cleanup with ttlSecondsAfterFinished ([#150](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/150)) ([4cd163c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4cd163c7aa935d13175276a57ec216121427c9fb))
* **ci,deps:** revert jsonwebtoken 11.0 regression + cap runner memory usage ([#167](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/167)) ([4274283](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/42742837a23ebbde4f04b95915199d2edda89297))
* **ci,deps:** unbreak the build — bound its memory and restore the cratestack lockstep ([e59c53a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/e59c53a767a66cacf27212bc69770700a9a93a61))
* **ci:** key the s3 artifact prefix on run_id only, not run_attempt ([#140](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/140)) ([859c6ba](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/859c6ba3d74ab2b1767d6e291bca43b825918176))
* **ci:** make container-build resilient — retry mc transfers + decouple from tests ([#141](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/141)) ([09f9fb9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/09f9fb9fad73d46b3947fa534a70792d6e179c41))
* **ci:** repin security.yml to ai-governance security-gates.yml ([#180](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/180)) ([adbe667](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/adbe6674594e9dda4b13e3857f70667215d2e7d0))
* **deps:** hold jsonwebtoken at 10.x, the version authkestra-guard can consume ([0d066e8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0d066e8eee63408e0e150f4d84d55d320113c24f))
* **deps:** restore the cratestack family lockstep at 0.4.16 ([8f502e7](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8f502e7314243dc72c11b6e8e224c85bad41e0d4))
* **it,deps,ci:** createApiKey response, SAST advisories, missing redis in CI ([#154](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/154)) ([53b0fe6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/53b0fe66ac904e49cf9e5f588b367e72d26c285e))
* **lints:** enable unwrap_used and redundant_clone gates ([#183](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/183)) ([d8bb9d6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d8bb9d6ff5ca1f9ac39ee17d48a12512e8c0b719))
* **rest:** pass dev_cors arg in RBAC router tests so --all-targets compiles ([efa2033](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/efa2033881f55d9f6870c5deba8ff3ba455b428d))


### Performance Improvements

* **authz:** drop the redundant account fetch from introspection ([ccba11e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/ccba11e3972f99e2c3b9d4cf1928afb77e536edd))
* **ci:** give it-authorino more retry budget for rootless DNS flakes ([#168](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/168)) ([4f0504b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/4f0504b0b6a4f42e1e83340ebb385547e175e1c9))
* **ci:** stop the Rust build from OOM-killing runners and dev machines ([8430653](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/84306533e0a231f0ff8e6fc22abb520e4d639e60))
* **test:** bound acquire_timeout on dead test pools — 811s to 7s ([c3e017f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c3e017faf2fcafdd51d8ed97123caf60d5cb610f))


### Continuous Integration

* cap cargo jobs at 2 again and add swap headroom ([2721fdd](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2721fdd7cb0d508a9380eec5708160a60a121d69))
* drop cargo to a single job — two 7 GB compile units do not fit ([3d44cd4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3d44cd46743395f3762102b47be8b88b552f7cd6))
* instrument the cargo check step to diagnose the exit-143 kills ([68fc5b1](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/68fc5b183998071b3599f97eceaa0240c4772eba))
* move every workflow onto public GitHub runners ([fe1b8c6](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/fe1b8c681c4bcda4cfad20c04838bfe6963ffda6))
* raise swap to 32G — the single rustc needs ~25G and was still growing ([5df436f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/5df436f9670cf8a55a46db933baf7319e9af66c5))
* stand down systemd-oomd around the heavy cargo steps ([7d25f77](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7d25f77cc4cf2e2c5d6ba31ef83d0f598b82cead))
* stop CI firing twice per push and cancelling itself ([760730d](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/760730d841bf0f4f516ac7b8cc7940c3e8b2fcfc))
* undo the scaffolding built while chasing the schema bug ([c3e0c7a](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/c3e0c7ad2d2d312ebfd4984dc9c4174b6141f93b))


### Build System

* **lints:** add measured clippy/rustfmt gates and the judgment rules ([#182](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/182)) ([d71619c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/d71619c2d3d02c8d45c39b44143d3e99a1ef103c))


### Documentation

* **adr:** record that introspection stays authoritative and the allowlist is enforceable ([3d16f0e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3d16f0e66fa2a8a8d0ee8cad38272daea1025b00))
* **adr:** record why dropping account members is safe, not just intended ([609dc69](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/609dc69695756196c4e224648596ec034d14387b))
* **authz:** explain the governance model and how it is actually enforced ([82e58ea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/82e58ea968a3866db1ca7c073fac3af6160dda44))
* **authz:** explain the governance model and how it is actually enforced ([f508e8e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f508e8ea653ea723d6e3ddfa4dbe86c69b3bc950))
* **authz:** record the ADR-0006 reconciliation and rewrite the membership docs ([7ef70a5](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/7ef70a53b13754b9aeac97a7ae399fbfde79a0b4))
* **authz:** record the live filter order and the 30-day budget window ([3f2379f](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/3f2379f11391b1d7a2c43f78b7a7a67a875efca4))
* **authz:** record the live filter order and the 30-day budget window ([1517338](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/1517338f189d1e8caf80031712241555bd457225))
* **authz:** render the governance diagrams in mermaid ([9225fa8](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9225fa8e8f1a1c449a8b1f8d64148ffcbf6fc124))
* **authz:** retire the last account_memberships references in rest-crate doc comments ([42b36f4](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/42b36f41b1e761e941fa6a84e26350f14741b9cd))
* **deps:** link the upstream authkestra jsonwebtoken-11 tracking issue ([8045b6e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/8045b6eb12c21d59bad183c7d9b2f3d0e6d6257f))
* document the prod-profile fat-LTO tradeoff in Cargo.toml ([9ab82ea](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/9ab82ea0e343b1c1a4a8124be660f486c4528864))
* specify dynamic budget refill (ADR-0006/0007/0008, RFC-0001) ([#178](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/178)) ([0db726c](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0db726c16c4e4fa97fab4bfc00a80f15c97a9932))

## [1.1.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v1.0.0...v1.1.0) (2026-07-14)


### Features

* **authz:** account membership management (invite/remove members) ([#123](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/123)) ([11c2dc9](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/11c2dc9ce868a5ac5d20a2f6fc157a9a610053b1))
* **authz:** RBAC — translate Keycloak roles into permissions ([#122](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/122)) ([f3fe824](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/f3fe824259b350b2dd1d15d3ef4d95766cb85748))


### Code Refactoring

* consolidate runtime wrapper packages ([bcac6df](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/bcac6dfbe9f2160bb27bb3e60ce397bf5cf96a6a))
* move mcp adapter into authz package ([30afbb0](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/30afbb0cc9c837b6765b7b2a0ef5b6ac3873552b))
* move mcp adapter into authz package ([997e47b](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/997e47b95af00868e930c94895587a9a7ef65142))

## [1.0.0](https://github.com/ADORSYS-GIS/lightbridge-authz/compare/v0.8.1...v1.0.0) (2026-07-12)


### ⚠ BREAKING CHANGES

* **oauth2:** required oauth2.type enum (self|external) replaces enabled flags ([#114](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/114))

### Features

* **oauth2:** required oauth2.type enum (self|external) replaces enabled flags ([#114](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/114)) ([2eb840e](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/2eb840ea2091c2cae9156ad4be6b9534391c3299))


### Continuous Integration

* **release:** auto-version release PRs via release-please ([#109](https://github.com/ADORSYS-GIS/lightbridge-authz/issues/109)) ([6d6a264](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/6d6a264320d10d76b146e5ee49e23e939af512cb))


### Documentation

* map architecture and propose workspace consolidation ([0d10042](https://github.com/ADORSYS-GIS/lightbridge-authz/commit/0d10042cf53f1048c303b7b0fc2adb8bf1f2129a))
