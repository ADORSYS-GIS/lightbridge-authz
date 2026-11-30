#[path = "support/mod.rs"]
mod support;

use std::sync::Arc;

use axum::{
    Json,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use lightbridge_authz_core::{
    Error, Result, async_trait,
    db::{DbPool, DbPoolTrait},
};
use lightbridge_authz_usage_rest::{
    UsageRepoTrait, UsageState, build_ingest_router, build_query_router,
    handlers::{
        execution::query_executions,
        ingest::{ingest_logs, ingest_metrics, ingest_traces},
        query::query_usage,
    },
    models::{
        UsageGroupBy, UsageQueryFilters, UsageQueryRequest, UsageQueryResponse, UsageScope,
        UsageSeriesPoint,
        day_seat::{DayFact, SeatSnapshot},
        execution::{
            ExecutionQueryFilters, ExecutionQueryRequest, ExecutionQueryResponse,
            ExecutionSeriesPoint,
        },
        execution_ingest::ExecutionGrainBatch,
    },
    repo::{StoreRepo, UsageEvent},
};
use opentelemetry_proto::tonic::{
    collector::{
        logs::v1::ExportLogsServiceRequest, metrics::v1::ExportMetricsServiceRequest,
        trace::v1::ExportTraceServiceRequest,
    },
    common::v1::{AnyValue, KeyValue, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    metrics::v1::{
        Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, metric, number_data_point,
    },
    resource::v1::Resource,
    trace::v1::{ResourceSpans, ScopeSpans, Span},
};
use prost::Message;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

#[derive(Debug, Default)]
struct MockUsageRepo {
    points: Vec<UsageSeriesPoint>,
    inserted_events: usize,
    spend: Option<f64>,
    truncated: bool,
    last_purge_cutoff: Option<chrono::DateTime<Utc>>,
    execution_points: Vec<ExecutionSeriesPoint>,
    execution_truncated: bool,
}

#[async_trait]
impl UsageRepoTrait for MockUsageRepo {
    async fn insert_usage_events(&self, _events: &[UsageEvent]) -> Result<usize> {
        Ok(self.inserted_events)
    }

    async fn upsert_day_facts(&self, _facts: &[DayFact]) -> Result<usize> {
        Ok(0)
    }

    async fn upsert_seat_snapshots(&self, _snapshots: &[SeatSnapshot]) -> Result<usize> {
        Ok(0)
    }

    async fn upsert_execution_grain(&self, _batch: &ExecutionGrainBatch) -> Result<usize> {
        Ok(0)
    }

    async fn query_usage(
        &self,
        _input: &UsageQueryRequest,
    ) -> Result<(Vec<UsageSeriesPoint>, bool)> {
        Ok((self.points.clone(), self.truncated))
    }

    async fn query_executions(
        &self,
        _input: &ExecutionQueryRequest,
    ) -> Result<(Vec<ExecutionSeriesPoint>, bool)> {
        Ok((self.execution_points.clone(), self.execution_truncated))
    }

    async fn query_seat_snapshots(
        &self,
        _input: &lightbridge_authz_usage_rest::models::seat::SeatSnapshotQueryRequest,
    ) -> Result<(
        Vec<lightbridge_authz_usage_rest::models::seat::SeatSnapshotSeriesPoint>,
        bool,
    )> {
        Ok((vec![], false))
    }

    async fn query_day_facts(
        &self,
        _input: &lightbridge_authz_usage_rest::models::day_fact::DayFactQueryRequest,
    ) -> Result<(
        Vec<lightbridge_authz_usage_rest::models::day_fact::DayFactSeriesPoint>,
        bool,
    )> {
        Ok((vec![], false))
    }

    async fn spend_for_account(
        &self,
        _account_id: &str,
        _start: chrono::DateTime<Utc>,
        _end: chrono::DateTime<Utc>,
    ) -> Result<Option<f64>> {
        Ok(self.spend)
    }

    async fn last_purge_cutoff(&self) -> Result<Option<chrono::DateTime<Utc>>> {
        Ok(self.last_purge_cutoff)
    }
}

fn base_request() -> UsageQueryRequest {
    let start = Utc::now() - Duration::hours(1);
    let end = Utc::now();

    UsageQueryRequest {
        scope: UsageScope::Project,
        scope_id: "proj_1".to_string(),
        start_time: start,
        end_time: end,
        bucket: "5 minutes".to_string(),
        filters: UsageQueryFilters::default(),
        group_by: vec![UsageGroupBy::Model],
        limit: 100,
        metrics: None,
    }
}

fn lazy_pool() -> Arc<dyn DbPoolTrait> {
    let pool = PgPoolOptions::new()
        // Bounded so a deliberately-dead pool fails fast: sqlx's default
        // `acquire_timeout` is 30s, and every test that touches one paid it in full.
        .acquire_timeout(std::time::Duration::from_millis(250))
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/lightbridge_authz_usage")
        .expect("lazy pool should be constructible");
    Arc::new(DbPool::from_pool(pool))
}

fn mock_state() -> Arc<UsageState> {
    Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: Some(90),
    })
}

const TEST_TOKEN: &str = "test-bearer-token";
const TEST_ISSUER: &str = "https://issuer.test";
const TEST_SUBJECT: &str = "sub-1";

/// The ingest listener's router (#347 split): probes, Swagger docs, `/v1/otel/*` only --
/// `/usage/v1/usage/query`/`/usage/v1/spend/query` moved to `query_app` below.
fn usage_app(dev_cors: bool) -> axum::Router {
    build_ingest_router(mock_state(), lazy_pool(), dev_cors)
}

/// The mTLS-required query listener's router (#347 split): `/usage/v1/usage/query` +
/// `/usage/v1/spend/query`, plus its own probes. No TLS/client-cert layer here -- these tests
/// exercise the router in isolation over plain HTTP, exactly like `usage_app` above; the
/// client-certificate requirement is proven separately against a real TLS handshake in
/// `crates/lightbridge-authz-usage/tests/spend_query_it_tests.rs`.
fn query_app(dev_cors: bool) -> axum::Router {
    build_query_router(mock_state(), lazy_pool(), dev_cors)
}

#[tokio::test]
async fn build_ingest_router_serves_probes() {
    let response = usage_app(false)
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn build_query_router_serves_probes() {
    let response = query_app(false)
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the query listener must serve its own health probes independently of the ingest listener"
    );
}

/// `GET /version` (#573) on BOTH usage listeners, each naming itself.
///
/// The two listeners are one process on two ports with different auth postures (#347), so they
/// report as two distinct services: `authz-usage` (ingest) and `authz-usage-query` (mTLS query).
/// A support engineer who has curl'd a port needs to know which one answered, and the compiled-in
/// stamp is identical for both — only the `service` field distinguishes them.
#[tokio::test]
async fn both_listeners_serve_version_and_name_themselves() {
    for (app, expected) in [
        (usage_app(false), "authz-usage"),
        (query_app(false), "authz-usage-query"),
    ] {
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "/version on {expected}");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let info: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(info["service"].as_str(), Some(expected), "{info}");
        for field in [
            "version",
            "gitSha",
            "gitShortSha",
            "rustcVersion",
            "buildTime",
        ] {
            assert!(
                info[field].as_str().is_some_and(|v| !v.is_empty()),
                "`{field}` must be a non-empty string on {expected}: {info}"
            );
        }
        assert!(info["gitDirty"].is_boolean(), "{info}");
    }
}

#[tokio::test]
async fn build_query_router_with_dev_cors_answers_preflight_with_any_origin() {
    let preflight = query_app(true)
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/usage/v1/usage/query")
                .header(header::ORIGIN, "https://spa.example.com")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(preflight.status(), StatusCode::OK);
    assert_eq!(
        preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .expect("dev-cors preflight must carry a CORS allow-origin header"),
        "*"
    );
}

#[tokio::test]
async fn build_ingest_router_without_dev_cors_omits_cors_headers() {
    let response = usage_app(false)
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header(header::ORIGIN, "https://spa.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "CORS headers must stay off unless AUTHZ_DEV_CORS enables them"
    );
}

#[tokio::test]
async fn build_ingest_router_no_longer_serves_the_query_routes() {
    let response = usage_app(false)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/usage/v1/usage/query")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "scope": "project",
                        "scope_id": "proj_1",
                        "start_time": "2026-01-01T00:00:00Z",
                        "end_time": "2026-01-01T01:00:00Z"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "#347 moved /usage/v1/usage/query off the unauthenticated ingest listener onto the \
         mTLS-required query listener -- it must not still answer here"
    );
}

fn authorized_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {TEST_TOKEN}")
            .parse()
            .expect("bearer header value should be a valid header value"),
    );
    headers
}

async fn call_query_usage(
    state: Arc<UsageState>,
    headers: HeaderMap,
    req: UsageQueryRequest,
) -> axum::response::Response {
    query_usage(axum::extract::State(state), headers, Json(req))
        .await
        .expect("handler should not propagate an Err for an auth refusal")
}

async fn body_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should be readable");
    if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }
}

#[tokio::test]
async fn query_usage_returns_bad_request_when_time_window_is_invalid() {
    let req = UsageQueryRequest {
        start_time: Utc::now(),
        end_time: Utc::now() - Duration::hours(1),
        ..base_request()
    };

    let state = mock_state();

    let result = query_usage(axum::extract::State(state), authorized_headers(), Json(req)).await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message)) if message == "start_time must be before end_time"
    ));
}

#[tokio::test]
async fn query_usage_returns_timeseries_points_when_query_is_valid() {
    let now = Utc::now();
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            inserted_events: 1,
            points: vec![UsageSeriesPoint {
                bucket_start: now,
                account_id: Some("acct_1".to_string()),
                project_id: Some("proj_1".to_string()),
                api_key_id: Some("key_1".to_string()),
                user_id: Some("user_1".to_string()),
                user_name: Some("Ada Lovelace".to_string()),
                model: Some("gpt-4.1".to_string()),
                metric_name: Some("gen_ai.usage.total_tokens".to_string()),
                signal_type: Some("metric".to_string()),
                source: Some("eaig".to_string()),
                azp: Some("console-web".to_string()),
                operation: Some("chat_completions".to_string()),
                billing_plan: Some("pro".to_string()),
                requests: 3,
                total_cost: Some(42.0),
                usage_value: 120.0,
                prompt_tokens: 80,
                completion_tokens: 40,
                total_tokens: 120,
                cached_tokens: None,
                reasoning_tokens: None,
                latency_samples: 3,
                latency_p50_ms: Some(410.0),
                latency_p95_ms: Some(1_180.0),
                latency_p99_ms: Some(1_240.0),
            }],
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = base_request();
    let response = call_query_usage(state, authorized_headers(), req).await;

    assert_eq!(response.status(), StatusCode::OK);
    let payload: UsageQueryResponse = serde_json::from_value(body_json(response).await)
        .expect("response body must decode as UsageQueryResponse");
    assert_eq!(payload.points.len(), 1);
    assert_eq!(payload.points[0].project_id.as_deref(), Some("proj_1"));
    assert!(!payload.truncated);
}

/// governance#188: a point whose bucket carried no cost must serialize `total_cost` as `null`,
/// never `0.0`. This is the wire-level regression test for the `unwrap_or(0.0)` collapse in
/// both the INSERT path (`repo.rs:136`) and the query mapping (`repo.rs:269`).
#[tokio::test]
async fn query_usage_serializes_null_total_cost_as_null_not_zero() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![UsageSeriesPoint {
                bucket_start: Utc::now(),
                account_id: None,
                project_id: None,
                api_key_id: None,
                user_id: None,
                user_name: None,
                model: None,
                metric_name: None,
                signal_type: None,
                source: None,
                azp: None,
                operation: None,
                billing_plan: None,
                requests: 1,
                total_cost: None,
                usage_value: 1.0,
                prompt_tokens: 1,
                completion_tokens: 0,
                total_tokens: 1,
                cached_tokens: None,
                reasoning_tokens: None,
                latency_samples: 0,
                latency_p50_ms: None,
                latency_p95_ms: None,
                latency_p99_ms: None,
            }],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = call_query_usage(state, authorized_headers(), base_request()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    let point = body["points"][0]
        .as_object()
        .expect("points[0] must be an object");
    // `Map::get` (unlike serde_json's `Index`) returns `None` for a MISSING key, so this
    // distinguishes "serialized as an explicit null" from "omitted entirely". A future
    // `#[serde(skip_serializing_if = "Option::is_none")]` on `total_cost` would silently drop
    // the field -- reverting the wire contract this PR introduces -- and must fail here, not
    // pass as a null.
    assert_eq!(
        point.get("total_cost"),
        Some(&serde_json::Value::Null),
        "total_cost must be present and serialize as null on the wire, not 0.0"
    );

    let payload: UsageQueryResponse =
        serde_json::from_value(body).expect("response body must decode as UsageQueryResponse");
    assert_eq!(payload.points.len(), 1);
    assert!(payload.points[0].total_cost.is_none());
}

/// P1-5: `/usage/v1/usage/query` reads raw `usage_events` only, so a request whose `start_time` is
/// older than the raw retention window (`raw_days`, default 90) has no data there. The handler must
/// set `truncated: true` for such a range rather than report `truncated: false` for a range it
/// cannot answer. P2: the flag comes from the retention job's persisted purge cutoff -- the mock
/// supplies one at the raw-window boundary, so a `start_time` older than it is flagged truncated.
#[tokio::test]
async fn query_usage_sets_truncated_when_start_time_predates_the_raw_retention_window() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: Some(Utc::now() - Duration::days(90)),
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: Some(90),
    });
    let mut req = base_request();
    // Older than the 90-day raw window.
    req.start_time = Utc::now() - Duration::days(200);
    req.end_time = Utc::now() - Duration::days(100);

    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    let payload: UsageQueryResponse = serde_json::from_value(body_json(response).await)
        .expect("response body must decode as UsageQueryResponse");
    assert!(
        payload.truncated,
        "a range predating the raw retention window must be reported as truncated"
    );
}

/// P2: `range_truncated` follows the retention job's persisted purge cutoff, not the wall clock at
/// query time. A `start_time` after the persisted cutoff -- even one that a query-time
/// `Utc::now() - raw_days` recomputation could call truncated during the daily advance window -- is
/// NOT flagged, because the job has not actually purged it.
#[tokio::test]
async fn query_usage_does_not_flag_truncated_when_start_time_is_after_the_persisted_cutoff() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: Some(Utc::now() - Duration::days(90)),
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: Some(90),
    });
    let mut req = base_request();
    // Within the raw window, after the persisted cutoff.
    req.start_time = Utc::now() - Duration::days(50);
    req.end_time = Utc::now();

    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    let payload: UsageQueryResponse = serde_json::from_value(body_json(response).await)
        .expect("response body must decode as UsageQueryResponse");
    assert!(
        !payload.truncated,
        "a range after the persisted purge cutoff must not be flagged truncated"
    );
}

/// P2: `range_truncated` must reflect what the retention job actually did, not the config value
/// alone. When the job is disabled (`retention.enabled: false`, so `state.raw_days` is `None`),
/// nothing is ever purged -- `usage_events` holds everything ingested -- so a range predating the
/// (unused) raw window must NOT be flagged truncated. Stamping `truncated: true` on a complete
/// answer would disclaim whole data during a billing dispute.
#[tokio::test]
async fn query_usage_does_not_flag_truncated_when_retention_is_disabled() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(support::FakeScopeAuthority::new().authorizing(
            TEST_ISSUER,
            TEST_SUBJECT,
            &UsageScope::Project,
            "proj_1",
        )),
        ingest_auth: None,
        raw_days: None,
    });
    let mut req = base_request();
    // Older than the (disabled) 90-day raw window -- but nothing was ever purged.
    req.start_time = Utc::now() - Duration::days(200);
    req.end_time = Utc::now() - Duration::days(100);

    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    let payload: UsageQueryResponse = serde_json::from_value(body_json(response).await)
        .expect("response body must decode as UsageQueryResponse");
    assert!(
        !payload.truncated,
        "with retention disabled nothing is purged, so a complete answer must not be flagged truncated"
    );
}

/// #570: no `Authorization` header at all -- 401, no data.
/// #648: an `operation_in` value outside the closed vocabulary is a `400` naming the offending
/// value, not a silently empty series. A blank chart is indistinguishable from "no usage this
/// month", and the caller who typed `chat` instead of `chat_completions` would never find out.
#[tokio::test]
async fn query_usage_returns_bad_request_for_an_unknown_operation_filter() {
    let req = UsageQueryRequest {
        filters: UsageQueryFilters {
            operation_in: Some(vec!["chat".to_string()]),
            ..Default::default()
        },
        ..base_request()
    };

    let result = query_usage(
        axum::extract::State(mock_state()),
        authorized_headers(),
        Json(req),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message)) if message.contains("chat") && message.contains("operation_in")
    ));
}

/// #648: validation runs AFTER authentication, like every other body check on this handler -- an
/// unauthenticated caller must not be able to tell a well-formed request from a malformed one.
#[tokio::test]
async fn query_usage_refuses_an_unauthenticated_caller_before_validating_filters() {
    let req = UsageQueryRequest {
        filters: UsageQueryFilters {
            operation_in: Some(vec!["chat".to_string()]),
            ..Default::default()
        },
        ..base_request()
    };

    let response = call_query_usage(mock_state(), HeaderMap::new(), req).await;

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "a bad filter must not turn a 401 into a 400"
    );
}

#[tokio::test]
async fn query_usage_refuses_missing_bearer_with_401() {
    let response = call_query_usage(mock_state(), HeaderMap::new(), base_request()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Auth-before-validation, proved directly: an unauthenticated caller sending a BOTH-invalid
/// request (malformed time window, no bearer token) must get 401, never a differentiated 400 --
/// a 400 here would itself be a signal ("your bearer would have been checked, but your body was
/// bad first") that an unauthenticated caller must never receive. Pairs with
/// `query_usage_returns_bad_request_when_time_window_is_invalid` above (same malformed body, but
/// WITH a valid bearer) so validation coverage isn't lost by moving the auth check first.
#[tokio::test]
async fn query_usage_refuses_malformed_body_with_401_when_bearer_is_also_missing() {
    let req = UsageQueryRequest {
        start_time: Utc::now(),
        end_time: Utc::now() - Duration::hours(1),
        ..base_request()
    };

    let response = call_query_usage(mock_state(), HeaderMap::new(), req).await;

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "authentication must be checked before body validation, so a malformed body from an \
         unauthenticated caller must still be refused with 401, not a differentiated 400"
    );
}

/// #570: a bearer token the fake service does not recognize -- 401, no data.
#[tokio::test]
async fn query_usage_refuses_unrecognized_bearer_with_401() {
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, "Bearer garbage".parse().unwrap());
    let response = call_query_usage(mock_state(), headers, base_request()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// #570 decisive negative case: a validly-authenticated caller whose `scope_authority` refuses
/// the requested scope must get 403, never the underlying repo's data.
#[tokio::test]
async fn query_usage_refuses_when_scope_authority_declines() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![UsageSeriesPoint {
                bucket_start: Utc::now(),
                account_id: None,
                project_id: Some("proj_1".to_string()),
                api_key_id: None,
                user_id: None,
                user_name: None,
                model: None,
                metric_name: None,
                signal_type: None,
                source: None,
                azp: None,
                operation: None,
                billing_plan: None,
                requests: 1,
                total_cost: Some(1.0),
                usage_value: 1.0,
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                cached_tokens: None,
                reasoning_tokens: None,
                latency_samples: 0,
                latency_p50_ms: None,
                latency_p95_ms: None,
                latency_p99_ms: None,
            }],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = call_query_usage(state, authorized_headers(), base_request()).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await, serde_json::Value::Null);
}

struct AuthorizeEverything;
#[async_trait]
impl lightbridge_authz_usage_rest::scope_authority::ScopeAuthority for AuthorizeEverything {
    async fn authorize(
        &self,
        _issuer: &str,
        _subject: &str,
        _scope: &UsageScope,
        _scope_id: &str,
    ) -> Result<bool> {
        Ok(true)
    }
}

/// `api_key` has no resolvable ownership predicate at all (no `accounts`/`projects` row is ever
/// keyed by a raw `api_key_id`, and unlike `user` there is no caller-subject shortcut either) --
/// refused unconditionally, even when `scope_authority` would authorize everything.
#[tokio::test]
async fn query_usage_refuses_api_key_scope_unconditionally() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(AuthorizeEverything),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = UsageQueryRequest {
        scope: UsageScope::ApiKey,
        scope_id: "whatever".to_string(),
        ..base_request()
    };
    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "scope=api_key must be refused unconditionally"
    );
}

/// `scope=user` self-ownership: the caller asking for THEIR OWN subject's usage is allowed, with
/// no `scope_authority` round trip at all -- `refuse_everything_scope_authority` proves the point
/// (the request still succeeds even though the authority refuses everything, because `scope=user`
/// self never reaches it).
#[tokio::test]
async fn query_usage_allows_own_user_scope() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = UsageQueryRequest {
        scope: UsageScope::User,
        scope_id: TEST_SUBJECT.to_string(),
        ..base_request()
    };
    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// `scope=user` for any subject OTHER than the caller's own is still refused, even when
/// `scope_authority` would authorize everything -- proving self-ownership is decided from the
/// token, never delegated to the authority for this scope.
#[tokio::test]
async fn query_usage_refuses_other_subjects_user_scope() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(AuthorizeEverything),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = UsageQueryRequest {
        scope: UsageScope::User,
        scope_id: "someone-else".to_string(),
        ..base_request()
    };
    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await, serde_json::Value::Null);
}

/// `scope=all` requires `Permission::UsageReadAll` -- a caller without it is refused, even when
/// `scope_authority` would authorize everything (there is no "all" predicate on that authority at
/// all; this is a coarse RBAC gate, decided entirely from the token's own permissions).
#[tokio::test]
async fn query_usage_refuses_all_scope_without_permission() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(AuthorizeEverything),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = UsageQueryRequest {
        scope: UsageScope::All,
        scope_id: String::new(),
        ..base_request()
    };
    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await, serde_json::Value::Null);
}

/// `scope=all` for a caller holding `Permission::UsageReadAll` is allowed, with an empty
/// `scope_id` (the documented "ignored" shape) and no `scope_authority` round trip at all.
#[tokio::test]
async fn query_usage_allows_all_scope_with_permission() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with_permissions(
            TEST_TOKEN,
            TEST_ISSUER,
            TEST_SUBJECT,
            lightbridge_authz_core::authz::PermissionSet::from_iter([
                lightbridge_authz_core::Permission::UsageReadAll,
            ]),
        ),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let req = UsageQueryRequest {
        scope: UsageScope::All,
        scope_id: String::new(),
        ..base_request()
    };
    let response = call_query_usage(state, authorized_headers(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// `scope_id` stays required for every scope except `all`, which has none to validate.
#[tokio::test]
async fn query_usage_all_scope_does_not_require_scope_id() {
    let req = UsageQueryRequest {
        scope: UsageScope::All,
        scope_id: String::new(),
        ..base_request()
    };
    let result = query_usage(
        axum::extract::State(Arc::new(UsageState {
            repo: Arc::new(MockUsageRepo::default()),
            bearer: support::bearer_with_permissions(
                TEST_TOKEN,
                TEST_ISSUER,
                TEST_SUBJECT,
                lightbridge_authz_core::authz::PermissionSet::from_iter([
                    lightbridge_authz_core::Permission::UsageReadAll,
                ]),
            ),
            scope_authority: support::refuse_everything_scope_authority(),
            ingest_auth: None,
            raw_days: Some(90),
        })),
        authorized_headers(),
        Json(req),
    )
    .await;
    assert!(
        result.is_ok(),
        "scope=all with an empty scope_id must not be rejected as a bad request"
    );
}

fn execution_request(scope: UsageScope, scope_id: &str) -> ExecutionQueryRequest {
    ExecutionQueryRequest {
        scope,
        scope_id: scope_id.to_string(),
        start_time: Utc::now() - Duration::hours(1),
        end_time: Utc::now(),
        bucket: "5 minutes".to_string(),
        filters: ExecutionQueryFilters::default(),
        group_by: vec![],
        limit: 100,
    }
}

async fn call_query_executions(
    state: Arc<UsageState>,
    headers: HeaderMap,
    req: ExecutionQueryRequest,
) -> axum::response::Response {
    query_executions(axum::extract::State(state), headers, Json(req))
        .await
        .expect("handler should not propagate an Err for an auth refusal")
}

/// #726: a valid `scope=user` self-ownership query returns `200` with the repo's points.
#[tokio::test]
async fn query_executions_returns_points_when_valid() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            execution_points: vec![ExecutionSeriesPoint {
                bucket_start: Utc::now(),
                source: Some("claude_code".to_string()),
                model: Some("claude-sonnet-4-5".to_string()),
                provider: Some("anthropic".to_string()),
                subject_id: None,
                executions_count: 1,
                total_duration_ms: 1200,
                total_cost: Some(5000),
                total_input_tokens: 1200,
                total_output_tokens: 400,
                tool_call_count: 2,
            }],
            execution_truncated: false,
            ..Default::default()
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = call_query_executions(
        state,
        authorized_headers(),
        execution_request(UsageScope::User, TEST_SUBJECT),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let payload: ExecutionQueryResponse = serde_json::from_value(body_json(response).await)
        .expect("response body must decode as ExecutionQueryResponse");
    assert_eq!(payload.points.len(), 1);
    assert_eq!(payload.points[0].executions_count, 1);
    assert!(!payload.truncated);
}

/// #726: a missing bearer token is `401`, before any body validation.
#[tokio::test]
async fn query_executions_refuses_missing_bearer_with_401() {
    let response = call_query_executions(
        mock_state(),
        HeaderMap::new(),
        execution_request(UsageScope::User, TEST_SUBJECT),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// #726: `scope=user` for a subject OTHER than the caller's own is `403`, even when the authority
/// would authorize everything (self-ownership is decided from the token, never delegated).
#[tokio::test]
async fn query_executions_refuses_other_subjects_user_scope_with_403() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(AuthorizeEverything),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = call_query_executions(
        state,
        authorized_headers(),
        execution_request(UsageScope::User, "someone-else"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await, serde_json::Value::Null);
}

/// #726: `scope=account` is not applicable to the execution grain and is `400`.
#[tokio::test]
async fn query_executions_rejects_account_scope_with_400() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo::default()),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: Arc::new(AuthorizeEverything),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let result = query_executions(
        axum::extract::State(state),
        authorized_headers(),
        Json(execution_request(UsageScope::Account, "acct-1")),
    )
    .await;
    assert!(
        matches!(result, Err(Error::BadRequest(_))),
        "scope=account must be a 400 for the execution grain"
    );
}

/// #726: `total_cost: null` survives serialization as `null`, never `0` (governance#188).
#[tokio::test]
async fn query_executions_null_cost_serializes_as_null() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            execution_points: vec![ExecutionSeriesPoint {
                bucket_start: Utc::now(),
                source: None,
                model: None,
                provider: None,
                subject_id: None,
                executions_count: 1,
                total_duration_ms: 0,
                total_cost: None,
                total_input_tokens: 0,
                total_output_tokens: 0,
                tool_call_count: 0,
            }],
            execution_truncated: false,
            ..Default::default()
        }),
        bearer: support::bearer_with(TEST_TOKEN, TEST_ISSUER, TEST_SUBJECT),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = call_query_executions(
        state,
        authorized_headers(),
        execution_request(UsageScope::User, TEST_SUBJECT),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let value = body_json(response).await;
    assert_eq!(
        value["points"][0]["total_cost"],
        serde_json::Value::Null,
        "total_cost: None must serialize as null, never 0"
    );
}

/// Serde round-trip for `UsageScope::All` -- the wire representation is `"all"`.
#[test]
fn usage_scope_all_serializes_as_lowercase_all() {
    let json = serde_json::to_string(&UsageScope::All).expect("UsageScope::All must serialize");
    assert_eq!(json, "\"all\"");
    let parsed: UsageScope =
        serde_json::from_str("\"all\"").expect("\"all\" must deserialize to UsageScope::All");
    assert!(matches!(parsed, UsageScope::All));
}

fn headers_with_source(source: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-source", source.parse().expect("valid header value"));
    headers
}

#[tokio::test]
async fn ingest_logs_treats_noop_insert_as_success() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = ingest_logs(
        axum::extract::State(state),
        headers_with_source("eaig"),
        encoded_log_request(),
    )
    .await
    .expect("noop insert should still acknowledge OTLP logs");

    assert_eq!(response.0, StatusCode::ACCEPTED);
    assert_eq!(response.1.0.accepted_events, 1);
}

#[tokio::test]
async fn ingest_logs_rejects_invalid_protobuf_as_bad_request() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let result = ingest_logs(
        axum::extract::State(state),
        headers_with_source("eaig"),
        Bytes::from_static(b"not protobuf"),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("invalid OTLP logs protobuf payload")
    ));
}

#[tokio::test]
async fn ingest_logs_rejects_unknown_source() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: None,
    });

    let mut headers = HeaderMap::new();
    headers.insert("x-source", "not-a-real-source".parse().unwrap());

    let result = ingest_logs(axum::extract::State(state), headers, encoded_log_request()).await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("unknown source")
    ));
}

#[tokio::test]
async fn ingest_logs_rejects_missing_source_header() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: None,
    });

    let result = ingest_logs(
        axum::extract::State(state),
        HeaderMap::new(),
        encoded_log_request(),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("missing x-source")
    ));
}

fn encoded_log_request() -> Bytes {
    let request = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: None,
            scope_logs: vec![ScopeLogs {
                scope: None,
                log_records: vec![LogRecord {
                    time_unix_nano: 1_700_000_000_000_000_000,
                    severity_text: "INFO".to_string(),
                    attributes: vec![
                        string_attr("account_id", "acct_1"),
                        string_attr("project_id", "proj_1"),
                        int_attr("prompt_tokens", 8),
                        int_attr("completion_tokens", 4),
                    ],
                    ..Default::default()
                }],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };

    let mut encoded = Vec::new();
    request
        .encode(&mut encoded)
        .expect("log request should encode");
    Bytes::from(encoded)
}

fn string_attr(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.to_string())),
        }),
        key_strindex: 0,
    }
}

fn int_attr(key: &str, value: i64) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(value)),
        }),
        key_strindex: 0,
    }
}

fn encoded_trace_request() -> Bytes {
    let request = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![string_attr("account_id", "acct_1")],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans: vec![Span {
                    name: "chat.completion".to_string(),
                    start_time_unix_nano: 1_700_000_000_000_000_000,
                    end_time_unix_nano: 1_700_000_001_000_000_000,
                    attributes: vec![
                        string_attr("project_id", "proj_1"),
                        int_attr("prompt_tokens", 3),
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };

    let mut encoded = Vec::new();
    request
        .encode(&mut encoded)
        .expect("trace request should encode");
    Bytes::from(encoded)
}

fn encoded_metrics_request() -> Bytes {
    let request = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![string_attr("account_id", "acct_1")],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![Metric {
                    name: "gen_ai.usage.total_tokens".to_string(),
                    data: Some(metric::Data::Sum(Sum {
                        data_points: vec![NumberDataPoint {
                            time_unix_nano: 1_700_000_000_000_000_000,
                            value: Some(number_data_point::Value::AsInt(42)),
                            ..Default::default()
                        }],
                        aggregation_temporality: 0,
                        is_monotonic: true,
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };

    let mut encoded = Vec::new();
    request
        .encode(&mut encoded)
        .expect("metrics request should encode");
    Bytes::from(encoded)
}

#[tokio::test]
async fn ingest_traces_treats_noop_insert_as_success() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = ingest_traces(
        axum::extract::State(state),
        headers_with_source("eaig"),
        encoded_trace_request(),
    )
    .await
    .expect("noop insert should still acknowledge OTLP traces");

    assert_eq!(response.0, StatusCode::ACCEPTED);
    assert_eq!(response.1.0.accepted_events, 1);
}

#[tokio::test]
async fn ingest_traces_rejects_invalid_protobuf_as_bad_request() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let result = ingest_traces(
        axum::extract::State(state),
        headers_with_source("eaig"),
        Bytes::from_static(b"not protobuf"),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("invalid OTLP trace protobuf payload")
    ));
}

#[tokio::test]
async fn ingest_traces_rejects_unknown_source() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: None,
    });

    let mut headers = HeaderMap::new();
    headers.insert("x-source", "not-a-real-source".parse().unwrap());

    let result = ingest_traces(
        axum::extract::State(state),
        headers,
        encoded_trace_request(),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("unknown source")
    ));
}

#[tokio::test]
async fn ingest_metrics_treats_noop_insert_as_success() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let response = ingest_metrics(
        axum::extract::State(state),
        headers_with_source("eaig"),
        encoded_metrics_request(),
    )
    .await
    .expect("noop insert should still acknowledge OTLP metrics");

    assert_eq!(response.0, StatusCode::ACCEPTED);
    assert_eq!(response.1.0.accepted_events, 1);
}

#[tokio::test]
async fn ingest_metrics_rejects_invalid_protobuf_as_bad_request() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let result = ingest_metrics(
        axum::extract::State(state),
        headers_with_source("eaig"),
        Bytes::from_static(b"not protobuf"),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("invalid OTLP metrics protobuf payload")
    ));
}

#[tokio::test]
async fn ingest_metrics_rejects_unknown_source() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: None,
    });

    let mut headers = HeaderMap::new();
    headers.insert("x-source", "not-a-real-source".parse().unwrap());

    let result = ingest_metrics(
        axum::extract::State(state),
        headers,
        encoded_metrics_request(),
    )
    .await;

    assert!(matches!(
        result,
        Err(Error::BadRequest(message))
            if message.contains("unknown source")
    ));
}

#[tokio::test]
async fn ingest_logs_accepts_json_content_type_payload() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let body = serde_json::json!({
        "resourceLogs": [
            {
                "scopeLogs": [
                    {
                        "logRecords": [
                            {
                                "timeUnixNano": "1700000000000000000",
                                "severityText": "INFO"
                            }
                        ]
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut headers = headers_with_source("eaig");
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());

    let response = ingest_logs(
        axum::extract::State(state),
        headers,
        Bytes::from(body.into_bytes()),
    )
    .await
    .expect("json OTLP logs payload should be accepted");

    assert_eq!(response.0, StatusCode::ACCEPTED);
    assert_eq!(response.1.0.accepted_events, 1);
}

#[tokio::test]
async fn ingest_logs_accepts_gzip_encoded_body() {
    use std::io::Write;

    use flate2::{Compression, write::GzEncoder};

    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            last_purge_cutoff: None,
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: Some(90),
    });

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&encoded_log_request())
        .expect("write should succeed");
    let compressed = encoder.finish().expect("gzip encoding should succeed");

    let mut headers = headers_with_source("eaig");
    headers.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());

    let response = ingest_logs(
        axum::extract::State(state),
        headers,
        Bytes::from(compressed),
    )
    .await
    .expect("gzip encoded OTLP logs payload should be accepted");

    assert_eq!(response.0, StatusCode::ACCEPTED);
    assert_eq!(response.1.0.accepted_events, 1);
}

#[tokio::test]
async fn ingest_endpoints_reject_missing_or_unknown_x_source_header() {
    let state = Arc::new(UsageState {
        repo: Arc::new(MockUsageRepo {
            points: vec![],
            inserted_events: 0,
            spend: None,
            truncated: false,
            last_purge_cutoff: None,
            execution_points: vec![],
            execution_truncated: false,
        }),
        bearer: support::trust_no_one_bearer(),
        scope_authority: support::refuse_everything_scope_authority(),
        ingest_auth: None,
        raw_days: None,
    });

    // Missing header
    let err = ingest_logs(
        axum::extract::State(Arc::clone(&state)),
        HeaderMap::new(),
        encoded_log_request(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::BadRequest(msg) if msg.contains("missing x-source header")));

    // Unknown source header
    let err = ingest_logs(
        axum::extract::State(state),
        headers_with_source("unknown-vendor"),
        encoded_log_request(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::BadRequest(msg) if msg.contains("unknown source")));
}

#[tokio::test]
async fn root_route_reports_a_welcome_message() {
    let response = usage_app(false)
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn healthz_ready_route_reports_unavailable_when_database_is_down() {
    let response = usage_app(false)
        .oneshot(
            Request::builder()
                .uri("/healthz/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn store_repo_insert_usage_events_is_a_noop_for_empty_batch_without_a_live_pool() {
    let repo: Arc<dyn UsageRepoTrait> = Arc::new(StoreRepo::new(lazy_pool()));

    let persisted = repo
        .insert_usage_events(&[])
        .await
        .expect("empty insert should succeed without touching the pool");

    assert_eq!(persisted, 0);
}

#[tokio::test]
async fn store_repo_query_usage_rejects_invalid_bucket_without_a_live_pool() {
    let repo: Arc<dyn UsageRepoTrait> = Arc::new(StoreRepo::new(lazy_pool()));
    let request = UsageQueryRequest {
        bucket: "1 fortnight".to_string(),
        ..base_request()
    };

    let result = repo.query_usage(&request).await;

    assert!(matches!(result, Err(Error::BadRequest(_))));
}

#[test]
fn usage_query_request_deserializes_default_bucket_and_limit() {
    let request: UsageQueryRequest = serde_json::from_value(serde_json::json!({
        "scope": "project",
        "scope_id": "proj_1",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z"
    }))
    .expect("minimal usage query request should deserialize");

    assert_eq!(request.bucket, "1 hour");
    assert_eq!(request.limit, 1_000);
}
