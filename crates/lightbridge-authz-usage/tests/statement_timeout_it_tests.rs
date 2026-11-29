#![cfg(feature = "it-tests")]

//! The request pool carries a server-side `statement_timeout`; the background pool must not.
//!
//! The usage service feeds ONE `database.url` to both pools. The request pool is bounded so a
//! dashboard query the caller already abandoned is cancelled by Postgres instead of running on;
//! the background pool runs `REFRESH MATERIALIZED VIEW CONCURRENTLY`, which can take minutes, so a
//! timeout there would break the aggregates. These tests pin both halves, plus the behaviour that
//! the bound actually cancels a statement (SQLSTATE 57014).
//!
//! Needs a reachable Postgres in `DATABASE_URL` (the `just it-tests` contract); it fails loudly
//! when unset rather than skipping, because a skipped test is not a passing test.

use std::time::Duration;

use lightbridge_authz_core::config::Database;
use lightbridge_authz_core::db::DbPoolTrait;
use lightbridge_authz_usage_rest::{
    REQUEST_STATEMENT_TIMEOUT, build_background_pool, build_request_pool,
};
use sqlx::PgPool;

fn database() -> Database {
    Database {
        url: std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for it-tests"),
        pool_size: Some(10),
    }
}

async fn show_statement_timeout(pool: &PgPool) -> String {
    sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(pool)
        .await
        .expect("SHOW statement_timeout")
}

#[tokio::test]
async fn request_pool_connections_report_the_sixty_second_timeout() {
    assert_eq!(REQUEST_STATEMENT_TIMEOUT, Duration::from_secs(60));
    let pool = build_request_pool(&database()).await.expect("request pool");
    // Every pooled connection, not just the first one handed out.
    let mut conns = Vec::new();
    for _ in 0..2 {
        let mut conn = pool.pool().acquire().await.expect("acquire");
        let shown: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(&mut *conn)
            .await
            .expect("show");
        assert_eq!(shown, "1min");
        conns.push(conn);
    }
}

#[tokio::test]
async fn background_pool_connections_have_no_timeout() {
    let pool = build_background_pool(&database()).expect("background pool");
    assert_eq!(show_statement_timeout(&pool).await, "0");
}

#[tokio::test]
async fn request_pool_timeout_cancels_a_long_statement_but_the_background_pool_does_not() {
    use lightbridge_authz_core::db::with_statement_timeout;
    // A 200 ms bound (same mechanism as the 60 s production value) so the test is fast.
    let bounded = with_statement_timeout(
        sqlx::postgres::PgPoolOptions::new().max_connections(1),
        Duration::from_millis(200),
    )
    .connect(&database().url)
    .await
    .expect("bounded pool");
    let err = sqlx::query("SELECT pg_sleep(2)")
        .execute(&bounded)
        .await
        .expect_err("a 2 s statement must be cancelled by a 200 ms statement_timeout");
    let code = err
        .as_database_error()
        .and_then(|e| e.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("57014"), "query_canceled, got {err}");

    let background = build_background_pool(&database()).expect("background pool");
    sqlx::query("SELECT pg_sleep(0.5)")
        .execute(&background)
        .await
        .expect("the unbounded background pool runs the same statement to completion");
}
