//! Needs `DITCHDDOS_TEST_POSTGRES_URL`, so these are `#[ignore]`d.

use ditchddos_l7::config::{ConfigCheck, ConfigEngine, DitchConfig, spawn_database_watch};
use ditchddos_l7::config_check::validate_config;
use ditchddos_l7::postgres_tls::PostgresUrl;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::mpsc;

fn database_url() -> String {
    std::env::var("DITCHDDOS_TEST_POSTGRES_URL").expect("DITCHDDOS_TEST_POSTGRES_URL")
}

async fn eventually(within: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

/// One test, because disabling the trigger would silence a concurrent one.
#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_changed_row_is_followed_by_notification_or_polling_and_only_if_valid() {
    let url = database_url();
    let node_id = format!("watch-{}", std::process::id());
    let tmp = TempDir::new().expect("tempdir");
    let path = tmp.path().join("config.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&DitchConfig {
            node_id: node_id.clone(),
            database_config_url: Some(url.clone()),
            config_poll_secs: 600,
            ..DitchConfig::default()
        })
        .expect("json"),
    )
    .expect("write");
    let engine = ConfigEngine::load_or_init(&path)
        .await
        .expect("seeds the row");

    let (applied_tx, mut applied_rx) = mpsc::unbounded_channel();
    let check: Arc<ConfigCheck> = Arc::new(validate_config);
    let watch = spawn_database_watch(engine.clone(), check, move |config| {
        let tx = applied_tx.clone();
        async move {
            let _ = tx.send(config.global_cache_max_bytes);
        }
    });
    let db = PostgresUrl::parse(&url)
        .expect("url")
        .connect_spawned("test")
        .await
        .expect("db");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let set = |path: &'static str, value: serde_json::Value| {
        let (db, node_id) = (&db, node_id.clone());
        async move {
            db.execute(
                &format!("UPDATE ditch_configs SET config_json = jsonb_set(config_json, '{{{path}}}', $1::TEXT::JSONB) WHERE node_id = $2"),
                &[&value.to_string(), &node_id],
            )
            .await
            .expect("update")
        }
    };

    set("global_cache_max_bytes", serde_json::json!(12_345)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), applied_rx.recv()).await,
        Ok(Some(12_345)),
        "a notification arrives long before the 600 s poll"
    );
    assert_eq!(engine.load().global_cache_max_bytes, 12_345);
    let on_disk: DitchConfig =
        serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
    assert_eq!(on_disk.global_cache_max_bytes, 12_345);

    set("under_attack,rate_limit_factor", serde_json::json!(5.0)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        engine.load().under_attack.rate_limit_factor,
        DitchConfig::default().under_attack.rate_limit_factor,
        "an invalid row is refused"
    );
    let restarted = ConfigEngine::load_or_init(&path)
        .await
        .expect("a node starts next to an invalid row");
    assert_eq!(restarted.load().global_cache_max_bytes, 12_345);
    assert_eq!(
        restarted.load().under_attack.rate_limit_factor,
        DitchConfig::default().under_attack.rate_limit_factor
    );
    drop(restarted);
    set("under_attack,rate_limit_factor", serde_json::json!(0.5)).await;

    let before = engine.snapshot();
    set("panel,password_hash", serde_json::json!("planted")).await;
    set(
        "cluster,api_key",
        serde_json::json!("planted-cluster-key-0123456789"),
    )
    .await;
    set("node_id", serde_json::json!("someone-else")).await;
    set("global_cache_max_bytes", serde_json::json!(4_321)).await;
    assert!(
        eventually(Duration::from_secs(3), || engine
            .load()
            .global_cache_max_bytes
            == 4_321)
        .await
    );
    let after = engine.snapshot();
    assert_eq!(
        after.panel, before.panel,
        "a row never replaces the panel credentials"
    );
    assert_eq!(after.cluster, before.cluster);
    assert_eq!(after.node_id, node_id);
    set("node_id", serde_json::json!(node_id)).await;

    set("config_poll_secs", serde_json::json!(1)).await;
    assert!(
        eventually(Duration::from_secs(3), || engine.load().config_poll_secs
            == 1)
        .await
    );
    db.batch_execute("ALTER TABLE ditch_configs DISABLE TRIGGER ditch_config_changed")
        .await
        .expect("disable");
    set("global_cache_max_bytes", serde_json::json!(777)).await;
    let polled = eventually(Duration::from_secs(5), || {
        engine.load().global_cache_max_bytes == 777
    })
    .await;
    db.batch_execute("ALTER TABLE ditch_configs ENABLE TRIGGER ditch_config_changed")
        .await
        .expect("enable");
    assert!(
        polled,
        "polling picks up a change no notification announced"
    );

    watch.abort();
    db.execute("DELETE FROM ditch_configs WHERE node_id = $1", &[&node_id])
        .await
        .expect("cleanup");
}
