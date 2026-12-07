//! Needs a PostgreSQL with `ssl = on` whose certificate names only `pg.test`, reached on
//! `127.0.0.1:$DITCHDDOS_TEST_POSTGRES_TLS_PORT` as user `ditch` with password `ditch`, and the CA
//! that signed it in `$DITCHDDOS_TEST_POSTGRES_TLS_CA`, so these are `#[ignore]`d. The `tls` profile
//! of `compose.yaml` provides one (`docs/building.md`).

use ditchddos_l7::postgres_tls::{PgSslMode, PostgresUrl};
use std::path::PathBuf;

fn server() -> (String, PathBuf) {
    let port = std::env::var("DITCHDDOS_TEST_POSTGRES_TLS_PORT")
        .expect("DITCHDDOS_TEST_POSTGRES_TLS_PORT");
    let ca =
        std::env::var("DITCHDDOS_TEST_POSTGRES_TLS_CA").expect("DITCHDDOS_TEST_POSTGRES_TLS_CA");
    (port, PathBuf::from(ca))
}

/// Whether the session is encrypted, or the error that stopped it.
async fn encrypted(url: &str) -> Result<bool, String> {
    let client = PostgresUrl::parse(url)
        .map_err(|err| err.to_string())?
        .connect_spawned("test")
        .await
        .map_err(|err| err.to_string())?;
    let row = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .map_err(|err| err.to_string())?;
    Ok(row.get(0))
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_TLS_PORT and DITCHDDOS_TEST_POSTGRES_TLS_CA"]
async fn verify_full_checks_the_name_and_verify_ca_only_the_chain() {
    let (port, ca) = server();
    let ca = ca.display();

    let by_name = format!(
        "host=pg.test hostaddr=127.0.0.1 port={port} user=ditch password=ditch dbname=postgres sslmode=verify-full sslrootcert={ca}"
    );
    let by_address = format!(
        "host=127.0.0.1 port={port} user=ditch password=ditch dbname=postgres sslmode=verify-full sslrootcert={ca}"
    );
    let chain_only = format!(
        "postgres://ditch:ditch@127.0.0.1:{port}/postgres?sslmode=verify-ca&sslrootcert={ca}"
    );

    assert_eq!(encrypted(&by_name).await, Ok(true));
    assert!(
        encrypted(&by_address).await.is_err(),
        "the certificate does not name 127.0.0.1"
    );
    assert_eq!(encrypted(&chain_only).await, Ok(true));
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_TLS_PORT and DITCHDDOS_TEST_POSTGRES_TLS_CA"]
async fn an_untrusted_server_is_refused_unless_verification_is_waived() {
    let (port, _) = server();
    let other_ca = rcgen::generate_simple_self_signed(vec!["pg.test".to_string()]).expect("cert");
    let dir = tempfile::TempDir::new().expect("tempdir");
    let wrong = dir.path().join("wrong.pem");
    std::fs::write(&wrong, other_ca.cert.pem()).expect("write");

    let system_roots = format!(
        "host=pg.test hostaddr=127.0.0.1 port={port} user=ditch password=ditch dbname=postgres sslmode=verify-full"
    );
    let wrong_ca = format!(
        "host=127.0.0.1 port={port} user=ditch password=ditch dbname=postgres sslmode=verify-ca sslrootcert={}",
        wrong.display()
    );
    let require = format!("postgres://ditch:ditch@127.0.0.1:{port}/postgres?sslmode=require");

    assert!(encrypted(&system_roots).await.is_err());
    assert!(encrypted(&wrong_ca).await.is_err());
    assert_eq!(encrypted(&require).await, Ok(true));
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_TLS_PORT and DITCHDDOS_TEST_POSTGRES_TLS_CA"]
async fn loopback_prefers_tls_and_only_an_explicit_disable_turns_it_off() {
    let (port, _) = server();
    let default = format!("postgres://ditch:ditch@127.0.0.1:{port}/postgres");
    let disabled = format!("postgres://ditch:ditch@127.0.0.1:{port}/postgres?sslmode=disable");

    assert_eq!(
        PostgresUrl::parse(&default).expect("url").ssl_mode(),
        PgSslMode::Prefer
    );
    assert_eq!(encrypted(&default).await, Ok(true));
    assert_eq!(encrypted(&disabled).await, Ok(false));
}
