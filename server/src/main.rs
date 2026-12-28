use kagelin_server::{
    AppState,
    auth::{AuthGuard, RateLimiter, apply_env_password_reset_if_needed},
    build_app,
    db::Database,
    push::PushScheduler,
    secrets::load_or_create_secrets,
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;

async fn run_healthcheck(host: &str, port: u16) -> i32 {
    let target = if host == "::1" || host == "::" {
        format!("http://[::1]:{port}/healthz")
    } else {
        format!("http://127.0.0.1:{port}/healthz")
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return 1;
    };
    match client.get(&target).send().await {
        Ok(res) if res.status().is_success() => 0,
        _ => 1,
    }
}

fn run_check_db(path: &str) -> i32 {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .or_else(|_| {
                rusqlite::Connection::open_with_flags(
                    format!("file:{path}?immutable=1"),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_URI,
                )
            });
    match conn.and_then(|c| c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))) {
        Ok(s) => {
            println!("PRAGMA integrity_check: {s}");
            if s == "ok" { 0 } else { 1 }
        }
        Err(err) => {
            eprintln!("PRAGMA integrity_check failed: {err}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".into());

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--healthcheck") {
        std::process::exit(run_healthcheck(&host, port).await);
    }
    if let Some(pos) = args.iter().position(|a| a == "--check-db") {
        let path = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("/data/kagelin.db");
        std::process::exit(run_check_db(path));
    }

    let data_dir = std::env::var("KAGELIN_DATA_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "/data".into());
    let db_path = std::env::var("KAGELIN_DB_PATH")
        .unwrap_or_else(|_| format!("{}/kagelin.db", data_dir.trim_end_matches('/')));
    let secrets_path = std::env::var("KAGELIN_SECRETS_PATH")
        .unwrap_or_else(|_| format!("{}/secrets.json", data_dir.trim_end_matches('/')));
    let trust_proxy = std::env::var("KAGELIN_TRUST_PROXY")
        .map(|v| v == "true")
        .unwrap_or(false);
    let reset_pw = std::env::var("KAGELIN_RESET_OWNER_PASSWORD").ok();
    let reset_active = reset_pw
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    let static_dir = std::env::var("KAGELIN_STATIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./out"));
    let static_dir = if Path::new(&static_dir).is_dir() {
        Some(static_dir)
    } else {
        None
    };

    let db = Arc::new(Database::open(&db_path).expect("failed to open SQLite database"));
    let secrets =
        Arc::new(load_or_create_secrets(&secrets_path).expect("failed to load server secrets"));
    let auth_guard = Arc::new(AuthGuard::new());
    let rate_limiter = Arc::new(RateLimiter::new());

    match apply_env_password_reset_if_needed(
        &db,
        &auth_guard,
        reset_pw.as_deref(),
        &secrets.credential_enc_key,
    )
    .await
    {
        Ok((_, true)) => {
            eprintln!(
                "[selfhosted] Owner password reset via KAGELIN_RESET_OWNER_PASSWORD. Remove this env var and restart."
            );
        }
        Ok((_, false)) => {}
        Err(err) => {
            eprintln!("[selfhosted] Failed to apply KAGELIN_RESET_OWNER_PASSWORD: {err:?}");
            std::process::exit(1);
        }
    }

    let push_scheduler = Arc::new(PushScheduler::new(db.clone(), secrets.clone()));
    let (shutdown_tx, mut shutdown_rx_push) = tokio::sync::watch::channel(false);
    let mut shutdown_rx_ckpt = shutdown_tx.subscribe();

    let sched_bg = push_scheduler.clone();
    let push_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => sched_bg.tick().await,
                _ = shutdown_rx_push.changed() => break,
            }
        }
    });

    let db_ckpt = db.clone();
    let ckpt_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
        interval.tick().await;
        let mut snapshot = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            tokio::select! {
                _ = interval.tick() => db_ckpt.checkpoint_passive(),
                _ = snapshot.tick() => db_ckpt.snapshot(),
                _ = shutdown_rx_ckpt.changed() => break,
            }
        }
    });

    let state = Arc::new(AppState {
        db: db.clone(),
        secrets,
        push_scheduler,
        auth_guard,
        rate_limiter,
        version: env!("CARGO_PKG_VERSION").to_string(),
        static_dir,
        trust_proxy,
        reset_password_env_active: reset_active,
    });

    let app = build_app(state);
    let listener = TcpListener::bind((host.as_str(), port))
        .await
        .expect("failed to bind TCP listener");
    let local_addr = listener.local_addr().ok();
    eprintln!(
        "[selfhosted] Kagelin Rust server listening on http://{}",
        local_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{host}:{port}"))
    );

    let shutdown_tx_sig = shutdown_tx.clone();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
        let _ = shutdown_tx_sig.send(true);
    });

    if let Err(err) = server.await {
        eprintln!("[selfhosted] server error: {err}");
    }
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = push_handle.await;
        let _ = ckpt_handle.await;
    })
    .await;
    db.checkpoint_truncate();
}
