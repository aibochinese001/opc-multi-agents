use diehao_sync_server::{build_router, spawn_maintenance, AppState, ServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  // reqwest (aws-lc-rs) + direct rustls (ring) both enable a provider;
  // pick ring explicitly or SMTP TLS panics at runtime.
  let _ = rustls::crypto::ring::default_provider().install_default();
  let bind_addr = std::env::var("BIND_ADDR")
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "0.0.0.0:8787".to_string());
  let config = ServerConfig::from_env();
  eprintln!(
    "[diehao-sync-server] starting on {} (data_dir={}, allow_register={:?})",
    bind_addr,
    config.data_dir.display(),
    config.allow_register
  );
  if let Some(token) = &config.admin_token {
    if token.chars().count() < 16 {
      eprintln!(
        "[diehao-sync-server] WARNING: ADMIN_TOKEN is shorter than 16 characters; \
         use a long random token, the admin API has no built-in rate limit"
      );
    }
  }
  let state = AppState::new(config)?;
  spawn_maintenance(state.clone());
  let app = build_router(state);
  let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
  axum::serve(listener, app).await?;
  Ok(())
}
