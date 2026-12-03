use std::{path::PathBuf, sync::Arc};

use n0_error::{AnyError, StdResultExt};
use n0_future::{
    task::{self, AbortOnDropHandle},
    time::{self, Duration},
};
use reloadable_state::Reloadable;
use rustls::{
    crypto::CryptoProvider,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_cert_file_reader::{FileReader, Format};
use rustls_cert_reloadable_resolver::{CertifiedKeyLoader, key_provider::Dyn};
use tokio_util::sync::CancellationToken;

/// The default certificate reload interval.
pub const DEFAULT_CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(60 * 60 * 24);

/// How long to wait before retrying a failed certificate reload.
const CERT_RELOAD_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Builds a [`ResolvesServerCert`] that reloads its certificate and key from disk on an interval.
///
/// Loads the PEM-encoded certificate chain from `cert_path` and the PEM-encoded private key
/// from `key_path` using `crypto_provider`'s key provider, then spawns a background task that
/// re-reads both files every `interval`. The returned resolver hands the most recently loaded
/// `CertifiedKey` to rustls for each TLS handshake, so certificate rotation takes effect without
/// restarting the server. See [`DEFAULT_CERT_RELOAD_INTERVAL`] for a sensible default.
///
/// The reload task is tied to the returned `Arc` and is aborted when the last reference is
/// dropped. A failed reload is logged and retried after at most a minute, and the previously
/// loaded certificate remains in use.
///
/// # Errors
///
/// Returns an error if the initial certificate or key load fails (for example, the files do not
/// exist, cannot be read, or cannot be parsed as PEM).
pub async fn reloading_resolver(
    crypto_provider: &CryptoProvider,
    cert_path: PathBuf,
    key_path: PathBuf,
    interval: std::time::Duration,
) -> Result<Arc<dyn ResolvesServerCert>, AnyError> {
    let key_reader = FileReader::new(key_path, Format::PEM);
    let certs_reader = FileReader::new(cert_path, Format::PEM);
    let loader = CertifiedKeyLoader {
        key_provider: Dyn(crypto_provider.key_provider),
        key_reader,
        certs_reader,
    };
    let resolver = ReloadingResolver::init(loader, interval)
        .await
        .std_context("cert loading")?;
    Ok(Arc::new(resolver))
}

/// A Certificate resolver that reloads the certificate every interval
#[derive(Debug)]
struct ReloadingResolver<Loader: Send + 'static> {
    /// The inner reloadable value.
    reloadable: Arc<Reloadable<CertifiedKey, Loader>>,
    /// The handle to the task that reloads the certificate.
    _handle: AbortOnDropHandle<()>,
}

impl<Loader> ReloadingResolver<Loader>
where
    Loader: Send + reloadable_state::core::Loader<Value = CertifiedKey> + 'static,
    Loader::Error: std::fmt::Display,
{
    /// Perform the initial load and construct the [`ReloadingResolver`].
    async fn init(loader: Loader, interval: Duration) -> Result<Self, Loader::Error> {
        let (reloadable, _) = Reloadable::init_load(loader).await?;
        let reloadable = Arc::new(reloadable);

        let cancel_token = CancellationToken::new();

        // Spawn a task to reload the certificate every interval.
        let _reloadable = reloadable.clone();
        let _cancel_token = cancel_token.clone();
        let _handle = task::spawn(async move {
            let mut interval = time::interval(interval);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        match _reloadable.reload().await {
                            Ok(_) => tracing::info!("Reloaded the certificate"),
                            Err(err) => {
                                tracing::error!("Failed to reload the certificate: {err:#}");
                                let retry = CERT_RELOAD_RETRY_INTERVAL.min(interval.period());
                                interval.reset_after(retry);
                            }
                        }
                    },
                    _ = _cancel_token.cancelled() => {
                        tracing::trace!("shutting down");
                        break;
                    }
                }
            }
        });
        let _handle = AbortOnDropHandle::new(_handle);

        Ok(Self {
            reloadable,
            _handle,
        })
    }
}

impl<Loader> ResolvesServerCert for ReloadingResolver<Loader>
where
    Loader: reloadable_state::core::Loader<Value = CertifiedKey>,
    Loader: Send,
    Loader: std::fmt::Debug,
{
    fn resolve(&self, _client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.reloadable.get())
    }
}

impl<Loader: Send> std::ops::Deref for ReloadingResolver<Loader> {
    type Target = Reloadable<CertifiedKey, Loader>;

    fn deref(&self) -> &Self::Target {
        &self.reloadable
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::PrivatePkcs8KeyDer;

    use super::*;

    #[derive(Debug)]
    struct TestLoader {
        loads: usize,
        old_key: CertifiedKey,
        renewed_key: CertifiedKey,
    }

    impl reloadable_state::core::Loader for TestLoader {
        type Value = CertifiedKey;
        type Error = std::io::Error;

        async fn load(&mut self) -> std::io::Result<CertifiedKey> {
            self.loads += 1;
            match self.loads {
                1 | 2 => Ok(self.old_key.clone()),
                3 => Err(std::io::Error::other("too many open files")),
                _ => Ok(self.renewed_key.clone()),
            }
        }
    }

    fn setup_certified_key() -> CertifiedKey {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let key = crate::tls::default_provider()
            .key_provider
            .load_private_key(key.into())
            .unwrap();
        CertifiedKey::new(vec![cert.cert.der().clone()], key)
    }

    #[tokio::test(start_paused = true)]
    async fn failed_reload_is_retried_before_next_interval() {
        let renewed_key = setup_certified_key();
        let loader = TestLoader {
            loads: 0,
            old_key: setup_certified_key(),
            renewed_key: renewed_key.clone(),
        };
        let resolver = ReloadingResolver::init(loader, DEFAULT_CERT_RELOAD_INTERVAL)
            .await
            .unwrap();

        time::sleep(DEFAULT_CERT_RELOAD_INTERVAL + Duration::from_secs(60 * 60)).await;

        assert_eq!(resolver.get().cert, renewed_key.cert);
    }
}
