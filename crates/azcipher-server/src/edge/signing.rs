//! One digest per Unix stream. EOF frames both directions.

use crate::error::{Failure, Outcome};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

pub(crate) struct Socket {
    path: PathBuf,
    slots: Semaphore,
}

impl Socket {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            slots: Semaphore::new(4),
        }
    }

    pub(crate) async fn sign(&self, hash: &[u8], size: usize) -> Outcome<Vec<u8>> {
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Failure::Internal("external signer busy"))?;
        let mut signature = vec![0; size];
        let exchange = async {
            let mut stream = UnixStream::connect(&self.path).await?;
            stream.write_all(hash).await?;
            stream.shutdown().await?;
            stream.read_exact(&mut signature).await?;
            stream.read(&mut [0]).await
        };
        let extra = tokio::time::timeout(Duration::from_secs(3), exchange)
            .await
            .map_err(|_| Failure::Internal("external signer timeout"))?
            .map_err(|_| Failure::Internal("external signer unavailable"))?;
        if extra != 0 {
            return Err(Failure::Internal("invalid external signature length"));
        }
        Ok(signature)
    }
}
