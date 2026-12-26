//! Unified registry dispatching lifecycle operations across [`BackendKind`] implementations.

use std::collections::HashMap;
use std::sync::Arc;

use koi_core::{BackendKind, KoiError, KoiResult, PhoneBackend, PhoneCreateOptions, PhoneInstance};

/// Registry dispatching [`BackendKind::Redroid`], [`BackendKind::Avd`], and
/// [`BackendKind::Physical`] to their concrete [`PhoneBackend`] implementations.
#[derive(Default)]
pub struct BackendRegistry {
    backends: HashMap<BackendKind, Arc<dyn PhoneBackend>>,
}

impl BackendRegistry {
    /// Creates an empty [`BackendRegistry`].
    pub fn new() -> Self {
        Self {
            backends: HashMap::new(),
        }
    }

    /// Registers (or replaces) a backend under its [`PhoneBackend::kind`].
    pub fn register(&mut self, backend: Arc<dyn PhoneBackend>) {
        self.backends.insert(backend.kind(), backend);
    }

    /// Returns `true` if a backend for `kind` is registered.
    pub fn has(&self, kind: BackendKind) -> bool {
        self.backends.contains_key(&kind)
    }

    /// Returns the registered [`BackendKind`]s in deterministic order.
    pub fn registered_kinds(&self) -> Vec<BackendKind> {
        let mut kinds = Vec::new();
        for kind in [
            BackendKind::Redroid,
            BackendKind::Avd,
            BackendKind::Physical,
        ] {
            if self.backends.contains_key(&kind) {
                kinds.push(kind);
            }
        }
        kinds
    }

    /// Looks up the registered backend for `kind`.
    pub fn get(&self, kind: BackendKind) -> KoiResult<Arc<dyn PhoneBackend>> {
        self.backends.get(&kind).cloned().ok_or_else(|| {
            KoiError::NotFound(format!("phone backend '{kind:?}' is not registered"))
        })
    }

    /// Dispatches [`PhoneBackend::create`] to `kind`.
    pub async fn create(
        &self,
        kind: BackendKind,
        opts: PhoneCreateOptions,
    ) -> KoiResult<PhoneInstance> {
        self.get(kind)?.create(opts).await
    }

    /// Dispatches [`PhoneBackend::start`] to `kind`.
    pub async fn start(&self, kind: BackendKind, id: &str) -> KoiResult<PhoneInstance> {
        self.get(kind)?.start(id).await
    }

    /// Dispatches [`PhoneBackend::stop`] to `kind`.
    pub async fn stop(&self, kind: BackendKind, id: &str) -> KoiResult<()> {
        self.get(kind)?.stop(id).await
    }

    /// Dispatches [`PhoneBackend::delete`] to `kind`.
    pub async fn delete(&self, kind: BackendKind, id: &str) -> KoiResult<()> {
        self.get(kind)?.delete(id).await
    }

    /// Dispatches [`PhoneBackend::list`] to `kind`.
    pub async fn list(&self, kind: BackendKind) -> KoiResult<Vec<PhoneInstance>> {
        self.get(kind)?.list().await
    }

    /// Lists instances across all registered backends in deterministic backend order.
    pub async fn list_all(&self) -> KoiResult<Vec<PhoneInstance>> {
        let mut all = Vec::new();
        for kind in self.registered_kinds() {
            let mut items = self.get(kind)?.list().await?;
            all.append(&mut items);
        }
        Ok(all)
    }

    /// Dispatches [`PhoneBackend::status`] to `kind`.
    pub async fn status(&self, kind: BackendKind, id: &str) -> KoiResult<PhoneInstance> {
        self.get(kind)?.status(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::test_support::block_on;
    use crate::cmd::BoxFuture;
    use koi_core::PhoneInstanceStatus;

    struct StubBackend {
        kind: BackendKind,
        item_id: String,
    }

    impl PhoneBackend for StubBackend {
        fn kind(&self) -> BackendKind {
            self.kind
        }
        fn create<'life0, 'async_trait>(
            &'life0 self,
            opts: PhoneCreateOptions,
        ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let kind = self.kind;
            Box::pin(async move {
                Ok(PhoneInstance {
                    id: opts.name.clone(),
                    name: opts.name,
                    backend: kind,
                    status: PhoneInstanceStatus::Stopped,
                    adb_serial: None,
                    profile: opts.profile,
                    width: opts.width,
                    height: opts.height,
                })
            })
        }
        fn start<'life0, 'life1, 'async_trait>(
            &'life0 self,
            id: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let kind = self.kind;
            let id = id.to_string();
            Box::pin(async move {
                Ok(PhoneInstance {
                    name: id.clone(),
                    id,
                    backend: kind,
                    status: PhoneInstanceStatus::Running,
                    adb_serial: None,
                    profile: None,
                    width: None,
                    height: None,
                })
            })
        }
        fn stop<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _id: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _id: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn list<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, KoiResult<Vec<PhoneInstance>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let kind = self.kind;
            let id = self.item_id.clone();
            Box::pin(async move {
                Ok(vec![PhoneInstance {
                    name: id.clone(),
                    id,
                    backend: kind,
                    status: PhoneInstanceStatus::Running,
                    adb_serial: None,
                    profile: None,
                    width: None,
                    height: None,
                }])
            })
        }
        fn status<'life0, 'life1, 'async_trait>(
            &'life0 self,
            id: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let kind = self.kind;
            let id = id.to_string();
            Box::pin(async move {
                Ok(PhoneInstance {
                    name: id.clone(),
                    id,
                    backend: kind,
                    status: PhoneInstanceStatus::Running,
                    adb_serial: None,
                    profile: None,
                    width: None,
                    height: None,
                })
            })
        }
    }

    #[test]
    fn dispatches_by_backend_kind_and_lists_all() {
        let mut reg = BackendRegistry::new();
        reg.register(Arc::new(StubBackend {
            kind: BackendKind::Redroid,
            item_id: "r1".to_string(),
        }));
        reg.register(Arc::new(StubBackend {
            kind: BackendKind::Physical,
            item_id: "p1".to_string(),
        }));

        assert!(reg.has(BackendKind::Redroid));
        assert!(!reg.has(BackendKind::Avd));
        assert!(reg.has(BackendKind::Physical));
        assert_eq!(
            reg.registered_kinds(),
            vec![BackendKind::Redroid, BackendKind::Physical]
        );

        block_on(async {
            let err = reg.get(BackendKind::Avd).err().unwrap();
            assert_eq!(err.error_code(), "not_found");

            let all = reg.list_all().await.unwrap();
            assert_eq!(all.len(), 2);
            assert_eq!(all[0].id, "r1");
            assert_eq!(all[1].id, "p1");

            let st = reg.status(BackendKind::Redroid, "r1").await.unwrap();
            assert_eq!(st.backend, BackendKind::Redroid);
        });
    }
}
