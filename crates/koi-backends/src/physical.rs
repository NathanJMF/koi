//! Cross-platform Physical ADB phone backend (`docs/PLAN.md` §4.3).
//!
//! Safety invariants:
//! - Enumerates `adb devices -l`, filtering out Koi-managed Redroid and AVD emulator serials.
//! - Validates every ADB serial with [`koi_core::validate_adb_serial`].
//! - `stop` detaches cleanly ONLY — NEVER powers off, reboots, or calls `emu kill` on physical devices.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use koi_core::{
    validate_adb_serial, AdbDevice, AdbExec, BackendKind, KoiError, KoiResult, PhoneBackend,
    PhoneCreateOptions, PhoneInstance, PhoneInstanceStatus,
};

use crate::cmd::BoxFuture;

/// Returns `true` if `serial` looks like a loopback TCP ADB endpoint (`127.0.0.1:<port>` or `[::1]:<port>`).
pub fn is_loopback_tcp_serial(serial: &str) -> bool {
    let trimmed = serial.trim();
    if let Some(port_str) = trimmed.strip_prefix("127.0.0.1:") {
        return port_str.parse::<u16>().is_ok();
    }
    if let Some(port_str) = trimmed.strip_prefix("[::1]:") {
        return port_str.parse::<u16>().is_ok();
    }
    false
}

/// Returns `true` when `serial` belongs to a managed virtual device (AVD `emulator-*`,
/// registered Redroid/AVD serial, or loopback TCP Redroid endpoint).
pub fn is_managed_virtual_serial(
    serial: &str,
    managed_serials: &HashSet<String>,
    exclude_loopback_tcp: bool,
) -> bool {
    let trimmed = serial.trim();
    trimmed.starts_with("emulator-")
        || managed_serials.contains(trimmed)
        || (exclude_loopback_tcp && is_loopback_tcp_serial(trimmed))
}

#[derive(Debug, Clone)]
struct PhysicalAttachment {
    label: Option<String>,
}

/// Physical USB / remote TCP Android device [`PhoneBackend`].
pub struct PhysicalAdbBackend {
    adb: Arc<dyn AdbExec>,
    managed_virtual_serials: RwLock<HashSet<String>>,
    attached: RwLock<HashMap<String, PhysicalAttachment>>,
    exclude_loopback_tcp: bool,
}

impl PhysicalAdbBackend {
    /// Creates a new [`PhysicalAdbBackend`] filtering out `emulator-*` and loopback Redroid serials.
    pub fn new(adb: Arc<dyn AdbExec>) -> Self {
        Self {
            adb,
            managed_virtual_serials: RwLock::new(HashSet::new()),
            attached: RwLock::new(HashMap::new()),
            exclude_loopback_tcp: true,
        }
    }

    /// Registers a Koi-managed virtual serial (e.g. Redroid or AVD) so [`list`](PhoneBackend::list)
    /// excludes it from physical devices.
    pub fn register_managed_serial(&self, serial: impl Into<String>) {
        self.managed_virtual_serials
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(serial.into());
    }

    /// Unregisters a previously registered managed virtual serial.
    pub fn unregister_managed_serial(&self, serial: &str) {
        self.managed_virtual_serials
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(serial);
    }

    /// Returns `true` if `serial` is currently attached in this backend.
    pub fn is_attached(&self, serial: &str) -> bool {
        self.attached
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(serial)
    }

    /// Validates `serial`, verifies the device is online in `adb devices -l`, and marks it attached
    /// without altering device power state.
    pub async fn attach(&self, serial: &str, label: Option<&str>) -> KoiResult<PhoneInstance> {
        validate_adb_serial(serial)?;
        let devices = self.adb.devices().await?;
        let dev = devices
            .into_iter()
            .find(|d| d.serial == serial)
            .ok_or_else(|| KoiError::NotFound(format!("ADB device '{serial}' is not connected")))?;

        if dev.state != "device" {
            return Err(KoiError::BackendError(format!(
                "ADB device '{serial}' is not ready (state='{}')",
                dev.state
            )));
        }

        let clean_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        {
            let mut guard = self.attached.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                serial.to_string(),
                PhysicalAttachment {
                    label: clean_label.clone(),
                },
            );
        }

        Ok(device_to_instance(&dev, clean_label.as_deref()))
    }
}

fn device_to_instance(dev: &AdbDevice, label_override: Option<&str>) -> PhoneInstance {
    let status = match dev.state.as_str() {
        "device" => PhoneInstanceStatus::Running,
        "offline" | "unauthorized" => PhoneInstanceStatus::Error,
        _ => PhoneInstanceStatus::Stopped,
    };
    let name = label_override
        .map(str::to_string)
        .or_else(|| dev.model.clone())
        .unwrap_or_else(|| dev.serial.clone());

    PhoneInstance {
        id: dev.serial.clone(),
        name,
        backend: BackendKind::Physical,
        status,
        adb_serial: Some(dev.serial.clone()),
        profile: dev.product.clone(),
        width: None,
        height: None,
    }
}

impl PhoneBackend for PhysicalAdbBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Physical
    }

    fn create<'life0, 'async_trait>(
        &'life0 self,
        _opts: PhoneCreateOptions,
    ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(KoiError::InvalidInput(
                "physical ADB devices cannot be created; use attach instead".to_string(),
            ))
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
        Box::pin(async move { self.attach(id, None).await })
    }

    fn stop<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            validate_adb_serial(id)?;
            // Detach ONLY: never reboot, power off, or send `emu kill` to a physical device!
            self.attached
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
            Ok(())
        })
    }

    fn delete<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            validate_adb_serial(id)?;
            Err(KoiError::InvalidInput(
                "physical ADB devices cannot be deleted; use stop to detach".to_string(),
            ))
        })
    }

    fn list<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFuture<'async_trait, KoiResult<Vec<PhoneInstance>>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let devices = self.adb.devices().await?;
            let managed = self
                .managed_virtual_serials
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let attached = self
                .attached
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            let mut results = Vec::new();
            for dev in devices {
                if validate_adb_serial(&dev.serial).is_err() {
                    continue;
                }
                if is_managed_virtual_serial(&dev.serial, &managed, self.exclude_loopback_tcp) {
                    continue;
                }
                let label = attached.get(&dev.serial).and_then(|a| a.label.as_deref());
                results.push(device_to_instance(&dev, label));
            }
            Ok(results)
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
        Box::pin(async move {
            validate_adb_serial(id)?;
            let devices = self.adb.devices().await?;
            let dev = devices
                .into_iter()
                .find(|d| d.serial == id)
                .ok_or_else(|| {
                    KoiError::NotFound(format!("physical ADB device '{id}' not found"))
                })?;
            let label = self
                .attached
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(id)
                .and_then(|a| a.label.clone());
            Ok(device_to_instance(&dev, label.as_deref()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::test_support::block_on;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockPhysicalAdb {
        devices: Vec<AdbDevice>,
        power_commands_called: AtomicUsize,
    }

    impl AdbExec for MockPhysicalAdb {
        fn devices<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, KoiResult<Vec<AdbDevice>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let list = self.devices.clone();
            Box::pin(async move { Ok(list) })
        }
        fn shell<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _args: &'life2 [&'life3 str],
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            self.power_commands_called.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(String::new()) })
        }
        fn shell_raw<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _command: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.power_commands_called.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(String::new()) })
        }
        fn exec_out<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _args: &'life2 [&'life3 str],
        ) -> BoxFuture<'async_trait, KoiResult<Vec<u8>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn exec_in<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _command: &'life2 str,
            _stdin: &'life3 [u8],
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(String::new()) })
        }
        fn push<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_path: &'life2 Path,
            _remote_path: &'life3 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn forward<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_spec: &'life2 str,
            _remote_spec: &'life3 str,
        ) -> BoxFuture<'async_trait, KoiResult<u16>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(0) })
        }
        fn forward_remove<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_spec: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn install<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _apk_path: &'life2 Path,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn getprop<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _prop: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(String::new()) })
        }
        fn connect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn disconnect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn emu_kill<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.power_commands_called.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn filters_managed_redroid_and_avd_serials_and_detaches_without_power_off() {
        let adb = Arc::new(MockPhysicalAdb {
            devices: vec![
                AdbDevice {
                    serial: "emulator-5554".to_string(),
                    state: "device".to_string(),
                    product: Some("sdk_gphone64".into()),
                    model: Some("sdk".into()),
                    device: None,
                    transport_id: Some("1".into()),
                },
                AdbDevice {
                    serial: "127.0.0.1:15555".to_string(),
                    state: "device".to_string(),
                    product: Some("redroid".into()),
                    model: Some("redroid".into()),
                    device: None,
                    transport_id: Some("2".into()),
                },
                AdbDevice {
                    serial: "R5CR99999AB".to_string(),
                    state: "device".to_string(),
                    product: Some("raven".into()),
                    model: Some("Pixel_6_Pro".into()),
                    device: None,
                    transport_id: Some("3".into()),
                },
                AdbDevice {
                    serial: "bad;serial".to_string(),
                    state: "device".to_string(),
                    product: None,
                    model: None,
                    device: None,
                    transport_id: None,
                },
                AdbDevice {
                    serial: "198.51.100.42:5555".to_string(),
                    state: "device".to_string(),
                    product: None,
                    model: Some("ManagedRemote".into()),
                    device: None,
                    transport_id: Some("4".into()),
                },
            ],
            power_commands_called: AtomicUsize::new(0),
        });

        let backend = PhysicalAdbBackend::new(adb.clone());
        backend.register_managed_serial("198.51.100.42:5555");

        block_on(async {
            let list = backend.list().await.unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].id, "R5CR99999AB");
            assert_eq!(list[0].name, "Pixel_6_Pro");
            assert_eq!(list[0].status, PhoneInstanceStatus::Running);

            // Invalid serial rejected strictly.
            assert_eq!(
                backend.attach("-bad", None).await.unwrap_err().error_code(),
                "invalid_input"
            );

            // Attach & detach cleanly without calling any shell/emu_kill power command!
            let attached = backend
                .attach("R5CR99999AB", Some("Desk Pixel"))
                .await
                .unwrap();
            assert_eq!(attached.name, "Desk Pixel");
            assert!(backend.is_attached("R5CR99999AB"));

            backend.stop("R5CR99999AB").await.unwrap();
            assert!(!backend.is_attached("R5CR99999AB"));
            assert_eq!(adb.power_commands_called.load(Ordering::SeqCst), 0);
        });
    }
}
