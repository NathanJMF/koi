//! Android phone lifecycle backends (Redroid Docker, AVD, Physical ADB) and unified [`BackendRegistry`].

pub mod avd;
pub mod cmd;
pub mod physical;
pub mod redroid;
pub mod registry;

pub use avd::{
    allocate_even_console_port, avd_name, build_avdmanager_create_args, build_emulator_launch_args,
    discover_android_sdk, discover_android_sdk_from, locate_sdk_binaries, parse_avd_id,
    parse_emulator_serial_port, AndroidSdkPaths, AvdBackend, AvdConfig, AvdGpuMode,
    AVD_NAME_PREFIX, DEFAULT_AVD_CONSOLE_PORT_START, DEFAULT_AVD_SYSTEM_IMAGE,
    MAX_AVD_CONSOLE_PORT,
};
pub use cmd::{
    slugify_phone_id, validate_phone_id, BoxFuture, ChildProcess, CommandOutput, CommandRunner,
    StdChildProcess, StdCommandRunner,
};
pub use physical::{is_loopback_tcp_serial, is_managed_virtual_serial, PhysicalAdbBackend};
pub use redroid::{
    allocate_loopback_adb_port, build_docker_create_args, container_name, parse_docker_ps_lines,
    resolve_redroid_image, volume_name, BinderfsCheck, RedroidBackend, RedroidConfig,
    RedroidCreateSpec, BINDERFS_CONTROL_PATH, DEFAULT_REDROID_ADB_PORT_START, DEFAULT_REDROID_DPI,
    DEFAULT_REDROID_FPS, DEFAULT_REDROID_HEIGHT, DEFAULT_REDROID_WIDTH, REDROID_CONTAINER_PREFIX,
    REDROID_KEEP_AWAKE_COMMANDS,
};
pub use registry::BackendRegistry;
