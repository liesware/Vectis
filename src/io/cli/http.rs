use crate::core::config_loader::ConfigLoader;
use crate::core::{config, files, storage::StorageState, validation};
use crate::error::DynError;
use crate::io::cli::{config_editor, help_catalog, init};
use crate::ops;
use reqwest::{Method, Url};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const PROGRAM_NAME: &str = "vectis";
static ATOMIC_WRITE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

type CommandFuture<'a> = Pin<Box<dyn Future<Output = Result<(), DynError>> + 'a>>;
type CommandHandler = for<'a> fn(&'a ConfigLoader, Vec<String>, OutputFormat) -> CommandFuture<'a>;

struct HttpCommand {
    name: &'static str,
    handler: CommandHandler,
}

struct ConfigCommand {
    name: &'static str,
    handler: CommandHandler,
}

macro_rules! boxed_command {
    ($wrapper:ident, $handler:path) => {
        fn $wrapper(
            loader: &ConfigLoader,
            args: Vec<String>,
            output: OutputFormat,
        ) -> CommandFuture<'_> {
            Box::pin($handler(loader, args, output))
        }
    };
}

const HTTP_COMMANDS: &[HttpCommand] = &[
    HttpCommand::new("health", command_health),
    HttpCommand::new("test", command_test),
    HttpCommand::new("keys", command_keys),
    HttpCommand::new("lifecycle", command_lifecycle),
    HttpCommand::new("routes", command_routes),
    HttpCommand::new("remote-routes", command_remote_routes),
    HttpCommand::new("permissions", command_permissions),
    HttpCommand::new("config", command_config),
    HttpCommand::new("pub", command_pub),
    HttpCommand::new("sign", command_sign),
    HttpCommand::new("fpe", command_fpe),
    HttpCommand::new("token", command_token),
    HttpCommand::new("subject", command_subject),
    HttpCommand::new("mac", command_mac),
    HttpCommand::new("index", command_index),
    HttpCommand::new("mask", command_mask),
    HttpCommand::new("commit", command_commit),
    HttpCommand::new("shares", command_shares),
    HttpCommand::new("time", command_time),
    HttpCommand::new("message", command_message),
    HttpCommand::new("symmetric", command_symmetric),
];

const CONFIG_COMMANDS: &[ConfigCommand] = &[
    ConfigCommand::new("init", config_command_init),
    ConfigCommand::new("validate", config_command_validate),
    ConfigCommand::new("sign", config_command_sign),
    ConfigCommand::new("list", config_command_list),
    ConfigCommand::new("reload", config_command_reload),
    ConfigCommand::new("routes", config_command_routes),
    ConfigCommand::new("remote-routes", config_command_remote_routes),
    ConfigCommand::new("permissions", config_command_permissions),
    ConfigCommand::new("fpe", config_command_fpe),
    ConfigCommand::new("token", config_command_token),
    ConfigCommand::new("token-deterministic", config_command_token_deterministic),
    ConfigCommand::new("mac", config_command_mac),
    ConfigCommand::new("masking", config_command_masking),
    ConfigCommand::new("commitment", config_command_commitment),
    ConfigCommand::new("sharing", config_command_sharing),
    ConfigCommand::new("time", config_command_time),
];

impl HttpCommand {
    const fn new(name: &'static str, handler: CommandHandler) -> Self {
        Self { name, handler }
    }
}

impl ConfigCommand {
    const fn new(name: &'static str, handler: CommandHandler) -> Self {
        Self { name, handler }
    }
}

pub struct PreparedCommand {
    action: PreparedAction,
}

enum PreparedAction {
    Help(Vec<String>),
    Execute {
        command: &'static HttpCommand,
        args: Vec<String>,
        output: OutputFormat,
    },
    Drop(super::key_drop::PreparedDrop),
}

impl PreparedCommand {
    pub fn parse(command: &str, args: Vec<String>) -> Result<Self, DynError> {
        if let Some(path) = help_request_path(command, &args) {
            return Ok(Self {
                action: PreparedAction::Help(path.into_iter().map(str::to_owned).collect()),
            });
        }
        let (output, args) = parse_output_option(args)?;
        let command = find_http_command(command)
            .ok_or_else(|| invalid_input(format!("unknown command: {command}")))?;
        let action = if command.name == "keys" && args.first().is_some_and(|arg| arg == "drop") {
            PreparedAction::Drop(super::key_drop::PreparedDrop::parse(&args[1..], output)?)
        } else {
            PreparedAction::Execute {
                command,
                args,
                output,
            }
        };
        Ok(Self { action })
    }

    pub fn before_logging(&self, loader: &ConfigLoader) -> Result<(), DynError> {
        if let PreparedAction::Drop(drop) = &self.action {
            drop.before_logging(loader)?;
        }
        Ok(())
    }

    pub async fn run(self, loader: &ConfigLoader) -> Result<(), DynError> {
        match self.action {
            PreparedAction::Help(path) => {
                print_help_path(&path.iter().map(String::as_str).collect::<Vec<_>>());
                Ok(())
            }
            PreparedAction::Execute {
                command,
                args,
                output,
            } => (command.handler)(loader, args, output).await,
            PreparedAction::Drop(drop) => super::key_drop::run(loader, drop).await,
        }
    }
}

pub fn print_help(command: &str) {
    print_help_path(&[command]);
}

pub fn print_help_path(path: &[&str]) {
    print!("{}", help_catalog::render_help_path(path));
}

pub fn root_help_command_names() -> &'static [&'static str] {
    help_catalog::EXECUTABLE_COMMANDS
}

pub fn http_help_command_names() -> &'static [&'static str] {
    help_catalog::HTTP_COMMANDS
}

pub fn has_help_path(path: &[&str]) -> bool {
    help_catalog::command_help_path(path).is_some()
}

#[derive(Clone, Copy)]
pub(super) enum OutputFormat {
    Json,
    Yaml,
}

fn find_http_command(name: &str) -> Option<&'static HttpCommand> {
    debug_assert_eq!(
        HTTP_COMMANDS.len(),
        help_catalog::HTTP_COMMANDS.len(),
        "HTTP dispatch table and help catalog command counts must match"
    );
    HTTP_COMMANDS.iter().find(|command| command.name == name)
}

fn find_config_command(name: &str) -> Option<&'static ConfigCommand> {
    debug_assert_eq!(
        CONFIG_COMMANDS.len(),
        help_catalog::CONFIG_COMMANDS.len(),
        "config dispatch table and help catalog command counts must match"
    );
    CONFIG_COMMANDS.iter().find(|command| command.name == name)
}

boxed_command!(command_health, run_health);
boxed_command!(command_test, run_test);
boxed_command!(command_keys, run_keys);
boxed_command!(command_lifecycle, run_lifecycle);
boxed_command!(command_routes, run_routes);
boxed_command!(command_remote_routes, run_remote_routes);
boxed_command!(command_permissions, run_permissions);
boxed_command!(command_config, run_config);
boxed_command!(command_pub, run_pub);
boxed_command!(command_sign, run_sign);
boxed_command!(command_fpe, run_fpe);
boxed_command!(command_token, run_token);
boxed_command!(command_subject, run_subject);
boxed_command!(command_mac, run_mac);
boxed_command!(command_index, run_index);
boxed_command!(command_mask, run_mask);
boxed_command!(command_commit, run_commit);
boxed_command!(command_shares, run_shares);
boxed_command!(command_time, run_time);
boxed_command!(command_message, run_message);
boxed_command!(command_symmetric, run_symmetric);

fn config_command_init(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> CommandFuture<'_> {
    Box::pin(async move {
        expect_no_args(&args, "config init")?;
        config_editor::init_config(loader, output)
    })
}

fn config_command_sign(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> CommandFuture<'_> {
    Box::pin(async move {
        expect_no_args(&args, "config sign")?;
        run_config_sign(loader, output).await
    })
}

fn config_command_validate(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> CommandFuture<'_> {
    Box::pin(async move {
        expect_no_args(&args, "config validate")?;
        run_config_validate(loader, output).await
    })
}

fn config_command_list(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> CommandFuture<'_> {
    Box::pin(async move {
        expect_no_args(&args, "config list")?;
        run_config_list(loader, output)
    })
}

fn config_command_reload(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> CommandFuture<'_> {
    Box::pin(async move {
        expect_no_args(&args, "config reload")?;
        let client = CliHttpClient::from_config(loader)?;
        client
            .send(Method::POST, "/config/reload", true, None, output)
            .await
    })
}

boxed_command!(config_command_routes, config_editor::run_routes);
boxed_command!(
    config_command_remote_routes,
    config_editor::run_remote_routes
);
boxed_command!(config_command_permissions, config_editor::run_permissions);
boxed_command!(config_command_fpe, config_editor::run_config_fpe);
boxed_command!(config_command_token, config_editor::run_config_token);
boxed_command!(
    config_command_token_deterministic,
    config_editor::run_config_token_deterministic
);
boxed_command!(config_command_mac, config_editor::run_config_mac);
boxed_command!(config_command_masking, config_editor::run_config_masking);
boxed_command!(
    config_command_commitment,
    config_editor::run_config_commitment
);
boxed_command!(config_command_sharing, config_editor::run_config_sharing);
boxed_command!(config_command_time, config_editor::run_config_time);

async fn run_health(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let target = expect_one(args, "health target")?;
    validation::validate_allowed_value("health target", &target, &["startup", "live", "ready"])?;

    let client = CliHttpClient::from_config(loader)?;
    client
        .send(
            Method::GET,
            &format!("/healthz/{target}"),
            false,
            None,
            output,
        )
        .await
}

async fn run_test(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let target = expect_one(args, "test target")?;
    let path = if target == "init" {
        String::from("/self-test/init")
    } else {
        validate_kid("kid", &target)?;
        format!("/self-test/keys/{target}")
    };

    let client = CliHttpClient::from_config(loader)?;
    client.send(Method::GET, &path, true, None, output).await
}

async fn run_keys(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "keys command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "list" => {
            expect_no_args(&rest, "keys list")?;
            client.send(Method::GET, "/keys", false, None, output).await
        }
        "reload" => {
            expect_no_args(&rest, "keys reload")?;
            client
                .send(Method::POST, "/keys/reload", true, None, output)
                .await
        }
        "properties" => {
            let path = if rest.is_empty() {
                String::from("/keys/properties")
            } else {
                let kid = expect_one(rest, "kid")?;
                validate_kid("kid", &kid)?;
                format!("/keys/properties/{kid}")
            };
            client.send(Method::GET, &path, true, None, output).await
        }
        "create" => {
            let body = parse_keys_create_body(rest)?;
            client
                .send(Method::POST, "/keys", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!("unknown keys command: {subcommand}"))),
    }
}

async fn run_lifecycle(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (kid, rest) = split_positional_arg(args, "kid", "lifecycle")?;
    validate_kid("kid", &kid)?;
    let body = parse_lifecycle_body(rest)?;

    let client = CliHttpClient::from_config(loader)?;
    client
        .send(
            Method::POST,
            &format!("/lifecycle/{kid}"),
            true,
            Some(body),
            output,
        )
        .await
}

async fn run_routes(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "routes command")?;
    expect_no_args(&rest, &format!("routes {subcommand}"))?;
    let client = CliHttpClient::from_config(loader)?;
    match subcommand.as_str() {
        "list" => {
            client
                .send(Method::GET, "/routes", true, None, output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown routes command: {subcommand}"
        ))),
    }
}

async fn run_remote_routes(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "remote-routes command")?;
    expect_no_args(&rest, &format!("remote-routes {subcommand}"))?;
    let client = CliHttpClient::from_config(loader)?;
    match subcommand.as_str() {
        "list" => {
            client
                .send(Method::GET, "/remote-routes", true, None, output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown remote-routes command: {subcommand}"
        ))),
    }
}

async fn run_permissions(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "permissions command")?;
    expect_no_args(&rest, &format!("permissions {subcommand}"))?;
    let client = CliHttpClient::from_config(loader)?;
    match subcommand.as_str() {
        "list" => {
            client
                .send(Method::GET, "/permissions", true, None, output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown permissions command: {subcommand}"
        ))),
    }
}

async fn run_config(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "config command")?;
    let command = find_config_command(&subcommand)
        .ok_or_else(|| invalid_input(format!("unknown config command: {subcommand}")))?;
    (command.handler)(loader, rest, output).await
}

#[derive(Serialize)]
struct ConfigValidationOutput {
    status: &'static str,
    config_path: String,
    keys_loaded: usize,
    routes_loaded: usize,
    remote_routes_loaded: usize,
    clients_loaded: usize,
    fpe_profiles_loaded: usize,
    tokenization_profiles_loaded: usize,
    mac_profiles_loaded: usize,
    masking_profiles_loaded: usize,
    commitment_profiles_loaded: usize,
    sharing_profiles_loaded: usize,
}

async fn validate_config_for_local_node(
    loader: &ConfigLoader,
) -> Result<
    (
        config::NodeConfigSettings,
        ops::init::ValidatedInitState,
        String,
        ConfigValidationOutput,
    ),
    DynError,
> {
    let config = config::node_config(loader)?;
    let init_state = init::load_init_state(loader)?;
    let config_content = crate::core::config_file::read_config_file(&config.local.config_path)
        .map_err(|err| {
            config.local.origins.origin("VECTIS_CONFIG_PATH").context(
                "could not read config file",
                err.as_ref(),
                crate::error::ConfigErrorCategory::Internal,
            )
        })?;
    let internal_keys = std::sync::Arc::new(zeroize::Zeroizing::new(
        ops::internal_keys::InternalDerivedKeysState::from_init_state(&init_state)?,
    ));
    let storage =
        StorageState::from_config_with_origins(&config.storage, &config.local.origins).await?;
    let keys_load = ops::keys::load_keys_db_state(&storage, &internal_keys).await?;
    let (keys_db_state, _) = keys_load.into_parts();
    let config_state = crate::core::config_file::validate_config_content(
        &config_content,
        &config.local,
        |kid| keys_db_state.contains_id(kid),
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "fpe profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::fpe::derive_fpe_key_for_profile(
                loaded_key.keys().symmetric().key_hex(),
                request,
            )
        },
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "tokenization profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::tokenization::derive_tokenization_keys(
                loaded_key.keys().symmetric().key_hex(),
                loaded_key.keys().symmetric().variant(),
                request,
            )
        },
        |kid| {
            let loaded_key = keys_db_state.get(kid).ok_or_else(|| {
                invalid_input(format!(
                    "mac profile references kid not loaded in memory: {kid}"
                ))
            })?;
            Ok(loaded_key.key_material().hash_variant().to_string())
        },
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "mac profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::mac::derive_mac_key_for_profile(
                loaded_key.keys().symmetric().key_hex(),
                request,
            )
        },
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "commitment profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::commitments::derive_commitment_key_for_profile(
                loaded_key.keys().symmetric().key_hex(),
                request,
            )
        },
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "sharing profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::sharing::derive_sharing_key_for_profile(
                loaded_key.keys().symmetric().key_hex(),
                request,
            )
        },
        |request| {
            let loaded_key = keys_db_state.get(request.kid).ok_or_else(|| {
                invalid_input(format!(
                    "fpe profile references kid not loaded in memory: {}",
                    request.kid
                ))
            })?;
            crate::core::fpe::derive_fpe_auth_key_for_profile(
                loaded_key.keys().symmetric().key_hex(),
                request,
            )
        },
        |request| {
            let key = keys_db_state.get(request.kid).ok_or_else(|| {
                crate::error::invalid_input("deterministic token profile kid is not loaded")
            })?;
            crate::core::deterministic_tokenization::derive_profile_key(
                key.keys().symmetric().key_hex(),
                request,
            )
        },
    )?;
    let output = ConfigValidationOutput {
        status: "valid",
        config_path: config.local.config_path.display().to_string(),
        keys_loaded: keys_db_state.len(),
        routes_loaded: config_state.routes.len(),
        remote_routes_loaded: config_state.remote_routes.len(),
        clients_loaded: config_state.permissions.len(),
        fpe_profiles_loaded: config_state.fpe_profiles.len(),
        tokenization_profiles_loaded: config_state.tokenization_profiles.len(),
        mac_profiles_loaded: config_state.mac_profiles.len(),
        masking_profiles_loaded: config_state.masking_profiles.len(),
        commitment_profiles_loaded: config_state.commitment_profiles.len(),
        sharing_profiles_loaded: config_state.sharing_profiles.len(),
    };

    Ok((config, init_state, config_content, output))
}

async fn run_config_validate(loader: &ConfigLoader, output: OutputFormat) -> Result<(), DynError> {
    let (_, _, _, validation) = validate_config_for_local_node(loader).await?;

    print_response(&serde_json::to_string(&validation)?, output)
}

async fn run_config_sign(loader: &ConfigLoader, output: OutputFormat) -> Result<(), DynError> {
    let (config, init_state, config_content, validation) =
        validate_config_for_local_node(loader).await?;
    let token =
        ops::sign::sign_config_file(&init_state, &config.local.config_path, &config_content)?;
    let config_sign_path = crate::core::config_file::config_signature_path(
        &config.local.config_path,
        &config.local.config_sign_path,
    );
    let token_json = serde_json::to_string_pretty(&token)?;
    write_file_atomically(&config_sign_path, &token_json).map_err(|err| {
        config
            .local
            .origins
            .origin("VECTIS_CONFIG_SIGN_PATH")
            .context(
                "could not write config signature file",
                err.as_ref(),
                crate::error::ConfigErrorCategory::Internal,
            )
    })?;

    print_response(
        &serde_json::to_string(&json!({
            "status": "updated",
            "config_path": config.local.config_path.display().to_string(),
            "config_sign_path": config_sign_path.display().to_string(),
            "keys_loaded": validation.keys_loaded,
            "routes_loaded": validation.routes_loaded,
            "remote_routes_loaded": validation.remote_routes_loaded,
            "clients_loaded": validation.clients_loaded,
            "fpe_profiles_loaded": validation.fpe_profiles_loaded,
            "tokenization_profiles_loaded": validation.tokenization_profiles_loaded,
            "mac_profiles_loaded": validation.mac_profiles_loaded,
            "masking_profiles_loaded": validation.masking_profiles_loaded,
            "commitment_profiles_loaded": validation.commitment_profiles_loaded,
            "sharing_profiles_loaded": validation.sharing_profiles_loaded,
        }))?,
        output,
    )
}

pub(super) fn write_file_atomically(path: &Path, content: &str) -> Result<(), DynError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| crate::error::invalid_input("config file path must name a file"))?;
    let suffix = ATOMIC_WRITE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary_path = parent.join(format!(
        ".{}.{}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        suffix,
    ));
    let write_result = (|| -> Result<(), DynError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary_path, path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    write_result
}

fn run_config_list(loader: &ConfigLoader, output: OutputFormat) -> Result<(), DynError> {
    let path = config::configured_path(loader, "VECTIS_CONFIG_PATH")?;
    let config_content = crate::core::config_file::read_config_file(&path).map_err(|err| {
        loader.origins().origin("VECTIS_CONFIG_PATH").context(
            "could not read config file",
            err.as_ref(),
            crate::error::ConfigErrorCategory::Internal,
        )
    })?;
    let value: Value = serde_json::from_str(&config_content).map_err(|error| {
        crate::error::invalid_json_input("config file must be valid JSON", &error)
    })?;

    print_response(&serde_json::to_string(&value)?, output)
}

async fn run_pub(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let kid = expect_one(args, "kid")?;
    validate_kid("kid", &kid)?;

    let client = CliHttpClient::from_config(loader)?;
    client
        .send(Method::GET, &format!("/pub/{kid}"), false, None, output)
        .await
}

async fn run_sign(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "sign command or kid")?;
    let client = CliHttpClient::from_config(loader)?;

    if subcommand == "verify" {
        let body = parse_json_source(rest)?;
        return client
            .send(
                Method::POST,
                "/sign/verification",
                false,
                Some(body),
                output,
            )
            .await;
    }

    validate_kid("kid", &subcommand)?;
    let body = parse_json_source(rest)?;
    client
        .send(
            Method::POST,
            &format!("/sign/{subcommand}"),
            true,
            Some(body),
            output,
        )
        .await
}

async fn run_fpe(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (method, path, body) = fpe_request(args)?;
    CliHttpClient::from_config(loader)?
        .send(method, &path, true, Some(body), output)
        .await
}

fn fpe_request(args: Vec<String>) -> Result<(Method, String, Value), DynError> {
    let (subcommand, rest) = split_subcommand(args, "fpe command")?;

    match subcommand.as_str() {
        "encrypt" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "fpe encrypt")?;
            validate_kid("kid", &kid)?;
            let (subject, rest) = parse_subject_option(rest, "fpe encrypt")?;
            let body = parse_json_source(rest)?;
            let mut path = format!("/fpe/encrypt/{kid}");
            if let Some(subject) = subject {
                path.push_str(&format!("/subject/{subject}"));
            }
            Ok((Method::POST, path, body))
        }
        "decrypt" => {
            if rest.iter().any(|arg| arg == "--subject") {
                return Err(invalid_input(
                    "--subject is not accepted for fpe decrypt; include subject in JSON",
                ));
            }
            let body = parse_json_source(rest)?;
            Ok((Method::POST, "/fpe/decrypt".to_owned(), body))
        }
        _ => Err(invalid_input(format!("unknown fpe command: {subcommand}"))),
    }
}

async fn run_token(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (method, path, body) = token_request(args)?;
    CliHttpClient::from_config(loader)?
        .send(method, &path, true, body, output)
        .await
}

fn token_request(args: Vec<String>) -> Result<(Method, String, Option<Value>), DynError> {
    let (subcommand, rest) = split_subcommand(args, "token command")?;
    if subcommand == "deterministic" {
        let (command, rest) = split_subcommand(rest, "token deterministic command")?;
        if !matches!(
            command.as_str(),
            "encode" | "encode-batch" | "decode" | "decode-batch"
        ) {
            return Err(invalid_input("unknown token deterministic command"));
        }
        let (method, path, body) = token_request([vec![command], rest].concat())?;
        return Ok((
            method,
            path.replacen("/token/", "/token/deterministic/", 1),
            body,
        ));
    }
    match subcommand.as_str() {
        "encode" | "encode-batch" => {
            let command = format!("token {subcommand}");
            let (kid, rest) = split_positional_arg(rest, "kid", &command)?;
            validate_kid("kid", &kid)?;
            let (subject, rest) = parse_subject_option(rest, &command)?;
            let body = parse_json_source(rest)?;
            let batch = if subcommand == "encode-batch" {
                "/batch"
            } else {
                ""
            };
            let mut path = format!("/token/encode{batch}/{kid}");
            if let Some(subject) = subject {
                path.push_str(&format!("/subject/{subject}"));
            }
            Ok((Method::POST, path, Some(body)))
        }
        "decode" | "decode-batch" | "delete" => {
            if rest.iter().any(|arg| arg == "--subject") {
                return Err(invalid_input(format!(
                    "--subject is not accepted for token {subcommand}"
                )));
            }
            let body = parse_json_source(rest)?;
            let path = match subcommand.as_str() {
                "decode-batch" => "/token/decode/batch",
                "delete" => "/token/delete",
                _ => "/token/decode",
            };
            Ok((Method::POST, path.to_owned(), Some(body)))
        }
        _ => Err(invalid_input(format!(
            "unknown token command: {subcommand}"
        ))),
    }
}

#[cfg(test)]
mod deterministic_token_tests {
    use super::*;
    #[test]
    fn routes_and_invalid_commands() {
        let kid = "a".repeat(64);
        let subject = "b".repeat(64);
        for (command, suffix) in [("encode", "encode"), ("encode-batch", "encode/batch")] {
            let args = vec![
                "deterministic".to_owned(),
                command.to_owned(),
                kid.clone(),
                "--subject".to_owned(),
                subject.clone(),
                "--json".to_owned(),
                "{}".to_owned(),
            ];
            let (_, path, _) = token_request(args).unwrap();
            assert_eq!(
                path,
                format!("/token/deterministic/{suffix}/{kid}/subject/{subject}")
            );
        }
        for (command, path) in [
            ("decode", "/token/deterministic/decode"),
            ("decode-batch", "/token/deterministic/decode/batch"),
        ] {
            let (_, actual, _) = token_request(vec![
                "deterministic".into(),
                command.into(),
                "--json".into(),
                "{}".into(),
            ])
            .unwrap();
            assert_eq!(actual, path);
        }
        assert!(
            token_request(vec![
                "deterministic".into(),
                "delete".into(),
                "--json".into(),
                "{}".into()
            ])
            .is_err()
        );
    }
}

fn parse_subject_option(
    args: Vec<String>,
    command: &str,
) -> Result<(Option<String>, Vec<String>), DynError> {
    let mut subject = None;
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--subject" {
            if subject.is_some() {
                return Err(invalid_input("--subject may only be specified once"));
            }
            let value = next_flag_value(&args, index, "--subject")?;
            crate::core::subjects::validate_subject(value)?;
            subject = Some(value.to_owned());
            index += 2;
        } else if matches!(args[index].as_str(), "--json" | "--file") {
            let value = next_flag_value(&args, index, &args[index])?;
            rest.extend([args[index].clone(), value.to_owned()]);
            index += 2;
        } else {
            return Err(invalid_input(format!("unknown {command} option")));
        }
    }
    Ok((subject, rest))
}

async fn run_subject(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (method, path, body) = subject_request(args)?;
    CliHttpClient::from_config(loader)?
        .send(method, &path, true, body, output)
        .await
}

fn subject_request(args: Vec<String>) -> Result<(Method, String, Option<Value>), DynError> {
    let (command, args) = split_subcommand(args, "subject command")?;
    let (kid, args) = split_positional_arg(args, "kid", "subject")?;
    validate_kid("kid", &kid)?;
    match command.as_str() {
        "create" => Ok((
            Method::POST,
            format!("/subject/{kid}"),
            Some(parse_json_source(args)?),
        )),
        "delete" => {
            let (subject, args) = split_positional_arg(args, "subject", "subject delete")?;
            crate::core::subjects::validate_subject(&subject)?;
            if !args.is_empty() {
                return Err(invalid_input("subject delete accepts only kid and subject"));
            }
            Ok((Method::DELETE, format!("/subject/{kid}/{subject}"), None))
        }
        _ => Err(invalid_input("unknown subject command")),
    }
}

async fn run_mac(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "mac command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "create" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "mac create")?;
            validate_kid("kid", &kid)?;
            let body = parse_json_source(rest)?;
            client
                .send(
                    Method::POST,
                    &format!("/mac/{kid}"),
                    true,
                    Some(body),
                    output,
                )
                .await
        }
        "verify" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/mac/verify", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!("unknown mac command: {subcommand}"))),
    }
}

async fn run_index(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "index command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "create" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "index create")?;
            validate_kid("kid", &kid)?;
            let body = parse_json_source(rest)?;
            client
                .send(
                    Method::POST,
                    &format!("/index/{kid}"),
                    true,
                    Some(body),
                    output,
                )
                .await
        }
        "verify" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/index/verify", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown index command: {subcommand}"
        ))),
    }
}

async fn run_mask(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (kid, rest) = split_positional_arg(args, "kid", "mask")?;
    validate_kid("kid", &kid)?;
    let body = parse_json_source(rest)?;
    let client = CliHttpClient::from_config(loader)?;
    client
        .send(
            Method::POST,
            &format!("/mask/{kid}"),
            true,
            Some(body),
            output,
        )
        .await
}

async fn run_time(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "time command")?;
    if subcommand != "attest" {
        return Err(invalid_input(format!("unknown time command: {subcommand}")));
    }
    expect_no_args(&rest, "time attest")?;
    let client = CliHttpClient::from_config(loader)?;
    client
        .send(Method::POST, "/time/attest", true, None, output)
        .await
}

async fn run_commit(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "commit command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "create" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "commit create")?;
            validate_kid("kid", &kid)?;
            let body = parse_json_source(rest)?;
            client
                .send(
                    Method::POST,
                    &format!("/commit/{kid}"),
                    true,
                    Some(body),
                    output,
                )
                .await
        }
        "verify" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/commit/verify", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown commit command: {subcommand}"
        ))),
    }
}

async fn run_shares(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "shares command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "split" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "shares split")?;
            validate_kid("kid", &kid)?;
            let body = parse_json_source(rest)?;
            client
                .send(
                    Method::POST,
                    &format!("/shares/split/{kid}"),
                    true,
                    Some(body),
                    output,
                )
                .await
        }
        "combine" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/shares/combine", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown shares command: {subcommand}"
        ))),
    }
}

async fn run_message(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (subcommand, rest) = split_subcommand(args, "message command")?;
    let client = CliHttpClient::from_config(loader)?;

    match subcommand.as_str() {
        "send" => {
            let (kid, rest) = split_positional_arg(rest, "sender kid", "message send")?;
            validate_kid("sender_kid", &kid)?;
            let body = parse_json_source(rest)?;
            client
                .send(
                    Method::POST,
                    &format!("/message/{kid}"),
                    true,
                    Some(body),
                    output,
                )
                .await
        }
        "receive" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/message", false, Some(body), output)
                .await
        }
        "decrypt" => {
            let body = parse_json_source(rest)?;
            client
                .send(Method::POST, "/message/decrypt", true, Some(body), output)
                .await
        }
        _ => Err(invalid_input(format!(
            "unknown message command: {subcommand}"
        ))),
    }
}

async fn run_symmetric(
    loader: &ConfigLoader,
    args: Vec<String>,
    output: OutputFormat,
) -> Result<(), DynError> {
    let (method, path, body) = symmetric_request(args)?;
    CliHttpClient::from_config(loader)?
        .send(method, &path, true, Some(body), output)
        .await
}

fn symmetric_request(args: Vec<String>) -> Result<(Method, String, Value), DynError> {
    let (subcommand, rest) = split_subcommand(args, "symmetric command")?;

    match subcommand.as_str() {
        "encrypt" => {
            let (kid, rest) = split_positional_arg(rest, "kid", "symmetric encrypt")?;
            validate_kid("kid", &kid)?;
            let (subject, rest) = parse_subject_option(rest, "symmetric encrypt")?;
            let body = parse_json_source(rest)?;
            let mut path = format!("/symmetric/encrypt/{kid}");
            if let Some(subject) = subject {
                path.push_str(&format!("/subject/{subject}"));
            }
            Ok((Method::POST, path, body))
        }
        "decrypt" => {
            if rest.iter().any(|arg| arg == "--subject") {
                return Err(invalid_input(
                    "--subject is not accepted for symmetric decrypt; include subject in JSON",
                ));
            }
            let body = parse_json_source(rest)?;
            Ok((Method::POST, "/symmetric/decrypt".to_owned(), body))
        }
        _ => Err(invalid_input(format!(
            "unknown symmetric command: {subcommand}"
        ))),
    }
}

struct CliHttpClient {
    origins: std::sync::Arc<crate::error::ConfigOrigins>,
    client: reqwest::Client,
    base_url: Url,
    api_key: zeroize::Zeroizing<String>,
}

impl CliHttpClient {
    fn from_config(loader: &ConfigLoader) -> Result<Self, DynError> {
        let base_url = loader.parse(
            "VECTIS_API_URL",
            "must be a valid API URL",
            validate_api_url,
        )?;
        let timeout = loader.parse(
            "VECTIS_TIMEOUT_SECONDS",
            "must be a positive integer with a representable deadline",
            |v| {
                let seconds = v
                    .parse::<u64>()
                    .map_err(|_| invalid_input("invalid timeout"))?;
                let duration = Duration::from_secs(seconds);
                if seconds == 0
                    || std::time::Instant::now().checked_add(duration).is_none()
                    || tokio::time::Instant::now().checked_add(duration).is_none()
                {
                    return Err(invalid_input("invalid timeout"));
                }
                Ok(duration)
            },
        )?;
        let api_key = loader.parse("VECTIS_APIKEY", "must be empty or a valid API key", |v| {
            if !v.is_empty() {
                validation::validate_hash_hex_field(
                    "VECTIS_APIKEY",
                    v,
                    config::INTERNAL_KEYS_HASH,
                )?;
            }
            Ok(zeroize::Zeroizing::new(v.to_owned()))
        })?;
        let tls_skip_verify =
            loader.parse("VECTIS_TLS_SKIP_VERIFY", "must be true or false", |v| {
                config::validate_bool_field("VECTIS_TLS_SKIP_VERIFY", v)
            })?;
        crate::core::tls::ensure_crypto_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .tls_danger_accept_invalid_certs(tls_skip_verify)
            .build()
            .map_err(|_| crate::error::internal("could not initialize HTTP client"))?;
        Ok(Self {
            origins: loader.origins(),
            client,
            base_url,
            api_key,
        })
    }
    async fn send(
        &self,
        method: Method,
        path: &str,
        auth: bool,
        body: Option<Value>,
        output: OutputFormat,
    ) -> Result<(), DynError> {
        let url = self.base_url.join(path.trim_start_matches('/'))?;
        let mut request = self.client.request(method, url);

        if auth {
            if self.api_key.is_empty() {
                return Err(invalid_input(format!(
                    "{}: is required for this command",
                    self.origins.origin("VECTIS_APIKEY")
                )));
            }
            request = request.header("X-API-Key", self.api_key.as_str());
        }

        if let Some(body) = body {
            request = request.json(&body);
        }

        let response = request
            .send()
            .await
            .map_err(|err| cli_transport_error(self.origins.origin("VECTIS_API_URL"), err))?;
        let status = response.status();
        let payload = self.read_response_text(response).await?;

        if !status.is_success() {
            return Err(invalid_input(format!("HTTP {status}: {payload}")));
        }

        print_response(&payload, output)
    }

    async fn read_response_text(
        &self,
        mut response: reqwest::Response,
    ) -> Result<String, DynError> {
        let limit = config::INTERNAL_HTTP_MAX_SIZE;
        let too_large = || {
            crate::error::internal(format!(
                "{}: Vectis response exceeds maximum allowed size",
                self.origins.origin("VECTIS_API_URL")
            ))
        };
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            self.origins
                .origin("VECTIS_API_URL")
                .internal_context("could not read Vectis response", &err)
        })? {
            if chunk.len() > limit - body.len() {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransportFailure {
    Unreachable,
    Timeout,
    Other,
}

fn classify_transport_error(err: &reqwest::Error) -> TransportFailure {
    if err.is_timeout() {
        TransportFailure::Timeout
    } else if err.is_connect() {
        TransportFailure::Unreachable
    } else {
        TransportFailure::Other
    }
}

fn cli_transport_error(origin: crate::error::ConfigOrigin, err: reqwest::Error) -> DynError {
    invalid_input(cli_transport_error_message(
        origin,
        classify_transport_error(&err),
    ))
}

fn cli_transport_error_message(
    origin: crate::error::ConfigOrigin,
    failure: TransportFailure,
) -> String {
    let reason = match failure {
        TransportFailure::Unreachable => "cannot reach Vectis; is the server running?",
        TransportFailure::Timeout => "timed out waiting for Vectis; is the server responding?",
        TransportFailure::Other => "failed to reach Vectis",
    };
    format!("{origin}: {reason}")
}

fn parse_keys_create_body(args: Vec<String>) -> Result<Value, DynError> {
    let mut tag = None;
    let mut profile = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--tag" => {
                let value = next_flag_value(&args, index, "--tag")?;
                validation::validate_text_field("tag", value)?;
                tag = Some(value.to_string());
                index += 2;
            }
            "--profile" => {
                let value = next_flag_value(&args, index, "--profile")?;
                validation::validate_allowed_value("profile", value, config::CRYPTO_PROFILES)?;
                profile = Some(value.to_string());
                index += 2;
            }
            value => {
                return Err(invalid_input(format!(
                    "unknown keys create option: {value}"
                )));
            }
        }
    }

    let mut body = Map::new();
    if let Some(tag) = tag {
        body.insert("tag".to_string(), Value::String(tag));
    }
    if let Some(profile) = profile {
        body.insert("profile".to_string(), Value::String(profile));
    }

    Ok(Value::Object(body))
}

fn parse_lifecycle_body(args: Vec<String>) -> Result<Value, DynError> {
    let mut status = None;
    let mut reason = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--status" => {
                let value = next_flag_value(&args, index, "--status")?;
                validation::validate_allowed_value(
                    "status",
                    value,
                    &["active", "disabled", "retired", "compromised", "destroyed"],
                )?;
                status = Some(value.to_string());
                index += 2;
            }
            "--reason" => {
                let value = next_flag_value(&args, index, "--reason")?;
                validation::validate_bounded_text_field(
                    "reason",
                    value,
                    config::INTERNAL_REF_MAX_CHARS,
                )?;
                reason = Some(value.to_string());
                index += 2;
            }
            value => {
                return Err(invalid_input(format!("unknown lifecycle option: {value}")));
            }
        }
    }

    let status = status.ok_or_else(|| invalid_input("--status is required"))?;
    let reason = reason.ok_or_else(|| invalid_input("--reason is required"))?;

    Ok(json!({
        "status": status,
        "reason": reason,
    }))
}

fn parse_json_source(args: Vec<String>) -> Result<Value, DynError> {
    if args.len() != 2 {
        return Err(invalid_input(
            "expected exactly --json <json> or --file <path>",
        ));
    }

    let value = match args[0].as_str() {
        "--json" => serde_json::from_str::<Value>(&args[1]).map_err(|error| {
            crate::error::invalid_json_input("--json must contain a valid JSON object", &error)
        })?,
        "--file" => {
            let path = Path::new(&args[1]);
            let content = files::read_bounded_utf8_file(
                path,
                "--file",
                config::INTERNAL_HTTP_MAX_SIZE as u64,
                files::MissingFilePolicy::Required,
            )?
            .ok_or_else(|| crate::error::internal("required CLI input file unexpectedly absent"))?;
            serde_json::from_str::<Value>(&content).map_err(|error| {
                crate::error::invalid_json_input("--file must contain a valid JSON object", &error)
            })?
        }
        value => return Err(invalid_input(format!("unknown JSON input option: {value}"))),
    };

    if !value.is_object() {
        return Err(invalid_input("JSON input must be an object"));
    }

    Ok(value)
}

fn validate_api_url(value: &str) -> Result<Url, DynError> {
    validation::validate_text_field("VECTIS_API_URL", value)?;
    let mut url = Url::parse(value)
        .map_err(|err| invalid_input(format!("VECTIS_API_URL must be a valid URL: {err}")))?;

    validation::validate_allowed_value("VECTIS_API_URL scheme", url.scheme(), &["http", "https"])?;
    if url.host_str().is_none() {
        return Err(invalid_input("VECTIS_API_URL must include a host"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid_input(
            "VECTIS_API_URL must not include query or fragment",
        ));
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }

    Ok(url)
}

fn validate_kid(field: &str, value: &str) -> Result<(), DynError> {
    validation::validate_hash_hex_field(field, value, config::INTERNAL_KEYS_HASH)
}

fn parse_output_option(args: Vec<String>) -> Result<(OutputFormat, Vec<String>), DynError> {
    let mut output = OutputFormat::Yaml;
    let mut rest = Vec::with_capacity(args.len());
    let mut index = 0;

    while index < args.len() {
        if args[index] == "--output" {
            let value = next_flag_value(&args, index, "--output")?;
            output = parse_output_format(value)?;
            index += 2;
        } else {
            rest.push(args[index].clone());
            index += 1;
        }
    }

    Ok((output, rest))
}

fn parse_output_format(value: &str) -> Result<OutputFormat, DynError> {
    validation::validate_allowed_value("output", value, &["yaml", "json"])?;

    match value {
        "yaml" => Ok(OutputFormat::Yaml),
        "json" => Ok(OutputFormat::Json),
        _ => unreachable!("output was already validated"),
    }
}

fn expect_one(args: Vec<String>, field: &str) -> Result<String, DynError> {
    if args.len() != 1 {
        return Err(invalid_input(format!(
            "expected exactly one {field}; run `{PROGRAM_NAME} help` for usage"
        )));
    }

    reject_option_like_positional(&args[0], field)?;

    Ok(args[0].clone())
}

fn expect_no_args(args: &[String], command: &str) -> Result<(), DynError> {
    if !args.is_empty() {
        return Err(invalid_input(format!(
            "{command} does not accept extra arguments; run `{PROGRAM_NAME} help` for usage"
        )));
    }

    Ok(())
}

fn split_subcommand(mut args: Vec<String>, field: &str) -> Result<(String, Vec<String>), DynError> {
    let command = field.trim_end_matches(" command or kid");
    let command = command.trim_end_matches(" command");
    split_positional_arg_with_command(&mut args, field, command)
}

fn split_positional_arg(
    mut args: Vec<String>,
    field: &str,
    command: &str,
) -> Result<(String, Vec<String>), DynError> {
    split_positional_arg_with_command(&mut args, field, command)
}

fn split_positional_arg_with_command(
    args: &mut Vec<String>,
    field: &str,
    command: &str,
) -> Result<(String, Vec<String>), DynError> {
    if args.is_empty() {
        return Err(invalid_input(format!(
            "missing {field}; run `{PROGRAM_NAME} help` for usage"
        )));
    }

    let first = args.remove(0);
    let command = if command.is_empty() { field } else { command };
    reject_option_like_positional(&first, command)?;
    validation::validate_text_field(field, &first)?;

    Ok((first, std::mem::take(args)))
}

pub(super) fn reject_option_like_positional(value: &str, command: &str) -> Result<(), DynError> {
    if value.starts_with('-') {
        return Err(invalid_input(format!("unknown {command} option: {value}")));
    }

    Ok(())
}

fn next_flag_value<'a>(args: &'a [String], index: usize, flag: &str) -> Result<&'a str, DynError> {
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| invalid_input(format!("{flag} requires a value")))
}

pub(super) fn print_response(payload: &str, output: OutputFormat) -> Result<(), DynError> {
    if payload.trim().is_empty() {
        return Ok(());
    }

    match serde_json::from_str::<Value>(payload) {
        Ok(value) => match output {
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&value)?),
            OutputFormat::Yaml => print!("{}", yaml_serde::to_string(&value)?),
        },
        Err(_) => println!("{payload}"),
    }

    Ok(())
}

pub(super) fn print_serializable_response<T: Serialize>(
    value: &T,
    output: OutputFormat,
) -> Result<(), DynError> {
    let payload = match output {
        OutputFormat::Json => format!("{}\n", serde_json::to_string_pretty(value)?),
        OutputFormat::Yaml => yaml_serde::to_string(value)?,
    };
    std::io::Write::write_all(&mut std::io::stdout().lock(), payload.as_bytes())?;
    Ok(())
}

pub(super) fn invalid_input(message: impl Into<String>) -> DynError {
    crate::error::invalid_input(message.into())
}

fn is_help_token(value: &str, index: usize) -> bool {
    matches!(value, "-h" | "--help") || (value == "help" && index == 0)
}

fn help_request_path<'a>(command: &'a str, args: &'a [String]) -> Option<Vec<&'a str>> {
    if command == "config"
        && let [section, help, ..] = args
        && help == "help"
        && help_catalog::CONFIG_COMMANDS.contains(&section.as_str())
    {
        return Some(vec![command, section]);
    }
    let mut path = Vec::with_capacity(args.len() + 1);
    path.push(command);
    append_help_path_args(&mut path, args).then_some(path)
}

fn append_help_path_args<'a>(path: &mut Vec<&'a str>, args: &'a [String]) -> bool {
    let mut index = 0;
    let mut found_help = false;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            break;
        } else if is_help_token(arg, index) {
            found_help = true;
            index += 1;
        } else if flag_consumes_value(arg) {
            index += 2;
        } else {
            path.push(arg);
            index += 1;
        }
    }
    found_help
}

fn flag_consumes_value(flag: &str) -> bool {
    matches!(
        flag,
        "--output"
            | "--tag"
            | "--profile"
            | "--status"
            | "--reason"
            | "--file"
            | "--json"
            | "--name"
            | "--kid"
            | "--final-app-addr"
            | "--final-app-path"
            | "--remote-kid"
            | "--remote-addr"
            | "--allowed-local-kid"
            | "--client"
            | "--apikey-hash"
            | "--action"
            | "--alphabet"
            | "--min-len"
            | "--max-len"
            | "--tweak-aad"
            | "--fpe-version"
            | "--token-prefix"
            | "--token-len"
            | "--max-plaintext-len"
            | "--context"
            | "--visible-first"
            | "--visible-last"
            | "--mask-char"
            | "--threshold"
            | "--shares"
            | "--max-secret-len"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;

    struct RecordedRequest {
        method: Method,
        path: String,
        headers: axum::http::HeaderMap,
        body: Vec<u8>,
    }

    struct TestHttpServer {
        base_url: String,
        requests: tokio::sync::mpsc::UnboundedReceiver<RecordedRequest>,
        shutdown: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    impl TestHttpServer {
        async fn start(status: axum::http::StatusCode, location: Option<String>) -> Self {
            Self::start_response(status, location, axum::body::Body::from("{}"), None).await
        }

        async fn start_response(
            status: axum::http::StatusCode,
            location: Option<String>,
            body: axum::body::Body,
            advertised_length: Option<usize>,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let (sender, requests) = tokio::sync::mpsc::unbounded_channel();
            let body = std::sync::Arc::new(std::sync::Mutex::new(Some(body)));
            let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let sender = sender.clone();
                let location = location.clone();
                let response_body = body
                    .lock()
                    .unwrap()
                    .take()
                    .expect("one request per fixture");
                async move {
                    let (parts, body) = request.into_parts();
                    let body = axum::body::to_bytes(body, 4096).await.unwrap();
                    sender
                        .send(RecordedRequest {
                            method: parts.method,
                            path: parts.uri.path().to_string(),
                            headers: parts.headers,
                            body: body.to_vec(),
                        })
                        .unwrap();
                    let mut response = axum::http::Response::builder().status(status);
                    if let Some(location) = location {
                        response = response.header(axum::http::header::LOCATION, location);
                    }
                    if let Some(length) = advertised_length {
                        response = response.header(axum::http::header::CONTENT_LENGTH, length);
                    }
                    response.body(response_body).unwrap()
                }
            });
            let (shutdown, stopped) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = stopped.await;
                    })
                    .await
            });
            Self {
                base_url,
                requests,
                shutdown,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), self.task)
                .await
                .expect("test HTTP server must stop")
                .unwrap()
                .unwrap();
        }
    }

    fn test_http_client(base_url: &str) -> CliHttpClient {
        test_http_client_with_timeout(base_url, "2")
    }

    fn test_http_client_with_timeout(base_url: &str, seconds: &str) -> CliHttpClient {
        let loader = ConfigLoader::from_sources("", |name| match name {
            "VECTIS_API_URL" => Some(base_url.into()),
            "VECTIS_APIKEY" => Some("a".repeat(64).into()),
            "VECTIS_TIMEOUT_SECONDS" => Some(seconds.into()),
            _ => None,
        })
        .unwrap();
        crate::core::tls::ensure_crypto_provider();
        CliHttpClient::from_config(&loader).unwrap()
    }

    async fn check_http_response(
        status: axum::http::StatusCode,
        location: Option<String>,
        method: Method,
    ) {
        let mut origin = TestHttpServer::start(status, location).await;
        let client = test_http_client(&origin.base_url);
        let body = (method == Method::POST)
            .then(|| serde_json::json!({"plaintext": "synthetic-sensitive-body"}));
        let result = client
            .send(
                method.clone(),
                "/original",
                true,
                body.clone(),
                OutputFormat::Json,
            )
            .await;
        if status.is_success() {
            result.unwrap();
        } else {
            let error = result.expect_err("redirect must remain an HTTP error");
            assert!(error.to_string().starts_with(&format!("HTTP {status}:")));
        }

        let request = origin.requests.try_recv().unwrap();
        assert_eq!(request.method, method);
        assert_eq!(request.path, "/original");
        assert_eq!(request.headers["X-API-Key"], "a".repeat(64));
        if let Some(body) = body {
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap(),
                body
            );
        } else {
            assert!(request.body.is_empty());
        }
        assert!(matches!(
            origin.requests.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        drop(client);
        origin.stop().await;
    }

    #[tokio::test]
    async fn cli_response_limit_is_inclusive_for_success_and_errors() {
        let limit = config::INTERNAL_HTTP_MAX_SIZE;
        for code in [200, 500] {
            for chunked in [false, true] {
                for length in [32, limit, limit + 1] {
                    let bytes = vec![b'x'; length];
                    let body = if chunked {
                        let chunks: Vec<_> = bytes
                            .chunks(4096)
                            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
                            .collect();
                        axum::body::Body::from_stream(futures_util::stream::iter(chunks))
                    } else {
                        axum::body::Body::from(bytes.clone())
                    };
                    let server = TestHttpServer::start_response(
                        axum::http::StatusCode::from_u16(code).unwrap(),
                        None,
                        body,
                        None,
                    )
                    .await;
                    let client = test_http_client(&server.base_url);
                    let response = client.client.get(&server.base_url).send().await.unwrap();
                    assert_eq!(
                        response.content_length(),
                        if chunked { None } else { Some(length as u64) }
                    );
                    let result = client.read_response_text(response).await;
                    if length <= limit {
                        assert_eq!(result.unwrap().as_bytes(), bytes);
                    } else {
                        let error = result.unwrap_err();
                        assert!(matches!(
                            error.downcast_ref(),
                            Some(crate::error::VectisError::Internal(_))
                        ));
                        assert_eq!(
                            error.to_string(),
                            "VECTIS_API_URL (process): Vectis response exceeds maximum allowed size"
                        );
                        assert!(error.source().is_none());
                    }
                    drop(client);
                    server.stop().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn cli_send_rejects_announced_excess_before_reading_or_printing() {
        for code in [200, 500] {
            for output in [OutputFormat::Json, OutputFormat::Yaml] {
                let body = axum::body::Body::from_stream(futures_util::stream::pending::<
                    Result<Vec<u8>, std::io::Error>,
                >());
                let server = TestHttpServer::start_response(
                    axum::http::StatusCode::from_u16(code).unwrap(),
                    None,
                    body,
                    Some(config::INTERNAL_HTTP_MAX_SIZE + 1),
                )
                .await;
                let client = test_http_client(&server.base_url);
                let error = tokio::time::timeout(
                    Duration::from_secs(1),
                    client.send(Method::GET, "/original", true, None, output),
                )
                .await
                .expect("reject headers without waiting for pending body")
                .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "VECTIS_API_URL (process): Vectis response exceeds maximum allowed size"
                );
                assert!(!error.to_string().contains(&server.base_url));
                assert!(!error.to_string().contains(&"a".repeat(64)));
                drop(client);
                server.stop().await;
            }
        }
    }

    #[tokio::test]
    async fn cli_response_preserves_text_decoding_and_http_errors() {
        for bytes in [
            Vec::new(),
            b"plain text".to_vec(),
            b"{\"ok\":true}".to_vec(),
            vec![0xff, b'a'],
            vec![0xef, 0xbb, 0xbf, b'a'],
        ] {
            let server = TestHttpServer::start_response(
                axum::http::StatusCode::OK,
                None,
                axum::body::Body::from(bytes.clone()),
                None,
            )
            .await;
            let client = test_http_client(&server.base_url);
            let response = client.client.get(&server.base_url).send().await.unwrap();
            assert_eq!(
                client.read_response_text(response).await.unwrap(),
                String::from_utf8_lossy(&bytes)
            );
            drop(client);
            server.stop().await;
        }
        let server = TestHttpServer::start_response(
            axum::http::StatusCode::BAD_REQUEST,
            None,
            axum::body::Body::from("ordinary rejection"),
            None,
        )
        .await;
        let client = test_http_client(&server.base_url);
        let error = client
            .send(Method::GET, "/original", true, None, OutputFormat::Json)
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(crate::error::VectisError::InvalidInput(_))
        ));
        assert_eq!(
            error.to_string(),
            "HTTP 400 Bad Request: ordinary rejection"
        );
        drop(client);
        server.stop().await;
    }

    #[tokio::test]
    async fn cli_response_preserves_timeout_and_transport_failure_diagnostics() {
        use futures_util::StreamExt;
        for fail_transport in [true, false] {
            let (release, blocked) = tokio::sync::oneshot::channel();
            let mut release = Some(release);
            let stream =
                futures_util::stream::once(async { Ok(b"partial-secret-canary".to_vec()) }).chain(
                    futures_util::stream::once(async move {
                        let _ = blocked.await;
                        Err::<Vec<u8>, _>(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "transport-secret-canary",
                        ))
                    }),
                );
            let server = TestHttpServer::start_response(
                axum::http::StatusCode::OK,
                None,
                axum::body::Body::from_stream(stream),
                None,
            )
            .await;
            let client = test_http_client_with_timeout(&server.base_url, "1");
            let response = client.client.get(&server.base_url).send().await.unwrap();
            if fail_transport {
                release.take().unwrap().send(()).unwrap();
            }
            let error = client.read_response_text(response).await.unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(crate::error::VectisError::Internal(_))
            ));
            assert!(
                error
                    .to_string()
                    .starts_with("VECTIS_API_URL (process): could not read Vectis response")
            );
            assert!(!error.to_string().contains("secret-canary"));
            assert!(!error.to_string().contains(&server.base_url));
            drop(release);
            drop(client);
            server.stop().await;
        }
    }

    #[tokio::test]
    async fn cli_http_client_rejects_redirects_without_forwarding_requests() {
        let mut destination = TestHttpServer::start(axum::http::StatusCode::OK, None).await;
        for code in [301, 302, 303, 307, 308] {
            for location in [
                format!("{}/redirected", destination.base_url),
                "/redirected".to_string(),
            ] {
                for method in [Method::GET, Method::POST] {
                    check_http_response(
                        axum::http::StatusCode::from_u16(code).unwrap(),
                        Some(location.clone()),
                        method,
                    )
                    .await;
                    assert!(matches!(
                        destination.requests.try_recv(),
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                    ));
                }
            }
        }
        destination.stop().await;
    }

    #[tokio::test]
    async fn cli_http_client_rejects_redirects_without_location() {
        for code in [301, 302, 303, 307, 308] {
            for method in [Method::GET, Method::POST] {
                check_http_response(
                    axum::http::StatusCode::from_u16(code).unwrap(),
                    None,
                    method,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn cli_http_client_preserves_successful_authenticated_requests() {
        for method in [Method::GET, Method::POST] {
            check_http_response(axum::http::StatusCode::OK, None, method).await;
        }
    }

    fn dispatch_names() -> Vec<&'static str> {
        HTTP_COMMANDS.iter().map(|command| command.name).collect()
    }

    fn config_dispatch_names() -> Vec<&'static str> {
        CONFIG_COMMANDS.iter().map(|command| command.name).collect()
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn fpe_subject_requests_preserve_body_and_select_only_encrypt_route() {
        let kid = "a".repeat(64);
        let subject = "b".repeat(64);
        let raw = r#"{"ref":"test","profile":"stored","plaintext":"001234"}"#;
        let (method, path, body) = fpe_request(strings(&[
            "encrypt",
            &kid,
            "--subject",
            &subject,
            "--json",
            raw,
        ]))
        .unwrap();
        assert_eq!(method, Method::POST);
        assert_eq!(path, format!("/fpe/encrypt/{kid}/subject/{subject}"));
        assert_eq!(body, serde_json::from_str::<Value>(raw).unwrap());
        let (_, path, _) = fpe_request(strings(&["encrypt", &kid, "--json", raw])).unwrap();
        assert_eq!(path, format!("/fpe/encrypt/{kid}"));
        let decrypt = serde_json::json!({"subject":subject,"kid":kid});
        let (_, path, body) =
            fpe_request(strings(&["decrypt", "--json", &decrypt.to_string()])).unwrap();
        assert_eq!(path, "/fpe/decrypt");
        assert_eq!(body, decrypt);
        assert!(fpe_request(strings(&["decrypt", "--subject", &subject, "--json", raw])).is_err());
        assert!(
            fpe_request(strings(&[
                "encrypt",
                &kid,
                "--subject",
                &subject.to_uppercase(),
                "--json",
                raw
            ]))
            .is_err()
        );
        assert!(
            fpe_request(strings(&[
                "encrypt",
                &kid,
                "--subject",
                &subject,
                "--subject",
                &subject,
                "--json",
                raw
            ]))
            .is_err()
        );
    }

    #[test]
    fn symmetric_subject_requests_preserve_json_and_validate_flags() {
        let kid = "a".repeat(64);
        let subject = "b".repeat(64);
        let raw = r#"{"plaintext":"synthetic"}"#;
        let (method, path, body) = symmetric_request(strings(&[
            "encrypt",
            &kid,
            "--subject",
            &subject,
            "--json",
            raw,
        ]))
        .unwrap();
        assert_eq!(method, Method::POST);
        assert_eq!(path, format!("/symmetric/encrypt/{kid}/subject/{subject}"));
        assert_eq!(body, serde_json::from_str::<Value>(raw).unwrap());
        assert_eq!(
            symmetric_request(strings(&["encrypt", &kid, "--json", raw]))
                .unwrap()
                .1,
            format!("/symmetric/encrypt/{kid}")
        );
        assert_eq!(
            symmetric_request(strings(&["decrypt", "--json", raw]))
                .unwrap()
                .1,
            "/symmetric/decrypt"
        );
        for flags in [
            vec!["--subject", ""],
            vec!["--subject", "BAD"],
            vec!["--subject", &subject, "--subject", &subject],
        ] {
            let mut args = strings(&["encrypt", &kid]);
            args.extend(strings(&flags));
            args.extend(strings(&["--json", raw]));
            assert!(symmetric_request(args).is_err());
        }
        assert!(
            symmetric_request(strings(&["decrypt", "--subject", &subject, "--json", raw])).is_err()
        );
    }

    #[test]
    fn token_and_subject_requests_preserve_method_path_and_body() {
        let kid = "a".repeat(64);
        let subject = "b".repeat(64);
        let raw = r#"{"subject":"body-subject","ref":"r","items":[]}"#;
        for (command, expected) in [
            ("decode", "/token/decode"),
            ("decode-batch", "/token/decode/batch"),
            ("delete", "/token/delete"),
        ] {
            let (method, path, body) = token_request(strings(&[command, "--json", raw])).unwrap();
            assert_eq!(method, Method::POST);
            assert_eq!(path, expected);
            assert_eq!(body, Some(serde_json::from_str(raw).unwrap()));
        }
        for command in ["encode", "encode-batch"] {
            let suffix = if command == "encode-batch" {
                "/batch"
            } else {
                ""
            };
            let (_, path, _) = token_request(strings(&[command, &kid, "--json", raw])).unwrap();
            assert_eq!(path, format!("/token/encode{suffix}/{kid}"));
            for args in [
                strings(&[command, &kid, "--subject", &subject, "--json", raw]),
                strings(&[command, &kid, "--json", raw, "--subject", &subject]),
            ] {
                let (_, path, body) = token_request(args).unwrap();
                assert_eq!(
                    path,
                    format!("/token/encode{suffix}/{kid}/subject/{subject}")
                );
                assert_eq!(body, Some(serde_json::from_str(raw).unwrap()));
            }
        }
        let (method, path, body) = subject_request(strings(&["delete", &kid, &subject])).unwrap();
        assert_eq!(
            (method, path, body),
            (Method::DELETE, format!("/subject/{kid}/{subject}"), None)
        );
        let (method, path, body) =
            subject_request(strings(&["create", &kid, "--json", raw])).unwrap();
        assert_eq!(
            (method, path, body),
            (
                Method::POST,
                format!("/subject/{kid}"),
                Some(serde_json::from_str(raw).unwrap())
            )
        );
        for format in [OutputFormat::Json, OutputFormat::Yaml] {
            print_response("", format).unwrap();
        }
    }

    #[test]
    fn subject_options_reject_duplicates_missing_invalid_and_extra_input() {
        let kid = "a".repeat(64);
        let subject = "b".repeat(64);
        for tail in [
            strings(&["--subject"]),
            strings(&["--subject", &subject, "--subject", &subject, "--json", "{}"]),
            strings(&["--subject", &"B".repeat(64), "--json", "{}"]),
            strings(&["--subject", "../bad", "--json", "{}"]),
            strings(&["--bogus", "--json", "{}"]),
            strings(&["--json", "{}", "--file", "file.json"]),
        ] {
            let mut args = strings(&["encode", &kid]);
            args.extend(tail);
            assert!(token_request(args).is_err());
        }
        assert!(subject_request(strings(&["delete", &kid, &subject, "extra"])).is_err());
        assert!(subject_request(strings(&["delete", "bad", &subject])).is_err());
        assert!(subject_request(strings(&["delete", &kid, "bad"])).is_err());
    }

    #[test]
    fn config_signature_writer_replaces_files_atomically() {
        let directory = std::env::temp_dir().join(format!(
            "vectis-config-signature-{}-{}",
            std::process::id(),
            ATOMIC_WRITE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&directory).expect("temporary directory must be created");
        let signature_path = directory.join("config_sign.json");

        write_file_atomically(&signature_path, "first")
            .expect("first signature write must succeed");
        write_file_atomically(&signature_path, "second")
            .expect("replacement signature write must succeed");
        assert_eq!(
            std::fs::read_to_string(&signature_path).expect("signature file must exist"),
            "second"
        );

        let missing_parent_target = directory.join("missing").join("config_sign.json");
        assert!(write_file_atomically(&missing_parent_target, "partial").is_err());
        assert!(!missing_parent_target.exists());

        std::fs::remove_dir_all(directory).expect("temporary directory must be removed");
    }

    #[test]
    fn json_file_source_uses_http_body_size_limit() {
        let path =
            std::env::temp_dir().join(format!("vectis-cli-json-size-test-{}", std::process::id()));
        let prefix = r#"{"value":""#;
        let suffix = "\"}";
        let valid = format!(
            "{prefix}{}{}",
            "a".repeat(config::INTERNAL_HTTP_MAX_SIZE - prefix.len() - suffix.len()),
            suffix
        );
        fs::write(&path, &valid).expect("write maximum-sized JSON file");
        assert!(parse_json_source(strings(&["--file", path.to_str().unwrap()])).is_ok());

        fs::write(&path, "a".repeat(config::INTERNAL_HTTP_MAX_SIZE + 1))
            .expect("write oversized JSON file");
        assert!(parse_json_source(strings(&["--file", path.to_str().unwrap()])).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn prepared_help_skips_purge_preflight_even_with_invalid_output() {
        let loader = ConfigLoader::from_sources("VECTIS_LOG_TARGET=stdout", |_| None).unwrap();
        for subcommand in ["create", "drop"] {
            let prepared = PreparedCommand::parse(
                "keys",
                strings(&[subcommand, "--output", "bogus", "--help"]),
            )
            .unwrap();
            assert!(
                matches!(&prepared.action, PreparedAction::Help(path) if path == &strings(&["keys", subcommand]))
            );
            prepared.before_logging(&loader).unwrap();
        }
    }

    #[test]
    fn prepared_execution_keeps_output_and_does_not_treat_values_as_drop() {
        let prepared = PreparedCommand::parse(
            "keys",
            strings(&[
                "create", "--output", "json", "--tag", "drop", "--output", "yaml",
            ]),
        )
        .unwrap();
        assert!(
            matches!(prepared.action, PreparedAction::Execute { command, args, output: OutputFormat::Yaml }
            if command.name == "keys" && args == strings(&["create", "--tag", "drop"]))
        );
        let prepared = PreparedCommand::parse(
            "symmetric",
            strings(&[
                "encrypt",
                &"a".repeat(64),
                "--file",
                "/nonexistent/preparation-must-not-read",
            ]),
        )
        .unwrap();
        assert!(matches!(prepared.action, PreparedAction::Execute { .. }));
    }

    #[test]
    fn prepared_drop_validates_only_real_purge_requests() {
        let prepared = PreparedCommand::parse(
            "keys",
            strings(&["--output", "json", "drop", &"a".repeat(64)]),
        )
        .unwrap();
        assert!(matches!(prepared.action, PreparedAction::Drop(_)));
        for args in [
            strings(&["drop"]),
            strings(&["drop", "invalid"]),
            strings(&["drop", &"a".repeat(64), "--yes"]),
            strings(&["drop", &"a".repeat(64), "--", "--help"]),
            strings(&["drop", &"a".repeat(64), "--output", "--help"]),
        ] {
            assert!(PreparedCommand::parse("keys", args).is_err());
        }
    }

    #[test]
    fn cli_common_output_options_preserve_existing_semantics() {
        let (output, rest) = parse_output_option(strings(&[
            "create", "--output", "json", "--tag", "drop", "--output", "yaml",
        ]))
        .unwrap();
        assert!(matches!(output, OutputFormat::Yaml));
        assert_eq!(rest, strings(&["create", "--tag", "drop"]));
        let (output, rest) =
            parse_output_option(strings(&["--", "--output", "json", "drop"])).unwrap();
        assert!(matches!(output, OutputFormat::Json));
        assert_eq!(rest, strings(&["--", "drop"]));
        for args in [
            strings(&["--output"]),
            strings(&["--output", "bogus"]),
            strings(&["--output", "--help"]),
        ] {
            assert!(parse_output_option(args).is_err());
        }
    }

    #[test]
    fn cli_common_help_precedes_output_validation_and_respects_values() {
        for subcommand in ["create", "drop"] {
            assert_eq!(
                help_request_path(
                    "keys",
                    &strings(&[subcommand, "--output", "bogus", "--help"])
                )
                .unwrap(),
                vec!["keys", subcommand],
            );
        }
        assert!(help_request_path("keys", &strings(&["create", "--tag", "--help"])).is_none());
        assert!(help_request_path("keys", &strings(&["drop", "--", "--help"])).is_none());
    }

    #[test]
    fn help_request_path_detects_free_help_tokens() {
        assert_eq!(
            help_request_path("keys", &strings(&["create", "--help"])).unwrap(),
            vec!["keys", "create"]
        );
        assert_eq!(
            help_request_path("config", &strings(&["sharing", "help"])).unwrap(),
            vec!["config", "sharing"]
        );
        assert_eq!(
            help_request_path("keys", &strings(&["create", "-h", "--tag", "demo"])).unwrap(),
            vec!["keys", "create"]
        );
        assert_eq!(
            help_request_path("keys", &strings(&["help"])).unwrap(),
            vec!["keys"]
        );
    }

    #[test]
    fn help_request_path_ignores_help_like_values() {
        assert!(help_request_path("keys", &strings(&["--helpful"])).is_none());
        assert!(help_request_path("keys", &strings(&["create", "helpful"])).is_none());
        assert!(help_request_path("keys", &strings(&["create", "help"])).is_none());
        assert!(help_request_path("keys", &strings(&["create", "--tag", "help"])).is_none());
        assert!(help_request_path("lifecycle", &strings(&["a", "--reason", "help"])).is_none());
        assert!(
            help_request_path("config", &strings(&["permissions", "delete", "help"])).is_none()
        );
        assert!(
            help_request_path(
                "config",
                &strings(&[
                    "permissions",
                    "add",
                    "--client",
                    "help",
                    "--apikey-hash",
                    "d"
                ])
            )
            .is_none()
        );
    }

    #[test]
    fn help_request_path_stops_at_double_dash() {
        assert!(help_request_path("keys", &strings(&["create", "--", "--help"])).is_none());
    }

    #[test]
    fn help_path_removes_help_and_flag_values() {
        let args = strings(&["create", "--output", "json", "--help"]);
        assert_eq!(
            help_request_path("keys", &args).unwrap(),
            vec!["keys", "create"]
        );

        let args = strings(&["routes", "add", "--help", "--output", "yaml"]);
        assert_eq!(
            help_request_path("config", &args).unwrap(),
            vec!["config", "routes", "add"]
        );
    }

    #[test]
    fn help_path_renders_most_specific_available_help() {
        let sign_args = strings(&[
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--help",
        ]);
        let sign_path = help_request_path("sign", &sign_args).unwrap();
        let sign_help = help_catalog::render_help_path(&sign_path);
        assert!(sign_help.contains("vectis sign <kid>"));
        assert!(!sign_help.contains("vectis <command> [options]"));

        let keys_args = strings(&["create", "--help"]);
        let keys_path = help_request_path("keys", &keys_args).unwrap();
        let keys_help = help_catalog::render_help_path(&keys_path);
        assert!(keys_help.contains("vectis keys create"));
        assert!(!keys_help.contains("vectis <command> [options]"));

        let routes_args = strings(&["routes", "add", "--help"]);
        let routes_path = help_request_path("config", &routes_args).unwrap();
        let routes_help = help_catalog::render_help_path(&routes_path);
        assert!(routes_help.contains("vectis config routes add"));

        let token_args = strings(&["token", "add", "--help"]);
        let token_path = help_request_path("config", &token_args).unwrap();
        let token_help = help_catalog::render_help_path(&token_path);
        assert!(token_help.contains("vectis config token add --name <name>"));
    }

    #[test]
    fn positional_parsing_rejects_option_like_values() {
        let err = split_subcommand(strings(&["--bogus"]), "fpe command")
            .expect_err("option-like subcommand must fail");
        assert_eq!(err.to_string(), "unknown fpe option: --bogus");

        for (command, field, flag) in [
            ("sign", "kid", "--bogus"),
            ("fpe encrypt", "kid", "--profile"),
            ("token encode", "kid", "--profile"),
            ("mac create", "kid", "--profile"),
            ("index create", "kid", "--profile"),
            ("commit create", "kid", "--profile"),
            ("shares split", "kid", "--profile"),
            ("mask", "kid", "--profile"),
            ("message send", "sender kid", "--profile"),
            ("symmetric encrypt", "kid", "--profile"),
            ("lifecycle", "kid", "--reason"),
        ] {
            let err = split_positional_arg(strings(&[flag, "value"]), field, command)
                .expect_err("option-like positional must fail");
            assert_eq!(err.to_string(), format!("unknown {command} option: {flag}"));
        }

        let err = expect_one(strings(&["--bogus"]), "kid")
            .expect_err("option-like single positional must fail");
        assert_eq!(err.to_string(), "unknown kid option: --bogus");
    }

    #[test]
    fn cli_transport_error_identifies_origin_without_url() {
        let origin = crate::error::ConfigOrigins::default().origin("VECTIS_API_URL");

        assert_eq!(
            cli_transport_error_message(origin, TransportFailure::Unreachable),
            "VECTIS_API_URL (default): cannot reach Vectis; is the server running?"
        );
        assert_eq!(
            cli_transport_error_message(origin, TransportFailure::Timeout),
            "VECTIS_API_URL (default): timed out waiting for Vectis; is the server responding?"
        );
        assert_eq!(
            cli_transport_error_message(origin, TransportFailure::Other),
            "VECTIS_API_URL (default): failed to reach Vectis"
        );
    }

    #[test]
    fn http_dispatch_table_has_no_duplicate_names() {
        let mut seen = HashSet::new();
        for name in dispatch_names() {
            assert!(seen.insert(name), "duplicate HTTP command dispatch: {name}");
        }
    }

    #[test]
    fn http_dispatch_table_matches_help_catalog() {
        let dispatch = dispatch_names();

        for name in help_catalog::HTTP_COMMANDS {
            assert!(
                dispatch.contains(name),
                "{name} is listed in HTTP help catalog but missing from dispatch"
            );
        }

        for name in dispatch {
            assert!(
                help_catalog::HTTP_COMMANDS.contains(&name),
                "{name} is dispatched but missing from HTTP help catalog"
            );
        }
    }

    #[test]
    fn key_catalog_commands_are_dispatched() {
        for name in ["config", "fpe", "token", "index"] {
            assert!(
                find_http_command(name).is_some(),
                "{name} must remain in HTTP dispatch"
            );
            assert!(
                help_catalog::HTTP_COMMANDS.contains(&name),
                "{name} must remain in HTTP help catalog"
            );
        }
    }

    #[test]
    fn config_dispatch_table_has_no_duplicate_names() {
        let mut seen = HashSet::new();
        for name in config_dispatch_names() {
            assert!(
                seen.insert(name),
                "duplicate config command dispatch: {name}"
            );
        }
    }

    #[test]
    fn config_dispatch_table_matches_help_catalog() {
        let dispatch = config_dispatch_names();

        for name in help_catalog::CONFIG_COMMANDS {
            assert!(
                dispatch.contains(name),
                "{name} is listed in config help catalog but missing from dispatch"
            );
        }

        for name in dispatch {
            assert!(
                help_catalog::CONFIG_COMMANDS.contains(&name),
                "{name} is dispatched but missing from config help catalog"
            );
        }
    }

    #[test]
    fn key_config_catalog_commands_are_dispatched() {
        for name in ["routes", "remote-routes", "permissions", "fpe", "token"] {
            assert!(
                find_config_command(name).is_some(),
                "{name} must remain in config dispatch"
            );
            assert!(
                help_catalog::CONFIG_COMMANDS.contains(&name),
                "{name} must remain in config help catalog"
            );
        }
    }
}
