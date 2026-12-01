use std::env;
use std::process;
use tracing::{error, info};
use vectis::error::{self, DynError};
use vectis::{core, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalCommandKind {
    Serve,
    Init,
    Apikey,
    Audit,
    SlhDsa,
    Version,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootCommandKind {
    Local(LocalCommandKind),
    Http,
}

struct RootCommand {
    name: &'static str,
    kind: RootCommandKind,
}

const ROOT_COMMANDS: &[RootCommand] = &[
    RootCommand::new("serve", RootCommandKind::Local(LocalCommandKind::Serve)),
    RootCommand::new("init", RootCommandKind::Local(LocalCommandKind::Init)),
    RootCommand::new("apikey", RootCommandKind::Local(LocalCommandKind::Apikey)),
    RootCommand::new("audit", RootCommandKind::Local(LocalCommandKind::Audit)),
    RootCommand::new("slh-dsa", RootCommandKind::Local(LocalCommandKind::SlhDsa)),
    RootCommand::new("version", RootCommandKind::Local(LocalCommandKind::Version)),
    RootCommand::new("health", RootCommandKind::Http),
    RootCommand::new("test", RootCommandKind::Http),
    RootCommand::new("keys", RootCommandKind::Http),
    RootCommand::new("lifecycle", RootCommandKind::Http),
    RootCommand::new("routes", RootCommandKind::Http),
    RootCommand::new("remote-routes", RootCommandKind::Http),
    RootCommand::new("permissions", RootCommandKind::Http),
    RootCommand::new("config", RootCommandKind::Http),
    RootCommand::new("pub", RootCommandKind::Http),
    RootCommand::new("sign", RootCommandKind::Http),
    RootCommand::new("fpe", RootCommandKind::Http),
    RootCommand::new("token", RootCommandKind::Http),
    RootCommand::new("subject", RootCommandKind::Http),
    RootCommand::new("mac", RootCommandKind::Http),
    RootCommand::new("index", RootCommandKind::Http),
    RootCommand::new("commit", RootCommandKind::Http),
    RootCommand::new("shares", RootCommandKind::Http),
    RootCommand::new("mask", RootCommandKind::Http),
    RootCommand::new("time", RootCommandKind::Http),
    RootCommand::new("message", RootCommandKind::Http),
    RootCommand::new("symmetric", RootCommandKind::Http),
];

impl RootCommand {
    const fn new(name: &'static str, kind: RootCommandKind) -> Self {
        Self { name, kind }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliErrorFormat {
    Human,
    Json,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let error_format = detect_error_format(&args);
    if let Err(err) = real_main(args).await {
        print_cli_error(err.as_ref(), error_format);
        process::exit(1);
    }
}

enum PreparedInvocation {
    Help,
    CommandHelp(Vec<String>),
    UnknownHelp(String),
    Local {
        command: LocalCommandKind,
        args: Vec<String>,
    },
    Http(io::cli::http::PreparedCommand),
}

impl PreparedInvocation {
    fn parse(args: Vec<String>) -> Result<Self, DynError> {
        let mut args = args.into_iter().skip(1);
        match args.next().as_deref() {
            Some("help") => match args.next() {
                None => Ok(Self::Help),
                Some(command) if matches!(command.as_str(), "help" | "-h" | "--help") => {
                    Ok(Self::Help)
                }
                Some(command) if find_root_command(&command).is_some() => Ok(Self::CommandHelp(
                    std::iter::once(command).chain(args).collect(),
                )),
                Some(command) => Ok(Self::UnknownHelp(command)),
            },
            Some("-h" | "--help") | None => Ok(Self::Help),
            Some(command) => {
                let root = find_root_command(command)
                    .ok_or_else(|| error::invalid_input(format!("unknown command: {command}")))?;
                match root.kind {
                    RootCommandKind::Local(command) => Ok(Self::Local {
                        command,
                        args: args.collect(),
                    }),
                    RootCommandKind::Http => Ok(Self::Http(io::cli::http::PreparedCommand::parse(
                        command,
                        args.collect(),
                    )?)),
                }
            }
        }
    }

    fn before_logging(&self, loader: &core::config_loader::ConfigLoader) -> Result<(), DynError> {
        if let Self::Http(command) = self {
            command.before_logging(loader)?;
        }
        Ok(())
    }

    async fn run(self, loader: &core::config_loader::ConfigLoader) -> Result<(), DynError> {
        match self {
            Self::Help => print_help(),
            Self::CommandHelp(path) => {
                io::cli::http::print_help_path(&path.iter().map(String::as_str).collect::<Vec<_>>())
            }
            Self::UnknownHelp(command) => {
                eprintln!("unknown help command: {command}\n");
                print_help();
            }
            Self::Local { command, args } => run_local_command(loader, command, args).await?,
            Self::Http(command) => command.run(loader).await?,
        }
        Ok(())
    }
}

async fn real_main(args: Vec<String>) -> Result<(), DynError> {
    let loader = core::config_loader::ConfigLoader::capture()?;
    let invocation = PreparedInvocation::parse(args)?;
    invocation.before_logging(&loader)?;
    let _guard = core::logging::init_logging(&loader)?;
    core::tls::ensure_crypto_provider();

    invocation.run(&loader).await
}

fn detect_error_format(args: &[String]) -> CliErrorFormat {
    if args
        .windows(2)
        .any(|window| window[0] == "--output" && window[1] == "json")
    {
        CliErrorFormat::Json
    } else {
        CliErrorFormat::Human
    }
}

fn print_cli_error(err: &(dyn std::error::Error + 'static), format: CliErrorFormat) {
    eprintln!("{}", render_cli_error(err, format));
}

fn render_cli_error(err: &(dyn std::error::Error + 'static), format: CliErrorFormat) -> String {
    match format {
        CliErrorFormat::Human => format!("Error: {err}"),
        CliErrorFormat::Json => {
            let payload = serde_json::json!({ "error": err.to_string() });
            payload.to_string()
        }
    }
}

fn find_root_command(name: &str) -> Option<&'static RootCommand> {
    debug_assert_eq!(
        ROOT_COMMANDS.len(),
        io::cli::http::root_help_command_names().len(),
        "root dispatch table and help catalog command counts must match"
    );
    ROOT_COMMANDS.iter().find(|command| command.name == name)
}

async fn run_local_command(
    loader: &core::config_loader::ConfigLoader,
    command: LocalCommandKind,
    args: Vec<String>,
) -> Result<(), DynError> {
    match command {
        LocalCommandKind::Serve => run_serve_command(loader, args).await,
        LocalCommandKind::Init => run_init(loader, args),
        LocalCommandKind::Apikey => io::cli::apikey::run(loader, args),
        LocalCommandKind::Audit => io::cli::audit::run(loader, args),
        LocalCommandKind::SlhDsa => io::cli::slh_dsa::run(loader, args),
        LocalCommandKind::Version => io::cli::version::run(args),
    }
}

async fn run_serve_command(
    loader: &core::config_loader::ConfigLoader,
    args: Vec<String>,
) -> Result<(), DynError> {
    if matches!(
        args.first().map(String::as_str),
        Some("help" | "-h" | "--help")
    ) {
        io::cli::http::print_help("serve");
        return Ok(());
    }

    run_serve(loader).await
}

async fn run_serve(loader: &core::config_loader::ConfigLoader) -> Result<(), DynError> {
    info!("validating encrypted init file before starting http service");
    let init_state = io::cli::init::load_init_state(loader)?;
    println!("[OK] Boot");
    info!("starting http service");

    if let Err(err) = io::http::run(loader, init_state).await {
        error!(error = %err, "application failed");
        return Err(err);
    }

    info!("application finished successfully");
    Ok(())
}

fn run_init(loader: &core::config_loader::ConfigLoader, args: Vec<String>) -> Result<(), DynError> {
    match args.as_slice() {
        [] => {
            info!("initializing local key material");
            let path = io::cli::init::run_init(loader)?;

            println!("created {path}");
            info!(path, "init completed successfully");
        }
        [command] if matches!(command.as_str(), "help" | "-h" | "--help") => {
            io::cli::http::print_help("init");
        }
        [command] if command == "pub" => {
            let path = io::cli::init::run_init_public(loader)?;
            println!("created {path}");
            info!(path, "init public keys regenerated");
        }
        [command, help]
            if command == "pub" && matches!(help.as_str(), "help" | "-h" | "--help") =>
        {
            io::cli::http::print_help("init");
        }
        [command, ..] if command == "pub" => Err(crate::error::invalid_input(
            "`init pub` does not accept extra arguments; run `vectis init --help` for usage",
        ))?,
        [command, ..] => Err(crate::error::invalid_input(format!(
            "unknown init command: {command}; run `vectis init --help` for usage"
        )))?,
    }

    Ok(())
}

fn print_help() {
    io::cli::http::print_help_path(&[]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn root_dispatch_names() -> Vec<&'static str> {
        ROOT_COMMANDS.iter().map(|command| command.name).collect()
    }

    #[test]
    fn root_dispatch_table_has_no_duplicate_names() {
        let mut seen = HashSet::new();
        for name in root_dispatch_names() {
            assert!(seen.insert(name), "duplicate root command dispatch: {name}");
        }
    }

    #[test]
    fn root_dispatch_table_matches_help_catalog() {
        let dispatch = root_dispatch_names();

        for name in io::cli::http::root_help_command_names() {
            assert!(
                dispatch.contains(name),
                "{name} is listed in root help catalog but missing from dispatch"
            );
        }

        for name in dispatch {
            assert!(
                io::cli::http::root_help_command_names().contains(&name),
                "{name} is dispatched but missing from root help catalog"
            );
        }
    }

    #[test]
    fn every_root_command_has_catalog_help() {
        for name in root_dispatch_names() {
            assert!(
                io::cli::http::has_help_path(&[name]),
                "{name} root command must have catalog help"
            );
        }
    }

    #[test]
    fn http_root_commands_delegate_to_http() {
        for name in io::cli::http::http_help_command_names() {
            let command = find_root_command(name).expect("HTTP root command must be dispatched");
            assert_eq!(
                command.kind,
                RootCommandKind::Http,
                "{name} must delegate to HTTP CLI dispatch"
            );
        }
    }

    #[test]
    fn version_root_command_is_local() {
        let command =
            find_root_command("version").expect("version root command must be dispatched");
        assert_eq!(
            command.kind,
            RootCommandKind::Local(LocalCommandKind::Version)
        );
    }

    #[test]
    fn prepared_root_keeps_local_arguments_and_help_paths() {
        let arguments = ["vectis", "version", "--output", "json"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(matches!(PreparedInvocation::parse(arguments).unwrap(),
            PreparedInvocation::Local { command: LocalCommandKind::Version, args }
            if args == ["--output", "json"]));
        let arguments = ["vectis", "help", "keys", "drop"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(matches!(PreparedInvocation::parse(arguments).unwrap(),
            PreparedInvocation::CommandHelp(path) if path == ["keys", "drop"]));
        let arguments = ["vectis", "help", "missing"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(matches!(PreparedInvocation::parse(arguments).unwrap(),
            PreparedInvocation::UnknownHelp(name) if name == "missing"));
    }

    #[test]
    fn preparation_tolerates_empty_argv() {
        assert!(matches!(
            PreparedInvocation::parse(vec![]).unwrap(),
            PreparedInvocation::Help
        ));
        assert!(matches!(
            PreparedInvocation::parse(vec!["vectis".into()]).unwrap(),
            PreparedInvocation::Help
        ));
        assert!(matches!(
            PreparedInvocation::parse(vec!["vectis".into(), "keys".into()]).unwrap(),
            PreparedInvocation::Http(_)
        ));
    }

    #[tokio::test]
    async fn unknown_root_command_returns_error() {
        let err = real_main(vec![
            String::from("vectis"),
            String::from("definitely-not-a-command"),
        ])
        .await
        .expect_err("unknown root command must fail");

        assert_eq!(err.to_string(), "unknown command: definitely-not-a-command");
    }

    #[test]
    fn init_pub_extra_argument_reports_known_command_usage_error() {
        let err = run_init(
            &core::config_loader::ConfigLoader::from_sources("", |_| None).unwrap(),
            vec![String::from("pub"), String::from("extra")],
        )
        .expect_err("init pub extra argument must fail");

        assert_eq!(
            err.to_string(),
            "`init pub` does not accept extra arguments; run `vectis init --help` for usage"
        );
    }

    #[test]
    fn unknown_init_subcommand_keeps_unknown_command_error() {
        let err = run_init(
            &core::config_loader::ConfigLoader::from_sources("", |_| None).unwrap(),
            vec![String::from("unknown")],
        )
        .expect_err("unknown init subcommand must fail");

        assert_eq!(
            err.to_string(),
            "unknown init command: unknown; run `vectis init --help` for usage"
        );
    }

    #[test]
    fn detects_json_error_format_from_output_flag() {
        let args = vec![
            String::from("vectis"),
            String::from("config"),
            String::from("routes"),
            String::from("add"),
            String::from("--output"),
            String::from("json"),
        ];
        assert_eq!(detect_error_format(&args), CliErrorFormat::Json);

        let args = vec![
            String::from("vectis"),
            String::from("config"),
            String::from("--output"),
            String::from("yaml"),
        ];
        assert_eq!(detect_error_format(&args), CliErrorFormat::Human);
    }

    #[test]
    fn renders_json_cli_errors() {
        let err = crate::core::validation::validate_text_field("field", "")
            .expect_err("empty text must fail");
        let rendered = render_cli_error(err.as_ref(), CliErrorFormat::Json);
        let value: serde_json::Value =
            serde_json::from_str(&rendered).expect("error must render JSON");
        assert_eq!(value["error"], "field must not be empty");

        let human = render_cli_error(err.as_ref(), CliErrorFormat::Human);
        assert_eq!(human, "Error: field must not be empty");
    }

    #[test]
    fn renders_unknown_command_as_json_error() {
        let err = error::invalid_input("unknown command: typo");
        let rendered = render_cli_error(err.as_ref(), CliErrorFormat::Json);
        let value: serde_json::Value =
            serde_json::from_str(&rendered).expect("error must render JSON");

        assert_eq!(value["error"], "unknown command: typo");
    }
}
