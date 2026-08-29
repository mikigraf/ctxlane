#![forbid(unsafe_code)]

use clap::Parser;

use ctxlane::{
    binary::{BinaryOverrides, set_binary_overrides},
    cli::Cli,
    commands,
    config::AppPaths,
};

#[cfg(all(feature = "unqualified-automation", not(target_os = "linux")))]
use ctxlane::cli::{Command, McpCommand};

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("{}", error.render_for_terminal());
            std::process::exit(error.exit_code().into());
        }
    }
}

fn run() -> ctxlane::Result<i32> {
    let cli = Cli::parse();

    // Unsupported MCP transport must fail before any path discovery, binary
    // override, migration guard, authority, credential, or store work. The
    // Linux connector performs its own authenticated socket setup later;
    // this early branch is only the platform boundary.
    #[cfg(all(feature = "unqualified-automation", not(target_os = "linux")))]
    if let Some(Command::Mcp(args)) = cli.command.as_ref() {
        let McpCommand::Serve(serve) = &args.command;
        if !serve.stdio {
            return Err(ctxlane::Error::InvalidInput(
                "MCP serving requires the explicit `--stdio` transport".to_owned(),
            ));
        }
        return Err(ctxlane::Error::PolicyRefused(
            "MCP automation is unsupported on this platform".to_owned(),
        ));
    }

    set_binary_overrides(BinaryOverrides {
        claude: cli.claude_bin.clone(),
        codex: cli.codex_bin.clone(),
    })?;
    let paths = AppPaths::discover(cli.root.as_deref())?;
    let _migration_guard = commands::guard_startup(&cli, &paths)?;
    commands::execute(cli, &paths)
}
