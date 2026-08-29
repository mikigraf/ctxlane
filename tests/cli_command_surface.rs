use clap::CommandFactory;

use ctxlane::cli::Cli;

#[cfg(not(feature = "unqualified-automation"))]
#[test]
fn default_cli_excludes_unqualified_automation_commands() {
    let command = Cli::command();
    let command_names = command
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect::<Vec<_>>();

    for unavailable in ["exec", "leases", "mcp", "service"] {
        assert!(
            !command_names.contains(&unavailable),
            "default CLI must not expose `{unavailable}`"
        );
    }

    let automation = command
        .find_subcommand("automation")
        .unwrap_or_else(|| panic!("automation diagnostics command is available"));
    let automation_names = automation
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect::<Vec<_>>();
    assert_eq!(automation_names, ["status", "doctor"]);

    let profile = command
        .find_subcommand("profile")
        .unwrap_or_else(|| panic!("profile command is available"));
    assert!(
        profile.find_subcommand("automation").is_none(),
        "default CLI must not expose profile automation mutation"
    );
}

#[cfg(feature = "unqualified-automation")]
#[test]
fn feature_enabled_cli_exposes_unqualified_automation_commands() {
    let command = Cli::command();
    let command_names = command
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect::<Vec<_>>();

    for available in ["exec", "leases", "mcp", "service"] {
        assert!(
            command_names.contains(&available),
            "feature-enabled CLI must expose `{available}`"
        );
    }

    let profile = command
        .find_subcommand("profile")
        .unwrap_or_else(|| panic!("profile command is available"));
    assert!(
        profile.find_subcommand("automation").is_some(),
        "feature-enabled CLI must expose profile automation mutation"
    );
}
