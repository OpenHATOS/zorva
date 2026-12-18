//! Entry point for `zorva-analyzer`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zorva_analyzer::config::DEFAULT_CONFIG_PATH;
use zorva_analyzer::{Config, Identity, enroll};

#[derive(Debug, Parser)]
#[command(
    name = "zorva-analyzer",
    version,
    about = "Zorva deep scan analysis service"
)]
struct Cli {
    /// Path to the analyzer configuration file.
    #[arg(long, global = true, value_name = "PATH", default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Enrol this analysis service with a server and a one-time code.
    Enroll {
        /// Server origin. Overrides `server.url` in the configuration.
        #[arg(long, value_name = "URL")]
        server: Option<String>,
        /// One-time enrolment code from the server console.
        #[arg(long, value_name = "CODE")]
        code: String,
    },
    /// Run the analysis service worker.
    Run,
    /// Build or verify guest images.
    Images {
        /// Image command.
        #[command(subcommand)]
        command: ImagesCommand,
    },
    /// Update the host signature database.
    Signatures {
        /// Signature command.
        #[command(subcommand)]
        command: SignaturesCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ImagesCommand {
    /// Build a guest image and sign its manifest.
    Build {
        /// Image name, for example `static`.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Output directory for the image files.
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
        /// Ed25519 signing key file.
        #[arg(long, value_name = "PATH")]
        signing_key: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SignaturesCommand {
    /// Download signatures and rebuild the read-only signatures disk image.
    Update,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Enroll { server, code } => {
            let response = enroll(&config, server.as_deref(), &code).await?;
            let identity = Identity::load(&config.server.state_dir)?;
            println!("Enrolled analysis service {}", response.service_id);
            println!("Age recipient: {}", identity.age_recipient());
            Ok(())
        }
        Command::Run => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "`zorva-analyzer run` is added in phase 2 task 9",
        )
        .into()),
        Command::Images {
            command:
                ImagesCommand::Build {
                    name,
                    output,
                    signing_key,
                },
        } => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "`zorva-analyzer images build` is added in phase 2 task 2 (name {name}, output {}, key {})",
                output.display(),
                signing_key.display()
            ),
        )
        .into()),
        Command::Signatures {
            command: SignaturesCommand::Update,
        } => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "`zorva-analyzer signatures update` is added in phase 2 task 8",
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_all_phase_two_commands() {
        let cli = Cli::try_parse_from([
            "zorva-analyzer",
            "enroll",
            "--config",
            "/tmp/analyzer.toml",
            "--server",
            "https://zorva.example.org",
            "--code",
            "ABCD",
        ])
        .unwrap();
        assert_eq!(cli.config, PathBuf::from("/tmp/analyzer.toml"));
        assert!(matches!(cli.command, Command::Enroll { .. }));

        let cli = Cli::try_parse_from(["zorva-analyzer", "run", "--config", "/tmp/analyzer.toml"])
            .unwrap();
        assert!(matches!(cli.command, Command::Run));

        let cli = Cli::try_parse_from([
            "zorva-analyzer",
            "images",
            "build",
            "--config",
            "/tmp/analyzer.toml",
            "--name",
            "static",
            "--output",
            "/tmp/images",
            "--signing-key",
            "/tmp/key",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Images {
                command: ImagesCommand::Build { .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "zorva-analyzer",
            "signatures",
            "update",
            "--config",
            "/tmp/analyzer.toml",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Signatures {
                command: SignaturesCommand::Update
            }
        ));
    }
}
