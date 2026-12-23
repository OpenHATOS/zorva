//! Entry point for `zorva-analyzer`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use zorva_analyzer::config::DEFAULT_CONFIG_PATH;
use zorva_analyzer::images::ImageName;
use zorva_analyzer::network::helper::HelperOptions;
use zorva_analyzer::sandbox::start_helper::StartOptions;
use zorva_analyzer::signatures::{SignatureTools, Signatures};
use zorva_analyzer::{Config, Identity, enroll};

const DEFAULT_RECIPES_DIR: &str = "/usr/share/zorva-analyzer/images";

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
    /// Give network services to one analysis VM. The service starts this command.
    #[command(hide = true)]
    NetworkHelper(HelperOptions),
    /// Start one VM monitor with its limits. The service starts this command.
    #[command(hide = true)]
    StartVm(StartOptions),
}

#[derive(Debug, Subcommand)]
enum ImagesCommand {
    /// Build a guest image and sign its manifest.
    Build {
        /// Image name: `static` or `dynamic`.
        #[arg(long, value_name = "NAME", value_parser = parse_image_name)]
        name: ImageName,
        /// Output directory for the image files.
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
        /// Ed25519 signing key file in PEM format.
        #[arg(long, value_name = "PATH")]
        signing_key: PathBuf,
        /// Directory with the image recipes and `build.sh`.
        #[arg(long, value_name = "DIR", default_value = DEFAULT_RECIPES_DIR)]
        recipes: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SignaturesCommand {
    /// Download signatures and rebuild the read-only signatures disk image.
    Update,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let result = match &cli.command {
        // The helper removes its privileges before it starts a thread.
        Command::NetworkHelper(options) => {
            zorva_analyzer::network::helper::run(options).map_err(Into::into)
        }
        Command::StartVm(options) => {
            zorva_analyzer::sandbox::start_helper::run(options).map_err(Into::into)
        }
        _ => tokio::runtime::Runtime::new()
            .map_err(Into::into)
            .and_then(|runtime| runtime.block_on(execute(cli))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn execute(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    // The image build can run on a computer without the service.
    let config = || Config::load(&cli.config);
    match cli.command {
        Command::Enroll { server, code } => {
            let config = config()?;
            let response = enroll(&config, server.as_deref(), &code).await?;
            let identity = Identity::load(&config.server.state_dir)?;
            println!("Enrolled analysis service {}", response.service_id);
            println!("Age recipient: {}", identity.age_recipient());
            Ok(())
        }
        Command::NetworkHelper(_) | Command::StartVm(_) => {
            Err("this command runs without the service".into())
        }
        Command::Run => zorva_analyzer::run_cmd::run(config()?).await,
        Command::Images {
            command:
                ImagesCommand::Build {
                    name,
                    output,
                    signing_key,
                    recipes,
                },
        } => build_image(name, &output, &signing_key, &recipes).await,
        Command::Signatures {
            command: SignaturesCommand::Update,
        } => {
            Signatures::new(config()?.signatures, SignatureTools::default())?
                .update()
                .await?;
            println!("The signatures are up to date.");
            Ok(())
        }
    }
}

/// Runs the image build script, which needs Podman and network access.
fn parse_image_name(text: &str) -> Result<ImageName, String> {
    [ImageName::Static, ImageName::Dynamic]
        .into_iter()
        .find(|name| name.as_str() == text)
        .ok_or_else(|| "the images are `static` and `dynamic`".to_owned())
}

async fn build_image(
    name: ImageName,
    output: &Path,
    signing_key: &Path,
    recipes: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let script = recipes.join("build.sh");
    let status = tokio::process::Command::new(&script)
        .args(["--name", name.as_str()])
        .arg("--output")
        .arg(output)
        .arg("--signing-key")
        .arg(signing_key)
        .status()
        .await
        .map_err(|error| format!("cannot start {}: {error}", script.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the image build failed: {status}").into())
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

    #[tokio::test]
    async fn image_build_needs_no_configuration_file() {
        let cli = Cli::try_parse_from([
            "zorva-analyzer",
            "images",
            "build",
            "--config",
            "/nonexistent/config.toml",
            "--name",
            "dynamic",
            "--output",
            "/tmp/images",
            "--signing-key",
            "/tmp/key",
            "--recipes",
            "/nonexistent",
        ])
        .unwrap();
        let error = execute(cli).await.unwrap_err().to_string();
        assert!(error.contains("/nonexistent/build.sh"), "{error}");
    }
}
