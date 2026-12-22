//! Download of a script.

use std::error::Error as _;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Certificate, Client, ClientBuilder, Url};
use zorva_ipc::scripts::MAX_SCRIPT_BYTES;

/// Longest time without data.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 10;
const NOT_PERMITTED: &str = "use an HTTPS address. Another person can change a script on HTTP";
/// Certificate authorities of the operating system, for Fedora, Debian and openSUSE.
const SYSTEM_ROOTS: &[&str] = &[
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/ca-bundle.pem",
];

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(host) => {
            let host = host.to_string();
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        }
        None => false,
    }
}

/// Tells if the command can download from an address. `first` is the address of the user.
/// A website cannot send the command to a service of this computer.
pub(super) fn permitted(url: &Url, first: &Url) -> bool {
    let local = |url: &Url| url.scheme() == "http" && is_loopback(url);
    url.scheme() == "https" || local(url) && local(first)
}

fn client(url: &Url) -> Result<Client, String> {
    let first = url.clone();
    let settings = || -> ClientBuilder {
        let first = first.clone();
        let builder = Client::builder();
        // HTTP is permitted only because the data does not leave this computer.
        let builder = if first.scheme() == "http" {
            builder.no_proxy()
        } else {
            builder
        };
        builder
            .use_rustls_tls()
            .connect_timeout(READ_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .user_agent("zorva-cli")
            .redirect(Policy::custom(move |attempt| {
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if permitted(attempt.url(), &first) {
                    attempt.follow()
                } else {
                    attempt.error(NOT_PERMITTED)
                }
            }))
    };
    let system = SYSTEM_ROOTS
        .iter()
        .find_map(|path| std::fs::read(path).ok())
        .and_then(|bundle| Certificate::from_pem_bundle(&bundle).ok())
        .filter(|roots| !roots.is_empty())
        .and_then(|roots| {
            let builder = settings().tls_built_in_root_certs(false);
            roots
                .into_iter()
                .fold(builder, ClientBuilder::add_root_certificate)
                .build()
                .ok()
        });
    match system {
        Some(client) => Ok(client),
        // Without a system list, use the list of Mozilla that is in the program.
        None => settings().build().map_err(|error| reason(&error)),
    }
}

/// Returns the reason of the last error in the chain, which has the useful text.
fn reason(error: &reqwest::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(next) = source {
        text = next.to_string();
        source = next.source();
    }
    text
}

/// Downloads a script with one request.
pub(super) async fn download(url: &Url) -> Result<Vec<u8>, String> {
    if !permitted(url, url) {
        return Err(NOT_PERMITTED.to_owned());
    }
    let mut response = client(url)?
        .get(url.clone())
        .send()
        .await
        .map_err(|error| reason(&error))?;
    if !response.status().is_success() {
        return Err(format!("the web server answered {}", response.status()));
    }
    let mut content = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| reason(&error))? {
        if content.len() + chunk.len() > MAX_SCRIPT_BYTES {
            return Err("the script is larger than 5 MiB".to_owned());
        }
        content.extend_from_slice(&chunk);
    }
    if content.is_empty() {
        return Err("the web server sent an empty file".to_owned());
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_only_for_this_computer() {
        for (first, url, expected) in [
            ("https://a.example/x", "https://a.example/x", true),
            ("https://a.example/x", "https://b.example/x", true),
            ("https://a.example/x", "http://a.example/x", false),
            // A website must not send the command to a service of this computer.
            ("https://a.example/x", "http://127.0.0.1/x", false),
            ("http://a.example/x", "http://a.example/x", false),
            ("http://127.0.0.1:80/x", "http://127.0.0.1:81/x", true),
            ("http://localhost/x", "http://[::1]/x", true),
            ("http://localhost/x", "http://a.example/x", false),
            (
                "http://localhost.a.example/",
                "http://localhost.a.example/",
                false,
            ),
            ("file:///etc/passwd", "file:///etc/passwd", false),
        ] {
            let (first, url) = (first.parse().unwrap(), url.parse().unwrap());
            assert_eq!(permitted(&url, &first), expected, "{first} {url}");
        }
    }
}
