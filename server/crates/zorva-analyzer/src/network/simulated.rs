//! Services that answer the guest without the internet.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::{Request, Response, StatusCode};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::Recorder;
use super::ca::RunCa;
use super::web::{self, Body};

const MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_MAIL_LINE_BYTES: u64 = 4096;
const MAX_MAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAIL_TIMEOUT: Duration = Duration::from_mins(1);

const DNS_HEADER_BYTES: usize = 12;
const MAX_DNS_NAME_BYTES: usize = 253;
const DNS_TYPE_A: u16 = 1;

/// Answers each A question with `address`. Without an address, no name exists.
pub async fn dns(socket: UdpSocket, address: Option<Ipv4Addr>, recorder: Recorder) {
    let mut query = [0; 1500];
    loop {
        let (length, client) = match socket.recv_from(&mut query).await {
            Ok(received) => received,
            Err(error) => {
                tracing::debug!(%error, "cannot read a DNS question");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if let Some((name, answer)) = dns_answer(&query[..length], address) {
            recorder.dns(&name);
            let _ = socket.send_to(&answer, client).await;
        }
    }
}

/// Reads one question and returns its name and the answer.
fn dns_answer(query: &[u8], address: Option<Ipv4Addr>) -> Option<(String, Vec<u8>)> {
    let header = query.get(..DNS_HEADER_BYTES)?;
    let is_question = header[2] & 0x80 == 0 && header[4..6] == [0, 1];
    if !is_question {
        return None;
    }
    let mut labels = Vec::new();
    let mut position = DNS_HEADER_BYTES;
    loop {
        let length = usize::from(*query.get(position)?);
        position += 1;
        match length {
            0 => break,
            // A question does not need a pointer to an earlier name.
            64.. => return None,
            _ => {}
        }
        let label = query.get(position..position + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        position += length;
        if position > DNS_HEADER_BYTES + MAX_DNS_NAME_BYTES + 1 {
            return None;
        }
    }
    let end = position + 4;
    let question = query.get(DNS_HEADER_BYTES..end)?;
    let kind = u16::from_be_bytes([query[position], query[position + 1]]);
    let result = address.filter(|_| kind == DNS_TYPE_A);

    let mut answer = header[..2].to_vec();
    let no_such_name = if address.is_some() { 0 } else { 3 };
    // Response with the recursion flags. The question keeps its first flag byte.
    answer.extend([0x80 | (header[2] & 0x79), 0x80 | no_such_name]);
    answer.extend([0, 1, 0, u8::from(result.is_some()), 0, 0, 0, 0]);
    answer.extend(question);
    if let Some(result) = result {
        // Pointer to the name, type A, class IN, 60 seconds, 4 bytes.
        answer.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        answer.extend(result.octets());
    }
    Some((labels.join("."), answer))
}

/// Answers each HTTP request.
pub async fn http(listener: TcpListener, recorder: Recorder) {
    web::accept(listener, |stream| {
        let recorder = recorder.clone();
        async move {
            let Some((address, _)) = destination(&stream) else {
                return;
            };
            web::serve_http(stream, |request| {
                answer(request, "http", address.clone(), recorder.clone())
            })
            .await;
        }
    })
    .await;
}

/// Answers each HTTPS request with a certificate for the requested host.
pub async fn https(listener: TcpListener, ca: Arc<RunCa>, recorder: Recorder) {
    web::accept(listener, |stream| {
        let (ca, recorder) = (ca.clone(), recorder.clone());
        async move {
            let Some((address, port)) = destination(&stream) else {
                return;
            };
            match web::accept_tls(stream, &ca, &address).await {
                Ok((stream, host)) => {
                    let host = web::authority(&host, port, 443);
                    web::serve_http(stream, |request| {
                        answer(request, "https", host.clone(), recorder.clone())
                    })
                    .await;
                }
                Err(failure) => {
                    let host = failure.host.unwrap_or(address);
                    recorder.request("CONNECT", &format!("{host}:{port}"), None, 0, None);
                }
            }
        }
    })
    .await;
}

/// Returns the address and the port that the guest wanted.
fn destination(stream: &TcpStream) -> Option<(String, u16)> {
    let address = stream.local_addr().ok()?;
    Some((address.ip().to_string(), address.port()))
}

async fn answer(
    request: Request<Incoming>,
    scheme: &'static str,
    address: String,
    recorder: Recorder,
) -> Response<Body> {
    let host = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or(&address);
    let url = format!("{scheme}://{host}{}", web::path(request.uri()));
    let method = request.method().to_string();
    let (kind, text) = content(request.uri().path());
    let _ = Limited::new(request.into_body(), MAX_UPLOAD_BYTES)
        .collect()
        .await;
    recorder.request(&method, &url, Some(200), 0, None);
    let mut response = web::text(StatusCode::OK, text);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, hyper::header::HeaderValue::from_static(kind));
    response
}

/// Returns content that agrees with the file name. The default is an empty
/// line, which each shell and most programs can read.
fn content(path: &str) -> (&'static str, &'static str) {
    match Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("html" | "htm" | "php") => {
            ("text/html", "<!doctype html><title>OK</title><p>OK</p>\n")
        }
        Some("json") => ("application/json", "{}\n"),
        _ => ("text/plain", "\n"),
    }
}

/// Accepts each mail and discards it.
pub async fn smtp(listener: TcpListener, recorder: Recorder) {
    web::accept(listener, |stream| {
        let recorder = recorder.clone();
        async move {
            let _ = mail_session(stream, &recorder).await;
        }
    })
    .await;
}

async fn mail_session(stream: TcpStream, recorder: &Recorder) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut recipients: Vec<String> = Vec::new();
    stream.write_all(b"220 mail ESMTP\r\n").await?;
    while let Some(line) = mail_line(&mut stream).await? {
        let command = String::from_utf8_lossy(&line).trim().to_owned();
        let upper = command.to_ascii_uppercase();
        let answer = if let Some(address) = upper
            .starts_with("RCPT TO:")
            .then(|| command["RCPT TO:".len()..].trim())
        {
            if recipients.len() < 100 {
                recipients.push(address.trim_matches(['<', '>']).to_owned());
            }
            "250 OK\r\n"
        } else if upper == "DATA" {
            stream.write_all(b"354 Go ahead\r\n").await?;
            let mut size = 0;
            loop {
                let Some(line) = mail_line(&mut stream).await? else {
                    return Ok(());
                };
                if line == b".\r\n" || line == b".\n" {
                    break;
                }
                size += line.len() as u64;
                if size > MAX_MAIL_BYTES {
                    recorder.limit("mail_bytes", "smtp");
                    return Ok(());
                }
            }
            let url = format!("mailto:{}", recipients.join(","));
            recorder.request("MAIL", &url, None, size, None);
            recipients.clear();
            "250 OK\r\n"
        } else if upper == "QUIT" {
            stream.write_all(b"221 Bye\r\n").await?;
            return stream.shutdown().await;
        } else if ["HELO", "EHLO", "MAIL FROM:", "RSET", "NOOP"]
            .iter()
            .any(|known| upper.starts_with(known))
        {
            "250 OK\r\n"
        } else {
            "502 Not implemented\r\n"
        };
        stream.write_all(answer.as_bytes()).await?;
    }
    Ok(())
}

/// Reads one line, or the first part of a long line.
async fn mail_line(stream: &mut BufReader<TcpStream>) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let read = async {
        stream
            .take(MAX_MAIL_LINE_BYTES)
            .read_until(b'\n', &mut line)
            .await
    };
    let length = tokio::time::timeout(MAIL_TIMEOUT, read).await??;
    Ok((length > 0).then_some(line))
}
