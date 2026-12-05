//! The control socket: the only way the CLI talks to the running daemon. One line goes in,
//! a few lines come out, and the engine's single thread answers, so no second writer exists.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::Msg;

/// One request is at most this long; a longer one is refused unread.
pub const MAX_REQUEST: usize = 4096;
/// How long the single control thread waits for one client to finish its request. A client
/// that connects and sends nothing must not block every other CLI call for a minute.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a CLI waits for the daemon's answer; a reload may apply a large nft batch.
const WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Status,
    Reload,
    Ban { ip: String, duration: String },
    Unban { ip: String, jail: Option<String> },
}

impl Request {
    /// The wire format, one line: `status`, `reload`, `ban 10.0.0.1 5m`, `unban 10.0.0.1 --jail sshd`.
    pub fn parse(line: &str) -> Option<Request> {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["status"] => Some(Request::Status),
            ["reload"] => Some(Request::Reload),
            ["ban", ip, duration] => Some(Request::Ban {
                ip: (*ip).into(),
                duration: (*duration).into(),
            }),
            ["unban", ip] => Some(Request::Unban {
                ip: (*ip).into(),
                jail: None,
            }),
            ["unban", ip, "--jail", jail] => Some(Request::Unban {
                ip: (*ip).into(),
                jail: Some((*jail).into()),
            }),
            _ => None,
        }
    }

    pub fn line(&self) -> String {
        match self {
            Request::Status => "status".into(),
            Request::Reload => "reload".into(),
            Request::Ban { ip, duration } => format!("ban {ip} {duration}"),
            Request::Unban {
                ip,
                jail: Some(jail),
            } => format!("unban {ip} --jail {jail}"),
            Request::Unban { ip, jail: None } => format!("unban {ip}"),
        }
    }
}

/// The daemon's side: the bound socket and the thread that queues requests for the engine.
pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Binds `path`. A socket file left behind by a killed daemon is removed first: the
    /// caller holds the writer lock, so nobody can be listening on it.
    pub fn bind(path: &Path, tx: SyncSender<Msg>) -> io::Result<Server> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
            // Only the daemon's owner and group may give orders: 0660.
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "{} exists and is not a socket",
                    path.display()
                )))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::Builder::new()
            .name("rustsentinel-control".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        serve(stream, &tx);
                    }
                }
            })?;
        Ok(Server {
            path: path.to_path_buf(),
            stop,
            thread: Some(thread),
        })
    }

    /// Stops accepting, waits for the thread and removes the socket file.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // One connection the loop will not serve, to wake it out of `accept`.
        let _ = UnixStream::connect(&self.path);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Reads one request and queues it for the engine, which owns the stream from then on.
fn serve(stream: UnixStream, tx: &SyncSender<Msg>) {
    let _ = stream.set_read_timeout(Some(REQUEST_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let outcome = match (&mut reader)
        .take(MAX_REQUEST as u64 + 1)
        .read_until(b'\n', &mut line)
    {
        Err(e) => Err(format!("cannot read the request: {e}")),
        Ok(_) if line.len() > MAX_REQUEST => {
            Err(format!("request longer than {MAX_REQUEST} bytes"))
        }
        Ok(_) if !line.ends_with(b"\n") => Err("request ended without a newline".to_string()),
        Ok(_) => match std::str::from_utf8(line.trim_ascii_end()) {
            Err(_) => Err("request is not UTF-8".to_string()),
            Ok(text) => Request::parse(text)
                .ok_or_else(|| "unknown request; see rustsentinel --help".to_string()),
        },
    };
    match outcome {
        Ok(request) => {
            // Into the engine's queue with everything else, to be handled strictly in order.
            let _ = tx.send(Msg::Ctrl(request, reader.into_inner()));
        }
        Err(reason) => {
            let _ = reader
                .get_mut()
                .write_all(format!("ERR {reason}\n").as_bytes());
        }
    }
}

/// The engine answers with `OK` and optional lines, or `ERR` and the reason.
pub fn reply(mut stream: UnixStream, outcome: Result<String, String>) -> io::Result<()> {
    let text = match outcome {
        Ok(text) if text.is_empty() => "OK\n".to_string(),
        Ok(text) => format!("OK {text}\n"),
        Err(reason) => format!("ERR {reason}\n"),
    };
    stream.write_all(text.as_bytes())
}

/// The CLI's side: sends one line, reads the reply until the daemon closes the connection.
/// The outer `Err` is a transport problem, the inner one the daemon's refusal.
pub fn ask(socket: &Path, request: &Request) -> io::Result<Result<String, String>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    stream.write_all(request.line().as_bytes())?;
    stream.write_all(b"\n")?;
    // Half-close: the daemon now knows the request is complete.
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(match reply.strip_prefix("OK") {
        Some(text) => Ok(text.trim().to_string()),
        None => Err(reply.trim_start_matches("ERR").trim().to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn requests_round_trip_through_their_wire_format() {
        for request in [
            Request::Status,
            Request::Reload,
            Request::Ban {
                ip: "10.0.0.1".into(),
                duration: "permanent".into(),
            },
            Request::Unban {
                ip: "fd00::2".into(),
                jail: Some("sshd".into()),
            },
            Request::Unban {
                ip: "10.0.0.1".into(),
                jail: None,
            },
        ] {
            assert_eq!(Request::parse(&request.line()), Some(request));
        }
        for junk in [
            "",
            "ban 10.0.0.1",
            "unban",
            "ban 10.0.0.1 5m extra",
            "status now",
            "reload --force",
            "unban 1.2.3.4 --jail",
        ] {
            assert_eq!(Request::parse(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn oversized_unknown_and_incomplete_requests_are_refused_with_a_reason() {
        for (input, expected) in [
            (
                vec![b'a'; MAX_REQUEST + 10],
                "ERR request longer than 4096 bytes",
            ),
            (b"explode everything\n".to_vec(), "ERR unknown request"),
            (
                b"ban 10.0.0.1 5m".to_vec(),
                "ERR request ended without a newline",
            ),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (tx, rx) = sync_channel(1);
            let worker = thread::spawn(move || serve(server, &tx));
            client.write_all(&input).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            worker.join().unwrap();
            assert!(reply.starts_with(expected), "{reply}");
            assert!(rx.try_recv().is_err());
        }
    }
}
