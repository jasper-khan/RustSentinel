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
use std::time::{Duration, Instant};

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
    Status { json: bool },
    Reload,
    Ban { ip: String, duration: String },
    Unban { ip: String, jail: Option<String> },
}

impl Request {
    /// The wire format, one line: `status`, `status --json`, `reload`, `ban 10.0.0.1 5m`, `unban 10.0.0.1 --jail sshd`.
    pub fn parse(line: &str) -> Option<Request> {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["status"] => Some(Request::Status { json: false }),
            ["status", "--json"] => Some(Request::Status { json: true }),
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
            Request::Status { json: false } => "status".into(),
            Request::Status { json: true } => "status --json".into(),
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
            let text = format!("ERR {reason}\n");
            let _ = write_frame(reader.get_mut(), &text);
        }
    }
}

/// How long the engine's thread may block writing one reply. A client that stopped reading
/// must not hold up bans, sweeps or the next request.
#[cfg(not(test))]
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const REPLY_TIMEOUT: Duration = Duration::from_millis(100);

/// Written after the body, with the body's byte length, so a reply cut short at the deadline
/// cannot pass for a complete one.
const REPLY_END: &str = "\u{1f}END\u{1f}";

/// The engine answers with `OK` and optional lines, or `ERR` and the reason. The timeout is
/// for the whole reply: a client that reads slowly must not keep the engine thread for longer.
pub fn reply(mut stream: UnixStream, outcome: Result<String, String>) -> io::Result<()> {
    let text = match outcome {
        Ok(text) if text.is_empty() => "OK\n".to_string(),
        Ok(text) => format!("OK {text}\n"),
        Err(reason) => format!("ERR {reason}\n"),
    };
    write_frame(&mut stream, &text)
}

/// Writes `text` and its trailer, giving up at one deadline for the whole reply. Non-blocking
/// so the deadline is checked between writes: one blocking write can keep making progress for
/// as long as a slow client keeps reading, and never time out.
fn write_frame(stream: &mut UnixStream, text: &str) -> io::Result<()> {
    let bytes = format!("{text}{REPLY_END} {}\n", text.len()).into_bytes();
    stream.set_nonblocking(true)?;
    let deadline = Instant::now() + REPLY_TIMEOUT;
    let mut written = 0;
    while written < bytes.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client did not read the reply in time",
            ));
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the client closed before the reply was written",
                ))
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(left.min(Duration::from_millis(5)));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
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
    decode(&reply)
}

/// Checks the reply's trailer, so a reply cut short at the daemon's deadline cannot pass for
/// a complete one: reporting success then would hide a partial status.
fn decode(reply: &str) -> io::Result<Result<String, String>> {
    let truncated = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the daemon's reply is incomplete (it was cut off, or the daemon runs an older binary)",
        )
    };
    let (body, trailer) = reply.rsplit_once(REPLY_END).ok_or_else(truncated)?;
    let announced: usize = trailer
        .strip_suffix('\n')
        .and_then(|digits| digits.trim().parse().ok())
        .ok_or_else(truncated)?;
    if body.len() != announced {
        return Err(truncated());
    }
    Ok(match body.strip_prefix("OK") {
        Some(text) => Ok(text.trim().to_string()),
        None => Err(body.trim_start_matches("ERR").trim().to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn requests_round_trip_through_their_wire_format() {
        for request in [
            Request::Status { json: false },
            Request::Status { json: true },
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
    fn a_reply_to_a_client_that_stopped_reading_gives_up() {
        use std::time::Instant;
        let (client, server) = UnixStream::pair().unwrap();
        // Far more than the socket buffers hold: the write blocks until the timeout.
        let started = Instant::now();
        let err = reply(server, Ok("x".repeat(8 * 1024 * 1024))).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
        drop(client);
    }

    #[test]
    fn a_slow_reader_cannot_stretch_the_reply_past_the_deadline() {
        use std::time::Instant;
        let (mut client, server) = UnixStream::pair().unwrap();
        // The client makes progress, just far too slowly to finish 8 MiB before the deadline.
        let reader = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            loop {
                match client.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        let started = Instant::now();
        let err = reply(server, Ok("x".repeat(8 * 1024 * 1024))).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
        reader.join().unwrap();
    }

    #[test]
    fn a_complete_reply_has_its_length_and_a_cut_one_is_not_a_success() {
        // A reply written by the daemon carries its own length, so a complete one decodes.
        let (mut client, server) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || reply(server, Ok("a\nb".into())));
        let mut full = String::new();
        client.read_to_string(&mut full).unwrap();
        assert!(worker.join().unwrap().is_ok());
        assert_eq!(decode(&full).unwrap(), Ok("a\nb".to_string()));
        // Cut short, or announcing more than it carried: never a success.
        for text in [
            "OK a\n",
            "OK a\nb\n",
            "OK a\nb\n\u{1f}END\u{1f} 99\n",
            "OK a\nb\n\u{1f}END\u{1f}\n",
        ] {
            assert!(
                matches!(decode(text), Err(e) if e.kind() == io::ErrorKind::InvalidData),
                "{text:?}"
            );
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
