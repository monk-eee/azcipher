//! A server whose output nobody reads keeps answering, and stops when asked.

use super::{BIN, Server, TOKEN, azcipher, stderr};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Each is logged once, which is more than the pipe and the log writer hold together.
const REJECTED: usize = 12_000;

fn start() -> Server {
    Server::spawn_unread(
        &["--in-memory"],
        &["--insecure-http", "--auth", "jwks", "--managed-identity"],
        &[("AZCIPHER_IDENTITY_HEADER", "synthetic-header")],
    )
}

/// Sends requests with a token `--auth jwks` rejects, and waits for each answer.
fn reject(address: SocketAddr, count: usize) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut answers = BufReader::new(stream.try_clone().unwrap());
    let request = format!(
        "GET /secrets?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\nauthorization: {TOKEN}\r\n\r\n"
    );
    for number in 1..=count {
        stream.write_all(request.as_bytes()).unwrap();
        let (mut line, mut status, mut length) = (String::new(), String::new(), 0);
        while line != "\r\n" {
            line.clear();
            let read = answers.read_line(&mut line);
            assert!(read.is_ok_and(|read| read > 0), "no answer to {number}");
            if status.is_empty() {
                status.clone_from(&line);
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        assert!(status.starts_with("HTTP/1.1 401"), "{status}");
        answers.read_exact(&mut vec![0; length]).unwrap();
    }
}

#[test]
fn a_log_that_nobody_reads_stops_neither_answers_nor_shutdown() {
    let server = start();
    reject(server.data, REJECTED);
    let ready = azcipher(&["status", "--ready", "--admin-url", &server.admin_url]);
    assert!(ready.status.success(), "{}", stderr(&ready));
    assert!(server.stop().0);
}

#[test]
fn a_late_reader_learns_how_many_lines_are_missing() {
    let mut server = start();
    reject(server.data, REJECTED);
    // The reader starts while the server is stopping, so what is left arrives only because the
    // server waits for it.
    drop(server.stdin.take());
    std::thread::sleep(Duration::from_millis(50));
    drop(server.unread.take());
    let (success, log) = server.stop();
    assert!(success, "{log}");
    let kept = log
        .lines()
        .filter(|line| {
            line.starts_with("INFO azcipher.auth.rejected: ")
                || line.starts_with("INFO azcipher.server.stopped: ")
        })
        .count();
    let dropped: usize = log
        .lines()
        .filter_map(|line| line.strip_prefix("WARN azcipher.log.dropped: dropped "))
        .map(|rest| rest.split(' ').next().unwrap().parse::<usize>().unwrap())
        .sum();
    assert!(dropped > 0, "nothing was dropped");
    assert_eq!(kept + dropped, REJECTED + 1);
}

#[test]
fn closed_standard_output_does_not_end_the_server() {
    let mut child = Command::new(BIN)
        .args(["serve", "--in-memory", "--insecure-http"])
        .args(["--port", "0", "--admin-port", "0"])
        .args(["--shutdown-on-stdin-eof", "--log-format", "text"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut log = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map(Result::unwrap);
    let admin_url = log
        .find_map(|line| Some(line.split_once("listener=admin url=")?.1.to_owned()))
        .expect("no admin address in the log");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !azcipher(&["status", "--ready", "--admin-url", &admin_url])
        .status
        .success()
    {
        assert!(Instant::now() < deadline, "{:?}", log.collect::<Vec<_>>());
    }
    drop(child.stdin.take());
    let rest: Vec<String> = log.collect();
    assert!(child.wait().unwrap().success(), "{rest:?}");
}
