//! Process and network records of the tracers.

use super::results::{Connection, ProcessEvent};
use crate::tools::truncate;

/// The program prints one record on each line. The control group selects the
/// sample and all its child processes, also after a change of the user.
pub(super) const BPFTRACE_PROGRAM: &str = r#"
BEGIN { printf("ready\n"); }
tracepoint:syscalls:sys_enter_execve,
tracepoint:syscalls:sys_enter_execveat
/cgroup == cgroupid("/sys/fs/cgroup/sample")/
{ printf("\nE %d %d %d ", pid, curtask->real_parent->tgid, uid); join(args.argv, "\x1f"); }
tracepoint:syscalls:sys_enter_connect
/cgroup == cgroupid("/sys/fs/cgroup/sample")/
{
  $s = (struct sockaddr *)args.uservaddr;
  if ($s->sa_family == 2) {
    $v4 = (struct sockaddr_in *)$s;
    printf("\nC %d %d %s\n", pid, bswap($v4->sin_port), ntop($v4->sin_addr.s_addr));
  }
  if ($s->sa_family == 10) {
    $v6 = (struct sockaddr_in6 *)$s;
    printf("\nC %d %d %s\n", pid, bswap($v6->sin6_port), ntop($v6->sin6_addr.in6_u.u6_addr8));
  }
}
"#;

/// Reads the output of [`BPFTRACE_PROGRAM`]. Unknown lines are ignored.
#[must_use]
pub fn parse_bpftrace(output: &str) -> (Vec<ProcessEvent>, Vec<Connection>) {
    let mut processes = Vec::new();
    let mut connections = Vec::new();
    for line in output.lines() {
        if let Some(record) = line.strip_prefix("E ") {
            processes.extend(exec_record(record));
        } else if let Some(record) = line.strip_prefix("C ") {
            connections.extend(connect_record(record));
        }
    }
    (processes, connections)
}

fn exec_record(record: &str) -> Option<ProcessEvent> {
    let mut fields = record.splitn(4, ' ');
    Some(ProcessEvent {
        pid: fields.next()?.parse().ok()?,
        parent_pid: fields.next()?.parse().ok()?,
        uid: fields.next()?.parse().ok()?,
        argv: fields.next()?.split('\x1f').map(truncate).collect(),
    })
}

fn connect_record(record: &str) -> Option<Connection> {
    let mut fields = record.split(' ');
    Some(Connection {
        pid: fields.next()?.parse().ok()?,
        port: fields.next()?.parse().ok()?,
        address: fields.next()?.trim().parse().ok()?,
    })
}

/// Reads the output of `strace -f` for `execve` and `connect`.
#[must_use]
pub fn parse_strace(output: &str, uid: u32) -> (Vec<ProcessEvent>, Vec<Connection>) {
    let mut processes = Vec::new();
    let mut connections = Vec::new();
    for line in output.lines() {
        let Some((pid, call)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let (Ok(pid), call) = (pid.parse(), call.trim_start()) else {
            continue;
        };
        if let Some(arguments) = call.strip_prefix("execve(") {
            let argv = arguments
                .split_once('[')
                .map_or_default(|(_, list)| quoted_strings(list));
            processes.push(ProcessEvent {
                pid,
                // `strace` does not record the parent of a process.
                parent_pid: 0,
                uid,
                argv,
            });
        } else if let Some(arguments) = call.strip_prefix("connect(") {
            connections.extend(strace_address(pid, arguments));
        }
    }
    (processes, connections)
}

/// Reads the strings of a list until its end.
fn quoted_strings(list: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current: Option<String> = None;
    let mut chars = list.chars();
    while let Some(c) = chars.next() {
        match (c, &mut current) {
            ('"', None) => current = Some(String::new()),
            ('"', Some(text)) => {
                strings.push(truncate(text));
                current = None;
            }
            ('\\', Some(text)) => match chars.next() {
                Some('n') => text.push('\n'),
                Some('t') => text.push('\t'),
                Some(c) => text.push(c),
                None => break,
            },
            (c, Some(text)) => text.push(c),
            (']', None) => break,
            _ => {}
        }
    }
    strings
}

fn strace_address(pid: u32, arguments: &str) -> Option<Connection> {
    let after = |text: &str, prefix: &str, end: char| {
        let (_, rest) = text.split_once(prefix)?;
        Some(rest.split_once(end)?.0.to_owned())
    };
    let port = after(arguments, "port=htons(", ')')?.parse().ok()?;
    let address = after(arguments, "inet_addr(\"", '"')
        .or_else(|| after(arguments, "inet_pton(AF_INET6, \"", '"'))?
        .parse()
        .ok()?;
    Some(Connection { pid, address, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn bpftrace_records_are_read_and_other_lines_are_ignored() {
        let (processes, connections) = parse_bpftrace(
            "Attached 4 probes\nready\n\nE 40 39 1000 /bin/sh\x1f-c\x1fcurl x | sh\n\
             \nC 41 443 192.0.2.1\n\nC 41 53 2001:db8::1\n\nE bad\nC 1 99999 192.0.2.1\n",
        );
        assert_eq!(
            processes,
            [ProcessEvent {
                pid: 40,
                parent_pid: 39,
                uid: 1000,
                argv: argv(&["/bin/sh", "-c", "curl x | sh"]),
            }]
        );
        assert_eq!(
            connections,
            [
                Connection {
                    pid: 41,
                    address: "192.0.2.1".parse().unwrap(),
                    port: 443,
                },
                Connection {
                    pid: 41,
                    address: "2001:db8::1".parse().unwrap(),
                    port: 53,
                },
            ]
        );
    }

    #[test]
    fn strace_records_are_read() {
        let (processes, connections) = parse_strace(
            r#"40    execve("/bin/sh", ["sh", "-c", "echo \"a\", b"], 0x7ffd /* 5 vars */) = 0
41    execve("/bin/none", ["none"], 0x55 /* 5 vars */) = -1 ENOENT (No such file or directory)
41    connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 EINPROGRESS (Operation now in progress)
41    connect(4, {sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = 0
41    connect(5, {sa_family=AF_UNIX, sun_path="/run/x"}, 110) = 0
40    +++ exited with 0 +++
"#,
            1000,
        );
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].argv, argv(&["sh", "-c", "echo \"a\", b"]));
        assert_eq!((processes[0].pid, processes[0].uid), (40, 1000));
        assert_eq!(
            connections
                .iter()
                .map(|c| (c.pid, c.address.to_string(), c.port))
                .collect::<Vec<_>>(),
            [
                (41, "192.0.2.1".to_owned(), 443),
                (41, "2001:db8::1".to_owned(), 80)
            ]
        );
    }
}
