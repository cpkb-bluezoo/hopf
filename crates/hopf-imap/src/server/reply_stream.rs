// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! List replies made as the connection has room for them.
//!
//! A SEARCH, SORT or THREAD of a large mailbox, or a LIST of a large store,
//! used to be formatted whole, joined, formatted again into an untagged
//! response, and queued in one go. Each of these makes the reply from what it
//! lists (numbers, a thread tree, names) a few kilobytes at a time, as the
//! [`Read`] it is sent from is asked for more.

use std::io::Read;

use hopf_core::GenReader;

use crate::server::thread::ThreadNode;

/// About how much each piece of a reply is.
const PIECE: usize = 16 * 1024;

/// `* KEYWORD n n n`, which is `* KEYWORD` alone when there are none.
pub(crate) fn numbers(keyword: &'static str, numbers: Vec<u64>) -> impl Read + Send {
    let mut at = 0;
    let mut begun = false;
    GenReader::new(move |out: &mut Vec<u8>| {
        if !begun {
            begun = true;
            out.extend_from_slice(b"* ");
            out.extend_from_slice(keyword.as_bytes());
        }
        while at < numbers.len() && out.len() < PIECE {
            out.push(b' ');
            out.extend_from_slice(numbers[at].to_string().as_bytes());
            at += 1;
        }
        if at < numbers.len() {
            return true;
        }
        out.extend_from_slice(b"\r\n");
        false
    })
}

/// What is left to write of a thread list.
enum Task {
    /// A `thread-list`: `(`, the chain from the node, then `)`.
    List(ThreadNode),
    /// A node's number, and what follows it in its chain.
    Chain(ThreadNode),
    Close,
}

/// `* THREAD (1 2)(3)`: RFC 5256 §5. The tree is walked with a stack of its
/// own, so that a thread as deep as the mailbox is long does not use the
/// connection's. `None` for no threads, since then there is no response at
/// all.
pub(crate) fn threads(threads: Vec<ThreadNode>) -> Option<impl Read + Send> {
    if threads.is_empty() {
        return None;
    }
    let mut stack: Vec<Task> = threads.into_iter().rev().map(Task::List).collect();
    let mut begun = false;
    Some(GenReader::new(move |out: &mut Vec<u8>| {
        if !begun {
            begun = true;
            out.extend_from_slice(b"* THREAD ");
        }
        while out.len() < PIECE {
            let Some(task) = stack.pop() else {
                out.extend_from_slice(b"\r\n");
                return false;
            };
            match task {
                Task::List(node) => {
                    out.push(b'(');
                    stack.push(Task::Close);
                    stack.push(Task::Chain(node));
                }
                Task::Close => out.push(b')'),
                Task::Chain(node) => {
                    out.extend_from_slice(node.result_number.to_string().as_bytes());
                    let mut children = node.children;
                    match children.len() {
                        0 => {}
                        1 => {
                            out.push(b' ');
                            stack.push(Task::Chain(children.pop().expect("one child")));
                        }
                        _ => {
                            // One space between the chain and the nested
                            // lists, which follow one another with none.
                            out.push(b' ');
                            stack.extend(children.into_iter().rev().map(Task::List));
                        }
                    }
                }
            }
        }
        true
    }))
}

/// The lines of a LIST or LSUB reply, from the entries a storage thread made,
/// each ended by a NUL: `* LIST …`, or `* LSUB …`, except that an entry that
/// is a line already (`STATUS …` of LIST-STATUS) is as it is.
pub(crate) fn list_lines(kind: &'static str, payload: Vec<u8>) -> impl Read + Send {
    let mut at = 0;
    GenReader::new(move |out: &mut Vec<u8>| {
        while at < payload.len() && out.len() < PIECE {
            let end = payload[at..].iter().position(|&b| b == 0).map_or(payload.len(), |n| at + n);
            let entry = &payload[at..end];
            at = end + 1;
            if entry.is_empty() {
                continue;
            }
            out.extend_from_slice(b"* ");
            let line = String::from_utf8_lossy(entry);
            // LIST-STATUS embeds full untagged lines (LIST … / STATUS …).
            if line.starts_with("STATUS ") || line.starts_with("LIST ") || line.starts_with("LSUB ") {
                out.extend_from_slice(line.as_bytes());
            } else {
                out.extend_from_slice(kind.as_bytes());
                out.push(b' ');
                out.extend_from_slice(line.as_bytes());
            }
            out.extend_from_slice(b"\r\n");
        }
        at < payload.len()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::thread::format_thread_response;

    fn all(mut reader: impl Read) -> String {
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn node(n: u64, children: Vec<ThreadNode>) -> ThreadNode {
        ThreadNode { result_number: n, children }
    }

    #[test]
    fn numbers_are_listed_and_none_is_the_keyword_alone() {
        assert_eq!(all(numbers("SEARCH", vec![1, 20, 300])), "* SEARCH 1 20 300\r\n");
        assert_eq!(all(numbers("SORT", Vec::new())), "* SORT\r\n");
    }

    #[test]
    fn a_long_list_of_numbers_is_the_same_whole() {
        let nums: Vec<u64> = (1..=50_000).collect();
        let want = format!(
            "* SEARCH {}\r\n",
            nums.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
        assert_eq!(all(numbers("SEARCH", nums)), want);
    }

    #[test]
    fn threads_are_written_as_they_always_were() {
        let trees = vec![
            node(1, vec![node(2, vec![node(3, Vec::new())])]),
            node(4, vec![node(5, Vec::new()), node(6, vec![node(7, Vec::new()), node(8, Vec::new())])]),
            node(9, Vec::new()),
        ];
        let want = format!("* THREAD {}\r\n", format_thread_response(&trees).unwrap());
        assert_eq!(want, "* THREAD (1 2 3)(4 (5)(6 (7)(8)))(9)\r\n");
        assert_eq!(all(threads(trees).unwrap()), want);
    }

    #[test]
    fn no_threads_is_no_response_at_all() {
        assert!(threads(Vec::new()).is_none());
    }

    #[test]
    fn a_thread_as_deep_as_a_mailbox_is_long_does_not_use_the_stack() {
        // A chain of 20 000, built from the far end. Writing it recursively
        // would use a frame for each, so only its length is checked; it is
        // taken apart again by the reader, one node at a time.
        let mut tree = node(20_000, Vec::new());
        for n in (1..20_000).rev() {
            tree = node(n, vec![tree]);
        }
        let text = all(threads(vec![tree]).unwrap());
        assert!(text.starts_with("* THREAD (1 2 3 4"));
        assert!(text.ends_with(" 19999 20000)\r\n"));
    }

    #[test]
    fn list_entries_get_their_keyword_unless_they_are_lines() {
        let payload = b"(\\HasNoChildren) \"/\" INBOX\0STATUS INBOX (MESSAGES 3)\0\0(\\Noselect) \"/\" Other\0".to_vec();
        assert_eq!(
            all(list_lines("LIST", payload)),
            "* LIST (\\HasNoChildren) \"/\" INBOX\r\n* STATUS INBOX (MESSAGES 3)\r\n* LIST (\\Noselect) \"/\" Other\r\n"
        );
    }
}
