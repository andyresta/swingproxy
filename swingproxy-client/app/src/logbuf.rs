//! Keeps the last N log lines in memory for the log panel.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<VecDeque<String>>>,
    cap: usize,
}

impl LogBuffer {
    pub fn new(cap: usize) -> Self {
        LogBuffer { inner: Arc::new(Mutex::new(VecDeque::with_capacity(cap))), cap }
    }

    pub fn lines(&self) -> Vec<String> {
        self.inner.lock().unwrap().iter().cloned().collect()
    }

    /// Lines from elsewhere (the SwingPRO service).
    pub fn push_line(&self, text: &str) {
        self.push(text);
    }

    fn push(&self, text: &str) {
        let mut q = self.inner.lock().unwrap();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if q.len() == self.cap {
                q.pop_front();
            }
            // Drop the long timestamp: keep HH:MM:SS.
            let line = match line.split_once('T') {
                Some((_, rest)) if line.starts_with("20") => rest.get(..8).map(|t| format!("{t}{}", &rest[rest.find(' ').unwrap_or(0)..])).unwrap_or_else(|| line.to_string()),
                _ => line.to_string(),
            };
            q.push_back(line);
        }
    }
}

pub struct LineWriter {
    buf: Vec<u8>,
    target: LogBuffer,
}

impl io::Write for LineWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        self.target.push(&text);
        // Also mirror to stderr (visible when started from a terminal / debug builds).
        eprint!("{text}");
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LineWriter;
    fn make_writer(&'a self) -> Self::Writer {
        LineWriter { buf: Vec::with_capacity(256), target: self.clone() }
    }
}
