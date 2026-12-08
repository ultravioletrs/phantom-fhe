//! The thread that owns the GPU and collects jobs into batches.

use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

use phantom_lattice::rgsw::{BlindRotationKey, RotationAccelerator, RotationJob};

use crate::tables::Tables;
use crate::vulkan::Rotator;
use crate::Result;

/// Largest number of rotations computed together.
pub const MAX_BATCH: usize = 64;

/// How long to wait for another job before starting an incomplete batch.
/// Callers released by one batch each spend a few milliseconds on the CPU
/// before they come back, and splitting them costs a whole extra batch.
const PATIENCE: Duration = Duration::from_millis(5);

struct Request {
    job: RotationJob,
    reply: Sender<[Vec<u64>; 2]>,
}

/// Handle to the thread. Dropping it stops the thread.
#[derive(Debug)]
pub struct Worker {
    device: String,
    requests: Option<Mutex<Sender<Request>>>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    /// Uploads the key and starts the thread.
    pub fn start(key: &BlindRotationKey) -> Result<Self> {
        let rotator = Rotator::new(&Tables::new(key)?, key.contribution_rows(), MAX_BATCH)?;
        let device = rotator.device().to_owned();
        let (requests, queue) = channel();
        let thread = std::thread::spawn(move || serve(rotator, &queue));
        Ok(Self {
            device,
            requests: Some(Mutex::new(requests)),
            thread: Some(thread),
        })
    }

    pub fn device(&self) -> &str {
        &self.device
    }
}

impl RotationAccelerator for Worker {
    fn run(&self, job: &RotationJob) -> Option<[Vec<u64>; 2]> {
        let (reply, result) = channel();
        let job = job.clone();
        self.requests
            .as_ref()?
            .lock()
            .ok()?
            .send(Request { job, reply })
            .ok()?;
        // Fails if the thread dropped the request.
        result.recv().ok()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Closing the queue ends the thread.
        self.requests = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Serves requests until the queue closes or the device fails. Returning
/// drops the queue, which sends all callers back to the CPU.
fn serve(mut rotator: Rotator, queue: &Receiver<Request>) {
    while let Ok(first) = queue.recv() {
        let mut batch = vec![first];
        while batch.len() < MAX_BATCH {
            match queue.recv_timeout(PATIENCE) {
                Ok(request) => batch.push(request),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        let jobs: Vec<&RotationJob> = batch.iter().map(|request| &request.job).collect();
        let Ok(results) = rotator.run(&jobs) else {
            return;
        };
        for (request, result) in batch.iter().zip(results) {
            // The caller may have gone away.
            let _ = request.reply.send(result);
        }
    }
}
