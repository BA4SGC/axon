use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axon_wire::Priority;
use tokio::sync::Notify;

use crate::TransportError;

struct Shared<T> {
    queues: [VecDeque<T>; Priority::COUNT],
    caps: [usize; Priority::COUNT],
    closed: bool,
}

/// Bounded 4-level strict priority sender (`P0 > P1 > P2 > P3`).
#[derive(Clone)]
pub struct PrioritySender<T> {
    shared: Arc<Mutex<Shared<T>>>,
    notify: Arc<Notify>,
}

pub struct PriorityReceiver<T> {
    shared: Arc<Mutex<Shared<T>>>,
    notify: Arc<Notify>,
}

pub fn priority_channel<T>(
    caps: [usize; Priority::COUNT],
) -> (PrioritySender<T>, PriorityReceiver<T>) {
    let shared = Arc::new(Mutex::new(Shared {
        queues: [
            VecDeque::new(),
            VecDeque::new(),
            VecDeque::new(),
            VecDeque::new(),
        ],
        caps,
        closed: false,
    }));
    let notify = Arc::new(Notify::new());
    (
        PrioritySender {
            shared: Arc::clone(&shared),
            notify: Arc::clone(&notify),
        },
        PriorityReceiver { shared, notify },
    )
}

impl<T> PrioritySender<T> {
    pub fn try_send(&self, priority: Priority, item: T) -> Result<(), TransportError> {
        let mut guard = self.shared.lock().map_err(|_| TransportError::Closed)?;
        if guard.closed {
            return Err(TransportError::Closed);
        }
        let idx = priority.index();
        if guard.queues[idx].len() >= guard.caps[idx] {
            return Err(TransportError::QueueFull(priority));
        }
        guard.queues[idx].push_back(item);
        drop(guard);
        self.notify.notify_one();
        Ok(())
    }

    pub fn close(&self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.closed = true;
        }
        self.notify.notify_waiters();
    }
}

impl<T> PriorityReceiver<T> {
    /// Pop the highest-priority pending item, waiting asynchronously if all queues are empty.
    pub async fn recv(&mut self) -> Option<(Priority, T)> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = match self.shared.lock() {
                    Ok(g) => g,
                    Err(_) => return None,
                };
                for (idx, q) in guard.queues.iter_mut().enumerate() {
                    if let Some(item) = q.pop_front() {
                        let prio = match idx {
                            0 => Priority::P0,
                            1 => Priority::P1,
                            2 => Priority::P2,
                            _ => Priority::P3,
                        };
                        return Some((prio, item));
                    }
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn strict_priority_preemption() {
        let (tx, mut rx) = priority_channel([16, 16, 16, 16]);
        tx.try_send(Priority::P3, "bulk").unwrap();
        tx.try_send(Priority::P2, "chat").unwrap();
        tx.try_send(Priority::P1, "term").unwrap();
        tx.try_send(Priority::P0, "ctrl").unwrap();

        assert_eq!(rx.recv().await, Some((Priority::P0, "ctrl")));
        assert_eq!(rx.recv().await, Some((Priority::P1, "term")));
        assert_eq!(rx.recv().await, Some((Priority::P2, "chat")));
        assert_eq!(rx.recv().await, Some((Priority::P3, "bulk")));
    }
}
