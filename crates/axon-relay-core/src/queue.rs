use std::collections::VecDeque;

use axon_wire::Priority;

use crate::RelayCoreError;

/// Per-priority bounded capacities for outbound queues.
#[derive(Debug, Clone, Copy)]
pub struct PriorityQueueCaps {
    pub caps: [usize; Priority::COUNT],
}

impl Default for PriorityQueueCaps {
    fn default() -> Self {
        Self {
            // P0: Control, P1: Terminal, P2: IM/Agent, P3: Bulk
            caps: [256, 512, 512, 128],
        }
    }
}

/// Four-level strict priority queue (`P0 > P1 > P2 > P3`) with bounded memory per tier.
#[derive(Debug)]
pub struct PriorityQueue<T> {
    queues: [VecDeque<T>; Priority::COUNT],
    caps: [usize; Priority::COUNT],
    total_len: usize,
}

impl<T> PriorityQueue<T> {
    pub fn new(caps: PriorityQueueCaps) -> Self {
        Self {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            caps: caps.caps,
            total_len: 0,
        }
    }

    pub fn try_push(&mut self, priority: Priority, item: T) -> Result<(), RelayCoreError> {
        let idx = priority.index();
        if self.queues[idx].len() >= self.caps[idx] {
            return Err(RelayCoreError::QueueFull(priority));
        }
        self.queues[idx].push_back(item);
        self.total_len += 1;
        Ok(())
    }

    /// Pop highest-priority item strictly (`P0` before `P1` before `P2` before `P3`).
    pub fn pop(&mut self) -> Option<(Priority, T)> {
        for (idx, q) in self.queues.iter_mut().enumerate() {
            if let Some(item) = q.pop_front() {
                self.total_len -= 1;
                let prio = match idx {
                    0 => Priority::P0,
                    1 => Priority::P1,
                    2 => Priority::P2,
                    _ => Priority::P3,
                };
                return Some((prio, item));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.total_len
    }

    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn len_for(&self, priority: Priority) -> usize {
        self.queues[priority.index()].len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_and_p1_strictly_preempt_p3() {
        let mut q = PriorityQueue::new(PriorityQueueCaps::default());
        q.try_push(Priority::P3, "bulk-1").unwrap();
        q.try_push(Priority::P3, "bulk-2").unwrap();
        q.try_push(Priority::P2, "chat-1").unwrap();
        q.try_push(Priority::P1, "keystroke-1").unwrap();
        q.try_push(Priority::P0, "handshake-1").unwrap();

        assert_eq!(q.pop(), Some((Priority::P0, "handshake-1")));
        assert_eq!(q.pop(), Some((Priority::P1, "keystroke-1")));
        assert_eq!(q.pop(), Some((Priority::P2, "chat-1")));
        assert_eq!(q.pop(), Some((Priority::P3, "bulk-1")));
        assert_eq!(q.pop(), Some((Priority::P3, "bulk-2")));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn bounded_p3_returns_queue_full_without_blocking_p1() {
        let mut q = PriorityQueue::new(PriorityQueueCaps { caps: [4, 4, 4, 2] });
        q.try_push(Priority::P3, 1).unwrap();
        q.try_push(Priority::P3, 2).unwrap();
        assert!(matches!(
            q.try_push(Priority::P3, 3),
            Err(RelayCoreError::QueueFull(Priority::P3))
        ));
        // P1 is unaffected by P3 saturation
        assert!(q.try_push(Priority::P1, 99).is_ok());
        assert_eq!(q.pop(), Some((Priority::P1, 99)));
    }
}
