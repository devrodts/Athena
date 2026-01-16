//! Event buffer for collector.

use athena_core::HardwareEvent;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Thread-safe event buffer.
#[derive(Debug, Clone)]
pub struct EventBuffer {
    inner: Arc<Mutex<VecDeque<HardwareEvent>>>,
    capacity: usize,
}

impl EventBuffer {
    /// Create new buffer with given capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            capacity,
        }
    }
    
    /// Push event to buffer.
    pub fn push(&self, event: HardwareEvent) {
        let mut buffer = self.inner.lock().unwrap();
        
        // Drop oldest if at capacity
        if buffer.len() >= self.capacity {
            buffer.pop_front();
        }
        
        buffer.push_back(event);
    }
    
    /// Pop event from buffer.
    pub fn pop(&self) -> Option<HardwareEvent> {
        let mut buffer = self.inner.lock().unwrap();
        buffer.pop_front()
    }
    
    /// Drain all events from buffer.
    pub fn drain_all(&self) -> Vec<HardwareEvent> {
        let mut buffer = self.inner.lock().unwrap();
        buffer.drain(..).collect()
    }
    
    /// Get current size.
    pub fn len(&self) -> usize {
        let buffer = self.inner.lock().unwrap();
        buffer.len()
    }
    
    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    
    /// Clear buffer.
    pub fn clear(&self) {
        let mut buffer = self.inner.lock().unwrap();
        buffer.clear();
    }
}

impl Default for EventBuffer {
    fn default() -> Self {
        Self::new(10000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use athena_core::CounterValues;

    fn make_event(pid: u32) -> HardwareEvent {
        HardwareEvent::new(pid, format!("proc_{}", pid), CounterValues::default())
    }

    #[test]
    fn test_buffer_push_pop() {
        let buffer = EventBuffer::new(100);
        
        buffer.push(make_event(1));
        buffer.push(make_event(2));
        
        assert_eq!(buffer.len(), 2);
        
        let event = buffer.pop().unwrap();
        assert_eq!(event.pid, 1);
        
        assert_eq!(buffer.len(), 1);
    }

    #[test]
    fn test_buffer_overflow() {
        let buffer = EventBuffer::new(3);
        
        buffer.push(make_event(1));
        buffer.push(make_event(2));
        buffer.push(make_event(3));
        buffer.push(make_event(4));
        
        assert_eq!(buffer.len(), 3);
        
        let event = buffer.pop().unwrap();
        assert_eq!(event.pid, 2); // First was dropped
    }

    #[test]
    fn test_buffer_drain() {
        let buffer = EventBuffer::new(100);
        
        buffer.push(make_event(1));
        buffer.push(make_event(2));
        buffer.push(make_event(3));
        
        let events = buffer.drain_all();
        assert_eq!(events.len(), 3);
        assert!(buffer.is_empty());
    }
}
