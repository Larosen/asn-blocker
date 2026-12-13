//! A [`Notifier`] for tests: records what was sent and can be made to fail.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use futures_core::future::BoxFuture;

use super::{Message, Notifier, NotifyConfig, NotifyError};

#[derive(Default)]
pub struct FakeNotifier {
    sent: Mutex<Vec<Message>>,
    failures: Mutex<VecDeque<NotifyError>>,
}

impl FakeNotifier {
    pub fn new() -> FakeNotifier {
        FakeNotifier::default()
    }

    /// The messages that were sent successfully, in order.
    pub fn sent(&self) -> Vec<Message> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The next `send` fails with `e` (one call per queued error).
    pub fn fail_next(&self, e: NotifyError) {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(e);
    }
}

impl Notifier for FakeNotifier {
    fn send(&self, _cfg: &NotifyConfig, m: &Message) -> BoxFuture<'_, Result<(), NotifyError>> {
        let failure = self.failures.lock().unwrap_or_else(PoisonError::into_inner).pop_front();
        let result = match failure {
            Some(e) => Err(e),
            None => {
                self.sent.lock().unwrap_or_else(PoisonError::into_inner).push(m.clone());
                Ok(())
            }
        };
        Box::pin(std::future::ready(result))
    }
}
