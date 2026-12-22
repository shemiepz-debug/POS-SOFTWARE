use std::{
    collections::HashMap,
    convert::Infallible,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::response::sse::{Event, KeepAlive, Sse};
use serde_json::Value;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tokio_stream::{wrappers::UnboundedReceiverStream, Stream, StreamExt};

/// (event name, JSON payload)
pub type Frame = (String, String);

/// In-memory fan-out of server-sent events, keyed by channel ("shop:<id>" or "<tenant>:<branch>").
#[derive(Clone, Default)]
pub struct Realtime {
    inner: Arc<Mutex<HashMap<String, Vec<(u64, UnboundedSender<Frame>)>>>>,
    seq: Arc<AtomicU64>,
}

impl Realtime {
    pub fn subscribe(&self, channel: &str) -> Subscription {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = unbounded_channel();
        self.inner
            .lock()
            .unwrap()
            .entry(channel.to_string())
            .or_default()
            .push((id, tx));
        Subscription {
            rx: UnboundedReceiverStream::new(rx),
            rt: self.clone(),
            channel: channel.to_string(),
            id,
        }
    }

    /// Sends to every live subscriber and drops the ones that have gone away.
    pub fn broadcast(&self, channel: &str, event: &str, payload: &Value) -> usize {
        let data = payload.to_string();
        let mut map = self.inner.lock().unwrap();
        let Some(list) = map.get_mut(channel) else {
            return 0;
        };
        list.retain(|(_, tx)| tx.send((event.to_string(), data.clone())).is_ok());
        let n = list.len();
        let empty = list.is_empty();
        if empty {
            map.remove(channel);
        }
        n
    }

    pub fn active_count(&self, channel: &str) -> usize {
        self.inner.lock().unwrap().get(channel).map_or(0, |l| l.len())
    }

    fn unsubscribe(&self, channel: &str, id: u64) {
        let mut map = self.inner.lock().unwrap();
        if let Some(list) = map.get_mut(channel) {
            list.retain(|(i, _)| *i != id);
            let empty = list.is_empty();
            if empty {
                map.remove(channel);
            }
        }
    }
}

/// A live subscription. Dropping it (client disconnected) unsubscribes.
pub struct Subscription {
    rx: UnboundedReceiverStream<Frame>,
    rt: Realtime,
    channel: String,
    id: u64,
}

impl Stream for Subscription {
    type Item = Frame;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Frame>> {
        Pin::new(&mut self.rx).poll_next(cx)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.rt.unsubscribe(&self.channel, self.id);
    }
}

/// Builds an SSE response: a `ready` event first, then every broadcast, with a 20 s keep-alive.
pub fn sse_response(
    ready_event: &str,
    ready: Value,
    sub: Subscription,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let first = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().event(ready_event).data(ready.to_string()),
    ));
    let rest = sub.map(|(name, data)| Ok::<Event, Infallible>(Event::default().event(name).data(data)));
    Sse::new(first.chain(rest)).keep_alive(
        KeepAlive::new().interval(Duration::from_secs(20)).text("ping"),
    )
}
