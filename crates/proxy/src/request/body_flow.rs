use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use openfirewall_core::Reason;
use openfirewall_policy::BodyInspector;
use tokio::sync::mpsc;

use super::body::BodyError;

/// How a body check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowEnd {
    /// The whole body passed, or broke a rule in monitor mode (the reason).
    Done(Option<Reason>),
    /// It broke a rule in enforce mode; the upstream got an error instead of the rest.
    Refused(Reason),
    /// The client's body failed or the upstream stopped reading.
    Broken,
}

/// The start of a body read before deciding how to forward it.
pub(crate) struct Collected {
    /// Frames read so far.
    pub(crate) frames: Vec<Frame<Bytes>>,
    /// The rest, when reading stopped early (monitor mode over a limit).
    pub(crate) rest: Option<Incoming>,
    /// A rule the body broke in monitor mode.
    pub(crate) violation: Option<Reason>,
}

/// Reads a whole body and checks it, before anything is sent upstream.
pub(crate) async fn collect(
    mut body: Incoming,
    inspector: &mut BodyInspector<'_>,
    enforce: bool,
    idle: Duration,
) -> Result<Collected, FlowEnd> {
    let mut frames = Vec::new();
    while let Some(frame) = next_frame(&mut body, idle).await {
        let frame = frame.map_err(|()| FlowEnd::Broken)?;
        if let Some(data) = frame.data_ref()
            && let Err(reason) = inspector.feed(data)
        {
            if enforce {
                return Err(FlowEnd::Refused(reason));
            }
            // Monitor mode: stop buffering, stream the rest unchecked.
            frames.push(frame);
            return Ok(Collected {
                frames,
                rest: Some(body),
                violation: Some(reason),
            });
        }
        frames.push(frame);
    }
    match inspector.finish() {
        Err(reason) if enforce => Err(FlowEnd::Refused(reason)),
        result => Ok(Collected {
            frames,
            rest: None,
            violation: result.err(),
        }),
    }
}

/// The next frame of the client's body; an error when it pauses longer than `idle`.
async fn next_frame(body: &mut Incoming, idle: Duration) -> Option<Result<Frame<Bytes>, ()>> {
    match tokio::time::timeout(idle, body.frame()).await {
        Ok(frame) => frame.map(|frame| frame.map_err(|_| ())),
        Err(_) => Some(Err(())),
    }
}

/// The data of collected frames, joined.
pub(crate) fn join_data(frames: Vec<Frame<Bytes>>) -> Bytes {
    let mut out = BytesMut::new();
    for frame in frames {
        if let Ok(data) = frame.into_data() {
            out.extend_from_slice(&data);
        }
    }
    out.freeze()
}

/// Sends `prefix`, then `rest` frame by frame, checking each. The last frame is held back
/// until the whole body passed, so a body refused at its end never reaches the upstream
/// complete.
pub(crate) async fn pump(
    prefix: Vec<Frame<Bytes>>,
    rest: Option<Incoming>,
    inspector: &mut BodyInspector<'_>,
    tx: mpsc::Sender<Result<Frame<Bytes>, BodyError>>,
    enforce: bool,
    mut violation: Option<Reason>,
    idle: Duration,
) -> FlowEnd {
    let mut held: Option<Frame<Bytes>> = None;
    let mut pending = prefix.into_iter().map(Ok).collect::<Vec<_>>().into_iter();
    let mut rest = rest;
    loop {
        let next = match pending.next() {
            Some(frame) => Some(frame),
            None => match rest.as_mut() {
                Some(body) => next_frame(body, idle).await,
                None => None,
            },
        };
        let Some(frame) = next else { break };
        let Ok(frame) = frame else {
            let _ = tx.send(Err(BodyError::Client)).await;
            return FlowEnd::Broken;
        };
        if violation.is_none()
            && let Some(data) = frame.data_ref()
            && let Err(reason) = inspector.feed(data)
        {
            if enforce {
                let _ = tx.send(Err(BodyError::Refused)).await;
                return FlowEnd::Refused(reason);
            }
            violation = Some(reason);
        }
        if let Some(previous) = held.replace(frame)
            && tx.send(Ok(previous)).await.is_err()
        {
            return FlowEnd::Broken;
        }
    }
    if violation.is_none()
        && let Err(reason) = inspector.finish()
    {
        if enforce {
            let _ = tx.send(Err(BodyError::Refused)).await;
            return FlowEnd::Refused(reason);
        }
        violation = Some(reason);
    }
    if let Some(last) = held
        && tx.send(Ok(last)).await.is_err()
    {
        return FlowEnd::Broken;
    }
    FlowEnd::Done(violation)
}
