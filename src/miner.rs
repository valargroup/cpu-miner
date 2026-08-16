//! Stratum connection lifecycle and solver worker coordination.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};

use futures::{SinkExt, StreamExt};
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{sleep, timeout, Instant},
};
use tokio_util::codec::{Framed, LinesCodec};

use crate::{
    config::{Cli, Endpoint},
    protocol::{
        self, JobNotification, Notification, ProtocolError, Response, ServerMessage,
        ShareSubmission, MAX_LINE_LENGTH,
    },
    work::{solve_batch, MiningJob, NonceSequence, WorkError},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const STATS_INTERVAL: Duration = Duration::from_secs(30);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
const SUBSCRIBE_ID: u64 = 1;
const AUTHORIZE_ID: u64 = 2;
const FIRST_SUBMIT_ID: u64 = 3;

/// Runs the miner until Ctrl-C.
pub async fn run(cli: Cli) -> Result<(), MinerError> {
    if cli.threads == 0 {
        return Err(MinerError::InvalidThreadCount);
    }
    let worker = cli.user.ok_or(MinerError::MissingWorker)?;
    let mut endpoint = cli.server;
    let mut reconnect_delay = Duration::from_secs(1);

    loop {
        tracing::info!(server = %endpoint, threads = cli.threads, "connecting to Stratum pool");
        match run_connection(endpoint.clone(), &worker, &cli.password, cli.threads).await {
            Ok(ConnectionExit::Shutdown) => return Ok(()),
            Ok(ConnectionExit::Reconnect {
                endpoint: replacement,
                wait,
            }) => {
                if let Some(replacement) = replacement {
                    endpoint = replacement;
                }
                let wait = wait.max(Duration::from_secs(1));
                tracing::info!(?wait, server = %endpoint, "pool requested reconnect");
                if sleep_or_shutdown(wait).await {
                    return Ok(());
                }
                reconnect_delay = Duration::from_secs(1);
            }
            Err(error) if error.is_fatal() => return Err(error),
            Err(error) => {
                tracing::warn!(
                    ?error,
                    ?reconnect_delay,
                    server = %endpoint,
                    "Stratum connection ended; retrying"
                );
                if sleep_or_shutdown(reconnect_delay).await {
                    return Ok(());
                }
                reconnect_delay = reconnect_delay.saturating_mul(2).min(MAX_RECONNECT_DELAY);
            }
        }
    }
}

enum ConnectionExit {
    Shutdown,
    Reconnect {
        endpoint: Option<Endpoint>,
        wait: Duration,
    },
}

async fn run_connection(
    endpoint: Endpoint,
    worker: &str,
    password: &str,
    threads: usize,
) -> Result<ConnectionExit, MinerError> {
    let stream = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((endpoint.host(), endpoint.port())),
    )
    .await
    .map_err(|_| MinerError::Timeout("connect"))??;
    stream.set_nodelay(true)?;

    let framed = Framed::new(stream, LinesCodec::new_with_max_length(MAX_LINE_LENGTH));
    let (mut writer, mut reader) = framed.split();

    send_line(
        &mut writer,
        protocol::subscribe_request(
            SUBSCRIBE_ID,
            concat!("cpu-miner/", env!("CARGO_PKG_VERSION")),
            endpoint.host(),
            endpoint.port(),
        )?,
    )
    .await?;

    let (job_sender, job_receiver) = watch::channel(None);
    let (solver_sender, mut solver_receiver) = mpsc::channel(64);
    let worker_handles = start_workers(threads, job_receiver, solver_sender);

    let mut subscribed_nonce = None;
    let mut authorized = false;
    let mut current_target = None;
    let mut pending_job: Option<JobNotification> = None;
    let mut pending_job_target = None;
    let mut generation = 0_u64;
    let mut active_generation = None;
    let mut next_request_id = FIRST_SUBMIT_ID;
    let mut pending_submissions = HashSet::new();
    let mut stats = Stats::default();
    let connected_at = StdInstant::now();
    let mut stats_tick = tokio::time::interval(STATS_INTERVAL);
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    stats_tick.tick().await;

    let handshake_deadline = sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(handshake_deadline);
    let inactivity_deadline = sleep(INACTIVITY_TIMEOUT);
    tokio::pin!(inactivity_deadline);
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    let result = loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("shutting down miner");
                break Ok(ConnectionExit::Shutdown);
            }
            _ = &mut handshake_deadline, if !authorized => {
                break Err(MinerError::Timeout("subscribe and authorize"));
            }
            _ = &mut inactivity_deadline => {
                break Err(MinerError::Timeout("pool inactivity"));
            }
            _ = stats_tick.tick() => {
                stats.log(connected_at.elapsed());
            }
            event = solver_receiver.recv() => {
                let Some(event) = event else {
                    break Err(MinerError::WorkersStopped);
                };
                match event {
                    SolverEvent::Progress { generation: event_generation, attempts } => {
                        if active_generation == Some(event_generation) {
                            stats.attempts = stats.attempts.saturating_add(attempts);
                        }
                    }
                    SolverEvent::Share { generation: event_generation, submission } => {
                        if active_generation != Some(event_generation) {
                            stats.stale = stats.stale.saturating_add(1);
                            continue;
                        }
                        let request_id = next_request_id;
                        next_request_id = next_request_id.checked_add(1).unwrap_or(FIRST_SUBMIT_ID);
                        let line = protocol::submit_request(request_id, worker, &submission)?;
                        send_line(&mut writer, line).await?;
                        pending_submissions.insert(request_id);
                        stats.submitted = stats.submitted.saturating_add(1);
                    }
                }
            }
            frame = reader.next() => {
                let frame = match frame {
                    Some(Ok(frame)) => frame,
                    Some(Err(error)) => break Err(MinerError::Frame(error)),
                    None => break Err(MinerError::ConnectionClosed),
                };
                inactivity_deadline.as_mut().reset(Instant::now() + INACTIVITY_TIMEOUT);
                let message = protocol::parse_server_message(&frame)?;
                match message {
                    ServerMessage::Response(response) if response.id == SUBSCRIBE_ID => {
                        let subscription = response.subscription()?;
                        tracing::info!(
                            nonce_1_bytes = subscription.nonce_1.len(),
                            resumable = subscription.session_id.is_some(),
                            "subscribed to pool"
                        );
                        subscribed_nonce = Some(subscription.nonce_1);
                        send_line(
                            &mut writer,
                            protocol::authorize_request(AUTHORIZE_ID, worker, password)?,
                        )
                        .await?;
                    }
                    ServerMessage::Response(response) if response.id == AUTHORIZE_ID => {
                        match response.accepted() {
                            Ok(true) => {}
                            Ok(false) => break Err(MinerError::AuthorizationRejected),
                            Err(ProtocolError::Server(error)) => {
                                break Err(MinerError::AuthorizationFailed(error.to_string()));
                            }
                            Err(error) => break Err(error.into()),
                        }
                        authorized = true;
                        tracing::info!(worker, "pool worker authorized");
                        dispatch_pending_job(
                            &mut pending_job,
                            &mut pending_job_target,
                            &subscribed_nonce,
                            &mut generation,
                            &mut active_generation,
                            &job_sender,
                        )?;
                    }
                    ServerMessage::Response(response)
                        if pending_submissions.remove(&response.id) =>
                    {
                        handle_submission_response(response, &mut stats);
                    }
                    ServerMessage::Response(response) => {
                        tracing::debug!(id = response.id, "ignoring unexpected Stratum response");
                    }
                    ServerMessage::Notification(Notification::SetTarget(target)) => {
                        current_target = Some(target);
                        if pending_job.is_some() && pending_job_target.is_none() {
                            pending_job_target = Some(target);
                        }
                        tracing::debug!(target = %hex::encode(target), "updated pool target");
                        if authorized {
                            dispatch_pending_job(
                                &mut pending_job,
                                &mut pending_job_target,
                                &subscribed_nonce,
                                &mut generation,
                                &mut active_generation,
                                &job_sender,
                            )?;
                        }
                    }
                    ServerMessage::Notification(Notification::Job(job)) => {
                        let clean_jobs = job.clean_jobs;
                        pending_job = Some(job);
                        pending_job_target = current_target;
                        if authorized {
                            dispatch_pending_job(
                                &mut pending_job,
                                &mut pending_job_target,
                                &subscribed_nonce,
                                &mut generation,
                                &mut active_generation,
                                &job_sender,
                            )?;
                        }
                        tracing::debug!(clean_jobs, "received pool job");
                    }
                    ServerMessage::Notification(Notification::Reconnect(reconnect)) => {
                        let replacement = match (reconnect.host, reconnect.port) {
                            (Some(host), Some(port)) => {
                                let authority = if host.contains(':') {
                                    format!("[{host}]:{port}")
                                } else {
                                    format!("{host}:{port}")
                                };
                                Some(format!("stratum+tcp://{authority}").parse()?)
                            }
                            (None, None) => None,
                            _ => break Err(MinerError::InvalidReconnect),
                        };
                        break Ok(ConnectionExit::Reconnect {
                            endpoint: replacement,
                            wait: Duration::from_secs(reconnect.wait_seconds),
                        });
                    }
                    ServerMessage::Notification(Notification::Unknown(method)) => {
                        tracing::debug!(method, "ignoring unsupported Stratum notification");
                    }
                }
            }
        }
    };

    drop(job_sender);
    drop(solver_receiver);
    for handle in worker_handles {
        if let Err(error) = handle.await {
            tracing::warn!(?error, "solver worker task failed while stopping");
        }
    }
    result
}

async fn sleep_or_shutdown(duration: Duration) -> bool {
    tokio::select! {
        _ = sleep(duration) => false,
        result = tokio::signal::ctrl_c() => {
            if let Err(error) = result {
                tracing::warn!(?error, "failed to listen for Ctrl-C");
            }
            true
        }
    }
}

fn dispatch_pending_job(
    pending_job: &mut Option<JobNotification>,
    pending_target: &mut Option<[u8; 32]>,
    nonce_1: &Option<Vec<u8>>,
    generation: &mut u64,
    active_generation: &mut Option<u64>,
    sender: &watch::Sender<Option<Arc<MiningJob>>>,
) -> Result<(), MinerError> {
    let (Some(nonce_1), Some(target)) = (nonce_1, *pending_target) else {
        return Ok(());
    };
    let Some(notification) = pending_job.take() else {
        return Ok(());
    };
    *pending_target = None;

    *generation = generation.saturating_add(1);
    let job = Arc::new(MiningJob::new(
        *generation,
        notification,
        nonce_1.clone(),
        target,
    )?);
    tracing::info!(
        job_id = job.job_id,
        generation = job.generation,
        nonce_2_bytes = job.nonce_2_length(),
        "starting pool job"
    );
    *active_generation = Some(job.generation);
    sender
        .send(Some(job))
        .map_err(|_| MinerError::WorkersStopped)
}

fn handle_submission_response(response: Response, stats: &mut Stats) {
    match response.accepted() {
        Ok(true) => {
            stats.accepted = stats.accepted.saturating_add(1);
            tracing::info!(
                accepted = stats.accepted,
                rejected = stats.rejected,
                "pool accepted share"
            );
        }
        Ok(false) => {
            stats.rejected = stats.rejected.saturating_add(1);
            tracing::warn!(id = response.id, "pool rejected share without an error");
        }
        Err(ProtocolError::Server(error)) => {
            stats.rejected = stats.rejected.saturating_add(1);
            if error.code == 21 {
                stats.stale = stats.stale.saturating_add(1);
            }
            tracing::warn!(
                id = response.id,
                code = error.code,
                message = error.message,
                "pool rejected share"
            );
        }
        Err(error) => {
            stats.rejected = stats.rejected.saturating_add(1);
            tracing::warn!(id = response.id, ?error, "invalid share response");
        }
    }
}

fn start_workers(
    worker_count: usize,
    job_receiver: watch::Receiver<Option<Arc<MiningJob>>>,
    event_sender: mpsc::Sender<SolverEvent>,
) -> Vec<JoinHandle<()>> {
    (0..worker_count)
        .map(|worker_id| {
            let receiver = job_receiver.clone();
            let sender = event_sender.clone();
            tokio::task::spawn_blocking(move || {
                run_worker(worker_id, worker_count, receiver, sender)
            })
        })
        .collect()
}

fn run_worker(
    worker_id: usize,
    worker_count: usize,
    mut receiver: watch::Receiver<Option<Arc<MiningJob>>>,
    sender: mpsc::Sender<SolverEvent>,
) {
    loop {
        let job = loop {
            match receiver.has_changed() {
                Ok(true) => {
                    if let Some(job) = receiver.borrow_and_update().clone() {
                        break job;
                    }
                }
                Ok(false) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => return,
            }
        };

        let Ok(mut sequence) = NonceSequence::new(&job.nonce_1, worker_id, worker_count) else {
            tracing::error!(worker_id, "failed to create worker nonce partition");
            return;
        };

        loop {
            let batch = solve_batch(&job, &mut sequence, || {
                receiver.has_changed().unwrap_or(true)
            });
            if sender
                .blocking_send(SolverEvent::Progress {
                    generation: job.generation,
                    attempts: batch.attempts,
                })
                .is_err()
            {
                return;
            }
            for submission in batch.shares {
                if sender
                    .blocking_send(SolverEvent::Share {
                        generation: job.generation,
                        submission,
                    })
                    .is_err()
                {
                    return;
                }
            }
            if batch.cancelled || receiver.has_changed().unwrap_or(true) {
                break;
            }
        }
    }
}

async fn send_line(
    writer: &mut futures::stream::SplitSink<Framed<TcpStream, LinesCodec>, String>,
    line: String,
) -> Result<(), MinerError> {
    timeout(IO_TIMEOUT, writer.send(line))
        .await
        .map_err(|_| MinerError::Timeout("write"))??;
    Ok(())
}

enum SolverEvent {
    Progress {
        generation: u64,
        attempts: u64,
    },
    Share {
        generation: u64,
        submission: ShareSubmission,
    },
}

#[derive(Default)]
struct Stats {
    attempts: u64,
    submitted: u64,
    accepted: u64,
    rejected: u64,
    stale: u64,
}

impl Stats {
    fn log(&self, elapsed: Duration) {
        let rate = if elapsed.is_zero() {
            0.0
        } else {
            // `u64` to `f64` precision loss only affects human-readable rate telemetry.
            self.attempts as f64 / elapsed.as_secs_f64()
        };
        tracing::info!(
            attempts = self.attempts,
            attempts_per_second = rate,
            submitted = self.submitted,
            accepted = self.accepted,
            rejected = self.rejected,
            stale = self.stale,
            "mining statistics"
        );
    }
}

/// Errors returned by the miner lifecycle.
#[derive(Debug, thiserror::Error)]
pub enum MinerError {
    /// No worker name was provided.
    #[error("a pool worker name is required")]
    MissingWorker,
    /// At least one solver worker is required.
    #[error("--threads must be at least 1")]
    InvalidThreadCount,
    /// A network operation exceeded its deadline.
    #[error("{0} timed out")]
    Timeout(&'static str),
    /// TCP I/O failed.
    #[error("Stratum I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// A framed line was invalid or too large.
    #[error("invalid Stratum frame: {0}")]
    Frame(#[from] tokio_util::codec::LinesCodecError),
    /// JSON encoding failed.
    #[error("failed to encode Stratum JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A Stratum message was malformed or rejected.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Pool work was invalid.
    #[error(transparent)]
    Work(#[from] WorkError),
    /// Endpoint parsing failed.
    #[error(transparent)]
    Endpoint(#[from] crate::config::EndpointError),
    /// The pool closed the connection.
    #[error("pool closed the connection")]
    ConnectionClosed,
    /// Authorization returned `false`.
    #[error("pool rejected worker authorization")]
    AuthorizationRejected,
    /// Authorization returned a Stratum error.
    #[error("pool rejected worker authorization: {0}")]
    AuthorizationFailed(String),
    /// Pool reconnect parameters were inconsistent.
    #[error("invalid client.reconnect parameters")]
    InvalidReconnect,
    /// Every solver worker stopped unexpectedly.
    #[error("all solver workers stopped")]
    WorkersStopped,
}

impl MinerError {
    fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::MissingWorker
                | Self::InvalidThreadCount
                | Self::AuthorizationRejected
                | Self::AuthorizationFailed(_)
        )
    }
}

#[cfg(test)]
mod tests {
    use primitive_types::U256;

    use super::*;

    fn notification(job_id: &str) -> JobNotification {
        JobNotification {
            job_id: job_id.to_owned(),
            version: [4, 0, 0, 0],
            previous_hash: [1; 32],
            merkle_root: [2; 32],
            commitments: [3; 32],
            time: [4; 4],
            bits: [5; 4],
            clean_jobs: true,
        }
    }

    #[test]
    fn dispatch_snapshots_target_and_signals_job_changes() {
        let (sender, mut receiver) = watch::channel(None);
        let nonce_1 = Some(vec![1, 2, 3, 4]);
        let mut generation = 0;
        let mut active_generation = None;
        let first_target = [0x11; 32];
        let mut pending = Some(notification("first"));
        let mut pending_target = Some(first_target);

        dispatch_pending_job(
            &mut pending,
            &mut pending_target,
            &nonce_1,
            &mut generation,
            &mut active_generation,
            &sender,
        )
        .expect("dispatch first job");
        assert!(receiver.has_changed().expect("sender remains open"));
        let first = receiver
            .borrow_and_update()
            .clone()
            .expect("first active job");
        assert_eq!(first.target, U256::from_big_endian(&first_target));

        let mut pending = Some(notification("second"));
        let mut pending_target = Some([0x22; 32]);
        dispatch_pending_job(
            &mut pending,
            &mut pending_target,
            &nonce_1,
            &mut generation,
            &mut active_generation,
            &sender,
        )
        .expect("dispatch second job");
        assert!(
            receiver.has_changed().expect("sender remains open"),
            "a new generation must signal solver cancellation"
        );
        assert_eq!(active_generation, Some(2));
    }

    #[test]
    fn stale_rejections_update_both_counters() {
        let mut stats = Stats::default();
        handle_submission_response(
            Response {
                id: 3,
                result: serde_json::Value::Bool(false),
                error: Some(crate::protocol::StratumError {
                    code: 21,
                    message: "job not found".to_owned(),
                    data: None,
                }),
            },
            &mut stats,
        );
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.stale, 1);
    }
}
