//! Connecting to several addresses at once (QS-DOC-05 §3.6; RFC 8305, "Happy Eyeballs"). The
//! attempts start one after another, a new one every [`ATTEMPT_DELAY`] or as soon as one
//! fails, and the first to succeed is kept. The connections of the others are closed with
//! [`close_code::SUPERSEDED`], which the other device does not treat as a problem.

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use qs_net::quic::close_code;
use quinn::Connection;
use tokio::task::JoinSet;

use crate::service::lock;

/// The delay before the next attempt starts (RFC 8305 §5 recommends 250 ms).
pub(crate) const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Runs `attempt` for each path (an address, or a [`crate::paths::Pair`]) in order, starting
/// the next one after `delay` or as soon as one fails, until one succeeds. Returns its result
/// once `on_win` has seen it and the other attempts are stopped, or every path's error. An
/// error for which `stop` is true ends the race at once: the other paths would fail the same
/// way. `late` may name one more path while the race runs, which starts at once.
pub(crate) async fn first<A, T, E, F, Fut>(
    paths: Vec<A>,
    late: impl Future<Output = Option<A>>,
    delay: Duration,
    mut attempt: F,
    stop: impl Fn(&E) -> bool,
    on_win: impl FnOnce(&T),
) -> Result<T, Vec<(A, E)>>
where
    A: Copy + Send + 'static,
    F: FnMut(A) -> Fut,
    Fut: Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    let mut queue = paths.into_iter().peekable();
    let mut running = JoinSet::new();
    let mut errors = Vec::new();
    let mut start = |running: &mut JoinSet<_>, a: A| {
        let fut = attempt(a);
        running.spawn(async move { (a, fut.await) });
    };
    if let Some(a) = queue.next() {
        start(&mut running, a);
    }
    tokio::pin!(late);
    let mut expected = true;
    loop {
        tokio::select! {
            done = running.join_next() => match done {
                Some(Ok((_, Ok(won)))) => {
                    on_win(&won);
                    running.abort_all();
                    return Ok(won);
                }
                Some(Ok((a, Err(e)))) => {
                    let end = stop(&e);
                    errors.push((a, e));
                    if end {
                        running.abort_all();
                        return Err(errors);
                    }
                    if let Some(next) = queue.next() {
                        start(&mut running, next);
                    }
                }
                // An attempt that panicked counts as failed.
                Some(Err(_)) => {
                    if let Some(next) = queue.next() {
                        start(&mut running, next);
                    }
                }
                // Each failure started the next attempt, so nothing is left to try.
                None => return Err(errors),
            },
            a = &mut late, if expected => {
                expected = false;
                if let Some(a) = a {
                    start(&mut running, a);
                }
            }
            () = tokio::time::sleep(delay), if queue.peek().is_some() => {
                if let Some(next) = queue.next() {
                    start(&mut running, next);
                }
            }
        }
    }
}

/// The QUIC connections of one race, so that the winner can close the others.
#[derive(Default)]
pub(crate) struct Race {
    /// Whether the race is over, and the connections the attempts opened.
    state: Mutex<(bool, Vec<Connection>)>,
}

impl Race {
    /// Adds an attempt's connection. False, with the connection closed, if the race is over.
    pub(crate) fn register(&self, conn: &Connection) -> bool {
        let mut s = lock(&self.state);
        if s.0 {
            drop(s);
            conn.close(close_code::SUPERSEDED.into(), b"");
            return false;
        }
        s.1.push(conn.clone());
        true
    }

    /// Ends the race: closes every connection but `winner`'s (all of them without one).
    pub(crate) fn decide(&self, winner: Option<&Connection>) {
        let conns = {
            let mut s = lock(&self.state);
            s.0 = true;
            std::mem::take(&mut s.1)
        };
        for c in conns {
            if winner.is_none_or(|w| w.stable_id() != c.stable_id()) {
                c.close(close_code::SUPERSEDED.into(), b"");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn addrs(n: u8) -> Vec<SocketAddr> {
        (1..=n).map(|i| SocketAddr::from(([10, 0, 0, i], 47801))).collect()
    }

    /// An attempt that takes `ms` and then fails or succeeds, counting how many started.
    fn timed(
        started: &Arc<AtomicUsize>,
        plan: fn(u8) -> (u64, bool),
    ) -> impl FnMut(SocketAddr) -> std::pin::Pin<Box<dyn Future<Output = Result<u8, &'static str>> + Send>> {
        let started = started.clone();
        move |a: SocketAddr| {
            started.fetch_add(1, Ordering::SeqCst);
            let SocketAddr::V4(v4) = a else { unreachable!() };
            let i = v4.ip().octets()[3];
            let (ms, ok) = plan(i);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                if ok { Ok(i) } else { Err("failed") }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_address_does_not_hold_up_a_quick_second_one() {
        let started = Arc::new(AtomicUsize::new(0));
        let t0 = tokio::time::Instant::now();
        // Address 1 never answers in time; address 2 answers 10 ms after it starts.
        let attempt = timed(&started, |i| if i == 1 { (5_000, false) } else { (10, true) });
        let mut seen = None;
        let won = first(addrs(3), pending(), ATTEMPT_DELAY, attempt, |_| false, |w| seen = Some(*w)).await;
        assert_eq!(won, Ok(2));
        assert_eq!(seen, Some(2), "on_win sees the winner");
        assert_eq!(t0.elapsed(), ATTEMPT_DELAY + Duration::from_millis(10));
        assert_eq!(started.load(Ordering::SeqCst), 2, "the third address was never needed");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_attempt_at_once() {
        let started = Arc::new(AtomicUsize::new(0));
        let t0 = tokio::time::Instant::now();
        let attempt = timed(&started, |i| if i < 3 { (5, false) } else { (5, true) });
        let won = first(addrs(3), pending(), ATTEMPT_DELAY, attempt, |_| false, |_| {}).await;
        assert_eq!(won, Ok(3));
        assert_eq!(t0.elapsed(), Duration::from_millis(15), "no waiting for the delay after a failure");
    }

    #[tokio::test(start_paused = true)]
    async fn every_error_is_returned_when_nothing_works() {
        let started = Arc::new(AtomicUsize::new(0));
        let attempt = timed(&started, |i| (u64::from(i) * 100, false));
        let Err(errors) = first(addrs(3), pending(), ATTEMPT_DELAY, attempt, |_| false, |_| {}).await else {
            panic!("nothing should succeed")
        };
        assert_eq!(errors.iter().map(|(a, _)| *a).collect::<Vec<_>>(), addrs(3));
        let none = first(Vec::new(), pending(), ATTEMPT_DELAY, timed(&started, |_| (0, true)), |_| false, |_| {});
        assert!(none.await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_path_that_turns_up_later_joins_at_once() {
        let started = Arc::new(AtomicUsize::new(0));
        let plan = |i| if i == 9 { (10, true) } else { (5_000, false) };
        let late = |a: Option<SocketAddr>| async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            a
        };
        let t0 = tokio::time::Instant::now();
        let new = SocketAddr::from(([10, 0, 0, 9], 47801));
        let won = first(addrs(3), late(Some(new)), ATTEMPT_DELAY, timed(&started, plan), |_| false, |_| {}).await;
        assert_eq!((won, t0.elapsed()), (Ok(9), Duration::from_millis(2_010)));
        // None turns up: the race ends with the last of its own paths.
        let t0 = tokio::time::Instant::now();
        let won = first(addrs(3), late(None), ATTEMPT_DELAY, timed(&started, plan), |_| false, |_| {}).await;
        assert_eq!((won.is_err(), t0.elapsed()), (true, 2 * ATTEMPT_DELAY + Duration::from_secs(5)));
    }

    /// The winner closes the other connections with code 0x56, which the other device can tell
    /// apart from a failure; a connection that arrives after the race is closed the same way.
    #[tokio::test]
    async fn the_other_connections_are_closed_as_superseded() {
        use qs_net::quic::{Node, superseded};
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let (server, client) = (Node::bind(loopback).unwrap(), Node::bind(loopback).unwrap());
        let addr = server.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let mut conns = Vec::new();
            for _ in 0..3 {
                conns.push(server.accept().await.unwrap().await.unwrap());
            }
            (server, conns)
        });
        let race = Race::default();
        let won = client.connect(addr, None).await.unwrap();
        let lost = client.connect(addr, None).await.unwrap();
        assert!(race.register(&won) && race.register(&lost));
        race.decide(Some(&won));
        let late = client.connect(addr, None).await.unwrap();
        assert!(!race.register(&late), "the race is over");
        let (_server, conns) = accepted.await.unwrap();
        for c in &conns[1..] {
            c.closed().await;
            assert!(superseded(c), "{:?}", c.close_reason());
        }
        assert!(conns[0].close_reason().is_none() && won.close_reason().is_none(), "the winner carries on");
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_error_stops_the_race() {
        let started = Arc::new(AtomicUsize::new(0));
        let attempt = timed(&started, |i| if i == 1 { (5, false) } else { (5, true) });
        let Err(errors) = first(addrs(3), pending(), ATTEMPT_DELAY, attempt, |_| true, |_| {}).await else {
            panic!("the first error is final")
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }
}
