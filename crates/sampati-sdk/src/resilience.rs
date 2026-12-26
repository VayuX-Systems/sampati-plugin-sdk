use std::collections::HashSet;
use std::future::Future;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::Mutex;

#[derive(Debug, Error)]
#[error("Operation failed after {attempts} attempt(s): {message}")]
pub struct RetryError {
    pub attempts: u32,
    pub message: String,
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct PaginationError(pub String);

pub async fn retry_async<F, Fut, T, E>(
    mut op: F,
    max_attempts: u32,
    base_delay: Duration,
    max_delay: Duration,
) -> Result<T, RetryError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let attempts = max_attempts.max(1);
    let mut last_err = String::new();
    for attempt in 1..=attempts {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) => {
                last_err = err.to_string();
                if attempt == attempts {
                    break;
                }
                let mult = 1u32.checked_shl(attempt - 1).unwrap_or(u32::MAX);
                let delay = base_delay.saturating_mul(mult).min(max_delay);
                tokio::time::sleep(delay).await;
            }
        }
    }
    Err(RetryError {
        attempts,
        message: last_err,
    })
}

pub struct AsyncRateLimiter {
    rate_per_second: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl AsyncRateLimiter {
    pub fn new(rate_per_second: f64, burst: usize) -> Self {
        let rate = rate_per_second.max(0.01);
        let cap = burst.max(1) as f64;
        Self {
            rate_per_second: rate,
            burst: cap,
            state: Mutex::new((cap, Instant::now())),
        }
    }

    pub async fn acquire(&self) {
        loop {
            let sleep_dur = {
                let mut guard = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(guard.1).as_secs_f64();
                guard.0 = (guard.0 + elapsed * self.rate_per_second).min(self.burst);
                guard.1 = now;
                if guard.0 >= 1.0 {
                    guard.0 -= 1.0;
                    None
                } else {
                    let wait = (1.0 - guard.0) / self.rate_per_second;
                    Some(Duration::from_secs_f64(wait))
                }
            };
            match sleep_dur {
                None => return,
                Some(dur) => tokio::time::sleep(dur).await,
            }
        }
    }
}

pub async fn paginate_cursor<F, Fut, T>(
    mut fetch_page: F,
    max_pages: usize,
    rate_limiter: Option<&AsyncRateLimiter>,
) -> Result<Vec<T>, PaginationError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = Result<(Vec<T>, Option<String>), String>>,
{
    let mut items = Vec::new();
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;

    for _ in 0..max_pages.max(1) {
        if let Some(lim) = rate_limiter {
            lim.acquire().await;
        }
        let (page_items, next_cursor) =
            fetch_page(cursor.clone()).await.map_err(PaginationError)?;
        items.extend(page_items);
        match next_cursor {
            None => return Ok(items),
            Some(ref next) if next.is_empty() => return Ok(items),
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(PaginationError(format!(
                        "Pagination loop detected on cursor '{next}'"
                    )));
                }
                cursor = Some(next);
            }
        }
    }
    Err(PaginationError(format!(
        "Pagination exceeded max_pages={max_pages}"
    )))
}
