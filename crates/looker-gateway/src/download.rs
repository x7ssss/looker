use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use looker_pool::{ProxyItem, ProxyPool};
use reqwest::{Client, Proxy, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex, RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use looker_mega::{
    compute_chunk_mac, decrypt_ctr, ChunkInfo, ChunkIterator, FileMacAccumulator, FolderNodeType,
    MegaClient, MegaError, MegaLink,
};
use crate::settings::AppSettings;

const CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
const TTFB_TIMEOUT: Duration = Duration::from_secs(10);
const TAIL_SPECULATIVE_DELAY: Duration = Duration::from_secs(2);
const SLOW_STREAM_GRACE: Duration = Duration::from_secs(10);
const SLOW_STREAM_MIN_BPS: f64 = 50.0 * 1024.0;
const MAX_CHUNK_RETRIES: usize = 8;
const MAX_PROXY_CHUNK_RETRIES: usize = 30;

// ============================================================
// DISK SPACE CHECKING (Cross-Platform / Windows FFI)
// ============================================================

#[cfg(windows)]
pub fn get_available_disk_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    // Resolve nearest existing ancestor path
    let mut current = path.to_path_buf();
    while !current.exists() {
        if let Some(parent) = current.parent() {
            current = parent.to_path_buf();
        } else {
            break;
        }
    }

    let mut wide: Vec<u16> = current.as_os_str().encode_wide().collect();
    wide.push(0);

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }

    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;

    let res = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };

    if res != 0 {
        Some(free_avail)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn get_available_disk_space(_path: &Path) -> Option<u64> {
    None
}

fn normalize_drive_key(path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    for comp in abs.components() {
        if let std::path::Component::Prefix(prefix) = comp {
            return match prefix.kind() {
                std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => {
                    Some(format!("disk:{}", (d as char).to_ascii_uppercase()))
                }
                _ => Some(prefix.as_os_str().to_string_lossy().to_ascii_lowercase()),
            };
        }
    }
    None
}

fn paths_on_same_drive(a: &Path, b: &Path) -> bool {
    match (normalize_drive_key(a), normalize_drive_key(b)) {
        (Some(ka), Some(kb)) => ka == kb,
        _ => true,
    }
}

fn compute_remaining_disk_space_with_probe<F>(
    target_root: &Path,
    files: &[(&Path, u64)],
    temp_chunk_dir: Option<&str>,
    mut file_len_probe: F,
) -> (u64, u64)
where
    F: FnMut(&Path) -> Option<u64>,
{
    let temp_dir_same_drive = temp_chunk_dir
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .filter(|d| paths_on_same_drive(target_root, d));

    let mut total_bytes: u64 = 0;
    let mut remaining_bytes: u64 = 0;

    for &(file_path, file_size) in files {
        total_bytes = total_bytes.saturating_add(file_size);

        let final_len = file_len_probe(file_path).unwrap_or(0);

        let mut side_part_os = file_path.as_os_str().to_os_string();
        side_part_os.push(".part");
        let side_part_len = file_len_probe(Path::new(&side_part_os)).unwrap_or(0);

        let temp_part_len = temp_dir_same_drive
            .as_ref()
            .and_then(|tdir| {
                file_path.file_name().map(|name| {
                    let mut p = name.to_os_string();
                    p.push(".part");
                    tdir.join(p)
                })
            })
            .and_then(|p| file_len_probe(&p))
            .unwrap_or(0);

        let allocated = final_len.max(side_part_len).max(temp_part_len).min(file_size);
        remaining_bytes = remaining_bytes.saturating_add(file_size.saturating_sub(allocated));
    }

    (remaining_bytes, total_bytes)
}

/// Computes `(remaining_bytes_needed, total_selected_bytes)` on the target drive,
/// subtracting any already-allocated final or `.part` files (clamped to each file's size).
pub fn compute_remaining_disk_space_needed(
    target_root: &Path,
    files: &[(&Path, u64)],
    temp_chunk_dir: Option<&str>,
) -> (u64, u64) {
    compute_remaining_disk_space_with_probe(target_root, files, temp_chunk_dir, |p| {
        std::fs::metadata(p).ok().filter(|m| m.is_file()).map(|m| m.len())
    })
}

pub fn check_disk_space_against_free(
    remaining_bytes: u64,
    total_bytes: u64,
    free_space: u64,
) -> Result<(), String> {
    if remaining_bytes > free_space {
        let gb = 1024.0 * 1024.0 * 1024.0;
        let remaining_gb = remaining_bytes as f64 / gb;
        let free_gb = free_space as f64 / gb;
        if remaining_bytes < total_bytes {
            let total_gb = total_bytes as f64 / gb;
            return Err(format!(
                "Insufficient disk space: Selected files require {:.2} GB more ({:.2} GB total), but only {:.2} GB free on target drive.",
                remaining_gb, total_gb, free_gb
            ));
        }
        return Err(format!(
            "Insufficient disk space: Selected files require {:.2} GB, but only {:.2} GB free on target drive.",
            remaining_gb, free_gb
        ));
    }
    Ok(())
}

pub fn check_available_disk_space(target_path: &Path, needed_bytes: u64) -> Result<(), String> {
    if let Some(free_space) = get_available_disk_space(target_path) {
        check_disk_space_against_free(needed_bytes, needed_bytes, free_space)?;
    }
    Ok(())
}

pub fn check_available_disk_space_for_files(
    target_root: &Path,
    files: &[(&Path, u64)],
    temp_chunk_dir: Option<&str>,
) -> Result<(), String> {
    let (remaining_bytes, total_bytes) =
        compute_remaining_disk_space_needed(target_root, files, temp_chunk_dir);
    if let Some(free_space) = get_available_disk_space(target_root) {
        check_disk_space_against_free(remaining_bytes, total_bytes, free_space)?;
    }
    Ok(())
}

// ============================================================
// RESUME STATE & BITMAP PERSISTENCE (.looker-resume)
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeState {
    pub file_handle: String,
    pub total_size: u64,
    pub completed_chunk_indices: Vec<usize>,
    pub updated_at_epoch_secs: u64,
}

pub fn resume_file_path(target_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.looker-resume", target_path.display()))
}

pub fn load_resume_state(target_path: &Path, file_handle: &str, file_size: u64) -> Option<HashSet<usize>> {
    let p = resume_file_path(target_path);
    if p.exists() {
        if let Ok(content) = std::fs::read_to_string(&p) {
            if let Ok(state) = serde_json::from_str::<ResumeState>(&content) {
                if state.file_handle == file_handle && state.total_size == file_size {
                    return Some(state.completed_chunk_indices.into_iter().collect());
                }
            }
        }
    }
    None
}

fn tmp_sidecar_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

pub fn atomic_write_bytes_sync(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = tmp_sidecar_path(path);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        std::io::Write::write_all(&mut f, bytes)?;
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub async fn atomic_write_bytes_async(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = tmp_sidecar_path(path);
    {
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .await?;
        f.write_all(bytes).await?;
        let _ = f.sync_all().await;
    }
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

pub fn save_resume_state(target_path: &Path, file_handle: &str, file_size: u64, completed: &[usize]) {
    let p = resume_file_path(target_path);
    let state = ResumeState {
        file_handle: file_handle.to_string(),
        total_size: file_size,
        completed_chunk_indices: completed.to_vec(),
        updated_at_epoch_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    if let Ok(json) = serde_json::to_string(&state) {
        if let Err(e) = atomic_write_bytes_sync(&p, json.as_bytes()) {
            warn!("Failed to atomically write resume state {}: {}", p.display(), e);
        }
    }
}

pub fn remove_resume_state(target_path: &Path) {
    let p = resume_file_path(target_path);
    let _ = std::fs::remove_file(p);
}

// ============================================================
// COLLISION-SAFE PATH GENERATION (Never Overwrite Files/Folders)
// ============================================================

pub fn resolve_unique_path(
    base_dir: &Path,
    name: &str,
    is_dir: bool,
    file_handle: Option<&str>,
    file_size: Option<u64>,
) -> PathBuf {
    let initial_path = base_dir.join(name);

    // If an existing file has an active matching .looker-resume file, resume it!
    if let (Some(handle), Some(size)) = (file_handle, file_size) {
        if initial_path.exists() && load_resume_state(&initial_path, handle, size).is_some() {
            return initial_path;
        }
    }

    if !initial_path.exists() {
        return initial_path;
    }

    if is_dir {
        let mut counter = 1;
        loop {
            let candidate_name = format!("{} ({})", name, counter);
            let candidate_path = base_dir.join(&candidate_name);
            if !candidate_path.exists() {
                return candidate_path;
            }
            counter += 1;
        }
    } else {
        let path_obj = Path::new(name);
        let stem = path_obj.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
        let extension = path_obj.extension().and_then(|e| e.to_str());

        let mut counter = 1;
        loop {
            let candidate_name = match extension {
                Some(ext) => format!("{} ({}).{}", stem, counter, ext),
                None => format!("{} ({})", stem, counter),
            };
            let candidate_path = base_dir.join(&candidate_name);
            if let (Some(handle), Some(size)) = (file_handle, file_size) {
                if candidate_path.exists() && load_resume_state(&candidate_path, handle, size).is_some() {
                    return candidate_path;
                }
            }
            if !candidate_path.exists() {
                return candidate_path;
            }
            counter += 1;
        }
    }
}

// ============================================================
// ATOMIC CHUNK SCHEDULER (Duplicate-Free Work Distribution)
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkStatus {
    Pending,
    InFlight { active_workers: HashSet<usize>, started_at: Instant },
    Completed,
    Failed,
}

#[derive(Debug)]
pub struct ChunkScheduler {
    chunks: Vec<ChunkInfo>,
    statuses: Vec<ChunkStatus>,
    retry_attempts: Vec<usize>,
    proxy_retry_attempts: Vec<usize>,
    completed_count: usize,
    total_size: u64,
}

impl ChunkScheduler {
    pub fn new(chunks: Vec<ChunkInfo>, file_size: u64, already_completed: &HashSet<usize>) -> Self {
        let total = chunks.len();
        let mut statuses = vec![ChunkStatus::Pending; total];
        let retry_attempts = vec![0; total];
        let proxy_retry_attempts = vec![0; total];
        let mut completed_count = 0;

        for &idx in already_completed {
            if idx < total {
                statuses[idx] = ChunkStatus::Completed;
                completed_count += 1;
            }
        }

        Self {
            chunks,
            statuses,
            retry_attempts,
            proxy_retry_attempts,
            completed_count,
            total_size: file_size,
        }
    }

    /// Atomically acquires the next pending chunk and marks it InFlight in a single lock acquisition.
    /// Guarantees that two workers can NEVER be assigned the same chunk concurrently!
    pub fn acquire_next_chunk(&mut self, worker_id: usize) -> Option<(ChunkInfo, usize)> {
        for (idx, status) in self.statuses.iter_mut().enumerate() {
            if *status == ChunkStatus::Pending {
                let mut active = HashSet::new();
                active.insert(worker_id);
                *status = ChunkStatus::InFlight {
                    active_workers: active,
                    started_at: Instant::now(),
                };
                return Some((self.chunks[idx], self.retry_attempts[idx]));
            }
        }
        None
    }

    /// Returns the maximum concurrent racers allowed for a tail chunk based on remaining count.
    fn tail_max_racers(&self, max_workers: usize) -> Option<usize> {
        let remaining = self.chunks.len().saturating_sub(self.completed_count);
        if remaining == 0 {
            None
        } else if remaining <= 2 {
            Some(3)
        } else if remaining < max_workers {
            Some(2)
        } else {
            None
        }
    }

    /// When few chunks remain at the end of a file, allow speculative tail racers after a brief
    /// grace delay (`TAIL_SPECULATIVE_DELAY`) without burning `retry_attempts` toward `MAX_CHUNK_RETRIES`.
    /// When `remaining <= 2`, up to 3 concurrent racers are allowed.
    pub fn acquire_speculative_tail_chunk(&mut self, worker_id: usize, max_workers: usize) -> Option<(ChunkInfo, usize)> {
        self.acquire_speculative_tail_chunk_after(worker_id, max_workers, TAIL_SPECULATIVE_DELAY)
    }

    pub fn acquire_speculative_tail_chunk_after(
        &mut self,
        worker_id: usize,
        max_workers: usize,
        min_age: Duration,
    ) -> Option<(ChunkInfo, usize)> {
        let max_racers = self.tail_max_racers(max_workers)?;

        for (idx, status) in self.statuses.iter_mut().enumerate() {
            if let ChunkStatus::InFlight { active_workers, started_at } = status {
                if !active_workers.contains(&worker_id)
                    && active_workers.len() < max_racers
                    && started_at.elapsed() >= min_age
                {
                    active_workers.insert(worker_id);
                    // Return the speculative wave number without incrementing retry_attempts.
                    let racer_wave = active_workers.len() - 1;
                    return Some((self.chunks[idx], racer_wave));
                }
            }
        }
        None
    }

    /// Returns how long an idle worker should sleep before an in-flight tail chunk reaches `min_age`.
    pub fn next_tail_wake_delay(&self, worker_id: usize, max_workers: usize, min_age: Duration) -> Option<Duration> {
        let max_racers = self.tail_max_racers(max_workers)?;
        let mut min_wait: Option<Duration> = None;

        for status in &self.statuses {
            if let ChunkStatus::InFlight { active_workers, started_at } = status {
                if !active_workers.contains(&worker_id) && active_workers.len() < max_racers {
                    let rem = min_age.saturating_sub(started_at.elapsed());
                    if !rem.is_zero() {
                        min_wait = Some(match min_wait {
                            Some(cur) => cur.min(rem),
                            None => rem,
                        });
                    }
                }
            }
        }
        min_wait
    }

    /// Releases a worker's in-flight claim without burning retry budget (e.g. when waiting for proxies).
    pub fn release_worker_slot(&mut self, index: usize, worker_id: usize) {
        if index < self.statuses.len() {
            if let ChunkStatus::InFlight { active_workers, .. } = &mut self.statuses[index] {
                active_workers.remove(&worker_id);
                if active_workers.is_empty() {
                    self.statuses[index] = ChunkStatus::Pending;
                }
            }
        }
    }

    pub fn retry_attempts(&self, index: usize) -> usize {
        self.retry_attempts.get(index).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn backdate_in_flight_for_test(&mut self, index: usize, age: Duration) {
        if let Some(ChunkStatus::InFlight { started_at, .. }) = self.statuses.get_mut(index) {
            *started_at = Instant::now() - age;
        }
    }

    /// Checks if a chunk is completed.
    pub fn is_completed(&self, index: usize) -> bool {
        if index < self.statuses.len() {
            self.statuses[index] == ChunkStatus::Completed
        } else {
            false
        }
    }

    /// Marks a chunk completed and increments the completion count.
    /// Returns true if newly transitioned to Completed, false if already Completed.
    pub fn mark_completed(&mut self, index: usize) -> bool {
        if index < self.statuses.len() {
            if self.statuses[index] != ChunkStatus::Completed {
                self.statuses[index] = ChunkStatus::Completed;
                self.completed_count += 1;
                return true;
            }
        }
        false
    }

    /// Marks a chunk for retry or marks it failed if max retries exceeded.
    pub fn mark_retry(&mut self, index: usize, max_retries: usize) -> Result<usize, ()> {
        self.mark_worker_retry(index, None, max_retries)
    }

    /// Marks a chunk for retry by a specific worker, preserving other in-flight workers.
    pub fn mark_worker_retry(&mut self, index: usize, worker_id: Option<usize>, max_retries: usize) -> Result<usize, ()> {
        self.mark_worker_retry_internal(index, worker_id, max_retries, false)
    }

    /// Marks a chunk for retry due to a proxy transport/slow-stream failure, using a separate
    /// proxy rotation budget so dead public proxies don't burn genuine MEGA/file retries.
    pub fn mark_worker_proxy_retry(&mut self, index: usize, worker_id: Option<usize>, max_proxy_retries: usize) -> Result<usize, ()> {
        self.mark_worker_retry_internal(index, worker_id, max_proxy_retries, true)
    }

    fn mark_worker_retry_internal(
        &mut self,
        index: usize,
        worker_id: Option<usize>,
        max_retries: usize,
        is_proxy_transport: bool,
    ) -> Result<usize, ()> {
        if index < self.statuses.len() {
            if self.statuses[index] == ChunkStatus::Completed {
                return Ok(0);
            }
            let counter = if is_proxy_transport {
                &mut self.proxy_retry_attempts[index]
            } else {
                &mut self.retry_attempts[index]
            };
            if let ChunkStatus::InFlight { active_workers, .. } = &mut self.statuses[index] {
                if let Some(w) = worker_id {
                    active_workers.remove(&w);
                    if !active_workers.is_empty() {
                        return Ok(*counter);
                    }
                }
                let next_attempt = *counter + 1;
                *counter = next_attempt;
                if next_attempt < max_retries {
                    self.statuses[index] = ChunkStatus::Pending;
                    Ok(next_attempt)
                } else {
                    self.statuses[index] = ChunkStatus::Failed;
                    Err(())
                }
            } else {
                Err(())
            }
        } else {
            Err(())
        }
    }

    pub fn completed_count(&self) -> usize {
        self.completed_count
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn total_chunks(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_all_completed(&self) -> bool {
        self.completed_count >= self.chunks.len()
    }

    pub fn active_in_flight(&self) -> usize {
        self.statuses
            .iter()
            .filter(|s| matches!(s, ChunkStatus::InFlight { .. }))
            .count()
    }

    pub fn completed_indices(&self) -> Vec<usize> {
        self.statuses
            .iter()
            .enumerate()
            .filter_map(|(i, s)| if *s == ChunkStatus::Completed { Some(i) } else { None })
            .collect()
    }
}

// ============================================================
// RATE LIMITER & LIVE CONFIG
// ============================================================

pub struct RateLimiter {
    speed_limit_bytes_sec: AtomicU64,
    transferred_window_bytes: AtomicU64,
    window_start: parking_lot::Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(speed_limit_mbps: f64) -> Self {
        let bytes_sec = (speed_limit_mbps * 1024.0 * 1024.0) as u64;
        Self {
            speed_limit_bytes_sec: AtomicU64::new(bytes_sec),
            transferred_window_bytes: AtomicU64::new(0),
            window_start: parking_lot::Mutex::new(Instant::now()),
        }
    }

    pub fn set_limit(&self, speed_limit_mbps: f64) {
        let bytes_sec = (speed_limit_mbps.max(0.0) * 1024.0 * 1024.0) as u64;
        self.speed_limit_bytes_sec.store(bytes_sec, Ordering::Relaxed);
    }

    pub async fn throttle(&self, bytes: usize) {
        let limit = self.speed_limit_bytes_sec.load(Ordering::Relaxed);
        if limit == 0 {
            return;
        }

        let sleep_duration = {
            let mut start_guard = self.window_start.lock();
            let elapsed = start_guard.elapsed();
            if elapsed >= Duration::from_millis(500) {
                *start_guard = Instant::now();
                self.transferred_window_bytes.store(bytes as u64, Ordering::Relaxed);
                None
            } else {
                let current = self.transferred_window_bytes.fetch_add(bytes as u64, Ordering::Relaxed) + bytes as u64;
                let window_secs = elapsed.as_secs_f64().max(0.001);
                let target_secs = current as f64 / limit as f64;
                if target_secs > window_secs {
                    let sleep_secs = target_secs - window_secs;
                    if sleep_secs > 0.005 && sleep_secs < 2.0 {
                        Some(Duration::from_secs_f64(sleep_secs))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if let Some(d) = sleep_duration {
            tokio::time::sleep(d).await;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloaderConfig {
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String, // "passive" (default) or "force_proxy"
    #[serde(default = "default_workers")]
    pub workers_per_file: usize, // 1 to 24 (default 6)
    #[serde(default = "default_max_files")]
    pub max_concurrent_files: usize, // 1 to 5 (default 2)
    #[serde(default)]
    pub speed_limit_mbps: f64, // 0 = unlimited
}

fn default_routing_mode() -> String {
    "passive".to_string()
}
fn default_workers() -> usize {
    6
}
fn default_max_files() -> usize {
    2
}

impl Default for DownloaderConfig {
    fn default() -> Self {
        Self {
            routing_mode: default_routing_mode(),
            workers_per_file: default_workers(),
            max_concurrent_files: default_max_files(),
            speed_limit_mbps: 0.0,
        }
    }
}

impl DownloaderConfig {
    pub fn sanitize(&mut self) {
        if !self.routing_mode.eq_ignore_ascii_case("force_proxy") && !self.routing_mode.eq_ignore_ascii_case("force") {
            self.routing_mode = "passive".to_string();
        } else {
            self.routing_mode = "force_proxy".to_string();
        }
        self.workers_per_file = self.workers_per_file.clamp(1, 24);
        self.max_concurrent_files = self.max_concurrent_files.clamp(1, 5);
        if self.speed_limit_mbps < 0.0 {
            self.speed_limit_mbps = 0.0;
        }
    }
}

// ============================================================
// DATA TYPES & PERSISTENT QUEUE MODELS
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectNode {
    pub handle: String,
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectResponse {
    #[serde(rename = "type")]
    pub target_type: String,
    pub title: String,
    pub total_size: u64,
    pub nodes: Vec<InspectNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DownloadRequest {
    pub url: String,
    #[serde(default)]
    pub selected_handles: Vec<String>,
    #[serde(default = "default_output_dir")]
    pub output_dir: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub title: Option<String>,
}

fn default_output_dir() -> String {
    "./downloads".to_string()
}

fn default_category() -> String {
    "General".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Downloading,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

pub type DownloadStatus = TaskStatus;

/// Sanitizes a folder title for Windows and cross-platform filesystem compatibility.
pub fn sanitize_folder_name(name: &str) -> String {
    let forbidden = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
    let sanitized: String = name
        .chars()
        .map(|c| if forbidden.contains(&c) || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = sanitized.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        "Folder".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Completion / Drop Guard ensuring tasks never remain stuck in Downloading if their future stops running.
pub struct TaskDropGuard {
    pub task_id: String,
    pub task_info: Arc<RwLock<TaskInfo>>,
    pub completed_cleanly: bool,
}

impl Drop for TaskDropGuard {
    fn drop(&mut self) {
        if !self.completed_cleanly {
            let task_id = self.task_id.clone();
            if let Ok(mut info) = self.task_info.try_write() {
                if info.status == TaskStatus::Downloading {
                    info.status = TaskStatus::Failed;
                    if info.error.is_none() {
                        info.error = Some("Task terminated unexpectedly or panicked".to_string());
                    }
                    info.speed_mbps = 0.0;
                    info.eta_seconds = 0;
                    info.active_workers = 0;
                    warn!("TaskDropGuard transitioned task {} to Failed state", task_id);
                }
            } else {
                let task_info = Arc::clone(&self.task_info);
                tokio::spawn(async move {
                    let mut info = task_info.write().await;
                    if info.status == TaskStatus::Downloading {
                        info.status = TaskStatus::Failed;
                        if info.error.is_none() {
                            info.error = Some("Task terminated unexpectedly or panicked".to_string());
                        }
                        info.speed_mbps = 0.0;
                        info.eta_seconds = 0;
                        info.active_workers = 0;
                        warn!("TaskDropGuard (async fallback) transitioned task {} to Failed state", task_id);
                    }
                });
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskInfo {
    pub id: String,
    pub title: String,
    pub category: String,
    pub status: TaskStatus,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub progress_percent: f64,
    pub speed_mbps: f64,
    pub eta_seconds: u64,
    pub output_path: String,
    pub error: Option<String>,
    pub routing_mode: String,
    pub active_workers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedTask {
    pub id: String,
    pub title: String,
    pub category: String,
    pub url: String,
    pub output_dir: String,
    pub selected_handles: Vec<String>,
    pub status: TaskStatus,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub progress_percent: f64,
    pub output_path: String,
    pub error: Option<String>,
    #[serde(default)]
    pub completed_chunk_indices: HashMap<String, Vec<usize>>,
    pub routing_mode: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedQueue {
    pub tasks: Vec<PersistedTask>,
}

pub fn get_queue_file_path() -> PathBuf {
    if let Some(mut dir) = dirs::data_local_dir() {
        dir.push("looker");
        dir.push("queue.json");
        dir
    } else {
        PathBuf::from("queue.json")
    }
}

struct ActiveTask {
    info: Arc<RwLock<TaskInfo>>,
    cancel_token: parking_lot::Mutex<CancellationToken>,
    generation: AtomicU64,
    req: DownloadRequest,
    completed_chunks: Arc<RwLock<HashMap<String, HashSet<usize>>>>,
    using_proxies: Arc<AtomicBool>,
    created_at: u64,
}

fn spawn_shell_command(cmd: &str) {
    let cmd = cmd.to_string();
    tokio::spawn(async move {
        #[cfg(target_os = "windows")]
        let mut command = tokio::process::Command::new("cmd");
        #[cfg(target_os = "windows")]
        command.args(["/C", &cmd]);

        #[cfg(not(target_os = "windows"))]
        let mut command = tokio::process::Command::new("sh");
        #[cfg(not(target_os = "windows"))]
        command.args(["-c", &cmd]);

        match command.spawn() {
            Ok(mut child) => {
                let _ = child.wait().await;
            }
            Err(e) => {
                warn!("Failed to spawn shell command '{}': {}", cmd, e);
            }
        }
    });
}

async fn save_queue_from_tasks_to_path(
    tasks_lock: &Arc<RwLock<HashMap<String, Arc<ActiveTask>>>>,
    path: &Path,
) {
    let active_tasks: Vec<Arc<ActiveTask>> = {
        let tasks_map = tasks_lock.read().await;
        tasks_map.values().cloned().collect()
    };
    let mut persisted_tasks = Vec::with_capacity(active_tasks.len());

    for active in active_tasks {
        let info = active.info.read().await.clone();
        let chunks_guard = active.completed_chunks.read().await.clone();
        let mut chunk_indices = HashMap::new();
        for (h, set) in chunks_guard.iter() {
            let mut list: Vec<usize> = set.iter().copied().collect();
            list.sort_unstable();
            chunk_indices.insert(h.clone(), list);
        }

        persisted_tasks.push(PersistedTask {
            id: info.id.clone(),
            title: info.title.clone(),
            category: info.category.clone(),
            url: active.req.url.clone(),
            output_dir: active.req.output_dir.clone(),
            selected_handles: active.req.selected_handles.clone(),
            status: info.status,
            total_bytes: info.total_bytes,
            downloaded_bytes: info.downloaded_bytes,
            progress_percent: info.progress_percent,
            output_path: info.output_path.clone(),
            error: info.error.clone(),
            completed_chunk_indices: chunk_indices,
            routing_mode: info.routing_mode.clone(),
            created_at: active.created_at,
        });
    }

    persisted_tasks.sort_by_key(|t| t.created_at);

    let queue = PersistedQueue {
        tasks: persisted_tasks,
    };

    if let Ok(json) = serde_json::to_string_pretty(&queue) {
        if let Err(e) = atomic_write_bytes_async(path, json.as_bytes()).await {
            warn!("Failed to persist queue state to {}: {}", path.display(), e);
        }
    }
}

/// Validates restored single-file partial `.part`/target files on disk so a crash or
/// reboot never leaves stale chunk bitmaps pointing at missing or truncated disk files.
fn validate_persisted_task_files(
    pt: &mut PersistedTask,
    chunk_map: &mut HashMap<String, HashSet<usize>>,
    temp_chunk_dir: Option<&str>,
) -> bool {
    if pt.status == TaskStatus::Completed || pt.output_path.is_empty() || pt.output_path == pt.output_dir {
        return false;
    }

    let out_path = Path::new(&pt.output_path);

    // Multi-file/folder tasks store `.part` and `.looker-resume` files per-file; individual
    // files are also validated on resume in `download_single_file`. If the root folder itself
    // is absent and no temp staging directory is configured, discard stale progress.
    if out_path.is_dir() || chunk_map.len() > 1 {
        if !out_path.exists()
            && temp_chunk_dir.map(|d| d.trim().is_empty()).unwrap_or(true)
            && (pt.downloaded_bytes > 0 || !chunk_map.is_empty())
        {
            warn!(
                "Persisted folder '{}' is missing on disk for task '{}'; resetting stale progress",
                out_path.display(),
                pt.id
            );
            chunk_map.clear();
            pt.downloaded_bytes = 0;
            pt.progress_percent = 0.0;
            return true;
        }
        return false;
    }

    if pt.total_bytes == 0 {
        return false;
    }

    let single_handle = chunk_map.keys().next().cloned();
    let temp_part_path = temp_chunk_dir
        .filter(|d| !d.trim().is_empty())
        .map(|d| {
            let file_name_part = out_path
                .file_name()
                .and_then(|n| n.to_str())
                .or(single_handle.as_deref())
                .unwrap_or("partial");
            PathBuf::from(d).join(format!("{}.part", file_name_part))
        });

    let final_len = if out_path.is_file() {
        std::fs::metadata(out_path).ok().map(|m| m.len())
    } else {
        None
    };

    if final_len.map(|l| l >= pt.total_bytes).unwrap_or(false) {
        // File exists on disk at full length (either finished before crash or sparse-preallocated).
        // Merge any newer chunk completions from the atomic `.looker-resume` sidecar if present.
        if let Some(ref handle) = single_handle {
            if let Some(sidecar) = load_resume_state(out_path, handle, pt.total_bytes) {
                let set = chunk_map.entry(handle.clone()).or_default();
                let before = set.len();
                set.extend(sidecar);
                if set.len() != before {
                    let all_chunks: Vec<ChunkInfo> = ChunkIterator::new(pt.total_bytes).collect();
                    let bytes: u64 = set
                        .iter()
                        .filter_map(|&idx| all_chunks.get(idx).map(|c| c.size))
                        .sum();
                    pt.downloaded_bytes = bytes;
                    pt.progress_percent =
                        ((bytes as f64 / pt.total_bytes as f64) * 1000.0).round() / 10.0;
                    return true;
                }
            }
        }
        return false;
    }

    let disk_path = temp_part_path
        .as_ref()
        .filter(|p| p.exists())
        .map(|p| p.as_path())
        .or_else(|| if out_path.is_file() { Some(out_path) } else { None });

    let disk_len = disk_path.and_then(|p| std::fs::metadata(p).ok().map(|m| m.len()));

    match disk_len {
        Some(len) if len > 0 => {
            let all_chunks: Vec<ChunkInfo> = ChunkIterator::new(pt.total_bytes).collect();
            let mut changed = false;
            if let Some(ref handle) = single_handle {
                let set = chunk_map.entry(handle.clone()).or_default();
                if let Some(sidecar) = load_resume_state(out_path, handle, pt.total_bytes) {
                    let before = set.len();
                    set.extend(sidecar);
                    if set.len() != before {
                        changed = true;
                    }
                }
                let before_retain = set.len();
                set.retain(|&idx| {
                    all_chunks
                        .get(idx)
                        .map(|c| c.end_offset() <= len)
                        .unwrap_or(false)
                });
                if set.len() != before_retain {
                    changed = true;
                    let valid: Vec<usize> = set.iter().copied().collect();
                    save_resume_state(out_path, handle, pt.total_bytes, &valid);
                }
                let valid_bytes: u64 = set
                    .iter()
                    .filter_map(|&idx| all_chunks.get(idx).map(|c| c.size))
                    .sum();
                if valid_bytes != pt.downloaded_bytes {
                    pt.downloaded_bytes = valid_bytes;
                    pt.progress_percent =
                        ((valid_bytes as f64 / pt.total_bytes as f64) * 1000.0).round() / 10.0;
                    changed = true;
                }
            }
            changed
        }
        _ => {
            if pt.downloaded_bytes > 0 || !chunk_map.values().all(|s| s.is_empty()) {
                warn!(
                    "Partial file '{}' is missing or 0 bytes on disk for task '{}'; discarding stale resume bitmap",
                    disk_path.unwrap_or(out_path).display(),
                    pt.id
                );
                chunk_map.clear();
                pt.downloaded_bytes = 0;
                pt.progress_percent = 0.0;
                remove_resume_state(out_path);
                true
            } else {
                false
            }
        }
    }
}

pub struct DownloadManager {
    gateway_addr: String,
    pool: Arc<ProxyPool>,
    config: Arc<RwLock<DownloaderConfig>>,
    settings: Arc<RwLock<AppSettings>>,
    rate_limiter: Arc<RateLimiter>,
    tasks: Arc<RwLock<HashMap<String, Arc<ActiveTask>>>>,
    next_id: AtomicUsize,
    last_host_509_at: Arc<RwLock<Option<Instant>>>,
    last_509_cmd_at: Arc<RwLock<Option<Instant>>>,
    persist_to_disk: bool,
    queue_path: PathBuf,
}

impl DownloadManager {
    pub fn new(gateway_addr: String, pool: Arc<ProxyPool>) -> Self {
        let settings = AppSettings::load();
        Self::with_settings_and_persistence_and_path(
            gateway_addr,
            pool,
            settings,
            true,
            get_queue_file_path(),
        )
    }

    pub fn new_ephemeral(gateway_addr: String, pool: Arc<ProxyPool>, settings: AppSettings) -> Self {
        Self::with_settings_and_persistence_and_path(
            gateway_addr,
            pool,
            settings,
            false,
            get_queue_file_path(),
        )
    }

    pub fn new_with_queue_path(
        gateway_addr: String,
        pool: Arc<ProxyPool>,
        settings: AppSettings,
        queue_path: PathBuf,
    ) -> Self {
        Self::with_settings_and_persistence_and_path(gateway_addr, pool, settings, true, queue_path)
    }

    fn with_settings_and_persistence_and_path(
        gateway_addr: String,
        pool: Arc<ProxyPool>,
        mut settings: AppSettings,
        persist_to_disk: bool,
        queue_path: PathBuf,
    ) -> Self {
        settings.sanitize();
        pool.set_prioritize_custom(settings.prioritize_custom_proxies);
        let speed_mbps = settings.speed_limit_mbps.max(0.0);
        let rate_limiter = Arc::new(RateLimiter::new(speed_mbps));
        let config = DownloaderConfig {
            routing_mode: settings.routing_mode.clone(),
            workers_per_file: settings.slots_per_file,
            max_concurrent_files: settings.max_parallel_downloads,
            speed_limit_mbps: speed_mbps,
        };

        Self {
            gateway_addr,
            pool,
            config: Arc::new(RwLock::new(config)),
            settings: Arc::new(RwLock::new(settings)),
            rate_limiter,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            next_id: AtomicUsize::new(1),
            last_host_509_at: Arc::new(RwLock::new(None)),
            last_509_cmd_at: Arc::new(RwLock::new(None)),
            persist_to_disk,
            queue_path,
        }
    }

    /// Loads incomplete and completed tasks from `queue.json` on startup, validates partial
    /// files on disk, and safely leaves unfinished tasks `Paused` unless `auto_resume_on_startup` is set.
    pub async fn load_persisted_queue(&self) {
        let path = self.queue_path.clone();
        if !path.exists() {
            return;
        }

        let content = match tokio::fs::read_to_string(&path).await {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to read queue file {}: {}", path.display(), e);
                return;
            }
        };

        let queue: PersistedQueue = match serde_json::from_str(&content) {
            Ok(q) => q,
            Err(e) => {
                warn!("Failed to parse queue file {}: {}", path.display(), e);
                return;
            }
        };

        let (temp_chunk_dir, auto_resume_on_startup) = {
            let s = self.settings.read().await;
            (s.temp_chunk_dir.clone(), s.auto_resume_on_startup)
        };

        let mut needs_resave = false;
        let loaded_count;
        {
            let mut tasks_map = self.tasks.write().await;
            let mut max_seq = 0;

            for mut pt in queue.tasks {
                if let Some(num_str) = pt.id.strip_prefix("task-") {
                    if let Ok(seq) = num_str.parse::<usize>() {
                        max_seq = max_seq.max(seq);
                    }
                }

                // Restore in Paused state if it was downloading or paused
                let status = match pt.status {
                    TaskStatus::Downloading => {
                        needs_resave = true;
                        TaskStatus::Paused
                    }
                    TaskStatus::Paused => TaskStatus::Paused,
                    other => other,
                };
                pt.status = status;

                let mut chunk_map = HashMap::new();
                for (handle, list) in std::mem::take(&mut pt.completed_chunk_indices) {
                    chunk_map.insert(handle, list.into_iter().collect::<HashSet<usize>>());
                }

                if validate_persisted_task_files(&mut pt, &mut chunk_map, temp_chunk_dir.as_deref()) {
                    needs_resave = true;
                }

                let task_info = Arc::new(RwLock::new(TaskInfo {
                    id: pt.id.clone(),
                    title: pt.title.clone(),
                    category: pt.category.clone(),
                    status,
                    total_bytes: pt.total_bytes,
                    downloaded_bytes: pt.downloaded_bytes,
                    progress_percent: pt.progress_percent,
                    speed_mbps: 0.0,
                    eta_seconds: 0,
                    output_path: pt.output_path.clone(),
                    error: pt.error.clone(),
                    routing_mode: pt.routing_mode.clone(),
                    active_workers: 0,
                }));

                let is_force = pt.routing_mode.eq_ignore_ascii_case("force_proxy")
                    || pt.routing_mode.eq_ignore_ascii_case("509_failover");
                let active = Arc::new(ActiveTask {
                    info: task_info,
                    cancel_token: parking_lot::Mutex::new(CancellationToken::new()),
                    generation: AtomicU64::new(0),
                    req: DownloadRequest {
                        url: pt.url,
                        selected_handles: pt.selected_handles,
                        output_dir: pt.output_dir,
                        category: pt.category,
                        title: Some(pt.title.clone()),
                    },
                    completed_chunks: Arc::new(RwLock::new(chunk_map)),
                    using_proxies: Arc::new(AtomicBool::new(is_force)),
                    created_at: pt.created_at,
                });

                tasks_map.insert(pt.id, active);
            }

            self.next_id.store(max_seq + 1, Ordering::Relaxed);
            loaded_count = tasks_map.len();
        }

        info!(
            "Loaded {} persistent download tasks from {}",
            loaded_count,
            path.display()
        );

        if needs_resave && self.persist_to_disk {
            self.save_queue().await;
        }

        if auto_resume_on_startup {
            let resumed = self.resume_all_tasks().await;
            if resumed > 0 {
                info!(
                    "Auto-resumed {} persisted task(s) on startup per user settings",
                    resumed
                );
            }
        }
    }

    /// Persists all current download tasks to disk atomically.
    pub async fn save_queue(&self) {
        if self.persist_to_disk {
            save_queue_from_tasks_to_path(&self.tasks, &self.queue_path).await;
        }
    }

    /// Gets current application settings.
    pub async fn get_settings(&self) -> AppSettings {
        self.settings.read().await.clone()
    }

    /// Gets the last used download directory if configured.
    pub async fn get_last_used_download_dir(&self) -> Option<String> {
        let s = self.settings.read().await;
        s.last_used_download_dir.clone()
    }

    /// Updates application settings, enforces constraints, persists to disk, and applies rate limit.
    pub async fn update_settings(&self, mut new_settings: AppSettings) -> AppSettings {
        new_settings.sanitize();
        self.pool.set_prioritize_custom(new_settings.prioritize_custom_proxies);
        let speed_mbps = new_settings.speed_limit_mbps.max(0.0);
        self.rate_limiter.set_limit(speed_mbps);

        {
            let mut cfg = self.config.write().await;
            cfg.routing_mode = new_settings.routing_mode.clone();
            cfg.workers_per_file = new_settings.slots_per_file;
            cfg.max_concurrent_files = new_settings.max_parallel_downloads;
            cfg.speed_limit_mbps = speed_mbps;
        }

        if self.persist_to_disk {
            let _ = new_settings.save_async().await;
        }
        let mut s = self.settings.write().await;
        *s = new_settings.clone();
        new_settings
    }

    /// Resets application settings to factory defaults.
    pub async fn reset_settings(&self) -> AppSettings {
        let def = AppSettings::default();
        self.update_settings(def).await
    }

    /// Gets current live downloader configuration.
    pub async fn get_config(&self) -> DownloaderConfig {
        self.config.read().await.clone()
    }

    /// Updates live downloader configuration with bounds checking and applies rate limit.
    pub async fn update_config(&self, mut cfg: DownloaderConfig) -> DownloaderConfig {
        cfg.sanitize();
        self.rate_limiter.set_limit(cfg.speed_limit_mbps);
        {
            let mut current = self.config.write().await;
            *current = cfg.clone();
        }
        {
            let mut s = self.settings.write().await;
            s.routing_mode = cfg.routing_mode.clone();
            s.slots_per_file = cfg.workers_per_file;
            s.max_parallel_downloads = cfg.max_concurrent_files;
            s.speed_limit_mbps = cfg.speed_limit_mbps;
            if self.persist_to_disk {
                let _ = s.save_async().await;
            }
        }
        cfg
    }

    /// Resolves single file metadata or entire folder tree from MEGA URL.
    pub async fn inspect(&self, url: &str) -> Result<InspectResponse, String> {
        let link = MegaLink::parse(url).map_err(|e| format!("Invalid MEGA URL: {}", e))?;
        let mega = MegaClient::new(Some(&format!("http://{}", self.gateway_addr)));

        if link.is_folder_scope() {
            let tree = mega
                .fetch_folder_tree(&link)
                .await
                .map_err(|e| format!("Failed to fetch folder tree: {}", e))?;

            // If it scoped to a single file node (e.g. /file/{id}):
            if tree.files().len() == 1 && tree.directories().is_empty() {
                let f = tree.files()[0];
                return Ok(InspectResponse {
                    target_type: "file".to_string(),
                    title: f.name.clone(),
                    total_size: f.size,
                    nodes: vec![InspectNode {
                        handle: f.handle.clone(),
                        name: f.name.clone(),
                        size: f.size,
                        is_dir: false,
                        path: format!("/{}", f.name),
                    }],
                });
            }

            let title = tree
                .root_title()
                .map(|t| sanitize_folder_name(&t))
                .or_else(|| {
                    tree.directories()
                        .iter()
                        .find(|d| (d.parent_handle.is_empty() || d.handle == link.handle) && !d.name.is_empty() && d.name != link.handle)
                        .map(|d| sanitize_folder_name(&d.name))
                })
                .unwrap_or_else(|| format!("Folder_{}", link.handle));

            let total_size = tree.total_bytes();

            let nodes = tree
                .nodes
                .iter()
                .map(|n| {
                    let formatted_path = format!(
                        "/{}",
                        n.relative_path
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    );
                    InspectNode {
                        handle: n.handle.clone(),
                        name: n.name.clone(),
                        size: n.size,
                        is_dir: n.node_type == FolderNodeType::Folder,
                        path: formatted_path,
                    }
                })
                .collect();

            Ok(InspectResponse {
                target_type: "folder".to_string(),
                title,
                total_size,
                nodes,
            })
        } else {
            let meta = mega
                .resolve_file(&link)
                .await
                .map_err(|e| format!("Failed to resolve file: {}", e))?;

            Ok(InspectResponse {
                target_type: "file".to_string(),
                title: meta.name.clone(),
                total_size: meta.size,
                nodes: vec![InspectNode {
                    handle: meta.handle.clone(),
                    name: meta.name.clone(),
                    size: meta.size,
                    is_dir: false,
                    path: format!("/{}", meta.name),
                }],
            })
        }
    }

    /// Spawns an asynchronous download task in the background.
    pub async fn start_download(&self, mut req: DownloadRequest) -> Result<String, String> {
        let link = MegaLink::parse(&req.url).map_err(|e| format!("Invalid MEGA URL: {}", e))?;
        let task_id = format!("task-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let cancel_token = CancellationToken::new();

        let s = {
            let mut settings_guard = self.settings.write().await;
            if req.output_dir.trim().is_empty() || req.output_dir == "./downloads" {
                req.output_dir = settings_guard
                    .last_used_download_dir
                    .clone()
                    .unwrap_or_else(|| settings_guard.default_download_dir.clone());
            } else {
                settings_guard.last_used_download_dir = Some(req.output_dir.clone());
                if self.persist_to_disk {
                    let _ = settings_guard.save_async().await;
                }
            }
            settings_guard.clone()
        };

        let out_path = PathBuf::from(&req.output_dir);
        tokio::fs::create_dir_all(&out_path)
            .await
            .map_err(|e| format!("Failed to create output directory {}: {}", out_path.display(), e))?;

        let initial_title = if let Some(ref t) = req.title {
            let tr = t.trim();
            if !tr.is_empty() && !tr.starts_with("Folder_") && !tr.starts_with("MEGA Folder (") {
                sanitize_folder_name(tr)
            } else if link.is_folder() {
                format!("MEGA Folder ({})", link.handle)
            } else {
                format!("MEGA File ({})", link.handle)
            }
        } else if link.is_folder() {
            format!("MEGA Folder ({})", link.handle)
        } else {
            format!("MEGA File ({})", link.handle)
        };

        let is_force = s.routing_mode.eq_ignore_ascii_case("force_proxy");
        let using_proxies = Arc::new(AtomicBool::new(is_force));

        let category = if req.category.trim().is_empty() {
            "General".to_string()
        } else {
            req.category.clone()
        };

        let initial_status = if s.freeze_before_start {
            TaskStatus::Paused
        } else {
            TaskStatus::Downloading
        };

        let task_info = Arc::new(RwLock::new(TaskInfo {
            id: task_id.clone(),
            title: initial_title,
            category: category.clone(),
            status: initial_status,
            total_bytes: 0,
            downloaded_bytes: 0,
            progress_percent: 0.0,
            speed_mbps: 0.0,
            eta_seconds: 0,
            output_path: req.output_dir.clone(),
            error: None,
            routing_mode: s.routing_mode.clone(),
            active_workers: 0,
        }));

        let initial_gen = if s.freeze_before_start { 0 } else { 1 };
        let active_task = Arc::new(ActiveTask {
            info: Arc::clone(&task_info),
            cancel_token: parking_lot::Mutex::new(cancel_token.clone()),
            generation: AtomicU64::new(initial_gen),
            req: req.clone(),
            completed_chunks: Arc::new(RwLock::new(HashMap::new())),
            using_proxies: Arc::clone(&using_proxies),
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        });

        {
            let mut tasks = self.tasks.write().await;
            tasks.insert(task_id.clone(), Arc::clone(&active_task));
        }

        self.save_queue().await;

        if !s.freeze_before_start {
            self.spawn_task_worker(
                task_id.clone(),
                Arc::clone(&active_task),
                link,
                req,
                cancel_token,
                initial_gen,
            );
        }

        Ok(task_id)
    }

    fn spawn_task_worker(
        &self,
        task_id: String,
        active_task: Arc<ActiveTask>,
        link: MegaLink,
        req: DownloadRequest,
        cancel_token: CancellationToken,
        worker_gen: u64,
    ) {
        let gateway_addr = self.gateway_addr.clone();
        let pool = Arc::clone(&self.pool);
        let config_lock = Arc::clone(&self.config);
        let settings = Arc::clone(&self.settings);
        let last_host_509_at = Arc::clone(&self.last_host_509_at);
        let last_509_cmd_at = Arc::clone(&self.last_509_cmd_at);
        let tasks_map = Arc::clone(&self.tasks);
        let rate_limiter = Arc::clone(&self.rate_limiter);
        let task_info = Arc::clone(&active_task.info);
        let completed_chunks = Arc::clone(&active_task.completed_chunks);
        let using_proxies = Arc::clone(&active_task.using_proxies);
        let persist_to_disk = self.persist_to_disk;
        let queue_path = self.queue_path.clone();

        tokio::spawn(async move {
            let mut guard = TaskDropGuard {
                task_id: task_id.clone(),
                task_info: Arc::clone(&task_info),
                completed_cleanly: false,
            };

            let persist_cancel = cancel_token.child_token();
            let persist_handle = if persist_to_disk {
                let p_tasks = Arc::clone(&tasks_map);
                let p_info = Arc::clone(&task_info);
                let p_chunks = Arc::clone(&completed_chunks);
                let p_path = queue_path.clone();
                let p_cancel = persist_cancel.clone();
                Some(tokio::spawn(async move {
                    let mut last_bytes = u64::MAX;
                    let mut last_chunks = usize::MAX;
                    let mut last_out = String::new();
                    let mut ticker = tokio::time::interval(Duration::from_secs(2));
                    loop {
                        tokio::select! {
                            _ = p_cancel.cancelled() => break,
                            _ = ticker.tick() => {}
                        }
                        let (cur_bytes, cur_out) = {
                            let g = p_info.read().await;
                            (g.downloaded_bytes, g.output_path.clone())
                        };
                        let cur_chunks: usize = {
                            let g = p_chunks.read().await;
                            g.values().map(|s| s.len()).sum()
                        };
                        if cur_bytes != last_bytes || cur_chunks != last_chunks || cur_out != last_out {
                            last_bytes = cur_bytes;
                            last_chunks = cur_chunks;
                            last_out = cur_out;
                            save_queue_from_tasks_to_path(&p_tasks, &p_path).await;
                        }
                    }
                }))
            } else {
                None
            };

            let run_res = run_download_task(
                link,
                req,
                gateway_addr,
                pool,
                config_lock,
                Arc::clone(&settings),
                Arc::clone(&last_host_509_at),
                Arc::clone(&last_509_cmd_at),
                rate_limiter,
                Arc::clone(&task_info),
                completed_chunks,
                using_proxies,
                cancel_token.clone(),
            )
            .await;

            persist_cancel.cancel();
            if let Some(handle) = persist_handle {
                let _ = handle.await;
            }

            // If a newer resume generation superseded this worker, exit cleanly without overwriting state.
            if active_task.generation.load(Ordering::SeqCst) != worker_gen {
                guard.completed_cleanly = true;
                return;
            }

            {
                let mut info = task_info.write().await;
                if cancel_token.is_cancelled() {
                    if info.status != TaskStatus::Paused {
                        info.status = TaskStatus::Cancelled;
                    }
                    info.speed_mbps = 0.0;
                    info.eta_seconds = 0;
                    info.active_workers = 0;
                } else {
                    match run_res {
                        Ok(_) => {
                            info.status = TaskStatus::Completed;
                            info.progress_percent = 100.0;
                            info.speed_mbps = 0.0;
                            info.eta_seconds = 0;
                            info.active_workers = 0;
                            info!("Download task {} completed successfully.", task_id);
                        }
                        Err(e) => {
                            info.status = TaskStatus::Failed;
                            info.error = Some(e.clone());
                            info.speed_mbps = 0.0;
                            info.eta_seconds = 0;
                            info.active_workers = 0;
                            error!("Download task {} failed: {}", task_id, e);
                        }
                    }
                }
                guard.completed_cleanly = true;
            }

            // Persist updated queue state
            if persist_to_disk {
                save_queue_from_tasks_to_path(&tasks_map, &queue_path).await;
            }

            // Check if active queue has 0 remaining downloading tasks
            let active_remaining = {
                let map = tasks_map.read().await;
                let mut count = 0;
                for t in map.values() {
                    let st = t.info.read().await.status;
                    if st == TaskStatus::Downloading {
                        count += 1;
                    }
                }
                count
            };

            if active_remaining == 0 {
                let s = settings.read().await;
                if let Some(cmd) = &s.cmd_on_all_finished {
                    spawn_shell_command(cmd);
                }
            }
        });
    }

    /// Pauses an active download task, halts chunk workers, and flushes completed chunk bitmap.
    pub async fn pause_task(&self, id: &str) -> bool {
        let token_opt = {
            let tasks = self.tasks.read().await;
            if let Some(active) = tasks.get(id) {
                let mut info = active.info.write().await;
                if info.status == TaskStatus::Downloading {
                    info.status = TaskStatus::Paused;
                    info.speed_mbps = 0.0;
                    info.eta_seconds = 0;
                    info.active_workers = 0;
                    Some(active.cancel_token.lock().clone())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(token) = token_opt {
            token.cancel();
            self.save_queue().await;
            true
        } else {
            false
        }
    }

    /// Resumes a paused, frozen, failed, or cancelled download task, fetching only remaining incomplete chunks.
    pub async fn resume_task(&self, id: &str) -> Result<bool, String> {
        let (active_task, link, req, new_token, worker_gen) = {
            let tasks = self.tasks.read().await;
            if let Some(active) = tasks.get(id) {
                let mut info = active.info.write().await;
                if info.status == TaskStatus::Downloading || info.status == TaskStatus::Completed {
                    return Ok(false);
                }

                let link = MegaLink::parse(&active.req.url).map_err(|e| format!("Invalid URL: {}", e))?;
                info.status = TaskStatus::Downloading;
                info.error = None;
                let new_token = CancellationToken::new();
                *active.cancel_token.lock() = new_token.clone();
                let worker_gen = active.generation.fetch_add(1, Ordering::SeqCst) + 1;
                (Arc::clone(active), link, active.req.clone(), new_token, worker_gen)
            } else {
                return Ok(false);
            }
        };

        self.spawn_task_worker(
            id.to_string(),
            Arc::clone(&active_task),
            link,
            req,
            new_token,
            worker_gen,
        );

        self.save_queue().await;
        Ok(true)
    }

    /// Pauses all currently downloading tasks atomically.
    pub async fn pause_all_tasks(&self) -> usize {
        let mut tokens = Vec::new();
        {
            let tasks = self.tasks.read().await;
            for active in tasks.values() {
                let mut info = active.info.write().await;
                if info.status == TaskStatus::Downloading {
                    info.status = TaskStatus::Paused;
                    info.speed_mbps = 0.0;
                    info.eta_seconds = 0;
                    info.active_workers = 0;
                    tokens.push(active.cancel_token.lock().clone());
                }
            }
        }
        let count = tokens.len();
        for token in tokens {
            token.cancel();
        }
        if count > 0 {
            self.save_queue().await;
        }
        count
    }

    /// Resumes all paused/frozen tasks in the queue.
    pub async fn resume_all_tasks(&self) -> usize {
        let mut to_spawn = Vec::new();
        {
            let tasks = self.tasks.read().await;
            for (id, active) in tasks.iter() {
                let mut info = active.info.write().await;
                if info.status == TaskStatus::Paused {
                    if let Ok(link) = MegaLink::parse(&active.req.url) {
                        info.status = TaskStatus::Downloading;
                        info.error = None;
                        let new_token = CancellationToken::new();
                        *active.cancel_token.lock() = new_token.clone();
                        let worker_gen = active.generation.fetch_add(1, Ordering::SeqCst) + 1;
                        to_spawn.push((
                            id.clone(),
                            Arc::clone(active),
                            link,
                            active.req.clone(),
                            new_token,
                            worker_gen,
                        ));
                    }
                }
            }
        }
        let count = to_spawn.len();
        for (id, active, link, req, new_token, worker_gen) in to_spawn {
            self.spawn_task_worker(id, active, link, req, new_token, worker_gen);
        }
        if count > 0 {
            self.save_queue().await;
        }
        count
    }

    /// Removes all completed tasks from the queue.
    pub async fn clear_completed_tasks(&self) -> usize {
        let completed_ids: Vec<String> = {
            let tasks = self.tasks.read().await;
            let mut ids = Vec::new();
            for (id, active) in tasks.iter() {
                if active.info.read().await.status == TaskStatus::Completed {
                    ids.push(id.clone());
                }
            }
            ids
        };
        if completed_ids.is_empty() {
            return 0;
        }
        let mut removed = 0;
        {
            let mut tasks = self.tasks.write().await;
            for id in completed_ids {
                if tasks.remove(&id).is_some() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.save_queue().await;
        }
        removed
    }

    /// Cancels an active download task by ID.
    pub async fn cancel_task(&self, id: &str) -> bool {
        let token_opt = {
            let tasks = self.tasks.read().await;
            if let Some(active) = tasks.get(id) {
                let mut info = active.info.write().await;
                info.status = TaskStatus::Cancelled;
                info.speed_mbps = 0.0;
                info.eta_seconds = 0;
                info.active_workers = 0;
                Some(active.cancel_token.lock().clone())
            } else {
                None
            }
        };

        if let Some(token) = token_opt {
            token.cancel();
            self.save_queue().await;
            true
        } else {
            false
        }
    }

    /// Removes a download task from memory and queue.json.
    /// Aborts in-flight workers immediately and cleans up incomplete .part files and resume sidecars.
    pub async fn delete_task(&self, id: &str) -> bool {
        let (token_opt, output_path, status) = {
            let mut tasks = self.tasks.write().await;
            if let Some(active) = tasks.remove(id) {
                let info = active.info.read().await.clone();
                (Some(active.cancel_token.lock().clone()), info.output_path, info.status)
            } else {
                (None, String::new(), TaskStatus::Cancelled)
            }
        };

        if let Some(token) = token_opt {
            token.cancel();
            self.save_queue().await;

            // If task was not completed, clean up .part files, .looker-resume, and incomplete files
            if status != TaskStatus::Completed && !output_path.is_empty() {
                let output_clone = output_path.clone();
                tokio::spawn(async move {
                    // Brief yield so cancelling workers drop Windows file handles cleanly
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let path = PathBuf::from(&output_clone);
                    let resume_p = resume_file_path(&path);
                    let _ = tokio::fs::remove_file(&resume_p).await;

                    let part_path = PathBuf::from(format!("{}.part", output_clone));
                    let _ = tokio::fs::remove_file(&part_path).await;

                    if path.is_file() {
                        let _ = tokio::fs::remove_file(&path).await;
                    }
                });
            }
            true
        } else {
            false
        }
    }

    /// Opens output folder in native file explorer.
    pub async fn open_task_folder(&self, id: &str) -> Result<(), String> {
        let active = {
            let tasks = self.tasks.read().await;
            tasks.get(id).cloned()
        };
        let path_to_open = if let Some(active) = active {
            let info = active.info.read().await.clone();
            let path = PathBuf::from(&info.output_path);
            if path.is_file() {
                path.parent().unwrap_or(&path).to_path_buf()
            } else {
                path
            }
        } else {
            return Err("Task not found".to_string());
        };

        opener::open(&path_to_open).map_err(|e| format!("Cannot open folder: {}", e))?;
        Ok(())
    }

    /// Lists all current download tasks.
    pub async fn list_tasks(&self) -> Vec<TaskInfo> {
        let active_tasks: Vec<Arc<ActiveTask>> = {
            let tasks = self.tasks.read().await;
            tasks.values().cloned().collect()
        };
        let mut list = Vec::with_capacity(active_tasks.len());
        for active in active_tasks {
            let info = active.info.read().await.clone();
            list.push(info);
        }
        list.sort_by(|a, b| {
            let seq_a = a.id.strip_prefix("task-").and_then(|s| s.parse::<usize>().ok());
            let seq_b = b.id.strip_prefix("task-").and_then(|s| s.parse::<usize>().ok());
            match (seq_a, seq_b) {
                (Some(na), Some(nb)) => nb.cmp(&na),
                _ => b.id.cmp(&a.id),
            }
        });
        list
    }
}

/// Tracks active worker leases per proxy address across all concurrent files/tasks
/// so workers spread evenly across healthy proxies instead of dogpiling `candidates[0]`.
fn proxy_in_flight_map() -> &'static parking_lot::Mutex<HashMap<std::net::SocketAddr, usize>> {
    static IN_FLIGHT: std::sync::OnceLock<parking_lot::Mutex<HashMap<std::net::SocketAddr, usize>>> =
        std::sync::OnceLock::new();
    IN_FLIGHT.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

struct ProxyLeaseGuard {
    addr: std::net::SocketAddr,
}

impl Drop for ProxyLeaseGuard {
    fn drop(&mut self) {
        let mut map = proxy_in_flight_map().lock();
        if let Some(count) = map.get_mut(&self.addr) {
            if *count <= 1 {
                map.remove(&self.addr);
            } else {
                *count -= 1;
            }
        }
    }
}

fn select_spread_proxy_candidate(
    candidates: &[Arc<looker_pool::ProxyItem>],
    spread_seed: usize,
) -> Option<(Arc<looker_pool::ProxyItem>, ProxyLeaseGuard)> {
    if candidates.is_empty() {
        return None;
    }
    let mut map = proxy_in_flight_map().lock();
    let min_load = candidates
        .iter()
        .map(|c| map.get(&c.addr).copied().unwrap_or(0))
        .min()
        .unwrap_or(0);
    let least_loaded: Vec<&Arc<looker_pool::ProxyItem>> = candidates
        .iter()
        .filter(|c| map.get(&c.addr).copied().unwrap_or(0) == min_load)
        .collect();
    let chosen = least_loaded[spread_seed % least_loaded.len()];
    *map.entry(chosen.addr).or_insert(0) += 1;
    Some((Arc::clone(chosen), ProxyLeaseGuard { addr: chosen.addr }))
}

/// Builds a `reqwest::Proxy` after normalizing `socks5://` -> `socks5h://` and
/// `socks4://` -> `socks4a://` so hostnames are resolved remotely by the proxy.
fn build_reqwest_proxy(url: &str) -> Result<Proxy, reqwest::Error> {
    Proxy::all(looker_protocol::normalize_proxy_url(url))
}

async fn build_http_client(gateway_addr: &str, watchdog_seconds: u64) -> Client {
    let gw_url = format!("http://{}", gateway_addr);
    let read_timeout = Duration::from_secs(watchdog_seconds.max(15));
    if let Ok(proxy) = build_reqwest_proxy(&gw_url) {
        if let Ok(client) = Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .read_timeout(read_timeout)
            .timeout(CHUNK_TIMEOUT)
            .proxy(proxy)
            .build()
        {
            return client;
        }
    }
    Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .read_timeout(read_timeout)
        .timeout(CHUNK_TIMEOUT)
        .build()
        .unwrap_or_default()
}

async fn run_download_task(
    link: MegaLink,
    req: DownloadRequest,
    gateway_addr: String,
    pool: Arc<ProxyPool>,
    _config_lock: Arc<RwLock<DownloaderConfig>>,
    settings: Arc<RwLock<AppSettings>>,
    last_host_509_at: Arc<RwLock<Option<Instant>>>,
    last_509_cmd_at: Arc<RwLock<Option<Instant>>>,
    rate_limiter: Arc<RateLimiter>,
    task_info: Arc<RwLock<TaskInfo>>,
    completed_chunks_map: Arc<RwLock<HashMap<String, HashSet<usize>>>>,
    using_proxies: Arc<AtomicBool>,
    cancel_token: CancellationToken,
) -> Result<(), String> {
    let gw_url = format!("http://{}", gateway_addr);
    let mega = Arc::new(MegaClient::new(Some(&gw_url)));
    let base_out = PathBuf::from(&req.output_dir);
    tokio::fs::create_dir_all(&base_out)
        .await
        .map_err(|e| format!("Failed to create output directory {}: {}", base_out.display(), e))?;

    let (workers_per_file, max_concurrent_files, upstream_proxy, watchdog_secs, temp_chunk_dir) = {
        let s = settings.read().await;
        (
            s.slots_per_file.clamp(1, 24),
            s.max_parallel_downloads.clamp(1, 10),
            s.upstream_proxy.clone(),
            s.stall_watchdog_seconds,
            s.temp_chunk_dir.clone(),
        )
    };

    let direct_http = {
        let read_timeout = Duration::from_secs(watchdog_secs.max(15));
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .read_timeout(read_timeout)
            .timeout(CHUNK_TIMEOUT);
        if let Some(ref up) = upstream_proxy {
            if let Ok(proxy) = build_reqwest_proxy(up) {
                builder = builder.proxy(proxy);
            }
        }
        Arc::new(builder.build().unwrap_or_default())
    };
    let gw_http = Arc::new(build_http_client(&gateway_addr, watchdog_secs).await);

    if link.is_folder_scope() {
        let tree = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            r = mega.fetch_folder_tree(&link) => r.map_err(|e| format!("Failed to fetch folder tree: {}", e))?,
        };

        let candidate_title = req.title.as_deref().filter(|t| {
            let tr = t.trim();
            !tr.is_empty() && !tr.starts_with("Folder_") && !tr.starts_with("MEGA Folder (")
        });

        let folder_title = candidate_title
            .map(|t| sanitize_folder_name(t))
            .or_else(|| tree.root_title().map(|t| sanitize_folder_name(&t)))
            .or_else(|| {
                tree.directories()
                    .iter()
                    .find(|d| (d.parent_handle.is_empty() || d.handle == link.handle) && !d.name.is_empty() && d.name != link.handle)
                    .map(|d| sanitize_folder_name(&d.name))
            })
            .unwrap_or_else(|| format!("Folder_{}", link.handle));

        let current_out = task_info.read().await.output_path.clone();
        let folder_dest = if !current_out.is_empty() && current_out != req.output_dir && Path::new(&current_out).exists() {
            PathBuf::from(current_out)
        } else {
            resolve_unique_path(&base_out, &folder_title, true, Some(&link.handle), None)
        };
        tokio::fs::create_dir_all(&folder_dest)
            .await
            .map_err(|e| format!("Failed to create folder {}: {}", folder_dest.display(), e))?;

        for d in tree.directories() {
            if !d.relative_path.as_os_str().is_empty() {
                let dir_path = folder_dest.join(&d.relative_path);
                let _ = tokio::fs::create_dir_all(&dir_path).await;
            }
        }

        let selected_set: HashSet<String> = req.selected_handles.into_iter().collect();
        let files: Vec<&looker_mega::MegaFolderNode> = tree
            .files()
            .into_iter()
            .filter(|f| selected_set.is_empty() || selected_set.contains(&f.handle))
            .collect();

        if files.is_empty() {
            return Err("No files selected for download".to_string());
        }

        let total_bytes: u64 = files.iter().map(|f| f.size).sum();
        let total_files = files.len();

        // INVARIANT: Resume-aware Disk Space Pre-Check
        let file_space_targets: Vec<(PathBuf, u64)> = files
            .iter()
            .map(|f| (folder_dest.join(&f.relative_path), f.size))
            .collect();
        let file_space_refs: Vec<(&Path, u64)> = file_space_targets
            .iter()
            .map(|(p, sz)| (p.as_path(), *sz))
            .collect();
        check_available_disk_space_for_files(&folder_dest, &file_space_refs, temp_chunk_dir.as_deref())?;

        {
            let mut info = task_info.write().await;
            info.title = folder_title.clone();
            info.total_bytes = total_bytes;
            info.output_path = folder_dest.to_string_lossy().to_string();
        }

        let folder_specs: Vec<FolderFileSpec> = files
            .iter()
            .map(|file_node| {
                let file_key = file_node
                    .key
                    .clone()
                    .ok_or_else(|| format!("Missing key for {}", file_node.name))?;
                Ok(FolderFileSpec {
                    handle: file_node.handle.clone(),
                    name: file_node.name.clone(),
                    size: file_node.size,
                    aes_key: file_key.aes_key,
                    nonce: file_key.nonce,
                    expected_mac: file_key.expected_mac,
                    target_path: folder_dest.join(&file_node.relative_path),
                    pre_resolved_url: None,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;

        let downloaded_so_far = Arc::new(AtomicU64::new(0));
        let start_time = Instant::now();

        download_folder_files(
            Some(&link.handle),
            folder_specs,
            total_bytes,
            max_concurrent_files,
            workers_per_file,
            mega,
            direct_http,
            gw_http,
            pool,
            rate_limiter,
            downloaded_so_far,
            start_time,
            task_info,
            completed_chunks_map,
            using_proxies,
            settings,
            last_host_509_at,
            last_509_cmd_at,
            cancel_token,
        )
        .await?;

        info!("Folder transfer '{}' completed ({}/{} files)", folder_title, total_files, total_files);
    } else {
        let meta = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            r = mega.resolve_file(&link) => r.map_err(|e| format!("Failed to resolve file: {}", e))?,
        };

        let current_out = task_info.read().await.output_path.clone();
        let target_path = if !current_out.is_empty()
            && current_out != req.output_dir
            && (Path::new(&current_out).exists() || resume_file_path(Path::new(&current_out)).exists())
        {
            PathBuf::from(current_out)
        } else {
            resolve_unique_path(&base_out, &meta.name, false, Some(&meta.handle), Some(meta.size))
        };

        // INVARIANT: Resume-aware Disk Space Pre-Check
        check_available_disk_space_for_files(
            &target_path,
            &[(target_path.as_path(), meta.size)],
            temp_chunk_dir.as_deref(),
        )?;

        {
            let mut info = task_info.write().await;
            info.title = meta.name.clone();
            info.total_bytes = meta.size;
            info.output_path = target_path.to_string_lossy().to_string();
        }

        let downloaded_so_far = Arc::new(AtomicU64::new(0));
        let start_time = Instant::now();

        download_single_file(
            &meta.handle,
            &meta.name,
            None,
            &meta.download_url,
            meta.size,
            meta.key.aes_key,
            meta.key.nonce,
            meta.key.expected_mac,
            &target_path,
            Arc::clone(&mega),
            Arc::clone(&direct_http),
            Arc::clone(&gw_http),
            Arc::clone(&pool),
            Arc::clone(&rate_limiter),
            Arc::clone(&downloaded_so_far),
            meta.size,
            start_time,
            workers_per_file,
            Arc::clone(&task_info),
            Arc::clone(&completed_chunks_map),
            Arc::clone(&using_proxies),
            Arc::clone(&settings),
            Arc::clone(&last_host_509_at),
            Arc::clone(&last_509_cmd_at),
            cancel_token,
        )
        .await?;
    }

    Ok(())
}

#[derive(Debug)]
enum ChunkResult {
    Success { index: usize, size: u64, proxy: String },
    Failed { index: usize, error: String },
}

async fn refresh_storage_url_debounced(
    current_storage_url: &Arc<RwLock<String>>,
    refresh_lock: &Arc<tokio::sync::Mutex<Instant>>,
    mega_client: &Arc<MegaClient>,
    folder_handle_opt: Option<&str>,
    file_handle: &str,
    seen_url: &str,
) -> Result<String, String> {
    let mut last_refreshed = refresh_lock.lock().await;
    let curr = current_storage_url.read().await.clone();
    if curr != seen_url && !curr.is_empty() {
        return Ok(curr);
    }
    if last_refreshed.elapsed() < Duration::from_secs(3) && !curr.is_empty() {
        return Ok(curr);
    }
    match mega_client.refresh_file_download_url(folder_handle_opt, file_handle).await {
        Ok(new_url) => {
            *current_storage_url.write().await = new_url.clone();
            *last_refreshed = Instant::now();
            Ok(new_url)
        }
        Err(e) => Err(e.to_string()),
    }
}

#[derive(Debug, Clone)]
pub struct FolderFileSpec {
    pub handle: String,
    pub name: String,
    pub size: u64,
    pub aes_key: [u8; 16],
    pub nonce: [u8; 8],
    pub expected_mac: [u32; 2],
    pub target_path: PathBuf,
    pub pre_resolved_url: Option<String>,
}

/// Downloads a batch of folder files concurrently using a `JoinSet` bounded by `max_concurrent_files`,
/// releasing each file's semaphore permit before CPU/disk CBC-MAC verification so the next file
/// begins network transfers immediately.
#[allow(clippy::too_many_arguments)]
pub async fn download_folder_files(
    folder_handle: Option<&str>,
    files: Vec<FolderFileSpec>,
    total_bytes: u64,
    max_concurrent_files: usize,
    workers_per_file: usize,
    mega: Arc<MegaClient>,
    direct_http: Arc<Client>,
    gw_http: Arc<Client>,
    pool: Arc<ProxyPool>,
    rate_limiter: Arc<RateLimiter>,
    downloaded_so_far: Arc<AtomicU64>,
    start_time: Instant,
    task_info: Arc<RwLock<TaskInfo>>,
    completed_chunks_map: Arc<RwLock<HashMap<String, HashSet<usize>>>>,
    using_proxies: Arc<AtomicBool>,
    settings: Arc<RwLock<AppSettings>>,
    last_host_509_at: Arc<RwLock<Option<Instant>>>,
    last_509_cmd_at: Arc<RwLock<Option<Instant>>>,
    cancel_token: CancellationToken,
) -> Result<(), String> {
    let total_files = files.len();
    let file_semaphore = Arc::new(Semaphore::new(max_concurrent_files.max(1)));
    let folder_cancel = cancel_token.child_token();
    let folder_active_workers = Arc::new(AtomicUsize::new(0));
    let folder_last_bytes_time = Arc::new(parking_lot::Mutex::new(Instant::now()));

    // Folder-level Live Speed Decay Monitor shared across concurrent files
    let decay_cancel = folder_cancel.child_token();
    let decay_task_info = Arc::clone(&task_info);
    let decay_cum = Arc::clone(&downloaded_so_far);
    let decay_last_bytes = Arc::clone(&folder_last_bytes_time);
    tokio::spawn(async move {
        let mut prev_bytes = decay_cum.load(Ordering::Relaxed);
        let mut prev_time = Instant::now();
        while !decay_cancel.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if decay_cancel.is_cancelled() {
                break;
            }
            let now = Instant::now();
            let curr_bytes = decay_cum.load(Ordering::Relaxed);
            let dt = now.duration_since(prev_time).as_secs_f64();
            let idle = decay_last_bytes.lock().elapsed();

            let speed_mbps = if idle >= Duration::from_secs(2) || dt < 0.1 {
                0.0
            } else {
                let delta = curr_bytes.saturating_sub(prev_bytes);
                let bps = delta as f64 / dt;
                ((bps / (1024.0 * 1024.0)) * 10.0).round() / 10.0
            };

            prev_bytes = curr_bytes;
            prev_time = now;

            let mut info = decay_task_info.write().await;
            if info.status == TaskStatus::Downloading {
                info.speed_mbps = speed_mbps;
                let remaining_b = total_bytes.saturating_sub(curr_bytes);
                info.eta_seconds = if speed_mbps > 0.05 {
                    (remaining_b as f64 / (speed_mbps * 1024.0 * 1024.0)) as u64
                } else {
                    0
                };
            }
        }
    });

    let mut join_set: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();
    let folder_handle_owned = folder_handle.map(|s| s.to_string());

    for (idx, file_spec) in files.into_iter().enumerate() {
        if cancel_token.is_cancelled() {
            break;
        }

        let permit = loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    folder_cancel.cancel();
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Ok(());
                }
                Some(res) = join_set.join_next(), if !join_set.is_empty() => {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            folder_cancel.cancel();
                            join_set.abort_all();
                            while join_set.join_next().await.is_some() {}
                            return Err(e);
                        }
                        Err(e) => {
                            folder_cancel.cancel();
                            join_set.abort_all();
                            while join_set.join_next().await.is_some() {}
                            return Err(format!("Folder file worker panicked: {}", e));
                        }
                    }
                }
                p = file_semaphore.clone().acquire_owned() => {
                    break p.map_err(|e| e.to_string())?;
                }
            }
        };

        let file_idx = idx + 1;
        let chunks_count = ChunkIterator::new(file_spec.size).count();
        let root_handle_opt = folder_handle_owned.clone();

        let mega = Arc::clone(&mega);
        let direct_http = Arc::clone(&direct_http);
        let gw_http = Arc::clone(&gw_http);
        let pool = Arc::clone(&pool);
        let rate_limiter = Arc::clone(&rate_limiter);
        let downloaded_so_far = Arc::clone(&downloaded_so_far);
        let task_info = Arc::clone(&task_info);
        let completed_chunks_map = Arc::clone(&completed_chunks_map);
        let using_proxies = Arc::clone(&using_proxies);
        let settings = Arc::clone(&settings);
        let last_host_509_at = Arc::clone(&last_host_509_at);
        let last_509_cmd_at = Arc::clone(&last_509_cmd_at);
        let file_cancel = folder_cancel.clone();
        let folder_active_workers = Arc::clone(&folder_active_workers);
        let folder_last_bytes_time = Arc::clone(&folder_last_bytes_time);

        join_set.spawn(async move {
            info!(
                "Starting file [{}/{}]: '{}' ({} bytes, {} chunks)",
                file_idx, total_files, file_spec.name, file_spec.size, chunks_count
            );

            let download_url = if let Some(pre_url) = file_spec.pre_resolved_url {
                pre_url
            } else {
                let root_handle = root_handle_opt
                    .as_deref()
                    .ok_or_else(|| format!("Missing folder handle for {}", file_spec.name))?;
                info!("Fetching storage URL for '{}'...", file_spec.name);
                tokio::select! {
                    _ = file_cancel.cancelled() => {
                        drop(permit);
                        return Ok(());
                    }
                    r = mega.get_folder_file_url(root_handle, &file_spec.handle) => match r {
                        Ok((url, _)) => url,
                        Err(e) => {
                            error!(
                                "Failed to fetch storage URL for file '{}' (handle: {}) after retries: {}",
                                file_spec.name, file_spec.handle, e
                            );
                            return Err(format!(
                                "Failed to get storage URL for '{}' after retries: {}",
                                file_spec.name, e
                            ));
                        }
                    }
                }
            };

            if let Some(parent) = file_spec.target_path.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }

            if let Err(e) = download_single_file_inner(
                &file_spec.handle,
                &file_spec.name,
                root_handle_opt.as_deref(),
                &download_url,
                file_spec.size,
                file_spec.aes_key,
                file_spec.nonce,
                file_spec.expected_mac,
                &file_spec.target_path,
                mega,
                direct_http,
                gw_http,
                pool,
                rate_limiter,
                downloaded_so_far,
                total_bytes,
                start_time,
                workers_per_file,
                task_info,
                completed_chunks_map,
                using_proxies,
                settings,
                last_host_509_at,
                last_509_cmd_at,
                file_cancel,
                Some(permit),
                Some(folder_active_workers),
                Some(folder_last_bytes_time),
            )
            .await
            {
                error!(
                    "Failed to download file '{}' (handle: {}): {}",
                    file_spec.name, file_spec.handle, e
                );
                return Err(e);
            }

            info!("Finalizing file '{}'...", file_spec.name);
            info!("Completed file [{}/{}]: '{}'", file_idx, total_files, file_spec.name);
            Ok(())
        });
    }

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                folder_cancel.cancel();
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(e);
            }
            Err(e) => {
                folder_cancel.cancel();
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(format!("Folder file worker panicked: {}", e));
            }
        }
    }
    folder_cancel.cancel();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn download_single_file(
    file_handle: &str,
    file_name: &str,
    folder_handle: Option<&str>,
    storage_url: &str,
    file_size: u64,
    aes_key: [u8; 16],
    nonce: [u8; 8],
    expected_mac: [u32; 2],
    out_path: &Path,
    mega_client: Arc<MegaClient>,
    direct_http: Arc<Client>,
    gw_http: Arc<Client>,
    pool: Arc<ProxyPool>,
    rate_limiter: Arc<RateLimiter>,
    cumulative_bytes: Arc<AtomicU64>,
    grand_total_bytes: u64,
    start_time: Instant,
    concurrency_limit: usize,
    task_info: Arc<RwLock<TaskInfo>>,
    completed_chunks_map: Arc<RwLock<HashMap<String, HashSet<usize>>>>,
    using_proxies: Arc<AtomicBool>,
    settings: Arc<RwLock<AppSettings>>,
    last_host_509_at: Arc<RwLock<Option<Instant>>>,
    last_509_cmd_at: Arc<RwLock<Option<Instant>>>,
    cancel_token: CancellationToken,
) -> Result<(), String> {
    download_single_file_inner(
        file_handle,
        file_name,
        folder_handle,
        storage_url,
        file_size,
        aes_key,
        nonce,
        expected_mac,
        out_path,
        mega_client,
        direct_http,
        gw_http,
        pool,
        rate_limiter,
        cumulative_bytes,
        grand_total_bytes,
        start_time,
        concurrency_limit,
        task_info,
        completed_chunks_map,
        using_proxies,
        settings,
        last_host_509_at,
        last_509_cmd_at,
        cancel_token,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn download_single_file_inner(
    file_handle: &str,
    file_name: &str,
    folder_handle: Option<&str>,
    storage_url: &str,
    file_size: u64,
    aes_key: [u8; 16],
    nonce: [u8; 8],
    expected_mac: [u32; 2],
    out_path: &Path,
    mega_client: Arc<MegaClient>,
    direct_http: Arc<Client>,
    gw_http: Arc<Client>,
    pool: Arc<ProxyPool>,
    rate_limiter: Arc<RateLimiter>,
    cumulative_bytes: Arc<AtomicU64>,
    grand_total_bytes: u64,
    _start_time: Instant,
    concurrency_limit: usize,
    task_info: Arc<RwLock<TaskInfo>>,
    completed_chunks_map: Arc<RwLock<HashMap<String, HashSet<usize>>>>,
    using_proxies: Arc<AtomicBool>,
    settings: Arc<RwLock<AppSettings>>,
    last_host_509_at: Arc<RwLock<Option<Instant>>>,
    last_509_cmd_at: Arc<RwLock<Option<Instant>>>,
    cancel_token: CancellationToken,
    mut file_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    shared_active_workers: Option<Arc<AtomicUsize>>,
    shared_last_bytes_time: Option<Arc<parking_lot::Mutex<Instant>>>,
) -> Result<(), String> {
    let (temp_chunk_dir, verify_cbc_mac) = {
        let s = settings.read().await;
        (s.temp_chunk_dir.clone(), s.verify_cbc_mac)
    };

    let (active_path, is_temp) = if let Some(ref tdir) = temp_chunk_dir {
        if !tdir.trim().is_empty() {
            let tdir_path = PathBuf::from(tdir);
            let _ = tokio::fs::create_dir_all(&tdir_path).await;
            let file_name_part = out_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(file_handle);
            let staging = tdir_path.join(format!("{}.part", file_name_part));
            (staging, true)
        } else {
            (out_path.to_path_buf(), false)
        }
    } else {
        (out_path.to_path_buf(), false)
    };

    let all_chunks: Vec<ChunkInfo> = ChunkIterator::new(file_size).collect();
    let total_chunks = all_chunks.len();

    // Handle 0-byte file edge case
    if total_chunks == 0 {
        if let Some(parent) = active_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let f = tokio::fs::File::create(&active_path)
            .await
            .map_err(|e| format!("Cannot create empty file {}: {}", active_path.display(), e))?;
        drop(f);

        if is_temp {
            if let Some(parent) = out_path.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            let _ = tokio::fs::rename(&active_path, out_path).await;
        }
        return Ok(());
    }

    let existing_disk_len: Option<u64> = tokio::fs::metadata(&active_path)
        .await
        .ok()
        .map(|m| m.len());

    let mut already_done = {
        let guard = completed_chunks_map.read().await;
        guard.get(file_handle).cloned().unwrap_or_default()
    };

    if let Some(disk_completed) = load_resume_state(out_path, file_handle, file_size) {
        for idx in disk_completed {
            already_done.insert(idx);
        }
    }

    // If temp staging is enabled and this file was already moved to final destination in a prior run, skip re-downloading.
    if is_temp
        && existing_disk_len.is_none()
        && out_path.exists()
        && already_done.len() == total_chunks
        && tokio::fs::metadata(out_path).await.map(|m| m.len()).unwrap_or(0) == file_size
    {
        remove_resume_state(out_path);
        return Ok(());
    }

    // Validate resume chunks against actual `.part`/target bytes on disk BEFORE opening/preallocating.
    let mut state_pruned = false;
    match existing_disk_len {
        Some(0) => {
            if !already_done.is_empty() {
                warn!(
                    "Partial file '{}' on disk is 0 bytes; discarding stale resume state for '{}'",
                    active_path.display(),
                    file_name
                );
                already_done.clear();
                remove_resume_state(out_path);
                state_pruned = true;
            }
        }
        Some(disk_len) => {
            let before_len = already_done.len();
            already_done.retain(|&idx| {
                all_chunks
                    .get(idx)
                    .map(|c| c.end_offset() <= disk_len)
                    .unwrap_or(false)
            });
            if already_done.len() != before_len {
                warn!(
                    "Partial file '{}' is {} bytes on disk; pruned {} out-of-range resume chunks for '{}'",
                    active_path.display(),
                    disk_len,
                    before_len - already_done.len(),
                    file_name
                );
                let retained: Vec<usize> = already_done.iter().copied().collect();
                save_resume_state(out_path, file_handle, file_size, &retained);
                state_pruned = true;
            }
        }
        None => {
            if !already_done.is_empty() {
                warn!(
                    "Partial file '{}' is missing on disk; discarding stale resume state for '{}' and restarting from 0",
                    active_path.display(),
                    file_name
                );
                already_done.clear();
                remove_resume_state(out_path);
                state_pruned = true;
            }
        }
    }

    {
        let mut map = completed_chunks_map.write().await;
        map.insert(file_handle.to_string(), already_done.clone());
    }

    let scheduler = Arc::new(parking_lot::Mutex::new(ChunkScheduler::new(
        all_chunks.clone(),
        file_size,
        &already_done,
    )));
    let chunk_notify = Arc::new(tokio::sync::Notify::new());

    let mut completed_chunks_count = scheduler.lock().completed_count();
    let pre_completed_bytes: u64 = scheduler
        .lock()
        .completed_indices()
        .iter()
        .filter_map(|&idx| all_chunks.get(idx).map(|c| c.size))
        .sum();
    if pre_completed_bytes > 0 {
        let current_cum = cumulative_bytes.fetch_add(pre_completed_bytes, Ordering::Relaxed) + pre_completed_bytes;
        let progress = if grand_total_bytes > 0 {
            ((current_cum as f64 / grand_total_bytes as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        let mut info = task_info.write().await;
        info.downloaded_bytes = current_cum;
        info.progress_percent = progress.min(100.0);
    } else if state_pruned {
        let current_cum = cumulative_bytes.load(Ordering::Relaxed);
        let progress = if grand_total_bytes > 0 {
            ((current_cum as f64 / grand_total_bytes as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        let mut info = task_info.write().await;
        info.downloaded_bytes = current_cum;
        info.progress_percent = progress.min(100.0);
    }

    // 1. Pre-allocate sparse file if needed, preserving existing file content
    if let Some(parent) = active_path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&active_path)
        .map_err(|e| format!("Cannot open {}: {}", active_path.display(), e))?;
    let _ = std_file.set_len(file_size);
    drop(std_file);

    let shared_file = Arc::new(Mutex::new(
        tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&active_path)
            .await
            .map_err(|e| format!("Async open failed: {}", e))?,
    ));

    if completed_chunks_count < total_chunks {
        let (result_tx, mut result_rx) = mpsc::channel::<ChunkResult>(total_chunks + 32);
        let file_cancel = cancel_token.child_token();

        let remaining = total_chunks.saturating_sub(completed_chunks_count);
        let concurrency = if remaining <= 2 {
            concurrency_limit.min(remaining.max(3)).max(1)
        } else {
            concurrency_limit.min(remaining).max(1)
        };
        let mut handles = Vec::with_capacity(concurrency);
        let spawn_local_decay = shared_active_workers.is_none();
        let active_workers = shared_active_workers.unwrap_or_else(|| Arc::new(AtomicUsize::new(0)));

        let current_storage_url = Arc::new(RwLock::new(storage_url.to_string()));
        let refresh_lock = Arc::new(tokio::sync::Mutex::new(Instant::now()));
        let last_bytes_time = shared_last_bytes_time
            .unwrap_or_else(|| Arc::new(parking_lot::Mutex::new(Instant::now())));

        // Automatic Live Speed Decay Monitor (cleanly decays to 0.0 MB/s within 2 seconds of inactivity)
        if spawn_local_decay {
            let decay_cancel = file_cancel.child_token();
            let decay_task_info = Arc::clone(&task_info);
            let decay_cum = Arc::clone(&cumulative_bytes);
            let decay_last_bytes = Arc::clone(&last_bytes_time);
            tokio::spawn(async move {
                let mut prev_bytes = decay_cum.load(Ordering::Relaxed);
                let mut prev_time = Instant::now();
                while !decay_cancel.is_cancelled() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if decay_cancel.is_cancelled() {
                        break;
                    }
                    let now = Instant::now();
                    let curr_bytes = decay_cum.load(Ordering::Relaxed);
                    let dt = now.duration_since(prev_time).as_secs_f64();
                    let idle = decay_last_bytes.lock().elapsed();

                    let speed_mbps = if idle >= Duration::from_secs(2) || dt < 0.1 {
                        0.0
                    } else {
                        let delta = curr_bytes.saturating_sub(prev_bytes);
                        let bps = delta as f64 / dt;
                        ((bps / (1024.0 * 1024.0)) * 10.0).round() / 10.0
                    };

                    prev_bytes = curr_bytes;
                    prev_time = now;

                    let mut info = decay_task_info.write().await;
                    if info.status == TaskStatus::Downloading {
                        info.speed_mbps = speed_mbps;
                        let remaining_b = grand_total_bytes.saturating_sub(curr_bytes);
                        info.eta_seconds = if speed_mbps > 0.05 {
                            (remaining_b as f64 / (speed_mbps * 1024.0 * 1024.0)) as u64
                        } else {
                            0
                        };
                    }
                }
            });
        }

        let file_seed = file_handle
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));

        for worker_id in 0..concurrency {
            let scheduler = Arc::clone(&scheduler);
            let chunk_notify = Arc::clone(&chunk_notify);
            let result_tx = result_tx.clone();
            let direct_http = Arc::clone(&direct_http);
            let gw_http = Arc::clone(&gw_http);
            let pool = Arc::clone(&pool);
            let current_storage_url = Arc::clone(&current_storage_url);
            let refresh_lock = Arc::clone(&refresh_lock);
            let last_bytes_time = Arc::clone(&last_bytes_time);
            let mega_client = Arc::clone(&mega_client);
            let folder_handle_opt = folder_handle.map(|s| s.to_string());
            let file_name_str = file_name.to_string();
            let file_handle_str = file_handle.to_string();
            let file = Arc::clone(&shared_file);
            let task_info = Arc::clone(&task_info);
            let using_proxies = Arc::clone(&using_proxies);
            let active_workers = Arc::clone(&active_workers);
            let settings = Arc::clone(&settings);
            let last_host_509_at = Arc::clone(&last_host_509_at);
            let last_509_cmd_at = Arc::clone(&last_509_cmd_at);
            let cancel = file_cancel.clone();

            handles.push(tokio::spawn(async move {
                let mut cached_client: Option<(Arc<Client>, Option<Arc<ProxyItem>>, String, Option<Arc<ProxyLeaseGuard>>)> = None;
                let mut proxy_rotations: usize = 0;

                'worker_loop: loop {
                    if cancel.is_cancelled() {
                        break;
                    }

                    let (chunk, attempt) = loop {
                        if cancel.is_cancelled() {
                            break 'worker_loop;
                        }

                        enum AcquireAction {
                            Found(ChunkInfo, usize),
                            Wait(Option<Duration>),
                            Done,
                        }

                        let action = {
                            let mut sched = scheduler.lock();
                            if sched.is_all_completed() {
                                AcquireAction::Done
                            } else if let Some((c, att)) = sched.acquire_next_chunk(worker_id) {
                                AcquireAction::Found(c, att)
                            } else if let Some((c, att)) = sched.acquire_speculative_tail_chunk(worker_id, concurrency) {
                                info!(
                                    "Worker #{} acquired speculative tail racer (wave {}) for chunk #{} of '{}'",
                                    worker_id, att, c.index, file_name_str
                                );
                                AcquireAction::Found(c, att)
                            } else if sched.active_in_flight() == 0 {
                                AcquireAction::Done
                            } else {
                                AcquireAction::Wait(sched.next_tail_wake_delay(
                                    worker_id,
                                    concurrency,
                                    TAIL_SPECULATIVE_DELAY,
                                ))
                            }
                        };

                        match action {
                            AcquireAction::Done => break 'worker_loop,
                            AcquireAction::Found(c, att) => break (c, att),
                            AcquireAction::Wait(Some(delay)) => {
                                tokio::select! {
                                    _ = cancel.cancelled() => break 'worker_loop,
                                    _ = chunk_notify.notified() => continue,
                                    _ = tokio::time::sleep(delay) => continue,
                                }
                            }
                            AcquireAction::Wait(None) => {
                                tokio::select! {
                                    _ = cancel.cancelled() => break 'worker_loop,
                                    _ = chunk_notify.notified() => continue,
                                }
                            }
                        }
                    };

                    active_workers.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut info = task_info.write().await;
                        info.active_workers = active_workers.load(Ordering::Relaxed);
                    }

                    let s = settings.read().await.clone();

                    // Sticky 509 check: while elapsed < sticky_509_seconds, route directly through proxies
                    let is_sticky_509 = {
                        let guard = last_host_509_at.read().await;
                        if let Some(t) = *guard {
                            t.elapsed() < Duration::from_secs(s.sticky_509_seconds)
                        } else {
                            false
                        }
                    };

                    let is_proxy_mode = is_sticky_509
                        || s.routing_mode.eq_ignore_ascii_case("force_proxy")
                        || using_proxies.load(Ordering::Relaxed);

                    // Acquire or reuse proxy client
                    let (active_http, proxy_candidate, proxy_addr, _proxy_lease) = if !is_proxy_mode {
                        cached_client = None;
                        (Arc::clone(&direct_http), None, "direct-host".to_string(), None)
                    } else if !s.reset_proxy_per_chunk && cached_client.is_some() {
                        let (cli, cand, addr, lease) = cached_client.as_ref().unwrap();
                        (Arc::clone(cli), cand.as_ref().map(Arc::clone), addr.clone(), lease.clone())
                    } else {
                        let available = pool.proxy_available_notified();
                        tokio::pin!(available);
                        available.as_mut().enable();
                        pool.set_prioritize_custom(s.prioritize_custom_proxies);
                        let candidates = pool.get_mega_healthy_candidates_ordered(20, &s.proxy_selection_order);
                        let spread_seed = file_seed.wrapping_add(worker_id).wrapping_add(proxy_rotations);
                        if let Some((candidate, lease)) = select_spread_proxy_candidate(&candidates, spread_seed) {
                            proxy_rotations = proxy_rotations.wrapping_add(1);
                            let cand_addr = candidate.addr.to_string();
                            let read_timeout = Duration::from_secs(s.stall_watchdog_seconds.max(15));
                            let client = Client::builder()
                                .connect_timeout(Duration::from_secs(8))
                                .read_timeout(read_timeout)
                                .timeout(CHUNK_TIMEOUT)
                                .proxy(
                                    build_reqwest_proxy(&candidate.to_remote_dns_url())
                                        .unwrap_or_else(|_| Proxy::all("http://127.0.0.1:8080").unwrap()),
                                )
                                .build()
                                .unwrap_or_else(|_| (*gw_http).clone());
                            let arc_cli = Arc::new(client);
                            let arc_cand = Some(candidate);
                            let arc_lease = Some(Arc::new(lease));
                            cached_client = Some((
                                Arc::clone(&arc_cli),
                                arc_cand.clone(),
                                cand_addr.clone(),
                                arc_lease.clone(),
                            ));
                            (arc_cli, arc_cand, cand_addr, arc_lease)
                        } else {
                            cached_client = None;
                            pool.request_scrape_if_low(10);
                            warn!("All proxies cooling down, waiting for fresh proxies before retrying...");
                            scheduler.lock().release_worker_slot(chunk.index, worker_id);
                            chunk_notify.notify_waiters();
                            let active_now = active_workers.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
                            {
                                let mut info = task_info.write().await;
                                info.error = Some("All proxies cooling down, waiting for fresh proxies...".to_string());
                                info.speed_mbps = 0.0;
                                info.eta_seconds = 0;
                                info.active_workers = active_now;
                            }
                            tokio::select! {
                                _ = cancel.cancelled() => break 'worker_loop,
                                _ = &mut available => {}
                                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            }
                            continue 'worker_loop;
                        }
                    };

                    info!(
                        "Assigned chunk #{} ({} bytes, offset {}) of '{}' to proxy {}",
                        chunk.index, chunk.size, chunk.offset, file_name_str, proxy_addr
                    );

                    let current_url = current_storage_url.read().await.clone();
                    let last_bytes_time_ref = Arc::clone(&last_bytes_time);
                    let chunk_start = Instant::now();
                    let chunk_ttfb_ms = Arc::new(AtomicU64::new(0));
                    let chunk_ttfb_ref = Arc::clone(&chunk_ttfb_ms);

                    let download_fut = async {
                        let range_path_url = format!("{}/{}", current_url, chunk.path_range());
                        let first_send = tokio::time::timeout(
                            TTFB_TIMEOUT,
                            active_http.get(&range_path_url).send(),
                        )
                        .await;
                        let mut resp = match first_send {
                            Ok(Ok(r)) if r.status().is_success() => r,
                            Ok(Ok(r)) if r.status() == StatusCode::FORBIDDEN => {
                                return Err(MegaError::ApiError(403));
                            }
                            Ok(Ok(r)) if r.status() == StatusCode::GONE => {
                                return Err(MegaError::ApiError(410));
                            }
                            Ok(Ok(r)) if r.status() == StatusCode::from_u16(509).unwrap_or(StatusCode::TOO_MANY_REQUESTS) => {
                                return Err(MegaError::OverQuota);
                            }
                            Ok(Err(e)) => {
                                return Err(MegaError::Http(e));
                            }
                            Err(_) => {
                                return Err(MegaError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TTFB watchdog: response headers timed out after 10s",
                                )));
                            }
                            _ => {
                                let range_val = format!("bytes={}-{}", chunk.offset, chunk.end_offset() - 1);
                                let r2 = tokio::time::timeout(
                                    TTFB_TIMEOUT,
                                    active_http
                                        .get(&current_url)
                                        .header("Range", range_val)
                                        .send(),
                                )
                                .await
                                .map_err(|_| {
                                    MegaError::Io(std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "TTFB watchdog: fallback response headers timed out after 10s",
                                    ))
                                })?
                                .map_err(MegaError::Http)?;

                                if r2.status() == StatusCode::FORBIDDEN {
                                    return Err(MegaError::ApiError(403));
                                }
                                if r2.status() == StatusCode::GONE {
                                    return Err(MegaError::ApiError(410));
                                }
                                if r2.status() == StatusCode::from_u16(509).unwrap_or(StatusCode::TOO_MANY_REQUESTS) {
                                    return Err(MegaError::OverQuota);
                                }
                                if !r2.status().is_success() {
                                    return Err(MegaError::Http(r2.error_for_status().unwrap_err()));
                                }
                                r2
                            }
                        };

                        chunk_ttfb_ref.store(
                            chunk_start.elapsed().as_millis().max(1) as u64,
                            Ordering::Relaxed,
                        );

                        // Strict Per-Read Stall Timeout + Rolling Throughput Watchdog on Chunk Streams
                        const PER_READ_NO_PROGRESS_TIMEOUT: Duration = Duration::from_secs(6);
                        let mut plaintext = Vec::with_capacity(chunk.size as usize);
                        loop {
                            let chunk_read = tokio::time::timeout(PER_READ_NO_PROGRESS_TIMEOUT, resp.chunk()).await;
                            match chunk_read {
                                Ok(Ok(Some(bytes))) => {
                                    if bytes.is_empty() {
                                        drop(resp);
                                        return Err(MegaError::Io(std::io::Error::new(
                                            std::io::ErrorKind::TimedOut,
                                            "Stall watchdog: read delivered 0 bytes",
                                        )));
                                    }
                                    *last_bytes_time_ref.lock() = Instant::now();
                                    plaintext.extend_from_slice(&bytes);

                                    let stream_elapsed = chunk_start.elapsed();
                                    if stream_elapsed > SLOW_STREAM_GRACE {
                                        let avg_bps = plaintext.len() as f64 / stream_elapsed.as_secs_f64();
                                        if avg_bps < SLOW_STREAM_MIN_BPS {
                                            drop(resp);
                                            return Err(MegaError::Io(std::io::Error::new(
                                                std::io::ErrorKind::TimedOut,
                                                format!(
                                                    "Slow stream aborted: {:.1} KB/s after {:.1}s (< 50 KB/s)",
                                                    avg_bps / 1024.0,
                                                    stream_elapsed.as_secs_f64()
                                                ),
                                            )));
                                        }
                                    }
                                }
                                Ok(Ok(None)) => break,
                                Ok(Err(e)) => {
                                    drop(resp);
                                    return Err(MegaError::Http(e));
                                }
                                Err(_) => {
                                    drop(resp);
                                    return Err(MegaError::Io(std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "Stall watchdog: per-read no-progress timeout exceeded (no bytes for 6s)",
                                    )));
                                }
                            }
                        }

                        if plaintext.len() as u64 != chunk.size {
                            return Err(MegaError::Io(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                format!(
                                    "Truncated chunk: expected {} bytes, got {}",
                                    chunk.size,
                                    plaintext.len()
                                ),
                            )));
                        }

                        decrypt_ctr(&aes_key, &nonce, chunk.offset, &mut plaintext);

                        {
                            let mut f = file.lock().await;
                            f.seek(SeekFrom::Start(chunk.offset)).await?;
                            f.write_all(&plaintext).await?;
                            let _ = f.flush().await;
                        }

                        Ok::<(), MegaError>(())
                    };

                    let res = tokio::select! {
                        _ = cancel.cancelled() => {
                            active_workers.fetch_sub(1, Ordering::Relaxed);
                            break;
                        }
                        r = tokio::time::timeout(CHUNK_TIMEOUT, download_fut) => r,
                    };

                    active_workers.fetch_sub(1, Ordering::Relaxed);

                    match res {
                        Ok(Ok(())) => {
                            let chunk_elapsed = chunk_start.elapsed();
                            if let Some(ref cand) = proxy_candidate {
                                let ttfb = Duration::from_millis(chunk_ttfb_ms.load(Ordering::Relaxed).max(1));
                                let slow_cooldown = Duration::from_secs(s.proxy_ban_seconds.max(60));
                                let benched = pool.record_chunk_success(
                                    cand.addr,
                                    cand.proto,
                                    ttfb,
                                    chunk.size,
                                    chunk_elapsed,
                                    slow_cooldown,
                                );
                                if benched {
                                    cached_client = None;
                                    let kbps = if chunk_elapsed.as_secs_f64() > 0.0 {
                                        (chunk.size as f64 / 1024.0) / chunk_elapsed.as_secs_f64()
                                    } else {
                                        0.0
                                    };
                                    warn!(
                                        "Proxy {} {} crawled at {:.1} KB/s on chunk #{} (<50 KB/s threshold); cooled down & rotated",
                                        cand.proto, cand.addr, kbps, chunk.index
                                    );
                                }
                            }
                            let is_newly_completed = {
                                scheduler.lock().mark_completed(chunk.index)
                            };
                            chunk_notify.notify_waiters();
                            if s.reset_proxy_per_chunk {
                                cached_client = None;
                            }
                            if is_newly_completed {
                                let _ = result_tx.send(ChunkResult::Success {
                                    index: chunk.index,
                                    size: chunk.size,
                                    proxy: proxy_addr,
                                }).await;
                            } else {
                                info!(
                                    "Chunk #{} of '{}' was already completed by a racing worker; ignoring duplicate completion",
                                    chunk.index, file_name_str
                                );
                            }
                        }
                        Ok(Err(MegaError::ApiError(code))) if code == 403 || code == 410 => {
                            cached_client = None;
                            if scheduler.lock().is_completed(chunk.index) {
                                info!("Chunk #{} had API error {} after being completed by another worker; ignoring", chunk.index, code);
                                chunk_notify.notify_waiters();
                                continue;
                            }
                            warn!("HTTP {} on file '{}'; refreshing temporary download URL...", code, file_name_str);
                            let _ = refresh_storage_url_debounced(
                                &current_storage_url,
                                &refresh_lock,
                                &mega_client,
                                folder_handle_opt.as_deref(),
                                &file_handle_str,
                                &current_url,
                            ).await;

                            let retry_result = { scheduler.lock().mark_worker_retry(chunk.index, Some(worker_id), MAX_CHUNK_RETRIES) };
                            match retry_result {
                                Ok(_) => {
                                    chunk_notify.notify_waiters();
                                }
                                Err(()) => {
                                    let _ = result_tx.send(ChunkResult::Failed {
                                        index: chunk.index,
                                        error: format!("Chunk {} failed: HTTP {} after retries", chunk.index, code),
                                    }).await;
                                }
                            }
                        }
                        Ok(Err(MegaError::OverQuota)) => {
                            cached_client = None;
                            if scheduler.lock().is_completed(chunk.index) {
                                info!("Chunk #{} hit 509 after being completed by another worker; ignoring", chunk.index);
                                chunk_notify.notify_waiters();
                                continue;
                            }
                            if let Some(candidate) = proxy_candidate {
                                info!("Proxy {} hit MEGA 509 quota; marking on cooldown", candidate.addr);
                                candidate.mark_mega_509_cooldown(Duration::from_secs(s.sticky_509_seconds.max(3600)));
                                pool.request_scrape_if_low(10);
                            } else {
                                warn!("Direct host connection hit MEGA 509 quota; switching workers to rotating proxy pool!");
                                *last_host_509_at.write().await = Some(Instant::now());
                                using_proxies.store(true, Ordering::SeqCst);
                                {
                                    let mut info = task_info.write().await;
                                    if !info.routing_mode.eq_ignore_ascii_case("force_proxy") {
                                        info.routing_mode = "509_failover".to_string();
                                    }
                                }

                                if let Some(cmd) = &s.cmd_on_509_limit {
                                    let mut last_cmd = last_509_cmd_at.write().await;
                                    let should_fire = match *last_cmd {
                                        Some(last_t) => last_t.elapsed() >= Duration::from_secs(s.sticky_509_seconds),
                                        None => true,
                                    };
                                    if should_fire {
                                        *last_cmd = Some(Instant::now());
                                        spawn_shell_command(cmd);
                                    }
                                }
                            }

                            // Refresh URL on 509 quota hit
                            let _ = refresh_storage_url_debounced(
                                &current_storage_url,
                                &refresh_lock,
                                &mega_client,
                                folder_handle_opt.as_deref(),
                                &file_handle_str,
                                &current_url,
                            ).await;

                            tokio::time::sleep(Duration::from_millis(500 * (attempt + 1) as u64)).await;

                            let retry_result = { scheduler.lock().mark_worker_retry(chunk.index, Some(worker_id), MAX_CHUNK_RETRIES) };
                            match retry_result {
                                Ok(_) => {
                                    chunk_notify.notify_waiters();
                                }
                                Err(()) => {
                                    error!("Chunk {} failed after {} quota retries", chunk.index, MAX_CHUNK_RETRIES);
                                    let _ = result_tx.send(ChunkResult::Failed {
                                        index: chunk.index,
                                        error: format!("Chunk {} failed: Quota limit after retries", chunk.index),
                                    }).await;
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            cached_client = None;
                            let err_msg = e.to_string();
                            let is_proxy_transport_err = proxy_candidate.is_some()
                                && (matches!(&e, MegaError::Http(_))
                                    || matches!(
                                        &e,
                                        MegaError::Io(io_err)
                                            if matches!(
                                                io_err.kind(),
                                                std::io::ErrorKind::TimedOut
                                                    | std::io::ErrorKind::UnexpectedEof
                                                    | std::io::ErrorKind::ConnectionReset
                                                    | std::io::ErrorKind::ConnectionAborted
                                                    | std::io::ErrorKind::BrokenPipe
                                            )
                                    )
                                    || err_msg.contains("Slow stream aborted:")
                                    || err_msg.contains("Stall watchdog:")
                                    || err_msg.contains("TTFB watchdog:")
                                    || err_msg.contains("10054")
                                    || err_msg.contains("SOCKS error")
                                    || err_msg.contains("IPV6 is not supported"));

                            if let Some(candidate) = proxy_candidate {
                                let is_proxy_connect_err = matches!(&e, MegaError::Http(he) if he.is_connect())
                                    || err_msg.contains("SOCKS error")
                                    || err_msg.contains("IPV6 is not supported")
                                    || err_msg.contains("10054");
                                if err_msg.contains("Slow stream aborted:") {
                                    pool.bench_slow_proxy(
                                        candidate.addr,
                                        candidate.proto,
                                        Duration::from_secs(s.proxy_ban_seconds.max(60)),
                                    );
                                } else {
                                    pool.record_failure_at_all_levels(
                                        candidate.addr,
                                        Duration::from_secs(s.proxy_ban_seconds.max(60)),
                                    );
                                    if is_proxy_connect_err && !candidate.is_custom {
                                        pool.remove_item(candidate.addr, candidate.proto);
                                    }
                                }
                            }
                            if scheduler.lock().is_completed(chunk.index) {
                                info!("Chunk #{} had error ({}) after being completed by another worker; ignoring", chunk.index, e);
                                chunk_notify.notify_waiters();
                                continue;
                            }
                            warn!(
                                "Chunk stall/error on file '{}', chunk #{}, offset {}: dropping proxy stream {} ({})",
                                file_name_str, chunk.index, chunk.offset, proxy_addr, e
                            );
                            tokio::time::sleep(Duration::from_millis(250 * ((attempt + 1).min(6)) as u64)).await;

                            let (retry_result, limit_used) = if is_proxy_transport_err {
                                (
                                    scheduler.lock().mark_worker_proxy_retry(
                                        chunk.index,
                                        Some(worker_id),
                                        MAX_PROXY_CHUNK_RETRIES,
                                    ),
                                    MAX_PROXY_CHUNK_RETRIES,
                                )
                            } else {
                                (
                                    scheduler.lock().mark_worker_retry(
                                        chunk.index,
                                        Some(worker_id),
                                        MAX_CHUNK_RETRIES,
                                    ),
                                    MAX_CHUNK_RETRIES,
                                )
                            };
                            match retry_result {
                                Ok(_) => {
                                    chunk_notify.notify_waiters();
                                }
                                Err(()) => {
                                    let _ = result_tx.send(ChunkResult::Failed {
                                        index: chunk.index,
                                        error: format!("Chunk {} failed after {} retries: {}", chunk.index, limit_used, e),
                                    }).await;
                                }
                            }
                        }
                        Err(_) => {
                            cached_client = None;
                            let had_proxy = proxy_candidate.is_some();
                            if let Some(candidate) = proxy_candidate {
                                pool.record_failure_at_all_levels(candidate.addr, Duration::from_secs(s.proxy_ban_seconds.max(60)));
                            }
                            if scheduler.lock().is_completed(chunk.index) {
                                info!("Chunk #{} timed out after being completed by another worker; ignoring", chunk.index);
                                chunk_notify.notify_waiters();
                                continue;
                            }
                            warn!(
                                "Chunk stall timeout on file '{}', chunk #{}, offset {}: dropping stalled proxy stream {}",
                                file_name_str, chunk.index, chunk.offset, proxy_addr
                            );

                            let retry_result = if had_proxy {
                                scheduler.lock().mark_worker_proxy_retry(chunk.index, Some(worker_id), MAX_PROXY_CHUNK_RETRIES)
                            } else {
                                scheduler.lock().mark_worker_retry(chunk.index, Some(worker_id), MAX_CHUNK_RETRIES)
                            };
                            match retry_result {
                                Ok(_) => {
                                    chunk_notify.notify_waiters();
                                }
                                Err(()) => {
                                    let _ = result_tx.send(ChunkResult::Failed {
                                        index: chunk.index,
                                        error: format!("Chunk {} permanently timed out", chunk.index),
                                    }).await;
                                }
                            }
                        }
                    }
                }
            }));
        }

        drop(result_tx);

        let mut download_error: Option<String> = None;

        while completed_chunks_count < total_chunks {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    file_cancel.cancel();
                    chunk_notify.notify_waiters();
                    break;
                }
                res = result_rx.recv() => {
                    match res {
                        Some(ChunkResult::Success { index, size, proxy }) => {
                            completed_chunks_count += 1;

                            // Flush updated completed chunk bitmap to .looker-resume sidecar!
                            let completed_indices = scheduler.lock().completed_indices();
                            save_resume_state(out_path, file_handle, file_size, &completed_indices);

                            // Record chunk in memory completed bitmap
                            {
                                let mut map = completed_chunks_map.write().await;
                                map.entry(file_handle.to_string())
                                    .or_default()
                                    .insert(index);
                            }

                            // Apply live speed throttling
                            rate_limiter.throttle(size as usize).await;

                            let current_cum = cumulative_bytes.fetch_add(size, Ordering::Relaxed) + size;
                            let progress = if grand_total_bytes > 0 {
                                ((current_cum as f64 / grand_total_bytes as f64) * 1000.0).round() / 10.0
                            } else {
                                0.0
                            };

                            info!(
                                "Completed chunk #{} of file '{}' ({}/{} bytes, proxy: {})",
                                index, file_name, current_cum, grand_total_bytes, proxy
                            );

                            {
                                let mut info = task_info.write().await;
                                info.downloaded_bytes = current_cum;
                                info.progress_percent = progress.min(100.0);
                                info.active_workers = active_workers.load(Ordering::Relaxed);
                                if info.error.as_deref().map(|e| e.starts_with("All proxies cooling")).unwrap_or(false) {
                                    info.error = None;
                                }
                            }

                            if completed_chunks_count == total_chunks {
                                file_cancel.cancel();
                                chunk_notify.notify_waiters();
                                break;
                            }
                        }
                        Some(ChunkResult::Failed { index, error }) => {
                            error!("Chunk #{} of file '{}' failed: {}", index, file_name, error);
                            download_error = Some(error);
                            file_cancel.cancel();
                            chunk_notify.notify_waiters();
                            break;
                        }
                        None => {
                            if completed_chunks_count < total_chunks {
                                download_error = Some(format!(
                                    "Workers finished prematurely for '{}' ({}/{} chunks completed)",
                                    file_name, completed_chunks_count, total_chunks
                                ));
                            }
                            break;
                        }
                    }
                }
            }
        }

        // Cancel workers and await handles
        file_cancel.cancel();
        chunk_notify.notify_waiters();
        for h in handles {
            let _ = h.await;
        }

        if let Some(err) = download_error {
            {
                let mut f = shared_file.lock().await;
                let _ = f.flush().await;
            }
            drop(shared_file);
            let completed_indices = scheduler.lock().completed_indices();
            save_resume_state(out_path, file_handle, file_size, &completed_indices);
            return Err(err);
        }
    }

    if cancel_token.is_cancelled() {
        {
            let mut f = shared_file.lock().await;
            let _ = f.flush().await;
        }
        drop(shared_file);
        let completed_indices = scheduler.lock().completed_indices();
        save_resume_state(out_path, file_handle, file_size, &completed_indices);
        return Err("Download cancelled or paused by user".to_string());
    }

    // Explicitly flush and drop shared file handle before verification and moving
    {
        let mut f = shared_file.lock().await;
        let _ = f.flush().await;
    }
    drop(shared_file);

    // Release folder concurrency permit before CPU/disk CBC-MAC verification so next file begins network transfers immediately
    drop(file_permit.take());

    // CBC-MAC Integrity Verification (offloaded to blocking pool with single reusable <=1 MiB buffer)
    if verify_cbc_mac {
        let verify_path = active_path.clone();
        let verify_handle = file_handle.to_string();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            use std::io::{Read, Seek};
            let mut file = std::fs::File::open(&verify_path)
                .map_err(|e| format!("Failed to open {} for CBC-MAC check: {}", verify_path.display(), e))?;
            let mut accumulator = FileMacAccumulator::new(&aes_key);
            let mut buf = vec![0u8; 1024 * 1024];
            for chunk in ChunkIterator::new(file_size) {
                let chunk_len = chunk.size as usize;
                if buf.len() < chunk_len {
                    buf.resize(chunk_len, 0);
                }
                file.seek(SeekFrom::Start(chunk.offset))
                    .map_err(|e| format!("Seek failed during CBC-MAC check: {}", e))?;
                file.read_exact(&mut buf[..chunk_len])
                    .map_err(|e| format!("Read failed during CBC-MAC check: {}", e))?;
                let chunk_mac = compute_chunk_mac(&aes_key, &nonce, &buf[..chunk_len]);
                accumulator.accumulate(&chunk_mac);
            }
            accumulator
                .verify(expected_mac)
                .map_err(|e| format!("CBC-MAC integrity verification mismatch for {}: {}", verify_handle, e))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("CBC-MAC verification task panicked: {}", e))??;
        info!("CBC-MAC verified successfully for {}", file_handle);
    }

    // Move from staging temp directory to final destination if needed
    if is_temp {
        if let Some(parent) = out_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if tokio::fs::rename(&active_path, out_path).await.is_err() {
            tokio::fs::copy(&active_path, out_path)
                .await
                .map_err(|e| format!("Failed to move temp chunk file to destination: {}", e))?;
            let _ = tokio::fs::remove_file(&active_path).await;
        }
    }

    // Remove .looker-resume sidecar file upon successful completion!
    remove_resume_state(out_path);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_chunk_scheduler_never_duplicates() {
        let chunks: Vec<ChunkInfo> = (0..20)
            .map(|i| ChunkInfo {
                index: i,
                offset: (i * 1024) as u64,
                size: 1024,
            })
            .collect();

        let mut completed_set = HashSet::new();
        completed_set.insert(0);
        completed_set.insert(1);

        let mut scheduler = ChunkScheduler::new(chunks.clone(), 20 * 1024, &completed_set);
        assert_eq!(scheduler.completed_count(), 2);
        assert_eq!(scheduler.total_chunks(), 20);
        assert_eq!(scheduler.total_size(), 20 * 1024);
        assert!(!scheduler.is_all_completed());

        // Simulate 4 concurrent workers acquiring chunks
        let mut acquired = Vec::new();
        for worker_id in 0..4 {
            if let Some((c, attempt)) = scheduler.acquire_next_chunk(worker_id) {
                acquired.push(c.index);
                assert_eq!(attempt, 0);
            }
        }

        // Chunks 0 and 1 were pre-completed, so workers must get indices 2, 3, 4, 5
        assert_eq!(acquired, vec![2, 3, 4, 5]);
        assert_eq!(scheduler.active_in_flight(), 4);

        // All acquired indices must be distinct
        let set: HashSet<usize> = acquired.iter().copied().collect();
        assert_eq!(set.len(), acquired.len(), "Atomic scheduler must never assign duplicate chunks");

        // Worker 0 completes chunk 2
        scheduler.mark_completed(2);
        assert_eq!(scheduler.completed_count(), 3);
        assert_eq!(scheduler.active_in_flight(), 3);

        // Worker 1 fails chunk 3 and marks retry
        let retry_attempt = scheduler.mark_retry(3, 8).unwrap();
        assert_eq!(retry_attempt, 1);

        // Next worker acquires retried chunk 3
        let (re_chunk, _) = scheduler.acquire_next_chunk(99).unwrap();
        assert_eq!(re_chunk.index, 3);
    }

    #[test]
    fn test_collision_safe_unique_path_generation() {
        let temp_dir = std::env::temp_dir().join(format!("looker_test_collision_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        // 1. Folder collision test
        let album_dir = temp_dir.join("Album");
        std::fs::create_dir_all(&album_dir).unwrap();

        let unique_folder1 = resolve_unique_path(&temp_dir, "Album", true, None, None);
        assert_eq!(unique_folder1, temp_dir.join("Album (1)"));

        std::fs::create_dir_all(&unique_folder1).unwrap();
        let unique_folder2 = resolve_unique_path(&temp_dir, "Album", true, None, None);
        assert_eq!(unique_folder2, temp_dir.join("Album (2)"));

        // 2. File collision test without resume
        let file_path = temp_dir.join("report.pdf");
        std::fs::write(&file_path, b"content").unwrap();

        let unique_file1 = resolve_unique_path(&temp_dir, "report.pdf", false, None, None);
        assert_eq!(unique_file1, temp_dir.join("report (1).pdf"));

        // 3. File resume preservation test
        let partial_path = temp_dir.join("download.zip");
        std::fs::write(&partial_path, b"partial").unwrap();
        save_resume_state(&partial_path, "handle_xyz", 1000, &[0, 1]);

        // When file_handle and size match existing .looker-resume sidecar, it must resume same path!
        let resumed_path = resolve_unique_path(&temp_dir, "download.zip", false, Some("handle_xyz"), Some(1000));
        assert_eq!(resumed_path, partial_path, "Must preserve existing partial file path when resume state matches");

        // Clean up
        remove_resume_state(&partial_path);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_speculative_tail_retries_when_few_chunks_remain() {
        let chunks: Vec<ChunkInfo> = (0..5)
            .map(|i| ChunkInfo {
                index: i,
                offset: (i * 1024) as u64,
                size: 1024,
            })
            .collect();

        // Chunks 0, 1, 2 already completed
        let mut completed_set = HashSet::new();
        completed_set.insert(0);
        completed_set.insert(1);
        completed_set.insert(2);

        let mut scheduler = ChunkScheduler::new(chunks, 5 * 1024, &completed_set);
        assert_eq!(scheduler.completed_count(), 3);

        // Worker 0 acquires chunk 3, Worker 1 acquires chunk 4
        let (c3, _) = scheduler.acquire_next_chunk(0).unwrap();
        assert_eq!(c3.index, 3);
        let (c4, _) = scheduler.acquire_next_chunk(1).unwrap();
        assert_eq!(c4.index, 4);

        // No more pending chunks
        assert!(scheduler.acquire_next_chunk(2).is_none());

        // Max workers = 4. Remaining uncompleted chunks = 2 <= 2 -> tail phase!
        // Respects 2s speculative grace delay initially
        assert!(scheduler.acquire_speculative_tail_chunk(2, 4).is_none());

        // After 2s grace elapses, up to 3 concurrent racers can acquire chunk 3 without burning retry_attempts
        scheduler.backdate_in_flight_for_test(3, Duration::from_secs(3));
        scheduler.backdate_in_flight_for_test(4, Duration::from_secs(3));

        let (spec_chunk, wave1) = scheduler.acquire_speculative_tail_chunk(2, 4).unwrap();
        assert_eq!(spec_chunk.index, 3);
        assert_eq!(wave1, 1);
        assert_eq!(scheduler.retry_attempts(3), 0);

        let (spec_chunk2, wave2) = scheduler.acquire_speculative_tail_chunk(3, 4).unwrap();
        assert_eq!(spec_chunk2.index, 3);
        assert_eq!(wave2, 2);
        assert_eq!(scheduler.retry_attempts(3), 0);

        // 4th racer moves on to chunk 4 (capped at 3 concurrent racers on chunk 3)
        let (spec_chunk4, _) = scheduler.acquire_speculative_tail_chunk(4, 4).unwrap();
        assert_eq!(spec_chunk4.index, 4);

        // Worker 2 finishes chunk 3 first
        assert!(scheduler.mark_completed(3));
        assert_eq!(scheduler.completed_count(), 4);

        // Worker 0 later finishes chunk 3 -> duplicate ignored
        assert!(!scheduler.mark_completed(3));
        assert_eq!(scheduler.completed_count(), 4);
    }

    #[test]
    fn test_empty_pool_release_does_not_burn_max_retries() {
        let chunks: Vec<ChunkInfo> = (0..2)
            .map(|i| ChunkInfo {
                index: i,
                offset: (i * 1024) as u64,
                size: 1024,
            })
            .collect();
        let mut scheduler = ChunkScheduler::new(chunks, 2048, &HashSet::new());

        // Simulate waiting on an empty proxy pool far more than MAX_CHUNK_RETRIES (8) times
        for _ in 0..20 {
            let (c, attempt) = scheduler.acquire_next_chunk(0).expect("chunk 0 must remain acquirable");
            assert_eq!(c.index, 0);
            assert_eq!(attempt, 0);
            scheduler.release_worker_slot(0, 0);
        }

        assert_eq!(scheduler.retry_attempts(0), 0);
        let (c, attempt) = scheduler.acquire_next_chunk(1).unwrap();
        assert_eq!(c.index, 0);
        assert_eq!(attempt, 0);
    }

    #[tokio::test]
    async fn test_empty_pool_wait_wakes_on_proxy_add_without_burning_retries() {
        use looker_mega::MegaKey;
        use looker_protocol::ProxyProto;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let file_size: u64 = 65_536;
        let plain = vec![0x5Au8; file_size as usize];
        let key = MegaKey::from_base64_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let mut enc = plain.clone();
        decrypt_ctr(&key.aes_key, &key.nonce, 0, &mut enc);

        let mut acc = FileMacAccumulator::new(&key.aes_key);
        let mac = compute_chunk_mac(&key.aes_key, &key.nonce, &plain);
        acc.accumulate(&mac);
        let expected_mac = acc.finish();

        // 1. Mock storage server
        let storage_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let storage_addr = storage_listener.local_addr().unwrap();
        let cancel_srv = CancellationToken::new();
        let cancel_storage = cancel_srv.clone();
        let enc_arc = Arc::new(enc);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_storage.cancelled() => break,
                    res = storage_listener.accept() => {
                        let Ok((mut sock, _)) = res else { break; };
                        let data = Arc::clone(&enc_arc);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let _ = sock.read(&mut buf).await;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                            let _ = sock.flush().await;
                        });
                    }
                }
            }
        });

        // 2. Minimal local SOCKS5 proxy
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let cancel_proxy = cancel_srv.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_proxy.cancelled() => break,
                    res = proxy_listener.accept() => {
                        let Ok((mut client, _)) = res else { break; };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            if client.read(&mut buf).await.unwrap_or(0) < 2 {
                                return;
                            }
                            let _ = client.write_all(&[0x05, 0x00]).await;
                            let n = match client.read(&mut buf).await {
                                Ok(n) if n >= 10 => n,
                                _ => return,
                            };
                            if buf[1] != 0x01 || buf[3] != 0x01 {
                                return;
                            }
                            let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                            let port = u16::from_be_bytes([buf[8], buf[9]]);
                            let _ = n;
                            if let Ok(mut upstream) = tokio::net::TcpStream::connect((ip, port)).await {
                                let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            }
                        });
                    }
                }
            }
        });

        let temp_dir = std::env::temp_dir().join(format!("looker_empty_pool_wake_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let out_path = temp_dir.join("test_file.bin");

        let pool = Arc::new(ProxyPool::new());
        let mut settings = AppSettings::default();
        settings.routing_mode = "force_proxy".to_string();
        settings.verify_cbc_mac = true;
        let settings_arc = Arc::new(RwLock::new(settings));

        let task_info = Arc::new(RwLock::new(TaskInfo {
            id: "task-empty-pool".to_string(),
            title: "Empty Pool Test".to_string(),
            category: "General".to_string(),
            status: TaskStatus::Downloading,
            total_bytes: file_size,
            downloaded_bytes: 0,
            progress_percent: 0.0,
            speed_mbps: 0.0,
            eta_seconds: 0,
            output_path: out_path.to_string_lossy().to_string(),
            error: None,
            routing_mode: "force_proxy".to_string(),
            active_workers: 0,
        }));

        // Add a healthy proxy after 200ms while workers are parked on empty pool
        let pool_adder = Arc::clone(&pool);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            pool_adder.add_or_update(looker_pool::CheckedProxy {
                addr: proxy_addr,
                proto: ProxyProto::Socks5,
                latency: Duration::from_millis(5),
                exit_ip: None,
                anonymity: looker_pool::AnonymityLevel::Elite,
                geo: None,
                throughput_bps: 10_000_000,
                is_custom: false,
            });
        });

        let url = format!("http://{}/file", storage_addr);
        let dl_res = tokio::time::timeout(
            Duration::from_secs(3),
            download_single_file(
                "hEmpty01",
                "test_file.bin",
                None,
                &url,
                file_size,
                key.aes_key,
                key.nonce,
                expected_mac,
                &out_path,
                Arc::new(MegaClient::new(None)),
                Arc::new(Client::new()),
                Arc::new(Client::new()),
                pool,
                Arc::new(RateLimiter::new(0.0)),
                Arc::new(AtomicU64::new(0)),
                file_size,
                Instant::now(),
                4,
                task_info,
                Arc::new(RwLock::new(HashMap::new())),
                Arc::new(AtomicBool::new(true)),
                settings_arc,
                Arc::new(RwLock::new(None)),
                Arc::new(RwLock::new(None)),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("download_single_file must wake promptly when proxy is added (well under 5s)");

        assert!(dl_res.is_ok(), "download failed: {:?}", dl_res);
        assert_eq!(std::fs::read(&out_path).unwrap(), plain);

        cancel_srv.cancel();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_empty_pool_wait_exits_immediately_on_cancel() {
        let temp_dir = std::env::temp_dir().join(format!("looker_empty_pool_cancel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let out_path = temp_dir.join("cancelled.bin");

        let mut settings = AppSettings::default();
        settings.routing_mode = "force_proxy".to_string();
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_trigger.cancel();
        });

        let task_info = Arc::new(RwLock::new(TaskInfo {
            id: "task-empty-cancel".to_string(),
            title: "Cancel Empty Pool".to_string(),
            category: "General".to_string(),
            status: TaskStatus::Downloading,
            total_bytes: 65_536,
            downloaded_bytes: 0,
            progress_percent: 0.0,
            speed_mbps: 0.0,
            eta_seconds: 0,
            output_path: out_path.to_string_lossy().to_string(),
            error: None,
            routing_mode: "force_proxy".to_string(),
            active_workers: 0,
        }));

        let res = tokio::time::timeout(
            Duration::from_secs(1),
            download_single_file(
                "hCancel01",
                "cancelled.bin",
                None,
                "http://127.0.0.1:9/file",
                65_536,
                [0u8; 16],
                [0u8; 8],
                [0, 0],
                &out_path,
                Arc::new(MegaClient::new(None)),
                Arc::new(Client::new()),
                Arc::new(Client::new()),
                Arc::new(ProxyPool::new()),
                Arc::new(RateLimiter::new(0.0)),
                Arc::new(AtomicU64::new(0)),
                65_536,
                Instant::now(),
                2,
                task_info,
                Arc::new(RwLock::new(HashMap::new())),
                Arc::new(AtomicBool::new(true)),
                Arc::new(RwLock::new(settings)),
                Arc::new(RwLock::new(None)),
                Arc::new(RwLock::new(None)),
                cancel,
            ),
        )
        .await
        .expect("empty-pool wait must exit promptly when CancellationToken fires");

        assert!(res.is_err());
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_freeze_before_start_pause_resume_and_queue_controls() {
        let temp_dir = std::env::temp_dir().join(format!("looker_queue_ctrl_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut settings = AppSettings::default();
        settings.freeze_before_start = true;
        settings.speed_limit_mbps = 12.5;
        settings.default_download_dir = temp_dir.to_string_lossy().to_string();

        let pool = Arc::new(ProxyPool::new());
        let mgr = DownloadManager::new_ephemeral("127.0.0.1:0".to_string(), pool, settings);

        // Speed limit should stay directly in MB/s without KB/s conversion loss
        let cfg = mgr.get_config().await;
        assert_eq!(cfg.speed_limit_mbps, 12.5);

        let req1 = DownloadRequest {
            url: "https://mega.nz/file/abc12345#0123456789abcdef0123456789abcdef".to_string(),
            selected_handles: vec![],
            output_dir: temp_dir.to_string_lossy().to_string(),
            category: "General".to_string(),
            title: Some("Frozen File 1".to_string()),
        };
        let req2 = DownloadRequest {
            url: "https://mega.nz/file/def67890#0123456789abcdef0123456789abcdef".to_string(),
            selected_handles: vec![],
            output_dir: temp_dir.to_string_lossy().to_string(),
            category: "General".to_string(),
            title: Some("Frozen File 2".to_string()),
        };

        let id1 = mgr.start_download(req1).await.unwrap();
        let id2 = mgr.start_download(req2).await.unwrap();

        let tasks = mgr.list_tasks().await;
        assert_eq!(tasks.len(), 2);
        assert!(tasks.iter().all(|t| t.status == TaskStatus::Paused));

        // Resume task 1, then verify pause_task cancels its replaced cancel_token
        assert!(mgr.resume_task(&id1).await.unwrap());
        {
            let map = mgr.tasks.read().await;
            let t1 = map.get(&id1).unwrap();
            assert_eq!(t1.generation.load(Ordering::SeqCst), 1);
            assert!(!t1.cancel_token.lock().is_cancelled());
        }

        assert!(mgr.pause_task(&id1).await);
        {
            let map = mgr.tasks.read().await;
            let t1 = map.get(&id1).unwrap();
            assert_eq!(t1.info.read().await.status, TaskStatus::Paused);
            assert!(t1.cancel_token.lock().is_cancelled());
        }

        // Resume again (gen 2) and pause again -> verifies cancel_token replacement works repeatedly!
        assert!(mgr.resume_task(&id1).await.unwrap());
        {
            let map = mgr.tasks.read().await;
            let t1 = map.get(&id1).unwrap();
            assert_eq!(t1.generation.load(Ordering::SeqCst), 2);
            assert!(!t1.cancel_token.lock().is_cancelled());
        }
        assert_eq!(mgr.pause_all_tasks().await, 1);
        {
            let map = mgr.tasks.read().await;
            let t1 = map.get(&id1).unwrap();
            assert_eq!(t1.info.read().await.status, TaskStatus::Paused);
            assert!(t1.cancel_token.lock().is_cancelled());
        }

        // Mark task 2 completed and test clear_completed_tasks
        {
            let map = mgr.tasks.read().await;
            map.get(&id2).unwrap().info.write().await.status = TaskStatus::Completed;
        }
        assert_eq!(mgr.clear_completed_tasks().await, 1);
        let remaining = mgr.list_tasks().await;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, id1);

        // Delete remaining task
        assert!(mgr.delete_task(&id1).await);
        assert!(mgr.list_tasks().await.is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_crash_safe_queue_persistence_and_part_validation() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("looker_queue_persist_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let queue_path = temp_dir.join("queue.json");
        let valid_file_path = temp_dir.join("valid_file.bin");
        let missing_file_path = temp_dir.join("missing_file.bin");

        let total_size: u64 = 512 * 1024;
        // Write a real 512 KB partial file on disk for task-1, and save an atomic resume sidecar
        std::fs::write(&valid_file_path, vec![0xABu8; total_size as usize]).unwrap();
        save_resume_state(&valid_file_path, "hValid01", total_size, &[0, 1]);
        assert!(!tmp_sidecar_path(&resume_file_path(&valid_file_path)).exists());

        // Write a queue.json simulating two mid-download tasks interrupted by a crash
        let queue = PersistedQueue {
            tasks: vec![
                PersistedTask {
                    id: "task-1".to_string(),
                    title: "Valid Partial File".to_string(),
                    category: "General".to_string(),
                    url: "https://mega.nz/file/abc12345#0123456789abcdef0123456789abcdef".to_string(),
                    output_dir: temp_dir.to_string_lossy().to_string(),
                    selected_handles: vec![],
                    status: TaskStatus::Downloading,
                    total_bytes: total_size,
                    downloaded_bytes: 131_072,
                    progress_percent: 25.0,
                    output_path: valid_file_path.to_string_lossy().to_string(),
                    error: None,
                    completed_chunk_indices: HashMap::from([("hValid01".to_string(), vec![0])]),
                    routing_mode: "passive".to_string(),
                    created_at: 100,
                },
                PersistedTask {
                    id: "task-2".to_string(),
                    title: "Deleted Partial File".to_string(),
                    category: "General".to_string(),
                    url: "https://mega.nz/file/def67890#0123456789abcdef0123456789abcdef".to_string(),
                    output_dir: temp_dir.to_string_lossy().to_string(),
                    selected_handles: vec![],
                    status: TaskStatus::Downloading,
                    total_bytes: total_size,
                    downloaded_bytes: 262_144,
                    progress_percent: 50.0,
                    output_path: missing_file_path.to_string_lossy().to_string(),
                    error: None,
                    completed_chunk_indices: HashMap::from([("hMissing".to_string(), vec![0, 1])]),
                    routing_mode: "passive".to_string(),
                    created_at: 200,
                },
            ],
        };
        atomic_write_bytes_async(&queue_path, serde_json::to_string_pretty(&queue).unwrap().as_bytes())
            .await
            .unwrap();
        assert!(!tmp_sidecar_path(&queue_path).exists());

        let mut settings = AppSettings::default();
        settings.default_download_dir = temp_dir.to_string_lossy().to_string();
        settings.auto_resume_on_startup = false;

        let pool = Arc::new(ProxyPool::new());
        let mgr = DownloadManager::new_with_queue_path(
            "127.0.0.1:0".to_string(),
            pool,
            settings,
            queue_path.clone(),
        );
        mgr.load_persisted_queue().await;

        let tasks = mgr.list_tasks().await;
        assert_eq!(tasks.len(), 2);

        let t1 = tasks.iter().find(|t| t.id == "task-1").unwrap();
        assert_eq!(t1.status, TaskStatus::Paused);
        // Task 1 picked up chunk 0 + chunk 1 from `.looker-resume`!
        assert!(t1.downloaded_bytes >= 131_072);

        let t2 = tasks.iter().find(|t| t.id == "task-2").unwrap();
        assert_eq!(t2.status, TaskStatus::Paused);
        // Task 2 had missing partial file on disk, so stale progress & chunk map were wiped cleanly!
        assert_eq!(t2.downloaded_bytes, 0);
        assert_eq!(t2.progress_percent, 0.0);

        let map = mgr.tasks.read().await;
        assert!(map.get("task-2").unwrap().completed_chunks.read().await.is_empty());
        assert_eq!(
            map.get("task-1")
                .unwrap()
                .completed_chunks
                .read()
                .await
                .get("hValid01")
                .map(|s| s.len()),
            Some(2)
        );
        drop(map);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_queue_startup_auto_resume_when_enabled() {
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("looker_queue_autoresume_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let queue_path = temp_dir.join("queue.json");
        let queue = PersistedQueue {
            tasks: vec![PersistedTask {
                id: "task-1".to_string(),
                title: "Auto Resume Task".to_string(),
                category: "General".to_string(),
                url: "https://mega.nz/file/abc12345#0123456789abcdef0123456789abcdef".to_string(),
                output_dir: temp_dir.to_string_lossy().to_string(),
                selected_handles: vec![],
                status: TaskStatus::Downloading,
                total_bytes: 0,
                downloaded_bytes: 0,
                progress_percent: 0.0,
                output_path: temp_dir.join("dummy.bin").to_string_lossy().to_string(),
                error: None,
                completed_chunk_indices: HashMap::new(),
                routing_mode: "passive".to_string(),
                created_at: 100,
            }],
        };
        atomic_write_bytes_async(&queue_path, serde_json::to_string_pretty(&queue).unwrap().as_bytes())
            .await
            .unwrap();

        let mut settings = AppSettings::default();
        settings.default_download_dir = temp_dir.to_string_lossy().to_string();
        settings.auto_resume_on_startup = true;

        let pool = Arc::new(ProxyPool::new());
        let mgr = DownloadManager::new_with_queue_path(
            "127.0.0.1:0".to_string(),
            pool,
            settings,
            queue_path.clone(),
        );
        mgr.load_persisted_queue().await;

        let tasks = mgr.list_tasks().await;
        assert_eq!(tasks.len(), 1);
        assert_ne!(tasks[0].status, TaskStatus::Paused);
        {
            let map = mgr.tasks.read().await;
            let t = map.get("task-1").unwrap();
            assert_eq!(t.generation.load(Ordering::SeqCst), 1);
        }

        // Immediately clean up background worker
        assert!(mgr.delete_task("task-1").await);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_resume_aware_disk_space_check() {
        const GB: u64 = 1024 * 1024 * 1024;
        let folder_root = PathBuf::from(if cfg!(windows) { r"C:\downloads\folder" } else { "/downloads/folder" });
        let f1 = folder_root.join("part1.bin"); // 10 GB total, 10 GB already complete
        let f2 = folder_root.join("sub").join("part2.bin"); // 6 GB total, 3 GB in .part
        let f3 = folder_root.join("part3.bin"); // 4 GB total, 0 GB on disk

        let f2_part = PathBuf::from(format!("{}.part", f2.display()));
        let files = vec![
            (f1.as_path(), 10 * GB),
            (f2.as_path(), 6 * GB),
            (f3.as_path(), 4 * GB),
        ];

        // 20 GB total, 13 GB already allocated on disk -> 7 GB remaining needed
        let (remaining, total) = compute_remaining_disk_space_with_probe(
            &folder_root,
            &files,
            None,
            |p| {
                if p == f1.as_path() {
                    Some(10 * GB)
                } else if p == f2_part.as_path() {
                    Some(3 * GB)
                } else {
                    None
                }
            },
        );
        assert_eq!(total, 20 * GB);
        assert_eq!(remaining, 7 * GB);

        // Resuming with 17 GB free succeeds (7 GB remaining <= 17 GB free)
        assert!(check_disk_space_against_free(remaining, total, 17 * GB).is_ok());

        // Resuming with only 5 GB free fails (7 GB remaining > 5 GB free)
        let err = check_disk_space_against_free(remaining, total, 5 * GB).unwrap_err();
        assert!(
            err.contains("7.00 GB more (20.00 GB total), but only 5.00 GB free"),
            "unexpected error message: {}",
            err
        );

        // Also verify real filesystem probing with final file, .part file, and temp_chunk_dir
        let mut temp_dir = std::env::temp_dir();
        temp_dir.push(format!("looker_disk_space_resume_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let staging_dir = temp_dir.join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let disk_f1 = temp_dir.join("done.bin");
        let disk_f2 = temp_dir.join("staged.bin");
        let disk_f2_staging = staging_dir.join("staged.bin.part");
        std::fs::write(&disk_f1, vec![0u8; 4096]).unwrap();
        // Oversized staging file should be clamped to file.size (2048)
        std::fs::write(&disk_f2_staging, vec![0u8; 3000]).unwrap();

        let staging_str = staging_dir.to_string_lossy().to_string();
        let (disk_rem, disk_tot) = compute_remaining_disk_space_needed(
            &temp_dir,
            &[(disk_f1.as_path(), 4096), (disk_f2.as_path(), 2048)],
            Some(&staging_str),
        );
        assert_eq!(disk_tot, 6144);
        assert_eq!(disk_rem, 0);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_socks5_proxy_url_normalized_to_socks5h_for_reqwest() {
        let addr: std::net::SocketAddr = "198.51.100.42:1080".parse().unwrap();
        let item = looker_pool::ProxyItem::new(
            addr,
            looker_protocol::ProxyProto::Socks5,
            Duration::from_millis(10),
            looker_pool::AnonymityLevel::Elite,
            None,
            None,
        );
        assert_eq!(item.to_remote_dns_url(), "socks5h://198.51.100.42:1080");

        let s4_item = looker_pool::ProxyItem::new(
            addr,
            looker_protocol::ProxyProto::Socks4,
            Duration::from_millis(10),
            looker_pool::AnonymityLevel::Elite,
            None,
            None,
        );
        assert_eq!(s4_item.to_remote_dns_url(), "socks4a://198.51.100.42:1080");

        // Explicit socks5:// and socks4:// strings must normalize to socks5h:// and socks4a://
        // and build valid reqwest::Proxy instances.
        let normalized_s5 = looker_protocol::normalize_proxy_url("socks5://198.51.100.42:1080");
        assert_eq!(normalized_s5, "socks5h://198.51.100.42:1080");
        let proxy_s5 = build_reqwest_proxy("socks5://198.51.100.42:1080").unwrap();
        let dbg_s5 = format!("{:?}", proxy_s5);
        assert!(
            dbg_s5.contains("socks5h") || dbg_s5.contains("RemoteDns"),
            "expected remote-DNS SOCKS5 proxy debug output, got: {}",
            dbg_s5
        );

        let proxy_s4 = build_reqwest_proxy("socks4://198.51.100.42:1080").unwrap();
        let dbg_s4 = format!("{:?}", proxy_s4);
        assert!(
            dbg_s4.contains("socks4a") || dbg_s4.contains("RemoteDns"),
            "expected remote-DNS SOCKS4a proxy debug output, got: {}",
            dbg_s4
        );
    }

    #[test]
    fn test_proxy_spread_and_separate_proxy_retry_budget() {
        let c1 = Arc::new(looker_pool::ProxyItem::new(
            "198.51.100.1:1080".parse().unwrap(),
            looker_protocol::ProxyProto::Socks5,
            Duration::from_millis(20),
            looker_pool::AnonymityLevel::Elite,
            None,
            None,
        ));
        let c2 = Arc::new(looker_pool::ProxyItem::new(
            "198.51.100.2:1080".parse().unwrap(),
            looker_protocol::ProxyProto::Socks5,
            Duration::from_millis(25),
            looker_pool::AnonymityLevel::Elite,
            None,
            None,
        ));
        let c3 = Arc::new(looker_pool::ProxyItem::new(
            "198.51.100.3:1080".parse().unwrap(),
            looker_protocol::ProxyProto::Socks5,
            Duration::from_millis(30),
            looker_pool::AnonymityLevel::Elite,
            None,
            None,
        ));
        let candidates = vec![c1, c2, c3];

        // 3 concurrent workers with identical seed should still spread across all 3 distinct proxies
        let (p_a, g_a) = select_spread_proxy_candidate(&candidates, 0).unwrap();
        let (p_b, g_b) = select_spread_proxy_candidate(&candidates, 0).unwrap();
        let (p_c, g_c) = select_spread_proxy_candidate(&candidates, 0).unwrap();
        let distinct: HashSet<std::net::SocketAddr> = [p_a.addr, p_b.addr, p_c.addr].into_iter().collect();
        assert_eq!(distinct.len(), 3, "workers must spread across distinct proxies");
        drop((g_a, g_b, g_c));

        // Proxy transport retries must not burn genuine MEGA/file retry budget
        let chunks = vec![ChunkInfo {
            index: 0,
            offset: 0,
            size: 1024,
        }];
        let mut sched = ChunkScheduler::new(chunks, 1024, &HashSet::new());
        for i in 0..12 {
            assert!(sched.acquire_next_chunk(0).is_some(), "attempt {}", i);
            assert!(
                sched
                    .mark_worker_proxy_retry(0, Some(0), MAX_PROXY_CHUNK_RETRIES)
                    .is_ok(),
                "proxy retry {} should succeed within MAX_PROXY_CHUNK_RETRIES",
                i
            );
        }
        assert!(sched.acquire_next_chunk(0).is_some());
        assert_eq!(
            sched.mark_worker_retry(0, Some(0), MAX_CHUNK_RETRIES),
            Ok(1),
            "genuine retry count should still start at 1"
        );
    }
}
