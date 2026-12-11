use crate::consts::{CHANNEL_BUFFER_SIZE, MAX_PACKET_SIZE};
use crate::tun_params::TunParams;
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use log::{error, info, warn};
#[cfg(target_os = "macos")]
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "macos")]
use tokio::process::Command;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use tun::AbstractDevice;

static LAST_TUN_RX_DROP_LOG_SECS: AtomicU64 = AtomicU64::new(0);

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn should_log_throttled(last: &AtomicU64, interval_secs: u64) -> bool {
    let now = now_unix_secs();
    let prev = last.load(Ordering::Relaxed);
    now.saturating_sub(prev) >= interval_secs
        && last
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Хэндл для гарантированного синхронного завершения TUN actor-задачи
/// и освобождения файлового дескриптора устройства до восстановления маршрутов/реконнекта.
#[derive(Clone, Debug)]
pub struct TunShutdownHandle {
    shutdown: Arc<Notify>,
    done_rx: watch::Receiver<bool>,
}

impl TunShutdownHandle {
    /// Сигнализирует TUN actor-задаче о завершении и ожидает закрытия дескриптора
    /// не дольше `max_wait`.
    pub async fn shutdown_and_wait(&self, max_wait: Duration) {
        self.shutdown.notify_waiters();
        let mut rx = self.done_rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = tokio::time::timeout(max_wait, async {
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    break;
                }
            }
        })
        .await;
    }

    pub fn is_closed(&self) -> bool {
        *self.done_rx.borrow()
    }
}

struct ActorDoneGuard {
    done_tx: watch::Sender<bool>,
}

impl Drop for ActorDoneGuard {
    fn drop(&mut self) {
        let _ = self.done_tx.send(true);
    }
}

#[derive(Debug)]
pub struct TunChannels {
    pub tx_to_tun: mpsc::Sender<Bytes>,
    pub rx_from_tun: mpsc::Receiver<Bytes>,
    pub tun_index: Option<u32>,
}

impl TunChannels {
    pub fn new(
        tx_to_tun: mpsc::Sender<Bytes>,
        rx_from_tun: mpsc::Receiver<Bytes>,
        tun_index: Option<u32>,
    ) -> Self {
        Self {
            tx_to_tun,
            rx_from_tun,
            tun_index,
        }
    }
}

/// Результат успешного создания TUN устройства
pub struct TunCreationResult {
    pub tx: mpsc::Sender<Bytes>,
    pub rx: mpsc::Receiver<Bytes>,
    pub interface_name: String,
    pub shutdown_handle: TunShutdownHandle,
}

pub struct TunManager {
    params: TunParams,
    tun_index: Option<u32>,
    actual_name: Option<String>,
    shutdown_handle: Option<TunShutdownHandle>,
}

impl Clone for TunManager {
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            tun_index: self.tun_index,
            actual_name: self.actual_name.clone(),
            shutdown_handle: self.shutdown_handle.clone(),
        }
    }
}

impl TunManager {
    pub fn new(params: TunParams) -> Result<Self> {
        Ok(Self {
            params,
            tun_index: None,
            actual_name: None,
            shutdown_handle: None,
        })
    }

    pub fn get_tun_index(&self) -> u32 {
        if self.tun_index.is_none() {
            error!("Attempted to get tun index from a not created device!");
            return 0;
        }
        self.tun_index.unwrap()
    }

    pub fn get_actual_name(&self) -> Option<&str> {
        self.actual_name.as_deref()
    }

    pub fn shutdown_handle(&self) -> Option<TunShutdownHandle> {
        self.shutdown_handle.clone()
    }

    pub async fn run_with_name(&mut self) -> Result<TunCreationResult> {
        let (tx, rx) = self.run().await?;
        let interface_name = self
            .actual_name
            .clone()
            .unwrap_or_else(|| self.params.name.clone());
        let shutdown_handle = self
            .shutdown_handle
            .clone()
            .ok_or_else(|| anyhow::anyhow!("TUN shutdown handle missing after run()"))?;
        Ok(TunCreationResult {
            tx,
            rx,
            interface_name,
            shutdown_handle,
        })
    }

    pub async fn run(&mut self) -> Result<(mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>)> {
        let (tx_to_tun, mut rx_to_tun) = mpsc::channel::<Bytes>(CHANNEL_BUFFER_SIZE);
        let (tx_from_tun, rx_from_tun) = mpsc::channel::<Bytes>(CHANNEL_BUFFER_SIZE);

        let config = self.params.create_config()?;
        let device = match tun::create_as_async(&config) {
            Ok(device) => device,
            Err(e) => anyhow::bail!("Failed to create async TUN device: {}", e),
        };

        self.tun_index = Some(device.tun_index()? as u32);

        let actual_name = device
            .tun_name()
            .unwrap_or_else(|_| self.params.name.clone());

        self.actual_name = Some(actual_name.clone());

        #[cfg(target_os = "macos")]
        self.configure_macos_interface(&actual_name).await?;

        let shutdown = Arc::new(Notify::new());
        let (done_tx, done_rx) = watch::channel(false);
        let shutdown_handle = TunShutdownHandle {
            shutdown: shutdown.clone(),
            done_rx,
        };
        self.shutdown_handle = Some(shutdown_handle);

        info!(
            "Created TUN with: [{}] (actual name: {})",
            self.params.get_info(),
            actual_name
        );

        // Единая actor-задача, эксклюзивно владеющая AsyncDevice (без device.split()
        // и конкурентного поллинга одного AsyncFd из двух задач под full-duplex нагрузкой).
        // Порядок объявления важен: `_done_guard` объявлен раньше `device`, поэтому
        // при выходе из задачи сначала дропается `device` (закрывается fd), а затем
        // отправляется сигнал `done_tx.send(true)`.
        tokio::spawn(async move {
            let _done_guard = ActorDoneGuard { done_tx };
            let mut device = device;

            const READ_CHUNK: usize = 64 * MAX_PACKET_SIZE;
            const MAX_WRITE_BATCH: usize = 32;
            let mut buf = BytesMut::with_capacity(READ_CHUNK);
            let mut rx_dropped_since_log: u64 = 0;

            'actor: loop {
                // Гарантируем, что в буфере всегда есть место под целый пакет,
                // иначе read() на TUN обрежет пакет.
                if buf.capacity() < MAX_PACKET_SIZE {
                    buf = BytesMut::with_capacity(READ_CHUNK);
                }

                tokio::select! {
                    // Читаем входящие пакеты от операционной системы (TUN -> NETWORK)
                    res = device.read_buf(&mut buf) => {
                        match res {
                            Ok(0) => {
                                info!("TUN reader stream ended.");
                                break 'actor;
                            }
                            Ok(_) => {
                                let packet = buf.split().freeze();
                                match tx_from_tun.try_send(packet) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        rx_dropped_since_log += 1;
                                        if should_log_throttled(&LAST_TUN_RX_DROP_LOG_SECS, 5) {
                                            warn!(
                                                "[TUN] Uplink channel full ({}), tail-dropped {} packet(s)",
                                                CHANNEL_BUFFER_SIZE,
                                                rx_dropped_since_log
                                            );
                                            rx_dropped_since_log = 0;
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        info!("TUN reader channel closed, stopping TUN actor.");
                                        break 'actor;
                                    }
                                }
                            }
                            Err(e) => {
                                buf.clear();
                                let raw_os = e.raw_os_error();
                                if matches!(raw_os, Some(9 | 6 | 19 | 5)) {
                                    error!("Fatal TUN read error (device closed): {}", e);
                                    break 'actor;
                                }
                                warn!("Transient TUN read error (continuing): {}", e);
                            }
                        }
                    }
                    // Пишем пакеты в TUN устройство (NETWORK -> TUN) с ограничением батча,
                    // чтобы регулярно возвращаться в select! и не голодать на чтении.
                    pkt_opt = rx_to_tun.recv() => {
                        let Some(mut packet) = pkt_opt else {
                            info!("TUN writer channel closed, stopping TUN actor.");
                            break 'actor;
                        };

                        let mut written = 0usize;
                        loop {
                            let write_res = tokio::select! {
                                biased;
                                _ = shutdown.notified() => {
                                    info!("TUN shutdown requested during write, stopping TUN actor.");
                                    break 'actor;
                                }
                                _ = tx_from_tun.closed() => {
                                    info!("TUN reader channel closed during write, stopping TUN actor.");
                                    break 'actor;
                                }
                                res = device.write_all(&packet) => res,
                            };

                            if let Err(e) = write_res {
                                let raw_os = e.raw_os_error();
                                // Выходим из цикла только при закрытии дескриптора устройства
                                // (EBADF=9, ENXIO=6, ENODEV=19, EIO=5).
                                // Ошибки отдельного пакета (EMSGSIZE=90, EINVAL=22,
                                // EAFNOSUPPORT=97, ENOBUFS=105) пропускаем, чтобы один
                                // нестандартный пакет не убивал TUN-интерфейс.
                                if matches!(raw_os, Some(9 | 6 | 19 | 5)) {
                                    error!("Fatal TUN write error (device closed): {}", e);
                                    break 'actor;
                                }
                                warn!(
                                    "Skipped packet on TUN write (len={}): {}",
                                    packet.len(),
                                    e
                                );
                            }

                            written += 1;
                            if written >= MAX_WRITE_BATCH {
                                break;
                            }

                            match rx_to_tun.try_recv() {
                                Ok(next) => packet = next,
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    info!("TUN writer channel disconnected, stopping TUN actor.");
                                    break 'actor;
                                }
                            }
                        }
                    }
                    _ = shutdown.notified() => {
                        info!("TUN shutdown requested, stopping TUN actor.");
                        break 'actor;
                    }
                    _ = tx_from_tun.closed() => {
                        info!("TUN reader channel closed, stopping TUN actor.");
                        break 'actor;
                    }
                }
            }

            drop(device);
            info!("TUN actor exited and device closed.");
        });

        info!("TUN actor loop started.");
        Ok((tx_to_tun, rx_from_tun))
    }

    #[cfg(target_os = "macos")]
    async fn configure_macos_interface(&self, interface_name: &str) -> Result<()> {
        let output = Command::new("ifconfig")
            .args([
                interface_name,
                "inet",
                &self.params.address.to_string(),
                &self.params.gateway.to_string(),
                "netmask",
                &self.params.netmask.to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!(
                "ifconfig inet configuration warning: {} (interface may already be configured)",
                stderr.trim()
            );
        }

        let output = Command::new("ifconfig")
            .args([interface_name, "mtu", &self.params.mtu.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!("ifconfig mtu configuration warning: {}", stderr.trim());
        }

        info!(
            "Configured macOS interface {}: {} -> {} netmask {} mtu {}",
            interface_name,
            self.params.address,
            self.params.gateway,
            self.params.netmask,
            self.params.mtu
        );

        Ok(())
    }
}
