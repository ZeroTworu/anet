use crate::config::StealthConfig;
use crate::consts::{
    COALESCE_BUDGET_BYTES, CRYPTO_COALESCE_BUDGET_BYTES, MAX_PENDING_JITTER_PACKETS, PADDING_MTU,
};
use crate::encryption::Cipher;
use crate::stream_framing::{FrameReader, frame_packet_into};
use crate::transport::{unwrap_packet_bytes_in_place, wrap_packet};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use log::{info, warn};
use rand::Rng;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const STREAM_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn bridge_with_jitter<S>(
    mut rx: mpsc::Receiver<Bytes>,
    mut stream: S,
    config: StealthConfig,
) -> Result<()>
where
    S: AsyncWriteExt + Unpin + Send + 'static,
{
    let (min_jitter_ns, max_jitter_ns) = config.jitter_range_ns();
    let jitter_enabled = max_jitter_ns > 0;
    let mut rng = StdRng::from_entropy();
    let mut pending = FuturesUnordered::<BoxFuture<'static, Bytes>>::new();
    let mut input_open = true;
    let mut buf = BytesMut::with_capacity(COALESCE_BUDGET_BYTES);

    while input_open || !pending.is_empty() {
        let packet = if !jitter_enabled {
            match rx.recv().await {
                Some(packet) => packet,
                None => break,
            }
        } else if pending.is_empty() {
            match rx.recv().await {
                Some(packet) => {
                    schedule_with_jitter(&mut pending, packet, min_jitter_ns, max_jitter_ns, &mut rng);
                    continue;
                }
                None => {
                    input_open = false;
                    continue;
                }
            }
        } else if !input_open || pending.len() >= MAX_PENDING_JITTER_PACKETS {
            pending.next().await.expect("jitter queue is not empty")
        } else {
            tokio::select! {
                packet = rx.recv() => {
                    match packet {
                        Some(packet) => {
                            schedule_with_jitter(&mut pending, packet, min_jitter_ns, max_jitter_ns, &mut rng);
                            continue;
                        }
                        None => {
                            input_open = false;
                            continue;
                        }
                    }
                }
                packet = pending.next() => packet.expect("jitter queue is not empty"),
            }
        };

        if packet.len() < 20 {
            continue;
        }

        buf.clear();
        frame_packet_into(&mut buf, &packet);

        while !jitter_enabled && buf.len() < COALESCE_BUDGET_BYTES {
            match rx.try_recv() {
                Ok(packet) if packet.len() >= 20 => frame_packet_into(&mut buf, &packet),
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        if !buf.is_empty() {
            timeout(STREAM_WRITE_TIMEOUT, stream.write_all(&buf))
                .await
                .map_err(|_| anyhow!("Stream write timed out after {}s", STREAM_WRITE_TIMEOUT.as_secs()))??;
            // FLUSH УДАЛЕН
        }
    }

    let _ = timeout(STREAM_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
    Ok(())
}

pub async fn bridge_crypto_stream_with_jitter<S>(
    mut rx: mpsc::Receiver<Bytes>,
    mut stream: S,
    config: StealthConfig,
    cipher: Arc<Cipher>,
    sequence: Arc<AtomicU64>,
    nonce_prefix: [u8; 4],
) -> Result<()>
where
    S: AsyncWriteExt + Unpin + Send + 'static,
{
    let padding_spec = config.padding_spec();
    let (min_jitter_ns, max_jitter_ns) = config.jitter_range_ns();
    let jitter_enabled = max_jitter_ns > 0;
    let mut rng = StdRng::from_entropy();
    let mut pending = FuturesUnordered::<BoxFuture<'static, Bytes>>::new();
    let mut input_open = true;
    let mut buf = BytesMut::with_capacity(CRYPTO_COALESCE_BUDGET_BYTES);

    let encrypt_into = |packet: Bytes, buf: &mut BytesMut| -> Result<()> {
        let seq = sequence.fetch_add(1, Ordering::Relaxed);
        let total_len = packet.len() + 38;
        let safe_pad = padding_spec.calculate_bounded(total_len, PADDING_MTU);

        let encrypted = wrap_packet(&cipher, &nonce_prefix, seq, packet, safe_pad)?;
        frame_packet_into(buf, &encrypted);
        Ok(())
    };

    let mut pkt_count = 0u64;
    let mut byte_count = 0u64;
    let start = Instant::now();

    while input_open || !pending.is_empty() {
        let mut packet = if !jitter_enabled {
            match rx.recv().await {
                Some(packet) => packet,
                None => break,
            }
        } else if pending.is_empty() {
            match rx.recv().await {
                Some(packet) => {
                    schedule_with_jitter(&mut pending, packet, min_jitter_ns, max_jitter_ns, &mut rng);
                    continue;
                }
                None => {
                    input_open = false;
                    continue;
                }
            }
        } else if !input_open || pending.len() >= MAX_PENDING_JITTER_PACKETS {
            pending.next().await.expect("очередь джиттера не пуста")
        } else {
            tokio::select! {
                packet = rx.recv() => {
                    match packet {
                        Some(packet) => {
                            schedule_with_jitter(&mut pending, packet, min_jitter_ns, max_jitter_ns, &mut rng);
                            continue;
                        }
                        None => {
                            input_open = false;
                            continue;
                        }
                    }
                }
                packet = pending.next() => packet.expect("очередь джиттера не пуста"),
            }
        };

        buf.clear();

        loop {
            if packet.len() >= 20 {
                pkt_count += 1;
                encrypt_into(packet, &mut buf)?;
            }

            if buf.len() >= CRYPTO_COALESCE_BUDGET_BYTES {
                break;
            }

            packet = match rx.try_recv() {
                Ok(p) => p,
                Err(_) => break,
            };
        }

        if !buf.is_empty() {
            byte_count += buf.len() as u64;
            let write_res = timeout(STREAM_WRITE_TIMEOUT, stream.write_all(&buf)).await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!(
                        "[CryptoStream/Tx] Stream write failed: {e:#}. Sent so far: {} packets, {} bytes in {:.1}s",
                        pkt_count, byte_count, start.elapsed().as_secs_f64()
                    );
                    return Err(e.into());
                }
                Err(_) => {
                    warn!(
                        "[CryptoStream/Tx] Stream write timed out after {}s. Sent so far: {} packets, {} bytes in {:.1}s",
                        STREAM_WRITE_TIMEOUT.as_secs(),
                        pkt_count,
                        byte_count,
                        start.elapsed().as_secs_f64()
                    );
                    return Err(anyhow!("Crypto stream write timed out"));
                }
            }
            // FLUSH УДАЛЕН
        }
    }

    info!(
        "[CryptoStream/Tx] Finished outbound crypto stream. Total sent: {} packets, {} bytes in {:.1}s",
        pkt_count, byte_count, start.elapsed().as_secs_f64()
    );
    let _ = timeout(STREAM_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
    Ok(())
}

fn schedule_with_jitter(
    pending: &mut FuturesUnordered<BoxFuture<'static, Bytes>>,
    packet: Bytes,
    min_jitter_ns: u64,
    max_jitter_ns: u64,
    rng: &mut StdRng,
) {
    let delay = if min_jitter_ns >= max_jitter_ns {
        max_jitter_ns
    } else {
        rng.gen_range(min_jitter_ns..=max_jitter_ns)
    };
    pending.push(
        async move {
            if delay > 0 {
                sleep(Duration::from_nanos(delay)).await;
            }
            packet
        }
        .boxed(),
    );
}

pub async fn receive_crypto_stream<R>(
    mut reader: R,
    tx: mpsc::Sender<Bytes>,
    cipher: Arc<Cipher>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut pkt_count = 0u64;
    let mut byte_count = 0u64;
    let start = Instant::now();
    let mut last_pkt = start;

    let mut frame_reader = FrameReader::new();
    while let Some(encrypted) = frame_reader.read_next_packet(&mut reader).await? {
        pkt_count += 1;
        byte_count += encrypted.len() as u64;
        last_pkt = Instant::now();

        let packet = unwrap_packet_bytes_in_place(&cipher, encrypted)?;
        tx.send(packet)
            .await
            .map_err(|_| anyhow!("очередь входящих пакетов закрыта"))?;
    }

    info!(
        "[CryptoStream/Rx] Reached EOF on inbound stream. Read: {} packets ({} bytes) in {:.1}s (last packet {:.3}s ago)",
        pkt_count, byte_count, start.elapsed().as_secs_f64(), last_pkt.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn bridge_crypto_stream_with_jitter_and_receive_roundtrip() {
        let mut cfg = StealthConfig::default();
        cfg.min_jitter_ns = 1_000;
        cfg.max_jitter_ns = 25_000;
        cfg.padding_step = "16..64".to_string();

        let key = [0x6Bu8; 32];
        let nonce_prefix = [0x11, 0x22, 0x33, 0x44];
        let cipher_tx = Arc::new(Cipher::new(&key));
        let cipher_rx = Arc::new(Cipher::new(&key));
        let seq = Arc::new(AtomicU64::new(1));

        let (tx_in, rx_in) = mpsc::channel(16);
        let (tx_out, mut rx_out) = mpsc::channel(16);
        let (writer, reader) = tokio::io::duplex(8192);

        let writer_task = tokio::spawn(bridge_crypto_stream_with_jitter(
            rx_in,
            writer,
            cfg,
            cipher_tx,
            seq,
            nonce_prefix,
        ));
        let reader_task = tokio::spawn(receive_crypto_stream(reader, tx_out, cipher_rx));

        let valid_packets: Vec<Bytes> = vec![
            Bytes::from(vec![0x45u8; 24]),
            Bytes::from(vec![0x45u8; 64]),
            Bytes::from(vec![0x45u8; 256]),
            Bytes::from(vec![0x45u8; 512]),
        ];
        // Пакет короче 20 байт должен отбрасываться bridge_crypto_stream_with_jitter
        tx_in.send(Bytes::from_static(b"short-10b!")).await.unwrap();
        for pkt in &valid_packets {
            tx_in.send(pkt.clone()).await.unwrap();
        }
        drop(tx_in);

        let mut received = Vec::new();
        while let Some(pkt) = rx_out.recv().await {
            received.push(pkt);
        }

        writer_task.await.unwrap().expect("writer must finish cleanly");
        reader_task.await.unwrap().expect("reader must finish cleanly");

        let expected_set: BTreeSet<Vec<u8>> = valid_packets.iter().map(|b| b.to_vec()).collect();
        let got_set: BTreeSet<Vec<u8>> = received.iter().map(|b| b.to_vec()).collect();
        assert_eq!(received.len(), valid_packets.len());
        assert_eq!(got_set, expected_set);
    }
}
