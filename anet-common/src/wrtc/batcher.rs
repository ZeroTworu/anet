use crate::wrtc::colibri::ColibriMessage;
use crate::wrtc::peer::WrtcPeer;
use anyhow::Result;
use base64::prelude::*;

pub use crate::batcher::{is_priority_ip_packet, unpack_batch, PacketBatcher};

/// Выгружает готовые батчи из `PacketBatcher` в `WrtcPeer` (общий хелпер для клиента и сервера).
/// Приоритетные пакеты (`prio_queue`: TCP ACK/SYN/FIN/RST, ICMP, DNS) упаковываются в голову
/// общего батча методом `PacketBatcher::flush()`, без дробления на отдельные мелкие WS-фреймы.
pub async fn flush_wrtc_batcher(
    batcher: &mut PacketBatcher,
    peer: &WrtcPeer,
    target_id: &str,
    force_all: bool,
) -> Result<()> {
    while if force_all {
        !batcher.is_empty()
    } else {
        batcher.should_flush()
    } {
        let Some(batch_data) = batcher.flush() else {
            break;
        };
        let b64 = BASE64_STANDARD.encode(&batch_data);
        let msg = ColibriMessage::astp_batch(target_id.to_string(), b64);
        peer.send(msg).await?;
    }
    Ok(())
}
