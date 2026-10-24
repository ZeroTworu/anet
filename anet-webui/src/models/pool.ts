export type ProtocolType = 'quic' | 'ssh' | 'vnc' | 'ws' | 'ahttp' | 'wrtc' | 'imap' | 'doh'

export type ImapPoolConfig = {
  max_batch_kb?: number | null
  batch_coalesce_ms?: number | null
  idle_active_poll_ms?: number | null
  idle_active_window_ms?: number | null
  idle_refresh_interval_ms?: number | null
  expunge_batch_size?: number | null
  expunge_idle_delay_ms?: number | null
  max_inflight_batches?: number | null
  tx_queue_capacity?: number | null
  literal_plus_auto?: boolean | null
}

export type NodePoolMember = {
  server_id: string
  protocol: ProtocolType
  port_or_url?: string | null
  wrtc_mode?: string | null
  imap_config?: ImapPoolConfig | null
  doh_mode?: string | null
  weight: number
}

export type NodePool = {
  id: string
  name: string
  strategy: 'weighted' | 'least_connections'
  is_active: boolean
  members: NodePoolMember[]
}

export type SaveNodePoolRequest = Omit<NodePool, 'id'>
