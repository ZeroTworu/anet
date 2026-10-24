<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue'
import { CreatePool, UpdatePool } from '@/api/pools'
import { GetMailboxes } from '@/api/mailboxes'
import type { ImapPoolConfig, NodePool, ProtocolType, SaveNodePoolRequest } from '@/models/pool'
import type { Server } from '@/models/server'
import type { ImapMailbox } from '@/models/mailbox'
import { useAppMessage } from '@/composables/useAppMessage'
import {
  useDohResolvers,
  parseDohDsn,
  buildDohDsn,
} from '@/utils/doh'
import DohResolversModal from '@/components/DohResolversModal.vue'

const show = defineModel<boolean>()
const showResolversModal = ref(false)
const { presetResolvers, defaultResolvers, ensureLoaded } = useDohResolvers()

onMounted(() => {
  ensureLoaded()
})

const props = defineProps<{
  pool: NodePool | null
  servers: Server[]
}>()

const emit = defineEmits<{
  (e: 'saved'): void
  (e: 'close'): void
}>()

const message = useAppMessage()

type PoolMemberFormItem = {
  server_id: string
  protocol: ProtocolType
  port_or_url: string
  wrtc_mode: string
  imap_config?: ImapPoolConfig | null
  weight: number
  doh_domain: string
  doh_resolvers: string[]
  doh_arq: boolean
  doh_dup_hs: boolean
  doh_hold_ms: number
}

const form = ref<{
  name: string
  strategy: 'weighted' | 'least_connections'
  is_active: boolean
  members: PoolMemberFormItem[]
}>({
  name: '',
  strategy: 'weighted',
  is_active: true,
  members: [],
})

const loading = ref(false)
const mailboxes = ref<ImapMailbox[]>([])

const loadMailboxes = async () => {
  try {
    mailboxes.value = await GetMailboxes()
  } catch (err) {
    console.error('Failed to load mailboxes:', err)
  }
}

const strategyOptions = [
  { title: 'Weighted rendezvous', value: 'weighted' },
  { title: 'Least connections', value: 'least_connections' },
]

const protocolOptions: { title: string; value: ProtocolType }[] = [
  { title: 'QUIC', value: 'quic' },
  { title: 'IMAP (Mailbox Tunnel)', value: 'imap' },
  { title: 'WRTC / Jitsi WebRTC', value: 'wrtc' },
  { title: 'DoH (DNS-over-HTTPS)', value: 'doh' },
  { title: 'AHTTP / HTTP(S)', value: 'ahttp' },
  { title: 'WebSocket (WS/WSS)', value: 'ws' },
  { title: 'SSH', value: 'ssh' },
  { title: 'VNC', value: 'vnc' },
]

const mailboxOptions = computed(() =>
  mailboxes.value.map(m => ({
    title: `${m.email} (${m.host}:${m.port})${!m.is_active ? ' [OFF]' : ''}`,
    value: m.id,
  }))
)

const getMailboxIds = (portOrUrl?: string | null): string[] => {
  if (!portOrUrl) return []
  return portOrUrl.split(',').map(s => s.trim()).filter(Boolean)
}

const setMailboxIds = (member: any, ids: string[]) => {
  member.port_or_url = ids.join(',')
}

const emptyImapConfig = (): ImapPoolConfig => ({
  max_batch_kb: null,
  batch_coalesce_ms: null,
  idle_active_poll_ms: null,
  idle_active_window_ms: null,
  idle_refresh_interval_ms: null,
  expunge_batch_size: null,
  expunge_idle_delay_ms: null,
  max_inflight_batches: null,
  tx_queue_capacity: null,
  literal_plus_auto: null,
})

const ensureImapConfig = (member: any): ImapPoolConfig => {
  if (!member.imap_config) {
    member.imap_config = emptyImapConfig()
  }
  return member.imap_config
}

const normalizeOptionalInt = (val: unknown): number | undefined => {
  if (val === null || val === undefined || val === '') return undefined
  const num = Number(val)
  return Number.isFinite(num) ? Math.trunc(num) : undefined
}

const normalizeImapConfig = (cfg?: ImapPoolConfig | null): ImapPoolConfig | null => {
  if (!cfg) return null
  const out: ImapPoolConfig = {}
  const maxBatchKb = normalizeOptionalInt(cfg.max_batch_kb)
  if (maxBatchKb !== undefined) out.max_batch_kb = maxBatchKb
  const batchCoalesceMs = normalizeOptionalInt(cfg.batch_coalesce_ms)
  if (batchCoalesceMs !== undefined) out.batch_coalesce_ms = batchCoalesceMs
  const idleActivePollMs = normalizeOptionalInt(cfg.idle_active_poll_ms)
  if (idleActivePollMs !== undefined) out.idle_active_poll_ms = idleActivePollMs
  const idleActiveWindowMs = normalizeOptionalInt(cfg.idle_active_window_ms)
  if (idleActiveWindowMs !== undefined) out.idle_active_window_ms = idleActiveWindowMs
  const idleRefreshIntervalMs = normalizeOptionalInt(cfg.idle_refresh_interval_ms)
  if (idleRefreshIntervalMs !== undefined) out.idle_refresh_interval_ms = idleRefreshIntervalMs
  const expungeBatchSize = normalizeOptionalInt(cfg.expunge_batch_size)
  if (expungeBatchSize !== undefined) out.expunge_batch_size = expungeBatchSize
  const expungeIdleDelayMs = normalizeOptionalInt(cfg.expunge_idle_delay_ms)
  if (expungeIdleDelayMs !== undefined) out.expunge_idle_delay_ms = expungeIdleDelayMs
  const maxInflightBatches = normalizeOptionalInt(cfg.max_inflight_batches)
  if (maxInflightBatches !== undefined) out.max_inflight_batches = maxInflightBatches
  const txQueueCapacity = normalizeOptionalInt(cfg.tx_queue_capacity)
  if (txQueueCapacity !== undefined) out.tx_queue_capacity = txQueueCapacity
  if (typeof cfg.literal_plus_auto === 'boolean') out.literal_plus_auto = cfg.literal_plus_auto
  return Object.keys(out).length > 0 ? out : null
}

const literalPlusOptions = [
  { title: 'По умолчанию (Вкл)', value: null },
  { title: 'Вкл (1-RTT при поддержке)', value: true },
  { title: 'Выкл (2-RTT)', value: false },
]

const wrtcModeOptions = [
  { title: 'Media Video (Fake Video Track over DTLS-SRTP / JVB) - 4K/Макс. скорость', value: 'media_video' },
  { title: 'P2P Direct (Прямой WebRTC DataChannel)', value: 'p2p_direct' },
  { title: 'JVB DataChannel (Colibri SCTP DataChannel)', value: 'jvb_datachannel' },
  { title: 'WebSocket (Colibri-WS Fallback)', value: 'ws' },
  { title: 'Auto (Автоматический выбор)', value: 'auto' },
]

const getEndpointPlaceholder = (protocol: ProtocolType) => {
  if (protocol === 'doh') {
    return 't1.anet-project.org'
  }
  if (protocol === 'ahttp' || protocol === 'ws' || protocol === 'wrtc') {
    return 'URL (напр. cdn / room / tunnel)'
  }
  return 'Порт (напр. 443)'
}

const serverById = computed(() => new Map(props.servers.map(server => [server.id, server])))

const syncMemberDohDsn = (member: PoolMemberFormItem) => {
  if (member.protocol !== 'doh') return
  // Если пользователь вставил полный URL с ?resolver=..., распарсим его
  if (member.doh_domain.includes('?') || member.doh_domain.includes('://')) {
    const parsed = parseDohDsn(member.doh_domain)
    member.doh_domain = parsed.domain
    if (member.doh_domain.includes('?')) {
      member.doh_resolvers = parsed.resolvers
      member.doh_arq = parsed.arq
      member.doh_dup_hs = parsed.dup_hs
      member.doh_hold_ms = parsed.hold_ms
    }
  }
  member.port_or_url = buildDohDsn({
    domain: member.doh_domain,
    resolvers: member.doh_resolvers,
    arq: member.doh_arq,
    dup_hs: member.doh_dup_hs,
    hold_ms: member.doh_hold_ms,
  })
}

const onMemberProtocolChange = (member: PoolMemberFormItem) => {
  if (member.protocol === 'doh') {
    const serverDohUrl = serverById.value.get(member.server_id)?.doh_url || ''
    const rawSource = member.port_or_url || serverDohUrl
    const parsed = parseDohDsn(rawSource)
    member.doh_domain = parsed.domain
    member.doh_resolvers = parsed.resolvers
    member.doh_arq = parsed.arq
    member.doh_dup_hs = parsed.dup_hs
    member.doh_hold_ms = parsed.hold_ms
    syncMemberDohDsn(member)
  }
}

watch(
    () => props.pool,
    (newVal) => {
      if (newVal) {
        form.value = {
          name: newVal.name,
          strategy: newVal.strategy,
          is_active: newVal.is_active,
          members: newVal.members.map(member => {
            const proto = member.protocol || 'quic'
            const serverDohUrl = serverById.value.get(member.server_id)?.doh_url || ''
            const parsedDoh = parseDohDsn(proto === 'doh' ? (member.port_or_url || serverDohUrl) : '')
            const item: PoolMemberFormItem = {
              server_id: member.server_id,
              protocol: proto,
              port_or_url: member.port_or_url || '',
              wrtc_mode: member.wrtc_mode || 'media_video',
              imap_config: { ...emptyImapConfig(), ...(member.imap_config || {}) },
              weight: member.weight || 1,
              doh_domain: parsedDoh.domain,
              doh_resolvers: parsedDoh.resolvers,
              doh_arq: parsedDoh.arq,
              doh_dup_hs: parsedDoh.dup_hs,
              doh_hold_ms: parsedDoh.hold_ms,
            }
            if (proto === 'doh') {
              syncMemberDohDsn(item)
            }
            return item
          }),
        }
      } else {
        form.value = { name: '', strategy: 'weighted', is_active: true, members: [] }
      }
    },
    { immediate: true }
)

watch(
  () => show.value,
  (isOpen) => {
    if (isOpen) {
      loadMailboxes()
    }
  },
  { immediate: true }
)

const addNode = (serverId: string) => {
  const srv = serverById.value.get(serverId)
  const parsedDoh = parseDohDsn(srv?.doh_url)
  form.value.members.push({
    server_id: serverId,
    protocol: 'quic',
    port_or_url: '',
    wrtc_mode: 'media_video',
    imap_config: emptyImapConfig(),
    weight: 1,
    doh_domain: parsedDoh.domain,
    doh_resolvers: [...defaultResolvers.value],
    doh_arq: true,
    doh_dup_hs: true,
    doh_hold_ms: 1200,
  })
}

const removeNode = (index: number) => {
  form.value.members.splice(index, 1)
}

const save = async () => {
  // Проверяем на дубликаты комбинаций сервер + протокол
  const seen = new Set<string>()
  for (const m of form.value.members) {
    const key = `${m.server_id}:${m.protocol}`
    if (seen.has(key)) {
      message.error(`Сервер "${serverById.value.get(m.server_id)?.name || m.server_id}" уже добавлен с протоколом ${m.protocol.toUpperCase()}`)
      return
    }
    seen.add(key)
    if (m.protocol === 'doh') {
      syncMemberDohDsn(m)
    }
  }

  loading.value = true
  try {
    const payload: SaveNodePoolRequest = {
      name: form.value.name.trim(),
      strategy: form.value.strategy,
      is_active: form.value.is_active,
      members: form.value.members.map(m => ({
        server_id: m.server_id,
        protocol: m.protocol,
        port_or_url: m.port_or_url?.trim() || null,
        wrtc_mode: m.protocol === 'wrtc' ? (m.wrtc_mode || 'media_video') : null,
        imap_config: m.protocol === 'imap' ? normalizeImapConfig(m.imap_config) : null,
        weight: m.weight || 1,
      })),
    }

    if (props.pool?.id) {
      await UpdatePool(props.pool.id, payload)
    } else {
      await CreatePool(payload)
    }
    emit('saved')
    show.value = false
  } catch (e: any) {
    message.error(e?.response?.data || 'Не удалось сохранить группу серверов')
  } finally {
    loading.value = false
  }
}

const close = () => {
  show.value = false
  emit('close')
}
</script>

<template>
  <v-dialog v-model="show" @update:model-value="close" max-width="780px">
    <v-card>
      <v-card-title class="text-h6 pb-4">
        {{ pool ? 'Редактировать группу серверов' : 'Создать группу серверов' }}
      </v-card-title>

      <v-card-text>
        <v-form>
          <v-text-field
              v-model="form.name"
              label="Название группы"
              placeholder="e.g. Германия - Быстрая, Обход Белых Списков"
              variant="filled"
              class="mb-3"
          />

          <v-select
              v-model="form.strategy"
              :items="strategyOptions"
              item-title="title"
              item-value="value"
              label="Стратегия распределения"
              variant="filled"
              class="mb-3"
          />

          <v-switch
              v-model="form.is_active"
              label="Активна (ВКЛ)"
              color="success"
              class="mb-2"
          />

          <div class="d-flex align-center mt-2 mb-4">
            <v-divider class="flex-grow-1" />
            <span class="mx-4 text-medium-emphasis">Сервера и протоколы ({{ form.members.length }})</span>
            <v-divider class="flex-grow-1" />
          </div>

          <div class="d-flex flex-column ga-3 mb-4">
            <v-sheet
                v-for="(member, index) in form.members"
                :key="`${member.server_id}-${index}`"
                color="surface-variant"
                rounded="lg"
                border
                class="pa-3"
            >
              <div class="d-flex align-center justify-space-between mb-2">
                <div class="d-flex align-center ga-2">
                  <v-icon icon="mdi-server" size="small" />
                  <span class="font-weight-bold">
                    {{ serverById.get(member.server_id)?.name || member.server_id }}
                  </span>
                  <span class="text-caption text-medium-emphasis">
                    ({{ serverById.get(member.server_id)?.address }})
                  </span>
                </div>
                <v-btn color="error" variant="text" size="small" icon="mdi-delete" @click="removeNode(index)" />
              </div>

              <v-row dense align="center">
                <v-col cols="12" :sm="member.protocol === 'imap' ? 9 : 4">
                  <v-select
                      v-model="member.protocol"
                      :items="protocolOptions"
                      item-title="title"
                      item-value="value"
                      label="Протокол"
                      density="compact"
                      variant="outlined"
                      hide-details
                      @update:model-value="onMemberProtocolChange(member)"
                  />
                </v-col>
                <v-col v-if="member.protocol !== 'imap'" cols="12" sm="5">
                  <v-text-field
                      v-if="member.protocol === 'doh'"
                      v-model="member.doh_domain"
                      label="Доменная зона DoH (NS)"
                      placeholder="t1.anet-project.org"
                      density="compact"
                      variant="outlined"
                      hide-details
                      @update:model-value="syncMemberDohDsn(member)"
                  />
                  <v-text-field
                      v-else
                      v-model="member.port_or_url"
                      label="Порт или URL"
                      :placeholder="getEndpointPlaceholder(member.protocol)"
                      density="compact"
                      variant="outlined"
                      hide-details
                  />
                </v-col>
                <v-col cols="12" sm="3">
                  <v-text-field
                      v-model.number="member.weight"
                      type="number"
                      label="Вес (1-10000)"
                      min="1"
                      max="10000"
                      density="compact"
                      variant="outlined"
                      hide-details
                  />
                </v-col>
                <v-col v-if="member.protocol === 'wrtc'" cols="12" class="mt-2">
                  <v-select
                      v-model="member.wrtc_mode"
                      :items="wrtcModeOptions"
                      item-title="title"
                      item-value="value"
                      label="Режим WRTC (wrtc_mode)"
                      density="compact"
                      variant="outlined"
                      hide-details
                  />
                </v-col>
                <v-col v-if="member.protocol === 'imap'" cols="12" class="mt-2">
                  <v-select
                      :model-value="getMailboxIds(member.port_or_url)"
                      :items="mailboxOptions"
                      item-title="title"
                      item-value="value"
                      label="Почтовые ящики IMAP (acc)"
                      placeholder="Выберите один или несколько ящиков из справочника"
                      multiple
                      chips
                      closable-chips
                      density="compact"
                      variant="outlined"
                      hide-details
                      @update:model-value="(val: string[]) => setMailboxIds(member, val)"
                  />
                  <v-row dense class="mt-2">
                    <v-col cols="12" sm="6">
                      <v-text-field
                          v-model.number="ensureImapConfig(member).max_batch_kb"
                          type="number"
                          label="max_batch_kb (8–512 КБ)"
                          placeholder="По умолчанию: 128"
                          persistent-placeholder
                          min="8"
                          max="512"
                          clearable
                          density="compact"
                          variant="outlined"
                          hide-details
                      />
                    </v-col>
                    <v-col cols="12" sm="6">
                      <v-text-field
                          v-model.number="ensureImapConfig(member).batch_coalesce_ms"
                          type="number"
                          label="batch_coalesce_ms (5–100 мс)"
                          placeholder="По умолчанию: 15"
                          persistent-placeholder
                          min="5"
                          max="100"
                          clearable
                          density="compact"
                          variant="outlined"
                          hide-details
                      />
                    </v-col>
                  </v-row>
                  <v-expansion-panels variant="accordion" class="mt-2">
                    <v-expansion-panel title="Расширенные параметры IMAP (пусто = дефолт клиента)">
                      <v-expansion-panel-text>
                        <v-row dense>
                          <v-col cols="12" sm="6">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).idle_active_poll_ms"
                                type="number"
                                label="idle_active_poll_ms (150–5000 мс)"
                                placeholder="400"
                                persistent-placeholder
                                min="150"
                                max="5000"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).idle_active_window_ms"
                                type="number"
                                label="idle_active_window_ms (1000–60000 мс)"
                                placeholder="5000"
                                persistent-placeholder
                                min="1000"
                                max="60000"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).idle_refresh_interval_ms"
                                type="number"
                                label="idle_refresh_interval_ms (2000–300000 мс)"
                                placeholder="10000"
                                persistent-placeholder
                                min="2000"
                                max="300000"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).expunge_batch_size"
                                type="number"
                                label="expunge_batch_size (5–200)"
                                placeholder="25"
                                persistent-placeholder
                                min="5"
                                max="200"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).expunge_idle_delay_ms"
                                type="number"
                                label="expunge_idle_delay_ms (250–30000 мс)"
                                placeholder="1500"
                                persistent-placeholder
                                min="250"
                                max="30000"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).max_inflight_batches"
                                type="number"
                                label="max_inflight_batches (5–250)"
                                placeholder="35"
                                persistent-placeholder
                                min="5"
                                max="250"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-text-field
                                v-model.number="ensureImapConfig(member).tx_queue_capacity"
                                type="number"
                                label="tx_queue_capacity (32–2048)"
                                placeholder="256"
                                persistent-placeholder
                                min="32"
                                max="2048"
                                clearable
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                          <v-col cols="12" sm="6" class="mt-2">
                            <v-select
                                v-model="ensureImapConfig(member).literal_plus_auto"
                                :items="literalPlusOptions"
                                item-title="title"
                                item-value="value"
                                label="literal_plus_auto"
                                density="compact"
                                variant="outlined"
                                hide-details
                            />
                          </v-col>
                        </v-row>
                      </v-expansion-panel-text>
                    </v-expansion-panel>
                  </v-expansion-panels>
                </v-col>

                <template v-if="member.protocol === 'doh'">
                  <v-col cols="12" class="mt-2">
                    <div class="d-flex justify-space-between align-center mb-1">
                      <span class="text-caption text-medium-emphasis">Публичные DoH-резолверы (?resolver=...)</span>
                      <v-btn
                          size="x-small"
                          variant="tonal"
                          color="primary"
                          prepend-icon="mdi-database-cog-outline"
                          @click="showResolversModal = true"
                      >
                        Настроить список в БД
                      </v-btn>
                    </div>
                    <v-combobox
                        v-model="member.doh_resolvers"
                        :items="presetResolvers"
                        placeholder="Выберите из БД или введите URL и нажмите Enter"
                        multiple
                        chips
                        closable-chips
                        density="compact"
                        variant="outlined"
                        hide-details
                        @update:model-value="syncMemberDohDsn(member)"
                    />
                  </v-col>
                  <v-col cols="12" sm="4" class="mt-2">
                    <v-checkbox
                        v-model="member.doh_arq"
                        label="ARQ (Selective Repeat)"
                        density="compact"
                        color="primary"
                        hide-details
                        @update:model-value="syncMemberDohDsn(member)"
                    />
                  </v-col>
                  <v-col cols="12" sm="4" class="mt-2">
                    <v-checkbox
                        v-model="member.doh_dup_hs"
                        label="Дублировать Handshake (dup_hs)"
                        density="compact"
                        color="primary"
                        hide-details
                        @update:model-value="syncMemberDohDsn(member)"
                    />
                  </v-col>
                  <v-col cols="12" sm="4" class="mt-2">
                    <v-text-field
                        v-model.number="member.doh_hold_ms"
                        type="number"
                        label="Long-poll (hold_ms)"
                        min="100"
                        max="5000"
                        density="compact"
                        variant="outlined"
                        hide-details
                        @update:model-value="syncMemberDohDsn(member)"
                    />
                  </v-col>
                  <v-col v-if="member.port_or_url" cols="12" class="mt-1">
                    <div class="text-caption text-medium-emphasis text-truncate">
                      DSN: <code>{{ member.port_or_url }}</code>
                    </div>
                  </v-col>
                </template>
              </v-row>
            </v-sheet>
          </div>

          <v-select
              v-if="props.servers.length"
              :model-value="null"
              :items="props.servers.map(server => ({ title: `${server.name} (${server.address})`, value: server.id }))"
              item-title="title"
              item-value="value"
              label="Добавить сервер в группу"
              placeholder="Выберите сервер из списка"
              variant="filled"
              @update:model-value="val => val && addNode(String(val))"
          />
          <v-alert v-else type="info" variant="tonal" density="compact">
            Нет доступных серверов
          </v-alert>
        </v-form>
      </v-card-text>

      <v-card-actions class="px-6 pb-4">
        <v-spacer />
        <v-btn variant="text" @click="close">Отмена</v-btn>
        <v-btn color="primary" variant="flat" :loading="loading" :disabled="!form.name.trim()" @click="save">
          Сохранить
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <DohResolversModal v-model="showResolversModal" />
</template>
