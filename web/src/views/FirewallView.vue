<script setup>
// The server firewall page: ufw's real state, a switch to turn it on or off,
// the ports opened by hand, the ports the panel's inbounds already open, and
// the SSH port the operator can move sshd to.
//
// Every change is written to a small file under the panel's data directory; a
// root helper applies it in ufw and sshd and writes back what it found. The
// page polls that report so the state it shows is the server's, not a guess.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { api } from '../lib/api.js'
import { t, notify } from '../lib/store.js'
import { relative } from '../lib/format.js'
import AntIcon from '../components/AntIcon.vue'
import Toggle from '../components/Toggle.vue'

const data = ref(null)
const loading = ref(true)
const saving = ref(false)
const sshSaving = ref(false)
const manualPort = ref('')
const manualProto = ref('tcp')
const newSSHPort = ref('')
let timer = null

const status = computed(() => data.value?.status || {})
const desired = computed(() => data.value?.desired || { enabled: false, strict: false, manual: [] })
const active = computed(() => !!status.value.active)
const ufwInstalled = computed(() => !!status.value.ufwInstalled)
const statusFound = computed(() => !!data.value?.statusFound)
const sshPorts = computed(() => status.value.sshPorts || [])
const manual = computed(() => status.value.manual || [])
const open = computed(() => status.value.open || [])
const inbounds = computed(() => status.value.inbounds || [])
const managed = computed(() => status.value.managed || [])
const sshResult = computed(() => status.value.ssh || null)
const updated = computed(() => (status.value.at ? relative(new Date(status.value.at * 1000).toISOString()) : ''))

function describeRule(r) {
  if (!r.port) return r.label || ''
  return `${r.port}/${r.proto}`
}
function isManaged(r) {
  return managed.value.some((m) => m.port === r.port && m.proto === r.proto)
}

async function load(quiet = false) {
  try {
    data.value = await api.get('/api/firewall')
  } catch (e) {
    if (!quiet) notify(e.message, 'error')
  } finally {
    loading.value = false
  }
}

async function setFirewall(patch) {
  saving.value = true
  try {
    data.value = await api.put('/api/firewall', { ...desired.value, ...patch })
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    saving.value = false
  }
}

async function addManual() {
  const port = Number(manualPort.value)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    notify(t('fw.portInvalid'), 'error')
    return
  }
  saving.value = true
  try {
    data.value = await api.post('/api/firewall/ports', { port, proto: manualProto.value })
    manualPort.value = ''
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    saving.value = false
  }
}

async function removeManual(r) {
  saving.value = true
  try {
    data.value = await api.post('/api/firewall/ports/remove', { port: r.port, proto: r.proto })
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    saving.value = false
  }
}

async function changeSSH() {
  const port = Number(newSSHPort.value)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    notify(t('fw.portInvalid'), 'error')
    return
  }
  sshSaving.value = true
  try {
    data.value = await api.post('/api/firewall/ssh', { port })
    newSSHPort.value = ''
    notify(t('fw.sshRequested', { port }))
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    sshSaving.value = false
  }
}

onMounted(() => {
  load()
  timer = setInterval(() => {
    if (document.visibilityState === 'visible') load(true)
  }, 3000)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <div class="antpage fw-page">
    <div class="acard">
      <div class="acard-head">
        <div class="aspace">
          <AntIcon name="SafetyOutlined" />
          <span>{{ t('fw.status') }}</span>
        </div>
        <button class="abtn sm" :disabled="loading" @click="load()">
          <AntIcon name="ReloadOutlined" />
          <span>{{ t('common.refresh') }}</span>
        </button>
      </div>
      <div class="acard-body">
        <div class="fw-stats">
          <div class="fw-stat">
            <div class="stat-title">{{ t('fw.state') }}</div>
            <div class="fw-state" :class="{ on: active, off: !active }">
              <span class="fw-dot"></span>
              <span>{{ active ? t('fw.on') : t('fw.off') }}</span>
            </div>
          </div>
          <div class="fw-stat">
            <div class="stat-title">{{ t('fw.sshCurrent') }}</div>
            <div class="fw-value ltr">{{ sshPorts.length ? sshPorts.join(', ') : '—' }}</div>
          </div>
          <div class="fw-stat">
            <div class="stat-title">{{ t('fw.updated') }}</div>
            <div class="fw-value">{{ updated || '—' }}</div>
          </div>
        </div>

        <div v-if="!ufwInstalled" class="aalert warning fw-alert">
          <AntIcon name="WarningOutlined" />
          <div class="aalert-body">{{ t('fw.notInstalled') }}</div>
        </div>
        <div v-else-if="!statusFound" class="aalert info fw-alert">
          <AntIcon name="InfoCircleOutlined" />
          <div class="aalert-body">{{ t('fw.helperMissing') }}</div>
        </div>
        <div v-if="status.error" class="aalert error fw-alert">
          <AntIcon name="CloseCircleFilled" />
          <div class="aalert-body">{{ status.error }}</div>
        </div>

        <div class="fw-line">
          <div>
            <div class="fw-label">{{ t('fw.toggle') }}</div>
            <div class="fw-hint">{{ t('fw.toggleHint') }}</div>
          </div>
          <Toggle :model-value="active" :loading="saving" :label="t('fw.toggle')" @update:model-value="(v) => setFirewall({ enabled: v })" />
        </div>
        <div class="fw-line">
          <div>
            <div class="fw-label">{{ t('fw.strict') }}</div>
            <div class="fw-hint">{{ t('fw.strictHint') }}</div>
          </div>
          <Toggle :model-value="!!desired.strict" :loading="saving" :label="t('fw.strict')" @update:model-value="(v) => setFirewall({ enabled: desired.enabled, strict: v })" />
        </div>
      </div>
    </div>

    <div class="acard">
      <div class="acard-head">
        <div class="aspace">
          <AntIcon name="KeyOutlined" />
          <span>{{ t('fw.ssh') }}</span>
        </div>
      </div>
      <div class="acard-body">
        <div v-if="sshResult && sshResult.error" class="aalert error fw-alert">
          <AntIcon name="CloseCircleFilled" />
          <div class="aalert-body">{{ t('fw.sshFailed') }}: {{ sshResult.error }}</div>
        </div>
        <div v-else-if="sshResult && sshResult.applied" class="aalert success fw-alert">
          <AntIcon name="CheckCircleFilled" />
          <div class="aalert-body">{{ t('fw.sshApplied', { port: sshResult.port }) }}</div>
        </div>
        <div class="fw-ssh-row">
          <div>
            <div class="fw-label">{{ t('fw.sshCurrent') }}</div>
            <div class="fw-value ltr">{{ sshPorts.length ? sshPorts.join(', ') : '—' }}</div>
          </div>
          <label class="ainput number fw-port-input">
            <input v-model="newSSHPort" type="number" min="1" max="65535" class="ltr" :placeholder="t('fw.sshNew')" :aria-label="t('fw.sshNew')" />
          </label>
          <button class="abtn primary" :disabled="sshSaving || !newSSHPort" @click="changeSSH">
            <AntIcon name="SwapOutlined" />
            <span>{{ t('fw.sshChange') }}</span>
          </button>
        </div>
        <p class="fw-hint">{{ t('fw.sshHint') }}</p>
      </div>
    </div>

    <div class="acard">
      <div class="acard-head">
        <div class="aspace">
          <AntIcon name="PlusOutlined" />
          <span>{{ t('fw.manual') }}</span>
        </div>
      </div>
      <div class="acard-body">
        <div class="fw-add-row">
          <label class="ainput number fw-port-input">
            <input v-model="manualPort" type="number" min="1" max="65535" class="ltr" :placeholder="t('fw.port')" :aria-label="t('fw.port')" @keyup.enter="addManual" />
          </label>
          <label class="aselect fw-proto-select">
            <select v-model="manualProto" :aria-label="t('fw.proto')">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </label>
          <button class="abtn primary" :disabled="saving || !manualPort" @click="addManual">
            <AntIcon name="PlusOutlined" />
            <span>{{ t('fw.add') }}</span>
          </button>
        </div>
        <div v-if="!manual.length" class="fw-empty">{{ t('fw.none') }}</div>
        <div v-else class="fw-chips">
          <span v-for="r in manual" :key="r.proto + r.port" class="fw-chip">
            <span class="ltr">{{ describeRule(r) }}</span>
            <button type="button" :aria-label="t('fw.remove')" @click="removeManual(r)">
              <AntIcon name="CloseOutlined" />
            </button>
          </span>
        </div>
      </div>
    </div>

    <div class="acard">
      <div class="acard-head">
        <div class="aspace">
          <AntIcon name="GlobalOutlined" />
          <span>{{ t('fw.open') }}</span>
        </div>
      </div>
      <div class="acard-body">
        <div class="fw-section-title">{{ t('fw.inbounds') }}</div>
        <div v-if="!inbounds.length" class="fw-empty">{{ t('fw.none') }}</div>
        <div v-else class="fw-chips">
          <span v-for="r in inbounds" :key="'in' + r.proto + r.port" class="fw-chip static ltr">{{ describeRule(r) }}</span>
        </div>

        <div class="fw-section-title">{{ t('fw.openNow') }}</div>
        <div v-if="!open.length" class="fw-empty">{{ t('fw.none') }}</div>
        <div v-else class="fw-chips">
          <span v-for="r in open" :key="'o' + r.proto + r.port + r.label" class="fw-chip static ltr" :class="{ mine: isManaged(r) }">
            {{ describeRule(r) }}
          </span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.fw-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.fw-stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}
.fw-stat {
  padding: 12px 14px;
  border: 1px solid var(--line-soft);
  border-radius: 10px;
  background: var(--fill-quaternary);
}
.fw-state {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-top: 4px;
  font-size: 18px;
  font-weight: 600;
}
.fw-state.on { color: var(--ok); }
.fw-state.off { color: var(--bad); }
.fw-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 10px currentColor;
}
.fw-value {
  margin-top: 4px;
  font-size: 18px;
  font-weight: 600;
  color: var(--ink);
}
.fw-alert { margin-bottom: 14px; }
.fw-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 0;
  border-top: 1px solid var(--line-soft);
}
.fw-label { font-weight: 600; color: var(--ink); }
.fw-hint { margin: 2px 0 0; font-size: 13px; color: var(--muted); line-height: 1.6; }
.fw-ssh-row,
.fw-add-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.fw-ssh-row { justify-content: space-between; }
.fw-port-input { width: 140px; }
.fw-proto-select { width: 110px; }
.fw-section-title {
  margin: 18px 0 8px;
  font-size: 13px;
  font-weight: 600;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.4px;
}
.fw-section-title:first-child { margin-top: 0; }
.fw-empty { color: var(--faint); font-size: 13px; }
.fw-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.fw-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--accent-line);
  background: var(--accent-soft);
  color: var(--accent-text);
  font-size: 13px;
  font-weight: 600;
}
.fw-chip.static { padding: 4px 12px; }
.fw-chip.mine { border-color: var(--tag-green-line); background: var(--tag-green-bg); color: var(--tag-green-ink); }
.fw-chip button {
  display: inline-flex;
  align-items: center;
  padding: 0;
  border: 0;
  background: transparent;
  color: inherit;
  cursor: pointer;
  font-size: 11px;
}
</style>
