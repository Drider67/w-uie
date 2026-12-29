<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../lib/api.js'
import { t, notify } from '../lib/store.js'
import Toggle from '../components/Toggle.vue'

const data = ref(null)
const form = ref(null)
const busy = ref(false)
const themes = ['ink', 'paper', 'bloom', 'custom']
async function sync(save = false) {
  busy.value = true
  try {
    data.value = save ? await api.put('/api/standalone', form.value) : await api.get('/api/standalone')
    form.value = { ...data.value.config }
    if (save) notify(t('admins.saved'), 'success')
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    busy.value = false
  }
}
async function upload(event) {
  const file = event.target.files[0]
  if (!file) return
  if (file.size > 131072 || !/\.html?$/i.test(file.name)) {
    event.target.value = ''
    notify(t('svc.upload'), 'error')
    return
  }
  form.value.html = await file.text()
}
function state(key) {
  return data.value[key] ? t('overview.running') : t('overview.stopped')
}
onMounted(() => sync())
</script>

<template>
  <form class="antpage services" @submit.prevent="sync(true)">
    <header>
      <h2>{{ t('nav.services') }}</h2>
      <button type="button" class="abtn" :disabled="busy" @click="sync()">{{ t('action.refresh') }}</button>
      <button class="abtn primary" :disabled="busy || !form">{{ t('action.save') }}</button>
    </header>
    <template v-if="form">
      <p>{{ t('svc.note') }}</p>
      <p v-if="data.error" role="alert">{{ data.error }}</p>
      <div class="pair">
        <section class="acard">
          <header class="acard-head"><b>Mieru</b><span :class="{ live: data.mieru }">{{ state('mieru') }}</span><Toggle v-model="form.mieru" label="Mieru" @update:model-value="v => { if (!v) form.dns = false }" /></header>
          <div class="acard-body fields">
            <label>{{ t('eng.port') }}<input v-model.number="form.port" type="number" min="1025" max="65535" :required="form.mieru" /></label>
            <label>TCP / UDP<select v-model="form.transport" :disabled="form.dns"><option>TCP</option><option>UDP</option></select></label>
            <label class="wide"><Toggle v-model="form.clients" :label="t('svc.clients')" /></label>
            <label v-if="form.clients" class="wide">{{ t('svc.host') }}<input v-model.trim="form.host" dir="ltr" placeholder="server.example.com or 1.2.3.4" :required="form.mieru && form.clients" /></label>
            <template v-else>
              <label>{{ t('admins.username') }}<input v-model="form.user" dir="ltr" autocomplete="off" :required="form.mieru" /></label>
              <label>{{ t('admins.password') }}<input v-model="form.password" type="password" autocomplete="new-password" minlength="12" :placeholder="data.hasPassword ? '••••••••••••' : '12–128'" :required="form.mieru && !data.hasPassword" /></label>
            </template>
          </div>
        </section>
        <section class="acard">
          <header class="acard-head"><b>DNSTT</b><span :class="{ live: data.dns }">{{ state('dns') }}</span><Toggle v-model="form.dns" label="DNSTT" :disabled="!form.mieru || form.transport !== 'TCP'" /></header>
          <div class="acard-body fields">
            <label>{{ t('routing.match.domain') }}<input v-model.trim="form.zone" dir="ltr" placeholder="t.example.com" :required="form.dns" /></label>
            <label>UDP<input v-model.number="form.dnsPort" type="number" min="1" max="65535" :required="form.dns" /></label>
            <label v-if="data.publicKey" class="wide">{{ t('interface.publicKey') }}<input readonly dir="ltr" :value="data.publicKey" @click="$event.target.select()" /></label>
          </div>
        </section>
      </div>
      <section class="acard">
        <header class="acard-head"><b>{{ t('svc.site') }} · HTTP :80</b><span :class="{ live: data.site }">{{ state('site') }}</span><Toggle v-model="form.site" :label="t('svc.site')" /></header>
        <div class="acard-body fields">
          <label class="wide">{{ t('routing.match.domain') }}<input v-model.trim="form.domain" dir="ltr" placeholder="example.com" :required="form.site" /></label>
          <div class="themes wide">
            <button v-for="theme in themes" :key="theme" type="button" :class="theme" :aria-pressed="form.theme === theme" @click="form.theme = theme">{{ theme === 'custom' ? '+ HTML' : theme }}</button>
          </div>
          <label v-if="form.theme === 'custom'" class="wide">{{ t('svc.upload') }}<input type="file" accept=".html,.htm" @change="upload" /><textarea v-model="form.html" rows="6" dir="ltr" :required="form.site" /></label>
          <label v-else class="wide">{{ t('svc.content') }}<input v-model="form.title" dir="auto" /><textarea v-model="form.text" dir="auto" rows="4" /></label>
        </div>
      </section>
    </template>
  </form>
</template>

<style scoped>
.services,.fields,label,.pair,.themes { display:grid; gap:16px; min-width:0 }
.pair,.fields { grid-template-columns:repeat(2,minmax(0,1fr)) }
header { display:flex;align-items:center;gap:12px;flex-wrap:wrap }
h2,b { margin:0; margin-inline-end:auto }
span { font-size:12px }
.live { color:var(--accent-text) }
[role=alert] { color:#e66a72 }
label { gap:7px; font-size:13px }
input,select,textarea,.themes button { min-width:0;width:100%;border:1px solid var(--line);border-radius:9px;background:var(--surface-2);color:var(--ink);padding:10px;font:inherit }
.wide { grid-column:1/-1 }
.themes { grid-template-columns:repeat(4,1fr) }
.themes button { height:90px;cursor:pointer;text-transform:capitalize;font-size:18px }
.themes .ink { background:#10192d;color:#44dcc5 }
.themes .paper { background:#fcf6eb;color:#332f28;font-family:Georgia,serif }
.themes .bloom { background:linear-gradient(135deg,#dfd6ff,#ffddca);color:#291d4c }
.themes [aria-pressed=true] { outline:2px solid var(--accent);outline-offset:3px }
@media(max-width:900px){.pair {grid-template-columns:1fr}.themes{grid-template-columns:1fr 1fr}}
</style>
