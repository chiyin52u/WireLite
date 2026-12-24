<template>
  <div v-if="!authed" class="login">
    <div class="modal">
      <div class="brand" style="padding-bottom:16px">
        <img src="/logo.png" alt="WireLite" />
        <span>WireLite<small>管理员登录</small></span>
      </div>
      <div class="field">
        <label>管理员密码</label>
        <input v-model="password" type="password" placeholder="请输入管理员密码" @keyup.enter="doLogin" />
      </div>
      <button class="btn primary" style="width:100%;margin-top:14px" @click="doLogin">登录</button>
      <p v-if="error" class="note">{{ error }}</p>
    </div>
  </div>

  <div v-else class="app">
    <aside class="side">
      <div class="brand">
        <img src="/logo.png" alt="WireLite" />
        <span>WireLite<small>WireGuard Manager</small></span>
      </div>
      <nav class="nav">
        <button :class="{ active: view === 'peers' }" @click="view = 'peers'">客户端管理</button>
        <button :class="{ active: view === 'traffic' }" @click="openTraffic">流量统计</button>
        <button :class="{ active: view === 'settings' }" @click="openSettings">基础设置</button>
      </nav>
    </aside>
    <main class="main">
      <header class="top">
        <span>WireLite / <b>{{ titles[view] }}</b></span>
        <span class="state" :class="wg.exists ? 'on' : 'off'">
          {{ wg.exists ? "● WireGuard 服务运行中" : "● WireGuard 接口未检测到" }}
        </span>
      </header>
      <div class="content">
        <section v-if="view === 'peers'">
          <div class="head">
            <div>
              <h1>客户端管理</h1>
              <p>创建客户端、管理连接状态、查看配置并扫码导入。</p>
            </div>
            <button class="btn primary" @click="openAdd">＋ 添加客户端</button>
          </div>
          <div class="panel">
            <div class="panelhead">
              <h3>客户端列表 <small style="color:var(--m)">{{ clients.length }} 个</small></h3>
              <input class="search" v-model="query" placeholder="搜索名称或 IP" />
            </div>
            <div class="wrap">
              <table>
                <thead>
                  <tr>
                    <th>客户端</th>
                    <th>VPN 地址</th>
                    <th>状态</th>
                    <th>最近握手</th>
                    <th>上传 / 下载</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="item in filtered" :key="item.id">
                    <td>
                      <div class="peer">
                        <div class="peericon">⌘</div>
                        <div><b>{{ item.name }}</b><small>{{ item.enabled ? "WireGuard Peer" : "已禁用" }}</small></div>
                      </div>
                    </td>
                    <td>{{ item.address }}</td>
                    <td><span class="badge" :class="item.online ? 'online' : 'offline'">{{ item.online ? "● 在线" : "● 离线" }}</span></td>
                    <td>{{ formatHandshake(item.last_handshake) }}</td>
                    <td>{{ formatBytes(item.upload_bytes) }} / {{ formatBytes(item.download_bytes) }}</td>
                    <td>
                      <div class="act">
                        <button @click="showConfig(item)">配置</button>
                        <button @click="toggle(item)">{{ item.enabled ? "禁用" : "启用" }}</button>
                        <button @click="removeClient(item)">删除</button>
                      </div>
                    </td>
                  </tr>
                  <tr v-if="!filtered.length"><td colspan="6">没有匹配的客户端</td></tr>
                </tbody>
              </table>
            </div>
          </div>
          <p class="note">在线状态按最近握手时间判断，超过 3 分钟视为离线。</p>
        </section>

        <section v-else-if="view === 'traffic'">
          <div class="head">
            <div>
              <h1>流量统计</h1>
              <p>查看服务器及客户端上传、下载流量。</p>
            </div>
            <button class="btn" @click="refreshTraffic">刷新</button>
          </div>
          <div class="metrics">
            <div class="metric"><label>累计上传</label><strong>{{ formatBytes(traffic.upload_bytes) }}</strong></div>
            <div class="metric"><label>累计下载</label><strong>{{ formatBytes(traffic.download_bytes) }}</strong></div>
            <div class="metric"><label>在线客户端</label><strong>{{ traffic.online_clients }}</strong></div>
          </div>
          <div class="chart">
            <div class="panelhead" style="padding:0 0 12px;border:0">
              <b>流量趋势</b>
              <span style="font-size:11px;color:var(--m)">最近 24 小时 · 上行 / 下行</span>
            </div>
            <div ref="chartEl" class="chartbox"></div>
          </div>
          <div class="panel" style="margin-top:15px">
            <div class="panelhead"><h3>客户端流量</h3></div>
            <div class="wrap">
              <table>
                <thead><tr><th>客户端</th><th>上传</th><th>下载</th></tr></thead>
                <tbody>
                  <tr v-for="item in traffic.clients" :key="item.id">
                    <td>{{ item.name }}</td>
                    <td>{{ formatBytes(item.upload_bytes) }}</td>
                    <td>{{ formatBytes(item.download_bytes) }}</td>
                  </tr>
                  <tr v-if="!traffic.clients.length"><td colspan="3">暂无客户端流量</td></tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section v-else>
          <div class="head">
            <div>
              <h1>基础设置</h1>
              <p>配置 WireGuard 接口及客户端默认参数。</p>
            </div>
            <button class="btn primary" @click="saveSettings">保存设置</button>
          </div>
          <div class="settings">
            <div class="fields">
              <div class="field"><label>接口名称</label><input v-model="settings.interface" /></div>
              <div class="field"><label>监听端口 UDP</label><input v-model.number="settings.listen_port" /></div>
              <div class="field"><label>VPN 地址段</label><input v-model="settings.network" /></div>
              <div class="field"><label>公网 IP / 域名</label><input v-model="settings.endpoint" /></div>
              <div class="field"><label>客户端 DNS</label><input v-model="settings.dns" /></div>
              <div class="field">
                <label>客户端路由</label>
                <select v-model="settings.allowed_ips">
                  <option value="0.0.0.0/0">0.0.0.0/0（全部流量）</option>
                  <option :value="settings.network">{{ settings.network }}（仅 VPN 网段）</option>
                </select>
              </div>
            </div>
            <p class="note">修改网络参数前会备份当前 WireGuard 配置。已有客户端地址必须仍属于新的 VPN 地址段。</p>
          </div>
        </section>
      </div>
    </main>
  </div>

  <div v-if="modal" class="modalbg" @click.self="closeModal">
    <div class="modal">
      <div class="modalhead">
        <h3>{{ modal === "add" ? "添加客户端" : "客户端配置" }}</h3>
        <button class="close" @click="closeModal">×</button>
      </div>
      <div v-if="modal === 'add'">
        <div class="field"><label>客户端名称</label><input v-model="newName" placeholder="例如：My-Windows-PC" /></div>
        <button class="btn primary" style="width:100%;margin-top:12px" @click="createClient">创建客户端</button>
      </div>
      <div v-else>
        <div class="qr"><img v-if="qrUrl" :src="qrUrl" alt="配置二维码" /></div>
        <pre class="config">{{ configText }}</pre>
        <div class="modalactions">
          <button class="btn" @click="copyConfig">复制配置</button>
          <button class="btn primary" @click="downloadConfig">下载 .conf</button>
        </div>
      </div>
    </div>
  </div>
  <div v-if="toastText" class="toast">{{ toastText }}</div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, reactive, ref } from "vue";
import * as echarts from "echarts";
import { api, authorizedBlob, getToken, login, setToken } from "./api";

const titles = { peers: "客户端管理", traffic: "流量统计", settings: "基础设置" };
const authed = ref(!!getToken());
const password = ref("");
const error = ref("");
const view = ref("peers");
const clients = ref([]);
const query = ref("");
const wg = reactive({ exists: false });
const traffic = reactive({ upload_bytes: 0, download_bytes: 0, online_clients: 0, clients: [], history: [] });
const settings = reactive({
  interface: "wg0",
  listen_port: 51820,
  network: "10.8.0.0/24",
  endpoint: "",
  dns: "1.1.1.1",
  allowed_ips: "0.0.0.0/0",
});
const modal = ref("");
const newName = ref("");
const selected = ref(null);
const configText = ref("");
const qrUrl = ref("");
const toastText = ref("");
const chartEl = ref(null);
let chart;
let timer;

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase();
  return clients.value.filter((item) => `${item.name}${item.address}`.toLowerCase().includes(q));
});

function toast(text) {
  toastText.value = text;
  setTimeout(() => { toastText.value = ""; }, 1900);
}

function formatBytes(value) {
  const n = Number(value || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

function formatHandshake(value) {
  if (!value) return "从未连接";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "从未连接";
  return date.toLocaleString();
}

async function doLogin() {
  error.value = "";
  try {
    await login(password.value);
    authed.value = true;
    await refreshAll();
  } catch (err) {
    error.value = err.message === "unauthorized" ? "密码错误" : err.message;
  }
}

async function refreshStatus() {
  Object.assign(wg, await api("/api/wireguard/status"));
}

async function refreshClients() {
  const data = await api("/api/clients");
  clients.value = data.items || [];
}

async function refreshTraffic() {
  const data = await api("/api/traffic/collect", { method: "POST" });
  Object.assign(traffic, data);
  await nextTick();
  renderChart();
  toast("统计数据已刷新");
}

async function openTraffic() {
  view.value = "traffic";
  const data = await api("/api/traffic");
  Object.assign(traffic, data);
  await nextTick();
  renderChart();
}

async function openSettings() {
  view.value = "settings";
  Object.assign(settings, await api("/api/settings"));
}

async function refreshAll() {
  try {
    await Promise.all([refreshStatus(), refreshClients()]);
  } catch (err) {
    if (err.message === "unauthorized") authed.value = false;
  }
}

function openAdd() {
  modal.value = "add";
  newName.value = "";
}

function closeModal() {
  modal.value = "";
  if (qrUrl.value) URL.revokeObjectURL(qrUrl.value);
  qrUrl.value = "";
}

async function createClient() {
  if (!newName.value.trim()) return toast("请输入客户端名称");
  try {
    const created = await api("/api/clients", { method: "POST", body: JSON.stringify({ name: newName.value.trim() }) });
    await refreshClients();
    await showConfig(created);
  } catch (err) {
    toast(err.message);
  }
}

async function showConfig(item) {
  selected.value = item;
  modal.value = "config";
  const data = await api(`/api/clients/${item.id}/config`);
  configText.value = data.config;
  const blob = await authorizedBlob(`/api/clients/${item.id}/qrcode`);
  if (qrUrl.value) URL.revokeObjectURL(qrUrl.value);
  qrUrl.value = URL.createObjectURL(blob);
}

async function toggle(item) {
  const path = item.enabled ? "disable" : "enable";
  await api(`/api/clients/${item.id}/${path}`, { method: "POST" });
  await refreshClients();
  toast(item.enabled ? "客户端已禁用" : "客户端已启用");
}

async function removeClient(item) {
  if (!confirm("确定删除客户端？")) return;
  await api(`/api/clients/${item.id}`, { method: "DELETE" });
  await refreshClients();
  toast("已删除");
}

async function copyConfig() {
  try {
    await navigator.clipboard.writeText(configText.value);
    toast("已复制");
  } catch {
    toast("复制失败");
  }
}

async function downloadConfig() {
  const blob = await authorizedBlob(`/api/clients/${selected.value.id}/config.conf`);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `${selected.value.name}.conf`;
  link.click();
  URL.revokeObjectURL(link.href);
}

async function saveSettings() {
  try {
    Object.assign(settings, await api("/api/settings", { method: "PUT", body: JSON.stringify(settings) }));
    await refreshStatus();
    toast("设置已保存");
  } catch (err) {
    toast(err.message);
  }
}

function renderChart() {
  if (!chartEl.value) return;
  if (!chart) chart = echarts.init(chartEl.value);
  const history = traffic.history || [];
  chart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    grid: { left: 40, right: 16, top: 20, bottom: 28 },
    xAxis: {
      type: "category",
      data: history.map((item) => new Date(item.sampled_at).toLocaleTimeString()),
      axisLabel: { color: "#91a2b8" },
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#91a2b8", formatter: (value) => formatBytes(value) },
      splitLine: { lineStyle: { color: "#26364b" } },
    },
    series: [
      { name: "上传", type: "line", smooth: true, data: history.map((item) => item.upload_bytes), color: "#55c7d5" },
      { name: "下载", type: "line", smooth: true, data: history.map((item) => item.download_bytes), color: "#568ff0" },
    ],
  });
}

onMounted(async () => {
  if (authed.value) await refreshAll();
  timer = setInterval(() => {
    if (authed.value && view.value === "peers") refreshAll();
  }, 15000);
});

onUnmounted(() => {
  clearInterval(timer);
  if (chart) chart.dispose();
});
</script>
