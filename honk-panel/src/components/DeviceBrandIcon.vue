<script setup>
import { computed } from 'vue'

const props = defineProps({
  brand: { type: String, default: '' },
  deviceType: { type: String, default: 'device' },
  size: { type: Number, default: 18 },
})

const b = computed(() => String(props.brand || '').trim().toLowerCase())
const dt = computed(() => String(props.deviceType || 'device').trim().toLowerCase())
</script>

<template>
  <span class="dev-brand-ico" :class="b ? `brand-${b}` : `type-${dt}`" aria-hidden="true">
    <!-- Apple -->
    <svg v-if="b === 'apple'" viewBox="0 0 24 24" :width="size" :height="size" fill="currentColor">
      <path d="M16.365 12.44c-.022-2.167 1.77-3.214 1.85-3.264-1.01-1.477-2.58-1.674-3.136-1.696-1.32-.134-2.596.79-3.268.79-.684 0-1.72-.774-2.832-.752-1.45.022-2.796.854-3.542 2.152-1.524 2.64-.388 6.538 1.078 8.678.724 1.048 1.58 2.222 2.704 2.18 1.094-.044 1.504-.7 2.824-.7 1.312 0 1.686.7 2.834.676 1.174-.02 1.914-1.058 2.624-2.11.838-1.216 1.18-2.404 1.198-2.466-.026-.012-2.31-.886-2.334-3.488zM14.23 5.998c.596-.732 1.002-1.74.892-2.758-.862.036-1.922.584-2.536 1.304-.544.634-1.028 1.666-.902 2.66.964.074 1.95-.484 2.546-1.206z" />
    </svg>

    <!-- Windows -->
    <svg v-else-if="b === 'windows'" viewBox="0 0 24 24" :width="size" :height="size" fill="#0ea5e9">
      <path d="M3 5.45 10.65 4.4v7.15H3V5.45zm8.65-1.18L21 3v8.55h-9.35V4.27zM3 12.45h7.65v7.15L3 18.55v-6.1zm8.65 0H21V21l-9.35-1.28v-7.27z" />
    </svg>

    <!-- Xiaomi -->
    <svg v-else-if="b === 'xiaomi'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2" y="2" width="20" height="20" rx="6" fill="#ff6900" />
      <path d="M6.5 16.5v-8h5.2c1.2 0 2 .8 2 2v6h-2v-5.6c0-.3-.2-.5-.5-.5H8.5v6.1h-2zm3.4 0v-4.2h1.6v4.2H9.9zm5.6 0v-8h2v8h-2z" fill="#fff" />
    </svg>

    <!-- Huawei -->
    <svg v-else-if="b === 'huawei'" viewBox="0 0 24 24" :width="size" :height="size" fill="#e11d48">
      <path d="M12 13.8c-.7-3.4-2.5-6.9-4.7-8.7-1.1.7-1.6 2.1-1.3 3.7.4 2.2 2.9 4.5 6 5zm0 0c.7-3.4 2.5-6.9 4.7-8.7 1.1.7 1.6 2.1 1.3 3.7-.4 2.2-2.9 4.5-6 5zm-.8 1.1C7.8 14 4.4 11.9 3 9.7c-.7 1.1-.6 2.6.4 3.8 1.4 1.6 4.5 2.1 7.8 1.4zm1.6 0c3.4-.9 6.8-3 8.2-5.2.7 1.1.6 2.6-.4 3.8-1.4 1.6-4.5 2.1-7.8 1.4zm-1.4 1.3c-2.8.5-5.7 1.4-7.1 2.7.5.9 1.6 1.4 2.9 1.3 1.7-.1 3.3-1.7 4.2-4zm1.2 0c2.8.5 5.7 1.4 7.1 2.7-.5.9-1.6 1.4-2.9 1.3-1.7-.1-3.3-1.7-4.2-4z" />
    </svg>

    <!-- Honor -->
    <svg v-else-if="b === 'honor'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#honorGrad)" />
      <defs>
        <linearGradient id="honorGrad" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#38bdf8" />
          <stop offset="55%" stop-color="#6366f1" />
          <stop offset="100%" stop-color="#ec4899" />
        </linearGradient>
      </defs>
      <path d="M7.5 6.8v10.4h2.2v-4.2h4.6v4.2h2.2V6.8h-2.2v4.1H9.7V6.8H7.5z" fill="#fff" />
    </svg>

    <!-- MikroTik RouterOS -->
    <svg v-else-if="b === 'mikrotik'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2" y="2" width="20" height="20" rx="5" fill="#1e293b" stroke="#38bdf8" stroke-width="1.3" />
      <path d="M5.6 16.5V7.8l3.7 4.9 3.7-4.9v8.7h-2v-5.2L9.3 13.7 7.6 11.3v5.2h-2zm9.4 0V7.8h3.4v1.8h-1.4v6.9H15z" fill="#e2ebf0" />
    </svg>

    <!-- H3C -->
    <svg v-else-if="b === 'h3c'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2" y="4" width="20" height="16" rx="4" fill="#dc2626" />
      <text x="12" y="14.8" text-anchor="middle" fill="#fff" font-size="8.2" font-weight="800" font-family="system-ui, sans-serif">H3C</text>
    </svg>

    <!-- Debian -->
    <svg v-else-if="b === 'debian'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="#d70a53" stroke-width="2" stroke-linecap="round">
      <path d="M12.2 15.6c-1.8.2-3.3-.9-3.5-2.6-.2-2 1.4-3.7 3.5-3.7 2.4 0 4.2 1.9 4.2 4.3 0 3.2-2.7 5.6-6 5.4-3.9-.2-6.8-3.6-6.6-7.6.2-4.6 4.1-8 8.7-7.8 4.2.2 7.5 3.6 7.5 7.8" />
    </svg>

    <!-- Ubuntu -->
    <svg v-else-if="b === 'ubuntu'" viewBox="0 0 24 24" :width="size" :height="size">
      <circle cx="12" cy="12" r="9.5" fill="#e95420" />
      <circle cx="12" cy="12" r="4.2" fill="none" stroke="#fff" stroke-width="1.8" />
      <circle cx="12" cy="5.8" r="1.4" fill="#fff" />
      <circle cx="6.6" cy="15.1" r="1.4" fill="#fff" />
      <circle cx="17.4" cy="15.1" r="1.4" fill="#fff" />
    </svg>

    <!-- FreeBSD -->
    <svg v-else-if="b === 'freebsd'" viewBox="0 0 24 24" :width="size" :height="size">
      <circle cx="12" cy="12.5" r="7.5" fill="#ab2b28" />
      <path d="M5.2 7.5 8.5 5l1.6 3.5M18.8 7.5 15.5 5l-1.6 3.5" fill="#ab2b28" />
      <circle cx="9.6" cy="12" r="1.1" fill="#fff" />
      <circle cx="14.4" cy="12" r="1.1" fill="#fff" />
    </svg>

    <!-- Managed Switch -->
    <svg v-else-if="b === 'switch'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="#38bdf8" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <rect x="2.5" y="7" width="19" height="10" rx="2.2" />
      <path d="M6 10.5v3M9.5 10.5v3M13 10.5v3M16.5 12h1.5" />
    </svg>

    <!-- OpenWrt / iKuai -->
    <svg v-else-if="b === 'openwrt' || b === 'ikuai'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2" y="2" width="20" height="20" rx="5" :fill="b === 'openwrt' ? '#0284c7' : '#2563eb'" />
      <path d="M6.5 11.5a7.5 7.5 0 0 1 11 0M9 14a4.2 4.2 0 0 1 6 0M12 16.8h.01" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" />
    </svg>

    <!-- Samsung -->
    <svg v-else-if="b === 'samsung'" viewBox="0 0 24 24" :width="size" :height="size">
      <ellipse cx="12" cy="12" rx="10" ry="6" transform="rotate(-14 12 12)" fill="#2563eb" />
      <text x="12" y="14.5" text-anchor="middle" fill="#fff" font-size="6.4" font-weight="700" font-family="system-ui, sans-serif">SAM</text>
    </svg>

    <!-- OPPO / OnePlus -->
    <svg v-else-if="b === 'oppo'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="2.5" y="5.5" width="19" height="13" rx="6.5" fill="none" stroke="#16a34a" stroke-width="2.2" />
      <circle cx="12" cy="12" r="2.8" fill="#16a34a" />
    </svg>

    <!-- vivo -->
    <svg v-else-if="b === 'vivo'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="#4f6ef7" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
      <path d="M5 7l7 11 7-11" />
    </svg>

    <!-- Android -->
    <svg v-else-if="b === 'android'" viewBox="0 0 24 24" :width="size" :height="size" fill="#3ddc84">
      <path d="M17.6 11.48 19.44 8.3a.42.42 0 1 0-.72-.42l-1.88 3.24a10.4 10.4 0 0 0-9.68 0L5.28 7.88a.42.42 0 1 0-.72.42l1.84 3.18A9.62 9.62 0 0 0 2 19h20a9.62 9.62 0 0 0-4.4-7.52zM7.5 16a1 1 0 1 1 0-2 1 1 0 0 1 0 2zm9 0a1 1 0 1 1 0-2 1 1 0 0 1 0 2z" />
    </svg>

    <!-- Google -->
    <svg v-else-if="b === 'google'" viewBox="0 0 24 24" :width="size" :height="size">
      <path fill="#4285f4" d="M21.35 11.1h-9.17v2.73h5.38c-.24 1.38-1.44 3.92-5.38 3.92-3.24 0-5.88-2.68-5.88-5.98s2.64-5.98 5.88-5.98c1.85 0 3.08.79 3.79 1.47l2.58-2.49C16.91 3.23 14.76 2.3 12.18 2.3 6.83 2.3 2.5 6.63 2.5 12s4.33 9.7 9.68 9.7c5.59 0 9.3-3.93 9.3-9.46 0-.64-.07-1.13-.13-1.14z" />
    </svg>

    <!-- VMware -->
    <svg v-else-if="b === 'vmware'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="#0091da" stroke-width="2.1" stroke-linejoin="round">
      <rect x="3" y="3" width="11" height="11" rx="2.5" />
      <rect x="10" y="10" width="11" height="11" rx="2.5" stroke="#38bdf8" />
    </svg>

    <!-- Proxmox / KVM -->
    <svg v-else-if="b === 'proxmox'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="#e57000" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
      <path d="M5 6l5 6-5 6M19 6l-5 6 5 6" />
    </svg>

    <!-- Docker -->
    <svg v-else-if="b === 'docker'" viewBox="0 0 24 24" :width="size" :height="size" fill="#2496ed">
      <path d="M13 6h2.2v2.2H13V6zm-2.8 0h2.2v2.2h-2.2V6zm-2.8 2.8h2.2V11H7.4V8.8zm2.8 0h2.2V11h-2.2V8.8zm2.8 0h2.2V11H13V8.8zm2.8 0H18V11h-2.2V8.8zM4.6 8.8h2.2V11H4.6V8.8zm16.6 3c-.5-.3-1.6-.4-2.4-.2-.2-1-.8-1.8-1.5-2.3l-.3-.2-.2.3c-.4.7-.5 1.8-.1 2.7-.4.2-1.1.5-2.1.5H2.8c-.3 1.7.2 4 1.6 5.4 1.3 1.3 3.2 2 5.7 2 5.4 0 9.4-2.5 11.2-7 .8 0 2.4 0 3.2-1.5l.1-.2-.4-.5z" />
    </svg>

    <!-- Synology -->
    <svg v-else-if="b === 'synology'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="3" y="3" width="18" height="18" rx="4" fill="#0067e6" />
      <path d="M15.2 8.7c0-.7-.8-1.2-2.2-1.2-1.3 0-2.1.4-2.1 1.1 0 .6.6.9 2.2 1.2 2.5.4 4.1 1.1 4.1 2.9 0 1.9-1.6 3.1-4.3 3.1-2.5 0-4.2-1-4.3-2.9h2.2c.1.8.9 1.2 2.2 1.2 1.3 0 2.1-.4 2.1-1.2 0-.7-.6-1-2.3-1.3-2.4-.4-3.9-1.1-3.9-2.8 0-1.8 1.5-3 4.1-3 2.4 0 4.1 1 4.2 2.9h-2z" fill="#fff" />
    </svg>

    <!-- QNAP / fnOS -->
    <svg v-else-if="b === 'qnap' || b === 'fnos'" viewBox="0 0 24 24" :width="size" :height="size">
      <rect x="3" y="3" width="18" height="18" rx="4" :fill="b === 'fnos' ? '#4f6ef7' : '#0083c9'" />
      <rect x="6.5" y="7" width="11" height="3.2" rx="1.2" fill="#fff" />
      <rect x="6.5" y="13.8" width="11" height="3.2" rx="1.2" fill="#fff" fill-opacity="0.82" />
    </svg>

    <!-- PlayStation -->
    <svg v-else-if="b === 'playstation'" viewBox="0 0 24 24" :width="size" :height="size" fill="#0070d1">
      <path d="M9.6 4.5v13.2l2.6.8V8.4c0-.6.3-.9.8-.7.6.2.8.7.8 1.4v4.6c1.9.9 3.6.1 3.6-2.3 0-2.1-.9-3.4-3-4.2L9.6 4.5zm-1 10.9-4.2 1.5c-1.2.4-1.5 1.1-.6 1.7 1 .6 2.5.7 3.8.2l1-.4v-3zm11.2-.2c-1.1-.4-2.7-.5-4.1 0l-2.3.8v2.2l3.4-1.2c.7-.2 1.3-.1 1.5.2.2.3-.1.6-.8.9l-4.1 1.5v2l5.7-2c1.6-.6 2.2-1.7.7-2.4z" />
    </svg>

    <!-- Nintendo Switch -->
    <svg v-else-if="b === 'nintendo'" viewBox="0 0 24 24" :width="size" :height="size">
      <path d="M10.8 4H7.6A3.6 3.6 0 0 0 4 7.6v8.8A3.6 3.6 0 0 0 7.6 20h3.2V4zm-3 6.2a1.4 1.4 0 1 1 0-2.8 1.4 1.4 0 0 1 0 2.8z" fill="#e60012" />
      <path d="M13.2 4v16h3.2a3.6 3.6 0 0 0 3.6-3.6V7.6A3.6 3.6 0 0 0 16.4 4h-3.2zm3.2 10.6a1.4 1.4 0 1 1 0-2.8 1.4 1.4 0 0 1 0 2.8z" fill="#e60012" fill-opacity="0.72" />
    </svg>

    <!-- Xbox -->
    <svg v-else-if="b === 'xbox'" viewBox="0 0 24 24" :width="size" :height="size" fill="#16a34a">
      <path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm4.9 4.2A8.1 8.1 0 0 1 20 12c0 1.8-.6 3.5-1.6 4.9-.5-2.1-2-4.6-4.1-6.9 1.2-1.4 2.1-2.7 2.6-3.8zM12 4c1.3 0 2.6.3 3.7.9-.9.6-2.2 1.6-3.7 3-1.5-1.4-2.8-2.4-3.7-3A8 8 0 0 1 12 4zM7.1 6.2c.5 1.1 1.4 2.4 2.6 3.8-2.1 2.3-3.6 4.8-4.1 6.9A8.1 8.1 0 0 1 4 12c0-2.3 1.2-4.4 3.1-5.8zm4.9 6.2c2.1 2.1 3.7 4.4 4.3 6.2A8 8 0 0 1 12 20a8 8 0 0 1-4.3-1.4c.6-1.8 2.2-4.1 4.3-6.2z" />
    </svg>

    <!-- ASUS / TP-Link / Ubiquiti / Router -->
    <svg v-else-if="b === 'asus' || b === 'tplink' || b === 'ubiquiti' || b === 'router' || dt === 'router'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <rect x="3" y="13" width="18" height="7" rx="2" />
      <path d="M7 16.5h.01M11 16.5h.01M16 16.5h2M7 13V7M17 13V7M9.8 5.2a3.2 3.2 0 0 1 4.4 0M7.5 3.2a6.4 6.4 0 0 1 9 0" />
    </svg>

    <!-- Intel / NVIDIA / Raspberry / Linux -->
    <svg v-else-if="b === 'intel' || b === 'nvidia' || b === 'raspberry' || b === 'linux' || b === 'lenovo' || b === 'dell'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <rect x="4" y="4" width="16" height="16" rx="3" />
      <path d="M9 9h6v6H9zM9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2" />
    </svg>

    <!-- Generic DeviceType Fallbacks -->
    <svg v-else-if="dt === 'tv'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="2" y="4" width="20" height="14" rx="2" /><path d="M8 21h8M12 18v3" />
    </svg>
    <svg v-else-if="dt === 'phone'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="6" y="2" width="12" height="20" rx="2.5" /><path d="M11 18h2" />
    </svg>
    <svg v-else-if="dt === 'laptop'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="3" y="4" width="18" height="12" rx="2" /><path d="M2 20h20" />
    </svg>
    <svg v-else-if="dt === 'game'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="2" y="6" width="20" height="12" rx="5" /><path d="M6 12h4M8 10v4M15.5 11h.01M17.5 13h.01" />
    </svg>
    <svg v-else-if="dt === 'server'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="3" y="4" width="18" height="7" rx="2" /><rect x="3" y="13" width="18" height="7" rx="2" />
    </svg>
    <svg v-else-if="dt === 'iot'" viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
      <path d="M5 12.5a9.9 9.9 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h.01" />
    </svg>
    <svg v-else viewBox="0 0 24 24" :width="size" :height="size" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="3" y="5" width="18" height="12" rx="2" /><path d="M8 20h8M12 17v3" />
    </svg>
  </span>
</template>

<style scoped>
.dev-brand-ico {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  line-height: 1;
}
.brand-apple { color: var(--ink); }
.brand-debian { color: #d70a53; }
.brand-ubuntu { color: #e95420; }
.brand-freebsd { color: #ab2b28; }
.brand-switch { color: #38bdf8; }
.brand-asus { color: #38bdf8; }
.brand-tplink { color: #2dd4bf; }
.brand-ubiquiti { color: #3b82f6; }
.brand-intel { color: #38bdf8; }
.brand-nvidia { color: #76b900; }
.brand-raspberry { color: #e11d48; }
</style>
