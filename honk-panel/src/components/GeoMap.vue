<script setup>
import { computed, ref } from 'vue'
import { mapTiles } from '../nodePresentation'
const props = defineProps({ geo: { type: Object, required: true } })
// 仅加载横条视口内可见的中间行瓦片，横向扩展到 ±4 瓦片（2304px）以彻底覆盖宽屏卡片不留黑边断层
const tiles = computed(() =>
  mapTiles(props.geo, 4).filter((t) => t.top > -320 && t.top < 120)
)
const unavailable = ref(false)
</script>
<template>
  <div class="geo-map" aria-label="节点区域坐标地图">
    <img v-for="tile in tiles" :key="tile.key" :src="tile.url" alt="" loading="lazy" decoding="async" :style="{ left: `calc(50% + ${tile.left}px)`, top: `calc(50% + ${tile.top}px)` }" @error="unavailable = true" />
    <span class="map-pin" aria-hidden="true"></span>
    <span v-if="unavailable" class="map-status">地图瓦片暂不可用</span>
    <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener" @click.stop>© OpenStreetMap</a>
  </div>
</template>
<style scoped>
.geo-map { position:absolute; inset:0; overflow:hidden; background:var(--sunk); }
.geo-map img { position:absolute; width:256px; height:256px; max-width:none; filter:invert(1) hue-rotate(180deg) brightness(.46) contrast(1.06) saturate(.05); }
html[data-theme="light"] .geo-map img { filter:brightness(1.04) contrast(.82) saturate(.35); }
.map-pin { position:absolute; left:50%; top:50%; width:8px; height:8px; transform:translate(-50%,-50%); border:2px solid var(--ink); border-radius:50%; background:var(--accent); box-shadow:0 0 0 7px var(--accent-wash); }
html[data-theme="light"] .map-pin { border-color:#ffffff; box-shadow:0 0 0 7px var(--accent-wash), 0 1px 3px rgba(15,23,42,.25); }
a,.map-status { position:absolute; bottom:2px; right:6px; font-size:var(--fs-2xs); color:var(--ink-2); background:var(--surface); padding:0 3px; border-radius:2px; }
.map-status { top:3px; bottom:auto; }
</style>
