<script setup>
import { FLAG_SVGS as flags } from '../flags'
defineProps({ code: String })
</script>
<template><svg class="flag" viewBox="0 0 26 18" role="img" :aria-label="code || '未知地区'"><g v-if="flags[code]" v-html="flags[code]"/><g v-else fill="none" stroke="currentColor"><circle cx="13" cy="9" r="7"/><path d="M6 9h14M13 2v14"/></g></svg></template>
<style scoped>.flag{width:25px;height:17px;border-radius:2.5px;overflow:hidden;display:block;flex:0 0 auto}</style>
