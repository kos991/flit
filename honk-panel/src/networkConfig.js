/**
 * Pure IPv4 / CIDR validation and URL helpers for honk-panel network configuration.
 * Matches backend rules in honkd/internal/network.
 */

export function parseIPv4(raw) {
  if (typeof raw !== 'string') return null
  const s = raw.trim()
  if (!s) return null
  const parts = s.split('.')
  if (parts.length !== 4) return null
  let u32 = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    if (part.length > 1 && part.startsWith('0')) return null
    const oct = Number(part)
    if (!Number.isInteger(oct) || oct < 0 || oct > 255) return null
    u32 = ((u32 << 8) | oct) >>> 0
  }
  return {
    ip: parts.join('.'),
    int: u32,
  }
}

export function intToIPv4(u32) {
  const n = u32 >>> 0
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
}

export function parseCidr(raw) {
  if (typeof raw !== 'string') return null
  const s = raw.trim()
  if (!s) return null
  const slashIdx = s.indexOf('/')
  if (slashIdx <= 0 || slashIdx !== s.lastIndexOf('/')) return null
  const ipPart = s.slice(0, slashIdx)
  const prefixPart = s.slice(slashIdx + 1)
  if (!/^\d{1,2}$/.test(prefixPart)) return null
  if (prefixPart.length > 1 && prefixPart.startsWith('0')) return null
  const prefix = Number(prefixPart)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
  const parsedIp = parseIPv4(ipPart)
  if (!parsedIp) return null

  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const networkInt = (parsedIp.int & maskInt) >>> 0
  const broadcastInt = (networkInt | (~maskInt >>> 0)) >>> 0

  return {
    ip: parsedIp.ip,
    ipInt: parsedIp.int,
    prefix,
    maskInt,
    networkInt,
    broadcastInt,
    network: intToIPv4(networkInt),
    broadcast: intToIPv4(broadcastInt),
    cidr: `${parsedIp.ip}/${prefix}`,
  }
}

function checkSpecialIPv4(u32, label) {
  const first = (u32 >>> 24) & 255
  const second = (u32 >>> 16) & 255
  if (u32 === 0 || first === 0) {
    return `${label}不能使用未指定或保留网段 (0.0.0.0/8)`
  }
  if (first === 127) {
    return `${label}不能使用回环地址 (127.0.0.0/8)`
  }
  if (first === 169 && second === 254) {
    return `${label}不能使用链路本地地址 (169.254.0.0/16)`
  }
  if (first >= 224 && first <= 239) {
    return `${label}不能使用组播地址 (224.0.0.0/4)`
  }
  if (u32 === 0xffffffff) {
    return `${label}不能使用受限广播地址 (255.255.255.255)`
  }
  if (first >= 240) {
    return `${label}不能使用保留地址段 (240.0.0.0/4)`
  }
  return ''
}

export function validateNetworkInput(address, gateway) {
  const addrRaw = typeof address === 'string' ? address.trim() : ''
  const gwRaw = typeof gateway === 'string' ? gateway.trim() : ''

  let addressError = ''
  let gatewayError = ''
  let parsedAddress = null
  let parsedGateway = null

  if (!addrRaw) {
    addressError = '请输入本机 IP 地址（IPv4 CIDR，如 192.168.8.41/24）'
  } else {
    parsedAddress = parseCidr(addrRaw)
    if (!parsedAddress) {
      addressError = '本机 IP 须为合法的 IPv4 CIDR 格式（如 192.168.8.41/24）'
    } else if (parsedAddress.prefix < 8 || parsedAddress.prefix > 30) {
      addressError = '子网掩码前缀长度必须在 /8 至 /30 之间'
    } else {
      addressError = checkSpecialIPv4(parsedAddress.ipInt, '本机 IP')
      if (!addressError && parsedAddress.ipInt === parsedAddress.networkInt) {
        addressError = `本机 IP 不能为网络地址 (${parsedAddress.network})`
      } else if (!addressError && parsedAddress.ipInt === parsedAddress.broadcastInt) {
        addressError = `本机 IP 不能为广播地址 (${parsedAddress.broadcast})`
      }
    }
  }

  if (!gwRaw) {
    gatewayError = '请输入上级网关 IPv4 地址（如 192.168.8.2）'
  } else if (gwRaw.includes('/')) {
    gatewayError = '上级网关须为纯 IPv4 地址（请勿包含子网掩码）'
  } else {
    parsedGateway = parseIPv4(gwRaw)
    if (!parsedGateway) {
      gatewayError = '上级网关须为合法的 IPv4 地址（如 192.168.8.2）'
    } else {
      gatewayError = checkSpecialIPv4(parsedGateway.int, '上级网关')
    }
  }

  if (!addressError && !gatewayError && parsedAddress && parsedGateway) {
    const gwNetInt = (parsedGateway.int & parsedAddress.maskInt) >>> 0
    if (gwNetInt !== parsedAddress.networkInt) {
      gatewayError = `上级网关必须与本机处于同一网段 (${parsedAddress.network}/${parsedAddress.prefix})`
    } else if (parsedGateway.int === parsedAddress.ipInt) {
      gatewayError = '上级网关不能与本机 IP 相同'
    } else if (parsedGateway.int === parsedAddress.networkInt) {
      gatewayError = `上级网关不能为网络地址 (${parsedAddress.network})`
    } else if (parsedGateway.int === parsedAddress.broadcastInt) {
      gatewayError = `上级网关不能为广播地址 (${parsedAddress.broadcast})`
    }
  }

  const error = addressError || gatewayError || ''
  return {
    valid: !error,
    error,
    addressError,
    gatewayError,
    parsedAddress,
    parsedGateway: parsedGateway ? parsedGateway.ip : null,
  }
}

export function extractIpFromCidrOrIp(raw) {
  if (typeof raw !== 'string') return ''
  const s = raw.trim()
  if (!s) return ''
  if (s.includes('/')) {
    return parseCidr(s)?.ip || ''
  }
  return parseIPv4(s)?.ip || ''
}

export function buildNewUiUrl(currentHref, newAddressOrIp, options = {}) {
  const newIp = extractIpFromCidrOrIp(newAddressOrIp)
  if (!newIp) return ''
  let url
  try {
    url = new URL(currentHref || 'http://127.0.0.1:9528/ui/')
  } catch {
    url = new URL('http://127.0.0.1:9528/ui/')
  }
  url.hostname = newIp
  if (options.pathname !== undefined) {
    url.pathname = options.pathname
  }
  if (options.nonce) {
    url.searchParams.set('network_confirm', String(options.nonce).trim())
  } else if (options.nonce === '' || options.nonce === null) {
    url.searchParams.delete('network_confirm')
  }
  if (options.hash !== undefined) {
    url.hash = options.hash
  }
  return url.toString()
}

export function extractNetworkConfirmNonce(search) {
  if (typeof search !== 'string' || !search.trim()) return ''
  const raw = search.startsWith('?') ? search.slice(1) : search
  try {
    const params = new URLSearchParams(raw)
    return (params.get('network_confirm') || '').trim()
  } catch {
    return ''
  }
}

export function stripNetworkConfirmFromUrl(href) {
  if (typeof href !== 'string' || !href) return href
  try {
    const url = new URL(href)
    if (!url.searchParams.has('network_confirm')) return href
    url.searchParams.delete('network_confirm')
    return url.toString()
  } catch {
    return href
  }
}

export function buildConfigDiffLines(beforeText = '', afterText = '') {
  const a = String(beforeText || '').replace(/\r\n/g, '\n').split('\n')
  const b = String(afterText || '').replace(/\r\n/g, '\n').split('\n')
  const m = a.length
  const n = b.length
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0))
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1]
    }
  }
  const out = []
  let i = 0
  let j = 0
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ type: 'ctx', text: a[i] })
      i++
      j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: 'del', text: a[i] })
      i++
    } else {
      out.push({ type: 'add', text: b[j] })
      j++
    }
  }
  while (i < m) {
    out.push({ type: 'del', text: a[i++] })
  }
  while (j < n) {
    out.push({ type: 'add', text: b[j++] })
  }
  return out
}
