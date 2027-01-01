// L3NNY AFK Backend v2: Mehrbenutzer, Tarife, Gratis-Codes, Ankündigungen, Mineflayer-Bots
const express = require('express')
const mineflayer = require('mineflayer')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const bedrock = require('bedrock-protocol')
const { Authflow, Titles } = require('prismarine-auth')
// Optional: 3D-Ansicht (prismarine-viewer) und Proxy. Fehlen sie, läuft das Panel trotzdem.
let PV = null, HP = null
try { PV = require('prismarine-viewer').mineflayer } catch (e) { console.warn('3D-Ansicht nicht verfügbar:', e.message) }
try { HP = require('http-proxy') } catch (e) { console.warn('http-proxy fehlt:', e.message) }
const MAX_VIEWERS = +process.env.MAX_VIEWERS || 1
const VIEWER_VERSIONS = ['1.8.8', '1.9.4', '1.10.2', '1.11.2', '1.12.2', '1.13.2', '1.14.4', '1.15.2', '1.16.1', '1.16.4', '1.17.1', '1.18.1', '1.19', '1.20.1', '1.21.1', '1.21.4'] // von prismarine-viewer unterstützt
const viewers = new Map() // geheimer Schlüssel -> { port, mode, timer }
let nextPort = 3100

const PORT = process.env.PORT || 3000
const PASSWORD = process.env.ADMIN_PASSWORD // Passwort des Benutzers "admin" (Pflicht)
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data')
const DB_FILE = path.join(DATA_DIR, 'db.json')
if (!PASSWORD || PASSWORD.length < 10) {
  console.error('Setze ADMIN_PASSWORD (mind. 10 Zeichen) als Umgebungsvariable.')
  process.exit(1)
}
fs.mkdirSync(DATA_DIR, { recursive: true })

// ---------- Speicher ----------
let db = { servers: [], accounts: [], users: [], plans: [], codes: [], news: [], sessions: [] }
const merge = o => { db = { servers: [], accounts: [], users: [], plans: [], codes: [], news: [], sessions: [], ...o } }
try { merge(JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))) } catch {}

// Dauerhafter Speicher (Upstash Redis, kostenlos), alles AES-256-GCM-verschlüsselt
const R_URL = process.env.UPSTASH_REDIS_REST_URL
const R_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN
const REMOTE = !!(R_URL && R_TOKEN)
const KEY = crypto.createHash('sha256').update(process.env.ENCRYPTION_KEY || PASSWORD).digest()
const enc = t => {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv)
  const d = Buffer.concat([c.update(t, 'utf8'), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), d]).toString('base64')
}
const dec = b => {
  const x = Buffer.from(b, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', KEY, x.subarray(0, 12))
  d.setAuthTag(x.subarray(12, 28))
  return Buffer.concat([d.update(x.subarray(28)), d.final()]).toString('utf8')
}
async function remoteCmd(cmd) {
  const r = await fetch(R_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + R_TOKEN }, body: JSON.stringify(cmd) })
  const j = await r.json()
  if (j.error) throw new Error(j.error)
  return j.result
}
const remoteSet = (k, v) => remoteCmd(['SET', k, enc(v)])
const remoteGet = async k => { const v = await remoteCmd(['GET', k]); return v ? dec(v) : null }
const save = () => {
  db.sessions = [...sessions].map(([h, s]) => ({ h, uid: s.uid, at: s.at })) // Anmeldungen mitspeichern
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2))
  if (REMOTE) remoteSet('afk:db', JSON.stringify(db)).catch(e => console.error('Speichern fehlgeschlagen:', e.message))
}
async function loadRemote() {
  if (!REMOTE) return
  try { const v = await remoteGet('afk:db'); if (v) merge(JSON.parse(v)) }
  catch (e) { console.error('Laden fehlgeschlagen (falscher ENCRYPTION_KEY?):', e.message); process.exit(1) }
}
const authDir = id => path.join(DATA_DIR, 'auth', id)
async function pushAuth(id) {
  if (!REMOTE) return
  try {
    const dir = authDir(id), files = {}
    for (const f of fs.readdirSync(dir)) if (fs.statSync(path.join(dir, f)).isFile()) files[f] = fs.readFileSync(path.join(dir, f), 'utf8')
    await remoteSet('afk:auth:' + id, JSON.stringify(files))
  } catch {}
}
async function pullAuth(id) {
  if (!REMOTE) return
  try {
    const raw = await remoteGet('afk:auth:' + id)
    if (!raw) return
    const dir = authDir(id); fs.mkdirSync(dir, { recursive: true })
    for (const [f, c] of Object.entries(JSON.parse(raw))) fs.writeFileSync(path.join(dir, path.basename(f)), c)
  } catch {}
}
const ensureAuth = async id => { if (!fs.existsSync(authDir(id))) await pullAuth(id) }
const id = () => crypto.randomBytes(6).toString('hex')

// ---------- Benutzer, Tarife ----------
const DAY = 86400e3
const owner = x => x.ownerId || 'admin' // alte Einträge gehören dem Admin
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex')
const safeEq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b) }
const planOf = uid => {
  if (uid === 'admin') return { name: 'Admin', maxAccounts: 99 }
  const u = db.users.find(x => x.id === uid)
  if (!u || !u.planId || !u.expiresAt || u.expiresAt < Date.now()) return null
  return db.plans.find(p => p.id === u.planId) || null
}
const limitOf = uid => (planOf(uid) || {}).maxAccounts || 0
const grant = (u, planId, days) => {
  const base = u.planId === planId && u.expiresAt > Date.now() ? u.expiresAt : Date.now()
  u.planId = planId; u.expiresAt = base + days * DAY
}

// ---------- Bots ----------
const runtime = new Map()
const rt = a => {
  if (!runtime.has(a)) runtime.set(a, { bot: null, status: 'offline', since: 0, msa: null, timer: null, wanted: false, log: [], con: [], seq: 0, id: a })
  return runtime.get(a)
}
function con(r, type, text) { // Konsolen-Puffer: letzte 200 Zeilen pro Bot
  const clean = String(text).replace(/§./g, '')
  r.con.push({ n: ++r.seq, t: Date.now(), type, text: clean.slice(0, 300) })
  if (r.con.length > 200) r.con.shift()
  if (type === 'chat') for (const k of ['starsWait', 'sellWait', 'balWait', 'guiWait']) { const w = r[k]; if (w && Date.now() - w.at < (w.ms || 5000)) w.lines.push(clean) } // Antworten auf /stars, Verkauf, Kontostand
  if (type === 'chat' && db.loginBot && r.id === db.loginBot.accountId) onLoginChat(clean) // Login-Bot: Code per /msg
}
const note = (r, m) => { r.log.unshift(new Date().toISOString() + ' ' + m); r.log = r.log.slice(0, 20); con(r, 'sys', m) }
function infoOf(r) { // Live-Infos (Position, Leben, Spieler), nur bei Java verfügbar
  const b = r.bot
  if (!b || r.status !== 'online') return null
  if (b.entity && b.entity.position) {
    const p = b.entity.position
    return { pos: [Math.round(p.x), Math.round(p.y), Math.round(p.z)], health: b.health || 0, food: b.food || 0,
      players: Object.keys(b.players || {}).filter(n => n !== b.username).slice(0, 30) }
  }
  const d = r.bd
  if (d && d.pos) return { pos: [Math.floor(d.pos.x), Math.floor(d.pos.y), Math.floor(d.pos.z)], health: d.health || 0, food: d.food || 0, players: [...d.players.values()].map(x => x.name).filter(Boolean).slice(0, 30) }
  return {}
}
const BLOCK_COLORS = [[/water/, '#3b82f6'], [/lava/, '#f97316'], [/grass_block/, '#4ade80'], [/leaves/, '#166534'],
  [/log|wood|stem/, '#854d0e'], [/planks/, '#d97706'], [/sand/, '#fde68a'], [/snow/, '#f8fafc'], [/ice/, '#bae6fd'],
  [/dirt|mud|podzol|farmland|path/, '#92400e'], [/stone|deepslate|cobble|andesite|diorite|granite|tuff|basalt|bedrock/, '#9ca3af'],
  [/gravel/, '#6b7280'], [/netherrack/, '#7f1d1d'], [/obsidian/, '#1e1b4b'], [/cactus/, '#15803d'], [/glass/, '#bfdbfe']]
function blockColor(name) {
  for (const [re, c] of BLOCK_COLORS) if (re.test(name)) return c
  let h = 0
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) % 360
  return `hsl(${h},35%,45%)`
}
function cmdsFrom(p) { // Befehle, die der Server dem Spieler schickt (declare_commands)
  const root = p.nodes[p.rootIndex || 0]
  const names = root.children.map(i => p.nodes[i]).filter(n => n && n.extraNodeData && n.extraNodeData.name).map(n => '/' + n.extraNodeData.name)
  return [...new Set(names)].sort().slice(0, 500)
}
// Live-Ansicht (nur Java): Karte von oben, Entities in der Nähe, Inventar, aktuelle Tätigkeit
function viewOf(r) {
  const b = r.bot
  if (!b || r.status !== 'online' || !b.entity || !b.entity.position) return { available: false }
  if (r.viewCache && Date.now() - r.viewCache.t < 2000) return r.viewCache.data
  try {
    const me = b.entity.position, R = 12, palette = ['#0b0b0d'], idx = new Map([['air', 0]]), grid = []
    for (let dz = -R; dz <= R; dz++) {
      const row = []
      for (let dx = -R; dx <= R; dx++) {
        let name = 'air'
        for (let dy = 8; dy >= -24; dy--) {
          const blk = b.blockAt(me.offset(dx, dy, dz))
          if (blk && blk.name !== 'air' && blk.name !== 'cave_air' && blk.name !== 'void_air') { name = blk.name; break }
        }
        if (!idx.has(name)) { idx.set(name, palette.length); palette.push(blockColor(name)) }
        row.push(idx.get(name))
      }
      grid.push(row)
    }
    const entities = Object.values(b.entities || {}).filter(e => e !== b.entity && e.position && !['object', 'orb', 'global'].includes(e.type)).map(e => {
      const dx = e.position.x - me.x, dy = e.position.y - me.y, dz = e.position.z - me.z
      return { kind: e.type || 'other', name: (String(e.username || e.displayName || e.name || e.type).replace(/§./g, '').trim() || String(e.type)).slice(0, 24), dx: +dx.toFixed(1), dz: +dz.toFixed(1), dist: +Math.hypot(dx, dy, dz).toFixed(1) }
    }).filter(e => e.dist <= 40).sort((x, y) => x.dist - y.dist).slice(0, 40)
    const v = b.entity.velocity
    let action = 'steht still'
    if (b.isSleeping) action = 'schläft'
    else if (b.controlState && b.controlState.jump) action = 'springt'
    else if (v && Math.hypot(v.x, v.z) > 0.05) action = 'bewegt sich'
    else if (b.entity.onGround === false) action = 'ist in der Luft'
    const under = b.blockAt(me.offset(0, -1, 0))
    const item = i => ({ name: i.displayName || i.name, count: i.count })
    const data = {
      available: true, r: R, grid, palette, yaw: b.entity.yaw || 0, entities, action,
      pos: [Math.floor(me.x), Math.floor(me.y), Math.floor(me.z)], health: b.health || 0, food: b.food || 0,
      level: b.experience ? b.experience.level : 0, isDay: b.time ? !!b.time.isDay : null, raining: !!b.isRaining,
      standingOn: under ? under.name : null, held: b.heldItem ? item(b.heldItem) : null,
      inv: (b.inventory ? b.inventory.items() : []).slice(0, 40).map(item)
    }
    r.viewCache = { t: Date.now(), data }
    return data
  } catch (e) { return { available: false, error: e.message } }
}
function stopViewer(r) {
  if (!r.viewer) return
  clearTimeout(r.viewer.timer); viewers.delete(r.viewer.key)
  try { if (r.bot && r.bot.viewer && r.bot.viewer.close) r.bot.viewer.close() } catch {}
  r.viewer = null
}
function startViewer(r, mode, accId) {
  const key = crypto.createHmac('sha256', KEY).update('viewer:' + accId).digest('hex').slice(0, 32), port = nextPort++ // stabiler, geheimer Link
  if (nextPort > 3400) nextPort = 3100
  PV(r.bot, { port, prefix: '/v/' + key, firstPerson: mode === 'first', viewDistance: mode === 'first' ? 2 : 3 }) // kleine Sichtweite spart Rechenleistung
  const v = { key, port, mode, timer: setTimeout(() => stopViewer(r), 30 * 60e3) } // nach 30 Min. automatisch beenden
  viewers.set(key, v); r.viewer = v
  return v
}
function sendLine(r, text) { if (r.bot.entity) r.bot.chat(text); else bedrockSend(r.bot, text) }
function parseStars(lines) {
  const num = l => { const m = l.match(/(\d[\d.,']*)/); return m ? m[1].replace(/[.,']+$/, '') : null }
  for (const l of lines) if (/star|stern|⭐|★/i.test(l)) { const n = num(l); if (n) return n }
  return null
}
// Geldbeträge in Chatzeilen erkennen: 1.234.567, 5k, 2,5 Mio, $300, 40 Stars
const MULT = { k: 1e3, m: 1e6, mio: 1e6, mil: 1e6, b: 1e9, mrd: 1e9 }
function toNum(str, suf) {
  let t = String(str).replace(/\s/g, '')
  if (/^\d{1,3}([.,']\d{3})+$/.test(t)) t = t.replace(/[.,']/g, '') // Tausendertrennung
  else t = t.replace(',', '.')
  const n = parseFloat(t)
  return Number.isFinite(n) ? n * (suf ? (MULT[suf.toLowerCase()] || 1) : 1) : null
}
const MONEY_RE = /(\$|€)?\s*(\d{1,3}(?:[.,']\d{3})+|\d+(?:[.,]\d+)?)\s*(mrd|mio|mil|k|m|b)?(?![A-Za-z0-9])\s*(\$|€|stars?|sterne|coins?|münzen)?/gi
function amountsIn(line) {
  const out = []; MONEY_RE.lastIndex = 0; let m
  while ((m = MONEY_RE.exec(line))) { const v = toNum(m[2], m[3]); if (v !== null) out.push({ v, mark: !!(m[1] || m[3] || m[4]) }) }
  return out
}
const SYS_WORDS = /^(?:verkauft|sold|gesamt|total|erhalten|received|verdient|earned|balance|kontostand|geld|money|guthaben|summe|einnahmen|gutgeschrieben)$/i
const looksLikeChat = line => { const m = String(line).match(/^(?:\[[^\]]{1,20}\]\s*)*([A-Za-z0-9_.]{2,20}):\s/); return !!m && !SYS_WORDS.test(m[1]) } // "[VIP] Name: Text" = Spielerchat
const pickAmount = a => { const marked = a.filter(y => y.mark); return (marked.length ? marked : a).slice(-1)[0].v }
const GAIN_WORDS = /verkauf|sold|\bsale\b|erhalten|received|verdient|earned|gutgeschrieben|einnahmen|\+\s*\d/i
function parseGain(lines) { // Einnahmen aus den Antworten auf den Verkaufsbefehl
  const hits = lines.filter(l => !looksLikeChat(l) && GAIN_WORDS.test(l)).map(l => ({ l, a: amountsIn(l) })).filter(x => x.a.length)
  if (!hits.length) return null
  const total = hits.find(x => /gesamt|total|insgesamt|summe/i.test(x.l))
  const v = total ? pickAmount(total.a) : hits.reduce((sum, x) => sum + pickAmount(x.a), 0)
  return v > 0 ? v : null
}
const BAL_WORDS = /geld|kontostand|balance|guthaben|money|bargeld/i
function parseBalance(lines) {
  for (const l of lines) { if (looksLikeChat(l) || !BAL_WORDS.test(l)) continue; const a = amountsIn(l); if (a.length) return pickAmount(a) }
  return null
}
const showInvisible = t => String(t).replace(/[\uE000-\uF8FF\u200B-\u200F\u2060\uFEFF]|[\u{F0000}-\u{10FFFF}]/gu, c => '⟨' + c.codePointAt(0).toString(16).toUpperCase() + '⟩')
function boardLines(b) { // Scoreboard und Tab-Liste (Kopf-/Fußzeile) nach Stars absuchen
  const out = []
  try { for (const sb of Object.values(b.scoreboards || {})) for (const it of Object.values(sb.itemsMap || {})) out.push(String(it.displayName && it.displayName.toString ? it.displayName.toString() : it.name)) } catch {}
  try { if (b.tablist) { out.push(String(b.tablist.header)); out.push(String(b.tablist.footer)) } } catch {}
  return out.map(x => x.replace(/§./g, '')).filter(x => x.trim())
}
function rateFrom(hist) { // Zuwachs pro Stunde aus einem Verlauf [{t, v}] (letzte 24 Stunden)
  const h = (hist || []).filter(x => Date.now() - x.t < 24 * 3600e3)
  if (h.length < 2) return null
  const f = h[0], l = h[h.length - 1]
  if (l.t - f.t < 5 * 60e3) return null
  return Math.round((l.v - f.v) / ((l.t - f.t) / 3600e3))
}
const starRate = a => rateFrom(a.starsHist)
const fmtMoney = n => (n >= 1e9 ? (n / 1e9).toFixed(2) + ' Mrd.' : n >= 1e6 ? (n / 1e6).toFixed(2) + ' Mio.' : n >= 1e3 ? (n / 1e3).toFixed(1) + ' k' : String(Math.round(n)))
const sellView = s => { const { hist, ...rest } = s; return { ...rest, rate: rateFrom(hist) } } // ohne den langen Verlauf
function askStars(r, a) { // schickt den Stars-Befehl und liest die Antwort (Chat, Actionbar, Scoreboard)
  const cmd = a.starsCmd || '/stars'
  r.starsWait = { at: Date.now(), lines: [] }
  sendLine(r, cmd)
  con(r, 'cmd', '> ' + cmd + ' (Stars abfragen)')
  setTimeout(() => {
    const w = r.starsWait; r.starsWait = null
    if (!w) return
    const board = r.bot ? boardLines(r.bot) : []
    const value = parseStars(w.lines) || parseStars(board)
    r.stars = { value, at: Date.now() }
    if (value) {
      const n = Number(String(value).replace(/[.,'\s]/g, ''))
      if (Number.isFinite(n)) { a.starsHist = (a.starsHist || []).concat({ t: Date.now(), v: n }).slice(-300); save() }
      con(r, 'sys', '⭐ Stars: ' + value)
    } else {
      const seen = w.lines.slice(0, 4).map(showInvisible).join(' | ')
      const hint = board.filter(x => /star|stern|⭐|★/i.test(x)).slice(0, 2).map(showInvisible).join(' | ')
      con(r, 'sys', '⭐ Keine Zahl gefunden. ' + (seen ? 'Antwort: ' + seen : 'Der Server hat nicht im Chat geantwortet.') + (hint ? ' · Anzeige: ' + hint : ''))
    }
  }, 3500)
}
// ---- Sell-GUI-Makro (nur Java): öffnet die Sell-GUI, legt Items per Shift-Klick ein und bestätigt den Verkauf
const sleep = ms => new Promise(ok => setTimeout(ok, ms))
const guiDefaults = () => ({ on: false, cmd: 'sell', filter: '', whitelist: false, hotbar: true, protectNamed: false, protectEnch: true, interval: 30, shift: true, hyper: false,
  clickMs: 200, firstFull: false, titleRe: '', confirmSlot: -1, confirmClick: 'right', rows: 0, earnRe: '(?i)^\\[HugoSMP\\]\\s*\\+\\$?([0-9][0-9.,]*[kKmMbB]?)' })
const guiOf = a => { // eigene Einstellungen des Accounts, sonst die des Profils (Server)
  const prof = db.gui && db.gui[owner(a)] && db.gui[owner(a)][a.serverId]
  const g = a.gui || prof || null
  return g ? { ...guiDefaults(), ...g } : null
}
const reOf = (src, flags = 'i') => new RegExp(String(src || '').replace(/^\(\?i\)/, ''), flags) // (?i) wird zum JavaScript-i-Flag
function titleText(t) {
  try {
    const j = typeof t === 'string' && t.trim().startsWith('{') ? JSON.parse(t) : t
    const walk = x => typeof x === 'string' ? x : Array.isArray(x) ? x.map(walk).join('') : x && typeof x === 'object' ? (x.text || (x.translate || '')) + walk(x.extra || []) : String(x || '')
    return walk(j).replace(/§./g, '')
  } catch { return String(t) }
}
const waitWindow = (b, ms) => new Promise((ok, no) => {
  const f = w => { clearTimeout(t); ok(w) }
  const t = setTimeout(() => { b.removeListener('windowOpen', f); no(new Error('Die Sell-GUI hat sich nicht geöffnet')) }, ms)
  b.once('windowOpen', f)
})
const clickSafe = (b, slot, btn, mode) => Promise.race([Promise.resolve().then(() => b.clickWindow(slot, btn, mode)), sleep(2000)]).catch(() => {})
function eligible(w, G) { // welche Inventar-Slots verkauft werden
  const names = String(G.filter || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)
  const out = []
  for (let i = w.inventoryStart; i < w.inventoryEnd; i++) {
    const it = w.slots[i]
    if (!it) continue
    if (G.hyper) { out.push(i); continue } // Hypersonic ignoriert alle Filter und Schutzoptionen
    if (!G.hotbar && i >= w.inventoryEnd - 9) continue
    if (G.protectNamed && it.customName) continue
    if (G.protectEnch && it.enchants && it.enchants.length) continue
    const listed = names.includes(String(it.name).toLowerCase())
    if (G.whitelist ? !listed : listed) continue
    out.push(i)
  }
  return out
}
async function openSell(r, a, G) {
  const b = r.bot
  const opened = waitWindow(b, 6000)
  opened.catch(() => {})
  sendLine(r, '/' + G.cmd); con(r, 'cmd', '> /' + G.cmd + ' (Sell-GUI)')
  const w = await opened
  const title = titleText(w.title)
  const need = G.titleRe || (a.guiTitle ? '^' + a.guiTitle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$' : '')
  if (need) {
    let ok = false
    try { ok = reOf(need).test(title) } catch {}
    if (!ok) { try { b.closeWindow(w) } catch {} throw new Error('Das Fenster „' + title + '“ passt nicht zum GUI-Titel') }
  } else { a.guiTitle = title; save(); con(r, 'sys', '🛒 GUI-Titel gelernt: ' + title) }
  return w
}
function gainFrom(lines, src) {
  let re
  try { re = reOf(src) } catch { return null }
  for (const l of lines) { const m = String(l).match(re); if (m && m[1]) { const am = amountsIn(m[1]); if (am.length) return am[0].v } }
  return null
}
function recordGui(r, a, gain, items) {
  const st = a.guiStats = a.guiStats || { rounds: 0, items: 0, earned: 0, lastGain: 0, last: 0, hist: [] }
  st.rounds++; st.items += items; st.last = Date.now()
  if (gain) { st.earned += gain; st.lastGain = gain; st.hist = st.hist.concat({ t: Date.now(), v: st.earned }).slice(-300) }
  con(r, 'sys', gain ? '💰 Sell-GUI: ' + items + ' Items verkauft, +' + fmtMoney(gain) + ' (gesamt ' + fmtMoney(st.earned) + ')' : '🛒 Sell-GUI: ' + items + ' Items eingelegt, keine Einnahme erkannt')
  save()
}
async function confirmSell(r, a, G, w, slots, run) { // legt Items ein, bestätigt und liest die Einnahmen aus dem Chat
  const b = r.bot
  let moved = 0
  const maxItems = G.rows > 0 ? G.rows * 9 : Infinity
  for (const i of slots) {
    if (run.stop || r.guiRun !== run || !r.bot) return -1
    if (moved >= maxItems) break
    if (!w.slots[i]) continue
    await clickSafe(b, i, 0, 1) // Shift-Klick: Item in die Sell-GUI verschieben
    moved++
    if (!G.shift) await sleep(G.clickMs); else await sleep(0)
  }
  if (!moved) return 0
  const confirm = G.confirmSlot >= 0 ? G.confirmSlot : w.inventoryStart - 1 // -1 = letzter Raster-Slot
  r.guiWait = { at: Date.now(), ms: 7000, lines: [] }
  await clickSafe(b, confirm, G.confirmClick === 'right' ? 1 : 0, 0)
  await sleep(2500)
  const lines = r.guiWait ? r.guiWait.lines : []
  r.guiWait = null
  recordGui(r, a, gainFrom(lines, G.earnRe), moved)
  return moved
}
async function guiRound(r, a, G, run, first) {
  const b = r.bot
  if (G.firstFull && first && b.inventory.emptySlotCount() > 0) return 'wait' // erste Runde erst bei vollem Inventar
  const w = await openSell(r, a, G)
  const n = await confirmSell(r, a, G, w, eligible(w, G), run)
  if (n === 0) con(r, 'sys', '🛒 Nichts zu verkaufen (Filter oder leeres Inventar)')
  try { b.closeWindow(w) } catch {}
  return n < 0 ? 'stop' : 'ok'
}
async function hyperLoop(r, a, G, run) { // Hypersonic: Menü bleibt offen, verkauft sofort ab dem ersten Item
  const b = r.bot
  let w = await openSell(r, a, G)
  while (!run.stop && r.guiRun === run && r.bot && r.status === 'online') {
    if (b.currentWindow !== w) w = await openSell(r, a, G)
    const slots = eligible(w, { ...G, hyper: true })
    if (!slots.length) { await sleep(400); continue }
    if (await confirmSell(r, a, { ...G, hyper: true }, w, slots, run) < 0) break
    await sleep(100)
  }
  return 'stop'
}
function stopGui(r) { if (r.guiRun) r.guiRun.stop = true; r.guiRun = null }
function startGui(r, a) {
  stopGui(r)
  const G0 = guiOf(a)
  if (!G0 || !G0.on || !r.bot || !r.bot.entity) return
  const run = { stop: false }
  r.guiRun = run
  ;(async () => {
    let first = true
    await sleep(2500) // direkt nach dem Spawn beginnt der erste Verkauf
    while (!run.stop && r.guiRun === run && r.bot && r.status === 'online') {
      const G = guiOf(a)
      if (!G || !G.on) break
      let res = 'ok'
      try { res = await (G.hyper ? hyperLoop(r, a, G, run) : guiRound(r, a, G, run, first)) } catch (e) { note(r, 'Sell-GUI Fehler: ' + e.message); res = 'bad' }
      if (res === 'stop') break
      if (res === 'wait') { await sleep(5000); continue }
      first = false
      await sleep(res === 'bad' ? 30000 : G.interval * 1000)
    }
    if (r.guiRun === run) r.guiRun = null
  })()
}
const restartGui = a => { const r = runtime.get(a.id); if (r) { stopGui(r); if (r.bot && r.status === 'online' && r.bot.entity) startGui(r, a) } }
function cleanGui(s) { // prüft Einstellungen vom Browser
  const d = guiDefaults(), o = {}
  for (const k of ['on', 'whitelist', 'hotbar', 'protectNamed', 'protectEnch', 'shift', 'hyper', 'firstFull']) o[k] = typeof s[k] === 'boolean' ? s[k] : d[k]
  const str = (k, max) => String(s[k] === undefined ? d[k] : s[k]).trim().slice(0, max)
  o.cmd = str('cmd', 50).replace(/^\/+/, '')
  if (!/^[A-Za-z0-9_:\- ]{1,50}$/.test(o.cmd)) return { error: 'Befehl: nur Buchstaben, Zahlen, _ : - und Leerzeichen, ohne führenden Slash.' }
  o.filter = str('filter', 500).toLowerCase()
  if (!/^[a-z0-9_:, .\-]*$/.test(o.filter)) return { error: 'Item-Filter: nur Registrierungsnamen, durch Kommas getrennt.' }
  for (const k of ['titleRe', 'earnRe']) {
    o[k] = str(k, k === 'titleRe' ? 200 : 300)
    if (o[k]) {
      if (/\([^)]*[+*][^)]*\)[+*{]/.test(o[k])) return { error: 'Der RegEx ist zu komplex (verschachtelte Wiederholungen).' }
      try { reOf(o[k]) } catch { return { error: (k === 'titleRe' ? 'GUI-Titel' : 'Einnahmen') + '-RegEx ist ungültig.' } }
    }
  }
  if (!o.earnRe) o.earnRe = d.earnRe
  const num = (k, lo, hi) => { const v = Math.round(+s[k]); o[k] = Number.isFinite(v) ? Math.min(Math.max(v, lo), hi) : d[k] }
  num('interval', 1, 3600); num('clickMs', 50, 2000); num('confirmSlot', -1, 53); num('rows', 0, 6)
  o.confirmClick = s.confirmClick === 'left' ? 'left' : 'right'
  return { ok: o }
}
function runSell(r, a) { // führt alle Verkaufsbefehle nacheinander aus und liest den Verdienst aus dem Chat
  if (r.sellWait) return
  const s = a.sell, cmds = (s.cmds && s.cmds.length ? s.cmds : [s.cmd || '/sell all']).slice(0, 5), ms = cmds.length * 1500 + 3500
  s.last = Date.now(); s.count = (s.count || 0) + 1
  r.sellWait = { at: Date.now(), ms, lines: [] }
  cmds.forEach((c, i) => setTimeout(() => { try { if (r.bot) { sendLine(r, c); con(r, 'cmd', '> ' + c + ' (Sell-Makro)') } } catch {} }, i * 1500))
  setTimeout(() => {
    const w = r.sellWait; r.sellWait = null
    if (!w) return
    const gain = parseGain(w.lines)
    if (gain) {
      s.earned = (s.earned || 0) + gain; s.lastGain = gain
      s.hist = (s.hist || []).concat({ t: Date.now(), v: s.earned }).slice(-300)
      con(r, 'sys', '💰 Verkauf: +' + fmtMoney(gain) + ' (gesamt ' + fmtMoney(s.earned) + ')')
    } else con(r, 'sys', '💰 Keine Einnahmen erkannt. ' + (w.lines.length ? 'Antwort: ' + w.lines.slice(0, 3).map(showInvisible).join(' | ') : 'Keine Antwort im Chat.'))
    save()
  }, ms)
  save()
}
function runPayout(r, a) { // fragt den Kontostand ab und zahlt ihn (abzüglich "Behalten") an den Empfänger aus
  const p = a.sell.pay
  r.balWait = { at: Date.now(), ms: 4500, lines: [] }
  p.last = Date.now()
  sendLine(r, p.balCmd); con(r, 'cmd', '> ' + p.balCmd + ' (Kontostand für die Auszahlung)')
  setTimeout(() => {
    const w = r.balWait; r.balWait = null
    if (!w || !r.bot) return
    const bal = parseBalance(w.lines)
    if (bal === null) return con(r, 'sys', '💸 Kontostand nicht erkannt, keine Auszahlung. ' + (w.lines.length ? 'Antwort: ' + w.lines.slice(0, 3).map(showInvisible).join(' | ') : 'Keine Antwort im Chat.'))
    let amount = Math.floor(bal - (p.keep || 0))
    if (p.max > 0) amount = Math.min(amount, p.max)
    if (amount < Math.max(1, p.min || 1)) return con(r, 'sys', '💸 Kontostand ' + fmtMoney(bal) + ': noch nichts auszuzahlen.')
    const cmd = p.cmd.replace('{name}', p.to).replace('{amount}', String(amount))
    sendLine(r, cmd); con(r, 'cmd', '> ' + cmd + ' (Auszahlung)')
    p.total = (p.total || 0) + amount; p.count = (p.count || 0) + 1
    con(r, 'sys', '💸 Ausgezahlt: ' + fmtMoney(amount) + ' an ' + p.to); save()
  }, 4500)
}
setInterval(() => { // alle 15 Sekunden: Stars-Abfrage, Sell-Makro, Auszahlung
  for (const a of db.accounts) {
    const r = runtime.get(a.id)
    if (!r || r.status !== 'online' || !r.bot) continue
    try {
      if (a.starsEvery > 0 && !r.starsWait && Date.now() - (a.starsLast || 0) >= a.starsEvery * 60e3) { a.starsLast = Date.now(); askStars(r, a) }
      const s = a.sell
      if (!s) continue
      const gg = guiOf(a); const guiOn = gg && gg.on // Sell-GUI-Makro ersetzt das Befehls-Makro
      if (s.pay && s.pay.on && !r.balWait && !r.sellWait && Date.now() - (s.pay.last || r.since) >= s.pay.every * 60e3) runPayout(r, a)
      if (guiOn || !s.on || r.sellWait || r.balWait || Date.now() - (s.last || r.since) < s.every * 60e3) continue
      if (s.minSlots > 0 && r.bot.inventory && r.bot.inventory.emptySlotCount && 36 - r.bot.inventory.emptySlotCount() < s.minSlots) continue
      runSell(r, a)
    } catch (e) { note(r, 'Makro-Fehler: ' + e.message) }
  }
}, 15e3)
function bedrockSend(client, text) { // Chat und Befehle für Bedrock; probiert mehrere Paketformate, falls eines abgelehnt wird
  const name = (client.profile && client.profile.name) || client.username || ''
  const xuid = (client.profile && client.profile.xuid) || ''
  const tries = []
  if (text.startsWith('/')) {
    const origin = { type: 'player', uuid: '00000000-0000-0000-0000-000000000000', request_id: '', player_entity_id: '' }
    for (const version of ['52', 52, 'latest']) tries.push(() => client.queue('command_request', { command: text, origin, internal: false, version }))
  } else {
    tries.push(() => client.queue('text', { type: 'chat', needs_translation: false, source_name: name, xuid, platform_chat_id: '', filtered_message: '', message: text }))
    tries.push(() => client.queue('text', { type: 'chat', needs_translation: false, source_name: name, xuid: '', platform_chat_id: '', message: text }))
  }
  let last
  for (const t of tries) { try { t(); return } catch (e) { last = e } }
  throw last
}

function startBot(acc) {
  const r = rt(acc.id)
  const srv = db.servers.find(s => s.id === acc.serverId)
  if (!srv) return note(r, 'Server nicht gefunden')
  if (r.bot) return
  r.wanted = true; r.status = 'connecting'
  const [host, port] = srv.host.split(':')
  const onCode = d => { r.msa = { code: d.user_code, url: d.verification_uri }; r.status = 'login'; note(r, 'Microsoft-Login nötig') }
  const up = bot => {
    r.status = 'online'; r.since = Date.now(); r.msa = null; note(r, 'Verbunden')
    pushAuth(acc.id); clearInterval(r.push); r.push = setInterval(() => pushAuth(acc.id), 10 * 60e3)
    if (bot) setTimeout(() => { try { startGui(r, acc) } catch {} }, 500) // Sell-GUI-Makro starten
    if (bot) { // Anti-AFK nur für Java: alle 30 s kurz umsehen und springen
      r.afk = setInterval(() => {
        try {
          bot.look(Math.random() * Math.PI * 2, 0, true)
          bot.setControlState('jump', true); setTimeout(() => bot.setControlState('jump', false), 300)
        } catch {}
      }, 30000)
    }
  }
  const down = reason => {
    if (r.since && Date.now() - r.since > 120e3) r.fails = 0 // lief länger als 2 Min.: Zähler zurücksetzen
    stopGui(r); stopViewer(r); clearInterval(r.afk); clearInterval(r.push); r.bot = null; r.since = 0
    r.status = r.wanted ? 'reconnecting' : 'offline'
    note(r, 'Getrennt: ' + (reason || 'unbekannt'))
    if (r.wanted) {
      clearTimeout(r.timer)
      const wait = Math.min(30e3 * 2 ** (r.fails || 0), 300e3); r.fails = (r.fails || 0) + 1
      note(r, 'Neuer Versuch in ' + Math.round(wait / 1000) + ' s')
      r.timer = setTimeout(() => startBot(acc), wait)
    }
  }
  try {
    if (srv.edition === 'bedrock') {
      const opts = { host, port: port ? +port : 19132, username: acc.name, offline: false, profilesFolder: authDir(acc.id), onMsaCode: onCode }
      if (srv.version && srv.version !== 'auto') opts.version = srv.version
      const client = bedrock.createClient(opts)
      r.bot = client
      client.once('spawn', () => {
        up(null)
        r.afk = setInterval(() => { try { client.queue('animate', { action_id: 'swing_arm', runtime_entity_id: r.bd.rid }) } catch {} }, 45000) // einfache Aktivität gegen AFK-Kicks
      })
      client.on('close', () => down('Verbindung geschlossen'))
      client.on('disconnect', p => note(r, 'Kick: ' + String((p && (p.message || p.reason)) || '').slice(0, 120)))
      client.on('text', p => {
        if (!p) return
        let line = null
        if (p.type === 'translation' && /commands\.message\.display\.incoming/.test(p.message || '') && Array.isArray(p.parameters)) line = p.parameters[0] + ' whispers to you: ' + p.parameters[1]
        else if (p.type === 'whisper') line = (p.source_name || '?') + ' whispers to you: ' + (p.message || '')
        else if (p.message) line = (p.source_name ? p.source_name + ': ' : '') + p.message
        if (line) con(r, 'chat', line)
      })
      client.on('error', e => note(r, 'Fehler: ' + e.message))
      r.bd = { rid: null, pos: null, health: null, food: null, players: new Map() } // Live-Daten aus den Bedrock-Paketen
      client.on('start_game', p => { try { r.bd.rid = p.runtime_entity_id; r.bd.pos = p.player_position } catch {} })
      client.on('move_player', p => { try { if (String(p.runtime_id) === String(r.bd.rid)) r.bd.pos = p.position; else { const q = r.bd.players.get(String(p.runtime_id)); if (q) q.pos = p.position } } catch {} })
      client.on('add_player', p => { try { r.bd.players.set(String(p.runtime_id), { name: p.username, pos: p.position }) } catch {} })
      client.on('remove_entity', p => { try { r.bd.players.delete(String(p.entity_id_self)) } catch {} })
      client.on('update_attributes', p => { try { if (String(p.runtime_entity_id) !== String(r.bd.rid)) return; for (const at of p.attributes) { if (at.name === 'minecraft:health') r.bd.health = at.current; if (at.name === 'minecraft:player.hunger') r.bd.food = at.current } } catch {} })
      client.on('available_commands', p => { try { r.cmds = [...new Set((p.command_data || []).map(c => '/' + c.name))].sort().slice(0, 500) } catch {} })
    } else {
      const bot = mineflayer.createBot({
        host, port: port ? +port : 25565,
        username: acc.name, auth: 'microsoft', version: srv.version,
        profilesFolder: authDir(acc.id), onMsaCode: onCode, hideErrors: true
      })
      r.bot = bot
      bot.once('spawn', () => up(bot))
      bot.on('messagestr', m => con(r, 'chat', m))
      bot.on('actionBar', m => { if (r.starsWait) r.starsWait.lines.push(String(m).replace(/§./g, '')) })
      bot._client.on('declare_commands', p => { try { r.cmds = cmdsFrom(p) } catch {} })
      bot.on('end', down)
      bot.on('kicked', e => note(r, 'Kick: ' + String(JSON.stringify(e)).slice(0, 120)))
      bot.on('error', e => note(r, 'Fehler: ' + e.message))
    }
  } catch (e) { note(r, 'Fehler: ' + e.message); down(e.message) }
}
function stopBot(acc) {
  const r = rt(acc.id)
  r.wanted = false
  stopGui(r); stopViewer(r); clearTimeout(r.timer); clearInterval(r.afk); clearInterval(r.push)
  if (r.bot) { try { (r.bot.quit || r.bot.close).call(r.bot) } catch {} r.bot = null }
  r.status = 'offline'; r.since = 0; r.msa = null
}
const dropAccount = a => {
  stopBot(a)
  if (REMOTE) remoteCmd(['DEL', 'afk:auth:' + a.id]).catch(() => {})
  db.accounts = db.accounts.filter(x => x.id !== a.id)
}
// Jede Minute: Accounts ohne gültigen Tarif stoppen
setInterval(() => {
  db.accounts.forEach(a => { if (rt(a.id).wanted && !limitOf(owner(a))) { a.autostart = false; stopBot(a); note(rt(a.id), 'Tarif abgelaufen'); save() } })
}, 60e3)

// ---------- API ----------
const app = express()
app.set('trust proxy', 1)
app.use(express.json({ limit: '10kb' }))
app.get('/health', (_, res) => res.send('ok'))

// Angemeldet bleiben: Sitzungen werden (als Hash) mit der Datenbank gespeichert und gelten 30 Tage nach der letzten Nutzung
const sessions = new Map() // Hash des Tokens -> { uid, at }
const SESSION_MS = 30 * 24 * 3600e3
const sha = t => crypto.createHash('sha256').update(String(t)).digest('hex')
let sessionsDirty = false
function newSession(uid) {
  const token = crypto.randomBytes(24).toString('hex')
  sessions.set(sha(token), { uid, at: Date.now() }); save()
  return token
}
setInterval(() => {
  const now = Date.now()
  for (const [h, x] of sessions) if (now - x.at > SESSION_MS) { sessions.delete(h); sessionsDirty = true }
  if (sessionsDirty) { sessionsDirty = false; save() }
}, 10 * 60e3)
const tries = new Map()
const limited = (ip, max, windowMs) => {
  const t = tries.get(ip) || { n: 0, at: Date.now() }
  if (Date.now() - t.at > windowMs) { t.n = 0; t.at = Date.now() }
  tries.set(ip, t)
  return t
}
// Anmeldung mit Microsoft-Account (Geräte-Code). Funktioniert für Java- und Bedrock-Accounts.
const pending = new Map()
setInterval(() => { for (const [k, p] of pending) if (Date.now() - p.created > 15 * 60e3) pending.delete(k) }, 60e3)
async function gamertag(x) {
  try {
    const r = await fetch('https://profile.xboxlive.com/users/me/profile/settings?settings=Gamertag', {
      headers: { Authorization: `XBL3.0 x=${x.userHash};${x.XSTSToken}`, 'x-xbl-contract-version': '2', Accept: 'application/json' }
    })
    const j = await r.json()
    return j.profileUsers[0].settings.find(s => s.id === 'Gamertag').value
  } catch { return null }
}
app.post('/api/ms/start', (req, res) => {
  const t = limited('ms' + req.ip, 10, 3600e3)
  if (t.n >= 10 || pending.size >= 30) return res.status(429).json({ error: 'Zu viele Anmeldungen, versuche es später.' })
  t.n++
  const role = req.body.role === 'host' ? 'host' : 'user'
  const pid = crypto.randomBytes(16).toString('hex')
  const p = { status: 'pending', code: null, url: null, created: Date.now() }
  pending.set(pid, p)
  const dir = path.join(DATA_DIR, 'panel-auth', pid)
  const flow = new Authflow('panel', dir, { authTitle: Titles.MinecraftNintendoSwitch, deviceType: 'Nintendo', flow: 'live' },
    d => { p.code = d.user_code; p.url = d.verification_uri })
  flow.getXboxToken('http://xboxlive.com').then(async x => {
    const xuid = String(x.userXUID || '')
    if (!xuid) throw new Error('keine XUID erhalten')
    const gt = ((await gamertag(x)) || 'Spieler-' + xuid.slice(-4)).slice(0, 40)
    let u = db.users.find(v => v.xuid === xuid)
    if (!u) { u = { id: id(), name: gt, xuid, role, approved: false, planId: null, expiresAt: 0, created: Date.now() }; db.users.push(u); save() }
    else if ((u.role || 'user') !== role) { p.status = 'role'; p.role = u.role || 'user'; return }
    else if (u.name !== gt) { u.name = gt; save() }
    if (!u.approved) { p.status = 'approval'; return }
    p.token = newSession(u.id); p.status = 'done'
  }).catch(e => { console.error('MS-Login fehlgeschlagen:', e.message); p.status = 'error' })
    .finally(() => fs.rm(dir, { recursive: true, force: true }, () => {})) // Panel-Tokens werden nicht gespeichert
  res.json({ pid })
})
app.get('/api/ms/poll/:pid', (req, res) => {
  const p = pending.get(req.params.pid)
  if (!p) return res.status(404).json({ status: 'error' })
  const out = { status: p.status, code: p.code, url: p.url, token: p.token, role: p.role }
  if (['done', 'approval', 'role', 'error'].includes(p.status)) pending.delete(req.params.pid)
  res.json(out)
})

// Anmeldung mit Minecraft: Der Benutzer schreibt dem Login-Bot im Spiel per /msg einen Code (10 Minuten gültig)
const loginCodes = new Map() // Code -> { pid, at, done, token, error }
const loginPids = new Map() // pid -> Code
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
const NAMEPAT = '[A-Za-z0-9_.]{2,20}' // Bedrock-Spieler über Geyser beginnen mit einem Punkt
// Nur Muster, die am Zeilenanfang beginnen: so kann niemand mit normalem Chat einen fremden Namen vortäuschen
const WHISPER_RES = [
  new RegExp('^\\[?(' + NAMEPAT + ')\\]?\\s*(?:->|→|»|>>)\\s*(?:me|you|dir|mich)\\]?\\s*[:»>-]*\\s*(.+)$', 'i'),
  new RegExp('^\\[?(' + NAMEPAT + ')\\s+whispers(?: to you)?\\]?:?\\s*(.+)$', 'i'),
  new RegExp('^(?:From|Von)\\s+(' + NAMEPAT + ')\\s*[:»>-]\\s*(.+)$', 'i'),
  new RegExp('^[\\[(](?:From|Von)\\s+(' + NAMEPAT + ')[\\])]\\s*(.+)$', 'i'),
  new RegExp('^(' + NAMEPAT + ')\\s+flüstert dir zu:?\\s*(.+)$', 'i')
]
let customRe = null // optional: eigenes Muster mit benannten Gruppen (?<name>...) und (?<msg>...)
try { if (process.env.LOGIN_MSG_REGEX) customRe = new RegExp(process.env.LOGIN_MSG_REGEX, 'i') } catch {}
function parseWhisper(line) {
  const t = String(line).trim()
  if (customRe) { const m = t.match(customRe); if (m && m.groups && m.groups.name && m.groups.msg) return { name: m.groups.name, msg: m.groups.msg.trim() } }
  for (const re of WHISPER_RES) { const m = t.match(re); if (m) return { name: m[1], msg: m[2].trim() } }
  return null
}
const loginTries = new Map()
function onLoginChat(text) {
  const w = parseWhisper(text)
  if (!w) return
  const code = w.msg.toUpperCase()
  if (!/^[A-Z]{6}$/.test(code)) return
  const key = w.name.toLowerCase(), tr = loginTries.get(key) || { n: 0, at: Date.now() }
  if (Date.now() - tr.at > 60e3) { tr.n = 0; tr.at = Date.now() }
  loginTries.set(key, tr)
  if (++tr.n > 10) return // höchstens 10 Versuche pro Minute und Spieler
  const p = loginCodes.get(code)
  if (!p || p.done || Date.now() - p.at > 600e3 || key === 'admin') return
  let u = db.users.find(x => x.mc === key)
  if (!u) {
    u = { id: id(), name: w.name, mc: key, role: 'user', approved: process.env.REQUIRE_APPROVAL !== '1', planId: null, expiresAt: 0, created: Date.now() }
    db.users.push(u); save() // Zugang wird automatisch erstellt
  }
  p.done = true
  if (!u.approved) p.error = 'Dein Zugang wurde erstellt und wartet auf die Freischaltung durch den Admin.'
  else p.token = newSession(u.id)
}
setInterval(() => { for (const [c, p] of loginCodes) if (Date.now() - p.at > 660e3) { loginCodes.delete(c); loginPids.delete(p.pid) } }, 60e3)
app.post('/api/mc/start', (req, res) => {
  const t = limited('mc' + req.ip, 10, 3600e3)
  if (t.n >= 10) return res.status(429).json({ error: 'Zu viele Codes angefordert. Versuche es später erneut.' })
  const lb = db.loginBot, acc = lb && db.accounts.find(a => a.id === lb.accountId)
  if (!acc) return res.status(503).json({ error: 'Die Anmeldung per Minecraft ist noch nicht eingerichtet.' })
  if (rt(acc.id).status !== 'online') return res.status(503).json({ error: 'Der Login-Bot ist gerade offline. Versuche es in einer Minute erneut.' })
  t.n++
  let code
  do { code = Array.from({ length: 6 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join('') } while (loginCodes.has(code))
  const pid = crypto.randomBytes(16).toString('hex'), name = lb.name || acc.name
  loginCodes.set(code, { pid, at: Date.now(), done: false }); loginPids.set(pid, code)
  res.json({ pid, command: '/msg ' + name + ' ' + code, expiresIn: 600 })
})
app.get('/api/mc/poll/:pid', (req, res) => {
  const code = loginPids.get(req.params.pid), p = code && loginCodes.get(code)
  if (!p || Date.now() - p.at > 600e3) return res.json({ status: 'expired' })
  if (!p.done) return res.json({ status: 'pending' })
  loginCodes.delete(code); loginPids.delete(req.params.pid)
  res.json(p.error ? { status: 'error', error: p.error } : { status: 'done', token: p.token })
})

// Registrierung und Anmeldung mit Benutzername und Passwort (Admin: Benutzername "admin" + ADMIN_PASSWORD)
const NAME = /^[A-Za-z0-9_]{3,20}$/
app.post('/api/register', (req, res) => {
  const t = limited('reg' + req.ip, 3, 3600e3)
  if (t.n >= 3) return res.status(429).json({ error: 'Zu viele Registrierungen von dieser Adresse. Versuche es später erneut.' })
  const name = String(req.body.username || '').trim(), pw = String(req.body.password || '')
  const role = req.body.role === 'host' ? 'host' : 'user'
  if (!NAME.test(name) || name.toLowerCase() === 'admin') return res.status(400).json({ error: 'Benutzername: 3–20 Zeichen (Buchstaben, Zahlen, _).' })
  if (pw.length < 14) return res.status(400).json({ error: 'Das Passwort braucht mindestens 14 Zeichen.' })
  if (pw.length > 200) return res.status(400).json({ error: 'Das Passwort ist zu lang.' })
  if (db.users.some(u => u.name.toLowerCase() === name.toLowerCase())) return res.status(400).json({ error: 'Dieser Benutzername ist schon vergeben.' })
  const salt = crypto.randomBytes(16).toString('hex')
  const approved = role === 'user' && process.env.REQUIRE_APPROVAL !== '1' // Hosts schaltet immer der Admin frei
  const u = { id: id(), name, role, salt, hash: hash(pw, salt), approved, planId: null, expiresAt: 0, created: Date.now() }
  db.users.push(u); t.n++; save()
  if (!approved) return res.json({ message: 'Registriert! Der Admin schaltet deinen Account noch frei.' })
  res.json({ token: newSession(u.id) })
})
app.post('/api/login', (req, res) => {
  const t = limited('log' + req.ip, 8, 15 * 60e3)
  if (t.n >= 8) return res.status(429).json({ error: 'Zu viele Versuche, warte 15 Minuten.' })
  const name = String(req.body.username || 'admin').trim(), pw = String(req.body.password || '')
  const fail = () => { t.n++; return res.status(401).json({ error: 'Benutzername oder Passwort falsch.' }) }
  if (name.toLowerCase() === 'admin') return safeEq(pw, PASSWORD) ? res.json({ token: newSession('admin') }) : fail()
  const u = db.users.find(x => x.name.toLowerCase() === name.toLowerCase())
  const ok = u && u.hash ? safeEq(hash(pw, u.salt), u.hash) : (hash(pw, 'x'), false)
  if (!ok) return fail()
  if (!u.approved) return res.status(403).json({ error: 'Dein Account wartet noch auf die Freischaltung durch den Admin.' })
  res.json({ token: newSession(u.id) })
})

const auth = (req, res, next) => {
  const h = sha((req.headers.authorization || '').replace('Bearer ', '')), s = sessions.get(h)
  if (!s || Date.now() - s.at > SESSION_MS) { sessions.delete(h); return res.status(401).json({ error: 'Nicht angemeldet' }) }
  if (Date.now() - s.at > 3600e3) sessionsDirty = true
  s.at = Date.now()
  if (s.uid !== 'admin' && !db.users.find(u => u.id === s.uid && u.approved)) return res.status(401).json({ error: 'Nicht angemeldet' })
  const u0 = db.users.find(u => u.id === s.uid)
  req.user = { id: s.uid, admin: s.uid === 'admin', role: s.uid === 'admin' ? 'admin' : (u0.role || 'user') }
  next()
}
const adminOnly = (req, res, next) => (req.user.admin ? next() : res.status(403).json({ error: 'Nur für Admins' }))
app.use('/api', auth)

const view = a => {
  const r = rt(a.id)
  return { id: a.id, name: a.name, serverId: a.serverId, status: r.status, uptimeMs: r.since ? Date.now() - r.since : 0, msa: r.msa, log: r.log.slice(0, 5) }
}
const mine = (list, x, req) => list.find(i => i.id === x && owner(i) === req.user.id)

app.get('/api/me', (req, res) => {
  const u = db.users.find(x => x.id === req.user.id), p = planOf(req.user.id)
  res.json({ name: req.user.admin ? 'admin' : u.name, admin: req.user.admin, role: req.user.role, plan: p && { name: p.name, maxAccounts: p.maxAccounts }, expiresAt: req.user.admin ? 0 : u && u.expiresAt })
})
const hostView = s => {
  const l = db.accounts.filter(a => a.serverId === s.id), h = db.users.find(u => u.id === owner(s))
  return { id: s.id, name: s.name, host: s.host, edition: s.edition, version: s.version, open: s.open, maxBots: s.maxBots,
    bots: l.length, online: l.filter(a => rt(a.id).status === 'online').length, hostName: h ? h.name : 'Admin' }
}
app.get('/api/state', (req, res) => res.json({
  servers: db.servers.filter(s => owner(s) === req.user.id).map(s => (s.public ? hostView(s) : s)),
  hosted: db.servers.filter(s => s.public).map(hostView),
  accounts: db.accounts.filter(a => owner(a) === req.user.id).map(view)
}))

app.post('/api/servers', (req, res) => {
  const { name, host, version } = req.body
  if (!name || !host) return res.status(400).json({ error: 'Name und Adresse nötig' })
  const cap = req.user.role === 'host' ? 3 : 5
  if (!req.user.admin && db.servers.filter(s => owner(s) === req.user.id).length >= cap) return res.status(400).json({ error: 'Maximal ' + cap + ' Server.' })
  if (!/^[A-Za-z0-9.\-:]{3,100}$/.test(String(host))) return res.status(400).json({ error: 'Ungültige Server-Adresse' })
  const edition = req.body.edition === 'bedrock' ? 'bedrock' : 'java'
  const s = { id: id(), ownerId: req.user.id, name: String(name).slice(0, 40), host: String(host), edition, version: edition === 'bedrock' ? 'auto' : String(version || '1.21.11').slice(0, 10), public: req.user.role === 'host', open: true, maxBots: Math.min(Math.max(+req.body.maxBots || 5, 1), 50) }
  db.servers.push(s); save(); res.json(s)
})
app.delete('/api/servers/:id', (req, res) => {
  const s = mine(db.servers, req.params.id, req)
  if (!s) return res.status(404).json({ error: 'Nicht gefunden' })
  db.accounts.filter(a => a.serverId === s.id).forEach(dropAccount)
  db.servers = db.servers.filter(x => x.id !== s.id); save(); res.json({ ok: true })
})
app.post('/api/servers/:id/settings', (req, res) => {
  const s = mine(db.servers, req.params.id, req)
  if (!s || !s.public) return res.status(404).json({ error: 'Nicht gefunden' })
  if (typeof req.body.open === 'boolean') s.open = req.body.open
  if (req.body.maxBots) s.maxBots = Math.min(Math.max(+req.body.maxBots || 1, 1), 50)
  if (!s.open) db.accounts.filter(a => a.serverId === s.id).forEach(a => { a.autostart = false; stopBot(a); note(rt(a.id), 'Host hat AFK pausiert') })
  save(); res.json({ ok: true })
})
app.post('/api/accounts', (req, res) => {
  const { name, serverId } = req.body
  const srv = db.servers.find(s => s.id === serverId && (owner(s) === req.user.id || (s.public && s.open)))
  if (!name || !srv) return res.status(400).json({ error: 'Name und gültiger Server nötig' })
  if (srv.public && db.accounts.filter(a => a.serverId === srv.id).length >= srv.maxBots) return res.status(403).json({ error: 'Dieser Server hat sein Bot-Limit erreicht.' })
  const count = db.accounts.filter(a => owner(a) === req.user.id).length
  if (count >= limitOf(req.user.id)) return res.status(403).json({ error: 'Kein aktiver Tarif oder Account-Limit erreicht.' })
  const a = { id: id(), ownerId: req.user.id, name: String(name).slice(0, 40), serverId }
  db.accounts.push(a); save(); res.json(view(a))
})
app.post('/api/accounts/:id/start', async (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  if (!limitOf(req.user.id)) return res.status(403).json({ error: 'Kein aktiver Tarif.' })
  const sv = db.servers.find(x => x.id === a.serverId)
  if (sv && sv.public && !sv.open) return res.status(403).json({ error: 'Der Host hat AFK auf diesem Server pausiert.' })
  a.autostart = true; save(); await ensureAuth(a.id); startBot(a); res.json(view(a))
})
app.post('/api/accounts/:id/stop', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  a.autostart = false; save(); stopBot(a); res.json(view(a))
})
app.delete('/api/accounts/:id', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (a) { dropAccount(a); save() }
  res.json({ ok: true })
})

// Konsole: Live-Ansicht und Befehle
app.get('/api/accounts/:id/console', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id), since = +req.query.since || 0
  res.json({ status: r.status, uptimeMs: r.since ? Date.now() - r.since : 0, info: infoOf(r), lines: r.con.filter(l => l.n > since), commands: req.query.cmds ? (r.cmds || []) : undefined, sell: a.sell ? sellView(a.sell) : null, starsCmd: a.starsCmd || '/stars', gui: (() => { const g = guiOf(a), st = a.guiStats; return { on: !!(g && g.on), stats: st ? { rounds: st.rounds, items: st.items, earned: st.earned, lastGain: st.lastGain, last: st.last, rate: rateFrom(st.hist) } : null } })(), stars: r.stars || null, starsEvery: a.starsEvery || 0, rate: starRate(a) })
})
app.get('/api/accounts/:id/view', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  res.json(viewOf(rt(a.id)))
})
app.post('/api/accounts/:id/view3d', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id)
  if (!PV || !HP) return res.status(501).json({ error: '3D-Ansicht ist auf dem Server nicht installiert.' })
  if (r.status !== 'online' || !r.bot || !r.bot.entity) return res.status(409).json({ error: 'Der Java-Bot muss online sein.' })
  if (!VIEWER_VERSIONS.includes(r.bot.version)) {
    const srv = db.servers.find(x => x.id === a.serverId)
    if (req.body.auto && srv && srv.edition !== 'bedrock' && owner(srv) === req.user.id) { // automatisch auf eine unterstützte Version wechseln
      srv.version = '1.21.4'; save(); stopBot(a); setTimeout(() => startBot(a), 2000)
      return res.json({ retry: true })
    }
    return res.status(400).json({ error: 'Die 3D-Ansicht unterstützt nur diese Versionen: ' + VIEWER_VERSIONS.slice(-5).join(', ') + ' (und ältere). Dein Bot nutzt ' + r.bot.version + '. Ändere die Version beim Server auf 1.21.4.' })
  }
  stopViewer(r)
  if (viewers.size >= MAX_VIEWERS) return res.status(429).json({ error: 'Es läuft schon eine 3D-Ansicht. Beende sie zuerst (Speicher ist begrenzt).' })
  try {
    const v = startViewer(r, req.body.mode === 'first' ? 'first' : 'third', a.id)
    note(r, '3D-Ansicht gestartet')
    res.json({ url: '/v/' + v.key + '/' })
  } catch (e) { stopViewer(r); res.status(500).json({ error: '3D-Ansicht fehlgeschlagen: ' + e.message }) }
})
app.delete('/api/accounts/:id/view3d', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (a) stopViewer(rt(a.id))
  res.json({ ok: true })
})
const ctlAt = new Map()
app.post('/api/accounts/:id/control', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id), b = r.bot
  if (!b || r.status !== 'online' || !b.entity) return res.status(409).json({ error: 'Der Java-Bot muss online sein.' })
  if (Date.now() - (ctlAt.get(a.id) || 0) < 40) return res.status(429).json({ error: 'zu schnell' })
  ctlAt.set(a.id, Date.now())
  const act = String(req.body.action || '')
  try {
    if (['forward', 'back', 'left', 'right', 'jump', 'sneak', 'sprint'].includes(act)) {
      const on = !!req.body.on
      r.ctl = r.ctl || {}
      clearTimeout(r.ctl[act])
      b.setControlState(act, on)
      if (on) r.ctl[act] = setTimeout(() => { try { b.setControlState(act, false) } catch {} }, 2000) // stoppt von selbst, falls die Verbindung abreißt
      return res.json({ ok: true })
    }
    if (act === 'look') {
      const dy = Math.max(-1, Math.min(1, +req.body.dyaw || 0)), dp = Math.max(-1, Math.min(1, +req.body.dpitch || 0))
      b.look(b.entity.yaw + dy, Math.max(-1.5, Math.min(1.5, b.entity.pitch + dp)), true)
      return res.json({ ok: true })
    }
    res.status(400).json({ error: 'Unbekannte Aktion' })
  } catch (e) { res.status(500).json({ error: e.message }) }
})
app.post('/api/servers/:id/version', (req, res) => {
  const s = mine(db.servers, req.params.id, req), v = String(req.body.version || '').trim()
  if (!s || s.edition === 'bedrock') return res.status(404).json({ error: 'Nicht gefunden' })
  if (!/^1\.\d{1,2}(\.\d{1,2})?$/.test(v)) return res.status(400).json({ error: 'Ungültige Version, Beispiel: 1.21.4' })
  s.version = v; save()
  db.accounts.filter(a => a.serverId === s.id && rt(a.id).wanted).forEach(a => { stopBot(a); setTimeout(() => startBot(a), 2000) }) // mit neuer Version neu verbinden
  res.json({ ok: true })
})
app.post('/api/accounts/:id/macro', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const b = req.body, ok = c => /^\/[^\r\n]{1,99}$/.test(c)
  const cmds = (Array.isArray(b.cmds) ? b.cmds : String(b.cmds || b.cmd || '/sell all').split('\n')).map(x => String(x).trim()).filter(Boolean)
  const starsCmd = String(b.starsCmd || '/stars').trim()
  if (!cmds.length || cmds.length > 5 || !cmds.every(ok) || !ok(starsCmd)) return res.status(400).json({ error: 'Höchstens 5 Verkaufsbefehle, jeder beginnt mit / (höchstens 100 Zeichen).' })
  const num = (v, lo, hi, d) => Math.min(Math.max(Math.round(+v || d), lo), hi)
  const prev = a.sell || {}, pp = prev.pay || {}, bp = b.pay || {}
  const pay = {
    on: !!bp.on, to: String(bp.to || '').trim(), cmd: String(bp.cmd || '/pay {name} {amount}').trim(), balCmd: String(bp.balCmd || '/bal').trim(),
    every: num(bp.every, 5, 1440, 30), keep: num(bp.keep, 0, 1e12, 0), min: num(bp.min, 1, 1e12, 1), max: num(bp.max, 0, 1e12, 0),
    last: pp.last || 0, total: pp.total || 0, count: pp.count || 0
  }
  if (pay.on && (!/^[A-Za-z0-9_.]{2,20}$/.test(pay.to) || !ok(pay.cmd) || !pay.cmd.includes('{name}') || !pay.cmd.includes('{amount}') || !ok(pay.balCmd)))
    return res.status(400).json({ error: 'Auszahlung: Empfänger (Spielername) angeben. Der Befehl braucht {name} und {amount}, z. B. /pay {name} {amount}.' })
  a.sell = {
    on: !!b.on, cmds, cmd: cmds[0], every: num(b.every, 1, 240, 10), minSlots: num(b.minSlots, 0, 36, 0), pay,
    last: prev.last || 0, count: b.reset ? 0 : prev.count || 0, earned: b.reset ? 0 : prev.earned || 0, lastGain: prev.lastGain || 0, hist: b.reset ? [] : prev.hist || []
  }
  if (b.reset) { a.sell.pay.total = 0; a.sell.pay.count = 0 }
  a.starsCmd = starsCmd; a.starsEvery = num(b.starsEvery, 0, 240, 0); save()
  res.json({ ok: true })
})
app.post('/api/accounts/:id/sellnow', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id)
  if (!r.bot || r.status !== 'online') return res.status(409).json({ error: 'Der Bot ist nicht online.' })
  if (Date.now() - (lastCmd.get(a.id) || 0) < 1500) return res.status(429).json({ error: 'Bitte kurz warten.' })
  lastCmd.set(a.id, Date.now())
  if (!a.sell) a.sell = { on: false, cmds: ['/sell all'], cmd: '/sell all', every: 10, minSlots: 0, last: 0, count: 0 }
  if (r.sellWait) return res.status(409).json({ error: 'Ein Verkauf läuft noch, warte einen Moment.' })
  try { runSell(r, a); res.json({ ok: true }) } catch (e) { res.status(500).json({ error: 'Senden fehlgeschlagen: ' + e.message }) }
})
const compAt = new Map()
app.get('/api/accounts/:id/complete', async (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id), b = r.bot, text = String(req.query.text || '').slice(0, 200)
  if (!b || r.status !== 'online' || !b.entity || typeof b.tabComplete !== 'function' || !text.startsWith('/')) return res.json({ matches: [] })
  if (Date.now() - (compAt.get(a.id) || 0) < 120) return res.json({ matches: [] })
  compAt.set(a.id, Date.now())
  try { // fragt den Server selbst: er kennt alle seine Befehle und Argumente
    const m = await Promise.race([b.tabComplete(text, true, false, 2500), new Promise(ok => setTimeout(() => ok([]), 2700))])
    const matches = (m || []).map(x => (typeof x === 'string' ? x : (x && x.match) || '')).filter(Boolean).slice(0, 60)
    res.json({ matches })
  } catch { res.json({ matches: [] }) }
})
app.get('/api/sellgui', (req, res) => {
  const mineAcc = db.accounts.filter(a => owner(a) === req.user.id)
  const servers = db.servers.filter(s => owner(s) === req.user.id || mineAcc.some(a => a.serverId === s.id)).map(s => ({ id: s.id, name: s.name, edition: s.edition }))
  const accounts = mineAcc.map(a => { const st = a.guiStats; return { id: a.id, name: a.name, serverId: a.serverId, own: a.gui || null, title: a.guiTitle || '', stats: st ? { rounds: st.rounds, items: st.items, earned: st.earned, lastGain: st.lastGain, last: st.last, rate: rateFrom(st.hist) } : null } })
  res.json({ servers, accounts, profiles: (db.gui && db.gui[req.user.id]) || {}, defaults: guiDefaults() })
})
app.post('/api/sellgui', (req, res) => {
  const b = req.body || {}
  if (b.scope === 'profile') {
    const s = db.servers.find(x => x.id === b.serverId)
    if (!s || !(owner(s) === req.user.id || db.accounts.some(a => a.serverId === s.id && owner(a) === req.user.id))) return res.status(404).json({ error: 'Server nicht gefunden' })
    const c = cleanGui(b.settings || {})
    if (c.error) return res.status(400).json({ error: c.error })
    db.gui = db.gui || {}; db.gui[req.user.id] = db.gui[req.user.id] || {}; db.gui[req.user.id][s.id] = c.ok
    save()
    db.accounts.filter(a => owner(a) === req.user.id && a.serverId === s.id && !a.gui).forEach(restartGui)
  } else if (b.scope === 'account') {
    const a = mine(db.accounts, b.accountId, req)
    if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
    if (b.settings === null) delete a.gui
    else { const c = cleanGui(b.settings || {}); if (c.error) return res.status(400).json({ error: c.error }); a.gui = c.ok }
    save(); restartGui(a)
  } else return res.status(400).json({ error: 'Unbekannter Bereich' })
  res.json({ ok: true })
})
const lastCmd = new Map()
app.post('/api/accounts/:id/command', (req, res) => {
  const a = mine(db.accounts, req.params.id, req)
  if (!a) return res.status(404).json({ error: 'Account nicht gefunden' })
  const r = rt(a.id), text = String(req.body.text || '').trim()
  if (!text || text.length > 200) return res.status(400).json({ error: 'Befehl leer oder zu lang (max. 200 Zeichen).' })
  if (r.status !== 'online' || !r.bot) return res.status(409).json({ error: 'Der Bot ist nicht online.' })
  if (Date.now() - (lastCmd.get(a.id) || 0) < 1500) return res.status(429).json({ error: 'Bitte langsamer: max. 1 Befehl alle 1,5 Sekunden.' })
  lastCmd.set(a.id, Date.now())
  if (/^\/stars$/i.test(text)) { try { askStars(r, a) } catch (e) { return res.status(500).json({ error: 'Senden fehlgeschlagen: ' + e.message }) } return res.json({ ok: true }) }
  try {
    if (r.bot.entity) r.bot.chat(text); else bedrockSend(r.bot, text)
    con(r, 'cmd', '> ' + text)
    res.json({ ok: true })
  } catch (e) { res.status(500).json({ error: 'Senden fehlgeschlagen: ' + e.message }) }
})

// Tarife, Codes, Ankündigungen (für alle lesbar)
app.get('/api/plans', (req, res) => res.json(db.plans.filter(p => p.active || req.user.admin)))
app.get('/api/news', (_, res) => res.json(db.news.slice().reverse().slice(0, 20)))
app.post('/api/redeem', (req, res) => {
  const c = db.codes.find(x => x.code === String(req.body.code || '').trim().toUpperCase())
  const u = db.users.find(x => x.id === req.user.id)
  if (!u) return res.status(400).json({ error: 'Der Admin braucht keinen Code.' })
  if (!c) return res.status(404).json({ error: 'Code ungültig.' })
  if (c.redeemedBy.includes(u.id)) return res.status(400).json({ error: 'Du hast diesen Code schon eingelöst.' })
  if (!db.plans.find(p => p.id === c.planId)) return res.status(400).json({ error: 'Tarif existiert nicht mehr.' })
  c.redeemedBy.push(u.id); grant(u, c.planId, c.days); save()
  res.json({ ok: true })
})

// ---------- Admin ----------
const admin = express.Router()
admin.use(adminOnly)
admin.post('/plans', (req, res) => {
  const { name, price, maxAccounts } = req.body
  if (!name || !(+maxAccounts > 0)) return res.status(400).json({ error: 'Name und Account-Anzahl nötig' })
  const p = { id: id(), name: String(name).slice(0, 40), price: String(price || 'Kostenlos').slice(0, 30), maxAccounts: Math.min(+maxAccounts, 50), active: true }
  db.plans.push(p); save(); res.json(p)
})
admin.post('/plans/:id/toggle', (req, res) => {
  const p = db.plans.find(x => x.id === req.params.id)
  if (!p) return res.status(404).json({ error: 'Nicht gefunden' })
  p.active = !p.active; save(); res.json(p)
})
admin.delete('/plans/:id', (req, res) => {
  db.plans = db.plans.filter(p => p.id !== req.params.id)
  db.codes = db.codes.filter(c => c.planId !== req.params.id); save(); res.json({ ok: true })
})
admin.get('/loginbot', (_, res) => {
  const lb = db.loginBot, a = lb && db.accounts.find(x => x.id === lb.accountId)
  res.json({ accountId: lb ? lb.accountId : null, name: lb ? lb.name : '', status: a ? rt(a.id).status : 'offline' })
})
admin.post('/loginbot', (req, res) => {
  const a = db.accounts.find(x => x.id === req.body.accountId && owner(x) === 'admin')
  if (!a) return res.status(400).json({ error: 'Wähle einen deiner eigenen Accounts aus.' })
  db.loginBot = { accountId: a.id, name: String(req.body.name || a.name).trim().slice(0, 30) }
  save(); res.json({ ok: true })
})
admin.delete('/loginbot', (_, res) => { db.loginBot = null; save(); res.json({ ok: true }) })
admin.get('/codes', (_, res) => res.json(db.codes))
admin.post('/codes', (req, res) => {
  const { planId, days } = req.body
  if (!db.plans.find(p => p.id === planId) || !(+days > 0)) return res.status(400).json({ error: 'Tarif und Tage nötig' })
  const c = { code: crypto.randomBytes(5).toString('hex').toUpperCase(), planId, days: Math.min(+days, 365), redeemedBy: [] }
  db.codes.push(c); save(); res.json(c)
})
admin.delete('/codes/:code', (req, res) => { db.codes = db.codes.filter(c => c.code !== req.params.code); save(); res.json({ ok: true }) })
admin.post('/news', (req, res) => {
  const { title, text } = req.body
  if (!title) return res.status(400).json({ error: 'Titel nötig' })
  const n = { id: id(), title: String(title).slice(0, 80), text: String(text || '').slice(0, 1000), at: Date.now() }
  db.news.push(n); save(); res.json(n)
})
admin.delete('/news/:id', (req, res) => { db.news = db.news.filter(n => n.id !== req.params.id); save(); res.json({ ok: true }) })
admin.get('/users', (_, res) => res.json(db.users.map(u => ({
  id: u.id, name: u.name, role: u.role || 'user', approved: u.approved, planId: u.planId, expiresAt: u.expiresAt,
  accounts: db.accounts.filter(a => owner(a) === u.id).length
}))))
admin.post('/users/:id/approve', (req, res) => {
  const u = db.users.find(x => x.id === req.params.id)
  if (!u) return res.status(404).json({ error: 'Nicht gefunden' })
  u.approved = true; save(); res.json({ ok: true })
})
admin.post('/users/:id/plan', (req, res) => {
  const u = db.users.find(x => x.id === req.params.id), { planId, days } = req.body
  if (!u || !db.plans.find(p => p.id === planId) || !(+days > 0)) return res.status(400).json({ error: 'Benutzer, Tarif und Tage nötig' })
  grant(u, planId, Math.min(+days, 365)); save(); res.json({ ok: true })
})
admin.delete('/users/:id', (req, res) => {
  db.accounts.filter(a => owner(a) === req.params.id).forEach(dropAccount)
  const gone = db.servers.filter(s => owner(s) === req.params.id).map(s => s.id)
  db.accounts.filter(a => gone.includes(a.serverId)).forEach(dropAccount)
  db.servers = db.servers.filter(s => owner(s) !== req.params.id)
  db.users = db.users.filter(u => u.id !== req.params.id)
  for (const [t, s] of sessions) if (s.uid === req.params.id) sessions.delete(t)
  save(); res.json({ ok: true })
})
app.use('/api/admin', admin)

// Eigene Kamera-Seite: läuft in einem eigenen Tab, damit das Panel bei einem Absturz erhalten bleibt
const CAM_HTML = `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Kamera</title>
<style>
html,body{margin:0;height:100%;background:#000;overflow:hidden;font-family:system-ui,sans-serif;color:#fff}
#w{position:fixed;inset:0;overflow:hidden}
#f{border:0;transform-origin:0 0;position:absolute;left:0;top:0;background:#000}
.pad{position:absolute;display:grid;grid-template-columns:repeat(3,64px);gap:6px;bottom:calc(env(safe-area-inset-bottom,0px) + 14px);z-index:3}
.pad button,#top button,#top select{height:52px;font-size:22px;background:rgba(0,0,0,.55);color:#fff;border:1px solid rgba(255,255,255,.35);border-radius:12px;padding:0;touch-action:none;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none}
.pad button.on{background:#16a34a}
#top{position:absolute;top:calc(env(safe-area-inset-top,0px) + 8px);left:8px;right:8px;display:flex;gap:8px;z-index:3;justify-content:space-between}
#top button,#top select{height:40px;font-size:14px;padding:0 12px}
#msg{position:absolute;top:58px;left:8px;right:8px;z-index:3;font-size:13px;text-align:center;color:#fca5a5}
</style></head><body>
<div id="w"><iframe id="f" allow="fullscreen"></iframe></div>
<div id="top"><button id="end">Beenden</button><select id="q"><option value="1">Qualität: scharf</option><option value="1.5">Qualität: normal</option><option value="2">Qualität: leicht</option></select></div>
<div id="msg"></div>
<div class="pad" style="left:10px"><span></span><button data-hold="forward">▲</button><span></span><button data-hold="left">◀</button><button data-hold="back">▼</button><button data-hold="right">▶</button></div>
<div class="pad" style="right:10px"><button data-look data-dy="0.4" data-dp="0">↺</button><button data-hold="jump">⤒</button><button data-look data-dy="-0.4" data-dp="0">↻</button><button data-look data-dy="0" data-dp="0.3">⬆</button><button data-hold="sprint">»</button><button data-look data-dy="0" data-dp="-0.3">⬇</button></div>
<script>
(function(){
var P=new URLSearchParams(location.search),a=P.get('a')||'',k=P.get('k')||'',tok='';
try{tok=localStorage.getItem('t')||''}catch(e){}
var msg=document.getElementById('msg'),f=document.getElementById('f'),q=document.getElementById('q');
if(!/^[0-9a-f]{12}$/.test(a)||!/^[0-9a-f]{32}$/.test(k)||!tok){msg.textContent='Ungültiger Link oder nicht angemeldet. Starte die Ansicht im Panel.';return}
var sv='2';try{sv=localStorage.getItem('q')||'2'}catch(e){}
q.value=sv;
function size(){var s=parseFloat(q.value)||2;f.style.width=Math.round(innerWidth/s)+'px';f.style.height=Math.round(innerHeight/s)+'px';f.style.transform='scale('+s+')'}
q.onchange=function(){try{localStorage.setItem('q',q.value)}catch(e){}size()};
addEventListener('resize',size);size();f.src='/v/'+k+'/';
function api(action,body){body.action=action;return fetch('/api/accounts/'+a+'/control',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+tok},body:JSON.stringify(body)}).catch(function(){})}
var held={};
document.querySelectorAll('[data-hold]').forEach(function(b){var act=b.dataset.hold;
function start(e){e.preventDefault();if(held[act])return;api(act,{on:true});held[act]=setInterval(function(){api(act,{on:true})},800);b.classList.add('on')}
function stop(){if(!held[act])return;clearInterval(held[act]);delete held[act];api(act,{on:false});b.classList.remove('on')}
b.addEventListener('pointerdown',start);['pointerup','pointercancel','pointerleave'].forEach(function(ev){b.addEventListener(ev,stop)});
b.addEventListener('contextmenu',function(e){e.preventDefault()})});
document.querySelectorAll('[data-look]').forEach(function(b){b.addEventListener('click',function(){api('look',{dyaw:+b.dataset.dy,dpitch:+b.dataset.dp})})});
document.getElementById('end').onclick=function(){fetch('/api/accounts/'+a+'/view3d',{method:'DELETE',headers:{Authorization:'Bearer '+tok}}).then(function(){location.href='/'}).catch(function(){location.href='/'})};
})();
</script></body></html>`
app.get('/cam', (_, res) => res.set('Cache-Control', 'no-store').type('html').send(CAM_HTML))
const proxy = HP ? HP.createProxyServer({ ws: true }) : null
if (proxy) proxy.on('error', () => {})
app.use('/v/:key', (req, res) => {
  const v = viewers.get(req.params.key)
  if (!v || !proxy) return res.status(404).send('Ansicht beendet')
  req.url = req.originalUrl
  proxy.web(req, res, { target: 'http://127.0.0.1:' + v.port })
})
// Die Seite liegt entweder in public/index.html oder direkt neben server.js (index.html)
const pageFile = ['public/index.html', 'index.html'].map(f => path.join(__dirname, f)).find(f => fs.existsSync(f))
app.get('/', (_, res) => (pageFile ? res.sendFile(pageFile) : res.status(404).send('index.html fehlt')))

;(async () => {
  await loadRemote() // erst laden, dann Port öffnen, damit nichts überschrieben wird
  for (const x of db.sessions || []) sessions.set(x.h, { uid: x.uid, at: x.at }) // gespeicherte Anmeldungen wiederherstellen
  const server = app.listen(PORT, async () => {
    const SELF = process.env.RENDER_EXTERNAL_URL // Render setzt die öffentliche Adresse automatisch
    if (SELF) setInterval(() => fetch(SELF + '/health').catch(() => {}), 10 * 60e3) // alle 10 Min. (Einschlafen erst nach 15 Min.)
    console.log('AFK-Backend läuft auf Port ' + PORT + (REMOTE ? ' (dauerhafter Speicher aktiv)' : ' (nur lokaler Speicher)'))
    for (const a of db.accounts.filter(a => a.autostart && limitOf(owner(a)))) { await ensureAuth(a.id); startBot(a) }
  })
  server.on('upgrade', (req, socket, head) => { // WebSocket der 3D-Ansicht
    const m = req.url.match(/^\/v\/([0-9a-f]{32})\//), v = m && viewers.get(m[1])
    if (!v || !proxy) return socket.destroy()
    proxy.ws(req, socket, head, { target: 'ws://127.0.0.1:' + v.port })
  })
})()
process.on('uncaughtException', e => console.error('Fehler:', e.message))
