.pragma library

// Pure helpers for the 1Passchy panel. No state, no I/O, no secrets — every
// function here works on the metadata index (titles, usernames, hostnames) that
// op-bridge produces. Keeping this side effect free is what makes the panel
// testable with plain node.

// Fold accents so "conexao" finds "Conexão". Latin-1 range covers what a
// pt-BR vault actually contains; anything else falls through unchanged.
var ACCENTS = {
  "á": "a", "à": "a", "ã": "a", "â": "a", "ä": "a",
  "é": "e", "ê": "e", "è": "e", "ë": "e",
  "í": "i", "ì": "i", "î": "i", "ï": "i",
  "ó": "o", "õ": "o", "ô": "o", "ò": "o", "ö": "o",
  "ú": "u", "ù": "u", "û": "u", "ü": "u",
  "ç": "c", "ñ": "n"
}

function fold(value) {
  var text = String(value === undefined || value === null ? "" : value).toLowerCase()
  var out = ""
  for (var i = 0; i < text.length; i++) {
    var ch = text.charAt(i)
    out += ACCENTS[ch] !== undefined ? ACCENTS[ch] : ch
  }
  return out
}

// One searchable record per item. Built once per index load, not per
// keystroke — 1000+ items means fold() would otherwise run on every frame.
function prepare(items) {
  var list = Array.isArray(items) ? items : []
  var out = []
  for (var i = 0; i < list.length; i++) {
    var item = list[i]
    if (!item || !item.id) continue
    var host = String(item.host || "").replace(/^www\./i, "")
    out.push({
      id: item.id,
      title: String(item.title || ""),
      vault: String(item.vault || ""),
      vaultId: String(item.vaultId || ""),
      sub: String(item.sub || ""),
      cat: String(item.cat || ""),
      host: host,
      _title: fold(item.title),
      _sub: fold(item.sub),
      _host: fold(host),
      _vault: fold(item.vault)
    })
  }
  return out
}

// Stable vault+item identity across index, probe, OTP batch and filter updates.
function itemKey(record) {
  if (!record || !record.id) return ""
  var vaultId = String(record.vaultId || "")
  return vaultId !== "" ? (vaultId + ":" + String(record.id)) : String(record.id)
}

// Score one record against one already-folded token. 0 means "no match",
// and a higher number means a better one. Title beats username beats host
// so that typing "amazon" surfaces the Amazon login before an unrelated
// item whose notes happen to point at amazon.com.
function scoreToken(record, token) {
  var at = record._title.indexOf(token)
  if (at === 0) return 100
  if (at > 0) return record._title.charAt(at - 1) === " " ? 80 : 60

  at = record._host.indexOf(token)
  if (at === 0) return 50
  if (at > 0) return 35

  at = record._sub.indexOf(token)
  if (at === 0) return 30
  if (at > 0) return 20

  if (record._vault.indexOf(token) >= 0) return 10
  return 0
}

// Filter + rank. Every token must match something (AND, not OR), which is
// what makes "goog rafael" narrow instead of widen.
function search(records, query, limit) {
  var list = Array.isArray(records) ? records : []
  var max = limit > 0 ? limit : 200
  var raw = fold(query).trim()

  if (raw === "") return list.slice(0, max)

  var tokens = raw.split(/\s+/)
  var scored = []

  for (var i = 0; i < list.length; i++) {
    var record = list[i]
    var total = 0
    var matchedAll = true
    for (var t = 0; t < tokens.length; t++) {
      var score = scoreToken(record, tokens[t])
      if (score === 0) { matchedAll = false; break }
      total += score
    }
    if (!matchedAll) continue
    // Shorter titles win ties: "Google" should beat "Google Workspace Admin".
    scored.push({ record: record, score: total * 1000 - record.title.length })
  }

  scored.sort(function (a, b) { return b.score - a.score })

  var out = []
  for (var s = 0; s < scored.length && s < max; s++) out.push(scored[s].record)
  return out
}

// Keep only the records whose probe says the item carries a one-time code.
// Records the sweep has not reached yet have no probe and are treated as
// "not 2FA" — they appear as the sweep fills the cache in, never wrongly.
function filterOtp(records, probes) {
  var list = Array.isArray(records) ? records : []
  var map = probes || {}
  var out = []
  for (var i = 0; i < list.length; i++) {
    var probe = map[itemKey(list[i])]
    if (probe && probe.hasOtp === true) out.push(list[i])
  }
  return out
}

// Nerd Font glyph per 1Password category, so a row reads as what it is before
// the title does. Every codepoint here was checked against the shell font
// (JetBrainsMono Nerd Font); anything unmapped falls back to the generic key.
var CATEGORY_ICONS = {
  "LOGIN": "\u{F0306}",
  "SSH_KEY": "\u{F0306}",
  "API_CREDENTIAL": "\u{F0306}",
  "PASSWORD": "\u{F033E}",
  "SECURE_NOTE": "\u{F0219}",
  "DOCUMENT": "\u{F0219}",
  "SOFTWARE_LICENSE": "\u{F0219}",
  "CREDIT_CARD": "\u{F0FEF}",
  "BANK_ACCOUNT": "\u{F0070}",
  "SERVER": "\u{F048B}",
  "DATABASE": "\u{F01BC}",
  "IDENTITY": "\u{F0004}",
  "MEMBERSHIP": "\u{F0004}",
  "EMAIL_ACCOUNT": "\u{F01EE}",
  "WIRELESS_ROUTER": "\u{F05A9}"
}

function iconFor(category) {
  var key = String(category || "").toUpperCase()
  return CATEGORY_ICONS[key] !== undefined ? CATEGORY_ICONS[key] : "\u{F0306}"
}

// Secondary line for a row: username when there is one, else the host.
function subtitleFor(record, showVault) {
  if (!record) return ""
  var parts = []
  if (record.sub) parts.push(record.sub)
  else if (record.host) parts.push(record.host)
  if (showVault && record.vault) parts.push(record.vault)
  return parts.join("  ·  ")
}

// Split a code down the middle — "418293" reads as "418 293". Six digits is
// the common case; anything else is grouped in threes from the left.
function groupCode(code) {
  var digits = String(code || "").replace(/\s+/g, "")
  if (digits.length === 0) return ""
  if (digits.length === 6) return digits.slice(0, 3) + " " + digits.slice(3)
  var out = []
  for (var i = 0; i < digits.length; i += 3) out.push(digits.slice(i, i + 3))
  return out.join(" ")
}

function clampIndex(index, length) {
  if (length <= 0) return 0
  var n = Number(index)
  if (!isFinite(n)) return 0
  if (n < 0) return 0
  if (n > length - 1) return length - 1
  return Math.floor(n)
}

// Wrap-around cursor movement, so Up on the first row lands on the last.
function moveIndex(index, delta, length) {
  if (length <= 0) return 0
  var next = (Math.floor(index) + delta) % length
  if (next < 0) next += length
  return next
}

function parseJson(text, fallback) {
  try {
    var value = JSON.parse(String(text || ""))
    return value === null || value === undefined ? fallback : value
  } catch (e) {
    return fallback
  }
}

var PRIMARY_COPY_KINDS = {
  "SECURE_NOTE": "note",
  "SSH_KEY": "ssh-public-key"
}

// Primary copy kind for left-click and Enter, based on 1Password category.
function primaryCopyKind(record) {
  return (record && PRIMARY_COPY_KINDS[String(record.cat || "").toUpperCase()]) || "password"
}

// Secondary copy kind for right-click / middle-click, based on 1Password category.
function secondaryCopyKind(record) {
  return record && String(record.cat || "").toUpperCase() === "SSH_KEY" ? "ssh-private-key" : "username"
}

var COPY_LABELS = {
  "otp": "Código copiado",
  "username": "Usuário copiado",
  "note": "Nota copiada",
  "ssh-public-key": "Chave pública copiada",
  "ssh-private-key": "Chave privada copiada",
  "password": "Senha copiada"
}

// Human line for the status row after a copy or a failure.
function copyMessage(kind, wipeSeconds) {
  var label = COPY_LABELS[kind] !== undefined ? COPY_LABELS[kind] : "Senha copiada"
  if (wipeSeconds > 0) return label + " · limpa em " + wipeSeconds + "s"
  return label
}
