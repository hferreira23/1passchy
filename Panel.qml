import QtQuick
import QtQuick.Shapes
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// 1Passchy — read-only 1Password access from the bar.
//
// The design rule that shapes this whole file: no long-lived secret ever
// becomes a QML value. omarchy-shell is a single long-lived unsandboxed
// process, so a password assigned to a property here would sit in its heap
// until logout. Every sensitive operation is delegated to op-bridge, which
// pipes the value straight from `op` into wl-copy and returns nothing but
// {"ok":true}.
//
// The one exception is the current one-time codes rendered on the visible
// rows (`codes`): short-lived, dropped on window roll, lock detection and
// panel close, never cached. Passwords and TOTP seeds never get this.
//
// The index holds sensitive metadata, including usernames and hostnames, bound
// to the verified CLI account, user and accessible vaults. Full URLs are
// fetched only on demand and held briefly for explicit two-press confirmation
// (note: confirmed URLs travel in xdg-open argv and browser redirects are not
// controlled by this plugin).
//
// Visually this follows the first-party panels (network, tailscale, power):
// PanelHero on top, PanelSeparator + PanelSectionHeader between blocks, and
// colors lifted off `bar` rather than the popups tokens — a theme is free to
// paint popups.text an accent color, which reads fine in a menu and turns a
// dense list into a wall of one hue.
Panel {
  id: root

  moduleName: "io.github.hferreira23.1passchy"
  ipcTarget: "io.github.hferreira23.1passchy"

  readonly property string bridgePath: Qt.resolvedUrl("op-bridge").toString().replace(/^file:\/\//, "")

  // --- settings ------------------------------------------------------------

  readonly property int wipeSeconds: Math.max(0, Number(root.setting("wipeSeconds", 30)))
  readonly property int indexTtl: Math.max(60, Number(root.setting("indexTtlMinutes", 15)) * 60)
  readonly property bool showVault: root.setting("showVault", false) === true
  readonly property int maxResults: Math.max(20, Number(root.setting("maxResults", 200)))
  readonly property string configuredAccount: String(root.setting("account", "") || "").trim()

  // Show only logins that carry a one-time code. Getting a 2FA code is what
  // this panel is opened for most, so it defaults on. The Setup value is the
  // persistent default; the in-panel switch (and Ctrl+2) overrides it for the
  // rest of the shell session.
  property bool onlyOtp: root.setting("onlyOtp", true) === true

  // --- state ---------------------------------------------------------------

  property var records: []           // prepared index, metadata only
  property string query: ""
  property int selectedIndex: 0
  property bool indexing: false
  property bool busy: false          // a copy is in flight
  property string statusMessage: ""
  property bool statusIsError: false
  property var probes: ({})          // itemId -> { at, hasOtp }
  property var pendingProbes: []     // sweep results waiting for a batched merge
  property int sweepDone: -1         // -1 = no sweep running
  property int sweepTotal: 0
  property int vaultGeneration: 0    // discard replies from before close/lock/scope change
  property string vaultScope: ""     // verified CLI account+user+vaults fingerprint
  property string accountRef: ""     // validated account/user selector pinned per session
  property string indexedConfiguredAccount: "" // configuredAccount that produced vaultScope
  property var pendingUrl: null      // on-demand URL + explicit deadline, never cached
  property int urlRequestId: 0       // invalidates stale async URL replies
  readonly property int urlConfirmMs: 4000

  readonly property var results: Model.search(
    root.onlyOtp ? Model.filterOtp(root.records, root.probes) : root.records,
    root.query, root.maxResults)
  readonly property var current: (root.selectedIndex >= 0 && root.selectedIndex < root.results.length)
    ? root.results[root.selectedIndex] : null
  readonly property string currentItemKey: Model.itemKey(root.current)

  // --- theme ---------------------------------------------------------------
  //
  // Same source the first-party panels read: the bar's own foreground, not
  // Color.popups.text. On a theme like InkyPinky those differ by a lot
  // (#FAFAFA vs #D18BA2) and only the first one is meant for body text.

  readonly property color foreground: bar && bar.foreground !== undefined ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar && bar.urgent !== undefined ? bar.urgent : Commons.Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property color selectedFill: Style.selectedFillFor(root.foreground, Commons.Color.accent)

  // --- TOTP clock ----------------------------------------------------------
  //
  // A TOTP code rolls on a wall-clock boundary, identical for every item, so
  // one shared countdown drives every ring in the list. RFC 6238 leaves the
  // period open but 30s is what every issuer in practice uses, and the only
  // place the real period is recorded is inside the otpauth URI — which lives
  // in the field value we deliberately never read. So: 30, documented.
  readonly property int otpPeriod: 30
  readonly property int otpFastCopyMarginMs: 2000
  property real otpRemaining: 30
  property int otpWindow: 0

  // Live codes for the rows on screen — the only secrets this file ever
  // holds. Every visible 2FA row renders its code, refreshed once per 30s
  // window in ONE bulk `op` call, dropped when the window rolls and when the
  // panel closes, and never written to any cache.
  property var codes: ({})        // vaultId:itemId -> current code
  property var codeWindows: ({})  // vaultId:itemId -> verified otpWindow for that code
  property var codesAsked: ({})   // vaultId:itemId -> window it was requested in
  property bool codesDirty: false // results changed while a batch was running

  // Codes are fetched for the first N results, which covers the screen and
  // then some. Rows past that show the ring without a code until the list is
  // narrowed; clicking them still copies via fresh `op` fallback.
  readonly property int codeFetchLimit: 24

  function currentOtpWindow() {
    return Math.floor(root.nowMs() / (root.otpPeriod * 1000))
  }

  function clearPendingBatch() {
    batchProc.requestedKeys = ({})
    batchProc.requestedCount = 0
    batchProc.pendingCodes = ({})
    batchProc.pendingCount = 0
    batchProc.summaryReceived = false
    batchProc.batchInvalid = true
  }

  function isBatchAuthContextCurrent() {
    return root.isCurrentReply(batchProc)
      && root.vaultScope !== ""
      && batchProc.scope === root.vaultScope
      && batchProc.configuredAccount === root.configuredAccount
      && root.indexedConfiguredAccount === root.configuredAccount
  }

  function isValidBatchCode(code) {
    return typeof code === "string"
      && code.length > 0
      && code.length <= 64
      && !/[\s\x00-\x1f\x7f]/.test(code)
  }

  function tickOtp() {
    var now = root.nowMs() / 1000
    root.otpRemaining = root.otpPeriod - (now % root.otpPeriod)

    var window = Math.floor(now / root.otpPeriod)
    if (window !== root.otpWindow) {
      root.otpWindow = window
      root.codes = ({})        // everything on screen just expired
      root.codeWindows = ({})
      root.codesAsked = ({})
      root.clearPendingBatch()
    }
    root.syncCodes()
  }

  function dropCodes() {
    root.codes = ({})
    root.codeWindows = ({})
    root.codesAsked = ({})
    root.codesDirty = false
    root.clearPendingBatch()
  }

  // Called from the 200ms tick; the early-outs make the common case (nothing
  // missing) a cheap loop over the visible results. codesAsked keeps a failed
  // item from turning the tick into a retry storm against `op`.
  function syncCodes() {
    if (!root.opened) return
    if (root.vaultScope === "" || root.indexedConfiguredAccount !== root.configuredAccount) return
    if (batchProc.running) { root.codesDirty = true; return }
    if (root.currentOtpWindow() !== root.otpWindow) return

    var wanted = []
    var requested = {}
    for (let i = 0; i < root.results.length && wanted.length < root.codeFetchLimit; i++) {
      let item = root.results[i]
      let key = Model.itemKey(item)
      let probe = root.probes[key]
      if (!probe || probe.hasOtp !== true) continue
      if (root.codes[key] !== undefined) continue
      if (root.codesAsked[key] === root.otpWindow) continue
      if (Object.prototype.hasOwnProperty.call(requested, key)) continue
      requested[key] = true
      wanted.push(key)
    }
    if (wanted.length === 0) return

    var asked = {}
    for (let askedKey in root.codesAsked) asked[askedKey] = root.codesAsked[askedKey]
    for (let w = 0; w < wanted.length; w++) asked[wanted[w]] = root.otpWindow
    root.codesAsked = asked

    batchProc.windowAtStart = root.otpWindow
    batchProc.generation = root.vaultGeneration
    batchProc.scope = root.vaultScope
    batchProc.configuredAccount = root.configuredAccount
    batchProc.requestedKeys = requested
    batchProc.requestedCount = wanted.length
    batchProc.pendingCodes = ({})
    batchProc.pendingCount = 0
    batchProc.summaryReceived = false
    batchProc.batchInvalid = false
    batchProc.command = root.bridgeArgs(["otp-batch"].concat(wanted), {
      pinnedAccount: root.accountRef,
      expectedScope: root.vaultScope
    })
    batchProc.running = true
  }

  function applyBatchLine(line) {
    var trimmed = String(line === undefined || line === null ? "" : line).trim()
    if (trimmed === "") return
    if (!root.isBatchAuthContextCurrent()) {
      root.clearPendingBatch()
      return
    }
    var payload = Model.parseJson(trimmed, null)
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      root.clearPendingBatch()
      return
    }
    if (payload.ok === false) {
      root.clearPendingBatch()
      if (root.isAuthFailureCode(payload.code)) {
        root.forgetVault()
        root.setStatus(payload.error || "1Password session changed — Ctrl+R to reload", true)
      }
      return
    }
    if (batchProc.batchInvalid) return
    if (batchProc.windowAtStart !== root.otpWindow
        || batchProc.windowAtStart !== root.currentOtpWindow()) {
      root.clearPendingBatch()
      return
    }
    if (payload.ok === true) {
      if (batchProc.summaryReceived
          || payload.id !== undefined || payload.code !== undefined
          || typeof payload.count !== "number" || !isFinite(payload.count)
          || Math.floor(payload.count) !== payload.count
          || batchProc.requestedCount <= 0
          || payload.count !== batchProc.requestedCount) {
        root.clearPendingBatch()
        return
      }
      batchProc.summaryReceived = true
      return
    }
    if (batchProc.summaryReceived || payload.ok !== undefined) {
      root.clearPendingBatch()
      return
    }
    if (typeof payload.id !== "string" || payload.id === "" || payload.id.indexOf(":") !== -1
        || typeof payload.vaultId !== "string" || payload.vaultId === "" || payload.vaultId.indexOf(":") !== -1
        || !root.isValidBatchCode(payload.code)) {
      root.clearPendingBatch()
      return
    }
    var key = Model.itemKey(payload)
    if (!Object.prototype.hasOwnProperty.call(batchProc.requestedKeys, key)
        || batchProc.requestedKeys[key] !== true) {
      root.clearPendingBatch()
      return
    }
    if (!Object.prototype.hasOwnProperty.call(batchProc.pendingCodes, key)) {
      if (batchProc.pendingCount >= root.codeFetchLimit
          || batchProc.pendingCount >= batchProc.requestedCount) {
        root.clearPendingBatch()
        return
      }
      batchProc.pendingCount++
    }
    batchProc.pendingCodes[key] = payload.code
  }

  function finishBatch(exitCode, exitStatus) {
    var pending = batchProc.pendingCodes
    var pendingCount = batchProc.pendingCount
    var batchWindow = batchProc.windowAtStart
    var canPublish = exitCode === 0
      && exitStatus === 0
      && !batchProc.batchInvalid
      && batchProc.summaryReceived
      && pendingCount > 0
      && root.isBatchAuthContextCurrent()
      && batchWindow === root.otpWindow
      && batchWindow === root.currentOtpWindow()

    root.clearPendingBatch()

    if (canPublish) {
      let nextCodes = {}
      let nextWindows = {}
      for (let existing in root.codes) {
        if (Object.prototype.hasOwnProperty.call(root.codes, existing)
            && root.codeWindows[existing] === batchWindow) {
          nextCodes[existing] = root.codes[existing]
          nextWindows[existing] = batchWindow
        }
      }
      for (let key in pending) {
        if (Object.prototype.hasOwnProperty.call(pending, key)) {
          nextCodes[key] = pending[key]
          nextWindows[key] = batchWindow
        }
      }
      root.codeWindows = nextWindows
      root.codes = nextCodes
    }

    if (root.codesDirty) {
      root.codesDirty = false
      Qt.callLater(root.syncCodes)
    }
  }

  readonly property string heroMeta: {
    if (root.statusMessage !== "") return root.statusMessage
    if (root.indexing) return "Indexing vault"
    if (root.busy) return "Reading"
    if (root.sweepDone >= 0 && root.sweepTotal > 0)
      return "Scanning 2FA " + root.sweepDone + "/" + root.sweepTotal
    if (root.records.length === 0) return "No items indexed"
    return "Read-only access"
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // --- lifecycle -----------------------------------------------------------

  onOpenedChanged: {
    if (!opened) {
      probeTimer.stop()
      root.forgetVault()
      return
    }
    root.query = ""
    root.selectedIndex = 0
    root.statusMessage = ""
    root.statusIsError = false
    if (pointerGate) pointerGate.reset()
    if (searchField) searchField.text = ""
    root.loadIndex(false)
    Qt.callLater(function () { if (root.opened) searchField.forceActiveFocus() })
  }

  onResultsChanged: {
    if (pointerGate) pointerGate.reset()
    root.selectedIndex = Model.clampIndex(root.selectedIndex, root.results.length)
    probeTimer.restart()
  }

  onSelectedIndexChanged: {
    probeTimer.restart()
  }

  onCurrentItemKeyChanged: {
    root.clearPendingUrl()
    probeTimer.restart()
  }

  onConfiguredAccountChanged: {
    root.handleConfiguredAccountChanged()
  }

  function handleConfiguredAccountChanged() {
    if (!root.opened) {
      root.vaultScope = ""
      root.accountRef = ""
      root.indexedConfiguredAccount = ""
      root.clearPendingUrl()
      return
    }
    root.forgetVault()
    root.setStatus("1Password account setting changed — reloading", false)
    root.loadIndex(false)
  }

  function nowMs() {
    return Date.now()
  }

  function bridgeArgs(args, options) {
    var out = [root.bridgePath]
    var opts = options || {}
    var account = (opts.pinnedAccount !== undefined && opts.pinnedAccount !== "")
      ? String(opts.pinnedAccount)
      : (opts.useConfiguredAccount === false ? "" : String(root.configuredAccount || ""))
    if (account !== "") out.push("--account", account)
    if (opts.vaultId) out.push("--vault", String(opts.vaultId))
    if (opts.expectedScope) out.push("--expected-scope", String(opts.expectedScope))
    if (opts.pinnedSession === true) out.push("--pinned-session")
    for (var i = 0; i < args.length; i++) out.push(args[i])
    return out
  }

  function clearPendingUrl() {
    root.urlRequestId++
    root.pendingUrl = null
    urlConfirmTimer.stop()
  }

  function forgetVault() {
    root.vaultGeneration++
    root.vaultScope = ""
    root.accountRef = ""
    root.indexedConfiguredAccount = ""
    root.records = []
    root.probes = ({})
    root.pendingProbes = []
    root.clearPendingUrl()
    root.query = ""
    if (searchField) searchField.text = ""
    root.indexing = false
    root.sweepDone = -1
    root.sweepTotal = 0
    root.dropCodes()
  }

  function isCurrentReply(process) {
    return root.opened && process.generation === root.vaultGeneration
  }

  function isAuthFailureCode(code) {
    return code === "locked" || code === "identity" || code === "stale-scope"
  }

  // --- index ---------------------------------------------------------------

  function loadIndex(force) {
    if (!root.opened || indexProc.running) return
    if (force) root.clearPendingUrl()
    root.indexing = true
    indexProc.generation = root.vaultGeneration
    indexProc.configuredAccount = root.configuredAccount
    indexProc.command = root.bridgeArgs(
      force ? ["index", String(root.indexTtl), "--refresh"]
            : ["index", String(root.indexTtl)]
    )
    indexProc.running = true
  }

  function applyIndex(text) {
    if (!root.isCurrentReply(indexProc)) return
    if (indexProc.configuredAccount !== root.configuredAccount) return
    var payload = Model.parseJson(text, null)
    root.indexing = false

    if (!payload || payload.ok !== true
        || typeof payload.scope !== "string" || payload.scope === "") {
      var reason = payload && payload.error ? payload.error : "could not reach 1Password"
      root.forgetVault()
      root.setStatus(reason, true)
      return
    }

    if (root.statusIsError) {
      root.statusMessage = ""
      root.statusIsError = false
    }
    if (root.vaultScope !== "" && payload.scope !== root.vaultScope) {
      root.dropCodes()
    }
    root.vaultScope = payload.scope
    root.accountRef = typeof payload.accountRef === "string" ? payload.accountRef : ""
    root.indexedConfiguredAccount = indexProc.configuredAccount
    root.records = Model.prepare(payload.items)
    root.selectedIndex = 0
    root.clearPendingUrl()

    // Field availability the helper already knows about for this verified
    // scope, keyed by vaultId:itemId and never merged from an earlier scope.
    var seeded = {}
    if (payload.probes && typeof payload.probes === "object") {
      for (var key in payload.probes) seeded[key] = payload.probes[key]
    }
    root.probes = seeded

    // Fill in whatever the probe cache does not cover yet. Skip spawning sweep
    // altogether when the index reports every item already has a fresh probe.
    if (payload.needsSweep !== false && !sweepProc.running) {
      sweepProc.generation = root.vaultGeneration
      sweepProc.scope = root.vaultScope
      sweepProc.command = root.bridgeArgs(["sweep"], {
        pinnedAccount: root.accountRef,
        expectedScope: root.vaultScope
      })
      sweepProc.running = true
    }
  }

  // --- probe ---------------------------------------------------------------
  //
  // `op item list` says nothing about whether an item carries a one-time code.
  // Lazy per-row probes only track { at, hasOtp } keyed by vaultId:itemId;
  // copy selects fields fresh from structured op JSON on every action.

  function probeCurrent() {
    var item = root.current
    if (!root.opened || !item || probeProc.running || sweepProc.running) return
    if (root.vaultScope === "" || root.indexedConfiguredAccount !== root.configuredAccount) return
    var key = Model.itemKey(item)
    if (root.probes[key] !== undefined) return
    probeProc.itemId = item.id
    probeProc.itemKey = key
    probeProc.generation = root.vaultGeneration
    probeProc.scope = root.vaultScope
    probeProc.command = root.bridgeArgs(["probe", item.id], {
      pinnedAccount: root.accountRef,
      vaultId: item.vaultId,
      expectedScope: root.vaultScope
    })
    probeProc.running = true
  }

  function applyProbe(itemKey, text) {
    if (!root.isCurrentReply(probeProc)) return
    if (probeProc.scope !== root.vaultScope) return
    var payload = Model.parseJson(text, null)
    if (payload && root.isAuthFailureCode(payload.code)) {
      root.forgetVault()
      root.setStatus(payload.error || "1Password is locked or unavailable", true)
      return
    }
    if (payload && payload.scope && root.vaultScope !== "" && payload.scope !== root.vaultScope) {
      root.forgetVault()
      root.setStatus("1Password account or vaults changed — Ctrl+R to reload", true)
      return
    }
    if (payload && payload.ok === true) {
      if (payload.vaultId && Model.itemKey(payload) !== itemKey) return
      root.mergeProbe(itemKey, { at: Number(payload.at) || 0, hasOtp: payload.hasOtp === true })
    } else {
      root.mergeProbe(itemKey, { ok: false })
    }
  }

  function mergeProbe(itemKey, entry) {
    var next = {}
    for (var key in root.probes) next[key] = root.probes[key]
    next[itemKey] = entry
    root.probes = next
  }

  function applySweepLine(line) {
    if (!root.isCurrentReply(sweepProc) || sweepProc.scope !== root.vaultScope) return
    var payload = Model.parseJson(line, null)
    if (!payload) return
    if (payload.ok === false) {
      if (root.isAuthFailureCode(payload.code)) {
        root.forgetVault()
        root.setStatus(payload.error || "1Password session changed — Ctrl+R to reload", true)
      }
      return
    }
    if (payload.probe && payload.probe.id) {
      root.pendingProbes.push(payload.probe)
    } else if (payload.progress !== undefined) {
      root.sweepDone = Number(payload.progress) || 0
      root.sweepTotal = Number(payload.total) || 0
    }
  }

  // Sweep results arrive as verified batches. Fold queued entries into the
  // probe map keyed by vaultId:itemId so cross-vault collisions cannot happen.
  function flushProbes() {
    if (root.pendingProbes.length === 0) return
    var next = {}
    for (var key in root.probes) next[key] = root.probes[key]
    for (var i = 0; i < root.pendingProbes.length; i++) {
      var entry = root.pendingProbes[i]
      var probeKey = Model.itemKey(entry)
      if (probeKey !== "") {
        next[probeKey] = { at: Number(entry.at) || 0, hasOtp: entry.hasOtp === true }
      }
    }
    root.pendingProbes = []
    root.probes = next
  }

  // --- copy ----------------------------------------------------------------

  // Eligible fast-copy candidate: a live TOTP already displayed in this open
  // panel for the current verified window with at least otpFastCopyMarginMs
  // remaining. Reuses the open panel's existing authorization lifetime (no new
  // `op` call); falls back to fresh `op` when missing, expired, or near-roll.
  function fastOtpCandidate(item) {
    if (!root.opened || !item) return null
    if (root.vaultScope === "" || root.indexedConfiguredAccount !== root.configuredAccount) return null
    var key = Model.itemKey(item)
    if (key === "") return null
    var now = root.nowMs()
    var periodMs = root.otpPeriod * 1000
    var currentWindow = Math.floor(now / periodMs)
    if (currentWindow !== root.otpWindow) return null
    if (root.codeWindows[key] !== currentWindow) return null
    var code = root.codes[key]
    if (typeof code !== "string" || !/^[A-Za-z0-9]{4,16}$/.test(code)) return null
    var expiresAtMs = (currentWindow + 1) * periodMs
    if (expiresAtMs - now < root.otpFastCopyMarginMs) return null
    return {
      itemKey: key,
      window: currentWindow,
      expiresAtMs: expiresAtMs
    }
  }

  function startFreshCopy(item, kind) {
    root.busy = true
    root.setStatus("", false)
    copyProc.fastOtp = false
    copyProc.abortedReason = ""
    copyProc.kind = kind
    copyProc.generation = root.vaultGeneration
    copyProc.scope = root.vaultScope
    copyProc.configuredAccount = root.configuredAccount
    copyProc.itemId = item.id
    copyProc.vaultId = item.vaultId || ""
    copyProc.itemKey = Model.itemKey(item)
    copyProc.otpWindow = -1
    copyProc.expiresAtMs = 0
    copyProc.stdinEnabled = false
    // Always select fields fresh from structured op JSON on each action;
    // never reuse cached field IDs or pass IDs as labels.
    copyProc.command = root.bridgeArgs(
      ["copy", item.id, kind, "", String(root.wipeSeconds)],
      { pinnedAccount: root.accountRef, vaultId: item.vaultId }
    )
    copyProc.running = true
  }

  function copyField(kind) {
    var item = root.current
    if (!root.opened || !item) return
    if (root.vaultScope === "" || root.indexedConfiguredAccount !== root.configuredAccount) return
    if (copyProc.running) return

    if (kind === "otp") {
      var fast = root.fastOtpCandidate(item)
      if (fast !== null) {
        root.busy = true
        root.setStatus("", false)
        copyProc.fastOtp = true
        copyProc.abortedReason = ""
        copyProc.kind = "otp"
        copyProc.generation = root.vaultGeneration
        copyProc.scope = root.vaultScope
        copyProc.configuredAccount = root.configuredAccount
        copyProc.itemId = item.id
        copyProc.vaultId = item.vaultId || ""
        copyProc.itemKey = fast.itemKey
        copyProc.otpWindow = fast.window
        copyProc.expiresAtMs = fast.expiresAtMs
        copyProc.command = [root.bridgePath, "copy-otp-stdin", String(root.wipeSeconds)]
        copyProc.stdinEnabled = true
        copyProc.running = true
        return
      }
    }

    root.startFreshCopy(item, kind)
  }

  function copyPrimary() {
    var item = root.current
    if (!item) return
    root.copyField(Model.primaryCopyKind(item))
  }

  function copySecondary() {
    var item = root.current
    if (!item) return
    root.copyField(Model.secondaryCopyKind(item))
  }

  // Re-validate panel state, selection, account/scope, and current window right
  // before writing the displayed code to stdin. Closing stdin without writing
  // aborts cleanly with no clipboard mutation.
  function writeCopyStdin() {
    if (!copyProc.fastOtp) return
    var stillSameContext = root.opened
      && copyProc.generation === root.vaultGeneration
      && copyProc.scope === root.vaultScope
      && root.vaultScope !== ""
      && copyProc.configuredAccount === root.configuredAccount
      && root.indexedConfiguredAccount === root.configuredAccount
      && root.current !== null
      && Model.itemKey(root.current) === copyProc.itemKey

    if (!stillSameContext) {
      copyProc.abortedReason = "stale"
      copyProc.stdinEnabled = false
      return
    }

    var now = root.nowMs()
    var currentWindow = Math.floor(now / (root.otpPeriod * 1000))
    var liveCode = root.codes[copyProc.itemKey]
    var stillFresh = currentWindow === copyProc.otpWindow
      && currentWindow === root.otpWindow
      && root.codeWindows[copyProc.itemKey] === copyProc.otpWindow
      && typeof liveCode === "string"
      && /^[A-Za-z0-9]{4,16}$/.test(liveCode)
      && (copyProc.expiresAtMs - now) >= root.otpFastCopyMarginMs

    if (!stillFresh) {
      copyProc.abortedReason = "expired"
      copyProc.stdinEnabled = false
      return
    }

    copyProc.write(JSON.stringify({
      code: liveCode,
      expiresAtMs: Math.floor(copyProc.expiresAtMs)
    }) + "\n")
    copyProc.stdinEnabled = false
  }

  function applyCopy(kind, text) {
    var wasFast = copyProc.fastOtp
    var aborted = copyProc.abortedReason
    var itemId = copyProc.itemId
    var vaultId = copyProc.vaultId
    var itemKey = copyProc.itemKey
    var procScope = copyProc.scope
    var procAccount = copyProc.configuredAccount

    copyProc.fastOtp = false
    copyProc.abortedReason = ""
    copyProc.stdinEnabled = false
    root.busy = false

    if (!root.isCurrentReply(copyProc)) return
    if (aborted === "stale") return

    var payload = Model.parseJson(text, null)
    if (wasFast && (aborted === "expired" || (payload && payload.code === "expired"))) {
      if (root.opened && procScope === root.vaultScope
          && procAccount === root.configuredAccount
          && root.indexedConfiguredAccount === root.configuredAccount
          && root.current && Model.itemKey(root.current) === itemKey) {
        root.startFreshCopy({ id: itemId, vaultId: vaultId }, "otp")
      }
      return
    }

    if (payload && payload.ok === true) {
      root.setStatus(Model.copyMessage(kind, root.wipeSeconds), false)
      return
    }
    if (payload && root.isAuthFailureCode(payload.code)) {
      root.forgetVault()
    }
    root.setStatus(payload && payload.error ? payload.error : "copy failed", true)
  }

  function openUrl(isAutoRepeat) {
    if (isAutoRepeat === true) return
    if (!root.opened) return
    if (root.vaultScope === "" || root.indexedConfiguredAccount !== root.configuredAccount) {
      root.clearPendingUrl()
      return
    }
    var item = root.current
    if (!item) return
    var key = Model.itemKey(item)
    if (root.pendingUrl) {
      var pending = root.pendingUrl
      if (pending.itemKey === key && root.nowMs() <= pending.expiresAt) {
        var targetUrl = pending.url
        root.clearPendingUrl()
        Quickshell.execDetached(["xdg-open", targetUrl])
        root.close()
        return
      }
      root.clearPendingUrl()
    }
    if (urlProc.running) return
    root.clearPendingUrl()
    urlProc.itemId = item.id
    urlProc.itemKey = key
    urlProc.requestId = root.urlRequestId
    urlProc.generation = root.vaultGeneration
    urlProc.scope = root.vaultScope
    urlProc.command = root.bridgeArgs(["url", item.id], {
      pinnedAccount: root.accountRef,
      vaultId: item.vaultId,
      expectedScope: root.vaultScope
    })
    urlProc.running = true
  }

  function applyUrl(text) {
    if (!root.isCurrentReply(urlProc)) return
    if (urlProc.requestId !== root.urlRequestId) return
    if (urlProc.scope !== root.vaultScope) return
    if (!root.current || Model.itemKey(root.current) !== urlProc.itemKey) return
    var payload = Model.parseJson(text, null)
    if (!payload || payload.ok !== true) {
      if (payload && root.isAuthFailureCode(payload.code)) {
        root.forgetVault()
        root.setStatus(payload.error || "1Password is locked or unavailable", true)
        return
      }
      if (payload && (payload.code === "wrong-vault" || payload.code === "wrong-item")) {
        root.setStatus(payload.error || "Item no longer matches current selection", true)
        return
      }
      root.setStatus("No safe HTTP(S) URL on this item", true)
      return
    }
    if (payload.scope && root.vaultScope !== "" && payload.scope !== root.vaultScope) {
      root.forgetVault()
      root.setStatus("1Password account or vaults changed — Ctrl+R to reload", true)
      return
    }
    if (typeof payload.url !== "string" || payload.url === ""
        || typeof payload.host !== "string" || payload.host === "") {
      root.setStatus("No safe HTTP(S) URL on this item", true)
      return
    }
    root.pendingUrl = {
      id: urlProc.itemId,
      itemKey: urlProc.itemKey,
      url: payload.url,
      expiresAt: root.nowMs() + root.urlConfirmMs
    }
    urlConfirmTimer.restart()
    root.setStatus("Open " + payload.host + "? Ctrl+O again confirms (4s)", false)
  }

  function applyAuth(text) {
    if (!root.isCurrentReply(authProc)) return
    if (authProc.configuredAccount !== root.configuredAccount) return
    var payload = Model.parseJson(text, null)
    if (!payload || payload.state !== "unlocked"
        || typeof payload.scope !== "string" || payload.scope === "") {
      root.forgetVault()
      var reason = (payload && payload.message) ? payload.message : "1Password is locked or unavailable"
      root.setStatus(reason, true)
      return
    }
    if (root.vaultScope !== "" && payload.scope !== root.vaultScope) {
      root.forgetVault()
      root.setStatus("1Password account or vaults changed — Ctrl+R to reload", true)
    }
  }

  // --- helpers -------------------------------------------------------------

  function setStatus(message, isError) {
    // PanelHero is owned by the host shell; do not pass it markup from errors.
    root.statusMessage = String(message || "").replace(/[<>]/g, "")
    root.statusIsError = isError === true
    if (root.statusMessage !== "" && !isError) statusTimer.restart()
  }

  function moveCursor(delta) {
    if (root.results.length === 0) return
    if (pointerGate) pointerGate.reset()
    root.selectedIndex = Model.moveIndex(root.selectedIndex, delta, root.results.length)
    listView.positionViewAtIndex(root.selectedIndex, ListView.Contain)
  }

  Timer {
    id: probeTimer
    interval: 220
    onTriggered: if (root.opened) root.probeCurrent()
  }

  Timer {
    id: otpTimer
    interval: 200
    repeat: true
    running: root.opened
    triggeredOnStart: true
    onTriggered: root.tickOtp()
  }

  Timer {
    id: statusTimer
    interval: 4000
    onTriggered: {
      if (!root.statusIsError) root.statusMessage = ""
    }
  }

  // Independent confirmation deadline for Ctrl+O; unrelated status updates
  // cannot extend the window.
  Timer {
    id: urlConfirmTimer
    interval: root.urlConfirmMs
    onTriggered: root.clearPendingUrl()
  }

  Timer {
    interval: 5000
    repeat: true
    running: root.opened
    onTriggered: {
      if (authProc.running) return
      authProc.generation = root.vaultGeneration
      authProc.configuredAccount = root.configuredAccount
      authProc.command = root.bridgeArgs(["status"], {
        pinnedSession: root.vaultScope !== ""
      })
      authProc.running = true
    }
  }

  Timer {
    id: probeFlushTimer
    interval: 250
    repeat: true
    running: sweepProc.running
    onTriggered: root.flushProbes()
  }

  Process {
    id: indexProc
    property int generation: -1
    property string configuredAccount: ""
    running: false
    command: []
    stdout: StdioCollector { id: indexOut; waitForEnd: true }
    onExited: {
      root.applyIndex(indexOut.text)
      if (root.opened && indexProc.generation !== root.vaultGeneration
          && root.records.length === 0 && !root.statusIsError)
        Qt.callLater(function () { root.loadIndex(false) })
    }
  }

  Process {
    id: probeProc
    property int generation: -1
    property string scope: ""
    property string itemId: ""
    property string itemKey: ""
    running: false
    command: []
    stdout: StdioCollector { id: probeOut; waitForEnd: true }
    onExited: {
      root.applyProbe(probeProc.itemKey, probeOut.text)
      // Selection may have moved while the process was in flight.
      Qt.callLater(root.probeCurrent)
    }
  }

  // Codes arrive as verified vault+item JSON lines followed by a terminal
  // {"ok":true,"count":N} summary; buffered in batch-local state and published
  // once on successful exit.
  Process {
    id: batchProc
    property int generation: -1
    property string scope: ""
    property string configuredAccount: ""
    property int windowAtStart: 0
    property var requestedKeys: ({})
    property int requestedCount: 0
    property var pendingCodes: ({})
    property int pendingCount: 0
    property bool summaryReceived: false
    property bool batchInvalid: true
    running: false
    command: []
    stdout: SplitParser {
      onRead: function (line) { root.applyBatchLine(line) }
    }
    onExited: function (exitCode, exitStatus) {
      root.finishBatch(exitCode, exitStatus)
    }
  }

  // Background field sweep. Runs detached from the popup lifecycle (closing
  // the panel does not stop it), verifies live scope + generation before
  // merging or emitting any batch, and propagates auth/scope failures.
  Process {
    id: sweepProc
    property int generation: -1
    property string scope: ""
    running: false
    command: []
    stdout: SplitParser {
      onRead: function (line) { root.applySweepLine(line) }
    }
    onExited: {
      if (!root.isCurrentReply(sweepProc) || sweepProc.scope !== root.vaultScope) return
      root.flushProbes()
      root.sweepDone = -1
      root.sweepTotal = 0
      Qt.callLater(root.syncCodes)
    }
  }

  Process {
    id: copyProc
    property int generation: -1
    property string kind: ""
    property bool fastOtp: false
    property string scope: ""
    property string configuredAccount: ""
    property string itemId: ""
    property string vaultId: ""
    property string itemKey: ""
    property int otpWindow: -1
    property double expiresAtMs: 0
    property string abortedReason: ""
    running: false
    stdinEnabled: false
    command: []
    stdout: StdioCollector { id: copyOut; waitForEnd: true }
    onStarted: root.writeCopyStdin()
    onExited: root.applyCopy(copyProc.kind, copyOut.text)
  }

  Process {
    id: authProc
    property int generation: -1
    property string configuredAccount: ""
    command: []
    stdout: StdioCollector { id: authOut; waitForEnd: true }
    onExited: root.applyAuth(authOut.text)
  }

  Process {
    id: urlProc
    property int generation: -1
    property string scope: ""
    property string itemId: ""
    property string itemKey: ""
    property int requestId: -1
    stdout: StdioCollector { id: urlOut; waitForEnd: true }
    onExited: root.applyUrl(urlOut.text)
  }

  // --- bar icon ------------------------------------------------------------

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\u{F0306}"
    active: root.opened
    tooltipText: {
      var label = root.records.length > 0 ? "1Password · " + root.records.length + " items" : "1Password"
      return label
    }
    onPressed: function (b) {
      if (b === Qt.RightButton) root.loadIndex(true)
      else root.toggle()
    }
  }

  // --- panel ---------------------------------------------------------------

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: searchField
    contentWidth: panel.fittedContentWidth(Style.space(420))
    contentHeight: panel.fittedContentHeight(Style.space(520), Style.space(520))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      // The search field owns the keyboard while the panel is open; this
      // catcher only exists so Escape still works if focus lands elsewhere.
      blocked: searchField.activeFocus
      onCloseRequested: root.close()
      onMoveRequested: function (dx, dy) { if (dy !== 0) root.moveCursor(dy) }
      onActivateRequested: root.copyPrimary()
      onTabRequested: function (direction) { root.switchPanel(direction) }

      // Anchored rather than a Column: the list has to absorb whatever height
      // is left over after the fixed chrome, and a Column sized by its own
      // children cannot express that without the two bindings chasing each
      // other into a degenerate card.
      Item {
        id: body
        anchors.fill: parent

        // ---------- Hero: key · 1Password · state ----------
        PanelHero {
          id: hero
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          title: "1Password"
          meta: root.heroMeta
          // Total while browsing, match count while filtering. Showing the
          // result count unfiltered would just print the maxResults cap.
          detail: {
            if (root.records.length === 0) return ""
            // Filtering (by query or by the 2FA switch) shows what the list
            // shows; unfiltered browsing shows the vault total.
            return (root.query === "" && !root.onlyOtp)
              ? String(root.records.length) : String(root.results.length)
          }
          foreground: root.statusIsError ? root.urgent : root.foreground
          fontFamily: root.fontFamily
          iconOpacity: root.records.length > 0 ? 1.0 : 0.5
          iconComponent: Component {
            Text {
              text: "\u{F0306}"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.display
            }
          }
        }

        TextField {
          id: searchField
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: hero.bottom
          anchors.topMargin: Style.space(12)
          foreground: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          placeholderText: root.indexing ? "Indexing…" : "Search 1Password"
          onTextChanged: {
            root.query = text
            root.selectedIndex = 0
            listView.positionViewAtBeginning()
          }
          Keys.onPressed: function (event) {
            var ctrl = (event.modifiers & Qt.ControlModifier) !== 0
            var shift = (event.modifiers & Qt.ShiftModifier) !== 0

            if (event.key === Qt.Key_Escape) {
              root.close(); event.accepted = true; return
            }
            if (event.key === Qt.Key_Down) {
              root.moveCursor(1); event.accepted = true; return
            }
            if (event.key === Qt.Key_Up) {
              root.moveCursor(-1); event.accepted = true; return
            }
            if (event.key === Qt.Key_PageDown) {
              root.moveCursor(8); event.accepted = true; return
            }
            if (event.key === Qt.Key_PageUp) {
              root.moveCursor(-8); event.accepted = true; return
            }
            if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
              root.copyPrimary(); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_U) {
              root.copyField("username"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_T) {
              root.copyField("otp"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_N) {
              root.copyField("note"); event.accepted = true; return
            }
            if (ctrl && shift && event.key === Qt.Key_K) {
              root.copyField("ssh-private-key"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_K) {
              root.copyField("ssh-public-key"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_F) {
              // Focus-the-search convention. The field already owns the
              // keyboard here, so "focus" means: select what's typed so the
              // next keystroke starts a fresh query.
              searchField.forceActiveFocus(); searchField.selectAll()
              event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_2) {
              root.onlyOtp = !root.onlyOtp; event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_O) {
              event.accepted = true
              root.openUrl(event.isAutoRepeat === true)
              return
            }
            if (ctrl && event.key === Qt.Key_R) {
              root.loadIndex(true); event.accepted = true; return
            }
          }
        }

        PanelSeparator {
          id: topRule
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: searchField.bottom
          anchors.topMargin: Style.space(12)
          foreground: root.foreground
        }

        // ---------- Items ----------
        PanelSectionHeader {
          id: itemsHeader
          anchors.left: parent.left
          anchors.top: topRule.bottom
          anchors.topMargin: Style.space(10)
          text: root.query !== "" ? "Matches" : (root.onlyOtp ? "2FA logins" : "Items")
          foreground: root.foreground
          fontFamily: root.fontFamily
        }

        // Session override of the "only 2FA" setting; the persistent default
        // lives in Setup → Plugins. Ctrl+2 does the same from the keyboard.
        Text {
          id: otpFilterLabel
          anchors.right: otpFilterSwitch.left
          anchors.rightMargin: Style.space(6)
          anchors.verticalCenter: itemsHeader.verticalCenter
          text: "2FA only"
          color: root.onlyOtp ? root.foreground : root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
        }

        ToggleSwitch {
          id: otpFilterSwitch
          anchors.right: parent.right
          anchors.verticalCenter: itemsHeader.verticalCenter
          trackHeight: Style.space(14)
          checked: root.onlyOtp
          foreground: root.foreground
          onToggled: root.onlyOtp = !root.onlyOtp
        }

        Text {
          id: emptyState
          textFormat: Text.PlainText
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: itemsHeader.bottom
          anchors.topMargin: Style.space(8)
          visible: root.results.length === 0
          color: root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.bodySmall
          wrapMode: Text.WordWrap
          text: {
            if (root.indexing) return "Indexing the vault…"
            if (root.records.length === 0) return "Nothing indexed yet. Ctrl+R to retry."
            if (root.onlyOtp && root.query === "") {
              if (root.sweepTotal > 0) return "Scanning the vault for 2FA logins…"
              return "No logins with a one-time code. Ctrl+2 shows every item."
            }
            if (root.onlyOtp) return "No 2FA login matches \"" + root.query + "\". Ctrl+2 searches every item."
            return "Nothing matches \"" + root.query + "\""
          }
        }

        PointerMoveGate {
          id: pointerGate
          referenceItem: listView
        }

        ListView {
          id: listView
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: itemsHeader.bottom
          anchors.topMargin: Style.space(6)
          anchors.bottom: bottomRule.top
          anchors.bottomMargin: Style.space(10)
          visible: root.results.length > 0
          clip: true
          model: root.results
          currentIndex: root.selectedIndex
          highlightMoveDuration: 0
          boundsBehavior: Flickable.StopAtBounds
          flickableDirection: Flickable.VerticalFlick
          interactive: contentHeight > height
          spacing: Style.space(2)
          // Rings carry a layered Shape each; recycling delegates on scroll
          // beats re-creating those FBOs row by row.
          reuseItems: true

          // Match Omarchy's first-party list scrolling: scales touchpad
          // pixelDelta by Style.touchpadScrollFactor, advances ~3 secret rows
          // per wheel notch, and resets pointerGate so rows sliding under a
          // stationary cursor do not churn selection, probe timers, or pending
          // URL confirmations.
          WheelScroll {
            flickable: listView
            stepHeight: Style.space(44)
            gate: pointerGate
          }

          delegate: Item {
            id: row
            required property int index
            required property var modelData

            readonly property bool selected: index === root.selectedIndex
            readonly property string itemKey: Model.itemKey(modelData)
            readonly property var probe: root.probes[itemKey] || null
            readonly property bool hasOtp: probe !== null && probe.hasOtp === true

            width: ListView.view.width
            implicitHeight: rowLabels.implicitHeight + Style.space(10)
            height: implicitHeight

            Rectangle {
              anchors.fill: parent
              radius: Style.cornerRadius
              color: row.selected ? root.selectedFill : "transparent"
            }

            // ---- login side: icon + title + username ----
            //
            // Its own hit area rather than one covering the row, so the TOTP
            // zone on the right can claim its own clicks.
            MouseArea {
              id: loginZone
              anchors.left: parent.left
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.right: row.hasOtp ? otpDivider.left : parent.right
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              // Left button copies the primary value (password, note, or SSH
              // public key); right/middle button copies username (or SSH
              // private key on SSH key items).
              acceptedButtons: Qt.LeftButton | Qt.MiddleButton | Qt.RightButton
              onPositionChanged: function (mouse) {
                if (pointerGate.moved(loginZone, mouse)) root.selectedIndex = row.index
              }
              onClicked: function (mouse) {
                root.selectedIndex = row.index
                if (mouse.button === Qt.RightButton || mouse.button === Qt.MiddleButton)
                  root.copySecondary()
                else root.copyPrimary()
              }

              Text {
                id: rowIcon
                anchors.left: parent.left
                anchors.leftMargin: Style.space(10)
                anchors.verticalCenter: parent.verticalCenter
                text: Model.iconFor(row.modelData.cat)
                color: row.selected ? root.foreground : root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.icon
              }

              Column {
                id: rowLabels
                anchors.left: rowIcon.right
                anchors.leftMargin: Style.space(10)
                anchors.right: parent.right
                anchors.rightMargin: Style.space(8)
                anchors.verticalCenter: parent.verticalCenter
                spacing: Style.space(1)

                Text {
                  width: parent.width
                  text: row.modelData.title || "(untitled)"
                  textFormat: Text.PlainText
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  elide: Text.ElideRight
                }

                Text {
                  width: parent.width
                  text: Model.subtitleFor(row.modelData, root.showVault)
                  textFormat: Text.PlainText
                  visible: text !== ""
                  height: visible ? implicitHeight : 0
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                }
              }
            }

            // ---- divider ----
            // Same tint as PanelSeparator, inset so it reads as a split inside
            // the row instead of a border around it.
            Rectangle {
              id: otpDivider
              visible: row.hasOtp
              width: 1
              anchors.right: otpZone.left
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              anchors.topMargin: Style.space(6)
              anchors.bottomMargin: Style.space(6)
              color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.14)
            }

            // ---- TOTP side: countdown ring + code, click copies it ----
            //
            // Appears once the item's probe is known — from the background
            // sweep for most rows, or the lazy per-row probe as a fallback.
            // An unprobed row stays silent rather than claiming the item has
            // no code.
            MouseArea {
              id: otpZone
              visible: row.hasOtp
              // Fixed whether or not a code is showing, so arrowing down the
              // list does not shuffle the titles left and right.
              width: Style.space(104)
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.bottom: parent.bottom
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              acceptedButtons: Qt.LeftButton
              onPositionChanged: function (mouse) {
                if (pointerGate.moved(otpZone, mouse)) root.selectedIndex = row.index
              }
              onClicked: {
                root.selectedIndex = row.index
                root.copyField("otp")
              }

              readonly property real fraction: Math.max(0, Math.min(1, root.otpRemaining / root.otpPeriod))
              readonly property bool expiring: root.otpRemaining <= 5
              readonly property color tint: expiring ? root.urgent : (row.selected || containsMouse ? root.foreground : root.dim)
              // Every visible 2FA row renders its code — they all come from
              // one bulk `op` call per 30s window, not one call per row.
              readonly property string code: Model.groupCode(root.codes[row.itemKey] || "")

              Rectangle {
                anchors.fill: parent
                anchors.topMargin: Style.space(4)
                anchors.bottomMargin: Style.space(4)
                anchors.rightMargin: Style.space(4)
                radius: Style.cornerRadius
                color: otpZone.containsMouse ? root.selectedFill : "transparent"
              }

              Shape {
                id: ring
                width: Style.space(16)
                height: width
                anchors.left: parent.left
                anchors.leftMargin: Style.space(10)
                anchors.verticalCenter: parent.verticalCenter
                antialiasing: true
                layer.enabled: true
                layer.samples: 4

                readonly property real radius: width / 2 - 1.5

                // Track.
                ShapePath {
                  fillColor: "transparent"
                  strokeColor: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.16)
                  strokeWidth: 2
                  PathAngleArc {
                    centerX: ring.width / 2
                    centerY: ring.height / 2
                    radiusX: ring.radius
                    radiusY: ring.radius
                    startAngle: -90
                    sweepAngle: 360
                    moveToStart: true
                  }
                }

                // Time left, draining clockwise from twelve o'clock.
                ShapePath {
                  fillColor: "transparent"
                  strokeColor: otpZone.tint
                  strokeWidth: 2
                  capStyle: ShapePath.RoundCap
                  PathAngleArc {
                    centerX: ring.width / 2
                    centerY: ring.height / 2
                    radiusX: ring.radius
                    radiusY: ring.radius
                    startAngle: -90
                    sweepAngle: 360 * otpZone.fraction
                    moveToStart: true
                  }
                }
              }

              Column {
                anchors.left: ring.right
                anchors.leftMargin: Style.space(7)
                anchors.verticalCenter: parent.verticalCenter
                spacing: Style.space(1)

                // The code once it has arrived, the label until then. Same
                // slot either way so the row never jumps.
                Text {
                  textFormat: Text.PlainText
                  text: otpZone.code !== "" ? otpZone.code : "TOTP"
                  color: otpZone.containsMouse || row.selected ? root.foreground : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: otpZone.code !== "" ? Style.font.body : Style.font.caption
                  font.bold: true
                }

                Text {
                  text: Math.ceil(root.otpRemaining) + "s"
                  color: otpZone.expiring ? root.urgent : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }
              }
            }
          }
        }

        PanelSeparator {
          id: bottomRule
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.bottom: hints.top
          anchors.bottomMargin: Style.space(8)
          foreground: root.foreground
        }

        Text {
          id: hints
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.bottom: parent.bottom
          color: root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
          text: {
            var primary = Model.primaryCopyKind(root.current)
            if (primary === "note") return "↵ note   ^N note   ^K pubkey   ^2 2FA   ^O open   ^R refresh"
            if (primary === "ssh-public-key") return "↵ pubkey   ^K pub   ⇧^K priv   ^N note   ^2 2FA   ^R refresh"
            return "↵ password   ^U user   ^T code   ^N note   ^K pubkey   ^2 2FA   ^O open"
          }
        }
      }
    }
  }
}
