const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const vm = require("node:vm")
const { test } = require("node:test")

const directory = path.resolve(__dirname, "..")
const source = fs.readFileSync(path.join(directory, "Panel.qml"), "utf8")
const Model = vm.createContext({})
vm.runInContext(fs.readFileSync(path.join(directory, "Model.js"), "utf8")
  .replace(".pragma library", ""), Model)

test("fork manifest and panel use the hferreira23 namespace and retain MIT", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(directory, "manifest.json"), "utf8"))
  assert.equal(manifest.id, "io.github.hferreira23.1passchy")
  assert.equal(manifest.author, "hferreira23")
  assert.equal(manifest.license, "MIT")
  assert.ok(manifest.name.includes("hferreira23"))
  assert.ok(manifest.barWidget.displayName.includes("hferreira23"))
  assert.ok(source.includes(`moduleName: "${manifest.id}"`))
  assert.ok(source.includes(`ipcTarget: "${manifest.id}"`))
})

function extractBracedBlock(start) {
  let end = source.indexOf("{", start)
  let depth = 1
  while (depth) {
    const ch = source[++end]
    if (ch === "{") depth++
    if (ch === "}") depth--
  }
  return { open: source.indexOf("{", start), close: end }
}

function extractQmlHandler(blockAnchor, handlerName, asFunctionExpr) {
  const blockStart = source.indexOf(blockAnchor)
  assert.notEqual(blockStart, -1, `missing ${blockAnchor} block`)
  const handlerStart = source.indexOf(handlerName, blockStart)
  assert.notEqual(handlerStart, -1, `missing ${blockAnchor} ${handlerName} handler`)
  const targetStart = asFunctionExpr ? source.indexOf("function", handlerStart) : handlerStart
  const { open, close } = extractBracedBlock(targetStart)
  return asFunctionExpr ? `(${source.slice(targetStart, close + 1)})` : source.slice(open + 1, close)
}

function trackCodeMaps(root) {
  const state = { codes: root.codes, codeWindows: root.codeWindows, codesAssignments: 0, codeWindowsAssignments: 0 }
  for (const [prop, counter] of [["codes", "codesAssignments"], ["codeWindows", "codeWindowsAssignments"]]) {
    delete root[prop]
    Object.defineProperty(root, prop, {
      enumerable: true,
      configurable: true,
      get: () => state[prop],
      set: (val) => { state[counter]++; state[prop] = val }
    })
  }
  return state
}

function publishBatchItems(root, context, readFn, exitFn, items) {
  const list = Array.isArray(items) ? items : [items]
  const prevResults = root.results
  const prevProbes = root.probes
  const nextProbes = { ...prevProbes }
  for (const entry of list) nextProbes[Model.itemKey(entry)] = { at: 10, hasOtp: true }
  root.results = list.map((entry) => ({ id: entry.id, vaultId: entry.vaultId }))
  root.probes = nextProbes
  root.syncCodes()
  for (const entry of list) readFn(JSON.stringify({ id: entry.id, vaultId: entry.vaultId, code: entry.code }))
  readFn(JSON.stringify({ ok: true, count: context.batchProc.requestedCount }))
  context.batchProc.running = false
  exitFn(0, 0)
  root.results = prevResults
  root.probes = prevProbes
}

// Exercise the actual QML JavaScript functions without starting a desktop shell.
function panel(overrides = {}) {
  let clock = 10000
  let statusRestarts = 0
  let probeRestarts = 0
  let urlTimerRunning = false
  const root = {
    opened: true, vaultGeneration: 3, vaultScope: "scope-a", accountRef: "USER1",
    configuredAccount: "", indexedConfiguredAccount: "", bridgePath: "/plugin/op-bridge", wipeSeconds: 30,
    indexTtl: 900, urlConfirmMs: 4000, urlRequestId: 0, codeFetchLimit: 24,
    otpPeriod: 30, otpFastCopyMarginMs: 2000, otpWindow: 0,
    statusMessage: "", statusIsError: false,
    records: [], results: [], probes: {}, pendingProbes: [],
    pendingUrl: null, codes: {}, codeWindows: {}, codesAsked: {}, codesDirty: false,
    current: { id: "test", vaultId: "v1" },
    ...overrides
  }
  if (overrides.otpWindow === undefined) root.otpWindow = Math.floor(clock / (root.otpPeriod * 1000))
  if (overrides.indexedConfiguredAccount === undefined && overrides.configuredAccount !== undefined)
    root.indexedConfiguredAccount = root.configuredAccount
  const pub = trackCodeMaps(root)
  const launched = []
  const copyStdinWrites = []
  const deferredCalls = []
  let pointerGateResets = 0
  const positionedAt = []
  const statusTimer = { restart() { statusRestarts++ } }
  const probeTimer = { restart() { probeRestarts++ }, stop() {} }
  const urlConfirmTimer = { restart() { urlTimerRunning = true }, stop() { urlTimerRunning = false } }
  const pointerGate = { reset() { pointerGateResets++ } }
  const listView = { positionViewAtIndex(index, mode) { positionedAt.push({ index, mode }) } }
  const copyProc = {
    generation: 3, kind: "", fastOtp: false, scope: "", configuredAccount: "",
    itemId: "", vaultId: "", itemKey: "", otpWindow: -1, expiresAtMs: 0,
    abortedReason: "", running: false, stdinEnabled: false, command: [],
    write(data) { copyStdinWrites.push(String(data)) }
  }
  const indexOut = { text: "" }
  const context = vm.createContext({
    root, Model, searchField: { text: "" },
    statusTimer, probeTimer, urlConfirmTimer, pointerGate, listView,
    ListView: { Contain: "Contain" },
    Qt: { callLater: (fn) => { deferredCalls.push(fn) } },
    batchProc: {
      windowAtStart: root.otpWindow, generation: 3, scope: root.vaultScope,
      configuredAccount: root.configuredAccount, requestedKeys: {}, requestedCount: 0,
      pendingCodes: {}, pendingCount: 0, summaryReceived: false, batchInvalid: true,
      running: false, command: []
    },
    indexProc: { generation: 3, configuredAccount: root.configuredAccount, running: false, command: [] },
    indexOut,
    probeProc: { generation: 3, scope: root.vaultScope, running: false },
    sweepProc: { running: false, generation: 3, scope: root.vaultScope },
    copyProc,
    authProc: { generation: 3, configuredAccount: root.configuredAccount, running: false },
    urlProc: { running: false, generation: 3, scope: root.vaultScope, itemId: "", itemKey: "", requestId: -1 },
    Quickshell: { execDetached(args) { launched.push(Array.from(args)) } }
  })
  for (const name of [
    "nowMs", "bridgeArgs", "clearPendingUrl", "handleConfiguredAccountChanged",
    "currentOtpWindow", "clearPendingBatch", "isBatchAuthContextCurrent", "isValidBatchCode",
    "tickOtp", "dropCodes", "forgetVault", "isCurrentReply", "isAuthFailureCode",
    "setStatus", "moveCursor", "syncCodes", "applyBatchLine", "finishBatch", "loadIndex",
    "probeCurrent", "mergeProbe", "applyProbe", "applySweepLine", "flushProbes",
    "applyIndex", "fastOtpCandidate", "startFreshCopy", "copyField",
    "copyPrimary", "copySecondary", "writeCopyStdin", "applyCopy", "openUrl", "applyUrl", "applyAuth"
  ]) {
    const start = source.indexOf(`function ${name}(`)
    assert.notEqual(start, -1, `missing function ${name}`)
    const { close } = extractBracedBlock(start)
    vm.runInContext(source.slice(start, close + 1), context)
    root[name] = context[name]
  }
  const indexExitedBody = extractQmlHandler("id: indexProc", "onExited:", false)
  const batchReadFn = vm.runInContext(extractQmlHandler("id: batchProc", "onRead:", true), context)
  const batchExitedFn = vm.runInContext(extractQmlHandler("id: batchProc", "onExited:", true), context)

  root.nowMs = () => clock
  root.close = () => { root.opened = false; root.forgetVault() }
  return {
    root, context, launched, copyStdinWrites, positionedAt, deferredCalls,
    advance(ms) { clock += ms },
    exitIndexProc(text) {
      context.indexProc.running = false
      indexOut.text = text
      vm.runInContext(`(function () { ${indexExitedBody} })()`, context)
    },
    readBatchLine(line) { batchReadFn(line) },
    exitBatchProc(...args) { context.batchProc.running = false; batchExitedFn(...args) },
    publishBatch(items) { publishBatchItems(root, context, batchReadFn, batchExitedFn, items) },
    resetPublicationCounts() { pub.codesAssignments = 0; pub.codeWindowsAssignments = 0 },
    flushCallLater() {
      const queued = deferredCalls.splice(0, deferredCalls.length)
      for (const fn of queued) fn()
      return queued.length
    },
    get codesAssignments() { return pub.codesAssignments },
    get codeWindowsAssignments() { return pub.codeWindowsAssignments },
    get statusRestarts() { return statusRestarts },
    get probeRestarts() { return probeRestarts },
    get urlTimerRunning() { return urlTimerRunning },
    get pointerGateResets() { return pointerGateResets }
  }
}

test("close/lock clears metadata, scope, live codes and URL confirmations", () => {
  const { root } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    probes: { "v1:test": { at: 1, hasOtp: true } },
    pendingProbes: [{ id: "test", vaultId: "v1" }], codes: { "v1:test": "123456" },
    pendingUrl: { id: "test", itemKey: Model.itemKey({ id: "test", vaultId: "v1" }), url: "https://example.com?token=secret", expiresAt: 14000 }
  })
  const prevReq = root.urlRequestId
  root.forgetVault()
  assert.equal(root.vaultGeneration, 4)
  assert.equal(root.vaultScope, "")
  assert.equal(root.accountRef, "")
  for (const name of ["records", "probes", "pendingProbes", "codes", "codesAsked"])
    assert.equal(Object.keys(root[name]).length, 0)
  assert.equal(root.pendingUrl, null)
  assert.ok(root.urlRequestId > prevReq)
})

test("late replies cannot refill a locked or closed panel", () => {
  const state = panel({
    results: [{ id: "test", vaultId: "v1" }],
    probes: { "v1:test": { at: 10, hasOtp: true } }
  })
  const { root } = state
  root.syncCodes()
  root.forgetVault()
  state.resetPublicationCounts()
  state.readBatchLine('{"id":"test","vaultId":"v1","code":"123456"}')
  state.readBatchLine('{"ok":true,"count":1}')
  state.exitBatchProc(0, 0)
  root.applyProbe("v1:test", '{"ok":true,"scope":"scope-a","id":"test","vaultId":"v1","at":1,"hasOtp":true}')
  root.applyIndex('{"ok":true,"scope":"scope-a","accountRef":"USER1","items":[{"id":"test","vaultId":"v1","title":"sensitive"}]}')
  assert.equal(Object.keys(root.codes).length, 0)
  assert.equal(state.codesAssignments, 0)
  assert.equal(state.codeWindowsAssignments, 0)
  assert.equal(Object.keys(root.probes).length, 0)
  assert.equal(root.records.length, 0)
  root.opened = false
  assert.equal(root.isCurrentReply({ generation: root.vaultGeneration }), false)
})

test("index auth failure clears records and a later successful reload clears error banner", () => {
  const { root } = panel({ records: [{ id: "test", vaultId: "v1", title: "sensitive" }] })
  root.applyIndex('{"ok":false,"code":"locked","error":"locked"}')
  assert.equal(root.records.length, 0)
  assert.equal(root.statusIsError, true)
  assert.equal(root.vaultGeneration, 4)
  assert.equal(root.vaultScope, "")

  // Later successful index load clears the stuck red error status.
  const { root: recovered } = panel({ statusMessage: "locked", statusIsError: true })
  recovered.applyIndex('{"ok":true,"scope":"scope-a","accountRef":"USER1","items":[{"id":"test","vaultId":"v1","title":"Example"}]}')
  assert.equal(recovered.statusIsError, false)
  assert.equal(recovered.statusMessage, "")
  assert.equal(recovered.records.length, 1)

  // Missing scope is rejected.
  const { root: root2 } = panel({ records: [{ id: "test", vaultId: "v1", title: "sensitive" }] })
  root2.applyIndex('{"ok":true,"items":[{"id":"test","vaultId":"v1"}]}')
  assert.equal(root2.records.length, 0)
  assert.equal(root2.vaultScope, "")
})

test("applyAuth, applySweepLine, applyBatchLine, applyProbe, applyUrl and applyCopy propagate auth/scope failures", () => {
  // 1. applyAuth scope change clears state.
  const { root } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    codes: { "v1:test": "123456" },
    vaultScope: "scope-a"
  })
  root.applyAuth('{"ok":true,"state":"unlocked","scope":"scope-a"}')
  assert.equal(root.records.length, 1)
  root.applyAuth('{"ok":true,"state":"unlocked","scope":"scope-b"}')
  assert.equal(root.records.length, 0)
  assert.equal(Object.keys(root.codes).length, 0)
  assert.equal(root.statusIsError, true)

  // 2. applySweepLine propagates stale-scope/locked failure to drop sensitive state.
  const { root: sRoot } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    codes: { "v1:test": "123456" },
    vaultScope: "scope-a"
  })
  sRoot.applySweepLine('{"ok":false,"code":"stale-scope","error":"cache was invalidated during sweep"}')
  assert.equal(sRoot.records.length, 0)
  assert.equal(Object.keys(sRoot.codes).length, 0)
  assert.equal(sRoot.vaultScope, "")
  assert.equal(sRoot.statusIsError, true)

  // 3. applyBatchLine propagates stale-scope/locked failure.
  const { root: bRoot } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    codes: { "v1:test": "123456" },
    vaultScope: "scope-a"
  })
  bRoot.applyBatchLine('{"ok":false,"code":"locked","error":"1Password is locked"}')
  assert.equal(bRoot.records.length, 0)
  assert.equal(Object.keys(bRoot.codes).length, 0)
  assert.equal(bRoot.statusIsError, true)

  // 4. applyProbe does not mask stale-scope as {ok:false}.
  const { root: pRoot } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    vaultScope: "scope-a"
  })
  pRoot.applyProbe("v1:test", '{"ok":false,"code":"stale-scope","error":"scope changed"}')
  assert.equal(pRoot.records.length, 0)
  assert.equal(pRoot.statusIsError, true)

  // 5. applyUrl does not mask stale-scope as "No safe HTTP(S) URL".
  const { root: uRoot, context: uCtx } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    vaultScope: "scope-a"
  })
  uCtx.urlProc.itemKey = "v1:test"
  uCtx.urlProc.requestId = uRoot.urlRequestId
  uRoot.applyUrl('{"ok":false,"code":"stale-scope","error":"scope changed"}')
  assert.equal(uRoot.records.length, 0)
  assert.equal(uRoot.statusIsError, true)
  assert.match(uRoot.statusMessage, /scope changed/)

  // 6. applyCopy drops state on stale-scope.
  const { root: cRoot } = panel({
    records: [{ id: "test", vaultId: "v1", title: "sensitive" }],
    vaultScope: "scope-a"
  })
  cRoot.applyCopy("password", '{"ok":false,"code":"stale-scope","error":"scope changed"}')
  assert.equal(cRoot.records.length, 0)
  assert.equal(cRoot.statusIsError, true)
})

test("syncCodes, batch publication and filterOtp isolate items by vaultId:itemId", () => {
  const recA = { id: "dup", vaultId: "v1", title: "Personal" }
  const recB = { id: "dup", vaultId: "v2", title: "Work" }
  const state = panel({
    results: [recA, recB],
    probes: { "v1:dup": { at: 10, hasOtp: true }, "v2:dup": { at: 10, hasOtp: false } }
  })
  const { root, context } = state

  // filterOtp matches only v1:dup, not v2:dup.
  const filtered = Model.filterOtp([recA, recB], root.probes)
  assert.equal(filtered.length, 1)
  assert.equal(filtered[0].vaultId, "v1")

  // syncCodes passes vault-prefixed stubs and expected-scope.
  root.syncCodes()
  assert.deepEqual(
    Array.from(context.batchProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--expected-scope", "scope-a", "otp-batch", "v1:dup"]
  )

  // applyBatchLine buffers under v1:dup without publishing until terminal summary + exit.
  state.readBatchLine('{"id":"dup","vaultId":"v1","code":"123456"}')
  assert.equal(root.codes["v1:dup"], undefined)
  state.readBatchLine('{"ok":true,"count":1}')
  assert.equal(root.codes["v1:dup"], undefined)
  state.exitBatchProc(0, 0)
  assert.equal(root.codes["v1:dup"], "123456")
  assert.equal(root.codes["v2:dup"], undefined)
})

test("host-owned status labels never receive markup", () => {
  const { root } = panel()
  root.setStatus('<img src="https://example.invalid/tracker">', true)
  assert.equal(root.statusMessage.includes("<"), false)
  assert.equal(root.statusMessage.includes(">"), false)
})

test("URL action fetches on first press, rejects auto-repeat, and opens on second intentional press", () => {
  const state = panel()
  const { root, context, launched } = state

  root.openUrl(true)
  assert.equal(context.urlProc.running, false)
  assert.equal(launched.length, 0)

  root.openUrl(false)
  assert.equal(launched.length, 0)
  assert.equal(context.urlProc.running, true)
  assert.deepEqual(
    Array.from(context.urlProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "--expected-scope", "scope-a", "url", "test"]
  )

  context.urlProc.running = false
  root.applyUrl('{"ok":true,"scope":"scope-a","host":"https://example.com","url":"https://example.com/path"}')
  assert.ok(root.pendingUrl)
  assert.equal(state.urlTimerRunning, true)

  root.openUrl(true)
  assert.equal(launched.length, 0)
  assert.equal(root.opened, true)

  state.advance(2000)
  root.openUrl(false)
  assert.deepEqual(launched, [["xdg-open", "https://example.com/path"]])
  assert.equal(root.opened, false)
  assert.equal(root.pendingUrl, null)
})

test("URL confirmation deadline is enforced at confirmation independent of statusTimer", () => {
  const state = panel()
  const { root, context, launched } = state

  root.openUrl(false)
  context.urlProc.running = false
  root.applyUrl('{"ok":true,"scope":"scope-a","host":"https://example.com","url":"https://example.com/path"}')

  state.advance(3000)
  root.setStatus("Some other message", false)
  assert.ok(state.statusRestarts >= 2)

  state.advance(1500)
  root.openUrl(false)
  assert.equal(launched.length, 0)
  assert.equal(root.pendingUrl, null)
  assert.equal(context.urlProc.running, true)
})

test("selection identity change even at same index invalidates confirmation and stale async URL replies", () => {
  const state = panel({ current: { id: "itemA", vaultId: "v1" } })
  const { root, context, launched } = state

  root.openUrl(false)
  const reqA = context.urlProc.requestId
  assert.equal(context.urlProc.itemKey, Model.itemKey({ id: "itemA", vaultId: "v1" }))

  root.current = { id: "itemB", vaultId: "v1" }
  root.clearPendingUrl()

  root.current = { id: "itemA", vaultId: "v1" }
  root.clearPendingUrl()
  assert.notEqual(root.urlRequestId, reqA)
  context.urlProc.running = false
  root.applyUrl('{"ok":true,"scope":"scope-a","host":"https://a.example","url":"https://a.example/old"}')
  assert.equal(root.pendingUrl, null)

  root.pendingUrl = {
    id: "itemA", itemKey: Model.itemKey({ id: "itemA", vaultId: "v1" }),
    url: "https://a.example/secret", expiresAt: root.nowMs() + 4000
  }
  root.current = { id: "itemA", vaultId: "v2" }
  root.openUrl(false)
  assert.equal(launched.length, 0)
  assert.equal(root.pendingUrl, null)
})

test("copyField drops cached field refs and pins account and vault", () => {
  const { root, context } = panel({
    current: { id: "item1", vaultId: "v1" },
    probes: { "v1:item1": { at: 100, hasOtp: true, passwordRef: "spoofed", usernameRef: "spoofed" } }
  })
  root.copyField("password")
  assert.deepEqual(
    Array.from(context.copyProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "item1", "password", "", "30"]
  )
})

test("applyIndex replaces probes from verified scope and starts scope-bound sweep", () => {
  const { root, context } = panel({
    probes: { "v0:staleItem": { at: 1, hasOtp: true } }
  })
  root.applyIndex(JSON.stringify({
    ok: true,
    scope: "scope-new",
    accountRef: "USER2",
    items: [{ id: "fresh", vaultId: "v9", title: "Fresh", host: "example.com" }],
    probes: { "v9:fresh": { at: 200, hasOtp: true } }
  }))
  assert.equal(root.vaultScope, "scope-new")
  assert.equal(root.accountRef, "USER2")
  assert.equal(root.probes["v0:staleItem"], undefined)
  assert.equal(root.probes["v9:fresh"].at, 200)
  assert.equal(root.probes["v9:fresh"].hasOtp, true)
  assert.deepEqual(
    Array.from(context.sweepProc.command),
    ["/plugin/op-bridge", "--account", "USER2", "--expected-scope", "scope-new", "sweep"]
  )
})

test("prepared records preserve vaultId and contain hostnames, not full URLs", () => {
  const record = Model.prepare([{
    id: "test", vaultId: "v1", host: "example.com", url: "https://example.com?token=secret"
  }])[0]
  assert.equal(record.host, "example.com")
  assert.equal(record.vaultId, "v1")
  assert.equal(record.url, undefined)
  assert.equal(JSON.stringify(record).includes("secret"), false)
})

test("configuredAccount changes invalidate open state immediately and guard startup", () => {
  // Startup / closed panel: clears refs silently without starting an index fetch.
  const { root: closed, context: closedCtx } = panel({
    opened: false, configuredAccount: "work.1password.com",
    vaultScope: "scope-old", accountRef: "USER1",
    pendingUrl: { id: "test", itemKey: "v1:test", url: "https://example.com", expiresAt: 20000 }
  })
  closed.handleConfiguredAccountChanged()
  assert.equal(closed.vaultScope, "")
  assert.equal(closed.accountRef, "")
  assert.equal(closed.pendingUrl, null)
  assert.equal(closedCtx.indexProc.running, false)
  assert.equal(closed.statusMessage, "")

  // Open panel: immediately clears old account state/confirmations and reloads new account.
  const { root: open, context: openCtx } = panel({
    opened: true, configuredAccount: "", indexedConfiguredAccount: "",
    vaultScope: "scope-old", accountRef: "USER1",
    records: [{ id: "test", vaultId: "v1", title: "Personal" }],
    probes: { "v1:test": { at: 10, hasOtp: true } },
    codes: { "v1:test": "123456" },
    pendingUrl: { id: "test", itemKey: "v1:test", url: "https://personal.example", expiresAt: 20000 }
  })
  open.configuredAccount = "work.1password.com"
  open.handleConfiguredAccountChanged()
  assert.equal(open.records.length, 0)
  assert.equal(Object.keys(open.probes).length, 0)
  assert.equal(Object.keys(open.codes).length, 0)
  assert.equal(open.pendingUrl, null)
  assert.equal(open.vaultScope, "")
  assert.equal(open.accountRef, "")
  assert.equal(openCtx.indexProc.running, true)
  assert.equal(openCtx.indexProc.configuredAccount, "work.1password.com")
  assert.deepEqual(
    Array.from(openCtx.indexProc.command),
    ["/plugin/op-bridge", "--account", "work.1password.com", "index", "900"]
  )

  // Late reply tagged with the previous configuredAccount is ignored.
  openCtx.indexProc.configuredAccount = ""
  open.applyIndex('{"ok":true,"scope":"scope-old","accountRef":"USER1","items":[{"id":"test","vaultId":"v1"}]}')
  assert.equal(open.records.length, 0)
})

test("background OTP, copy, probe and url refuse to launch with mismatched configuredAccount", () => {
  const { root, context, launched } = panel({
    opened: true, configuredAccount: "work.1password.com", indexedConfiguredAccount: "",
    vaultScope: "scope-old", accountRef: "USER1",
    current: { id: "test", vaultId: "v1" },
    results: [{ id: "test", vaultId: "v1" }],
    probes: { "v1:test": { at: 10, hasOtp: true } },
    pendingUrl: { id: "test", itemKey: "v1:test", url: "https://personal.example", expiresAt: 20000 }
  })
  root.syncCodes()
  root.copyField("password")
  root.probeCurrent()
  root.openUrl(false)
  assert.equal(context.batchProc.running, false)
  assert.equal(context.copyProc.running, false)
  assert.equal(context.probeProc.running, false)
  assert.equal(context.urlProc.running, false)
  assert.equal(launched.length, 0)
  assert.equal(root.pendingUrl, null)
})

test("displayed current-window TOTP uses stdin fast path without op, leaving password/username unchanged", () => {
  // clock starts at 10000ms -> window 0, 20000ms remaining (expiresAtMs = 30000).
  const state = panel()
  const { root, context, copyStdinWrites } = state
  state.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
  assert.equal(root.codes["v1:test"], "654321")
  assert.equal(root.codeWindows["v1:test"], 0)

  root.copyField("otp")
  assert.equal(context.copyProc.running, true)
  assert.equal(context.copyProc.fastOtp, true)
  assert.equal(context.copyProc.stdinEnabled, true)
  assert.deepEqual(Array.from(context.copyProc.command), ["/plugin/op-bridge", "copy-otp-stdin", "30"])
  assert.equal(Array.from(context.copyProc.command).join(" ").includes("654321"), false)

  // onStarted re-validates, writes JSON to stdin, and closes stdin.
  root.writeCopyStdin()
  assert.equal(context.copyProc.stdinEnabled, false)
  assert.equal(copyStdinWrites.length, 1)
  assert.deepEqual(JSON.parse(copyStdinWrites[0]), { code: "654321", expiresAtMs: 30000 })

  context.copyProc.running = false
  root.applyCopy("otp", '{"ok":true,"kind":"otp","wipe":30}')
  assert.equal(root.statusIsError, false)
  assert.match(root.statusMessage, /30s/)

  // Password and username copies never use fast path even when TOTP is displayed.
  root.copyField("password")
  assert.equal(context.copyProc.fastOtp, false)
  assert.equal(context.copyProc.stdinEnabled, false)
  assert.deepEqual(
    Array.from(context.copyProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "test", "password", "", "30"]
  )
})

test("missing, near-roll, or cross-window TOTP falls back to fresh op copy", () => {
  // 1. Missing code -> fresh op.
  const { root: rMissing, context: cMissing } = panel()
  rMissing.copyField("otp")
  assert.equal(cMissing.copyProc.fastOtp, false)
  assert.equal(cMissing.copyProc.stdinEnabled, false)
  assert.deepEqual(
    Array.from(cMissing.copyProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "test", "otp", "", "30"]
  )

  // 2. Near-roll (< 2000ms remaining: clock = 28500ms, expiresAtMs = 30000ms) -> fresh op.
  const near = panel()
  near.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
  near.advance(18500)
  near.root.copyField("otp")
  assert.equal(near.context.copyProc.fastOtp, false)
  assert.equal(near.context.copyProc.command.includes("copy"), true)

  // 3. Cross-window (wall clock rolled to window 1 even before tickOtp ran) -> fresh op.
  const rolled = panel()
  rolled.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
  rolled.advance(25000)
  rolled.root.copyField("otp")
  assert.equal(rolled.context.copyProc.fastOtp, false)
  assert.equal(rolled.context.copyProc.command.includes("copy"), true)
})

test("onStarted re-validation cancels safely on close/account/selection change and falls back on window roll", () => {
  // 1. Window rolls between request and onStarted -> closes stdin without writing, falls back to fresh op on exit.
  const rolled = panel()
  rolled.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
  rolled.root.copyField("otp")
  rolled.advance(21000) // now 31000ms -> window 1
  rolled.root.writeCopyStdin()
  assert.equal(rolled.copyStdinWrites.length, 0)
  assert.equal(rolled.context.copyProc.stdinEnabled, false)
  assert.equal(rolled.context.copyProc.abortedReason, "expired")
  rolled.context.copyProc.running = false
  rolled.root.applyCopy("otp", '{"ok":false,"code":"empty","error":"no one-time password provided"}')
  assert.equal(rolled.context.copyProc.running, true)
  assert.equal(rolled.context.copyProc.fastOtp, false)
  assert.deepEqual(
    Array.from(rolled.context.copyProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "test", "otp", "", "30"]
  )

  // 2. Selection moves before onStarted -> cancels without writing stdin or launching fresh op.
  const moved = panel()
  moved.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
  moved.root.copyField("otp")
  moved.root.current = { id: "other", vaultId: "v1" }
  moved.root.writeCopyStdin()
  assert.equal(moved.copyStdinWrites.length, 0)
  assert.equal(moved.context.copyProc.stdinEnabled, false)
  assert.equal(moved.context.copyProc.abortedReason, "stale")
  moved.context.copyProc.running = false
  moved.root.applyCopy("otp", '{"ok":false,"code":"empty"}')
  assert.equal(moved.context.copyProc.running, false)

  // 3. Account setting changes or panel closes before onStarted -> cancels without writing stdin or fallback.
  for (const mutate of [
    (s) => { s.root.configuredAccount = "work.1password.com" },
    (s) => { s.root.opened = false },
  ]) {
    const s = panel()
    s.publishBatch({ id: "test", vaultId: "v1", code: "654321" })
    s.root.copyField("otp")
    mutate(s)
    s.root.writeCopyStdin()
    assert.equal(s.copyStdinWrites.length, 0)
    assert.equal(s.context.copyProc.stdinEnabled, false)
    assert.equal(s.context.copyProc.abortedReason, "stale")
    s.context.copyProc.running = false
    s.root.applyCopy("otp", '{"ok":false,"code":"empty"}')
    assert.equal(s.context.copyProc.running, false)
  }
})

test("applyIndex skips sweep when needsSweep is false and probeCurrent defers while sweep runs", () => {
  const { root, context } = panel()
  root.applyIndex(JSON.stringify({
    ok: true,
    scope: "scope-clean",
    accountRef: "USER1",
    needsSweep: false,
    items: [{ id: "item1", vaultId: "v1", title: "Fresh", host: "example.com" }],
    probes: { "v1:item1": { at: 200, hasOtp: true } }
  }))
  assert.equal(context.sweepProc.running, false)

  // While a bulk sweep is running, lazy single-item probeCurrent defers.
  const { root: sweeping, context: sCtx } = panel({
    current: { id: "unprobed", vaultId: "v1" },
    probes: {}
  })
  sCtx.sweepProc.running = true
  sweeping.probeCurrent()
  assert.equal(sCtx.probeProc.running, false)

  // Once sweep finishes, lazy probeCurrent runs with --expected-scope.
  sCtx.sweepProc.running = false
  sweeping.probeCurrent()
  assert.equal(sCtx.probeProc.running, true)
  assert.deepEqual(
    Array.from(sCtx.probeProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "--expected-scope", "scope-a", "probe", "unprobed"]
  )

  // Pinned status poll passes --pinned-session.
  assert.deepEqual(
    Array.from(sweeping.bridgeArgs(["status"], { pinnedSession: true })),
    ["/plugin/op-bridge", "--pinned-session", "status"]
  )
})

test("untrusted text sinks explicitly use PlainText and Ctrl+O checks auto-repeat", () => {
  for (const binding of [
    'text: row.modelData.title || "(untitled)"',
    "text: Model.subtitleFor(row.modelData, root.showVault)"
  ]) {
    const at = source.indexOf(binding)
    assert.notEqual(at, -1)
    assert.match(source.slice(at, at + binding.length + 50), /textFormat: Text\.PlainText/)
  }
  assert.match(source, /event\.key === Qt\.Key_O[\s\S]{0,120}event\.isAutoRepeat === true/)
  assert.match(source, /onCurrentItemKeyChanged:[\s\S]{0,80}clearPendingUrl\(\)/)
  assert.match(source, /onConfiguredAccountChanged:[\s\S]{0,80}handleConfiguredAccountChanged\(\)/)
  assert.match(source, /onStarted:\s*root\.writeCopyStdin\(\)/)
  assert.doesNotMatch(source, /update-apply|update-check|applyUpdate/)
  assert.doesNotMatch(source, /passwordRef|usernameRef/)
})

test("primary and secondary copy dispatch by category for notes, SSH keys, and logins", () => {
  assert.equal(Model.primaryCopyKind({ cat: "SECURE_NOTE" }), "note")
  assert.equal(Model.primaryCopyKind({ cat: "secure_note" }), "note")
  assert.equal(Model.primaryCopyKind({ cat: "SSH_KEY" }), "ssh-public-key")
  assert.equal(Model.primaryCopyKind({ cat: "LOGIN" }), "password")
  assert.equal(Model.primaryCopyKind(null), "password")

  assert.equal(Model.secondaryCopyKind({ cat: "SSH_KEY" }), "ssh-private-key")
  assert.equal(Model.secondaryCopyKind({ cat: "SECURE_NOTE" }), "username")
  assert.equal(Model.secondaryCopyKind({ cat: "LOGIN" }), "username")

  assert.equal(Model.copyMessage("note", 30), "Nota copiada · limpa em 30s")
  assert.equal(Model.copyMessage("ssh-public-key", 30), "Chave pública copiada · limpa em 30s")
  assert.equal(Model.copyMessage("ssh-private-key", 0), "Chave privada copiada")

  for (const [cat, expectedPrimary, expectedSecondary] of [
    ["SECURE_NOTE", "note", "username"],
    ["SSH_KEY", "ssh-public-key", "ssh-private-key"],
    ["LOGIN", "password", "username"]
  ]) {
    const p1 = panel({ current: { id: "item1", vaultId: "v1", cat } })
    p1.root.copyPrimary()
    assert.equal(p1.context.copyProc.running, true)
    assert.equal(p1.context.copyProc.kind, expectedPrimary)
    assert.deepEqual(
      Array.from(p1.context.copyProc.command),
      ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "item1", expectedPrimary, "", "30"]
    )

    const p2 = panel({ current: { id: "item1", vaultId: "v1", cat } })
    p2.root.copySecondary()
    assert.equal(p2.context.copyProc.running, true)
    assert.equal(p2.context.copyProc.kind, expectedSecondary)
    assert.deepEqual(
      Array.from(p2.context.copyProc.command),
      ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "item1", expectedSecondary, "", "30"]
    )
  }

  // Verify QML click and keyboard bindings for smart Enter, Ctrl+N, Ctrl+K, and Ctrl+Shift+K.
  assert.match(source, /onActivateRequested:\s*root\.copyPrimary\(\)/)
  assert.match(source, /Qt\.Key_Return \|\| event\.key === Qt\.Key_Enter[\s\S]{0,60}root\.copyPrimary\(\)/)
  assert.match(source, /ctrl && event\.key === Qt\.Key_N[\s\S]{0,60}root\.copyField\("note"\)/)
  assert.match(source, /ctrl && shift && event\.key === Qt\.Key_K[\s\S]{0,60}root\.copyField\("ssh-private-key"\)/)
  assert.match(source, /ctrl && event\.key === Qt\.Key_K[\s\S]{0,60}root\.copyField\("ssh-public-key"\)/)
  assert.match(source, /mouse\.button === Qt\.RightButton \|\| mouse\.button === Qt\.MiddleButton[\s\S]{0,60}root\.copySecondary\(\)[\s\S]{0,40}root\.copyPrimary\(\)/)
})

test("secret list uses Omarchy WheelScroll and PointerMoveGate to improve scroll speed without hover churn", () => {
  const state = panel({
    selectedIndex: 0,
    results: [
      { id: "a", vaultId: "v1" },
      { id: "b", vaultId: "v1" },
      { id: "c", vaultId: "v1" }
    ]
  })
  state.root.moveCursor(2)
  assert.equal(state.root.selectedIndex, 2)
  assert.equal(state.pointerGateResets, 1)
  assert.deepEqual(state.positionedAt, [{ index: 2, mode: "Contain" }])

  // Empty results are a no-op and do not touch pointerGate or listView.
  const empty = panel({ selectedIndex: 0, results: [] })
  empty.root.moveCursor(1)
  assert.equal(empty.pointerGateResets, 0)
  assert.equal(empty.positionedAt.length, 0)

  // Execute the actual onResultsChanged handler block from Panel.qml: model
  // updates (index load, probe flush, filter toggle, query change) reset
  // pointerGate, clamp selectedIndex, and restart probeTimer without redundant
  // resets in searchField.onTextChanged.
  const onResultsStart = source.indexOf("onResultsChanged:")
  assert.notEqual(onResultsStart, -1)
  let onResultsEnd = source.indexOf("{", onResultsStart)
  let depth = 1
  while (depth) {
    const ch = source[++onResultsEnd]
    if (ch === "{") depth++
    if (ch === "}") depth--
  }
  const onResultsBody = source.slice(source.indexOf("{", onResultsStart) + 1, onResultsEnd)
  const mutated = panel({
    selectedIndex: 4,
    results: [{ id: "only", vaultId: "v1" }]
  })
  vm.runInContext(`(function () { ${onResultsBody} })()`, mutated.context)
  assert.equal(mutated.pointerGateResets, 1)
  assert.equal(mutated.root.selectedIndex, 0)
  assert.equal(mutated.probeRestarts, 1)

  // searchField.onTextChanged relies on onResultsChanged rather than double-resetting.
  const onTextBlock = source.slice(source.indexOf("onTextChanged:"), source.indexOf("Keys.onPressed:"))
  assert.doesNotMatch(onTextBlock, /pointerGate\.reset/)

  // QML wiring: WheelScroll + PointerMoveGate + vertical flick + recycled delegates.
  assert.match(source, /PointerMoveGate\s*\{\s*id:\s*pointerGate\s+referenceItem:\s*listView\s*\}/)
  assert.match(source, /flickableDirection:\s*Flickable\.VerticalFlick/)
  assert.match(source, /reuseItems:\s*true/)
  assert.match(source, /WheelScroll\s*\{\s*flickable:\s*listView\s+stepHeight:\s*Style\.space\(44\)\s+gate:\s*pointerGate\s*\}/)

  // Both delegate MouseAreas gate hover selection through pointerGate.moved(...)
  // instead of mutating selectedIndex from onContainsMouseChanged during scroll.
  assert.match(source, /if\s*\(pointerGate\.moved\(loginZone,\s*mouse\)\)\s*root\.selectedIndex\s*=\s*row\.index/)
  assert.match(source, /if\s*\(pointerGate\.moved\(otpZone,\s*mouse\)\)\s*root\.selectedIndex\s*=\s*row\.index/)
  assert.doesNotMatch(source, /onContainsMouseChanged:\s*if\s*\(containsMouse\)\s*root\.selectedIndex/)
})

test("indexProc onExited ignores stale close/reopen replies (success and error) and schedules one non-forced reload", () => {
  for (const staleReply of [
    '{"ok":true,"scope":"scope-old","accountRef":"USER1","items":[{"id":"stale","vaultId":"v1","title":"Stale"}]}',
    '{"ok":false,"code":"locked","error":"stale lock error"}'
  ]) {
    const state = panel({ opened: true, vaultScope: "", records: [] })
    const { root, context } = state

    // Initial open starts a non-forced index request.
    root.loadIndex(false)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 3)
    assert.equal(root.indexing, true)
    assert.deepEqual(Array.from(context.indexProc.command), ["/plugin/op-bridge", "index", "900"])

    // Close and immediately reopen while the first request is still in flight.
    root.close()
    assert.equal(root.vaultGeneration, 4)
    assert.equal(root.records.length, 0)
    assert.equal(root.indexing, false)

    root.opened = true
    root.loadIndex(false)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 3)
    assert.equal(root.records.length, 0)

    // Old in-flight request exits: reply is ignored and exactly one deferred retry is queued.
    state.exitIndexProc(staleReply)
    assert.equal(root.records.length, 0)
    assert.equal(root.vaultScope, "")
    assert.equal(root.statusIsError, false)
    assert.equal(state.deferredCalls.length, 1)

    // Draining Qt.callLater starts one non-forced replacement at generation 4; still no rows yet.
    assert.equal(state.flushCallLater(), 1)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 4)
    assert.equal(root.indexing, true)
    assert.equal(root.records.length, 0)
    assert.deepEqual(Array.from(context.indexProc.command), ["/plugin/op-bridge", "index", "900"])
    assert.equal(Array.from(context.indexProc.command).includes("--refresh"), false)

    // Current verified reply populates rows and schedules no further retry.
    state.exitIndexProc('{"ok":true,"scope":"scope-cur","accountRef":"USER1","needsSweep":false,"items":[{"id":"fresh","vaultId":"v1","title":"Fresh"}]}')
    assert.equal(root.indexing, false)
    assert.equal(root.vaultScope, "scope-cur")
    assert.equal(root.records.length, 1)
    assert.equal(root.records[0].id, "fresh")
    assert.equal(state.deferredCalls.length, 0)
  }

  // If the panel stays closed when the old request exits, no retry is scheduled.
  const closed = panel({ opened: true, vaultScope: "", records: [] })
  closed.root.loadIndex(false)
  closed.root.close()
  closed.exitIndexProc('{"ok":true,"scope":"scope-old","accountRef":"USER1","items":[{"id":"stale","vaultId":"v1","title":"Stale"}]}')
  assert.equal(closed.root.records.length, 0)
  assert.equal(closed.deferredCalls.length, 0)
})

test("indexProc onExited ignores stale replies after in-flight account change and schedules one non-forced reload for new account", () => {
  for (const staleReply of [
    '{"ok":true,"scope":"scope-personal","accountRef":"USER1","items":[{"id":"personal","vaultId":"v1","title":"Personal"}]}',
    '{"ok":false,"code":"locked","error":"old account locked"}'
  ]) {
    const state = panel({ opened: true, configuredAccount: "", indexedConfiguredAccount: "", vaultScope: "", records: [] })
    const { root, context } = state

    root.loadIndex(false)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 3)
    assert.equal(context.indexProc.configuredAccount, "")

    // Account changes while indexProc is still running: clears state, bumps generation, defers reload.
    root.configuredAccount = "work.1password.com"
    root.handleConfiguredAccountChanged()
    assert.equal(root.vaultGeneration, 4)
    assert.equal(root.records.length, 0)
    assert.equal(root.statusIsError, false)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 3)

    // Old request exits: reply is ignored, panel keeps no rows, and exactly one deferred retry is queued.
    state.exitIndexProc(staleReply)
    assert.equal(root.records.length, 0)
    assert.equal(root.vaultScope, "")
    assert.equal(root.statusIsError, false)
    assert.equal(state.deferredCalls.length, 1)

    // Deferred retry launches one non-forced index for the new configuredAccount.
    assert.equal(state.flushCallLater(), 1)
    assert.equal(context.indexProc.running, true)
    assert.equal(context.indexProc.generation, 4)
    assert.equal(context.indexProc.configuredAccount, "work.1password.com")
    assert.equal(root.records.length, 0)
    assert.deepEqual(
      Array.from(context.indexProc.command),
      ["/plugin/op-bridge", "--account", "work.1password.com", "index", "900"]
    )
    assert.equal(Array.from(context.indexProc.command).includes("--refresh"), false)

    // Verified reply for the new account populates rows without queuing another reload.
    state.exitIndexProc('{"ok":true,"scope":"scope-work","accountRef":"USER2","needsSweep":false,"items":[{"id":"work1","vaultId":"v2","title":"Work"}]}')
    assert.equal(root.vaultScope, "scope-work")
    assert.equal(root.accountRef, "USER2")
    assert.equal(root.indexedConfiguredAccount, "work.1password.com")
    assert.equal(root.records.length, 1)
    assert.equal(root.records[0].id, "work1")
    assert.equal(state.deferredCalls.length, 0)
  }
})

function makeOtpFixture(count, vaultId = "v1") {
  const results = []
  const probes = {}
  for (let i = 0; i < count; i++) {
    const id = `item${i + 1}`
    results.push({ id, vaultId, title: `Login ${i + 1}` })
    probes[`${vaultId}:${id}`] = { at: 100, hasOtp: true }
  }
  return { results, probes }
}

test("T2: multi-code batch buffers in batch-local state and publishes once on successful exit", () => {
  const { results, probes } = makeOtpFixture(24)
  const state = panel({ results, probes })
  const { root, context } = state

  root.syncCodes()
  assert.equal(context.batchProc.running, true)
  assert.equal(context.batchProc.requestedCount, 24)
  assert.equal(state.codesAssignments, 0)
  assert.equal(state.codeWindowsAssignments, 0)

  // Feed all 24 verified code lines through the actual SplitParser onRead handler.
  for (let i = 0; i < 24; i++) {
    const code = String(100000 + i)
    state.readBatchLine(JSON.stringify({ id: `item${i + 1}`, vaultId: "v1", code }))
    // Nothing published while buffering.
    assert.equal(Object.keys(root.codes).length, 0)
    assert.equal(state.codesAssignments, 0)
    assert.equal(state.codeWindowsAssignments, 0)
  }
  assert.equal(context.batchProc.pendingCount, 24)

  // Terminal summary still waits for successful process exit.
  state.readBatchLine('{"ok":true,"count":24}')
  assert.equal(context.batchProc.summaryReceived, true)
  assert.equal(state.codesAssignments, 0)
  assert.equal(state.codeWindowsAssignments, 0)

  // Actual batchProc onExited(0, 0) publishes once (1 codeWindows + 1 codes assignment).
  state.exitBatchProc(0, 0)
  assert.equal(state.codesAssignments, 1)
  assert.equal(state.codeWindowsAssignments, 1)
  assert.equal(Object.keys(root.codes).length, 24)
  assert.equal(Object.keys(root.codeWindows).length, 24)
  assert.equal(root.codes["v1:item1"], "100000")
  assert.equal(root.codes["v1:item24"], "100023")
  assert.equal(root.codeWindows["v1:item1"], 0)
  assert.equal(root.codeWindows["v1:item24"], 0)
  // Batch-local pending buffer is cleared after publication.
  assert.equal(Object.keys(context.batchProc.pendingCodes).length, 0)
  assert.equal(context.batchProc.pendingCount, 0)

  // A second batch in the same window merges with existing same-window codes in one publication.
  const extra = { id: "item25", vaultId: "v1", title: "Login 25" }
  root.results = [...results, extra]
  root.probes = { ...probes, "v1:item25": { at: 100, hasOtp: true } }
  // Inject a synthetic stale-window entry to verify publication drops stale codeWindows entries.
  root.codes["v1:stale"] = "999999"
  root.codeWindows["v1:stale"] = -1
  state.resetPublicationCounts()

  root.syncCodes()
  assert.equal(context.batchProc.requestedCount, 1)
  state.readBatchLine('{"id":"item25","vaultId":"v1","code":"252525"}')
  state.readBatchLine('{"ok":true,"count":1}')
  state.exitBatchProc(0, 0)
  assert.equal(state.codesAssignments, 1)
  assert.equal(state.codeWindowsAssignments, 1)
  assert.equal(root.codes["v1:item1"], "100000")
  assert.equal(root.codes["v1:item25"], "252525")
  assert.equal(root.codes["v1:stale"], undefined)
  assert.equal(root.codeWindows["v1:stale"], undefined)
})

test("T2: valid subset publishes once even when summary count requested exceeds returned", () => {
  const { results, probes } = makeOtpFixture(4)
  const state = panel({ results, probes })
  const { root, context } = state

  root.syncCodes()
  assert.equal(context.batchProc.requestedCount, 4)
  // Bridge returns only 2 of 4 requested items, then reports count=4 (number requested).
  state.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  state.readBatchLine('{"id":"item3","vaultId":"v1","code":"333333"}')
  state.readBatchLine('{"ok":true,"count":4}')
  state.exitBatchProc(0, 0)

  assert.equal(state.codesAssignments, 1)
  assert.equal(state.codeWindowsAssignments, 1)
  assert.deepEqual({ ...root.codes }, { "v1:item1": "111111", "v1:item3": "333333" })
  assert.deepEqual({ ...root.codeWindows }, { "v1:item1": 0, "v1:item3": 0 })
  assert.equal(root.codes["v1:item2"], undefined)
  assert.equal(root.codes["v1:item4"], undefined)

  // Valid empty subset (0 returned, count=requested) performs 0 publications.
  const emptySubset = panel(makeOtpFixture(2))
  emptySubset.root.syncCodes()
  emptySubset.readBatchLine('{"ok":true,"count":2}')
  emptySubset.exitBatchProc(0, 0)
  assert.equal(emptySubset.codesAssignments, 0)
  assert.equal(emptySubset.codeWindowsAssignments, 0)
  assert.equal(Object.keys(emptySubset.root.codes).length, 0)
})

test("T2: failed exit, missing/malformed summary, malformed/unsolicited lines publish nothing", () => {
  const scenarios = [
    {
      name: "non-zero exit code after valid lines and summary",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"ok":true,"count":2}'],
      exitCode: 1, exitStatus: 0
    },
    {
      name: "crash exit status after valid lines and summary",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 1
    },
    {
      name: "missing terminal summary",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "summary missing count",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"ok":true}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "summary string count",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"ok":true,"count":"2"}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "summary wrong requested count",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"ok":true,"count":99}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "trailing code line after terminal summary",
      lines: [
        '{"id":"item1","vaultId":"v1","code":"111111"}',
        '{"ok":true,"count":2}',
        '{"id":"item2","vaultId":"v1","code":"222222"}'
      ],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "duplicate terminal summary",
      lines: [
        '{"id":"item1","vaultId":"v1","code":"111111"}',
        '{"ok":true,"count":2}',
        '{"ok":true,"count":2}'
      ],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "invalid JSON line",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{not-json', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "non-object JSON array",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '["unexpected"]', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "unknown JSON response object",
      lines: ['{"id":"item1","vaultId":"v1","code":"111111"}', '{"unexpected":true}', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "bare item id without vaultId",
      lines: ['{"id":"item1","code":"111111"}', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "unsolicited cross-vault item",
      lines: [
        '{"id":"item1","vaultId":"v1","code":"111111"}',
        '{"id":"item1","vaultId":"v2","code":"999999"}',
        '{"ok":true,"count":2}'
      ],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "unsolicited same-vault item",
      lines: [
        '{"id":"item1","vaultId":"v1","code":"111111"}',
        '{"id":"item999","vaultId":"v1","code":"999999"}',
        '{"ok":true,"count":2}'
      ],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "invalid whitespace code value",
      lines: ['{"id":"item1","vaultId":"v1","code":"123 456"}', '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    },
    {
      name: "oversized code value",
      lines: [`{"id":"item1","vaultId":"v1","code":"${"1".repeat(65)}"}`, '{"ok":true,"count":2}'],
      exitCode: 0, exitStatus: 0
    }
  ]

  for (const sc of scenarios) {
    const state = panel(makeOtpFixture(2))
    state.root.syncCodes()
    for (const line of sc.lines) state.readBatchLine(line)
    state.exitBatchProc(sc.exitCode, sc.exitStatus)
    assert.equal(state.codesAssignments, 0, `${sc.name}: expected 0 codes assignments`)
    assert.equal(state.codeWindowsAssignments, 0, `${sc.name}: expected 0 codeWindows assignments`)
    assert.equal(Object.keys(state.root.codes).length, 0, `${sc.name}: expected empty codes`)
    assert.equal(Object.keys(state.context.batchProc.pendingCodes).length, 0, `${sc.name}: expected pending cleared`)
  }
})

test("T2: error pathways after buffered or malformed lines preserve auth errors and never publish partial data", () => {
  // 1. Buffered valid line followed by auth error -> clears vault, sets error status, 0 publication.
  const locked = panel({
    ...makeOtpFixture(2),
    records: [{ id: "item1", vaultId: "v1", title: "Login 1" }]
  })
  locked.root.syncCodes()
  locked.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  assert.equal(locked.context.batchProc.pendingCount, 1)
  locked.resetPublicationCounts()
  locked.readBatchLine('{"ok":false,"code":"locked","error":"1Password is locked"}')
  locked.exitBatchProc(1, 0)
  assert.equal(locked.root.records.length, 0)
  assert.equal(locked.root.vaultScope, "")
  assert.equal(locked.root.statusIsError, true)
  assert.match(locked.root.statusMessage, /locked/i)
  assert.equal(Object.keys(locked.root.codes).length, 0)
  assert.equal(Object.keys(locked.context.batchProc.pendingCodes).length, 0)

  // 2. Buffered line + malformed/unknown line followed by auth error -> auth error is NOT lost.
  const malformedThenAuth = panel({
    ...makeOtpFixture(2),
    records: [{ id: "item1", vaultId: "v1", title: "Login 1" }]
  })
  malformedThenAuth.root.syncCodes()
  malformedThenAuth.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  malformedThenAuth.readBatchLine('{"unknown":true}')
  malformedThenAuth.readBatchLine('{"ok":false,"code":"stale-scope","error":"scope changed"}')
  malformedThenAuth.exitBatchProc(1, 0)
  assert.equal(malformedThenAuth.root.records.length, 0)
  assert.equal(malformedThenAuth.root.vaultScope, "")
  assert.equal(malformedThenAuth.root.statusIsError, true)
  assert.match(malformedThenAuth.root.statusMessage, /scope changed/)
  assert.equal(Object.keys(malformedThenAuth.root.codes).length, 0)

  // 3. Buffered line followed by non-auth op-failed error -> 0 publication, existing state preserved.
  const opFailed = panel({
    ...makeOtpFixture(2),
    records: [{ id: "item1", vaultId: "v1", title: "Login 1" }]
  })
  opFailed.root.syncCodes()
  opFailed.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  opFailed.readBatchLine('{"ok":false,"code":"op-failed","error":"could not generate one-time codes"}')
  opFailed.exitBatchProc(1, 0)
  assert.equal(opFailed.codesAssignments, 0)
  assert.equal(opFailed.codeWindowsAssignments, 0)
  assert.equal(Object.keys(opFailed.root.codes).length, 0)
  assert.equal(opFailed.root.records.length, 1)
  assert.equal(opFailed.root.statusIsError, false)

  // 4. Stale-generation auth error from an older batch must not wipe a newer open session.
  const staleErr = panel({
    ...makeOtpFixture(2),
    records: [{ id: "item1", vaultId: "v1", title: "Login 1" }]
  })
  staleErr.root.syncCodes()
  staleErr.context.batchProc.generation = staleErr.root.vaultGeneration - 1
  staleErr.readBatchLine('{"ok":false,"code":"locked","error":"stale lock error"}')
  staleErr.exitBatchProc(1, 0)
  assert.equal(staleErr.root.records.length, 1)
  assert.equal(staleErr.root.vaultScope, "scope-a")
  assert.equal(staleErr.root.statusIsError, false)
})

test("T2: close, lock, scope/account change, and rollover discard pending with 0 publication", () => {
  // 1. Close, lock (forgetVault), scope change, and account change mid-batch.
  const mutations = [
    { name: "close", run: (s) => s.root.close() },
    { name: "lock/forgetVault", run: (s) => s.root.forgetVault() },
    { name: "scope change", run: (s) => { s.root.vaultScope = "scope-b" } },
    { name: "configuredAccount change directly", run: (s) => { s.root.configuredAccount = "work.1password.com" } },
    {
      name: "handleConfiguredAccountChanged",
      run: (s) => { s.root.configuredAccount = "work.1password.com"; s.root.handleConfiguredAccountChanged() }
    }
  ]
  for (const m of mutations) {
    const state = panel(makeOtpFixture(2))
    state.root.syncCodes()
    state.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
    assert.equal(state.context.batchProc.pendingCount, 1)
    m.run(state)
    state.resetPublicationCounts()
    state.readBatchLine('{"id":"item2","vaultId":"v1","code":"222222"}')
    state.readBatchLine('{"ok":true,"count":2}')
    state.exitBatchProc(0, 0)
    assert.equal(state.codesAssignments, 0, `${m.name}: expected 0 codes publications`)
    assert.equal(state.codeWindowsAssignments, 0, `${m.name}: expected 0 codeWindows publications`)
    assert.equal(Object.keys(state.root.codes).length, 0, `${m.name}: expected no codes`)
    assert.equal(Object.keys(state.context.batchProc.pendingCodes).length, 0, `${m.name}: pending cleared`)
  }

  // 2. Rollover detected by tickOtp mid-batch clears pending, publishes nothing on exit, and queues retry.
  const tickRoll = panel(makeOtpFixture(2))
  tickRoll.root.syncCodes()
  tickRoll.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  assert.equal(tickRoll.context.batchProc.pendingCount, 1)
  tickRoll.advance(25000) // 35000ms -> window 1
  tickRoll.root.tickOtp()
  assert.equal(tickRoll.root.otpWindow, 1)
  assert.equal(tickRoll.context.batchProc.pendingCount, 0)
  assert.equal(tickRoll.root.codesDirty, true)
  tickRoll.resetPublicationCounts()
  tickRoll.readBatchLine('{"id":"item2","vaultId":"v1","code":"222222"}')
  tickRoll.readBatchLine('{"ok":true,"count":2}')
  tickRoll.exitBatchProc(0, 0)
  assert.equal(tickRoll.codesAssignments, 0)
  assert.equal(tickRoll.codeWindowsAssignments, 0)
  assert.equal(Object.keys(tickRoll.root.codes).length, 0)
  assert.equal(tickRoll.deferredCalls.length, 1)
  // Follow-up syncCodes launches a fresh batch for window 1.
  tickRoll.flushCallLater()
  assert.equal(tickRoll.context.batchProc.running, true)
  assert.equal(tickRoll.context.batchProc.windowAtStart, 1)

  // 3. Wall-clock rollover before tickOtp runs still rejects publication at exit.
  const clockRoll = panel(makeOtpFixture(2))
  clockRoll.root.syncCodes()
  clockRoll.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
  clockRoll.readBatchLine('{"ok":true,"count":2}')
  clockRoll.advance(25000) // 35000ms -> actual window 1 while root.otpWindow is still 0
  clockRoll.resetPublicationCounts()
  clockRoll.exitBatchProc(0, 0)
  assert.equal(clockRoll.codesAssignments, 0)
  assert.equal(clockRoll.codeWindowsAssignments, 0)
  assert.equal(Object.keys(clockRoll.root.codes).length, 0)
})

test("T2: pending buffered codes are never eligible for fast copy and fall back to fresh op copy", () => {
  const state = panel({
    current: { id: "test", vaultId: "v1" },
    results: [{ id: "test", vaultId: "v1" }],
    probes: { "v1:test": { at: 10, hasOtp: true } }
  })
  const { root, context } = state

  root.syncCodes()
  state.readBatchLine('{"id":"test","vaultId":"v1","code":"654321"}')
  assert.equal(context.batchProc.pendingCodes["v1:test"], "654321")
  assert.equal(root.codes["v1:test"], undefined)

  // Pending code must NOT be eligible for fast copy.
  assert.equal(root.fastOtpCandidate({ id: "test", vaultId: "v1" }), null)
  root.copyField("otp")
  assert.equal(context.copyProc.running, true)
  assert.equal(context.copyProc.fastOtp, false)
  assert.equal(context.copyProc.stdinEnabled, false)
  assert.deepEqual(
    Array.from(context.copyProc.command),
    ["/plugin/op-bridge", "--account", "USER1", "--vault", "v1", "copy", "test", "otp", "", "30"]
  )

  // Once the batch completes and publishes, fast copy becomes eligible for the current window.
  context.copyProc.running = false
  state.readBatchLine('{"ok":true,"count":1}')
  state.exitBatchProc(0, 0)
  assert.equal(root.codes["v1:test"], "654321")
  assert.notEqual(root.fastOtpCandidate({ id: "test", vaultId: "v1" }), null)
  root.copyField("otp")
  assert.equal(context.copyProc.fastOtp, true)
  assert.equal(context.copyProc.stdinEnabled, true)
  assert.deepEqual(Array.from(context.copyProc.command), ["/plugin/op-bridge", "copy-otp-stdin", "30"])
})

test("T2: same request workload preserves CLI batch count and 24-item cap", () => {
  const { results, probes } = makeOtpFixture(30)
  const state = panel({ results, probes })
  const { root, context } = state

  // Batch 1 requests exactly codeFetchLimit (24) items.
  root.syncCodes()
  assert.equal(context.batchProc.running, true)
  const cmd1 = Array.from(context.batchProc.command)
  const batchIdx1 = cmd1.indexOf("otp-batch")
  const items1 = cmd1.slice(batchIdx1 + 1)
  assert.equal(items1.length, 24)
  assert.equal(items1[0], "v1:item1")
  assert.equal(items1[23], "v1:item24")

  // Repeated syncCodes ticks while running do not spawn extra CLI calls; mark dirty once.
  root.syncCodes()
  root.syncCodes()
  assert.equal(root.codesDirty, true)
  assert.equal(state.deferredCalls.length, 0)

  for (let i = 0; i < 24; i++) {
    state.readBatchLine(JSON.stringify({ id: `item${i + 1}`, vaultId: "v1", code: String(100000 + i) }))
  }
  state.readBatchLine('{"ok":true,"count":24}')
  state.exitBatchProc(0, 0)
  assert.equal(state.codesAssignments, 1)
  assert.equal(state.codeWindowsAssignments, 1)
  assert.equal(state.deferredCalls.length, 1)

  // Follow-up batch requests the remaining 6 items (total 2 CLI requests for 30 items).
  state.flushCallLater()
  assert.equal(context.batchProc.running, true)
  const cmd2 = Array.from(context.batchProc.command)
  const items2 = cmd2.slice(cmd2.indexOf("otp-batch") + 1)
  assert.equal(items2.length, 6)
  assert.equal(items2[0], "v1:item25")
  assert.equal(items2[5], "v1:item30")

  for (let i = 24; i < 30; i++) {
    state.readBatchLine(JSON.stringify({ id: `item${i + 1}`, vaultId: "v1", code: String(100000 + i) }))
  }
  state.readBatchLine('{"ok":true,"count":6}')
  state.exitBatchProc(0, 0)
  assert.equal(state.codesAssignments, 2)
  assert.equal(state.codeWindowsAssignments, 2)
  assert.equal(Object.keys(root.codes).length, 30)
  // Subsequent syncCodes in the same window spawns 0 additional CLI requests.
  root.syncCodes()
  assert.equal(context.batchProc.running, false)
})

test("T2: missing exitStatus on actual batchProc onExited discards pending with 0 publication", () => {
  for (const args of [[0], [0, undefined], [0, null], []]) {
    const state = panel(makeOtpFixture(2))
    state.root.syncCodes()
    state.readBatchLine('{"id":"item1","vaultId":"v1","code":"111111"}')
    state.readBatchLine('{"ok":true,"count":2}')
    assert.equal(state.context.batchProc.pendingCount, 1)
    assert.equal(state.context.batchProc.summaryReceived, true)

    // Invoke extracted actual batchProc.onExited directly without harness default filling.
    state.exitBatchProc(...args)
    assert.equal(state.codesAssignments, 0, `args=${JSON.stringify(args)}: expected 0 codes assignments`)
    assert.equal(state.codeWindowsAssignments, 0, `args=${JSON.stringify(args)}: expected 0 codeWindows assignments`)
    assert.equal(Object.keys(state.root.codes).length, 0)
    assert.equal(Object.keys(state.context.batchProc.pendingCodes).length, 0)
    assert.equal(state.context.batchProc.pendingCount, 0)
  }
})

test("T2: actual indexProc onExited scope transition A->B clears pending/displayed/asked and blocks old batch after B->A", () => {
  const { results, probes } = makeOtpFixture(2)
  const state = panel({
    vaultScope: "scope-a",
    results,
    probes
  })
  const { root, context } = state

  // Publish an existing displayed code under scope A (v1:item1).
  state.publishBatch({ id: "item1", vaultId: "v1", code: "111111" })
  assert.equal(root.codes["v1:item1"], "111111")
  assert.equal(root.codeWindows["v1:item1"], 0)
  assert.equal(root.codesAsked["v1:item1"], 0)

  // Start a new batch for v1:item2 under scope A and buffer both its code and summary before exit.
  root.syncCodes()
  assert.equal(context.batchProc.running, true)
  assert.equal(context.batchProc.scope, "scope-a")
  assert.equal(root.codesAsked["v1:item2"], 0)
  state.readBatchLine('{"id":"item2","vaultId":"v1","code":"222222"}')
  state.readBatchLine('{"ok":true,"count":1}')
  assert.equal(context.batchProc.pendingCount, 1)
  assert.equal(context.batchProc.summaryReceived, true)

  // 1. Successful indexProc onExited adopts scope B (A -> B): immediately clears displayed, asked, and pending.
  root.loadIndex(true)
  state.exitIndexProc(JSON.stringify({
    ok: true,
    scope: "scope-b",
    accountRef: "USER2",
    needsSweep: false,
    items: [{ id: "other", vaultId: "v2", title: "Other" }],
    probes: { "v2:other": { at: 200, hasOtp: true } }
  }))
  assert.equal(root.vaultScope, "scope-b")
  assert.equal(Object.keys(root.codes).length, 0)
  assert.equal(Object.keys(root.codeWindows).length, 0)
  assert.equal(Object.keys(root.codesAsked).length, 0)
  assert.equal(Object.keys(context.batchProc.pendingCodes).length, 0)
  assert.equal(context.batchProc.pendingCount, 0)
  assert.equal(context.batchProc.summaryReceived, false)
  assert.equal(context.batchProc.batchInvalid, true)

  // 2. Subsequent indexProc onExited returns to scope A (B -> A) while original scope-A batchProc is still in flight.
  root.loadIndex(true)
  state.exitIndexProc(JSON.stringify({
    ok: true,
    scope: "scope-a",
    accountRef: "USER1",
    needsSweep: false,
    items: results,
    probes
  }))
  assert.equal(root.vaultScope, "scope-a")

  // Original in-flight scope-A batch finishes now: late lines and exit(0, 0) must publish nothing.
  state.resetPublicationCounts()
  state.readBatchLine('{"id":"item2","vaultId":"v1","code":"222222"}')
  state.readBatchLine('{"ok":true,"count":1}')
  state.exitBatchProc(0, 0)
  assert.equal(state.codesAssignments, 0)
  assert.equal(state.codeWindowsAssignments, 0)
  assert.equal(Object.keys(root.codes).length, 0)
  assert.equal(Object.keys(root.codeWindows).length, 0)
  assert.equal(Object.keys(context.batchProc.pendingCodes).length, 0)
})
