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
  const launched = []
  const copyStdinWrites = []
  const deferredCalls = []
  let pointerGateResets = 0
  const positionedAt = []
  const statusTimer = { restart() { statusRestarts++ } }
  const probeTimer = { restart() { probeRestarts++ }, stop() {} }
  const urlConfirmTimer = {
    restart() { urlTimerRunning = true },
    stop() { urlTimerRunning = false }
  }
  const pointerGate = { reset() { pointerGateResets++ } }
  const listView = {
    positionViewAtIndex(index, mode) { positionedAt.push({ index, mode }) }
  }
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
    Qt: { callLater(fn) { deferredCalls.push(fn) } },
    batchProc: { windowAtStart: root.otpWindow, generation: 3, scope: root.vaultScope, running: false },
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
    "dropCodes", "forgetVault", "isCurrentReply", "isAuthFailureCode",
    "setStatus", "moveCursor", "syncCodes", "applyBatchLine", "applyCode", "loadIndex",
    "probeCurrent", "mergeProbe", "applyProbe", "applySweepLine", "flushProbes",
    "applyIndex", "fastOtpCandidate", "startFreshCopy", "copyField",
    "copyPrimary", "copySecondary",
    "writeCopyStdin", "applyCopy", "openUrl", "applyUrl", "applyAuth"
  ]) {
    const start = source.indexOf(`function ${name}(`)
    assert.notEqual(start, -1, `missing function ${name}`)
    let end = source.indexOf("{", start)
    let depth = 1
    while (depth) {
      const char = source[++end]
      if (char === "{") depth++
      if (char === "}") depth--
    }
    vm.runInContext(source.slice(start, end + 1), context)
    root[name] = context[name]
  }
  const indexExitedStart = source.indexOf("onExited:", source.indexOf("id: indexProc"))
  assert.notEqual(indexExitedStart, -1, "missing indexProc onExited handler")
  let indexExitedEnd = source.indexOf("{", indexExitedStart)
  let indexExitedDepth = 1
  while (indexExitedDepth) {
    const ch = source[++indexExitedEnd]
    if (ch === "{") indexExitedDepth++
    if (ch === "}") indexExitedDepth--
  }
  const indexExitedBody = source.slice(source.indexOf("{", indexExitedStart) + 1, indexExitedEnd)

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
    flushCallLater() {
      const queued = deferredCalls.splice(0, deferredCalls.length)
      for (const fn of queued) fn()
      return queued.length
    },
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
  const { root } = panel({ otpWindow: 10 })
  root.forgetVault()
  root.applyCode({ id: "test", vaultId: "v1", code: "123456" })
  root.applyProbe("v1:test", '{"ok":true,"scope":"scope-a","id":"test","vaultId":"v1","at":1,"hasOtp":true}')
  root.applyIndex('{"ok":true,"scope":"scope-a","accountRef":"USER1","items":[{"id":"test","vaultId":"v1","title":"sensitive"}]}')
  assert.equal(Object.keys(root.codes).length, 0)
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

test("syncCodes, applyCode and filterOtp isolate items by vaultId:itemId", () => {
  const recA = { id: "dup", vaultId: "v1", title: "Personal" }
  const recB = { id: "dup", vaultId: "v2", title: "Work" }
  const { root, context } = panel({
    results: [recA, recB],
    probes: { "v1:dup": { at: 10, hasOtp: true }, "v2:dup": { at: 10, hasOtp: false } }
  })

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

  // applyBatchLine stores code under v1:dup only.
  root.applyBatchLine('{"id":"dup","vaultId":"v1","code":"123456"}')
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
  root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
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
  near.root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
  near.advance(18500)
  near.root.copyField("otp")
  assert.equal(near.context.copyProc.fastOtp, false)
  assert.equal(near.context.copyProc.command.includes("copy"), true)

  // 3. Cross-window (wall clock rolled to window 1 even before tickOtp ran) -> fresh op.
  const rolled = panel()
  rolled.root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
  rolled.advance(25000)
  rolled.root.copyField("otp")
  assert.equal(rolled.context.copyProc.fastOtp, false)
  assert.equal(rolled.context.copyProc.command.includes("copy"), true)
})

test("onStarted re-validation cancels safely on close/account/selection change and falls back on window roll", () => {
  // 1. Window rolls between request and onStarted -> closes stdin without writing, falls back to fresh op on exit.
  const rolled = panel()
  rolled.root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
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
  moved.root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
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
    s.root.applyCode({ id: "test", vaultId: "v1", code: "654321" })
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
