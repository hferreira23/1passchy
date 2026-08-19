import QtQuick
import QtQuick.Shapes
import Quickshell
import Quickshell.Io
import qs.Commons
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
// rows (`codes`): worthless within 30 seconds, dropped on window roll and
// panel close, never cached. Passwords and TOTP seeds never get this.
//
// What this file otherwise holds: item titles, usernames and URLs (the
// index), and per-item field availability (the probes). Metadata, not
// secrets.
//
// Visually this follows the first-party panels (network, tailscale, power):
// PanelHero on top, PanelSeparator + PanelSectionHeader between blocks, and
// colors lifted off `bar` rather than the popups tokens — a theme is free to
// paint popups.text an accent color, which reads fine in a menu and turns a
// dense list into a wall of one hue.
Panel {
  id: root

  moduleName: "io.github.rafaelsantana6.1passchy"
  ipcTarget: "io.github.rafaelsantana6.1passchy"

  readonly property string bridgePath: Qt.resolvedUrl("op-bridge").toString().replace(/^file:\/\//, "")

  // --- settings ------------------------------------------------------------

  readonly property int wipeSeconds: Math.max(0, Number(root.setting("wipeSeconds", 30)))
  readonly property int indexTtl: Math.max(60, Number(root.setting("indexTtlMinutes", 15)) * 60)
  readonly property bool showVault: root.setting("showVault", false) === true
  readonly property int maxResults: Math.max(20, Number(root.setting("maxResults", 200)))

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
  property var probes: ({})          // itemId -> field availability
  property var pendingProbes: []     // sweep results waiting for a batched merge
  property int sweepDone: -1         // -1 = no sweep running
  property int sweepTotal: 0
  property var updateInfo: null      // pending plugin update, when one exists
  property bool updating: false

  readonly property var results: Model.search(
    root.onlyOtp ? Model.filterOtp(root.records, root.probes) : root.records,
    root.query, root.maxResults)
  readonly property var current: (root.selectedIndex >= 0 && root.selectedIndex < root.results.length)
    ? root.results[root.selectedIndex] : null

  // --- theme ---------------------------------------------------------------
  //
  // Same source the first-party panels read: the bar's own foreground, not
  // Color.popups.text. On a theme like InkyPinky those differ by a lot
  // (#FAFAFA vs #D18BA2) and only the first one is meant for body text.

  readonly property color foreground: bar ? bar.foreground : Color.foreground
  readonly property color urgent: bar ? bar.urgent : Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property color selectedFill: bar ? Style.selectedFillFor(bar.foreground, Color.accent) : "transparent"

  // --- TOTP clock ----------------------------------------------------------
  //
  // A TOTP code rolls on a wall-clock boundary, identical for every item, so
  // one shared countdown drives every ring in the list. RFC 6238 leaves the
  // period open but 30s is what every issuer in practice uses, and the only
  // place the real period is recorded is inside the otpauth URI — which lives
  // in the field value we deliberately never read. So: 30, documented.
  readonly property int otpPeriod: 30
  property real otpRemaining: 30
  property int otpWindow: 0

  // Live codes for the rows on screen — the only secrets this file ever
  // holds. Every visible 2FA row renders its code, refreshed once per 30s
  // window in ONE bulk `op` call, dropped when the window rolls and when the
  // panel closes, and never written to any cache.
  property var codes: ({})        // itemId -> current code
  property var codesAsked: ({})   // itemId -> window it was requested in
  property bool codesDirty: false // results changed while a batch was running

  // Codes are fetched for the first N results, which covers the screen and
  // then some. Rows past that show the ring without a code until the list is
  // narrowed; clicking them still copies (the copy path never needs the
  // rendered code).
  readonly property int codeFetchLimit: 24

  function tickOtp() {
    var now = new Date().getTime() / 1000
    root.otpRemaining = root.otpPeriod - (now % root.otpPeriod)

    var window = Math.floor(now / root.otpPeriod)
    if (window !== root.otpWindow) {
      root.otpWindow = window
      root.codes = ({})        // everything on screen just expired
      root.codesAsked = ({})
    }
    root.syncCodes()
  }

  function dropCodes() {
    root.codes = ({})
    root.codesAsked = ({})
    root.codesDirty = false
  }

  // Called from the 200ms tick; the early-outs make the common case (nothing
  // missing) a cheap loop over the visible results. codesAsked keeps a failed
  // item from turning the tick into a retry storm against `op`.
  function syncCodes() {
    if (!root.opened) return
    if (batchProc.running) { root.codesDirty = true; return }

    var wanted = []
    for (var i = 0; i < root.results.length && wanted.length < root.codeFetchLimit; i++) {
      var item = root.results[i]
      var probe = root.probes[item.id]
      if (!probe || probe.hasOtp !== true) continue
      if (root.codes[item.id] !== undefined) continue
      if (root.codesAsked[item.id] === root.otpWindow) continue
      wanted.push(item.id)
    }
    if (wanted.length === 0) return

    var asked = {}
    for (var key in root.codesAsked) asked[key] = root.codesAsked[key]
    for (var w = 0; w < wanted.length; w++) asked[wanted[w]] = root.otpWindow
    root.codesAsked = asked

    batchProc.windowAtStart = root.otpWindow
    batchProc.command = [root.bridgePath, "otp-batch"].concat(wanted)
    batchProc.running = true
  }

  function applyCode(payload) {
    // A batch started before a window roll may deliver codes computed for the
    // old window; those are dropped and re-requested rather than shown stale.
    if (batchProc.windowAtStart !== root.otpWindow || !root.opened) return
    var next = {}
    for (var key in root.codes) next[key] = root.codes[key]
    next[payload.id] = String(payload.code)
    root.codes = next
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
      root.dropCodes()
      return
    }
    root.query = ""
    root.selectedIndex = 0
    root.statusMessage = ""
    root.statusIsError = false
    if (searchField) searchField.text = ""
    root.loadIndex(false)
    Qt.callLater(function () { if (root.opened) searchField.forceActiveFocus() })
  }

  onResultsChanged: {
    root.selectedIndex = Model.clampIndex(root.selectedIndex, root.results.length)
    probeTimer.restart()
  }

  onSelectedIndexChanged: probeTimer.restart()

  // --- index ---------------------------------------------------------------

  function loadIndex(force) {
    if (indexProc.running) return
    root.indexing = true
    indexProc.command = force
      ? [root.bridgePath, "index", String(root.indexTtl), "--refresh"]
      : [root.bridgePath, "index", String(root.indexTtl)]
    indexProc.running = true
  }

  function applyIndex(text) {
    var payload = Model.parseJson(text, null)
    root.indexing = false

    if (!payload || payload.ok !== true) {
      var reason = payload && payload.error ? payload.error : "could not reach 1Password"
      root.setStatus(reason, true)
      return
    }

    root.records = Model.prepare(payload.items)
    root.selectedIndex = 0

    // Field availability the helper already knows about, so rows probed in an
    // earlier session show their TOTP zone the moment the panel opens.
    if (payload.probes && typeof payload.probes === "object") {
      var seeded = {}
      for (var id in payload.probes) seeded[id] = payload.probes[id]
      for (var known in root.probes) if (seeded[known] === undefined) seeded[known] = root.probes[known]
      root.probes = seeded
    }
    if (payload.stale === true) root.setStatus("Stale index — " + (payload.message || "op failed"), true)

    // Fill in whatever the probe cache does not cover yet. The bridge computes
    // the actual to-do list (never probed, or edited since) and exits straight
    // away when there is nothing to do, so starting it on every index load is
    // cheap. This is what lets the "only 2FA" filter answer for all 1000+
    // items instead of only the rows the user has visited.
    if (!sweepProc.running) {
      sweepProc.command = [root.bridgePath, "sweep"]
      sweepProc.running = true
    }
    root.checkUpdate(false)
  }

  // --- plugin update ---------------------------------------------------------
  //
  // The bridge compares the installed clone against its git origin (cached,
  // a few checks a day at most). When something is pending, the bar icon
  // grows a dot and the panel footer offers Ctrl+Shift+U. Applying delegates
  // to `omarchy plugin update --yes`, which validates the result and rolls
  // back on failure; it runs detached because the file changes it makes cause
  // the shell to reload this very plugin.

  function checkUpdate(force) {
    if (updateProc.running) return
    updateProc.command = force
      ? [root.bridgePath, "update-check", "21600", "--refresh"]
      : [root.bridgePath, "update-check", "21600"]
    updateProc.running = true
  }

  function applyUpdateCheck(text) {
    var payload = Model.parseJson(text, null)
    root.updateInfo = (payload && payload.ok === true && payload.update === true) ? payload : null
  }

  function applyUpdate() {
    if (!root.updateInfo || root.updating) return
    root.updating = true
    root.setStatus("Updating…", false)
    applyProc.command = [root.bridgePath, "update-apply"]
    applyProc.running = true
  }

  // --- probe ---------------------------------------------------------------
  //
  // `op item list` says nothing about which fields an item has, and asking in
  // bulk aborts on the first item without the field. So it is one lazy call
  // per selected row, debounced so arrowing through the list does not queue a
  // process per keystroke, and cached for the session.

  function probeCurrent() {
    var item = root.current
    if (!item || probeProc.running) return
    if (root.probes[item.id] !== undefined) return
    probeProc.itemId = item.id
    probeProc.command = [root.bridgePath, "probe", item.id]
    probeProc.running = true
  }

  function applyProbe(itemId, text) {
    var payload = Model.parseJson(text, null)
    root.mergeProbe(itemId, (payload && payload.ok === true) ? payload : { ok: false })
  }

  function mergeProbe(itemId, entry) {
    var next = {}
    for (var key in root.probes) next[key] = root.probes[key]
    next[itemId] = entry
    root.probes = next
  }

  // Sweep results arrive as a stream — up to ~100 lines in a burst when a
  // batch of chunks lands. Merging per line would rebuild the probe map (and
  // recompute the filtered list) a thousand times over a full sweep, so lines
  // pile into pendingProbes and a timer folds them in a few times a second.
  function flushProbes() {
    if (root.pendingProbes.length === 0) return
    var next = {}
    for (var key in root.probes) next[key] = root.probes[key]
    for (var i = 0; i < root.pendingProbes.length; i++) {
      var entry = root.pendingProbes[i]
      if (entry && entry.id) next[entry.id] = entry
    }
    root.pendingProbes = []
    root.probes = next
  }

  // --- copy ----------------------------------------------------------------

  function copyField(kind) {
    var item = root.current
    if (!item) return
    if (copyProc.running) return

    var probe = root.probes[item.id]
    var field = ""
    if (kind === "password") field = (probe && probe.passwordRef) ? probe.passwordRef : "password"
    else if (kind === "username") field = (probe && probe.usernameRef) ? probe.usernameRef : "username"

    root.busy = true
    root.setStatus("", false)
    copyProc.kind = kind
    copyProc.command = [root.bridgePath, "copy", item.id, kind, field, String(root.wipeSeconds)]
    copyProc.running = true
  }

  function applyCopy(kind, text) {
    var payload = Model.parseJson(text, null)
    root.busy = false
    if (payload && payload.ok === true) root.setStatus(Model.copyMessage(kind, root.wipeSeconds), false)
    else root.setStatus(payload && payload.error ? payload.error : "copy failed", true)
  }

  function openUrl() {
    var item = root.current
    if (!item || !item.url) {
      root.setStatus("No URL on this item", true)
      return
    }
    Quickshell.execDetached(["xdg-open", item.url])
    root.close()
  }

  // --- helpers -------------------------------------------------------------

  function setStatus(message, isError) {
    root.statusMessage = String(message || "")
    root.statusIsError = isError === true
    if (root.statusMessage !== "" && !isError) statusTimer.restart()
  }

  function moveCursor(delta) {
    if (root.results.length === 0) return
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
    onTriggered: if (!root.statusIsError) root.statusMessage = ""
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
    running: false
    command: []
    stdout: StdioCollector { id: indexOut; waitForEnd: true }
    onExited: root.applyIndex(indexOut.text)
  }

  Process {
    id: probeProc
    property string itemId: ""
    running: false
    command: []
    stdout: StdioCollector { id: probeOut; waitForEnd: true }
    onExited: {
      root.applyProbe(probeProc.itemId, probeOut.text)
      // Selection may have moved while the process was in flight.
      Qt.callLater(root.probeCurrent)
    }
  }

  // Codes stream in one JSON line per item as `op` produces them, so the
  // first codes hit the screen before the batch finishes.
  Process {
    id: batchProc
    property int windowAtStart: 0
    running: false
    command: []
    stdout: SplitParser {
      onRead: function (line) {
        var payload = Model.parseJson(line, null)
        if (payload && payload.id !== undefined && payload.code !== undefined)
          root.applyCode(payload)
      }
    }
    onExited: {
      if (root.codesDirty) {
        root.codesDirty = false
        Qt.callLater(root.syncCodes)
      }
    }
  }

  // Background field sweep. Runs detached from the popup lifecycle (closing
  // the panel does not stop it) and streams three line shapes: {"probe":...}
  // per item, {"progress":n,"total":m} per persisted batch, and a final
  // {"ok":true,...} carrying the full probe map for one clean sync.
  Process {
    id: sweepProc
    running: false
    command: []
    stdout: SplitParser {
      onRead: function (line) {
        var payload = Model.parseJson(line, null)
        if (!payload) return
        if (payload.probe && payload.probe.id) {
          root.pendingProbes.push(payload.probe)
        } else if (payload.progress !== undefined) {
          root.sweepDone = Number(payload.progress) || 0
          root.sweepTotal = Number(payload.total) || 0
        }
      }
    }
    onExited: {
      root.flushProbes()
      root.sweepDone = -1
      root.sweepTotal = 0
      Qt.callLater(root.syncCodes)
    }
  }

  Process {
    id: copyProc
    property string kind: ""
    running: false
    command: []
    stdout: StdioCollector { id: copyOut; waitForEnd: true }
    onExited: root.applyCopy(copyProc.kind, copyOut.text)
  }

  Process {
    id: updateProc
    running: false
    command: []
    stdout: StdioCollector { id: updateOut; waitForEnd: true }
    onExited: root.applyUpdateCheck(updateOut.text)
  }

  Process {
    id: applyProc
    running: false
    command: []
    stdout: StdioCollector { id: applyOut; waitForEnd: true }
    onExited: {
      // The detached updater takes over from here; merged files reload the
      // plugin, so this instance's job ends at having asked.
      root.updating = false
      root.updateInfo = null
    }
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
      return root.updateInfo ? label + " · update available" : label
    }
    onPressed: function (b) {
      if (b === Qt.RightButton) root.loadIndex(true)
      else root.toggle()
    }
  }

  // Update-pending dot, riding the bar icon's corner.
  Rectangle {
    visible: root.updateInfo !== null
    width: Style.space(6)
    height: width
    radius: width / 2
    anchors.top: button.top
    anchors.right: button.right
    anchors.topMargin: Style.space(3)
    anchors.rightMargin: Style.space(2)
    color: Color.accent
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
      onActivateRequested: root.copyField("password")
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
              root.copyField("password"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_U) {
              root.copyField("username"); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_T) {
              root.copyField("otp"); event.accepted = true; return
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
              root.openUrl(); event.accepted = true; return
            }
            if (ctrl && (event.modifiers & Qt.ShiftModifier) && event.key === Qt.Key_R) {
              // Ctrl+Shift+U would be the obvious pick, but input methods
              // claim it for Unicode entry; Shift+R reads as "refresh, hard".
              root.applyUpdate(); event.accepted = true; return
            }
            if (ctrl && event.key === Qt.Key_R) {
              root.loadIndex(true); root.checkUpdate(true); event.accepted = true; return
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
          interactive: contentHeight > height
          spacing: Style.space(2)
          // Rings carry a layered Shape each; recycling delegates on scroll
          // beats re-creating those FBOs row by row.
          reuseItems: true

          delegate: Item {
            id: row
            required property int index
            required property var modelData

            readonly property bool selected: index === root.selectedIndex
            readonly property var probe: root.probes[modelData.id] || null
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
              // Right button copies the username — reachable on a laptop
              // touchpad, unlike middle-click (which still works as an alias
              // for anyone used to it).
              acceptedButtons: Qt.LeftButton | Qt.MiddleButton | Qt.RightButton
              onContainsMouseChanged: if (containsMouse) root.selectedIndex = row.index
              onClicked: function (mouse) {
                root.selectedIndex = row.index
                if (mouse.button === Qt.RightButton || mouse.button === Qt.MiddleButton)
                  root.copyField("username")
                else root.copyField("password")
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
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  elide: Text.ElideRight
                }

                Text {
                  width: parent.width
                  text: Model.subtitleFor(row.modelData, root.showVault)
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
              onContainsMouseChanged: if (containsMouse) root.selectedIndex = row.index
              onClicked: {
                root.selectedIndex = row.index
                root.copyField("otp")
              }

              readonly property real fraction: Math.max(0, Math.min(1, root.otpRemaining / root.otpPeriod))
              readonly property bool expiring: root.otpRemaining <= 5
              readonly property color tint: expiring ? root.urgent : (row.selected || containsMouse ? root.foreground : root.dim)
              // Every visible 2FA row renders its code — they all come from
              // one bulk `op` call per 30s window, not one call per row.
              readonly property string code: Model.groupCode(root.codes[row.modelData.id] || "")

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
          color: root.updateInfo ? root.foreground : root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
          // The update line borrows the hints slot: it is footer-grade info,
          // and the shortcut list is one keystroke away (clear the update).
          text: {
            if (root.updating) return "Updating plugin…"
            if (root.updateInfo) {
              var n = Number(root.updateInfo.commits) || 0
              return "↑ Plugin update available (" + n + (n === 1 ? " commit" : " commits") + ")   click or Ctrl+Shift+R"
            }
            return "↵ password   ^U user   ^T code   ^2 2FA   ^O open   ^R refresh"
          }

          MouseArea {
            anchors.fill: parent
            enabled: root.updateInfo !== null && !root.updating
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: root.applyUpdate()
          }
        }
      }
    }
  }
}
