import QtQuick
import QtQuick.Controls
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Ui
import qs.Ui as NativeUi

Panel {
  id: root

  moduleName: "airzy.vpn"
  ipcTarget: "airzy.vpn"
  manageIpc: false

  property int profileIndex: 0
  property bool cursorActive: false
  property bool gpAddOpen: false
  property string gpEditPortal: ""
  property string gpSelectedGateway: ""
  property bool gpCustomGateway: false

  readonly property color foreground:
    bar ? bar.foreground : Color.foreground

  readonly property color urgent:
    bar ? bar.urgent : Color.urgent

  readonly property color dim:
    Qt.darker(foreground, 1.55)

  readonly property color accent:
    Color.accent

  readonly property string fontFamily:
    bar ? bar.fontFamily : Style.font.family

  readonly property color barIconColor:
    bar ? bar.foreground : Color.foreground

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onOpenedChanged: if (opened) {
    cursorActive = false
    profileIndex = 0

    if (panelFlick)
      panelFlick.contentY = 0

    vpn.refresh()

    Qt.callLater(function() {
      if (vpn.authRequest) permissionField.forceActiveFocus()
      else keyCatcher.forceActiveFocus()
    })
  } else {
    permissionField.text = ""
    gpPortalField.text = ""
    root.gpAddOpen = false
    root.gpEditPortal = ""
    vpn.lastError = ""
    vpn.cancelAuth()
  }

  Component.onDestruction: {
    permissionField.text = ""
    vpn.cancelAuth()
  }

  Service {
    id: vpn
    settings: root.settings
    onAuthRequestChanged: {
      permissionField.text = ""
      if (!authRequest) return
      root.cursorActive = false
      root.open()
      panelFlick.contentY = 0
      Qt.callLater(function() {
        if (vpn.authRequest && root.opened) permissionField.forceActiveFocus()
      })
    }
  }

  component DeleteControl: Row {
    id: deletion
    property string target: ""
    property string label: ""
    property bool azureRegistry: false
    property bool armed: false
    signal confirmed()
    spacing: Style.space(4)
    onTargetChanged: armed = false
    onEnabledChanged: if (!enabled) armed = false
    Connections {
      target: root
      function onOpenedChanged() { deletion.armed = false }
    }
    Button {
      focusable: true
      text: deletion.armed ? "Confirm" : "Delete"
      Accessible.role: Accessible.Button
      Accessible.name: (deletion.armed ? "Confirm delete " : "Delete ") + deletion.label
      Accessible.onPressAction: clicked()
      tooltipText: deletion.label + " · " + (deletion.azureRegistry ? "Remove registry entry only; source files kept" : "Delete this NetworkManager profile; an active connection may stop")
      onClicked: {
        if (!deletion.armed) deletion.armed = true
        else { deletion.armed = false; deletion.confirmed() }
      }
      Keys.onEscapePressed: deletion.armed = false
    }
    Button {
      visible: deletion.armed
      focusable: true
      text: "Cancel"
      Accessible.role: Accessible.Button
      Accessible.name: "Cancel delete " + deletion.label
      Accessible.onPressAction: clicked()
      onClicked: deletion.armed = false
      Keys.onEscapePressed: deletion.armed = false
    }
  }

  component KindBadge: Rectangle {
    id: badge
    property string kind: ""
    property bool connected: false
    color: "transparent"
    border.color: badge.connected ? root.accent : root.dim
    border.width: 1
    radius: Style.space(2)
    implicitWidth: badgeLabel.implicitWidth + Style.space(8)
    implicitHeight: badgeLabel.implicitHeight + Style.space(4)
    Text {
      id: badgeLabel
      anchors.centerIn: parent
      text: badge.kind
      color: badge.connected ? root.accent : root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
    }
  }

  readonly property int profileCount: vpn.profiles.length + vpn.azureProfiles.length + (vpn.fortiProfiles ? vpn.fortiProfiles.length : 0) + (vpn.gpProfiles ? vpn.gpProfiles.length : 0)

  function selectedProfile() {
    if (profileIndex < vpn.profiles.length)
      return vpn.profiles[profileIndex]

    var azureIndex = profileIndex - vpn.profiles.length
    if (azureIndex < vpn.azureProfiles.length)
      return { type: "azure", path: vpn.azureProfiles[azureIndex] }

    var fortiIndex = azureIndex - vpn.azureProfiles.length
    var fortiLen = vpn.fortiProfiles ? vpn.fortiProfiles.length : 0
    if (fortiIndex < fortiLen)
      return { type: "forti", name: vpn.fortiProfiles[fortiIndex] }

    var gpIndex = fortiIndex - fortiLen
    if (vpn.gpProfiles && gpIndex < vpn.gpProfiles.length)
      return { type: "gp", portal: vpn.gpProfiles[gpIndex] }

    return null
  }

  function moveCursor(dx, dy) {
    if (dy === 0 || profileCount === 0)
      return

    cursorActive = true

    profileIndex = Math.max(
      0,
      Math.min(
        profileCount - 1,
        profileIndex + dy
      )
    )
  }

  function disconnectSelected() {
    var profile = selectedProfile()
    if (profile && profile.type === "forti")
      vpn.disconnectForti()
    else if (profile && profile.type === "gp")
      vpn.disconnectGp()
    else if (profile && profile.uuid && ["connected", "connecting", "disconnecting"].indexOf(vpn.nmRowStatus(profile.uuid)) !== -1)
      vpn.disconnectNm(profile.uuid)
    else vpn.disconnectActive()
  }

  function activateCursor() {
    var profile = selectedProfile()

    if (!profile)
      return

    if (profile.type === "azure") {
      if (profile.path !== undefined) vpn.toggleAzure(profile.path)
    } else if (profile.type === "forti") {
      if (profile.name !== undefined) vpn.toggleForti(profile.name)
    } else if (profile.type === "gp") {
      if (profile.portal !== undefined) vpn.toggleGp(profile.portal)
    } else vpn.toggleProfile(profile.uuid)
  }

  function gpGatewayOptions(portal) {
    var items = [{ value: "", label: "Auto (portal default)" }]
    var known = vpn.gpGatewaysFor(portal)
    for (var i = 0; i < known.length; i++) {
      var gw = known[i]
      if (!gw || typeof gw.name !== "string" || gw.name === "") continue
      var label = gw.address && gw.address !== gw.name ? gw.name + " (" + gw.address + ")" : gw.name
      items.push({ value: gw.name, label: label })
    }
    items.push({ value: "__custom__", label: "Custom gateway…" })
    return items
  }

  function gpHasKnownGateway(portal, value) {
    if (!value) return true
    var known = vpn.gpGatewaysFor(portal)
    for (var i = 0; i < known.length; i++) {
      if (known[i] && known[i].name === value) return true
    }
    return false
  }

  function openGpOptions(portal) {
    if (portal === "")
      return

    var options = vpn.gpOptionsFor(portal)
    var known = gpHasKnownGateway(portal, options.gateway)

    root.gpAddOpen = false
    root.gpEditPortal = portal
    root.gpCustomGateway = options.gateway !== "" && !known
    root.gpSelectedGateway = root.gpCustomGateway ? "__custom__" : options.gateway
    gpGatewayField.text = options.gateway
    gpDpdField.text = options.forceDpd > 0 ? String(options.forceDpd) : ""
    gpHipToggle.checked = options.hip
    gpNoDtlsToggle.checked = options.noDtls

    panelFlick.contentY = 0
    Qt.callLater(function() {
      if (root.gpCustomGateway) gpGatewayField.forceActiveFocus()
    })
  }

  function closeGpOptions() {
    if (root.gpEditPortal === "")
      return

    gpGatewayDropdown.close()
    root.gpEditPortal = ""
    root.gpSelectedGateway = ""
    root.gpCustomGateway = false
    Qt.callLater(function() { keyCatcher.forceActiveFocus() })
  }

  // Returns 0 for blank/off, -1 for input the backend would reject.
  function gpDpdValue() {
    var raw = gpDpdField.text.trim()

    if (raw === "")
      return 0

    if (!/^[0-9]+$/.test(raw))
      return -1

    var value = parseInt(raw, 10)

    if (value === 0)
      return 0

    return value >= 10 && value <= 3600 ? value : -1
  }

  function submitGpOptions() {
    var dpd = gpDpdValue()
    var portal = root.gpEditPortal

    if (portal === "" || dpd < 0)
      return

    var gateway = root.gpCustomGateway ? gpGatewayField.text.trim() : root.gpSelectedGateway
    vpn.setGpOptions(portal, gateway, gpHipToggle.checked, gpNoDtlsToggle.checked, dpd)
    root.closeGpOptions()
  }

  IpcHandler {
    target: root.ipcTarget

    function open(): void {
      root.open()
    }

    function close(): void {
      root.close()
    }

    function show(): void {
      root.open()
    }

    function hide(): void {
      root.close()
    }

    function toggle(): void {
      root.toggle()
    }

    function refresh(): string {
      vpn.refresh()
      return "ok"
    }

    function disconnect(): string {
      root.disconnectSelected()
      return "ok"
    }

    function status(): string {
      return vpn.active
        ? "Connected: " + vpn.activeProfile
        : vpn.statusTitle
    }

    function secrets(): string {
      return JSON.stringify(vpn.secretStatus)
    }

    function forgetSecret(kind: string, ident: string): string {
      if (kind !== "forti" && kind !== "nm") return "invalid"
      if (ident === "") return "invalid"
      vpn.forgetSecret(kind, ident)
      return "ok"
    }
  }

  BarIconButton {
    id: button

    anchors.fill: parent
    bar: root.bar

    iconComponent: Component {
      VpnIcon {
        anchors.centerIn: parent
        iconSize: Style.space(11)
        color: root.barIconColor
        badgeColor: root.urgent
        crossed: !vpn.active
        warning: false
      }
    }

    onPressed: function(buttonCode) {
      if (buttonCode === Qt.RightButton) {
        root.disconnectSelected()
      } else if (buttonCode === Qt.MiddleButton) {
        vpn.refresh()
      } else {
        root.toggle()
      }
    }
  }

  KeyboardPanel {
    id: panel

    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened

    focusTarget: vpn.authRequest ? permissionField : (root.gpAddOpen ? gpPortalField : (root.gpEditPortal !== "" ? gpGatewayField : keyCatcher))

    contentWidth:
      panel.fittedContentWidth(Style.space(380))

    contentHeight:
      panel.fittedContentHeight(
        column.implicitHeight,
        Style.space(560)
      )

    PanelKeyCatcher {
      id: keyCatcher
      blocked: vpn.authRequest !== "" || root.gpAddOpen || root.gpEditPortal !== ""

      anchors.fill: parent

      onMoveRequested: function(dx, dy) {
        if (!root.cursorActive) {
          root.cursorActive = true
          return
        }

        root.moveCursor(dx, dy)
      }

      onActivateRequested: {
        if (root.cursorActive)
          root.activateCursor()
      }

      onCloseRequested:
        root.close()

      onTabRequested: function(direction) {
        root.switchPanel(direction)
      }

      onTextKey: function(t) {
        if (t === "r" || t === "R")
          vpn.refresh()

        else if (t === "i" || t === "I")
          vpn.profileAction("import")

        else if (t === "f" || t === "F")
          vpn.profileAction("form-forti")

        else if (t === "g" || t === "G") {
          root.gpAddOpen = true
          root.gpEditPortal = ""
          panelFlick.contentY = 0
          Qt.callLater(function() { gpPortalField.forceActiveFocus() })
        }

        else if (t === "d" || t === "D")
          root.disconnectSelected()
      }

      Flickable {
        id: panelFlick

        anchors.fill: parent
        Connections {
          target: vpn
          function onAuthRequestChanged() {
            if (vpn.authRequest !== "") panelFlick.contentY = 0
          }
        }

        contentWidth: width
        contentHeight: column.implicitHeight

        clip: true
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        interactive: contentHeight > height

        ScrollBar.vertical: ScrollBar {
          policy: ScrollBar.AsNeeded
        }

        Column {
          id: column

          width: panelFlick.width
          spacing: Style.space(12)

          // Separate certificate and sudo requests share only the masked native field.
          Rectangle {
            id: permissionCard
            width: parent.width
            implicitHeight: permissionPrompt.implicitHeight + Style.space(24)
            visible: vpn.authRequest !== ""
            radius: Style.space(6)
            color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.15)
            border.width: 1
            border.color: root.accent

            Column {
              id: permissionPrompt
              anchors {
                left: parent.left
                right: parent.right
                top: parent.top
                margins: Style.space(12)
              }
              spacing: Style.space(8)

              Text {
                width: parent.width
                text: vpn.certificatePrompt ? "VPN certificate password required" : (vpn.fortiPrompt ? "FortiClient VPN password required" : "System permission required")
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
              }
              Text {
                width: parent.width
                text: vpn.certificatePrompt ? "Enter the password that unlocks your VPN certificate/private key, not your system password. Cancel stops this connection attempt." : (vpn.fortiPrompt ? vpn.fortiPromptDescription() : "Enter your system password for sudo. Cancel denies this request.")
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Text {
                width: parent.width
                visible: vpn.secretConsentNeeded
                text: "GNOME Keyring is unavailable. This choice stores the password in NetworkManager's own keyfile, which only root can read, and stops the ask-every-time prompt. For an encrypted private key, a stored passphrase beside the key removes the benefit of that encryption. Leave it off to use the password once."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Text {
                width: parent.width
                visible: !vpn.secretConsentNeeded && vpn.secretKeyring && (vpn.certificatePrompt || vpn.fortiPrompt)
                text: "The password is saved in GNOME Keyring after a successful connection."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              NativeUi.TextField {
                id: permissionField
                width: parent.width
                password: true
                maximumLength: 4092
                placeholderText: vpn.certificatePrompt ? "Certificate password" : (vpn.fortiPrompt ? "VPN password" : "System password")
                foreground: root.foreground
                accent: root.accent
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                Accessible.name: vpn.certificatePrompt ? "VPN certificate password" : (vpn.fortiPrompt ? "FortiClient VPN password" : "System password for sudo")
                function submit() {
                  var response = text
                  text = ""
                  vpn.respondAuth(response)
                  response = ""
                }
                onAccepted: submit()
                Keys.onReturnPressed: function(event) { event.accepted = true; submit() }
                Keys.onEnterPressed: function(event) { event.accepted = true; submit() }
                Keys.onEscapePressed: { text = ""; vpn.cancelAuth() }
              }
              Row {
                spacing: Style.space(8)
                Button {
                  id: permissionSave
                  visible: vpn.secretConsentNeeded
                  focusable: true
                  Accessible.role: Accessible.CheckBox
                  Accessible.name: "Save this password in NetworkManager"
                  Accessible.checked: vpn.secretSaveChoice
                  Accessible.onPressAction: clicked()
                  text: vpn.secretSaveChoice ? "Save in NetworkManager: on" : "Save in NetworkManager: off"
                  onClicked: vpn.secretSaveChoice = !vpn.secretSaveChoice
                }
                Button {
                  id: permissionSubmit
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: vpn.certificatePrompt ? "Submit certificate password" : (vpn.fortiPrompt ? "Submit FortiClient password" : "Submit system password")
                  Accessible.onPressAction: clicked()
                  text: "Submit"
                  enabled: permissionField.text.length > 0
                  onClicked: permissionField.submit()
                  Keys.onEscapePressed: { permissionField.text = ""; vpn.cancelAuth() }
                }
                Button {
                  id: permissionCancel
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Cancel permission request"
                  Accessible.onPressAction: clicked()
                  text: "Cancel"
                  onClicked: { permissionField.text = ""; vpn.cancelAuth() }
                  Keys.onEscapePressed: { permissionField.text = ""; vpn.cancelAuth() }
                }
              }
            }
          }

          Rectangle {
            id: gpAddCard
            width: parent.width
            implicitHeight: gpAddColumn.implicitHeight + Style.space(24)
            visible: root.gpAddOpen && vpn.authRequest === ""
            radius: Style.space(6)
            color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.12)
            border.width: 1
            border.color: root.accent

            Column {
              id: gpAddColumn
              anchors {
                left: parent.left
                right: parent.right
                top: parent.top
                margins: Style.space(12)
              }
              spacing: Style.space(8)

              Text {
                width: parent.width
                text: "Add GlobalProtect portal"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
              }
              Text {
                width: parent.width
                text: "Enter the portal hostname (e.g. vpn.example.org). It will appear as a toggle in VPN PROFILES."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              NativeUi.TextField {
                id: gpPortalField
                width: parent.width
                maximumLength: 260
                placeholderText: "vpn.company.com"
                foreground: root.foreground
                accent: root.accent
                Accessible.name: "GlobalProtect portal hostname"
                function submit() {
                  var value = text.trim()
                  if (value === "") return
                  text = ""
                  root.gpAddOpen = false
                  vpn.addGp(value)
                  Qt.callLater(function() { keyCatcher.forceActiveFocus() })
                }
                onAccepted: submit()
                Keys.onReturnPressed: function(event) { event.accepted = true; submit() }
                Keys.onEnterPressed: function(event) { event.accepted = true; submit() }
                Keys.onEscapePressed: {
                  text = ""
                  root.gpAddOpen = false
                  Qt.callLater(function() { keyCatcher.forceActiveFocus() })
                }
              }
              Row {
                spacing: Style.space(8)
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Add GlobalProtect portal"
                  Accessible.onPressAction: clicked()
                  text: "Add"
                  enabled: gpPortalField.text.trim().length > 0 && !vpn.importing
                  onClicked: gpPortalField.submit()
                }
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Cancel adding GlobalProtect portal"
                  Accessible.onPressAction: clicked()
                  text: "Cancel"
                  onClicked: {
                    gpPortalField.text = ""
                    root.gpAddOpen = false
                    Qt.callLater(function() { keyCatcher.forceActiveFocus() })
                  }
                }
              }
            }
          }

          Rectangle {
            id: gpOptionsCard
            width: parent.width
            implicitHeight: gpOptionsColumn.implicitHeight + Style.space(24)
            visible: root.gpEditPortal !== "" && vpn.authRequest === ""
            radius: Style.space(6)
            color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.12)
            border.width: 1
            border.color: root.accent

            Column {
              id: gpOptionsColumn
              anchors {
                left: parent.left
                right: parent.right
                top: parent.top
                margins: Style.space(12)
              }
              spacing: Style.space(8)

              Text {
                width: parent.width
                text: "GlobalProtect options · " + root.gpEditPortal
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
              }
              Text {
                width: parent.width
                text: (vpn.gp.portal === root.gpEditPortal && (vpn.gp.connected || vpn.gp.running))
                  ? "This portal is connected. Changes are saved now and apply on the next connection."
                  : "Saved per portal and applied on the next connection. Leave the gateway empty to use the portal default."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Row {
                width: parent.width
                spacing: Style.space(8)
                Text {
                  anchors.verticalCenter: parent.verticalCenter
                  width: Math.max(0, parent.width - gpDetectButton.width - parent.spacing)
                  text: "Gateway / zone"
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                }
                Button {
                  id: gpDetectButton
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Detect GlobalProtect zones for " + root.gpEditPortal
                  Accessible.onPressAction: clicked()
                  text: vpn.pendingAction === "discover-gp-gateways" ? "Detecting…" : "Detect zones"
                  enabled: !vpn.importing && !vpn.actionRunning && !vpn.gp.connected && !vpn.gp.running && !vpn.gp.stopping
                  onClicked: vpn.discoverGpGateways(root.gpEditPortal)
                  Keys.onEscapePressed: root.closeGpOptions()
                  HoverHandler { id: gpDetectHover }
                  ToolTip.visible: gpDetectHover.hovered
                  ToolTip.text: (vpn.gp.connected || vpn.gp.running)
                    ? "Disconnect GlobalProtect first to detect all zones from the portal"
                    : "Sign in to fetch the portal's available zones into the dropdown"
                }
              }
              NativeUi.Dropdown {
                id: gpGatewayDropdown
                width: parent.width
                showLabel: false
                value: root.gpSelectedGateway
                options: root.gpGatewayOptions(root.gpEditPortal)
                foreground: root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                onChanged: function(val) {
                  root.gpSelectedGateway = val
                  root.gpCustomGateway = (val === "__custom__")
                  if (root.gpCustomGateway) {
                    Qt.callLater(function() { gpGatewayField.forceActiveFocus() })
                  } else {
                    gpGatewayField.text = val
                  }
                }
              }
              NativeUi.TextField {
                id: gpGatewayField
                width: parent.width
                visible: root.gpCustomGateway
                maximumLength: 128
                placeholderText: "Zone name or gateway host (e.g. Indonesia)"
                foreground: root.foreground
                accent: root.accent
                Accessible.name: "Custom GlobalProtect gateway or zone for " + root.gpEditPortal
                onAccepted: gpDpdField.forceActiveFocus()
                Keys.onReturnPressed: function(event) { event.accepted = true; gpDpdField.forceActiveFocus() }
                Keys.onEnterPressed: function(event) { event.accepted = true; gpDpdField.forceActiveFocus() }
                Keys.onEscapePressed: root.closeGpOptions()
              }
              Row {
                spacing: Style.space(8)
                ToggleSwitch {
                  id: gpHipToggle
                  anchors.verticalCenter: parent.verticalCenter
                  foreground: root.foreground
                  accent: root.accent
                  Accessible.role: Accessible.CheckBox
                  Accessible.name: "Send HIP report (--hip)"
                  Accessible.checked: checked
                  Accessible.onToggleAction: toggled()
                  onToggled: checked = !checked
                }
                Text {
                  anchors.verticalCenter: parent.verticalCenter
                  text: "HIP report (--hip)"
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                }
              }
              Row {
                spacing: Style.space(8)
                ToggleSwitch {
                  id: gpNoDtlsToggle
                  anchors.verticalCenter: parent.verticalCenter
                  foreground: root.foreground
                  accent: root.accent
                  Accessible.role: Accessible.CheckBox
                  Accessible.name: "Disable DTLS/ESP (--no-dtls)"
                  Accessible.checked: checked
                  Accessible.onToggleAction: toggled()
                  onToggled: checked = !checked
                }
                Text {
                  anchors.verticalCenter: parent.verticalCenter
                  text: "Disable DTLS/ESP (--no-dtls)"
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                }
              }
              Text {
                width: parent.width
                text: "Force DPD (sec)"
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }
              NativeUi.TextField {
                id: gpDpdField
                width: parent.width
                maximumLength: 4
                placeholderText: "Default (0 = off, 10–3600)"
                foreground: root.foreground
                accent: root.accent
                inputMethodHints: Qt.ImhDigitsOnly
                Accessible.name: "Force DPD interval in seconds for " + root.gpEditPortal
                onAccepted: root.submitGpOptions()
                Keys.onReturnPressed: function(event) { event.accepted = true; root.submitGpOptions() }
                Keys.onEnterPressed: function(event) { event.accepted = true; root.submitGpOptions() }
                Keys.onEscapePressed: root.closeGpOptions()
              }
              Text {
                width: parent.width
                visible: root.gpDpdValue() < 0
                text: "Enter 0 to turn DPD off, or 10–3600 seconds."
                color: root.urgent
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Row {
                spacing: Style.space(8)
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Save GlobalProtect options for " + root.gpEditPortal
                  Accessible.onPressAction: clicked()
                  text: "Save"
                  enabled: root.gpDpdValue() >= 0 && !vpn.importing && !vpn.actionRunning
                  onClicked: root.submitGpOptions()
                  Keys.onEscapePressed: root.closeGpOptions()
                }
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Cancel editing GlobalProtect options"
                  Accessible.onPressAction: clicked()
                  text: "Cancel"
                  onClicked: root.closeGpOptions()
                  Keys.onEscapePressed: root.closeGpOptions()
                }
              }
            }
          }

          Rectangle {
            id: fortiCertificateCard
            width: parent.width
            implicitHeight: fortiCertificateColumn.implicitHeight + Style.space(24)
            visible: vpn.fortiCertificatePrompt
            radius: Style.space(6)
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.06)
            border.width: 1
            border.color: root.foreground

            Connections {
              target: vpn
              function onFortiCertificatePromptChanged() {
                if (vpn.fortiCertificatePrompt) panelFlick.contentY = 0
              }
            }

            Column {
              id: fortiCertificateColumn
              anchors {
                left: parent.left
                right: parent.right
                top: parent.top
                margins: Style.space(12)
              }
              spacing: Style.space(8)

              Text {
                width: parent.width
                text: "Untrusted VPN server certificate"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
              }
              Text {
                width: parent.width
                text: "FortiClient does not trust the certificate presented by '" + vpn.fortiCertificateProfile + "'. Compare the hostname and SHA-1 fingerprint with the gateway operator, then trust it to pin this certificate. Any later certificate with a different fingerprint is rejected."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Text {
                width: parent.width
                text: "Host: " + vpn.fortiCertificateHost + "\nSHA-1: " + vpn.fortiCertificateFingerprint
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Row {
                spacing: Style.space(8)
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Trust this certificate and connect"
                  Accessible.onPressAction: clicked()
                  text: "Trust and connect"
                  enabled: !vpn.importing
                  onClicked: vpn.approveFortiCertificate()
                }
                Button {
                  focusable: true
                  Accessible.role: Accessible.Button
                  Accessible.name: "Cancel and do not trust this certificate"
                  Accessible.onPressAction: clicked()
                  text: "Cancel"
                  onClicked: vpn.cancelFortiCertificate()
                }
              }
            }
          }

          //
          // HERO
          //
          PanelHero {
            id: hero

            width: parent.width

            title:
              vpn.statusTitle

            meta: {
              if (vpn.activeProfile !== "")
                return vpn.activeProfile

              if (vpn.publicIp !== "")
                return vpn.publicIp

              return "No active connection"
            }

            foreground: root.foreground
            fontFamily: root.fontFamily

            iconOpacity:
              vpn.active ? 1.0 : 0.5

            iconComponent: Component {
              VpnIcon {
                iconSize: Style.font.display
                color: vpn.active
                  ? root.accent
                  : root.dim

                crossed: !vpn.active
                warning: false
              }
            }
          }

          Text {
            width: parent.width
            text: vpn.statusDescription
            visible: text !== ""
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.Wrap
          }

          //
          // ACTIVE CONNECTION
          //
          Column {
            width: parent.width
            spacing: Style.space(6)

            PanelSectionHeader {
              text: "CONNECTION"
              foreground: root.foreground
              fontFamily: root.fontFamily
            }

            Text {
              width: parent.width

              text:
                "Public IP   " +
                (vpn.publicIp !== ""
                  ? vpn.publicIp
                  : "—")

              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              width: parent.width

              text:
                "Tunnel IP   " +
                (vpn.tunnelIp !== ""
                  ? vpn.tunnelIp
                  : "—")

              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              width: parent.width

              text:
                "Interface   " +
                (vpn.interfaceName !== ""
                  ? vpn.interfaceName
                  : "—")

              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              width: parent.width

              text:
                "Type        " +
                (vpn.activeType !== ""
                  ? vpn.activeType
                  : "—")

              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          PanelSeparator {
            width: parent.width
            foreground: root.foreground
          }

          //
          // PROFILES
          //
          Column {
            width: parent.width
            spacing: Style.space(8)

            Row {
              width: parent.width
              spacing: Style.space(8)

              PanelSectionHeader {
                width:
                  parent.width -
                  refreshButton.implicitWidth -
                  parent.spacing

                text: "VPN PROFILES"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              Button {
                id: refreshButton

                text:
                  vpn.refreshing
                    ? "…"
                    : "󰑐"

                enabled:
                  !vpn.refreshing

                onClicked:
                  vpn.refresh()
              }
            }

            Text {
              width: parent.width

              visible:
                root.profileCount === 0

              text:
                vpn.refreshing
                  ? "Loading VPN profiles…"
                  : "No VPN profiles found."

              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              horizontalAlignment:
                Text.AlignHCenter
            }

            Column {
              id: profileColumn

              width: parent.width
              spacing: Style.space(6)

              Repeater {
                model: vpn.profiles

                delegate: Rectangle {
                  required property var modelData
                  required property int index

                  width:
                    profileColumn.width

                  implicitHeight:
                    profileRow.implicitHeight +
                    Style.space(12)

                  radius:
                    Style.space(4)

                  color: {
                    if (vpn.nmRowStatus(modelData.uuid) === "connected")
                      return Qt.rgba(
                        root.accent.r,
                        root.accent.g,
                        root.accent.b,
                        0.18
                      )

                    if (
                      root.cursorActive &&
                      root.profileIndex === index
                    )
                      return Qt.rgba(
                        root.foreground.r,
                        root.foreground.g,
                        root.foreground.b,
                        0.08
                      )

                    return "transparent"
                  }

                  Row {
                    id: profileRow

                    anchors {
                      left: parent.left
                      right: parent.right
                      verticalCenter: parent.verticalCenter
                      leftMargin: Style.space(8)
                      rightMargin: Style.space(8)
                    }

                    spacing: Style.space(8)

                    Text {
                      id: nmIndicator
                      text:
                        vpn.nmRowStatus(modelData.uuid) === "connected"
                          ? "●"
                          : "○"

                      color:
                        vpn.nmRowStatus(modelData.uuid) === "connected"
                          ? root.accent
                          : root.dim

                      font.family:
                        root.fontFamily

                      font.pixelSize:
                        Style.font.body
                    }

                    Column {
                      width:
                        Math.max(0, parent.width - nmIndicator.width - nmBadge.width - (vpn.savedSecret("nm", modelData.uuid) ? nmForget.width : 0) - nmSwitch.width - nmDelete.width - parent.spacing * 5)

                      spacing: Style.space(1)

                      Text {
                        width: parent.width

                        text:
                          modelData.name

                        color:
                          root.foreground

                        font.family:
                          root.fontFamily

                        font.pixelSize:
                          Style.font.body

                        elide:
                          Text.ElideRight
                      }

                      Text {
                        width: parent.width

                        text:
                          vpn.nmRowStatus(modelData.uuid)

                        color:
                          root.dim

                        font.family:
                          root.fontFamily

                        font.pixelSize:
                          Style.font.caption

                        elide:
                          Text.ElideRight
                      }
                    }
                    KindBadge {
                      id: nmBadge
                      anchors.verticalCenter: parent.verticalCenter
                      kind: vpn.nmBadgeText(modelData)
                      connected: vpn.nmRowStatus(modelData.uuid) === "connected"
                    }
                    Button {
                      id: nmForget
                      anchors.verticalCenter: parent.verticalCenter
                      visible: vpn.savedSecret("nm", modelData.uuid)
                      focusable: true
                      text: "Forget"
                      Accessible.name: "Forget saved password for " + modelData.name
                      Accessible.onPressAction: clicked()
                      tooltipText: "Remove the saved password from this plugin's store"
                      onClicked: vpn.forgetSecret("nm", modelData.uuid)
                    }
                    ToggleSwitch {
                      id: nmSwitch
                      anchors.verticalCenter: parent.verticalCenter
                      checked: vpn.nmRowStatus(modelData.uuid) === "connected"
                      busy: vpn.importing || (vpn.nmRowStatus(modelData.uuid) !== "connecting" && (!vpn.nmStateKnown || vpn.actionRunning))
                      foreground: root.foreground
                      accent: root.accent
                      hasCursor: root.cursorActive && root.profileIndex === index
                      Accessible.role: Accessible.CheckBox
                      Accessible.name: modelData.name.split("/").pop()
                      Accessible.checked: checked
                      Accessible.onToggleAction: if (!busy) toggled()
                      onToggled: {
                        root.cursorActive = true
                        root.profileIndex = index
                        vpn.toggleProfile(modelData.uuid)
                      }
                    }
                    DeleteControl {
                      id: nmDelete
                      anchors.verticalCenter: parent.verticalCenter
                      target: modelData.uuid
                      label: modelData.name + " (" + modelData.uuid + ")"
                      enabled: vpn.nmStateKnown && !vpn.actionRunning && !vpn.importing && !vpn.authRequest
                      onConfirmed: vpn.deleteProfile(target)
                    }
                  }

                  HoverHandler { id: nmHover }
                  ToolTip.visible: nmHover.hovered
                  ToolTip.text: modelData.name + " · " + modelData.uuid + " · " + (vpn.nmRowStatus(modelData.uuid)) + " · " + modelData.label
                }
              }

              Repeater {
                model: vpn.azureProfiles
                delegate: Rectangle {
                  required property string modelData
                  required property int index
                  width: profileColumn.width
                  implicitHeight: azureRow.implicitHeight + Style.space(12)
                  radius: Style.space(4)
                  color: vpn.azure.connected && vpn.azure.path === modelData
                    ? Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.18)
                    : (root.cursorActive && root.profileIndex === vpn.profiles.length + index
                      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.08) : "transparent")
                  Row {
                    id: azureRow
                    anchors {
                      left: parent.left
                      right: parent.right
                      verticalCenter: parent.verticalCenter
                      leftMargin: Style.space(8)
                      rightMargin: Style.space(8)
                    }
                    spacing: Style.space(8)
                    Text {
                      id: azureIndicator
                      text: vpn.azure.connected && vpn.azure.path === modelData ? "●" : "○"
                      color: vpn.azure.connected && vpn.azure.path === modelData ? root.accent : root.dim
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.body
                    }
                    Column {
                      width: Math.max(0, parent.width - azureIndicator.width - azureBadge.width - azureSwitch.width - azureDelete.width - parent.spacing * 4)
                      spacing: Style.space(1)
                      Text {
                        width: parent.width
                        text: modelData.split("/").pop()
                        color: root.foreground
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.body
                        elide: Text.ElideRight
                      }
                      Text {
                        width: parent.width
                        elide: Text.ElideRight
                        text: vpn.azureRowStatus(modelData)
                        color: root.dim
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.caption
                      }
                    }
                    KindBadge {
                      id: azureBadge
                      anchors.verticalCenter: parent.verticalCenter
                      kind: "AZURE"
                      connected: vpn.azure.connected && vpn.azure.path === modelData
                    }
                    ToggleSwitch {
                      id: azureSwitch
                      anchors.verticalCenter: parent.verticalCenter
                      checked: vpn.azure.connected && vpn.azure.path === modelData
                      busy: vpn.importing || vpn.actionRunning || vpn.azurePending || vpn.azureOperation.stopping
                      foreground: root.foreground
                      accent: root.accent
                      hasCursor: root.cursorActive && root.profileIndex === vpn.profiles.length + index
                      Accessible.role: Accessible.CheckBox
                      Accessible.name: modelData.split("/").pop()
                      Accessible.checked: checked
                      Accessible.onToggleAction: if (!busy) toggled()
                      onToggled: {
                        root.cursorActive = true
                        root.profileIndex = vpn.profiles.length + index
                        vpn.toggleAzure(modelData)
                      }
                    }
                    DeleteControl {
                      id: azureDelete
                      anchors.verticalCenter: parent.verticalCenter
                      target: modelData
                      label: modelData.split("/").pop()
                      azureRegistry: true
                      enabled: vpn.canRemoveAzure(target) && !vpn.authRequest
                      onConfirmed: vpn.removeAzure(target)
                    }
                  }
                  HoverHandler { id: azureHover }
                  ToolTip.visible: azureHover.hovered
                  ToolTip.text: modelData.split("/").pop() + " · " + (vpn.azureRowStatus(modelData)) + " · Azure"
                }
              }
              Repeater {
                model: vpn.fortiProfiles
                delegate: Rectangle {
                  required property string modelData
                  required property int index
                  width: profileColumn.width
                  implicitHeight: fortiRow.implicitHeight + Style.space(12)
                  radius: Style.space(4)
                  color: vpn.forti.connected && vpn.forti.profile === modelData
                    ? Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.18)
                    : (root.cursorActive && root.profileIndex === vpn.profiles.length + vpn.azureProfiles.length + index
                      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.08) : "transparent")
                  Row {
                    id: fortiRow
                    anchors {
                      left: parent.left
                      right: parent.right
                      verticalCenter: parent.verticalCenter
                      leftMargin: Style.space(8)
                      rightMargin: Style.space(8)
                    }
                    spacing: Style.space(8)
                    Text {
                      id: fortiIndicator
                      text: vpn.forti.connected && vpn.forti.profile === modelData ? "●" : "○"
                      color: vpn.forti.connected && vpn.forti.profile === modelData ? root.accent : root.dim
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.body
                    }
                    Column {
                      width: Math.max(0, parent.width - fortiIndicator.width - fortiBadge.width - (vpn.savedSecret("forti", modelData) ? fortiForget.width : 0) - fortiSwitch.width - fortiDelete.width - parent.spacing * 5)
                      spacing: Style.space(1)
                      Text {
                        width: parent.width
                        text: modelData
                        color: root.foreground
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.body
                        elide: Text.ElideRight
                      }
                      Text {
                        width: parent.width
                        elide: Text.ElideRight
                        text: vpn.fortiRowStatus(modelData)
                        color: root.dim
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.caption
                      }
                    }
                    KindBadge {
                      id: fortiBadge
                      anchors.verticalCenter: parent.verticalCenter
                      kind: "FORTI"
                      connected: vpn.forti.connected && vpn.forti.profile === modelData
                    }
                    Button {
                      id: fortiForget
                      anchors.verticalCenter: parent.verticalCenter
                      visible: vpn.savedSecret("forti", modelData)
                      focusable: true
                      text: "Forget"
                      Accessible.name: "Forget saved password for " + modelData
                      Accessible.onPressAction: clicked()
                      tooltipText: "Remove the saved password from this plugin's store"
                      onClicked: vpn.forgetSecret("forti", modelData)
                    }
                    ToggleSwitch {
                      id: fortiSwitch
                      anchors.verticalCenter: parent.verticalCenter
                      checked: vpn.forti.connected && vpn.forti.profile === modelData
                      busy: vpn.importing || vpn.actionRunning || vpn.fortiPending || (vpn.forti.state === "connecting" && vpn.forti.profile === modelData)
                      foreground: root.foreground
                      accent: root.accent
                      hasCursor: root.cursorActive && root.profileIndex === vpn.profiles.length + vpn.azureProfiles.length + index
                      Accessible.role: Accessible.CheckBox
                      Accessible.name: modelData
                      Accessible.checked: checked
                      Accessible.onToggleAction: if (!busy) toggled()
                      onToggled: {
                        root.cursorActive = true
                        root.profileIndex = vpn.profiles.length + vpn.azureProfiles.length + index
                        vpn.toggleForti(modelData)
                      }
                    }
                    DeleteControl {
                      id: fortiDelete
                      anchors.verticalCenter: parent.verticalCenter
                      target: modelData
                      label: modelData
                      azureRegistry: false
                      enabled: !vpn.importing && !vpn.actionRunning && !(vpn.forti.connected && vpn.forti.profile === modelData)
                      onConfirmed: vpn.deleteForti(target)
                    }
                  }
                  HoverHandler { id: fortiHover }
                  ToolTip.visible: fortiHover.hovered
                  ToolTip.text: modelData + " (FortiClient) · " + (vpn.fortiRowStatus(modelData))
                }
              }
              Repeater {
                model: vpn.gpProfiles
                delegate: Rectangle {
                  required property string modelData
                  required property int index
                  readonly property int gpRowIndex: vpn.profiles.length + vpn.azureProfiles.length + (vpn.fortiProfiles ? vpn.fortiProfiles.length : 0) + index
                  width: profileColumn.width
                  implicitHeight: gpRow.implicitHeight + Style.space(12)
                  radius: Style.space(4)
                  color: vpn.gp.connected && vpn.gp.portal === modelData
                    ? Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.18)
                    : (root.cursorActive && root.profileIndex === gpRowIndex
                      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.08) : "transparent")
                  Row {
                    id: gpRow
                    anchors {
                      left: parent.left
                      right: parent.right
                      verticalCenter: parent.verticalCenter
                      leftMargin: Style.space(8)
                      rightMargin: Style.space(8)
                    }
                    spacing: Style.space(8)
                    Text {
                      id: gpIndicator
                      text: vpn.gp.connected && vpn.gp.portal === modelData ? "●" : "○"
                      color: vpn.gp.connected && vpn.gp.portal === modelData ? root.accent : root.dim
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.body
                    }
                    Column {
                      width: Math.max(0, parent.width - gpIndicator.width - gpBadge.width - gpOptionsButton.width - gpSwitch.width - gpDelete.width - parent.spacing * 5)
                      spacing: Style.space(1)
                      Text {
                        width: parent.width
                        text: modelData
                        color: root.foreground
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.body
                        elide: Text.ElideRight
                      }
                      Text {
                        width: parent.width
                        elide: Text.ElideRight
                        text: vpn.gpRowSubtitle(modelData)
                        color: root.dim
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.caption
                      }
                    }
                    KindBadge {
                      id: gpBadge
                      anchors.verticalCenter: parent.verticalCenter
                      kind: "GP"
                      connected: vpn.gp.connected && vpn.gp.portal === modelData
                    }
                    Button {
                      id: gpOptionsButton
                      anchors.verticalCenter: parent.verticalCenter
                      focusable: true
                      text: "Opts"
                      enabled: !vpn.authRequest && !root.gpAddOpen
                      Accessible.role: Accessible.Button
                      Accessible.name: "GlobalProtect connection options for " + modelData
                      Accessible.onPressAction: clicked()
                      tooltipText: "Gateway/zone, HIP, DTLS and DPD for this portal; applied on the next connect"
                      onClicked: {
                        if (root.gpEditPortal === modelData) root.closeGpOptions()
                        else root.openGpOptions(modelData)
                      }
                    }
                    ToggleSwitch {
                      id: gpSwitch
                      anchors.verticalCenter: parent.verticalCenter
                      checked: vpn.gp.connected && vpn.gp.portal === modelData
                      busy: vpn.importing || vpn.actionRunning || vpn.gp.stopping || (vpn.gp.running && !vpn.gp.connected && vpn.gp.portal !== modelData)
                      foreground: root.foreground
                      accent: root.accent
                      hasCursor: root.cursorActive && root.profileIndex === gpRowIndex
                      Accessible.role: Accessible.CheckBox
                      Accessible.name: modelData
                      Accessible.checked: checked
                      Accessible.onToggleAction: if (!busy) toggled()
                      onToggled: {
                        root.cursorActive = true
                        root.profileIndex = gpRowIndex
                        vpn.toggleGp(modelData)
                      }
                    }
                    DeleteControl {
                      id: gpDelete
                      anchors.verticalCenter: parent.verticalCenter
                      target: modelData
                      label: modelData
                      azureRegistry: true
                      enabled: vpn.canRemoveGp(target) && !vpn.authRequest
                      onConfirmed: vpn.removeGp(target)
                    }
                  }
                  HoverHandler { id: gpHover }
                  ToolTip.visible: gpHover.hovered
                  ToolTip.text: modelData + " (GlobalProtect) · " + (vpn.gpRowSubtitle(modelData))
                }
              }
            }
          }

          Row {
            width: parent.width
            spacing: Style.space(8)
            Button {
              width: Math.floor((parent.width - parent.spacing * 2) / 3)
              text: vpn.importing ? "Working…" : "Import (I)"
              enabled: !vpn.importing && !vpn.actionRunning
              Accessible.name: "Import VPN profile"
              onClicked: vpn.profileAction("import")
            }
            Button {
              width: Math.floor((parent.width - parent.spacing * 2) / 3)
              text: "New Forti (F)"
              enabled: !vpn.importing && !vpn.actionRunning
              Accessible.name: "Add FortiClient VPN profile"
              onClicked: vpn.profileAction("form-forti")
            }
            Button {
              width: Math.floor((parent.width - parent.spacing * 2) / 3)
              text: "New GP (G)"
              enabled: !vpn.importing && !vpn.actionRunning
              Accessible.name: "Add GlobalProtect VPN profile"
              onClicked: {
                root.gpAddOpen = true
                root.gpEditPortal = ""
                panelFlick.contentY = 0
                Qt.callLater(function() { gpPortalField.forceActiveFocus() })
              }
            }
          }

          Text {
            width: parent.width
            visible: vpn.lastMessage !== ""
            text: vpn.lastMessage
            color: root.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.Wrap
          }

          //
          // ERROR
          //
          Text {
            width: parent.width

            visible:
              vpn.lastError !== ""

            text:
              vpn.lastError

            color:
              root.urgent

            font.family:
              root.fontFamily

            font.pixelSize:
              Style.font.caption

            wrapMode:
              Text.WordWrap
          }

          Text {
            width: parent.width
            visible: vpn.forti.warning !== ""
            text: vpn.forti.warning
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Button {
            width: parent.width
            visible: vpn.forti.cleanupRequired && !vpn.authRequest
            text: "Clean up stale FortiClient state"
            Accessible.role: Accessible.Button
            Accessible.name: "Clean up stale FortiClient state"
            Accessible.onPressAction: clicked()
            onClicked: vpn.disconnectForti()
          }

          Text {
            width: parent.width

            text:
              "↑↓ select · Enter connect/disconnect · D disconnect · R refresh · I import · F forti · G gp"

            color:
              root.dim

            font.family:
              root.fontFamily

            font.pixelSize:
              Style.font.caption

            horizontalAlignment:
              Text.AlignHCenter
          }
        }
      }
    }
  }
}
