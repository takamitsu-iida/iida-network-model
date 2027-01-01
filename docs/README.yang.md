# iida-network-model YANG モデル解説

## 概要

`iida-network-model.yang` は、企業ネットワークの**構成定義**と**運用管理**を YANG 1.1 で表現するためのデータモデルです。物理層・L2・L3 の三層に加え、管理プレーンをカバーし、IPv4/IPv6 デュアルスタック・リンク冗長化・ダイナミックルーティングを統合的に記述できます。

- **Namespace**: `urn:iida:params:xml:ns:yang:iida-network-model`
- **Prefix**: `nnm`
- **YANG バージョン**: 1.1
- **検証コマンド**: `python3 -m pyang --strict -p yang yang/iida-network-model.yang`

### 依存モジュール

| モジュール            | prefix  | 用途                                       |
| --------------------- | ------- | ------------------------------------------ |
| `ietf-inet-types`     | `inet`  | `ip-address`, `ip-prefix`, `mac-address` 等 |
| `ietf-yang-types`     | `yang`  | `mac-address`, `date-and-time`             |

---

## モジュール構造

```
network-model
├── design-note!                   # なぜこうしているかの記録 (主な要素のすべてに置ける。コンフィグには使わない)
├── design-policy[]                # テーマごとの方針 (選んだ方式・理由・見送った案・残るリスク・期待。コンフィグには使わない)
├── physical-layer
│   ├── device[]                   # ネットワーク機器リスト
│   │   ├── (device-identification grouping)
│   │   ├── vendor / model / os-version
│   │   ├── role                   # spine/leaf/core/distribution/access/border/oob
│   │   ├── location               # site-id (→ sites/site)/building/floor/floor-level/room/rack-id/rack-unit
│   │   ├── hw-revision / install-date / end-of-life-date
│   │   ├── asn / loopback         # BGP ASN とループバックアドレス
│   │   ├── zone                   # 図示用ゾーン名
│   │   └── interface[]            # 物理インタフェースリスト
│   │       ├── (interface-identification grouping)
│   │       ├── description / port-type / hardware-mac-address
│   │       ├── port-speed-gbps
│   │       └── ip-address         # CIDR 形式 (IPv4/IPv6)
│   └── physical-connection[]      # 物理ケーブル接続
│       ├── connection-id
│       ├── endpoint[]             # 両端デバイス・IF (min/max 2)
│       │   └── lag-ref            # LAG メンバー明示参照 (optional)
│       ├── cable-type
│       └── length-meters
│
├── layer2-layer
│   ├── vlan[]                     # VLAN 定義
│   ├── layer2-interface-config[]  # access/trunk/layer3 モード設定
│   │   └── voice-vlan             # IP 電話用の音声 VLAN (access のとき)
│   └── link-aggregation[]         # LAG/LACP/MLAG 設定
│       ├── mode (static/lacp-active/lacp-passive)
│       ├── lacp-rate / min-links
│       ├── member-interface[]
│       └── mlag                   # MLAG/vPC ピア設定
│   ├── spanning-tree              # モード・BPDU ガード (全体と device[] ごと)
│   │   ├── mst                    # MST のリージョン (region-name・revision・instance[] の id と vlans)
│   │   └── device[]               # mode・bpdu-guard の上書き、vlan-priority[] / mst-priority[] (ルートにするプライオリティ)
│   └── vtp                        # VTP のモード transparent/off (全体と device[] ごと。Cisco)
│
├── layer3-layer
│   ├── ip-subnet[]                # サブネット定義
│   ├── layer3-interface-config[]  # インタフェースの IP アドレス設定
│   │   ├── addresses[]            # 複数アドレス対応 (IPv4/IPv6)
│   │   ├── dhcp-relay-address*    # DHCP リレー先 (IP helper address)
│   │   ├── dhcp-client?           # IPv4 アドレスを DHCP で受け取る (ファイアウォールのインターネットの上り口など。addresses の IPv4 とは一緒に書かない。このインタフェースの description は未対応で、組み立てが WARN を出して設定しない)
│   │   ├── management-access*     # このインタフェースで受ける機器への管理のアクセス (ping・ssh・https ほか。FortiGate の allowaccess)
│   │   ├── network-role           # つなぐ網の種類 lan / wan / dmz (FortiGate の role)
│   │   ├── bfd                    # この口で BFD を動かす (min-tx-ms・min-rx-ms・multiplier。使うのは bgp/neighbor の bfd と routing の ospf-bfd)
│   │   └── ipv6-ra-suppress       # IPv6 のルータの広告 (RA) を止める。periodic = 定期的な分だけ、all = 要求への応答も
│   ├── host-config[]              # ホスト向け L3 設定
│   ├── static-route[]             # スタティックルート (reachability = 宛先が ping に答える間だけ使う)
│   ├── first-hop-redundancy[]     # VRRP/HSRP/GLBP グループ設定
│   ├── route-policy[]             # 再利用可能ルートポリシー
│   └── routing-config[]           # デバイス単位のダイナミックルーティング
│       ├── bgp                    # ピアグループ / ネイバー / address-family
│       ├── ospf                   # OSPFv2 (IPv4) のプロセス / エリア
│       ├── ospfv3                 # OSPFv3 (IPv6) のプロセス / エリア
│       └── redistribution[]       # プロトコル間再配送
│
├── management
│   ├── management-vlan            # 管理 VLAN (global)
│   └── device-management[]        # デバイス単位の管理設定
│       ├── management-ip-address / management-gateway
│       ├── in-band-interface-id
│       ├── management-loopback
│       └── out-of-band            # OOB 管理設定 (インタフェース・アドレス・ゲートウェイ)
│
└── services                       # 機器が使うネットワークサービス (共通設定)
    ├── ntp/server[]               # 全機器の NTP サーバ (address / prefer)
    ├── syslog                     # 全機器の syslog サーバ (server[]/address) と送る重大度 (severity)
    └── device-services[]          # 機器ごとの指定 (全体の指定を置き換える)
        ├── ntp!/server[]
        └── syslog!
│
└── sites                          # 拠点・拠点の型・地域・WAN の回線 (構成図と一覧のため。コンフィグに使うのは overlay の sd-wan・ipsec と、それが通る回線の端点だけ)
    ├── region[]                   # 地域 (parent で入れ子)
    ├── site-type[]                # 拠点の型 (標準の設計。template = 型紙の場所、parameter = 値の既定)
    ├── site[]                     # 拠点 (site-type・region・address・parameter = 型紙に埋める値)
    ├── circuit[]                  # WAN の回線 (carrier・service-type・network・bandwidth-mbps・role)
    │   └── endpoint[]             # 収容する拠点と機器・インタフェース (1 か 2)
    └── overlay[]                  # 回線の上の論理の網 (ipsec・gre・dmvpn・sd-wan。topology・underlay の網)
        ├── ipsec                  # サイト間の IPsec の値 (IKEv2・事前共有鍵の名前・ike・esp・dpd・トンネルの MTU / MSS・address-pool)
        ├── member[]               # 参加する拠点と役割 (hub・spoke・peer)。edge[] = トンネルを張る機器
        └── tunnel[]               # 値を固定するトンネル (a・b の device-id・address・interface-id・source-interface-id)
```

---

## pyang ツリー出力

`python3 -m pyang -f tree yang/iida-network-model.yang` の実行結果。

記法の凡例:
- `+--rw` — 読み書き可能な設定ノード (`config true`)
- `*` — リスト (`list`)
- `?` — 省略可能 (`not mandatory`)
- `!` — presence コンテナ（明示的に生成しない限り存在しない。BGP/OSPF、機器ごとの NTP、`design-note` が該当）
- `->` — leafref（他ノードへの参照）

```
module: iida-network-model
  +--rw network-model
     +--rw design-note!
     |  +--rw intent        string
     |  +--rw decided-by?   string
     |  +--rw decided-on?   string
     |  +--rw change-id?    string
     |  +--rw reference*    string
     +--rw design-policy* [theme scope]
     |  +--rw theme            enumeration
     |  +--rw scope            string
     |  +--rw choice           string
     |  +--rw rationale?       string
     |  +--rw alternative*     string
     |  +--rw residual-risk?   string
     |  +--rw expect*          enumeration
     |  +--rw reference*       string
     +--rw physical-layer
     |  +--rw device* [device-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id               string
     |  |  +--rw device-name?            string
     |  |  +--rw device-type?            enumeration
     |  |  +--rw vendor?                 string
     |  |  +--rw model?                  string
     |  |  +--rw os-version?             string
     |  |  +--rw role?                   enumeration
     |  |  +--rw location
     |  |  |  +--rw site-id?       -> /network-model/sites/site/site-id
     |  |  |  +--rw building?      string
     |  |  |  +--rw floor?         string
     |  |  |  +--rw floor-level?   int16
     |  |  |  +--rw room?          string
     |  |  |  +--rw rack-id?       string
     |  |  |  +--rw rack-unit?     uint8
     |  |  +--rw hw-revision?            string
     |  |  +--rw install-date?           yang:date-and-time
     |  |  +--rw end-of-life-date?       yang:date-and-time
     |  |  +--rw asn?                    uint32
     |  |  +--rw loopback?               inet:ip-prefix
     |  |  +--rw zone?                   string
     |  |  +--rw syslog-min-severity?    enumeration
     |  |  +--rw node-monitor-enabled?   boolean
     |  |  +--rw system-mtu-bytes?       uint16
     |  |  +--rw mirror-session* [session-id]
     |  |  |  +--rw session-id               uint8
     |  |  |  +--rw source* [interface-id]
     |  |  |  |  +--rw interface-id    -> ../../../interface/interface-id
     |  |  |  |  +--rw direction?      enumeration
     |  |  |  +--rw destination-interface    -> ../../interface/interface-id
     |  |  +--rw interface* [interface-id]
     |  |     +--rw design-note!
     |  |     |  +--rw intent        string
     |  |     |  +--rw decided-by?   string
     |  |     |  +--rw decided-on?   string
     |  |     |  +--rw change-id?    string
     |  |     |  +--rw reference*    string
     |  |     +--rw interface-id            string
     |  |     +--rw description?            string
     |  |     +--rw port-type?              enumeration
     |  |     +--rw hardware-mac-address?   yang:mac-address
     |  |     +--rw port-speed-gbps?        uint16
     |  |     +--rw mtu-bytes?              uint16
     |  |     +--rw enabled?                boolean
     |  |     +--rw ip-address?             inet:ip-prefix
     |  +--rw physical-connection* [connection-id]
     |     +--rw design-note!
     |     |  +--rw intent        string
     |     |  +--rw decided-by?   string
     |     |  +--rw decided-on?   string
     |     |  +--rw change-id?    string
     |     |  +--rw reference*    string
     |     +--rw connection-id    string
     |     +--rw endpoint* [device-id]
     |     |  +--rw device-id       -> ../../../device/device-id
     |     |  +--rw interface-id?   -> ../../../device[device-id=current()/../device-id]/interface/interface-id
     |     |  +--rw lag-ref?        -> ../../../../layer2-layer/link-aggregation[device-id=current()/../device-id]/lag-id
     |     +--rw cable-type?      string
     |     +--rw length-meters?   decimal64
     +--rw layer2-layer
     |  +--rw vlan* [vlan-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw vlan-id        uint16
     |  |  +--rw name?          string
     |  +--rw layer2-interface-config* [device-id interface-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id       -> ../../../physical-layer/device/device-id
     |  |  +--rw interface-id    -> ../../../physical-layer/device[device-id=current()/../device-id]/interface/interface-id
     |  |  +--rw l2-mode?        enumeration
     |  |  +--rw access-vlan     -> ../../vlan/vlan-id
     |  |  +--rw voice-vlan?     -> ../../vlan/vlan-id
     |  |  +--rw trunk-vlans* [vlan-id]
     |  |  |  +--rw vlan-id    -> ../../../vlan/vlan-id
     |  |  +--rw native-vlan?    -> ../../vlan/vlan-id
     |  +--rw link-aggregation* [device-id lag-id]
     |     +--rw design-note!
     |     |  +--rw intent        string
     |     |  +--rw decided-by?   string
     |     |  +--rw decided-on?   string
     |     |  +--rw change-id?    string
     |     |  +--rw reference*    string
     |     +--rw device-id           -> ../../../physical-layer/device/device-id
     |     +--rw lag-id              string
     |     +--rw mode?               enumeration
     |     +--rw lacp-rate?          enumeration
     |     +--rw min-links?          uint16
     |     +--rw member-interface* [interface-id]
     |     |  +--rw interface-id    -> ../../../../physical-layer/device[device-id=current()/../../device-id]/interface/interface-id
     |     +--rw mlag
     |        +--rw enabled?          boolean
     |        +--rw domain-id?        string
     |        +--rw peer-device-id?   -> ../../../../physical-layer/device/device-id
     |        +--rw peer-lag-id?      string
     |        +--rw mlag-id?          uint16
     |  +--rw mlag-domain* [domain-id]
     |     +--rw design-note!
     |     +--rw domain-id     string
     |     +--rw system-mac?   string
     |     +--rw member* [device-id]
     |        +--rw device-id              -> ../../../../physical-layer/device/device-id
     |        +--rw peer-link              string
     |        +--rw keepalive-interface    string
     +--rw layer3-layer
     |  +--rw ip-subnet* [subnet-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw subnet-id             string
     |  |  +--rw prefix?               inet:ip-prefix
     |  |  +--rw description?          string
     |  |  +--rw associated-vlan-id?   -> ../../../layer2-layer/vlan/vlan-id
     |  +--rw layer3-interface-config* [device-id interface-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id             -> ../../../physical-layer/device/device-id
     |  |  +--rw interface-id          -> ../../../physical-layer/device[device-id=current()/../device-id]/interface/interface-id
     |  |  +--rw addresses* [ip-address]
     |  |  |  +--rw ip-address              inet:ip-address
     |  |  |  +--rw prefix-length?          uint8
     |  |  |  +--rw associated-subnet-id?   -> ../../../ip-subnet/subnet-id
     |  |  +--rw vrf?                  -> ../../vrf/name
     |  |  +--rw ip-routing-enabled?   boolean
     |  |  +--rw encapsulation-vlan-id?   uint16
     |  |  +--rw dhcp-relay-address*   inet:ip-address
     |  |  +--rw dhcp-client?          boolean
     |  |  +--rw management-access*    enumeration
     |  |  +--rw network-role?         enumeration
     |  |  +--rw ipv6-ra-suppress?     enumeration
     |  |  +--rw bfd!
     |  |  |  +--rw min-tx-ms?    uint32
     |  |  |  +--rw min-rx-ms?    uint32
     |  |  |  +--rw multiplier?   uint8
     |  |  +--rw multicast
     |  |  |  +--rw pim-sparse-mode?   boolean
     |  |  |  +--rw igmp-version?      uint8
     |  |  +--rw routing
     |  |     +--rw ospf-area?           string
     |  |     +--rw ospf-passive?        boolean
     |  |     +--rw ospf-cost?           uint16
     |  |     +--rw ospf-bfd?            boolean
     |  |     +--rw ospf-authentication!
     |  |     |  +--rw type?              enumeration
     |  |     |  +--rw key-id             uint8
     |  |     |  +--rw auth-secret-ref    string
     |  |     +--rw ospfv3-area?         string
     |  |     +--rw ospfv3-passive?      boolean
     |  |     +--rw ospfv3-cost?         uint16
     |  |     +--rw isis-enabled?        boolean
     |  |     +--rw isis-network-type?   enumeration
     |  |     +--rw isis-circuit-type?   enumeration
     |  |     +--rw isis-metric?         uint32
     |  +--rw static-arp* [device-id ip-address]
     |  |  +--rw device-id      -> ../../../physical-layer/device/device-id
     |  |  +--rw ip-address     inet:ipv4-address
     |  |  +--rw mac-address    yang:mac-address
     |  +--rw host-config* [device-id]
     |  |  +--rw device-id                -> ../../../physical-layer/device/device-id
     |  |  +--rw primary-ip-address?      inet:ip-address
     |  |  +--rw primary-prefix-length?   uint8
     |  |  +--rw default-gateway?         inet:ip-address
     |  |  +--rw associated-subnet-id?    -> ../../ip-subnet/subnet-id
     |  +--rw vrf* [name]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw name                   string
     |  |  +--rw description?           string
     |  |  +--rw address-family*        enumeration
     |  |  +--rw route-target-import*   route-target
     |  |  +--rw route-target-export*   route-target
     |  |  +--rw device* [device-id]
     |  |     +--rw device-id    -> ../../../../physical-layer/device/device-id
     |  |     +--rw rd           route-distinguisher
     |  +--rw static-route* [device-id destination-prefix next-hop]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id                  -> ../../../physical-layer/device/device-id
     |  |  +--rw destination-prefix         inet:ip-prefix
     |  |  +--rw next-hop                   inet:ip-address
     |  |  +--rw administrative-distance?   uint8
     |  |  +--rw sequence?                  uint32
     |  |  +--rw reachability!
     |  |     +--rw target                 inet:ipv4-address
     |  |     +--rw source-interface-id    string
     |  |     +--rw interval-seconds       uint32
     |  |     +--rw object-ids
     |  |        +--rw ip-sla?   uint32
     |  |        +--rw track?    uint16
     |  +--rw first-hop-redundancy* [device-id interface-id group-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id             -> ../../../physical-layer/device/device-id
     |  |  +--rw interface-id          -> ../../../physical-layer/device[device-id=current()/../device-id]/interface/interface-id
     |  |  +--rw group-id              uint16
     |  |  +--rw protocol?             enumeration
     |  |  +--rw virtual-ip-address?   inet:ip-address
     |  |  +--rw priority?             uint8
     |  |  +--rw preempt?              boolean
     |  +--rw route-policy* [name]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw name           string
     |  |  +--rw description?   string
     |  |  +--rw statement* [sequence]
     |  |     +--rw sequence                uint32
     |  |     +--rw action?                 enumeration
     |  |     +--rw match-prefix?           inet:ip-prefix
     |  |     +--rw set-local-preference?   uint32
     |  |     +--rw set-metric?             uint32
     |  +--rw routing-config* [device-id]
     |  |  +--rw design-note!
     |  |  |  +--rw intent        string
     |  |  |  +--rw decided-by?   string
     |  |  |  +--rw decided-on?   string
     |  |  |  +--rw change-id?    string
     |  |  |  +--rw reference*    string
     |  |  +--rw device-id         -> ../../../physical-layer/device/device-id
     |  |  +--rw router-id?        inet:ip-address
     |  |  +--rw bgp!
     |  |  |  +--rw local-asn     uint32
     |  |  |  +--rw peer-group* [name]
     |  |  |  |  +--rw design-note!
     |  |  |  |  |  +--rw intent        string
     |  |  |  |  |  +--rw decided-by?   string
     |  |  |  |  |  +--rw decided-on?   string
     |  |  |  |  |  +--rw change-id?    string
     |  |  |  |  |  +--rw reference*    string
     |  |  |  |  +--rw name             string
     |  |  |  |  +--rw peer-asn?        uint32
     |  |  |  |  +--rw auth-secret-ref?   string
     |  |  |  |  +--rw keepalive-seconds? uint16
     |  |  |  |  +--rw hold-seconds?      uint16
     |  |  |  |  +--rw bfd?               boolean
     |  |  |  |  +--rw update-source?     string
     |  |  |  |  +--rw ebgp-multihop?     uint8
     |  |  |  |  +--rw allow-own-as?      uint8
     |  |  |  |  +--rw import-policy?   -> ../../../../route-policy/name
     |  |  |  |  +--rw export-policy?   -> ../../../../route-policy/name
     |  |  |  +--rw neighbor* [neighbor-address]
     |  |  |  |  +--rw design-note!
     |  |  |  |  |  +--rw intent        string
     |  |  |  |  |  +--rw decided-by?   string
     |  |  |  |  |  +--rw decided-on?   string
     |  |  |  |  |  +--rw change-id?    string
     |  |  |  |  |  +--rw reference*    string
     |  |  |  |  +--rw neighbor-address    inet:ip-address
     |  |  |  |  +--rw peer-asn?           uint32
     |  |  |  |  +--rw peer-group?         -> ../../peer-group/name
     |  |  |  |  +--rw description?        string
     |  |  |  |  +--rw auth-secret-ref?      string
     |  |  |  |  +--rw keepalive-seconds?    uint16
     |  |  |  |  +--rw hold-seconds?         uint16
     |  |  |  |  +--rw bfd?                  boolean
     |  |  |  |  +--rw update-source?        string
     |  |  |  |  +--rw ebgp-multihop?        uint8
     |  |  |  |  +--rw allow-own-as?         uint8
     |  |  |  |  +--rw route-reflector-client?   boolean
     |  |  |  |  +--rw address-family*     enumeration
     |  |  |  |  +--rw import-policy?      -> ../../../../route-policy/name
     |  |  |  |  +--rw export-policy?      -> ../../../../route-policy/name
     |  |  |  +--rw vrf* [vrf]
     |  |  |     +--rw vrf                       -> ../../../../vrf/name
     |  |  |     +--rw address-family*           enumeration
     |  |  |     +--rw redistribute-connected?   boolean
     |  |  +--rw multicast!
     |  |  |  +--rw rendezvous-point* [address]
     |  |  |     +--rw address      inet:ipv4-address
     |  |  |     +--rw group-acl?   string
     |  |  +--rw ospf!
     |  |  |  +--rw process-id?   string
     |  |  |  +--rw passive-default?   boolean
     |  |  |  +--rw max-metric!
     |  |  |  |  +--rw on-startup-seconds?   uint32
     |  |  |  +--rw area* [area-id]
     |  |  |     +--rw design-note!
     |  |  |     |  +--rw intent        string
     |  |  |     |  +--rw decided-by?   string
     |  |  |     |  +--rw decided-on?   string
     |  |  |     |  +--rw change-id?    string
     |  |  |     |  +--rw reference*    string
     |  |  |     +--rw area-id        string
     |  |  |     +--rw area-type?     enumeration
     |  |  +--rw ospfv3!
     |  |  |  +--rw process-id?   string
     |  |  |  +--rw passive-default?   boolean
     |  |  |  +--rw area* [area-id]
     |  |  |     +--rw design-note!
     |  |  |     +--rw area-id        string
     |  |  +--rw isis!
     |  |  |  +--rw tag?                string
     |  |  |  +--rw net                 isis-net
     |  |  |  +--rw is-type?            enumeration
     |  |  |  +--rw address-family*     enumeration
     |  |  |  +--rw passive-loopback?   boolean
     |  |  +--rw redistribution* [source-protocol destination-protocol]
     |  |     +--rw source-protocol         enumeration
     |  |     +--rw destination-protocol    enumeration
     |  |     +--rw route-policy?           -> ../../../route-policy/name
     |  |     +--rw address-family*         enumeration
     |  |     +--rw ipv6-route-policy?      -> ../../../route-policy/name
     |  |     +--rw metric?                 uint32
     |  +--rw bgp-session* [session-id]
     |     +--rw design-note!
     |     |  +--rw intent        string
     |     |  +--rw decided-by?   string
     |     |  +--rw decided-on?   string
     |     |  +--rw change-id?    string
     |     |  +--rw reference*    string
     |     +--rw session-id     string
     |     +--rw type?          enumeration
     |     +--rw endpoint* [device-id]
     |        +--rw device-id    -> ../../../../physical-layer/device/device-id
     +--rw management
     |  +--rw design-note!
     |  |  +--rw intent        string
     |  |  +--rw decided-by?   string
     |  |  +--rw decided-on?   string
     |  |  +--rw change-id?    string
     |  |  +--rw reference*    string
     |  +--rw management-vlan?     -> ../../layer2-layer/vlan/vlan-id
     |  +--rw device-management* [device-id]
     |     +--rw design-note!
     |     |  +--rw intent        string
     |     |  +--rw decided-by?   string
     |     |  +--rw decided-on?   string
     |     |  +--rw change-id?    string
     |     |  +--rw reference*    string
     |     +--rw device-id                   -> ../../../physical-layer/device/device-id
     |     +--rw management-ip-address?      inet:ip-address
     |     +--rw management-prefix-length?   uint8
     |     +--rw management-gateway?         inet:ip-address
     |     +--rw in-band-interface-id?       -> ../../../physical-layer/device[device-id=current()/../device-id]/interface/interface-id
     |     +--rw management-loopback?        inet:ip-prefix
     |     +--rw out-of-band
     |        +--rw enabled?         boolean
     |        +--rw interface-id?    -> ../../../../physical-layer/device[device-id=current()/../../device-id]/interface/interface-id
     |        +--rw ip-address?      inet:ip-address
     |        +--rw prefix-length?   uint8
     |        +--rw gateway?         inet:ip-address
     +--rw services
     |  +--rw design-note!
     |  |  +--rw intent        string
     |  |  +--rw decided-by?   string
     |  |  +--rw decided-on?   string
     |  |  +--rw change-id?    string
     |  |  +--rw reference*    string
     |  +--rw ntp
     |  |  +--rw server* [address]
     |  |     +--rw address    inet:ip-address
     |  |     +--rw prefer?    boolean
     |  +--rw syslog
     |  |  +--rw severity?   enumeration
     |  |  +--rw server* [address]
     |  |     +--rw address    inet:ip-address
     |  +--rw device-services* [device-id]
     |     +--rw design-note!
     |     |  +--rw intent        string
     |     |  +--rw decided-by?   string
     |     |  +--rw decided-on?   string
     |     |  +--rw change-id?    string
     |     |  +--rw reference*    string
     |     +--rw device-id      -> ../../../physical-layer/device/device-id
     |     +--rw ntp!
     |     |  +--rw server* [address]
     |     |     +--rw address    inet:ip-address
     |     |     +--rw prefer?    boolean
     |     +--rw syslog!
     |        +--rw severity?   enumeration
     |        +--rw server* [address]
     |           +--rw address    inet:ip-address
     +--rw sites
        +--rw design-note!
        |  +--rw intent        string
        |  +--rw decided-by?   string
        |  +--rw decided-on?   string
        |  +--rw change-id?    string
        |  +--rw reference*    string
        +--rw region* [region-id]
        |  +--rw design-note!
        |  |  +--rw intent        string
        |  |  +--rw decided-by?   string
        |  |  +--rw decided-on?   string
        |  |  +--rw change-id?    string
        |  |  +--rw reference*    string
        |  +--rw region-id      string
        |  +--rw name?          string
        |  +--rw parent?        -> ../../region/region-id
        |  +--rw description?   string
        +--rw site-type* [type-id]
        |  +--rw design-note!
        |  |  +--rw intent        string
        |  |  +--rw decided-by?   string
        |  |  +--rw decided-on?   string
        |  |  +--rw change-id?    string
        |  |  +--rw reference*    string
        |  +--rw type-id        string
        |  +--rw name?          string
        |  +--rw description?   string
        |  +--rw template?      string
        |  +--rw parameter* [name]
        |     +--rw name           string
        |     +--rw value?         string
        |     +--rw description?   string
        +--rw site* [site-id]
        |  +--rw design-note!
        |  |  +--rw intent        string
        |  |  +--rw decided-by?   string
        |  |  +--rw decided-on?   string
        |  |  +--rw change-id?    string
        |  |  +--rw reference*    string
        |  +--rw site-id        string
        |  +--rw name?          string
        |  +--rw site-type?     -> ../../site-type/type-id
        |  +--rw region?        -> ../../region/region-id
        |  +--rw address?       string
        |  +--rw description?   string
        |  +--rw parameter* [name]
        |     +--rw name           string
        |     +--rw value?         string
        |     +--rw description?   string
        +--rw circuit* [circuit-id]
           +--rw design-note!
           |  +--rw intent        string
           |  +--rw decided-by?   string
           |  +--rw decided-on?   string
           |  +--rw change-id?    string
           |  +--rw reference*    string
           +--rw circuit-id        string
           +--rw carrier?          string
           +--rw service-type?     enumeration
           +--rw network?          string
           +--rw bandwidth-mbps?   uint32
           +--rw as-override?      boolean
           +--rw role?             enumeration
           +--rw contract-id?      string
           +--rw description?      string
           +--rw endpoint* [site-id]
              +--rw site-id         -> ../../../site/site-id
              +--rw device-id?      -> /network-model/physical-layer/device/device-id
              +--rw interface-id?   -> /network-model/physical-layer/device[nnm:device-id=current()/../device-id]/interface/interface-id
        +--rw overlay* [overlay-id]
           +--rw design-note!
           |  +--rw intent        string
           |  +--rw decided-by?   string
           |  +--rw decided-on?   string
           |  +--rw change-id?    string
           |  +--rw reference*    string
           +--rw overlay-id     string
           +--rw name?          string
           +--rw type?          enumeration
           +--rw topology?      enumeration
           +--rw underlay*      string
           +--rw description?   string
           +--rw ipsec
           |  +--rw ike-version?        uint8
           |  +--rw authentication?     enumeration
           |  +--rw secret-ref?         string
           |  +--rw ike
           |  |  +--rw encryption*         ipsec-encryption
           |  |  +--rw integrity*          ipsec-integrity
           |  |  +--rw dh-group*           uint8
           |  |  +--rw lifetime-seconds?   uint32
           |  +--rw esp
           |  |  +--rw encryption*         ipsec-encryption
           |  |  +--rw integrity*          ipsec-integrity
           |  |  +--rw pfs-group?          uint8
           |  |  +--rw lifetime-seconds?   uint32
           |  +--rw dpd!
           |  |  +--rw interval-seconds    uint16
           |  |  +--rw retry-seconds       uint16
           |  +--rw tunnel-mtu-bytes?   uint16
           |  +--rw tunnel-tcp-mss?     uint16
           |  +--rw address-pool?       inet:ipv4-prefix
           +--rw member* [site-id]
           |  +--rw site-id    -> ../../../site/site-id
           |  +--rw role?      enumeration
           |  +--rw edge* [device-id]
           |     +--rw device-id    string
           +--rw tunnel* [tunnel-id]
              +--rw tunnel-id     string
              +--rw secret-ref?   string
              +--rw a
              |  +--rw device-id              string
              |  +--rw address?               string
              |  +--rw interface-id?          string
              |  +--rw source-interface-id?   string
              |  +--rw identity?              string
              |  +--rw object-names
              |     +--rw ike-proposal?   string
              |     +--rw ike-policy?   string
              |     +--rw keyring?   string
              |     +--rw keyring-peer?   string
              |     +--rw ike-profile?   string
              |     +--rw transform-set?   string
              |     +--rw ipsec-profile?   string
              |     +--rw phase2?   string
              +--rw b
                 +--rw device-id              string
                 +--rw address?               string
                 +--rw interface-id?          string
                 +--rw source-interface-id?   string
                 +--rw identity?              string
                 +--rw object-names
                    +--rw ike-proposal?   string
                    +--rw ike-policy?   string
                    +--rw keyring?   string
                    +--rw keyring-peer?   string
                    +--rw ike-profile?   string
                    +--rw transform-set?   string
                    +--rw ipsec-profile?   string
                    +--rw phase2?   string
```

<br><br>

---

## 主要コンテナ・リストの説明

### `physical-layer/device`

ネットワーク機器の完全な属性を保持します。`device-type` は機能分類 (router/switch/server/firewall/host/load-balancer)、`role` はファブリック内の役割 (spine/leaf/core/distribution/access/border/oob) を表し、両者は直交します。`location` は文字列ではなく `site-id/building/floor/floor-level/room/rack-id/rack-unit` に構造化されており、資産管理・保守に直接利用できます。`floor` は人が呼ぶ階の名前 (例 `B1`・`3F`)、`floor-level` は階を下から積み重ねて描くための順番 (1 階が 1、地下は負。B1 は -1) で、同じ建物の同じ階の機器は同じ値を持ちます。`room` は階の中の部屋です。`site-id` は `sites/site` があればその拠点を指します (leafref、`require-instance false`。`sites/site` の無いモデルでは任意の名前を書けます)。

### `layer2-layer/link-aggregation`

LAG (Link Aggregation Group) を表します。`mode` で static/LACP を選択し、`mlag` サブコンテナで MLAG/vPC の対向デバイス・ドメインを記述します。`physical-connection/endpoint/lag-ref` から LAG ID を参照することで、どの物理接続が LAG メンバーかを明示できます。

### `layer2-layer/mlag-domain`

マルチシャーシの LAG の組 (MLAG、NX-OS の vPC) を表します。組の 2 台を `member` に書き、それぞれに 2 台をつなぐ線 `peer-link`
(vPC の peer-link、EXOS の ISC の口。VLAN はふつうのトランクとして書く) と、相手に届くアドレスを持つ L3 インタフェース
`keepalive-interface` (EXOS は ISC の VLAN のインタフェース、NX-OS は peer-keepalive の送信元) を書きます。アドレスと VRF は
`layer3-interface-config` のもので、相手のアドレスはもう 1 台の記述から求めます。組に入る LAG は、`link-aggregation` の
`mlag/domain-id` がこの `domain-id` のものです。`mlag/mlag-id` は相手の同じ LAG と対にする番号 (vPC の番号、EXOS の MLAG の ID) で、
書かなければ LAG の番号です。

### `layer2-layer/spanning-tree` と `layer2-layer/vtp`

スパニングツリーは、全体の `mode` (rapid-pvst / pvst / mst) と `bpdu-guard` (PortFast のポートで既定で BPDU ガード) を書き、`device[]` で機器ごとに上書きします。`device[].vlan-priority[]` (`vlans` は `10,20-30` の形、`priority` は 0〜61440 の 4096 の倍数) は、その機器を VLAN のルート (か予備) にするプライオリティで、VLAN ごとに動くモード (rapid-pvst / pvst) のときに使います。mode が mst のときは、`mst` にリージョン (`region-name` は 32 文字まで・`revision`・`instance[]` の `id` (1〜4094) と `vlans`) をネットワークに 1 つだけ書き (同じリージョンの機器は名前・リビジョン・VLAN とインスタンスの対応がすべて同じでなければならない)、`device[].mst-priority[]` (`instance` は 0 (IST) か `mst/instance` の id、`priority` は 4096 の倍数) で機器をインスタンスのルートにします。インスタンスに割り当てない VLAN はインスタンス 0 (IST) に入ります。`vtp` は Cisco の VLAN Trunking Protocol のモードで、VTP に参加させないときに transparent か off を書きます。どれも書かなければ機種の既定のままです。

### `layer3-layer/first-hop-redundancy`

デバイス・インタフェース・グループ ID の 3 キーで VRRP/HSRP/GLBP グループを定義します。`virtual-ip-address` がホストのデフォルトゲートウェイとして機能します。`preempt-delay` (秒) は、優先度の高い機器が戻ってきたときに取り返すまでの待ち時間です。

### ミラー・MTU・静的な ARP・サブインタフェース・マルチキャスト (2026-12-30)

- ポートのミラーは `physical-layer/device/mirror-session[]` (`session-id`、`source[]` の `interface-id` と `direction` (rx / tx / both)、`destination-interface`)。
- L2 の MTU は `physical-layer/device/system-mtu-bytes` (機器の全部のポート) と `interface/mtu-bytes` (ポートごと。勝つ)。機器が送る IPv4 パケットの大きさは今までどおり `layer3-interface-config/ip-mtu`。
- 静的な ARP は `layer3-layer/static-arp[]` (`device-id`・`ip-address`・`mac-address`)。口は書かず、アドレスの入るサブネットの口に決まる。
- サブインタフェースは、`physical-layer/device/interface` と `layer3-interface-config` に `GigabitEthernet1/0/1.10` の形の名前で書き、`encapsulation-vlan-id` で VLAN を指す。
- マルチキャストは、機器の `routing-config/multicast` (`rendezvous-point[]` は静的な RP) と、口の `layer3-interface-config/multicast` (`pim-sparse-mode`・`igmp-version`)。スイッチの `layer2-layer/multicast-snooping` は `mld-snooping` (IPv6) と `igmp-querier[]` (マルチキャストのルータが無い VLAN)。
- `routing-config/ospf/max-metric` は、この機器を通る経路を避けさせる (常になら `max-metric: {}`、起動の後だけなら `on-startup-seconds`)。
- `management/baseline/log-timestamps: true` は、ログに機器のタイムゾーンの日時をミリ秒まで付ける。

### 管理ポートの先のサーバ: `via-out-of-band` (2026-12-30)

NTP・syslog・DNS・SNMP のトラップの送り先のサーバと、`management/access/server-group` に `via-out-of-band: true` と書くと、専用の管理ポート (`device-management/out-of-band`。`enabled: true` が要る) の先にあるサーバとして送る。管理ポートの経路の表の名前 (Cisco の VRF `Mgmt-vrf`、EXOS の `VR-Mgmt`) は機種で決まるので設計書に書かない。

### `layer3-layer/routing-config`

デバイス単位の BGP・OSPF・IS-IS 設定と再配送ポリシーを統合します。BGP では `peer-group` を定義して `neighbor` から参照することでテンプレート化でき、`import-policy`/`export-policy` は `route-policy` リストへの leafref です。L3VPN は `neighbor/address-family` の `vpnv4-unicast`/`vpnv6-unicast` と、VRF ごとのアドレスファミリー `bgp/vrf` で書きます。OSPF の口ごとの認証と受動は `layer3-interface-config/routing` の `ospf-authentication`・`ospf-passive` に書き、`ospf/passive-default: true` にすると、`ospf-passive: false` の口だけが隣接を作ります。セッションの認証 (`auth-secret-ref` = TCP MD5 の鍵の名前。値は書かない)・タイマー (`keepalive-seconds`・`hold-seconds`。両方書く)・BFD (`bfd: true`) は、ピアグループ (メンバー全部に効く) かネイバー (ネイバーの値が勝つ) に書きます。BFD を使う口には `layer3-interface-config/bfd` (送受信の間隔と回数。既定の値なら `bfd: {}`) も書きます。IS-IS は `isis` (NET 必須) に置き、参加するインタフェースは `layer3-interface-config/routing/isis-enabled` で指定します。SRv6 (独立モジュール `iida-network-srv6`) は `routing-config/srv6` に augment され、ロケーターと、IS-IS・BGP がそれぞれ使うロケーターを持ちます (例 `examples/sample_srv6_lab.yaml`)。

OSPF は IPv4 と IPv6 で別のプロセスです。`ospf` は OSPFv2 (IPv4)、`ospfv3` は OSPFv3 (IPv6 ユニキャスト)。IPv6 の経路を OSPF で配るには、`routing-config` に `ospfv3` (`process-id`・`area[]`・任意の `passive-default`) と `router-id` (IPv4 のアドレスを 1 つも持たない機器でも要る) を書き、参加する口の `layer3-interface-config/routing` に `ospfv3-area` (任意で `ospfv3-passive`・`ospfv3-cost`) を書きます。参加する口には IPv6 のアドレスが要ります。

### `layer3-layer/vrf`

VRF を定義します。ルートターゲット (`route-target-import`/`route-target-export`) とアドレスファミリーはネットワーク全体で 1 つ、ルート識別子 `rd` は VRF を置く機器 (`device[device-id]`) ごとに持ちます。インタフェースは `layer3-interface-config/vrf` で VRF に入れます。

### `sites/overlay` の `ipsec` と `tunnel`

サイト間の IPsec VPN (ルートベース・IKEv2・事前共有鍵) を、`type: ipsec` のオーバーレイに書きます。暗号の組・寿命・DPD は
オーバーレイに 1 つだけ書き、両端の機器へ同じ値を配ります。鍵は名前 (`secret-ref`) だけを書き、値は書きません。どの機器の間に張るかは
`topology` と `member/edge` から、どの口から張るかは `underlay` の網につながる回線の端点 (`circuit/endpoint`) から求めます。
トンネルの口は `physical-layer/device/interface` には書かず、`tunnel[]` の `a`・`b` に名前とアドレスを書きます。その名前は、
`layer3-interface-config` (ルーティングだけ。アドレスは書かない) とファイアウォールの `security/zone` から参照できます。`tunnel[]` に
無い組は `address-pool` から /30 を順に切り出します。メンバーを足すと順番が変わることがあるので、運用に入る網では `tunnel[]` に書いて
固定してください (例 `examples/sample_ipsec_cisco.yaml`・`examples/sample_ipsec_fortigate.yaml`)。
アドレスが DHCP で変わる拠点は、外側の口の `layer3-interface-config` に `dhcp-client: true` と書くだけで、専用の葉はありません (例 `examples/sample_ipsec_dialup.yaml`)。
`a`・`b` の `object-names` は、既に動いている機器での名前 (IKEv2 プロファイルなど) です。取り込んだトンネルを後で変えるときに、名前の付け替え
(作り直し) を起こさないために書きます。新しく作るトンネルでは書きません。`identity` は、アドレスの変わる端が名乗る ID で、無ければ
`<tunnel-id>.<overlay-id>` です。`ipsec` の無いオーバーレイは、
今までどおり構成図と一覧のためだけのものです。

### `management`

管理プレーンを物理・L2・L3 から独立したコンテナとして分離します。グローバル管理 VLAN とデバイス単位の設定 (in-band IP、OOB インタフェース、管理ループバック) を保持します。

### `services`

トポロジーには含まれない、機器が使うネットワークサービス (共通設定) を保持します (サブモジュール `iida-network-model-services`)。NTP と syslog です。`services/ntp`・`services/syslog` は全機器に適用し、`services/device-services[device-id]/ntp`・`.../syslog` があればその機器では全体の指定を置き換えます (presence コンテナなので、空の `ntp: {}` を書くと「その機器は NTP を使わない」になります)。`syslog/severity` は機器が syslog サーバに送る最も低い重大度です (`physical-layer/device/syslog-min-severity` は収集側の相関エンジンが受け取る重大度で、機器の設定ではありません)。

### `design-note` (なぜこうしているかの記録)

モデルの他の部分は「何をどう設定するか」を表します。`design-note` は「なぜそうしたか」(要件・制約・判断) を残すためのもので、後から担当になった人が、前の担当者に聞かずに理由を確かめられるようにします (サブモジュール `iida-network-model-notes`)。**コンフィグの生成には使いません** (インタフェースの `description` は機器のコンフィグに入りますが、`design-note` は入りません)。

presence コンテナで、書くときは `intent` が必須です。

| リーフ | 型 | 必須 | 説明 |
|---|---|---|---|
| `intent` | `string` | ✓ | 理由。要件・制約・判断 (例: 「IP 電話をデータと別の VLAN に分ける。通話品質の優先制御のため」) |
| `decided-by` | `string` | — | 決めた人・チーム・お客様の部署 |
| `decided-on` | `string` (`YYYY-MM-DD`) | — | 決めた日 |
| `change-id` | `string` (パターン `CHG-[0-9]{4}-[0-9]+`) | — | 決めた (最後に変えた) 変更の ID。`iida-network-maintenance` の計画書の `plan-id`。計画書の `reason`・`decision` に詳しい経緯がある |
| `reference` | `string` のリスト | — | 理由の出どころの文書 (要件定義書・設計レビューの議事録・お客様の規程) の名前か URL |

置ける場所: `network-model` そのもの (ネットワーク全体の方針)、`physical-layer` の `device`・`device/interface`・`device/mirror-session`・`physical-connection`、`layer2-layer` の `vlan`・`layer2-interface-config`・`link-aggregation`・`mlag-domain`・`spanning-tree` (と `spanning-tree/device`)・`vtp` (と `vtp/device`)・`multicast-snooping`、`layer3-layer` の `ip-subnet`・`layer3-interface-config`・`vrf`・`static-route`・`static-arp`・`first-hop-redundancy`・`route-policy`・`routing-config` (と `bgp/peer-group`・`bgp/neighbor`・`ospf/area`)・`bgp-session`、`management` と `management/device-management`、`services` と `services/device-services`、独立モジュールの `acl/acl-set`・`qos/policy-set`・`nat/nat-instance`・`routing-config/srv6/locator`。`tools/validate_yang.py` は、それ以外の場所に書かれた `design-note` と、`intent` の無いもの・知らないリーフ・日付と変更の ID の形の誤りをエラーにします。

```yaml
layer2-layer:
  vlan:
    - vlan-id: 20
      name: "VOICE"
      design-note:
        intent: "IP 電話をデータと別の VLAN に分ける。通話品質の優先制御と、電話機の DHCP のオプションを分けるため。"
        decided-by: "情報システム部 ネットワーク担当"
        decided-on: "2026-04-01"
        change-id: "CHG-2026-0100"
```

例: `examples/sample_campus_cisco.yaml` (内容は架空)。

### `design-policy` (テーマごとの方針)

`design-note` は要素 1 つの「なぜ」です。`design-policy` は、要素をまたぐ「なぜ」(例: ゲートウェイの主をコア 2 台に分け、スパニングツリーのルートも同じ機器にそろえる) を、テーマと範囲ごとに 1 つ書きます (サブモジュール `iida-network-model-notes`)。**コンフィグの生成には使いません**。誰がいつ確かめたかはモデルに書きません (configbrain はお客様のリポジトリの `design-doc/confirmations.yaml` に置く)。

| リーフ | 型 | 必須 | 説明 |
|---|---|---|---|
| `theme` | `enumeration` | ✓ (キー) | テーマ: `purpose`・`physical`・`segment`・`gateway-stp`・`routing`・`vrf`・`fabric`・`wan`・`ipsec`・`sdwan`・`edge-protection`・`acl`・`firewall`・`nat`・`qos`・`management`・`numbering` |
| `scope` | `string` | ✓ (キー) | 範囲: `all` / `type:<拠点の型>` / `site:<拠点>`。機器には一番狭いものが当てはまる |
| `choice` | `string` | ✓ | 選んだ方式 |
| `rationale` | `string` | — | 理由 |
| `alternative` | `string` のリスト | — | 見送った案とその理由 |
| `residual-risk` | `string` | — | 残るリスク |
| `expect` | `enumeration` のリスト | — | 方針が成り立つときの設計の形。ツールが設計の値と突き合わせる |
| `reference` | `string` のリスト | — | 理由の出どころ (`Q:<要件の ID>`・`CHG-…`・`design-note <場所>`・文書名) |

`expect` の語 (テーマごと):

| テーマ | 語 | 意味 |
|---|---|---|
| `gateway-stp` | `gateway-redundant` | どのゲートウェイも 2 台以上で冗長にする |
| | `root-aligned` | ゲートウェイの主とスパニングツリーのルートを同じ機器にする |
| | `primary-split` / `primary-single` | ゲートウェイの主を 2 台以上に分ける / 1 台に寄せる |
| | `backup-root-set` | 次にルートになる機器を決めておく |
| | `mode-mst` / `mode-rapid-pvst` | すべてのスイッチを MST / Rapid PVST で動かす |
| `vrf` | `vrf-isolated` | どの VRF どうしも経路を交換しない |
| | `exchange-two-way` | 経路を交換する VRF どうしは、互いに受け取る |
| | `shared-hub` | 経路の交換は、共有の 1 つの VRF との間だけ |
| | `intra-vrf-full` | 2 台以上に置く VRF は、その機器の間で自分の経路を受け取る |
| | `rd-unique` | RD を機器・VRF ごとに違う値にする |

`tools/validate_yang.py` は、知らないテーマ・語、テーマに合わない語、両立しない語 (`/` で並べた 2 つと、`vrf-isolated` と `shared-hub`)、設計書に無い拠点・型、同じキーの重なり、`choice` の無いものをエラーにします。例: `examples/sample_campus_mst.yaml` (内容は架空)。

### `sites` (拠点・拠点の型・地域・WAN の回線)

数百の拠点がある企業網は、少数の標準の設計 (拠点の型) の繰り返しになっていることが多いです。`sites` は、どの拠点がどの型か、どの地域にあるか、どのキャリアの回線でつながっているかを持ち、構成図を段に分けて (型ごとの構想・地域と回線の広域・1 拠点・1 台の周り) 描くことと、一覧に使います (サブモジュール `iida-network-model-sites`)。**コンフィグの生成には使いません**。

| リスト | キー | 主なリーフ |
|---|---|---|
| `region` | `region-id` | `name`、`parent` (親の地域。入れ子にできる)、`description` |
| `site-type` | `type-id` | `name`、`description` (どういう設計か) |
| `site` | `site-id` | `name`、`site-type` (→ `site-type`)、`region` (→ `region`)、`address`、`description` |
| `circuit` | `circuit-id` | `carrier`、`service-type` (internet / ip-vpn / wide-area-ethernet / leased-line / dark-fiber / mobile / other)、`network`、`bandwidth-mbps`、`as-override` (事業者の網が、お客様の AS 番号を置き換えて経路を渡す。点検だけに使う)、`role` (primary / backup)、`contract-id`、`description`、`endpoint[]` |

- 機器は `physical-layer/device/location/site-id` で拠点を指します
- 回線の `endpoint` は収容する拠点 (`site-id`、キー) と、そこで回線をつなぐ機器・インタフェース (`device-id`・`interface-id`、省略可) です。端が 2 つなら拠点どうしの直結 (広域イーサネットの 1 対 1・ダークファイバなど)、1 つならキャリアの網 (インターネット・IP-VPN のサービス) への収容で、そのときは網の名前 `network` が必須です。同じ `network` の回線は、その網でつながります
- `region`・`site-type`・`site`・`circuit` と `sites` そのものに `design-note` を置けます

`tools/validate_yang.py` は次をエラーにします: キーの抜けと重複、参照先の無い `parent`・`site-type`・`region`・回線の端の拠点と機器・インタフェース、地域の親子の輪、端が 1 つで `network` の無い回線、回線の端の機器が別の拠点にあるもの、`sites/site` があるときに一覧に無い機器の `location/site-id`、`floor` の無い `floor-level`、同じ拠点・建物・階で違う `floor-level`。

例: `examples/sample_enterprise_sites.yaml` (5 拠点・4 つの型・入れ子の地域・回線 10 本。本社は B1〜4F。内容は架空)。

### 論理インタフェース (Port-channel / VLAN インタフェース) の書き方

`layer2-interface-config` と `layer3-interface-config` の `interface-id` は `physical-layer/device/interface` への leafref なので、論理インタフェースも `device/interface` に置きます (`port-type: other`)。

- **ポートチャネル**: `link-aggregation` の `lag-id` と同じ名前 (例 `Port-channel1`) のインタフェースを置き、その L2 設定 (`l2-mode: trunk`、`trunk-vlans`、`native-vlan`) を `layer2-interface-config` に書きます。メンバーポートには L2 設定を書きません (ポートチャネルの設定がメンバーに使われます)。
- **SVI**: `Vlan10` のようなインタフェースを置き、アドレスと DHCP リレー先を `layer3-interface-config` に書きます。
- 例: `examples/sample_campus_cisco.yaml` (Catalyst のコア 1 台とフロアスイッチ 2 台。configbrain2 で機器ごとのコンフィグを作る入力の例)

---

## リビジョン履歴

| リビジョン   | 主な変更内容                                                                                                                                                  |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-12-31   | `iida-network-nat` の `dynamic-rule` に `source-acl` (変換する送信元) と `outside-interface` (口のアドレスを使う PAT)、`pool` に `prefix-length`。検証ツールに `nat/nat-instance` の値と参照の検査。例 `examples/sample_nat_router.yaml` |
| 2026-12-31   | OSPFv3 (IPv6 ユニキャスト): `routing-config/ospfv3` (`process-id`・`passive-default`・`area[]`) と、`layer3-interface-config/routing` の `ospfv3-area`・`ospfv3-passive`・`ospfv3-cost`。`routing-config/ospf` は OSPFv2 だけの意味にした。検証ツールに値の検査。例 `examples/sample_campus_ipv6.yaml` |
| 2026-12-31   | `layer2-interface-config` に `qos-binding` (アクセス・トランク・ポートチャネルの QoS)。検証ツールに参照の検査。例 `examples/sample_l3_portchannel.yaml` (L3 のポートチャネルは、前からある `link-aggregation`・`l2-mode: layer3`・`layer3-interface-config` で書く) |
| 2026-12-31   | `layer3-interface-config/routing` に `ospf-bfd` (OSPF がこの口で BFD を使う。間隔と回数は同じ口の `bfd`)。`static-route/reachability` (宛先が ping に答える間だけ使う静的経路)、BGP のピアグループとネイバーに `allow-own-as` (自分の AS 番号の入った経路を受ける回数)、`sites/circuit/as-override`。検証ツールに値の検査。例 `examples/sample_ipsec_backup.yaml`・`examples/sample_ipsec_backup_bgp.yaml`・`examples/sample_ipsec_backup_static.yaml` |
| 2026-12-29   | `design-policy` (テーマと範囲ごとの方針: `choice`・`rationale`・`alternative`・`residual-risk`・`expect`・`reference`) を `network-model` の直下に追加。コンフィグの生成には使わない。検証ツールに `_validate_policies`。例 `examples/sample_campus_mst.yaml` |
| 2026-12-30   | `physical-layer/device` に `system-mtu-bytes`・`interface/mtu-bytes`・`mirror-session`、`layer2-layer/multicast-snooping` (`mld-snooping`・`igmp-querier`)、`layer3-interface-config` に `routing/ospf-cost` (OSPF の口のコスト)・`encapsulation-vlan-id` (サブインタフェース)・`multicast` (`pim-sparse-mode`・`igmp-version`)、`layer3-layer/static-arp`、`routing-config` に `redistribution/address-family`・`ipv6-route-policy` (BGP への IPv6 の経路の再配布)・`ospf/max-metric`・`multicast/rendezvous-point`、`management/baseline/log-timestamps`、NTP・syslog・DNS・トラップの送り先のサーバと `server-group` に `via-out-of-band` (管理ポートの先)。検証ツールに値と参照の検査 |
| 2026-12-29   | BGP のピアグループとネイバーに `auth-secret-ref` (TCP MD5 の鍵の名前)・`keepalive-seconds`・`hold-seconds`・`bfd`・`ebgp-multihop` (直結でない eBGP の相手までの段数)、ピアグループにも `update-source`。`layer3-interface-config/bfd` (`min-tx-ms`・`min-rx-ms`・`multiplier`)。OSPF の口ごとの認証 `layer3-interface-config/routing/ospf-authentication` (`type`・`key-id`・`auth-secret-ref`。鍵の値は書かない) と受動 `ospf-passive`、機器ごとの既定 `routing-config/ospf/passive-default`。ポートの保護に `loop-detection` (ループの検知。`interval-seconds`・`action`)。検証ツールに値の検査 |
| 2026-12-28   | `sites/overlay` に `ipsec` (IKE・ESP の暗号の組、鍵の名前、DPD、トンネルの MTU・MSS、アドレスの元) と `tunnel` (両端の機器・アドレス・トンネルの口)。`layer3-interface-config` とゾーンの口がトンネルの口を参照できる。検証ツールに `_validate_ipsec`。例 `examples/sample_ipsec_cisco.yaml`・`sample_ipsec_fortigate.yaml` |
| 2026-12-24   | `services/snmp/community[]/secret-ref` (コミュニティの値を設計書に書かず、秘密の名前だけを書く。このとき `name` は設計書の中の呼び名)。`trap-receiver[]/address` に IPv6 も書ける。検証ツールに値と重複の検査 |
| 2026-12-23   | `layer3-interface-config/ipv6-ra-suppress` (periodic / all。IPv6 のアドレスのある口でルータの広告 (RA) を止める。書かなければ機器の既定)。検証ツールに値の検査 |
| 2026-12-18   | 独立モジュール `iida-network-evpn` (`evpn-vxlan`: `replication`・`vtep`・`l2vni`) を追加。BGP のネイバーに `route-reflector-client` を追加。検証ツールに VTEP・L2 VNI の照合 (`_validate_evpn`)。例 `examples/sample_evpn_fabric.yaml` (スパイン 2・リーフ 2) |
| 2026-12-19   | `layer3-interface-config/management-access` (インタフェースで受ける機器への管理のアクセス。ping・ssh・https・http・snmp・telnet。FortiGate の allowaccess)・`network-role` (つなぐ網の種類 lan / wan / dmz。FortiGate の role)。検証ツールに選択肢と重なりの検査 |
| 2026-12-19   | `layer3-interface-config/dhcp-client` (IPv4 アドレスを DHCP で受け取る口。FortiGate の set mode dhcp)。検証ツールに IPv4 アドレスとの両立の検査 |
| 2026-12-19   | `iida-network-number`: 種類ごとの policy の `version` と拠点の値 `number-policy-version` (古い版のまま残す拠点)。検証ツールに版の範囲の検査 |
| 2026-12-19   | 独立モジュール `iida-network-number` (`number-plan`: 重なると困る番号の種類ごとのポリシー `policy` (range と usage・rule same-as-vlan / vlan-offset / loopback0・asn の scope・ledger) と台帳 `allocation` (kind・value・site・owner))。検証ツールに形の検査 (`_validate_number_plan`)。例 `examples/sample_number_policy.yaml` |
| 2026-12-19   | `iida-network-address`: 拠点の値 `address-policy-version` (ポリシーの版を上げたとき、古い版のまま残す拠点にその版を書く)。検証ツールに版の範囲の検査 |
| 2026-12-19   | routing-config/bgp に `network` (広告する経路) と `aggregate` (集約経路・summary-only)。`iida-network-address` に `advertisement-exception` (ブロックより長いマスクの広告の例外: prefix・site・via の回線・理由)。検証ツールに形の検査。例 `examples/sample_address_policy_dc.yaml` |
| 2026-12-19   | `iida-network-address` に part の `assign` (rule: 機器ごとのループバック・リンクごとの /31 など、機器名の番号と役割の始まり・小さい方の側 / on-demand: 人が払い出す長さ) と台帳 `allocation` (prefix・site・part・owner)。検証ツールに assign の形と台帳の照合。例 `examples/sample_address_policy_dc.yaml` |
| 2026-12-19   | `iida-network-address` の usage に `gateway` (部分の既定のゲートウェイ = 役割の範囲の n 番目)。検証ツールに n が範囲の数を超えないことの照合 |
| 2026-12-19   | 独立モジュール `iida-network-address` (`address-plan/policy`: 拠点の型ごとのブロックの長さ・決まった切り方 `part`・用途の範囲 `usage`)。検証ツールに部分の重なり・ブロックへの収まり・範囲の重なりと部分への収まり・型ごとに 1 つ・拠点の `address-block` の書き方の照合 (`_validate_address_plan`)。例 `examples/sample_address_policy.yaml` (型紙 `templates/branch-warehouse.yaml`) |
| 2026-12-19   | `iida-network-evpn` に段階 2 (対称 IRB): `anycast-gateway-mac`、`l3vni` (vrf・vni・コアの vlan-id)、`l2vni` の `vrf`・`gateway` (IPv4)。検証ツールに L3 VNI・ゲートウェイの照合。例 `examples/sample_evpn_irb.yaml` |
| 2026-12-13   | サブモジュール `iida-network-model-sites` (`sites`: 地域 `region`・拠点の型 `site-type`・拠点 `site`・WAN の回線 `circuit`) を追加。機器の `location` に `floor`・`floor-level` を足し、`room` を階の中の部屋にし、`site-id` を `sites/site` への leafref (`require-instance false`) にした。構成図と一覧のためのもので、コンフィグの生成には使わない |
| 2026-12-12   | サブモジュール `iida-network-model-notes` (`design-note`: なぜこうしているかの記録。`intent`・`decided-by`・`decided-on`・`change-id`・`reference`) を追加し、ネットワーク全体と主な要素 (機器・インタフェース・接続・VLAN・L2 / L3 のインタフェースの設定・リンクアグリゲーション・サブネット・VRF・静的経路・FHRP・ルートポリシー・ルーティングのプロセス・BGP のピアグループとネイバー・OSPF のエリア・BGP のセッション・管理・サービス) と、独立モジュール (acl・qos・nat・srv6) の要素に置けるようにした。コンフィグの生成には使わない |
| 2026-12-09   | `layer3-layer/vrf` (RT と機器ごとの RD) と `layer3-interface-config/vrf`、`routing-config/isis` (NET・is-type・アドレスファミリー) とインタフェースの IS-IS (`routing/isis-enabled`・`isis-network-type`・`isis-metric`)、BGP の `neighbor/update-source`・`vpnv4-unicast`/`vpnv6-unicast`・VRF のアドレスファミリー (`bgp/vrf`)、独立モジュール `iida-network-srv6` (ロケーター・encapsulation の送信元・IS-IS / BGP が使うロケーター) を追加。`management/device-management/out-of-band/gateway` (OOB 管理のデフォルトゲートウェイ)、`services/syslog` と `services/device-services/syslog` (syslog サーバと送る重大度) を追加 |
| 2026-12-08   | `layer2-interface-config/voice-vlan`、`layer3-interface-config/dhcp-relay-address`、`services` サブモジュール (全体・機器ごとの NTP サーバ) を追加。`bgp-session/endpoint/device-id` の leafref のパスの誤りを修正 (pyang --strict が通るように) |
| 2026-07-17   | IPv6 対応 (`inet:ip-address`/`ip-prefix` へ一般化)、LAG/MLAG 追加、VRRP/HSRP/GLBP 追加、BGP/OSPF/再配送追加、`management` コンテナ追加、`port-type` ラベル修正 |
| 2026-07-01   | `device` に `asn`/`loopback` 追加、`interface` に `ip-address` 追加、`physical-connection` エンドポイントをリスト化 (IP CLOS 対応)                             |
| 2023-11-20   | 初版 (OpenConfig 的構造を参考に作成)                                                                                                                          |

---

## モジュール分割計画 (Modularization Plan)

### 背景

現状の `iida-network-model.yang`（892行）は単一ファイルに全定義が集約されており、
ACL・QoS・NAT など新機能を追加するたびに可読性とメンテナンス性が低下する。
YANG 1.1 の **サブモジュール** と **独立モジュール＋augment** を組み合わせ、
必要な機能だけを選択的に取り込める構造へ移行する。

---

### 設計方針

YANG の分割メカニズムを用途別に使い分ける。

| メカニズム | キーワード | 名前空間 | 適用基準 |
|---|---|---|---|
| **サブモジュール** | `belongs-to` / `include` | 共有（親と同一） | コアトポロジーの一部。leafref が他層と相互依存する定義 |
| **独立モジュール** | `import` / `augment` | 独立 | オプション機能。プロジェクトによって使ったり使わなかったりするポリシー・サービス定義 |

---

### ファイル構成（移行後）

```
yang/
├── iida-network-model.yang              # メインモジュール（include 宣言と top-level container のみ）
│
├── # ── サブモジュール（belongs-to iida-network-model）────────────────
├── iida-network-model-physical.yang     # 物理層: device, interface, physical-connection
├── iida-network-model-l2.yang           # L2: vlan, link-aggregation, layer2-interface-config
├── iida-network-model-l3.yang           # L3: ip-subnet, layer3-interface-config, routing-config,
│                                        #     host-config, static-route, first-hop-redundancy, route-policy,
│                                        #     vrf (routing-config に isis・bgp の VPN)
├── iida-network-model-mgmt.yang         # 管理プレーン: management-vlan, device-management, OOB
│
└── # ── 独立モジュール（augment でコアモデルへ拡張）─────────────────
    iida-network-acl.yang                # ACL: アクセスリスト・通信フィルタ（任意）
    iida-network-qos.yang                # QoS: 帯域制御・ポリシーマップ（任意）
    iida-network-nat.yang                # NAT: アドレス変換・PAT（任意）
    iida-network-srv6.yang               # SRv6: ロケーター・encapsulation・IS-IS / BGP のロケーター（任意）
    iida-network-security.yang           # ファイアウォール: ゾーン・オブジェクト・順番のある規則（任意）
    iida-network-evpn.yang               # EVPN VXLAN: VTEP と VLAN ごとの L2 VNI（任意。シンプルなオーバーレイ）
    iida-network-address.yang            # アドレスポリシー: 拠点のブロックの長さ・決まった切り方・用途の範囲（任意）
    iida-network-number.yang             # 番号ポリシー: 重なると困る番号の範囲・規則・台帳（任意）
```

---

### 各ファイルの責務と augment ターゲット

#### サブモジュール

| ファイル | 主な定義 | leafref の参照先 |
|---|---|---|
| `iida-network-model-physical.yang` | `grouping device-identification`, `grouping interface-identification`, `physical-layer` container | — |
| `iida-network-model-l2.yang` | `layer2-layer` container (vlan, link-aggregation, layer2-interface-config) | `physical-layer/device` |
| `iida-network-model-l3.yang` | `layer3-layer` container (ip-subnet, routing-config, route-policy, FHR, static-route) | `physical-layer/device`, `layer2-layer/vlan` |
| `iida-network-model-mgmt.yang` | `management` container | `physical-layer/device`, `layer2-layer/vlan` |

#### 独立モジュール

| ファイル | augment ターゲット | 主な定義 |
|---|---|---|
| `iida-network-acl.yang` | `.../layer3-interface-config` | ACL 名・ACE（permit/deny、src/dst prefix、プロトコル）、ingress/egress 適用 |
| `iida-network-qos.yang` | `.../layer3-interface-config`, `.../device` | ポリシーマップ、クラスマップ、シェーピング/ポリシング、マーキング |
| `iida-network-nat.yang` | `.../device`, `.../layer3-interface-config` | NAT プール (任意の `prefix-length`)、スタティック NAT、ダイナミック NAT (対象の送信元は `source-acl` = `acl/acl-set` の名前。変換先は `pool-name` か、口のアドレスを共有する `outside-interface` のどちらか)、PAT (`overload`)、inside/outside 指定。例 `examples/sample_nat_router.yaml` |
| `iida-network-security.yang` | `/network-model` (security) | ゾーン (機器ごとのインタフェース)、アドレス (subnet / range / fqdn) とグループ、サービス (tcp / udp のポート・icmp) とグループ、機器ごとの規則 (sequence の順。from / to ゾーン・送信元・宛先・サービス・allow / deny・ログ・送信元 NAT と IP プール・任意のアプリケーション)、宛先 NAT の VIP (任意のポートの転送。規則の宛先に書く) と IP プール (2026-12-19)。オブジェクトは網全体で共有し、機器は規則が使うものだけを作る。ACL (インタフェースに付く・オブジェクトを持たない) とは分ける |
| `iida-network-evpn.yang` | `/network-model` (evpn-vxlan) | IP CLOS のシンプルなオーバーレイ: BUM の運び方 (`replication`: ingress)、VTEP になる機器 (`vtep`。送り元は device の loopback)、VLAN ごとの L2 VNI (`l2vni`: vlan-id・vni・evi。evi を書かなければ VLAN ID。分散エニーキャストゲートウェイは `vrf`・`gateway`)、対称 IRB の VRF ごとの L3 VNI (`l3vni`: vrf・vni・コアの vlan-id) とゲートウェイの MAC (`anycast-gateway-mac`)。VRF の RT・RD は `layer3-layer/vrf`、BGP は `routing-config/bgp/vrf`。オーバーレイの BGP は `routing-config/bgp` のネイバー (`address-family: [l2vpn-evpn]`・`update-source`・`route-reflector-client`) |
| `iida-network-address.yang` | `/network-model` (address-plan) | アドレスポリシー (`policy`): 当てはまる拠点の型 (`applies-to/site-type`。型ごとに 1 つ)、拠点のブロックの長さ (`block-length`。ブロックは拠点の値 `address-block`)、外への広告 (`advertise: block`)、ブロックの中の決まった切り方 (`part`: name・length・position・usage)、部分の中の用途の範囲 (`usage/range`: role = network-device / client / server / reserved、部分の先頭からの位置 from..to。`gateway` は役割の n 番目) か付け方 (`assign`: rule = 機器ごと・リンクごと / on-demand = 人が払い出す)、版 (`version`)、払い出しの台帳 (`allocation`)、長いマスクの広告の例外 (`advertisement-exception`)。設計書は値を直に書き、ツールがポリシーと照合する。意図した例外は design-note の reference に `P:<policy-id>` |
| `iida-network-srv6.yang` | `.../layer3-layer/routing-config` | SRv6 のロケーター (uSID f3216)、encapsulation の送信元アドレス、IS-IS が広告するロケーター・BGP が L3VPN の SID を割り当てるロケーター |

---

### 実装ステップ

#### Phase 1 — 既存モデルのサブモジュール分割（リファクタリング）

1. `iida-network-model-physical.yang` を作成し、`grouping` 定義と `physical-layer` container を移動
2. `iida-network-model-l2.yang` を作成し、`layer2-layer` container を移動
3. `iida-network-model-l3.yang` を作成し、`layer3-layer` container を移動
4. `iida-network-model-mgmt.yang` を作成し、`management` container を移動
5. メインモジュールを `include` 宣言と空の `network-model` container のみに精簡
6. `pyang --strict` で全サブモジュールを一括検証しエラーがないことを確認

> **注意**: サブモジュール間の leafref はサブモジュールが import なしに親モジュールのスコープを共有するため、
> パスの書き方は変わらない。

#### Phase 2 — 独立拡張モジュールの新規作成

1. `iida-network-acl.yang` を作成（ACL 定義 + `augment` でインタフェースに適用ポイントを追加）
2. `iida-network-qos.yang` を作成（QoS ポリシー + `augment`）
3. `iida-network-nat.yang` を作成（NAT プール/エントリ + `augment`）
4. 各モジュールを単体・組み合わせで `pyang` 検証

---

### 検証コマンド（移行後）

```bash
# -p yang でサブモジュールの検索パスを指定する（必須）

# コアのみ
python3 -m pyang --strict -p yang yang/iida-network-model.yang

# ACL 拡張込み
python3 -m pyang --strict -p yang yang/iida-network-model.yang yang/iida-network-acl.yang

# 全モジュール一括
python3 -m pyang --strict -p yang yang/iida-network-model.yang \
    yang/iida-network-acl.yang \
    yang/iida-network-qos.yang \
    yang/iida-network-nat.yang \
    yang/iida-network-srv6.yang \
    yang/iida-network-security.yang \
    yang/iida-network-evpn.yang \
    yang/iida-network-address.yang

# ツリー表示（全モジュール展開）
python3 -m pyang -f tree -p yang yang/iida-network-model.yang \
    yang/iida-network-acl.yang \
    yang/iida-network-qos.yang \
    yang/iida-network-nat.yang \
    yang/iida-network-srv6.yang \
    yang/iida-network-security.yang \
    yang/iida-network-evpn.yang \
    yang/iida-network-address.yang
```

---

### 進捗管理

凡例: `[ ]` TODO / `[~]` IN-PROGRESS / `[x]` DONE

#### Phase 1 — サブモジュール分割

| # | タスク | 状態 |
|---|---|---|
| 1-1 | `iida-network-model-physical.yang` 作成（grouping + physical-layer） | [x] |
| 1-2 | `iida-network-model-l2.yang` 作成（layer2-layer） | [x] |
| 1-3 | `iida-network-model-l3.yang` 作成（layer3-layer） | [x] |
| 1-4 | `iida-network-model-mgmt.yang` 作成（management） | [x] |
| 1-5 | メインモジュールを include 宣言のみに精簡 | [x] |
| 1-6 | `pyang --strict` で全サブモジュール検証 | [x] |

#### Phase 2 — 独立拡張モジュール

| # | タスク | 状態 |
|---|---|---|
| 2-1 | `iida-network-acl.yang` 作成（ACL + augment） | [x] |
| 2-2 | `iida-network-qos.yang` 作成（QoS + augment） | [x] |
| 2-3 | `iida-network-nat.yang` 作成（NAT + augment） | [x] |
| 2-4 | 各拡張モジュールの pyang 検証 | [x] |
| 2-5 | `iida-network-srv6.yang` 作成（SRv6 + augment） | [x] |

---

## 改善計画 (Improvement Plan) — 進捗管理

企業向けネットワークの「構成定義」と「運用管理」を充足させるための優先度★★★の追加項目。着手時にステータスを更新すること。

凡例: `[ ]` TODO / `[~]` IN-PROGRESS / `[x]` DONE

### 構成定義 (Design)

| # | 項目 | 状態 | 説明 |
|---|------|------|------|
| 1 | IPv6 対応 | [x] | `inet:ipv4-*` を `inet:ip-address`/`inet:ip-prefix` へ一般化し、`prefix-length` を 0..128 へ拡張。デュアルスタックを表現可能にした。 |
| 2 | 冗長化 (Redundancy) | [x] | ゲートウェイ冗長 (VRRP/HSRP/GLBP) を `layer3-layer/first-hop-redundancy`、リンク集約 (LAG/LACP, MLAG) を `layer2-layer/link-aggregation` として追加した。 |
| 3 | ダイナミックルーティング (Dynamic Routing) | [x] | `layer3-layer` に `routing-config` (BGP ネイバー/ピアグループ/アドレスファミリ、OSPF エリア、再配送) と再利用可能な `route-policy` を追加した。 |

### 運用管理 (Operations)

| # | 項目 | 状態 | 説明 |
|---|------|------|------|
| 4 | 管理系設定 (Management) | [x] | `network-model/management` を新設。管理 VLAN、デバイス別の管理 IP/ゲートウェイ、In-band 管理 IF、管理用ループバック、Out-of-Band 管理を追加した。 |
| 5 | 監視・テレメトリ (Monitoring / Telemetry) | [ ] | SNMP (community/v3)、Syslog 宛先、NetFlow/sFlow、ストリーミングテレメトリ。 |
| 6 | AAA / アクセス管理 | [ ] | TACACS+/RADIUS サーバ、ローカルユーザ、権限レベル。 |
| 7 | 運用状態 (Operational State / state data) | [ ] | `admin-status`/`oper-status` など `config false` データ。現状は明示的に割愛しているため運用管理向けに追加する。 |

### フィジカルレイヤー強化 (Physical Layer Enhancements)

| # | 項目 | 状態 | 対象 | 説明 |
|---|------|------|------|------|
| 8  | `serial-number` | 外した | device | 2026-12-26 に外した。シリアルは実機から観測する値で、故障交換で変わる。設計書には書かず、モデルの外に記録する (configbrain はお客様のリポジトリの `devices/<機器>/inventory.yaml`)。 |
| 9  | `role` | [x] | device | spine/leaf/core/distribution/access/border/oob など運用上の役割。`device-type` より細粒度のファブリック役割を表現する。 |
| 10 | `location` 構造化 | [x] | device | `site-id`/`building`/`room`/`rack-id`/`rack-unit` に分割。2026-12-13 に `floor`/`floor-level` を追加。 |
| 11 | `install-date` / `end-of-life-date` | [x] | device | ライフサイクル管理用。 |
| 12 | `hw-revision` | [x] | device | 同モデル内のハードウェアリビジョン差異を記録する。 |
| 13 | `connector-type` | [ ] | interface | RJ45/SFP/SFP+/QSFP28/QSFP-DD などコネクタ形状。`port-type` と直交する。 |
| 14 | `mtu` | [ ] | interface | ジャンボフレーム等の MTU 設定値。 |
| 15 | `transceiver` コンテナ | [ ] | interface | vendor/part-number/wavelength-nm など光トランシーバ情報。 |
| 16 | `auto-negotiate` / `duplex` | [ ] | interface | 速度・デュプレックス交渉設定。 |
| 17 | `fec-mode` | [ ] | interface | 25G 以上の高速ポート向け Forward Error Correction モード。 |
| 18 | `breakout-mode` | [ ] | interface | QSFP28 の 4x25G 等ブレイクアウト構成。 |
| 19 | `circuit-id` | [x] | sites/circuit | WAN リンクの通信事業者回線番号。2026-12-13 に `sites/circuit` (回線の一覧。`contract-id` が回線番号) として追加。 |
| 20 | `connection-type` | [ ] | physical-connection | direct/patch-panel/cross-connect/wan など接続経路種別。 |
| 21 | `tx-power-dbm` / `rx-power-dbm` | [ ] | physical-connection | 光リンクの設計値・疎通確認用の光学特性。 |

<br><br>

---

<br><br>

# iida-network-maintenance YANG モデル解説

topology-syslogのために作成したYANGモデルです。

topology-syslogでは、受信したSYSLOGメッセージが作業計画に則って受信することが期待されるものであれば、インシデントを自動クローズします。

<br>

## 概要

`iida-network-maintenance.yang` は、ネットワーク保守作業の**変更申請（Change Request）**を YANG 1.1 で表現するデータモデルです。
メンテナンス時間帯・対象機器・期待される SYSLOG パターンを定義し、`topology-syslog` の相関エンジンが計画的な作業に起因するインシデントを**自動クローズ**する際の判定根拠として使用します。

- **Namespace**: `urn:iida:params:xml:ns:yang:iida-network-maintenance`
- **Prefix**: `nmaint`
- **YANG バージョン**: 1.1
- **検証コマンド**: `python3 -m pyang --strict -p yang yang/iida-network-maintenance.yang`

### 依存モジュール

| モジュール | prefix | 用途 |
|---|---|---|
| `ietf-yang-types` | `yang` | `date-and-time`（スケジュール時刻の型） |

---

## モジュール構造

```
module: iida-network-maintenance
  +--rw maintenance-plans
     +--rw plan* [plan-id]
        +--rw plan-id                    string
        +--rw title                      string
        +--rw description?               string
        +--rw scheduled-start            yang:date-and-time
        +--rw scheduled-end              yang:date-and-time
        +--rw status?                    enumeration
        +--rw reason?                    string
        +--rw requested-by?              string
        +--rw decision* [topic]
        |  +--rw topic          string
        |  +--rw choice         string
        |  +--rw alternative*   string
        |  +--rw rationale?     string
        |  +--rw decided-by?    string
        |  +--rw decided-on?    string
        +--rw created-by?                string
        +--rw risk-level?                enumeration
        +--rw affected-device* [device-id]
        |  +--rw device-id    string
        |  +--rw scope?       enumeration
        |  +--rw note?        string
        +--rw expected-syslog-pattern*   string
```

---

## 主要リーフの説明

### `plan`（キー: `plan-id`）

1 ファイルに複数の計画を記述できます。1 ファイル = 1 変更申請として管理することを推奨します。

| リーフ | 型 | 必須 | 説明 |
|---|---|---|---|
| `plan-id` | `string` (パターン `CHG-[0-9]{4}-[0-9]+`) | ✓ | 変更申請 ID（例: `CHG-2026-0001`） |
| `title` | `string` | ✓ | 作業の概要タイトル |
| `description` | `string` | — | 手順・影響範囲などの詳細説明 |
| `scheduled-start` | `yang:date-and-time` | ✓ | 作業開始予定時刻（RFC 3339、タイムゾーン付き） |
| `scheduled-end` | `yang:date-and-time` | ✓ | 作業終了予定時刻（RFC 3339、タイムゾーン付き） |
| `status` | `enumeration` | — | ライフサイクル状態（後述）。デフォルト: `planned` |
| `reason` | `string` | — | なぜ変えるか（依頼の背景・障害・監査の指摘・制約）。`description` は「何をするか」、`reason` は「なぜするか」 |
| `requested-by` | `string` | — | 依頼した人・部署（お客様の部署・社内のチーム） |
| `decision` | リスト（キー: `topic`） | — | 計画のときに決めたこと（後述） |
| `created-by` | `string` | — | 作成者の名前または ID |
| `risk-level` | `enumeration` | — | 影響度（`low` / `medium` / `high`）。デフォルト: `medium` |

`reason`・`requested-by`・`decision` は、後から担当になった人が「なぜこう変えたか」を前の担当者に聞かずに確かめるための記録です。`iida-network-model` の要素の `design-note/change-id` からこの計画を指せます。

#### `decision`（キー: `topic`）

| リーフ | 型 | 必須 | 説明 |
|---|---|---|---|
| `topic` | `string` | ✓ | 何を決める必要があったか（例: 「評価用の席の VLAN」） |
| `choice` | `string` | ✓ | 選んだもの |
| `alternative` | `string` のリスト | — | 検討して選ばなかった案 |
| `rationale` | `string` | — | 選んだ理由（選ばなかった理由） |
| `decided-by` | `string` | — | 決めた人 |
| `decided-on` | `string`（`YYYY-MM-DD`） | — | 決めた日 |

`examples/CHG-2026-0001.yaml` に書き方の見本があります（内容は架空。下の「使い方の例」の例 1 は抑制の見本なので、この欄を省いています）。

#### `status` の値

| 値 | 意味 |
|---|---|
| `planned` | 計画済み・未着手（デフォルト） |
| `in-progress` | 作業中 |
| `completed` | 正常完了 |
| `cancelled` | 実施取消 |

> **自動抑制が有効な状態**: `planned` および `in-progress` のみ。`completed` / `cancelled` の計画は抑制対象外です。

### `affected-device`（キー: `device-id`）

計画時間帯に SYSLOG を発出すると予想される機器を列挙します。
`device-id` は `iida-network-model` の `physical-layer/device/device-id` と一致させてください。

| リーフ | 型 | 説明 |
|---|---|---|
| `device-id` | `string` | 機器識別子（`yang_topology.yaml` の `device-id` と一致させる） |
| `scope` | `enumeration` | 抑制範囲（後述）。デフォルト: `device-only` |
| `note` | `string` | この機器に対して行う具体的な作業の補足メモ |

#### `scope` の値

| 値 | 抑制対象 |
|---|---|
| `device-only` | この機器からのイベントのみ |
| `including-links` | この機器 ＋ 直接隣接ノード（リンクフラップが隣接装置にも波及する場合） |
| `including-downstream` | この機器 ＋ トポロジーグラフ上の全下流ノード（Spine 停止で Leaf が連鎖する場合） |

### `expected-syslog-pattern`

Python 互換の正規表現パターンを複数列挙できます（`leaf-list`）。

| 設定 | 動作 |
|---|---|
| **省略**（未設定） | `affected-device` に列挙した機器からの**すべての** SYSLOG を抑制 |
| **1 件以上指定** | `primary_event` がいずれかのパターンに**一致するものだけ**抑制。それ以外（例: CPU 警告）は通常どおりインシデント生成 |

---

## pyang ツリー出力

```bash
python3 -m pyang -f tree -p yang yang/iida-network-maintenance.yang
```

---

## 使い方の例

メンテナンス計画は `configs/maintenance/` ディレクトリに YAML ファイルとして配置します。
`MAINTENANCE_DIR=configs/maintenance` を設定すると、`topology-syslog` が起動時および変更検知時に自動ロードします。

### 例 1 — Spine ファームウェアアップグレード（`expected-syslog-pattern` 省略）

Spine1 のリロードに伴うすべての SYSLOG を抑制します。
`scope: including-links` により Spine1 本体だけでなく、直接リンクを持つ Leaf 側のイベントも抑制対象に含めています。

```yaml
# configs/maintenance/CHG-2026-0001.yaml
maintenance-plans:
  plan:
    - plan-id: "CHG-2026-0001"
      title: "Spine1 IOS-XE ファームウェアアップグレード"
      description: |
        Spine1 のファームウェアを 17.09.04 → 17.12.02 へアップグレードする。
        install activate によりリロードが発生し、BGP セッションが一時断となる。
      scheduled-start: "2026-08-25T02:00:00+09:00"
      scheduled-end:   "2026-08-25T04:00:00+09:00"
      status: planned
      created-by: "iida"
      risk-level: high

      affected-device:
        - device-id: "Spine1"
          scope: including-links      # Spine1 + 直接隣接リンクを抑制
          note: "install activate でリロード発生。"
        - device-id: "Leaf1"
          scope: device-only
          note: "Spine1 向け eBGP セッション断 (ADJCHG) が発生する。"
        - device-id: "Leaf2"
          scope: device-only
        - device-id: "Leaf3"
          scope: device-only

      # expected-syslog-pattern 省略 → 上記機器からのすべての syslog を抑制
```

**自動クローズの判定フロー:**

```
t=02:30 (作業中)
  Spine1 → "%LINK-3-UPDOWN: Interface GE0/0 down"
  Leaf1  → "%BGP-5-ADJCHG: neighbor 10.0.0.1 Down"

  MaintenanceChecker.find_active_plan(incident) の判定:
    ✓ scheduled-start(02:00) ≤ now(02:30) ≤ scheduled-end(04:00)
    ✓ status = planned（有効な状態）
    ✓ root_cause_node "Spine1" が affected-device に含まれる
    ✓ expected-syslog-pattern 未指定 → パターン照合スキップ

  → incident.status = "CLOSED" / incident.maintenance_plan_id = "CHG-2026-0001"
```

---

### 例 2 — 光トランシーバー交換（`expected-syslog-pattern` 指定）

CPU 警告など**無関係な SYSLOG はインシデントとして残し**、リンク系イベントのみ抑制します。

```yaml
# configs/maintenance/CHG-2026-0002.yaml
maintenance-plans:
  plan:
    - plan-id: "CHG-2026-0002"
      title: "Leaf2 光トランシーバー交換 (GigabitEthernet0/1)"
      description: |
        Leaf2 の GigabitEthernet0/1 (Spine1 向け上流リンク) の SFP+ を交換する。
        交換手順でリンクダウン/アップが数回発生するが、Spine2 経由で迂回するためサービス影響なし。
      scheduled-start: "2026-08-26T10:00:00+09:00"
      scheduled-end:   "2026-08-26T11:00:00+09:00"
      status: planned
      created-by: "iida"
      risk-level: low

      affected-device:
        - device-id: "Leaf2"
          scope: device-only
          note: "GigabitEthernet0/1 の SFP+ 交換。インタフェースの up/down が数回発生する。"
        - device-id: "Spine1"
          scope: device-only
          note: "Leaf2 向けリンクダウン検知が発生する。"

      # リンク系のイベントのみ抑制。CPU/メモリ警告などは通常どおりインシデントになる
      expected-syslog-pattern:
        - '%LINEPROTO-5-UPDOWN'
        - '%LINK-3-UPDOWN'
        - '%BGP-5-ADJCHG'
        - 'Interface GigabitEthernet0/1.*changed state'
```

**パターン照合の効果:**

| 受信 SYSLOG | パターン一致 | 結果 |
|---|---|---|
| `%LINK-3-UPDOWN: Interface GE0/1 down` | ✓ `%LINK-3-UPDOWN` | `CLOSED`（抑制） |
| `%BGP-5-ADJCHG: neighbor 10.0.0.12 Down` | ✓ `%BGP-5-ADJCHG` | `CLOSED`（抑制） |
| `%SYS-3-CPUHOG: task ran too long` | ✗ 一致なし | `OPEN`（インシデント生成） |

---

### 例 3 — 1 ファイルに複数計画を定義

1 つの YAML ファイルに複数の `plan` エントリを列挙できます。

```yaml
maintenance-plans:
  plan:
    - plan-id: "CHG-2026-0003"
      title: "深夜定期メンテナンス — Spine1 ACL 更新"
      scheduled-start: "2026-08-27T01:00:00+09:00"
      scheduled-end:   "2026-08-27T02:00:00+09:00"
      status: planned
      risk-level: low
      affected-device:
        - device-id: "Spine1"
          scope: device-only
      expected-syslog-pattern:
        - '%SYS-5-CONFIG_I'
        - '%SEC-6-IPACCESSLOGP'

    - plan-id: "CHG-2026-0004"
      title: "深夜定期メンテナンス — Spine2 ACL 更新"
      scheduled-start: "2026-08-27T02:00:00+09:00"
      scheduled-end:   "2026-08-27T03:00:00+09:00"
      status: planned
      risk-level: low
      affected-device:
        - device-id: "Spine2"
          scope: device-only
      expected-syslog-pattern:
        - '%SYS-5-CONFIG_I'
        - '%SEC-6-IPACCESSLOGP'
```

---

## ホットリロード

`MaintenanceChecker` はファイルの `mtime` を監視しており、変更を検知した次のタイムウィンドウのフラッシュ時に自動で再読み込みします。**サーバーを再起動せずに計画の追加・修正が即時反映**されます。

```bash
# 作業開始時に status を更新する（サーバー再起動不要）
sed -i 's/status: planned/status: in-progress/' configs/maintenance/CHG-2026-0001.yaml

# 作業完了後
sed -i 's/status: in-progress/status: completed/' configs/maintenance/CHG-2026-0001.yaml
```

---

## ファイル取り込みモード（`-i`）との組み合わせ

過去ログを分析する場合も、インシデントのタイムスタンプをもとにメンテナンス計画が適用されます。

```bash
MAINTENANCE_DIR=configs/maintenance \
TOPOLOGY_PATH=configs/clos/yang_topology.yaml \
topology-syslog -i /var/log/network-syslog.txt
```

`window_at`（ウィンドウ内の最小タイムスタンプ）を基準に `find_active_plan` を呼び出すため、**過去ログを再解析しても当時のメンテナンス計画が正しく適用**されます。

---

## リビジョン履歴

| リビジョン | 主な変更内容 |
|---|---|
| 2026-08-24 | 初版 |
| 2026-12-12 | なぜ変えるかの記録 `reason`・`requested-by`・`decision`（`topic`・`choice`・`alternative`・`rationale`・`decided-by`・`decided-on`）を追加 |
| 2026-12-09   | インタフェースの IS-IS の隣接のレベル `routing/isis-circuit-type` (level-1 / level-1-2 / level-2-only) を追加 |
| 2026-12-26   | `management/access/server-group` (RADIUS・TACACS+ のサーバのグループ。名前・`type`・`source-interface`・`server[]` = 名前・アドレス・`secret-ref`・`auth-port`・`acct-port`)。`login-authentication`・`exec-authorization` はグループの名前を書く。共有鍵の値は書かない。名前でなく枠 (primary / secondary) でサーバを持つ機種は、並びの順を枠にする |
| 2026-12-26   | `layer2-layer/port-protection/dot1x/unauthenticated-vlan` (認証前の端末を入れる VLAN。これが無いと 802.1X を有効にできない機種で要る。口は入れない)。`dot1x/radius-group` は `management/access/server-group` (radius) の名前 |
