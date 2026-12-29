# iida-network-model

ネットワークの構成定義と運用管理を表現する YANG 1.1 データモデルです。

物理層・レイヤ2・レイヤ3・管理プレーンをカバーし、IPv4/IPv6 デュアルスタック、リンク冗長化、ダイナミックルーティングを統合的に記述できます。

YANGモデルの詳細は [docs/README.yang.md](docs/README.yang.md) を参照してください。

<br><br>

## ディレクトリ構成

```
iida-network-model/
├── iida-network-model.yang          # メインモジュール
├── iida-network-model-physical.yang
├── iida-network-model-l2.yang
├── iida-network-model-l3.yang
├── iida-network-model-mgmt.yang
├── iida-network-model-services.yang  # NTP などのサービス (共通設定)
├── iida-network-model-notes.yang     # design-note (なぜこうしているかの記録)・design-policy (テーマごとの方針)。コンフィグには使わない
├── iida-network-model-sites.yang     # 拠点・拠点の型・地域・WAN の回線・オーバーレイ (構成図と一覧のため。コンフィグには使わない)
├── iida-network-acl.yang
├── iida-network-nat.yang
├── iida-network-qos.yang
├── iida-network-srv6.yang          # SRv6 (ロケーター・IS-IS / BGP のロケーター)
├── iida-network-security.yang      # ファイアウォール (ゾーン・アドレス / サービスのオブジェクト・機器ごとの順番のある規則)
├── examples/                        # サンプル YAML トポロジーファイル
├── tools/
│   ├── validate_yang.py             # YAML トポロジーバリデーター
│   └── requirements.txt             # Python 依存パッケージ
└── docs/
    └── README.yang.md               # YANG モデル詳細ドキュメント
```

<br><br>

## バリデーション

`tools/` に Python 仮想環境を用意します。

```bash
cd tools
python3 -m venv .venv
```

direnvをインストールしている場合は `direnv allow` します。

動作に必要なモジュールをインストールします。

```bash
.venv/bin/pip install -r requirements.txt
```

<br>

### YANG モデルの検証

`-p ..` でリポジトリルートを検索パスに指定し、`include` している依存モジュールを解決します。

```bash
cd tools
pyang --strict -p .. ../iida-network-model.yang
```

<br>

### トポロジーファイルのバリデーション

```bash
cd tools
./validate_yang.py ../examples/sample_topology_small.yaml
```

複数ファイルの一括検証：

```bash
cd tools
./validate_yang.py ../examples/*.yaml
```

<br><br>

## 他プロジェクトでこのYANGモデルを使うには

サブモジュールとして展開します。`yang` ディレクトリとして展開するなら、このようにします。

```bash
git submodule add https://github.com/takamitsu-iida/iida-network-model.git yang
```

YANGファイルは `yang/` 直下に展開されます。
