# quicssh-go: Go 製 SSH over QUIC プロキシ

quicssh-go は Go で書かれた SSH 用の QUIC プロキシです。ssh や sshd にパッチを当てずに、QUIC 経由で SSH サーバへ接続できます。1本の QUIC コネクションと1本の双方向ストリームで、生の SSH バイト列をそのまま転送します。quicssh-rs の Go リライトで、セッション終了を明示的かつテスト可能にしています。

English: [README.md](README.md)

[![CI](https://github.com/nexus106/quicssh-go/actions/workflows/ci.yml/badge.svg)](https://github.com/nexus106/quicssh-go/actions/workflows/ci.yml)

## 構成

```mermaid
flowchart LR
    ssh["ssh クライアント"] -->|"stdin / stdout"| client["quicssh-go client"]
    client -->|"QUIC / UDP"| server["quicssh-go server"]
    server -->|"TCP"| sshd["sshd :22"]
```

クライアントとサーバの間は、QUIC コネクション1本と双方向ストリーム1本です。ssh クライアントは ProxyCommand 経由でローカルのプロキシプロセスを起動し、stdin/stdout で通信します。ssh と sshd にパッチは不要です。

## クイックスタート

Go 1.26 以上が必要です (quic-go v0.65)。

```console
$ go build -o quicssh-go .
$ ./quicssh-go server -l 0.0.0.0:4433 -p 127.0.0.1:22
```

クライアント側の `~/.ssh/config` に次を追加します。

```sshconfig
Host myserver
    HostName example.com
    User root
    Port 4433
    ProxyCommand /path/to/quicssh-go client quic://%h:%p
```

`ssh myserver` で接続できます。URL のポートを省略した場合は `4433` です。ローカル側の UDP バインドアドレスは `-b` / `--bind` で指定できます。

## 対応プラットフォーム

実行テストは Linux amd64 で行っています。Linux arm64、macOS (amd64 / arm64)、Windows amd64 はビルドのみの対象です。systemd ユニットは Linux 用です。

サーバは `-l` / `--listen` (既定 `0.0.0.0:4433`)、`-p` / `--proxy-to` (既定 `127.0.0.1:22`)、`-F` / `--conf` による SNI ルーティングに対応しています。

```toml
[proxy]
default = "127.0.0.1:22"
"example.com" = "127.0.0.1:2222"
```

ドットを含む SNI のキーは引用符で囲んでください。`--log` と `--log-level` はサブコマンドの前後どちらでも指定できます。`quicssh-go --help` で CLI の全体を確認できます。bash / zsh / fish / PowerShell 向けの `completion` も利用できます。

`client` と `server` の `--tls-kex` で、QUIC の TLS 鍵交換方式を指定できます。

- `ecdhe`（既定）は従来の楕円曲線鍵交換だけを許可します。
- `auto` は Go の既定設定に従い、ハイブリッド方式と従来方式の両方を許可します。
- `mlkem` はハイブリッド方式の `X25519MLKEM768` を必須にします。相手が非対応ならハンドシェイクに失敗します。

両側でハイブリッド鍵交換を必須にするには、サーバを `quicssh-go server --tls-kex=mlkem` で起動し、SSH の `ProxyCommand` に `quicssh-go client --tls-kex=mlkem quic://%h` を指定します。
このオプションは QUIC トンネルに適用されます。SSH の鍵交換は SSH クライアントとサーバが交渉します。

## 常時起動

サーバを常時起動する場合は、同梱の systemd ユニットを使えます。

```console
$ go build -o quicssh-go .
$ sudo install -m 0755 quicssh-go /usr/bin/quicssh-go
$ sudo install -m 0644 quicssh-go.service /etc/systemd/system/quicssh-go.service
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now quicssh-go
```

ユニットは `quicssh-go server` を実行し、失敗時に再起動し、ログを journald に出します。フラグを追加する場合は `systemctl edit quicssh-go` を使います。

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/quicssh-go server --conf /etc/quicssh-go.toml
```

ユニットは `ProtectHome=yes` を設定しているため、設定ファイルは `/home` の外に置いてください。`DynamicUser=yes` のため root 所有のログファイルには書き込めません。journald か、サービスが書き込めるディレクトリを使ってください。`journalctl -u quicssh-go -f` でログを確認できます。

## セッション終了

すべてのセッションが有限時間で終了することを設計目標にしています。`io.Copy` は EOF で戻り、終了した方向の書き込み側を half-close します。もう一方の方向が止まった場合は、10秒の猶予後に両端を閉じます。コピー用バッファは `sync.Pool` から取得し、クライアントは QUIC コネクション終了時に単一接続用の `quic.Transport` も閉じます。`integration_test.go` の回帰テストは、終了した30セッションが goroutine を蓄積しないことを確認します。

出発点は quicssh-rs です。この実装ではすべての方向で EOF を終端として扱い、終了経路を明示的にテストします。

## セキュリティ

TLS の証明書検証は quicssh-rs に合わせてスキップします。サーバ証明書は自己署名で、ホスト認証は SSH のホスト鍵で行います。TLS 単体ではサーバを認証しないため、SSH のホスト鍵検証は有効にしてください。QUIC 層はトランスポートであり、信頼境界ではありません。サーバを公開する前に [SECURITY.md](SECURITY.md) を確認してください。

## 互換性

ワイヤ上の形式は、QUIC コネクション1本と双方向ストリーム1本で生の SSH バイト列を転送する形です。Go 実装は ALPN に `quicssh` を設定しますが、quicssh-rs は ALPN を交渉しません。Go クライアントと Rust サーバ、またはその逆の組み合わせは未検証で非推奨です。クライアントとサーバは両方まとめて置き換えてください。

CLI の構成とテスト方針は [CLI 設計メモ](docs/superpowers/specs/2026-11-29-cobra-cli-design.md) にあります。

## コントリビュート

バグ報告とプルリクエストを歓迎します。大きな変更の前には [CONTRIBUTING.md](CONTRIBUTING.md) を読んでください。セキュリティ問題は公開 issue ではなく [SECURITY.md](SECURITY.md) の手順で報告してください。

作者・メンテナ: [nexus106](https://github.com/nexus106)。元実装: [quicssh-rs](https://github.com/oowl/quicssh-rs) (Jun Ouyang)

## ライセンス

MIT。quicssh-go は Jun Ouyang 氏の [quicssh-rs](https://github.com/oowl/quicssh-rs) を参考にした Go 再実装です。上流の著作権表示は [LICENSE](LICENSE) と [NOTICE](NOTICE) に保持しています。
