# PeerSudo

Cross-device authorization for privileged execution.

中央の Relay に認可の権限を与えず、別の端末で署名した承認だけを根拠に特権操作を実行する、セルフホスト型の認可システム。
扱う操作は、Windows サービスの再起動（v0.1）と、プログラムを管理者として実行すること（v0.2）。

```powershell
peersudo capability service.restart --name sshd
peersudo run -- whoami.exe /groups
```

設計の経緯は `6b0fcd1a-6b7c-83e8-a8f1-b4c229b48ac2.json`（ChatGPT での設計検討）にあり、v0.1 の仕様は Phase 12 にある。
メッセージの形式は `specs/protocol.cddl` に書いた。

## 構成

| crate | 役割 | 信頼 |
|---|---|---|
| `protocol` | CBOR メッセージと COSE_Sign1 (ESP256) | — |
| `core` | ポリシー、状態機械（SQLite）、署名付きハッシュチェーンの監査ログ、IPC 型 | — |
| `broker` (`peersudo-broker`) | 承認を検証して SCM 経由でサービスを再起動する Windows サービス | Trusted |
| `cli` (`peersudo`) | 要求を出して結果を待つ | Untrusted |
| `transport` (`peersudo-transport`) | broker と Relay の間で署名済みメッセージを運ぶ | Untrusted |
| `relay` (`peersudo-relay`) | メッセージを保存して中継する HTTP サーバー。FCM で承認端末を起こす | Untrusted |
| `apps/mobile` | 承認アプリ（Kotlin Multiplatform、Android と iOS）。要求を broker の鍵で検証し、生体認証つきの署名で承認・拒否する | Trusted |

`peersudo-dev-approver` は試験用の承認ツール。
鍵はただのファイルで本人確認もないので、試験用のホストにしか登録しない。

## 使い方

以下は管理者の PowerShell で行う。

### 1. broker をサービスとして登録する

```powershell
cargo build --release
New-Item -ItemType Directory "C:\Program Files\PeerSudo"
Copy-Item target\release\peersudo*.exe "C:\Program Files\PeerSudo\"
$env:Path += ';C:\Program Files\PeerSudo'   # 以下のコマンドを名前だけで呼ぶため

New-Service -Name PeerSudoBroker -StartupType Automatic -BinaryPathName '"C:\Program Files\PeerSudo\peersudo-broker.exe" service'
sc.exe config PeerSudoBroker obj= "NT SERVICE\PeerSudoBroker"
& "C:\Program Files\PeerSudo\peersudo-broker.exe" init --deployment-id home --host-id my-pc
```

`binPath` に引用符の入った値を `sc.exe create` へ渡すと、PowerShell の版によって引数が壊れる（`--%` も pwsh 7.6 では効かない）。
そのためサービスは `New-Service` で作り、アカウントだけ `sc.exe config` で設定する。

`init` は `%ProgramData%\PeerSudo` を作り、SYSTEM・Administrators・broker サービスだけが触れるように ACL を設定する。
ACL にサービス名を使うので、先にサービスを登録しておく。
broker は仮想アカウント `NT SERVICE\PeerSudoBroker` で動き、SYSTEM の権限は持たない。

### 2. 再起動を許すサービスを決める

broker のアカウントに、対象サービスの開始・停止・状態確認の権利だけを与える。

```powershell
sc.exe showsid PeerSudoBroker        # SERVICE SID: S-1-5-80-... を控える
sc.exe sdshow sshd                   # 今の SDDL を確認する
# D: の末尾（S: の前）に (A;;RPWPLC;;;S-1-5-80-...) を足して書き戻す
sc.exe sdset sshd "D:(...既存のACE...)(A;;RPWPLC;;;S-1-5-80-...)S:(...)"
```

`%ProgramData%\PeerSudo\peersudo.toml` の `services` にサービス名を書き、`revision` を上げる。

```toml
[[policy.rules]]
operation = "windows.service.restart"
services = ["sshd"]
callers = ["S-1-5-21-..."]   # 要求を出せるユーザーの SID
```

対象サービスの実行ファイルや設定を一般ユーザーが書き換えられるなら、再起動の許可がそのまま権限昇格になる。
許可する前に確認する。

### 3. Relay を立てる

```powershell
peersudo-relay --listen 127.0.0.1:8080 --db relay.sqlite --fcm-service-account firebase-service-account.json
tailscale serve --bg 8080          # https://<machine>.<tailnet>.ts.net で公開する
```

Relay は認証をしないので、Tailscale の ACL や Grants で接続できる端末を絞る。

`--fcm-service-account` は自分の Firebase プロジェクトのサービスアカウント鍵（Firebase コンソールの「プロジェクトの設定 → サービス アカウント → 新しい秘密鍵を生成」）。
省くとプッシュ通知は送らず、アプリは開いている間だけ Relay を確認する。
通知には要求の中身を入れない（「承認待ちの要求がある」ことだけを伝える）。

### 4. 承認端末を登録する

Android アプリでは「設定」タブで Relay の URL を保存し、「鍵を作る」「登録候補を Relay に送る」の順に進める。
broker は `peersudo-broker identity` の文字列を「broker を追加」に貼って固定する。
ホスト側の `candidates` と `approver add` は下の試験用ツールの場合と同じ。

試験用ツールの場合:

```powershell
# 端末側（ここでは試験用ツール）: 鍵を作り、登録候補を Relay に出す。fingerprint を控える
peersudo-dev-approver --relay https://relay.example.ts.net init --label test

# ホスト側: 候補を確認し、端末に表示された fingerprint（32 桁以上）と照らして登録する
peersudo-transport --relay https://relay.example.ts.net candidates
peersudo-broker approver add <候補の base64> --fingerprint <端末に表示された fingerprint>

# 端末側: broker の公開鍵を固定する（Relay を通さずに受け渡す）
peersudo-broker identity
peersudo-dev-approver --relay https://relay.example.ts.net pin <identity が出した文字列>
```

失効は `peersudo-broker approver revoke <key id>` で行う。
登録や失効のたびに、承認待ちの要求はすべて無効になる。

### 5. 動かす

```powershell
Start-Service PeerSudoBroker
peersudo-transport --relay https://relay.example.ts.net run     # 一般ユーザーで常駐させる

peersudo capability service.restart --name sshd                  # 一般ユーザーのシェルから
peersudo-dev-approver --relay https://relay.example.ts.net list
peersudo-dev-approver --relay https://relay.example.ts.net approve <request id>
```

`peersudo` は承認を待っている間に止めると要求を取り消す。
`--json` を付けると最終結果を JSON で標準出力に出す。

| 終了コード | 意味 |
|---:|---|
| 0 | 成功 |
| 1 | 実行したが失敗した |
| 125 | ローカルポリシーで拒否 |
| 126 | 承認されたが実行を始められなかった（OS が拒否など） |
| 200 / 201 / 202 | 拒否 / 期限切れ / 取り消し |
| 203 | broker に接続できない |
| 204 | 無効化（broker の再起動や鍵の変更） |
| 205 | 実行結果が不明（自動では再実行しない） |

監査ログは `peersudo-broker audit-verify` で署名とハッシュのつながりを検証できる。

## プログラムの実行（v0.2）

```powershell
peersudo run -- whoami.exe /groups
peersudo run --cwd C:\tools -- some-tool.exe --flag "two words"
```

承認されると、要求した本人のまま管理者権限（UAC の昇格トークン）でプログラムを動かし、終わったら出力を表示して、そのプログラムの終了コードで終わる。
標準入力は閉じている。制限時間は 300 秒で、過ぎると止める。
実行できるのは `.exe` と `.com` だけ（`.bat`、`.cmd`、PowerShell のスクリプトはまだ受け付けない）。

プログラム名は CLI が PATH から探して（カレントディレクトリは探さない）フルパスにし、ポリシーはそのフルパスで照合する。
同じ名前でも別のファイルに解決されれば拒否される（Git Bash の PATH では `whoami` が Git の `whoami.exe` になる）。
Git Bash は `/` で始まる引数をパスに書き換えるので、`MSYS_NO_PATHCONV=1` を付けて呼ぶ。書き換えられた引数は承認画面にそのまま出る。

### 仕組み

- 昇格トークンは、LocalSystem で動く Execution Worker（`PeerSudoWorker` サービス）が、要求したログオンの UAC 分割トークンの片割れ（linked token）から取り出す。
  broker は呼び出し元のトークンを識別レベルで持っておき、承認後に worker へ渡す。
- broker は要求を作るときに、実行ファイルの最終的なパスと SHA-256、コマンドライン、作業フォルダを確定して署名する。承認画面にはこれがそのまま出る。
- worker は実行の直前に、実行ファイルを書き込みと削除を拒否して開いたまま、パスとハッシュを照合し、一時停止で作ったプロセスのイメージのパスも照合してから動かす。どれかが違えば実行しない（`not_executed`）。
- 出力は CLI にだけ返し、Relay には送らない。

### 準備（管理者の PowerShell）

```powershell
New-Service -Name PeerSudoWorker -StartupType Automatic -BinaryPathName '"C:\Program Files\PeerSudo\peersudo-broker.exe" worker-service'
Start-Service PeerSudoWorker
```

`peersudo.toml` に実行を許すファイルを書き、`revision` を上げて broker を再起動する。

```toml
[[policy.rules]]
operation = "windows.process.run"
executables = ["*", 'C:\Windows\System32\whoami.exe']
callers = ["S-1-5-21-..."]
```

名前で書いた実行ファイルは「登録済み」になる。
`"*"` があると、登録していない実行ファイルも要求できる。その要求には broker が「登録外」と署名して入れ、承認画面に警告が出る。
`"*"` がなければ、登録外の実行ファイルはその場で拒否され、承認端末には届かない。

スクリプトの実行（v0.3 の予定）までは、`peersudo run -- powershell.exe -NoProfile -Command "..."` のようにインタプリタを実行ファイルとして要求できる。承認画面には、コマンドラインがそのまま出る。

### 守れないもの

- 実行ファイルと同じフォルダや PATH から読み込まれる DLL、プログラムが読む設定やスクリプト、子プロセスの中身は固定できない。
  一般ユーザーが書き換えられるフォルダのプログラムを許すと、承認した後に中身を差し替えられる余地が残るので、`Program Files` や `System32` のように管理者しか書けない場所のものに限るのがよい。
- `"*"` は、承認できる人に管理者権限そのものを渡すのと同じ。登録外の要求に出る警告は、承認する人への注意で、制限ではない。
- 最初から昇格しているシェル（SSH で直接入ったシェルなど）からは使えず、その場合は「昇格先のトークンがない」と断る。
  そうしたシェルは PeerSudo を通さずに管理者の操作ができるので、AI エージェントなど承認制にしたいものは、昇格していないシェル（ローカルの端末や Herdr の中）で動かす。

## 承認アプリ

`apps/mobile` は Kotlin Multiplatform で、画面（Compose Multiplatform）、CBOR・COSE、要求の検証、Relay との通信を `shared` の共通コードにまとめた。
OS ごとに書いたのは、署名鍵と生体認証（Android は `shared/src/androidMain`、iOS は `iosApp/Sources`）と、Android のプッシュ通知（`androidApp`）だけ。
署名鍵は P-256 で、使うたびに生体認証が要り、生体情報を登録し直すと無効になる。
リリースビルドは、ハードウェアで守られない鍵を作らない（デバッグビルドではエミュレータやシミュレータ用に作れ、設定画面に警告が出る）。

共通テストは `specs/test-vectors/v1.json`（Rust が固定の鍵で作ったメッセージ）と突き合わせる。

### Android

パッケージ名は `dev.peersudo.approver`、最小は Android 11（API 30）で、強い生体認証（BIOMETRIC_STRONG）が要る。
鍵は StrongBox があればそこに、なければ TEE に作る。

1. Firebase コンソールでプロジェクトを作り、Android アプリ `dev.peersudo.approver` を追加する。
2. ダウンロードした `google-services.json` を `apps/mobile/androidApp/` に置く（git には入らない）。置かなければプッシュ通知なしでビルドされる。
3. JDK 17 以上でビルドする。

```powershell
cd apps\mobile
.\gradlew.bat :shared:testAndroidHostTest :androidApp:assembleDebug
adb install androidApp\build\outputs\apk\debug\androidApp-debug.apk
```

### iOS

鍵は Secure Enclave に作り、Face ID / Touch ID で署名する。
プッシュ通知はまだ無く、アプリを開いている間だけ Relay を確認する。
Mac に Xcode、JDK 17 以上、Android SDK（Gradle の設定に要る）と [XcodeGen](https://github.com/yonaskolb/XcodeGen) を入れて、次のように開く。

```sh
cd apps/mobile/iosApp
xcodegen
open PeerSudo.xcodeproj
```

ビルドの前段で Gradle が `shared` を iOS 用のフレームワークにする。
シミュレータでは Relay を `http://localhost:8080` で使える（ローカルネットワークだけ平文の HTTP を許している）。

## 開発

```powershell
cargo test --workspace
```

`crates/core/tests/acceptance.rs` に、仕様の受け入れ条件（AC-001〜AC-022）のうち OS に依存しないものを置いた。
Relay を攻撃者とみなし、改ざん・再送・別のホストや要求への転用・失効・再起動・DB 書き込みの失敗を試す。

`specs/test-vectors/v1.json` は Rust が固定の鍵で作ったメッセージで、承認アプリの共通テストが同じバイト列を作れるかを確かめる。
Rust 側のテストはファイルと出力を比べるので、プロトコルを変えたらファイルを消して作り直す。

## まだ無いもの

- 対話的な実行（標準入力、ConPTY）と、`.bat` / `.cmd` / PowerShell スクリプトの実行
- Docker Compose と Tailscale のデプロイ構成
- Relay の WebSocket / SSE（今はポーリング）
- Android Key Attestation（broker は端末の鍵の保護を遠隔で確かめられない）
- QR コードでの broker の固定（今は文字列を貼る）
- iOS のプッシュ通知（APNs）
