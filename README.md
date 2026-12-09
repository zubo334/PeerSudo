# PeerSudo

Cross-device authorization for privileged execution.

中央の Relay に認可の権限を与えず、別の端末で署名した承認だけを根拠に特権操作を実行する、セルフホスト型の認可システム。
扱う操作は、Windows サービスの再起動（v0.1）と、プログラム（v0.2）やスクリプト（v0.3）を管理者として実行すること。

```powershell
peersudo capability service.restart --name sshd
peersudo run -- whoami.exe /groups
peersudo invoke -c "Restart-Service sshd"
```

メッセージの形式は `specs/protocol.cddl` に書いた。

## 構成

| crate | 役割 | 信頼 |
|---|---|---|
| `protocol` | CBOR メッセージと COSE_Sign1 (ESP256) | — |
| `core` | ポリシー、状態機械（SQLite）、署名付きハッシュチェーンの監査ログ、IPC 型 | — |
| `broker` (`peersudo-broker`) | 承認を検証して操作を実行する Windows サービス。サービスの再起動は自分で、プログラムとスクリプトは同じ exe の Execution Worker（SYSTEM）が行う | Trusted |
| `broker-ui` (`peersudo-broker-ui`) | broker に承認端末を登録する画面。昇格して動き、QR で端末とつなぐ | Trusted |
| `cli` (`peersudo`) | 要求を出して結果を待つ | Untrusted |
| `transport` (`peersudo-transport`) | broker と Relay の間で署名済みメッセージを運ぶ | Untrusted |
| `relay` (`peersudo-relay`) | メッセージを保存して中継する HTTP サーバー。FCM と APNs で承認端末を起こす | Untrusted |
| `apps/mobile` | 承認アプリ（Kotlin Multiplatform、Android と iOS）。要求を broker の鍵で検証し、生体認証つきの署名で承認・拒否する | Trusted |
| `approver` (`peersudo-approver`) | PC（Windows）の承認アプリ。昇格して動き、TPM の鍵で署名する。本人確認は Windows Hello | Trusted |

`peersudo-dev-approver` は試験用の承認ツール。
鍵はただのファイルで本人確認もないので、試験用のホストにしか登録しない。

`deploy/` には、Relay のコンテナイメージ（`relay.Dockerfile`）と、Tailscale と組み合わせて動かす Docker Compose の構成（`compose/`）を置いた。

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

新しい版に入れ替えるときは、サービスを止め、プロセスが終わるのを待ってから写す。サービスが停止を報告してから、プロセスが実際に終わるまでには少し間があり、すぐに写すと「使用中」で失敗する。

```powershell
Stop-Service PeerSudoBroker, PeerSudoWorker
Wait-Process -Name peersudo-broker -Timeout 30 -ErrorAction SilentlyContinue
Copy-Item target\release\peersudo-broker.exe, target\release\peersudo.exe "C:\Program Files\PeerSudo\"
Start-Service PeerSudoWorker, PeerSudoBroker
```

この入れ替えは PeerSudo を通さず、管理者のシェルで行う。PeerSudo の要求として実行すると、broker と worker を止めた時点で、入れ替えをしているスクリプトも一緒に止まる。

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

transport と承認アプリは、Relay を決まった間隔で取りにいかない。
`/v1/events`（WebSocket）が、新しい要求・承認・受領書が届くたびに `{"kind":"request","request_id":"…"}` のように「どの要求に何が来たか」だけを流し、受け取った側はそこで中身を HTTPS で取って、これまでどおり署名を確かめる。
登録候補が届いたときは `{"kind":"candidate"}` を流す。
- Relay が偽の知らせを流しても、余計な取得が1回起きるだけ。
- つながったとき（つなぎ直したときも）に全部を取り直すので、切れている間の知らせは失われてもよい。
- 30 秒ごとに `{"kind":"ping"}` を流し、75 秒何も来なければ切れたとみなしてつなぎ直す（1 秒から倍にして 30 秒まで）。
- Tailscale Serve はそのまま WebSocket を通す。

`--fcm-service-account` は自分の Firebase プロジェクトのサービスアカウント鍵（Firebase コンソールの「プロジェクトの設定 → サービス アカウント → 新しい秘密鍵を生成」）。
省くとプッシュ通知は送らず、スマホのアプリは開いている間だけ（`/v1/events` で）要求に気づく。
`--apns-key` は iOS アプリ向けの APNs の認証キー（.p8。Apple Developer の Keys で APNs を有効にして作る）で、`--apns-key-id`（キー ID）、`--apns-team-id`（チーム ID）、`--apns-topic`（アプリの Bundle ID）と一緒に渡す。
iPhone は `apns:` を付けたトークンを登録し、Relay はそれを本番の APNs（TestFlight と App Store のビルドが使う）に送る。
通知には要求の中身を入れない（「承認待ちの要求がある」ことだけを伝える）。

#### Docker Compose で立てる

`deploy/compose` は、Relay と Tailscale を隣り合わせのコンテナで動かす。
Relay は Tailscale のコンテナとネットワークを共有して `127.0.0.1:8080` で待ち、Tailscale が `https://<TS_HOSTNAME>.<tailnet>.ts.net` で HTTPS にして tailnet に出す。ホストにはポートを開けない。
Tailscale はユーザー空間ネットワークで動くので、TUN デバイスや特権は要らない（Docker Desktop でも動く）。
ただしこのモードでは、tailnet から来た接続がコンテナのループバックにも届くので、Relay の 8080 番にも tailnet から平文の HTTP で届く。
通り道は WireGuard で暗号化され、届くのは tailnet の中だけなので、HTTPS と比べて見えるものは増えない。気になるなら、tailnet の ACL でこのノードには 443 番だけを許す。

```sh
cd deploy/compose
cp .env.example .env                    # TS_AUTHKEY と APNS_* を入れる
mkdir secrets
cp <サービスアカウント鍵>.json secrets/firebase-service-account.json
cp <APNs の認証キー>.p8 secrets/apns.p8
docker compose up -d --build
```

- 認証キーは最初の起動にだけ使い、そのあとはボリュームに残るノードの状態で動く。tailnet で MagicDNS と HTTPS 証明書を有効にしておく。
- Relay はコンテナの中で uid 65532 として動く。Linux のホストでは `secrets/` の鍵をこの uid が読めるようにする（例: `sudo chown 65532 secrets/*`）。
- プッシュ通知を使わないときは、`compose.yaml` の `--fcm-service-account` や `--apns-*` の行と、対応する `secrets` を消す。
- `.env` と `secrets/` は git に入らない。イメージのビルドに渡すのも `Cargo.*` と `crates/` だけ（`.dockerignore`）。
- Relay の URL が変わるので、`PeerSudoTransport` サービスのコマンドラインの `--relay` と、アプリの設定（`identity --qr --relay` で入れられる）を新しい URL にする。

### 4. 承認端末を登録する

先に `C:\ProgramData\PeerSudo\peersudo.toml` へ Relay の URL を書いておく（登録の QR に入れる）。

```toml
relay = "https://relay.example.ts.net"
```

broker のホストで `peersudo-broker-ui.exe` を開き（UAC の確認が出る）、スマホのアプリの「設定」タブの「QR コードを読み取る」で、画面の QR を読む。
アプリは broker の公開鍵を固定し、鍵がなければ作り、生体認証のあとに登録候補を Relay へ送る。
PC の画面に端末名が出たら「登録」を押す。
登録済みの端末の一覧と取り消しも、同じ画面にある。

QR には broker の公開鍵と Relay の URL のほかに、使い捨ての合言葉が入る。
アプリは合言葉を鍵にして公開鍵の HMAC を取り、登録候補に付ける。`peersudo-broker-ui` は合言葉の合う候補だけを出す。
Relay は合言葉を知らないので、自分の鍵の候補を紛れ込ませられない。
合言葉は1台登録するたびに作り直す。

エージェント（昇格していない同じ利用者のプロセス）から守るため、次のようにしてある。

- `peersudo-broker-ui` は常に昇格して動く（マニフェストが `requireAdministrator`）ので、エージェントはボタンを押せない。
- ウィンドウは画面キャプチャから外してある（`SetWindowDisplayAffinity` の `WDA_EXCLUDEFROMCAPTURE`）ので、エージェントは QR を読めない。外せなかったときは QR を出さない。
- それでも同じ QR から2台以上の鍵が届いたら、合言葉が漏れたとみなして登録させない。

#### QR を使わずに登録する

PC の承認アプリ（`peersudo-approver`）や、QR を読めない端末は、fingerprint を照らして登録する。
まず broker の公開鍵を固定する。アプリなら、`identity` が出す QR を「QR コードを読み取る」で読むか、最後の行を「broker を追加」に貼る。

```powershell
peersudo-broker identity --qr
```

QR コードは Relay を通らないので、Relay が書き換えることはできない。
読み取ったあとにアプリが出す fingerprint の先頭は、`identity` が出す `broker key fingerprint` の先頭と同じになる。

続けて「鍵を作る」「登録候補を Relay に送る」の順に進める。
ホスト側の `candidates` と `approver add` は下の試験用ツールの場合と同じ。
Relay は登録候補を受け取ってから 1 時間で消すので、それまでに登録する。間に合わなければ送り直す。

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

transport も、専用の仮想アカウントで動くサービスにする。

```powershell
New-Service -Name PeerSudoTransport -StartupType Automatic -BinaryPathName '"C:\Program Files\PeerSudo\peersudo-transport.exe" --relay https://relay.example.ts.net service'
sc.exe config PeerSudoTransport obj= "NT SERVICE\PeerSudoTransport"
sc.exe showsid PeerSudoTransport           # 出た SERVICE SID を peersudo.toml の transport_sid に書く
Start-Service PeerSudoBroker, PeerSudoTransport
```

broker の transport のパイプにつなげるのは、`transport_sid` のアカウントと管理者だけになる。
サービスの transport はエラーをどこにも書き出さない。様子を見たいときは、サービスを止めて、管理者のシェルで `peersudo-transport --relay <URL> run` を動かす。

```powershell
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

承認されると、要求した本人のまま管理者権限（UAC の昇格トークン）でプログラムを動かし、出力を流して、そのプログラムの終了コードで終わる。
制限時間は 300 秒で、過ぎると止める。
実行ファイルとして渡せるのは `.exe` と `.com` で、スクリプトは `peersudo invoke`（v0.3）で渡す。

標準入力は、ふだんは空。`--stdin` を付けると、CLI が自分の標準入力を最後まで読み（UTF-8、16 KiB まで）、要求に入れて署名し、承認画面に全部出してからプログラムに渡す。実行中に入力を足すことはできない。

```powershell
"y" | peersudo run --stdin -- some-tool.exe --ask
```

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

### 守れないもの

- 実行ファイルと同じフォルダや PATH から読み込まれる DLL、プログラムが読む設定やスクリプト、子プロセスの中身は固定できない。
  一般ユーザーが書き換えられるフォルダのプログラムを許すと、承認した後に中身を差し替えられる余地が残るので、`Program Files` や `System32` のように管理者しか書けない場所のものに限るのがよい。
- `"*"` は、承認できる人に管理者権限そのものを渡すのと同じ。登録外の要求に出る警告は、承認する人への注意で、制限ではない。
- 最初から昇格しているシェル（SSH で直接入ったシェルなど）からは使えず、その場合は「昇格先のトークンがない」と断る。
  そうしたシェルは PeerSudo を通さずに管理者の操作ができるので、AI エージェントなど承認制にしたいものは、昇格していないシェル（ローカルの端末や Herdr の中）で動かす。

## スクリプトの実行（v0.3）

```powershell
peersudo invoke fix-dns.ps1 -Adapter Ethernet       # pwsh（なければ Windows PowerShell）
peersudo invoke cleanup.cmd C:\logs                  # cmd.exe
peersudo invoke -c "Restart-Service sshd; Get-Service sshd"
peersudo invoke --with python.exe report.py --since 7d
```

スクリプトの全文を要求に入れて署名し、承認画面に全部出す（64 KiB まで、UTF-8）。
実行されるのは手元のファイルではなく、worker が書いたコピーなので、承認のあとに元のファイルを書き換えても実行される中身は変わらない。
`.ps1` と `-c` は PowerShell、`.cmd` と `.bat` は cmd.exe が既定で、それ以外は `--with` でインタプリタを選ぶ。
インタプリタは CLI がはっきり選んで要求に入れ、broker は推測しない。ポリシーの `executables` はインタプリタの実行ファイルで照合する。
出力の流し方、標準入力（`--stdin`）、制限時間は `peersudo run` と同じ。

30 行または 2,000 文字を超えるスクリプトには、何をするかの要約を `--summary "..."`（500 文字まで）で付けなければならない。
要約も署名され、承認画面で全文の上に出るが、書くのは要求する側で、本文と合っているかは誰も確かめない。承認する人は、要約を手がかりに本文を読む。

```powershell
peersudo invoke --summary "開発用の Windows 機能を有効にし、Hyper-V を入れて再起動を予約する" setup-dev.ps1
```

`invoke` と `run` のオプションは、スクリプトやプログラムの名前より前に書く。名前より後ろは、すべてスクリプトやプログラムへの引数になる。

### 仕組み

- broker は、コピーを置くパスを `C:\Windows\SystemTemp\PeerSudo\<乱数>\script.<拡張子>` に決め、そのパスをインタプリタに渡すコマンドラインと一緒に署名する。
  PowerShell には `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File` を付け、cmd.exe には `/d /s /c` で渡す。
- worker は、承認されたあとで新しいフォルダを作り（SYSTEM だけが書け、管理者は読める）、コピーを書いて、書き込みと削除を拒否して開いたまま中身を照合してから実行する。終わったらフォルダごと消す。
  `SystemTemp` は SYSTEM と管理者しか書けない場所で、broker のアカウントも書けない。
- インタプリタが読むバイト列は、承認画面の文字と同じ意味になるように worker が作る。PowerShell には BOM 付きの UTF-8 を渡す（Windows PowerShell は BOM がないと ANSI として読む）。
  cmd.exe には OEM コードページ（日本語の環境では CP932）で渡し、そこで表せない文字があれば実行しない。
- 承認アプリは、文字の向きを変える制御文字や幅のない文字など、見た目と中身をずらせる文字を `⟨U+202E⟩` のように見える形で出す（コマンドラインや標準入力も同じ）。

### 守れないもの

- 上の3種類以外のインタプリタには UTF-8 のまま渡す。UTF-8 として読まないインタプリタでは、ASCII 以外の文字を含むスクリプトの意味が承認画面と変わりうる。
- cmd.exe のスクリプトに渡す引数では、`"` と `%` と改行を受け付けない（cmd.exe がそのまま渡せないため）。
- スクリプトが読み込むほかのファイル（`Import-Module`、`call` など）は固定できない。

## 承認アプリ

`apps/mobile` は Kotlin Multiplatform で、画面（Compose Multiplatform）、CBOR・COSE、要求の検証、Relay との通信を `shared` の共通コードにまとめた。
OS ごとに書いたのは、署名鍵と生体認証（Android は `shared/src/androidMain`、iOS は `iosApp/Sources`）、QR コードの読み取り（Android は Google Code Scanner でカメラの権限が要らない、iOS は VisionKit）、プッシュ通知（Android は `androidApp` の FCM、iOS は `iosApp/Sources` の APNs）だけ。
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

#### リリースビルド

署名の鍵は git に入れない。`apps/mobile/keystore.properties` があると、`:androidApp:assembleRelease` がその鍵で署名する（なければ署名なしの APK になる）。

```properties
storeFile=peersudo-release.jks
storePassword=...
keyAlias=peersudo
keyPassword=...
```

`storeFile` は `apps/mobile` からの相対パス。鍵は `keytool -genkeypair -keystore peersudo-release.jks -storetype PKCS12 -alias peersudo -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=PeerSudo Approver"` で作れる。
鍵をなくすと、同じアプリとして更新できなくなる。入れ直しになると、端末の承認用の鍵も消えるので、作り直して broker に登録し直すことになる。鍵と `keystore.properties` は別の場所にも控えておく。

リリースビルドは R8 で縮め、平文の HTTP を一切許さない。開発機の Relay に `10.0.2.2` で平文でつなげるのは debug ビルドだけ（`src/debug/res/xml/network_security_config.xml`）。

### iOS

鍵は Secure Enclave に作り、Face ID / Touch ID で署名する。
プッシュ通知は APNs で、Relay に `--apns-key` を渡しておく（「3. Relay を立てる」）。App ID で Push Notifications を有効にしてから、プロファイルを作る。
Mac に Xcode、JDK 17 以上、Android SDK（Gradle の設定に要る）と [XcodeGen](https://github.com/yonaskolb/XcodeGen) を入れて、次のように開く。

```sh
cd apps/mobile/iosApp
xcodegen
open PeerSudo.xcodeproj
```

ビルドの前段で Gradle が `shared` を iOS 用のフレームワークにする。
シミュレータでは Relay を `http://localhost:8080` で使える（ローカルネットワークだけ平文の HTTP を許している）。

#### Mac なしでビルドする（GitHub Actions）

`.github/workflows/ios.yml` は macOS のランナーで、共通テストを iOS シミュレータで走らせ、署名なしの IPA を作る（push のたび）。
手動で `testflight` を有効にして起動すると、署名して TestFlight に上げる。

- 署名は手動で、このアプリ専用の Apple Distribution の証明書と App Store 用のプロファイルを使う。アップロードには Developer ロールの App Store Connect API キーを使う。証明書を作れる権限は CI に置かない。
- これらは環境 `testflight` の secret（`DIST_P12`、`DIST_P12_PASSWORD`、`PROFILE`、`ASC_KEY`）に置く。この環境は master からしか使えず、使う前に承認が要る。変数 `ASC_KEY_ID`、`ASC_ISSUER_ID`、`APPLE_TEAM_ID` はリポジトリに置く。
- 署名するジョブでは Gradle も Homebrew も動かさない。Kotlin のフレームワークは鍵のないジョブで作って渡し（静的ライブラリなので、リンクしてもコードは動かない）、XcodeGen は版とハッシュを固定して落とす。
- 公開リポジトリのログは誰でも読めるので、署名する段の xcodebuild は `-quiet` で動かす（全部出すと証明書の名義が載る）。

### Windows（PC）

`crates/approver` の `peersudo-approver.exe` は Rust と egui で書いた PC 用の承認アプリで、画面と文言はスマホ版に揃えた。
エージェントと同じ PC でも使えるように、エージェント（昇格していない同じ利用者のプロセス）からは鍵も設定も触れない作りにした。

- 鍵は TPM の P-256 のマシン鍵（Microsoft Platform Crypto Provider、名前は `PeerSudoApprover`）。取り出せず、使えるのは SYSTEM と Administrators だけ。
- そのためアプリは常に昇格して動く（マニフェストが `requireAdministrator`）。承認・拒否・登録の前に、Windows Hello（`UserConsentVerifier`）で本人確認する。
- 署名はスマホと同じ ESP256 なので、broker から見ればスマホと区別がない。
- 設定と履歴は `C:\ProgramData\PeerSudoApprover\`（SYSTEM と Administrators だけ）に置く。
- 昇格したプロセスでも、利用者の環境変数は昇格していないエージェントが書き換えられる。そのため、フォルダーの場所は環境変数から決めず、HTTP のプロキシの環境変数も使わない。DLL は System32 とアプリのフォルダーからだけ読む。

exe は `C:\Program Files\PeerSudo\` のような管理者しか書けない場所に置く。利用者が書ける場所に置くと、次に昇格して起動する前にエージェントが差し替えられる。

```powershell
cargo build --release -p peersudo-approver
Copy-Item target\release\peersudo-approver.exe 'C:\Program Files\PeerSudo\'   # 管理者のシェルで
```

ウィンドウを閉じても終わらず、通知領域のアイコン（青地に白いチェック）で待つ。
- アイコンにマウスを載せると状態（承認待ちの件数、Relay につながらないこと）が出る。右クリックで「開く」と「終了」。
- 承認待ちがある間は、アイコンにオレンジの点が付く。
- 新しい要求が届くと Windows の通知を出す。応答不可（Do not disturb）の間もバナーが出ないだけで通知センターに残り、クリックするとウィンドウが開く。
- 通知に要るアプリの ID（`PeerSudo.Approver`）は、起動のたびに `HKCU\Software\Classes\AppUserModelId` に登録する。エージェントも書き換えられる場所だが、変えられるのは通知に出る名前だけ。
- 起動済みのときにもう一度起動すると、動いている方のウィンドウが開く。

「設定」の「ログオン時に起動して、通知領域で待つ」で、タスク スケジューラにタスク「PeerSudo Approver」を作る。その利用者のログオン時に、最上位の特権でウィンドウを出さずに起動する。
登録できるのは Program Files の下に置いた exe だけ。タスクの定義を書き換えられるのは Administrators と SYSTEM だけで、利用者本人には読み取りしか許されない。

入れ替えるときは、止めてから少し待つ（止めた直後は exe がまだ使用中になることがある）。

```powershell
Stop-Process -Name peersudo-approver; Start-Sleep 2
Copy-Item target\release\peersudo-approver.exe 'C:\Program Files\PeerSudo\'
schtasks /Run /TN "PeerSudo Approver"
```

Windows Hello の WebAuthn（パスキー）を使わなかったのは、その資格情報がアプリに縛られず、同じ利用者のどのプロセスからでも署名を求められるため。
Hello の画面には何に署名するかが出ないので、エージェントが自分の要求への署名を紛れ込ませられる。

## 開発

```powershell
cargo test --workspace
```

`crates/core/tests/acceptance.rs` に、仕様の受け入れ条件（AC-001〜AC-022）のうち OS に依存しないものを置いた。
Relay を攻撃者とみなし、改ざん・再送・別のホストや要求への転用・失効・再起動・DB 書き込みの失敗を試す。

`specs/test-vectors/v1.json` は Rust が固定の鍵で作ったメッセージで、承認アプリの共通テストが同じバイト列を作れるかを確かめる。
Rust 側のテストはファイルと出力を比べるので、プロトコルを変えたらファイルを消して作り直す。

## まだ無いもの

- 対話的な実行（実行中の入力、ConPTY）
- Android Key Attestation（broker は端末の鍵の保護を遠隔で確かめられない）
