# Py Remote Desktop

WindowsとmacOS向けの簡易リモートデスクトップです。

## 機能
- LAN / インターネット経由のTCP接続
- TLS 1.2以上による通信暗号化
- パスワード認証
- ホスト側で毎回接続を承認
- SHA-256証明書フィンガープリント確認
- 画面転送（JPEG、最大2560x1440、30FPS目標）
- マウス・キーボード操作のON/OFF
- スマートフォンのブラウザから接続（タッチ操作・文字入力）
- PCのシステム音声をスマートフォンへ転送
- キーボード専用のHTTPSページ（接続ポート+2）
- PyInstallerで実行ファイル化

## Windowsへのインストール
Windows 10/11、Python 3.10～3.12を推奨します。

```powershell
cd remote_desktop_py
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

## macOSへのインストール
macOS、Python 3.10～3.12を推奨します。初回はターミナルで次を実行します。

```zsh
cd remote_desktop_py
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

スクリプトを使う場合は次のコマンドでセットアップと起動をまとめて実行できます。

```zsh
cd remote_desktop_py
chmod +x run_mac.sh build_mac_app.sh
./run_mac.sh
```

macOSでは初回起動時に次の権限を許可してください。

- 画面取得: 「システム設定」→「プライバシーとセキュリティ」→「画面収録」でターミナルまたは`PyRemoteDesktop.app`を許可
- マウス・キーボード操作: 「システム設定」→「プライバシーとセキュリティ」→「入力監視」または「アクセシビリティ」で許可

権限を変更した後はアプリを完全に終了して再起動してください。証明書と秘密鍵は
`~/Library/Application Support/PyRemoteDesktop/` に保存されます。

macOSのファイアウォールを有効にしている場合は、受信接続でPythonまたは
`PyRemoteDesktop.app`を許可し、LAN接続では51888、スマホ接続では51889、
キーボード専用接続では51890を許可してください。

macOSのシステム音声をスマホへ送る場合は、BlackHoleなどの仮想オーディオデバイスを
既定の出力として設定すると利用できる場合があります。環境によっては音声転送に
制限があり、画面転送・マウス・キーボード操作は利用できます。

### macOSからWindowsを操作する
macOS版の「接続」タブからWindowsホストへ接続し、「遠隔操作を有効にする」をONにしてください。

- macの`Control`キーはWindowsの`Ctrl`キーとして送信されます
- macの`Option`キーはWindowsの`Alt`キーとして送信されます
- macの`Command`キーはWindowsの`Win`キーとして送信されます
- macの`Shift`キー、文字キー、カーソルキー、F1～F12、Page Up/Downも送信されます
- JISキーボードの英数キーとかなキーをサポートします
- 「ウィンドウ最大化」でウィンドウを最大化できます
- 「画面を全画面表示」で接続画面を全画面表示でき、`Esc`キーで解除できます

macOSからのキーボード操作で文字が入力されない場合は、一度画面をクリックしてフォーカスを
画面表示領域に移し、「遠隔操作を有効にする」をOFFからONにしてから再度入力してください。

## ホスト側の使い方
1. 「ホスト」タブを開く
2. 8文字以上のパスワードを設定
3. 「ホストを開始」
4. 表示されたLANアドレス、ポート、証明書SHA-256を接続側へ安全な方法で伝える
   - 「SHA-256をコピー」でフィンガープリントをコピー
   - 「証明書を保存」で証明書ファイル（`.pem`）を保存して相手へ送付
5. 接続要求が来たら、内容を確認して許可する
6. スマホ用URL（例 `https://192.168.1.10:51889/`）をスマホのブラウザで開く
7. 音声が必要な場合は、ページの「音声を聞く」をタップする
8. キーボード専用URL（例 `https://192.168.1.10:51890/`）を開く

## クライアント側の使い方
1. 「接続」タブを開く
2. 接続先IPアドレス、ポート、パスワードを入力
3. 証明書SHA-256はホスト接続後にホストから配信され、自動入力されます
   - 初回接続はパスワードとホスト側の接続許可が必要です
   - 次回以降はホストごとの証明書を保存して一致確認します
   - 「証明書ファイルから読み込む」で手動入力もできます
4. 「接続」
5. 操作する場合は「遠隔操作を有効にする」をONにする

## LAN接続
ホストとクライアントを同じLANに接続し、ホスト画面のLANアドレスを入力します。
Windows DefenderまたはmacOSファイアウォールで、アプリまたは必要なTCPポートの
受信を許可してください。信頼できるプライベートネットワークだけに許可してください。

## スマートフォンから接続
1. ホストPCとスマホを同じWi-Fiに接続
2. ホスト側で「ホストを開始」
3. 表示された「スマホ接続URL」をスマホのChrome/Safariで開く
4. 自己署名証明書の警告が出る場合があります。信頼できる自分のLAN内でのみ利用してください
5. パスワードを入力し、PC側で接続を許可
6. 「遠隔操作 ON」を押すとタッチ操作と文字入力ができます

スマホ用HTTPSポートはPC接続ポートの+1（既定値51889）、キーボード専用HTTPSポートは
+2（既定値51890）です。

## インターネット接続
ルーターでTCPポート51888（PCアプリ用）、51889（スマホブラウザ用）、51890
（キーボード専用）をホストPCのLAN IPへポート転送してください。

- CGNAT環境では通常のポート転送が使えない場合があります
- 公開サーバー/VPN/Tailscale等を使う場合は、そのネットワーク設計に合わせてください
- 強い固有パスワードを使い、必要なときだけホストを起動してください
- フィンガープリントは電話など別経路で確認してください

## 実行ファイル化

### Windows EXE
```powershell
.\.venv\Scripts\Activate.ps1
pyinstaller --noconfirm --clean --onefile --windowed --name PyRemoteDesktop app.py
```
完成物: `dist\PyRemoteDesktop.exe`

### macOS app
```zsh
cd remote_desktop_py
chmod +x build_mac_app.sh
./build_mac_app.sh
```
完成物: `dist/PyRemoteDesktop.app`

macOSでは署名・Notarizationを行っていないため、初回起動時に「開発元を確認できません」
などの警告が出る場合があります。

## 注意
- この版は試作版です。重要なPCや機密情報を扱う環境での常時運用には使用しないでください
- macOSでは画面収録、入力監視、アクセシビリティの権限が必要です
- macOSの画面取得、マウス操作、キーボード操作にはOSの制限があります
- WindowsのUACセキュアデスクトップ、ログオン画面、管理者権限が必要な画面は操作できない場合があります
- 1ホストにつき同時接続は1台です
- ファイル転送と複数モニター切り替えには未対応です
